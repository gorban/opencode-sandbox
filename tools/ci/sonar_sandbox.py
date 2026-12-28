"""Private rootless Podman environments for measuring and publishing coverage."""

from concurrent.futures import ThreadPoolExecutor, wait as wait_futures
from contextlib import contextmanager, suppress
from hashlib import sha256
import json
import os
from pathlib import Path
import pwd
import re
import shutil
import stat
import sys
import tempfile
import threading
import time

import core_coverage as coverage_wheel
import sonar_cloud as cloud
import sonar_coverage as coverage
from sonar_coverage import REPORT_LIMIT, merge_reports
from sonar_exec import DEFAULT_LIMIT, DEFAULT_TIMEOUT, RETIRE_STEPS, UNKNOWN, PublishError, capture, timeout_notice
from sonar_state import owner_directory


# Debian, like the hosted runner the CI suites target: coreutils in /usr/bin, git and a C compiler.
PYTHON = 'docker.io/library/python:3.12-bookworm@sha256:5f0cc9bc924d72614831d2b1575de5d7c4114609a0d42ca60dfc2f0abca10dd6'
WHEEL_ROOT_X86_64 = (
    'https://files.pythonhosted.org/packages/71/0b/'
    'd3bcbbc259fcced5fb67c5d78f6e7ee965f49760c14afd931e9e663a83b2/'
    'coverage-7.11.0-cp312-cp312-manylinux1_x86_64.manylinux_2_28_x86_64.manylinux_2_5_x86_64.whl'
)
WHEEL_ROOT_X86_64_HASH = '16ce17ceb5d211f320b62df002fa7016b7442ea0fd260c11cec8ce7730954893'
ROOT_TRACER_CHECK = '''
import os
from pathlib import Path
import sys

import coverage

if not Path(coverage.__file__).resolve().is_relative_to(Path(sys.prefix).resolve()):
    raise SystemExit('Coverage.py did not load from the private environment')

expected = os.environ.get('OC_COVERAGE_EXPECT_TRACER')
if not expected:
    raise SystemExit('Missing OC_COVERAGE_EXPECT_TRACER')
probe = coverage.Coverage(data_file=None)
try:
    probe.start()
finally:
    probe.stop()
collector = getattr(probe, '_collector', None)
actual = collector.tracer_name() if collector is not None else None
if actual != expected:
    raise SystemExit(f'Expected Coverage.py tracer {expected!r}, got {actual!r}')
'''
# The image for a package's own suites (OWN_SUITES in core_coverage.py). Coverage.py measures
# branches through sys.monitoring only from Python 3.14, which is much faster than the pure-Python
# tracer and does not lose its tracing when a test provokes a RecursionError.
# Python 3.14.9. The repository's cooldown for new versions is 7 days (.github/renovate.json) and
# its pin refresh cadence 14 (docs/development.md); this digest is older than both. A digest carries
# no date, so: Docker Hub's tag metadata (`tag_last_pushed`) dates this manifest list 2026-10-22, and
# the amd64 image's own `Created` field reads 2026-10-21, 41 days before it was chosen (2026-12-02).
# Python 3.14.10 (2026-11-24) also passes the cooldown; the older release was chosen on purpose.
# Renovate does not read this file, so nothing proposes a refresh of this pin: refresh it by hand.
PYTHON_OWN = 'docker.io/library/python:3.14.9-bookworm@sha256:7742c7daca5b166a5a81795531dee9701c032bc0ea00027740e5e9eabfed17c6'
SCANNER = 'docker.io/sonarsource/sonar-scanner-cli@sha256:6e6eca4d552695a98fb7dab84f0c1bd0885ebbfe272654d1552e24bd7f452d51'
PODMAN = '/usr/bin/podman'
MEASURE_USER = 1000
# The measurement user's passwd home: private and user-owned under the root-owned /home, like the
# runner's /home/runner. Code that keeps state under the account's home checks every ancestor.
MEASURE_HOME = '/home/measure'
# The private tmpfs that holds the write-protected copy of the tree the suites run from.
MEASURE_SOURCE = '/src'
# The measurement container's own private tmpfs, as sticky as the runner's /tmp.
CONTAINER_TMP = '/tmp'  # NOSONAR(S5443) — a fresh per-run tmpfs inside the network-less container
# One limit for each container. On a workstation the root suites take about 6 minutes (pure-Python
# tracer) and a package's own suites about 7.5 (sys.monitoring); the limit leaves a margin for a
# slower runner. The hosted jobs that call measure() allow both containers at their limits, a pull
# each at its limit and the steps around them (`timeout-minutes` of `validate` in sonar-analysis.yml,
# of `coverage` in ci-baselines.yml; tests/test_ci.py counts them).
MEASURE_TIMEOUT = 1200
PULL_TIMEOUT = 600
SCAN_ENTRY = r'''
IFS= read -r token
status=0
SONAR_TOKEN="$token" /opt/sonar-scanner/bin/sonar-scanner "$@" >/scan/scan.log 2>&1 || status=$?
unset token
unconfirmed_coverage() {
    if grep -qiE 'not authorized|401|403|authentication|token is invalid' /scan/scan.log; then exit 21; fi
    exit 22
}
if [ -f /inputs/generic-coverage.xml ]; then
    if ! grep -qF 'Sensor Cobertura Sensor for Python coverage' /scan/scan.log ||
       ! grep -qE "Parsing report '/inputs/coverage\.xml'[[:space:]]*$" /scan/scan.log ||
       ! grep -qF 'Sensor Generic Coverage Report' /scan/scan.log ||
       ! grep -qE 'Parsing /inputs/generic-coverage\.xml[[:space:]]*$' /scan/scan.log ||
       grep -qE 'Coverage data ignored for [1-9][0-9]* unknown file' /scan/scan.log; then
        unconfirmed_coverage
    fi
elif ! grep -q 'Parsing .*coverage\.xml' /scan/scan.log; then
    unconfirmed_coverage
fi
if [ "$status" = 0 ] && grep -qF 'QUALITY GATE STATUS: PASSED' /scan/scan.log; then
    gate=OK
elif [ "$status" != 0 ] && grep -qF 'QUALITY GATE STATUS: FAILED' /scan/scan.log; then
    gate=ERROR
else
    exit 23
fi
printf '%s\n' "$gate"
sed -n 's/^ceTaskId=//p' /scan/scanner/report-task.txt
'''


def podman_environment(root, runtime):
    for path in (root / 'home', root / 'graph', runtime / 'xdg', runtime / 'tmp', runtime / 'run'):
        path.mkdir(mode=0o700)
    conf = root / 'containers.conf'
    conf.write_text('[engine]\nlock_type="file"\ncgroup_manager="cgroupfs"\n', encoding='ascii')
    storage = root / 'storage.conf'
    storage.write_text(
        '[storage]\ndriver="vfs"\ngraphroot=' + json.dumps(str(root / 'graph'))
        + '\nrunroot=' + json.dumps(str(runtime / 'run')) + '\n', encoding='utf-8',
    )
    auth = root / 'auth.json'
    auth.write_text('{"auths":{}}\n', encoding='ascii')
    return {'PATH': '/usr/bin:/bin', 'HOME': str(root / 'home'), 'LANG': 'C',
            'XDG_CONFIG_HOME': str(root / 'home'), 'XDG_RUNTIME_DIR': str(runtime / 'xdg'),
            'TMPDIR': str(runtime / 'tmp'), 'CONTAINERS_CONF': str(conf),
            'CONTAINERS_STORAGE_CONF': str(storage), 'REGISTRY_AUTH_FILE': str(auth)}


PIN_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
MEASURE_STORE = 'measure-store'
MEASUREMENT_SCRATCH = 'measurement'
SCAN_STORE = 'scan-store'
PYTHON_COPY = 'python-copy'
PYTHON_COPY_OWN = 'python-copy-own'
TOOLING_OWN = 'tooling-own'
CHILD_STORES = {'own': 'measure-own-store', 'go': 'measure-go-store', 'js': 'measure-js-store'}
# Fixed timeout labels for the two Python measurement images, by image.
PYTHON_LABELS = {PYTHON: ('pull_py_root', 'run_py_root'), PYTHON_OWN: ('pull_py_own', 'run_py_own')}
STORE_LEAVES = (MEASURE_STORE, *CHILD_STORES.values(), SCAN_STORE, PYTHON_COPY, PYTHON_COPY_OWN, TOOLING_OWN)
# Each fixed store leaf names its role in the retirement labels. Any other leaf keeps the generic ones.
RETIRE_ROLES = {MEASURE_STORE: 'measure', CHILD_STORES['own']: 'own', CHILD_STORES['go']: 'go',
                CHILD_STORES['js']: 'js', SCAN_STORE: 'scan'}
# The most distinct images each fixed store can hold. Each fixed store pulls at most one image:
# measure-store holds PYTHON (also used by C), measure-own-store holds PYTHON_OWN, and the Go,
# JavaScript and scanner stores each hold one image. Any other leaf keeps the two-image bound.
RETIRE_IMAGES = {MEASURE_STORE: 1, CHILD_STORES['own']: 1, CHILD_STORES['go']: 1,
                 CHILD_STORES['js']: 1, SCAN_STORE: 1}
RETIRE_IMAGE_LIMIT = 2
RETIRE_INVENTORY_LIMIT = 4096
IMAGE_ID = re.compile(rb'(?:sha256:)?([0-9a-f]{64})')
EMPTY_STORE_TIMEOUT = 30


class Store:
    serial_pair = False

    def __init__(self, root, runtime):
        self.root = root
        self.runtime = runtime
        owner_directory(runtime, private=True)
        self.env = podman_environment(root, runtime)
        # Hold both directories open from now on. An open descriptor pins the inode, so the
        # cleanup check cannot be satisfied by a different directory that reused its number.
        self.pins = {}
        self.pin_failure = None
        self.retired = False
        try:
            for path in (root / 'graph', runtime):
                self.pins[path] = os.open(path, PIN_FLAGS)
        except BaseException:
            self.release()
            raise
        self.flags = [PODMAN, '--root', str(root / 'graph'), '--runroot', str(runtime / 'run'),
                      '--tmpdir', str(runtime / 'tmp'), '--storage-driver=vfs', '--events-backend=file']

    def pinned(self, path):
        """True only while `path` is still the very directory held open since the store was made."""
        try:
            info = path.lstat()
        except FileNotFoundError:
            return False
        return stat.S_ISDIR(info.st_mode) and os.path.samestat(os.fstat(self.pins[path]), info)

    def check_pins(self):
        if self.pin_failure:
            raise PublishError(self.pin_failure)
        for name, path in (('store', self.root / 'graph'), ('runtime', self.runtime)):
            try:
                stable = self.pinned(path)
            except OSError as error:
                self.pin_failure = f'Could not verify private Podman {name} identity'
                raise PublishError(self.pin_failure) from error
            if not stable:
                self.pin_failure = f'Private Podman {name} identity changed'
                raise PublishError(self.pin_failure)

    def release(self):
        # Detach first: a release interrupted midway, then called again, never closes a number twice.
        held, self.pins = list(self.pins.values()), {}
        for fd in held:
            with suppress(OSError):
                os.close(fd)

    def invoke(self, *args, timeout=DEFAULT_TIMEOUT, limit=DEFAULT_LIMIT, payload=None, label=UNKNOWN, origin=None,
               monitor=None):
        self.check_pins()
        command = [*self.flags, *args]
        kwargs = {'env': self.env, 'cwd': self.root, 'timeout': timeout, 'limit': limit,
                  'label': label, 'origin': origin}
        if monitor is not None:
            def check():
                self.check_pins()
                monitor()
            kwargs['monitor'] = check
        if payload is not None:
            kwargs['payload'] = payload
        return capture(command, **kwargs)

    def require(self, *args, timeout=DEFAULT_TIMEOUT, limit=DEFAULT_LIMIT, label=UNKNOWN, origin=None, monitor=None):
        kwargs = {'timeout': timeout, 'limit': limit, 'label': label, 'origin': origin}
        if monitor is not None:
            kwargs['monitor'] = monitor
        status, out, _ = self.invoke(*args, **kwargs)
        if status:
            raise PublishError(f'Private Podman {args[0]} failed (exit {status})')
        return out

    def verify(self):
        expected = f'{self.root}/graph|{self.runtime}/run|vfs|true'
        template = '{{.Store.GraphRoot}}|{{.Store.RunRoot}}|{{.Store.GraphDriverName}}|{{.Host.Security.Rootless}}'
        if self.require('info', '--format', template, label='store_info').decode().strip() != expected:
            raise PublishError('Podman did not select the expected private rootless store')

    def cleanup(self):
        try:
            # Even the label lookup is inside, so an interruption here still releases the pins.
            labels = retire_labels(self.root.name)
            # Each engine command rechecks the held paths through invoke.
            self.require('rm', '--force', '--all', timeout=45, label=labels['rm'])
            if self.require('ps', '--all', '--quiet', label=labels['ps']).strip():
                raise PublishError('A container remains in the private Podman store')
            # One bounded command per distinct image, instead of one for all of them. No retry: the
            # first failure stops retirement here, and the store stays unretired.
            inventory = self.require('images', '--quiet', '--no-trunc', limit=RETIRE_INVENTORY_LIMIT,
                                     label=labels['inventory'])
            limit = RETIRE_IMAGES.get(self.root.name, RETIRE_IMAGE_LIMIT)
            if self.serial_pair is True and self.root.name == MEASURE_STORE:
                limit = 2  # The original serial control pulls both Python images into this store.
            for image in image_inventory(inventory, limit):
                self.require('rmi', '--force', image, timeout=45, label=labels['rmi'])
            if self.require('images', '--quiet', label=labels['images']).strip():
                raise PublishError('An image remains in the private Podman store')
            self.require('unshare', '/usr/bin/rm', '-rf', '--', str(self.root / 'graph'), timeout=45,
                         label=labels['unshare'])
            shutil.rmtree(self.runtime)
            shutil.rmtree(self.root)
            for path in (self.runtime, self.root):
                try:
                    path.lstat()
                except FileNotFoundError:
                    continue
                raise PublishError('Private Podman path remains after store cleanup')
            self.retired = True
        finally:
            self.release()

    def remove_container(self):
        # Also removes a container whose client timed out or whose pipe was closed.
        self.require('rm', '--force', '--ignore', 'sonar-publisher', timeout=45, label='container_remove')
        if self.require('ps', '--all', '--quiet', label='container_remove').strip():
            raise PublishError('Podman did not confirm that the container was removed')

    def run(self, image, args, entry, *, limit, timeout, payload=None, user='0', label=UNKNOWN, monitor=None):
        result = None
        try:
            with preserve_failure(self.remove_container, 'Private container removal failed'):
                options = ['run', '--rm', '--pull=never', '--name=sonar-publisher', f'--user={user}',
                           '--pid=private', '--ipc=private', '--uts=private', '--cgroupns=private',
                           '--cap-drop=all', '--security-opt=no-new-privileges', '--log-driver=none',
                           '--no-healthcheck', '--image-volume=ignore', '--read-only', '--read-only-tmpfs=false',
                           '--ulimit=core=0:0', '--entrypoint=/bin/sh']
                if payload is not None:
                    options.append('--interactive')
                invoke_kwargs = {'limit': limit, 'timeout': timeout, 'payload': payload, 'label': label}
                if monitor is not None:
                    invoke_kwargs['monitor'] = monitor
                result = self.invoke(*options, *args, image, *entry, **invoke_kwargs)
        except Exception as cleanup_error:
            # Reached with a result only when the run returned and its removal then failed.
            status = result[0] if type(result) is tuple and len(result) == 3 else None
            if type(status) is int and status != 0:
                # The run's own failure comes first; the removal stays failed and unverified.
                failure = PublishError(f'Private container run failed (exit {status})')
                failure.add_note(f'Private container removal failed ({type(cleanup_error).__name__})')
                raise failure from None
            raise
        return result


def retire_labels(leaf):
    """The fixed retirement labels of a store leaf: role-specific for a known leaf, generic otherwise."""
    role = RETIRE_ROLES.get(leaf) if type(leaf) is str else None
    return {step: f'retire_{step}' if role is None else f'retire_{step}_{role}' for step in RETIRE_STEPS}


def image_inventory(output, limit):
    """The distinct full image IDs of one listing, in a fixed order, each exactly as Podman printed it.

    Every record is one full ID and a newline. Anything else, or more than limit distinct images, is
    refused before any image is removed.
    """
    records = output.split(b'\n')
    if records.pop() != b'':
        raise PublishError('Private Podman image inventory is malformed')
    images = {}
    for record in records:
        match = IMAGE_ID.fullmatch(record)
        if match is None:
            raise PublishError('Private Podman image inventory is malformed')
        images.setdefault(match.group(1), record.decode('ascii'))
    if len(images) > limit:
        raise PublishError('Private Podman store holds more images than expected')
    return [images[digest] for digest in sorted(images)]


@contextmanager
def preserve_failure(cleanup, note):
    """Retire an owned resource while retaining any primary failure or interruption."""
    try:
        yield
    except BaseException as primary:
        # Only the secondary failure is suppressed. Preserve the original traceback and cause.
        with suppress(BaseException):
            try:
                cleanup()
            except BaseException as secondary:
                primary.add_note(f'{note} ({type(secondary).__name__})')
                raise
        raise
    else:
        cleanup()


@contextmanager
def private_store(root, *, generic_measurement=False):
    root.mkdir(mode=0o700)
    runtime = store = None
    try:
        session = Path(f'/run/user/{os.getuid()}')
        owner_directory(session, private=True)
        # pasta must open its namespace under the host session runtime directory.
        runtime = Path(tempfile.mkdtemp(prefix='oc-sonar-runtime-', dir=session))
        store = Store(root, runtime)
        if generic_measurement:
            measurement_mounts(store)
        store.verify()
    except BaseException as failure:
        # No containers or images have been created. Never ask an unverified engine to clean up.
        if store is not None:
            store.release()
            if isinstance(store.pin_failure, str):
                raise
        for directory in (runtime, root):
            if directory is None:
                continue
            try:
                shutil.rmtree(directory)
            except OSError as error:
                note = f'Could not remove private publisher directory {str(directory)!r} ({error})'
                failure.add_note(note)
                with suppress(OSError):
                    print(note, file=sys.stderr)
        raise
    with preserve_failure(store.cleanup, f'Private Podman store cleanup failed at {root}'):
        yield store


@contextmanager
def generic_child_store(root, role):
    """Open one fixed token-free child and configure it after empty-inventory checks."""
    with private_store(root / CHILD_STORES[role]) as store:
        start = time.monotonic()
        deadline = start + EMPTY_STORE_TIMEOUT
        for command in (('images', '--quiet'), ('ps', '--all', '--quiet')):
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise PublishError('Generic Podman store inventory timed out')
            if store.require(*command, timeout=remaining, label='store_inventory', origin=(start, deadline)).strip():
                raise PublishError('Generic Podman store is not empty')
        if time.monotonic() >= deadline:
            raise PublishError('Generic Podman store inventory timed out')
        store.check_pins()
        try:
            measurement_mounts(store)
        except OSError as error:
            raise PublishError('Could not configure private generic measurement mounts') from error
        yield store


def retained_store(root):
    """Keep the scratch whenever a role or source copy survives or cannot be checked."""
    for name in STORE_LEAVES:
        try:
            (root / name).lstat()
        except FileNotFoundError:
            continue
        except OSError:
            return True
        return True
    return False


def measurement_mounts(store):
    """Disable implicit rootless secret mounts in a fresh generic measurement store."""
    config_roots = (Path(store.env['HOME']) / '.config', Path(store.env['XDG_CONFIG_HOME']))
    for config in dict.fromkeys(config_roots):
        config.mkdir(mode=0o700, exist_ok=True)
        owner_directory(config, private=True)
        directory = config / 'containers'
        directory.mkdir(mode=0o700)
        owner_directory(directory, private=True)
        parent = os.open(directory, PIN_FLAGS)
        try:
            descriptor = os.open('mounts.conf', os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
                                 0o600, dir_fd=parent)
            os.close(descriptor)
        finally:
            os.close(parent)


def mounts(source, inputs, scratch, tmpdir=None):
    return ['-v', f'{source}:/work:ro,Z', '-v', f'{inputs}:/inputs:ro,Z', '-w', '/work',
            f'--env=HOME={scratch}/home', f'--env=TMPDIR={tmpdir or scratch}']


def root_wheel():
    """The pinned Coverage.py wheel for the root container: (url, sha256, expected_tracer)."""
    if os.uname().machine == 'x86_64':
        return WHEEL_ROOT_X86_64, WHEEL_ROOT_X86_64_HASH, 'CTracer'
    return coverage_wheel.WHEEL, coverage_wheel.WHEEL_HASH, None


def prepare_tooling(tooling, *, own_tooling=None):
    tooling.mkdir(mode=0o700)
    wheel_data = cloud.download(coverage_wheel.WHEEL, 300_000, mode='wheel', label='wheel')
    root_url, _, _ = root_wheel()
    root_wheel_data = (
        None if root_url == coverage_wheel.WHEEL
        else cloud.download(root_url, 300_000, mode='wheel', label='wheel')
    )
    measurement_inputs(tooling, coverage_wheel, wheel_data, root_wheel_data=root_wheel_data)
    if own_tooling is not None:
        own_tooling.mkdir(mode=0o700)
        measurement_inputs(own_tooling, coverage_wheel, wheel_data)


def remove_own_tooling(own_tooling):
    """Remove private own-tooling directory after verifying owner control and confirming absence."""
    try:
        own_tooling.lstat()
    except FileNotFoundError:
        return
    owner_directory(own_tooling, private=True)
    shutil.rmtree(own_tooling)
    try:
        own_tooling.lstat()
    except FileNotFoundError:
        return
    raise PublishError('Private own tooling directory remains after cleanup')


def _suite_jobs(source, wheel):
    try:
        return wheel.suite_jobs(source)
    except (OSError, ValueError) as error:
        raise PublishError(f'Could not list package suites: {error}') from error


def measure_checkout(source, tooling, store_path, measured, *, assets=None, trusted_settings=None,
                     scanner_inputs=(), allow_git_worktree=False, trial='serial'):
    """Measure and canonicalize one checkout using the common token-free harness."""
    if coverage.GENERIC_COHORTS:
        owners = coverage.generic_paths()
        if owners & (measured[0] | measured[1]):
            raise PublishError('Generic coverage overlaps Python coverage')
        return measure_with_native(source, tooling, store_path.parent, measured, owners, assets, trusted_settings,
                                   scanner_inputs, allow_git_worktree, trial=trial)
    has_own = any(job[1] == '.' for job in _suite_jobs(source, coverage_wheel))
    prepare_tooling(tooling)
    with private_store(store_path) as store:
        if has_own and store_path.name == MEASURE_STORE:
            with generic_child_store(store_path.parent, 'own') as own_store:
                raw = measure(store, source, tooling, coverage_wheel, own_store=own_store)
        else:
            raw = measure(store, source, tooling, coverage_wheel)
        return coverage.canonical_report(raw, source, measured, coverage_wheel.CORES)


def _trial_reporter(source, tooling, measured, own_tooling, trial, started):
    def python_report(parent, mount_source, *, own_store=None, own_mount_source=None):
        print_timing('job', 'setup', started)
        if own_store is not None:
            raw = measure(parent, source, tooling, coverage_wheel, mount_source=mount_source,
                          own_store=own_store, own_mount_source=own_mount_source, own_tooling=own_tooling)
        else:
            options = {'trial': trial} if trial in ('core', 'dashboard') else {}
            raw = measure(parent, source, tooling, coverage_wheel, mount_source=mount_source, **options)
        required, empty = measured
        branched = coverage_wheel.CORES
        if trial in ('core', 'dashboard'):
            role = 'root' if trial == 'core' else 'own'
            required = {path for path in required if coverage_wheel.reported_by(role, path)}
            empty = {path for path in empty if coverage_wheel.reported_by(role, path)}
            if trial == 'dashboard':
                branched = ()
        return coverage.canonical_report(raw, source, (required, empty), branched)

    return python_report


def measure_with_native(source, tooling, scratch, measured, owners, assets, settings, scanner_inputs,
                        allow_git_worktree, *, trial='serial'):
    from sonar_r5_python_copy import python_copy_slot
    from sonar_r5_roles import collect_roles, coverage_scope

    started = time.monotonic_ns()
    asset_snapshot = coverage.bound_generic_assets(assets, coverage.generic_asset_digests())
    home = Path(pwd.getpwuid(os.getuid()).pw_dir)

    with coverage_scope(source, settings, owners) as held:
        has_own = trial == 'shared' and any(job[1] == '.' for job in _suite_jobs(source, coverage_wheel))
        own_tooling = scratch / TOOLING_OWN if has_own else None

        python_report = _trial_reporter(source, tooling, measured, own_tooling, trial, started)
        prepare_tooling(tooling, own_tooling=own_tooling)
        handed_off = False

        def prelaunch_cleanup():
            if own_tooling is not None and not handed_off:
                remove_own_tooling(own_tooling)

        with preserve_failure(prelaunch_cleanup, f'Private own tooling retained at {scratch}'):
            slot = python_copy_slot(held, scratch, scanner_inputs=scanner_inputs,
                                    sandbox_home=home / 'opencode-sandbox', allow_git_worktree=allow_git_worktree)
            own_slot = (
                python_copy_slot(held, scratch, scanner_inputs=scanner_inputs,
                                 sandbox_home=home / 'opencode-sandbox', allow_git_worktree=allow_git_worktree,
                                 envelope=PYTHON_COPY_OWN)
                if has_own else None
            )
            handed_off = True
            if trial == 'dashboard':
                from sonar_r5_roles import measure_python_and_c
                report, _ = measure_python_and_c(held, scratch, python_report, asset_snapshot, slot,
                                                  dashboard_only=True)
                held.recheck()
                return report
            return collect_roles(held, scratch, python_report, asset_snapshot, slot,
                                 own_copy_slot=own_slot, own_tooling=own_tooling)


class _SiblingAborted(Exception):
    """Internal signal raised from a worker monitor when the sibling fails or aborts."""

    def __init__(self, role):
        super().__init__(f'Aborted sibling {role}')
        self.role = role


def _python_options(mount_source, tooling, *, extra=()):
    return ['--network=none', '--cpus=2', '--pids-limit=256', '--memory=2g',
            f'--userns=keep-id:uid={MEASURE_USER},gid={MEASURE_USER}',
            f'--passwd-entry=measure:*:$UID:$GID:measure:{MEASURE_HOME}:/bin/sh',
            f'--tmpfs={MEASURE_HOME}:rw,nosuid,nodev,noexec,size=128m,mode=0700,U',
            f'--tmpfs={MEASURE_SOURCE}:rw,exec,nosuid,nodev,size=256m,mode=0700,U',
            '--tmpfs=/measure:rw,exec,nosuid,nodev,size=512m,mode=1777',
            f'--tmpfs={CONTAINER_TMP}:rw,nosuid,nodev,size=256m,mode=1777',
            '--tmpfs=/dev/shm:rw,nosuid,nodev,noexec,size=64m,mode=1777',
            '--env=COVERAGE_RCFILE=/inputs/coverage.ini', '--env=COVERAGE_FILE=/measure/.coverage',
            *mounts(mount_source, tooling, '/measure', CONTAINER_TMP), *extra]


def _require_disjoint_mounts(store, own_store, root_mount, own_mount, root_tooling, own_tooling):
    if store is own_store:
        raise PublishError('Concurrent Python measurement requires distinct Podman stores')
    resolved = []
    for path in (root_mount, own_mount, root_tooling, own_tooling):
        try:
            resolved.append(Path(path).resolve(strict=True))
        except OSError as error:
            raise PublishError('Concurrent Python measurement mounts must exist') from error
    for index, first in enumerate(resolved):
        for second in resolved[index + 1:]:
            if first.is_relative_to(second) or second.is_relative_to(first):
                raise PublishError('Concurrent Python measurement mounts must be disjoint')


_TIMING_LOCK = threading.Lock()


def print_timing(role, phase, started):
    elapsed = time.monotonic_ns() - started
    with _TIMING_LOCK:
        print(f'Coverage timing role={role} phase={phase} start_ns={started} elapsed_ns={elapsed}', flush=True)


def _run_python_group(group_store, image, group_options, group_jobs, test_script, *, role, monitor=None):
    pull_label, run_label = PYTHON_LABELS[image]
    pull_kwargs = {'timeout': PULL_TIMEOUT, 'label': pull_label}
    run_kwargs = {'limit': REPORT_LIMIT, 'timeout': MEASURE_TIMEOUT,
                  'user': f'{MEASURE_USER}:{MEASURE_USER}', 'label': run_label}
    if monitor is not None:
        pull_kwargs['monitor'] = monitor
        run_kwargs['monitor'] = monitor
    started = time.monotonic_ns()
    try:
        group_store.require('pull', '--quiet', image, **pull_kwargs)
    finally:
        print_timing(role, 'pull', started)
    entry = ['-ec', test_script, 'measure', *(argument for job in group_jobs for argument in job)]
    started = time.monotonic_ns()
    try:
        status, out, _ = group_store.run(image, group_options, entry, **run_kwargs)
    finally:
        print_timing(role, 'run', started)
    if status:
        raise PublishError(f'Coverage measurement failed in {role} (container exit {status})')
    return out


def _raise_concurrent_failure(errors):
    real = [(role, err) for role, err in errors if not isinstance(err, _SiblingAborted)]
    aborted = [(role, err) for role, err in errors if isinstance(err, _SiblingAborted)]
    if not real:
        primary = PublishError('Coverage measurement aborted')
        others = aborted
    else:
        _, primary = real[0]
        others = [*real[1:], *aborted]
    for role, secondary in others:
        if not isinstance(secondary, _SiblingAborted):
            primary.add_note(f'[{role}] {type(secondary).__name__}: {secondary}')
            notice = timeout_notice(secondary)
            if notice is not None:
                primary.add_note(f'[{role}] {notice}')
        for note in getattr(secondary, '__notes__', ()):
            primary.add_note(f'[{role}] {note}')
    raise primary


def _run_python_concurrent(tasks, test_script):
    abort = threading.Event()

    def run_worker(role, group_store, image, group_options, group_jobs):
        def check():
            if abort.is_set():
                raise _SiblingAborted(role)

        try:
            return _run_python_group(
                group_store, image, group_options, group_jobs, test_script, role=role, monitor=check,
            )
        except BaseException as error:
            if not isinstance(error, _SiblingAborted):
                abort.set()
            raise

    with ThreadPoolExecutor(max_workers=2) as pool:
        futures = {role: pool.submit(run_worker, role, *rest) for role, *rest in tasks}
        try:
            wait_futures(futures.values())
        except BaseException:
            abort.set()
            raise
    errors = [(role, err) for role in ('python_root', 'python_own')
              if (err := futures[role].exception()) is not None]
    if errors:
        _raise_concurrent_failure(errors)
    return futures['python_root'].result(), futures['python_own'].result()


def measure(store, source, tooling, wheel, *, mount_source=None, own_store=None, own_mount_source=None,
            own_tooling=None, trial='serial'):
    """The report of the measurement: one container for the root suites, one more for a package's own.

    The root suites run on PYTHON and the own suites, when the tree has any, on PYTHON_OWN with
    the settings of their package. When separate own store, source copy and tooling directories
    are provided, both containers run concurrently with exclusive :ro,Z mounts and fail-fast
    sibling cancellation. Reports are always merged in fixed [root, own] positional order.
    """
    test_script = r'''
{
    mkdir /measure/home /src/work
    tar -C /work --exclude=./.git -cf /measure/tree.tar .
    tar -C /src/work -xf /measure/tree.tar
    rm /measure/tree.tar
    chmod -R a-w /src/work
    cd /src/work
    python -Im venv /measure/venv
    /measure/venv/bin/python -Im pip --isolated --disable-pip-version-check install \
        --no-index --no-deps --no-cache-dir --require-hashes -r "${COVERAGE_REQUIREMENTS:-/inputs/requirements.txt}"
    if [ -n "${OC_COVERAGE_EXPECT_TRACER:-}" ]; then
        /measure/venv/bin/python -IB /inputs/check_tracer.py
    fi
    while [ "$#" -gt 0 ]; do
        if [ "$2" = . ]; then chmod -R u+w .; fi
        /measure/venv/bin/python -IB /inputs/measure.py run --append -m unittest discover \
            -s "$1" -t "$2" --pattern="$3"
        shift 3
    done
    kill -KILL -1 2>/dev/null || :
    /measure/venv/bin/python -IB /inputs/measure.py xml -o /measure/coverage.xml
} >/measure/measurement.log 2>&1
printf 'OC-COVERAGE-XML\n'
cat /measure/coverage.xml
'''
    if (own_mount_source is None) != (own_tooling is None) or (own_mount_source is not None and own_store is None):
        raise PublishError('Concurrent Python measurement requires distinct store, source and tooling')
    # The suites run as an unprivileged user, as on the hosted runner: the host user maps to
    # MEASURE_USER, which owns nothing outside these private tmpfs mounts. The tree and the
    # inputs stay read-only, and there is no network. Temporary files go to the sticky /tmp, as
    # on the runner: code that checks its directories trusts a world-writable parent only there.
    # The suites run from a write-protected copy of the tree that the user owns, in a private tmpfs
    # (/src, mode 0700, U) directly under the root-owned /. Code that pins its own checkout refuses a
    # tree with a group- or world-writable ancestor unless a private ancestor of the user's comes
    # first, so the copy cannot sit under the sticky, world-writable /measure. The read-only mount
    # itself is not used: code that pins its own checkout refuses it. The passwd home is a private
    # tmpfs the user owns (U), as the runner's is, rather than the read-only tree that keep-id would
    # otherwise name. Nothing runs from the home, so it is noexec.
    jobs = _suite_jobs(source, wheel)
    root_jobs = [job for job in jobs if job[1] != '.']
    own_jobs = [job for job in jobs if job[1] == '.']
    root_mount = source if mount_source is None else mount_source
    root_url, _, root_tracer = root_wheel()
    root_extra = ()
    if root_url != coverage_wheel.WHEEL:
        root_extra = (
            '--env=COVERAGE_REQUIREMENTS=/inputs/requirements-root.txt',
            f'--env=OC_COVERAGE_EXPECT_TRACER={root_tracer}',
        )
    root_options = _python_options(root_mount, tooling, extra=root_extra)
    own_extra = ('--env=COVERAGE_RCFILE=/inputs/own.ini',)
    if trial == 'dashboard':
        own_options = _python_options(root_mount, tooling, extra=own_extra)
        raw = _run_python_group(store, PYTHON_OWN, own_options, own_jobs, test_script, role='python_own')
        return merge_reports([raw], [lambda name: wheel.reported_by('own', name)])
    if trial == 'core':
        own_jobs = []
    if own_jobs and own_store is not None and own_mount_source is not None:
        _require_disjoint_mounts(store, own_store, root_mount, own_mount_source, tooling, own_tooling)
        own_options = _python_options(own_mount_source, own_tooling, extra=own_extra)
        root_out, own_out = _run_python_concurrent((
            ('python_root', store, PYTHON, root_options, root_jobs),
            ('python_own', own_store, PYTHON_OWN, own_options, own_jobs),
        ), test_script)
        return merge_reports([root_out, own_out], [lambda name: wheel.reported_by('root', name),
                                                   lambda name: wheel.reported_by('own', name)])
    outputs = [_run_python_group(store, PYTHON, root_options, root_jobs, test_script, role='python_root')]
    accepts = [lambda name: wheel.reported_by('root', name)]
    if own_jobs:
        own_options = _python_options(root_mount, tooling, extra=own_extra)
        target_store = store if own_store is None else own_store
        store.serial_pair = target_store is store
        outputs.append(_run_python_group(target_store, PYTHON_OWN, own_options, own_jobs, test_script,
                                         role='python_own'))
        accepts.append(lambda name: wheel.reported_by('own', name))
    return merge_reports(outputs, accepts)


def scanner(store, source, inputs, properties, token):
    entry = ['-ec', 'mkdir /scan/home /scan/scanner-home\n' + SCAN_ENTRY,
             'scan', *('-D' + item for item in properties)]
    options = ['--network=pasta:--no-map-gw', '--cpus=4', '--pids-limit=200', '--memory=4g',
               '--tmpfs=/scan:rw,exec,nosuid,nodev,size=2g,mode=0700',
               '--env=JAVA_TOOL_OPTIONS=-XX:ActiveProcessorCount=4 -Djava.io.tmpdir=/scan',
               '--env=SONAR_USER_HOME=/scan/scanner-home', *mounts(source, inputs, '/scan')]
    status, output, _ = store.run(SCANNER, options, entry, limit=8192, timeout=480, payload=token + b'\n')
    if status:
        messages = {21: 'Sonar authentication or permission failed',
                    22: 'Scanner did not confirm parsing the coverage report',
                    23: 'Scanner did not confirm its task quality gate'}
        raise PublishError(messages.get(status, f'Scanner container failed (exit {status})'))
    return output.decode('ascii').splitlines()


def scanner_properties(revision, service, *, generic=False):
    args = [f'sonar.host.url={service.SONAR}', f'sonar.organization={service.ORGANIZATION}',
            f'sonar.projectKey={service.PROJECT}', 'project.settings=/inputs/sonar-project.properties',
            f'sonar.scm.revision={revision.head}', 'sonar.scm.provider=git',
            'sonar.python.coverage.reportPaths=/inputs/coverage.xml',
            'sonar.working.directory=/scan/scanner', 'sonar.qualitygate.wait=true',
            'sonar.qualitygate.timeout=120', 'sonar.scanner.skipJreProvisioning=true']
    if revision.number is not None:
        args += [f'sonar.pullrequest.key={revision.number}', f'sonar.pullrequest.branch={revision.branch}',
                 'sonar.pullrequest.base=main']
    if generic:
        args.append(f'sonar.coverageReportPaths=/inputs/{coverage.GENERIC_REPORT}')
    return args


def coverage_identity(key, revision, config):
    """Bind both publishers to the same tools and settings, keeping their revision keys distinct."""
    _, root_hash, _ = root_wheel()
    result = {key: revision, 'scanner': SCANNER, 'python': PYTHON, 'python_own': PYTHON_OWN,
              'wheel': coverage_wheel.WHEEL_HASH, 'wheel_root': root_hash,
              'properties': sha256(config).hexdigest(), 'cores': sorted(coverage_wheel.INCLUDE)}
    if coverage.GENERIC_COHORTS:
        result['generic'] = [{'paths': sorted(cohort.paths), 'pins': list(cohort.pins),
                              'assets': dict(cohort.assets)} for cohort in coverage.GENERIC_COHORTS]
    return result


def scanner_inputs(directory, expected_hashes):
    """Attest exact staged scanner inputs without reading any report syntax."""
    try:
        handle = os.open(directory, PIN_FLAGS)
        try:
            first = os.fstat(handle)
            if not os.path.samestat(first, owner_directory(directory, private=True)):
                raise PublishError('The scanner input directory changed')
            if set(os.listdir(handle)) != expected_hashes.keys():
                raise PublishError('The scanner has unexpected or missing input files')
            files = {name: scanner_input(handle, name, digest) for name, digest in expected_hashes.items()}
            if (input_stamp(first) != input_stamp(os.fstat(handle))
                    or input_stamp(first) != input_stamp(directory.lstat())
                    or set(os.listdir(handle)) != expected_hashes.keys()):
                raise PublishError('The scanner input directory changed')
        finally:
            os.close(handle)
    except OSError as error:
        raise PublishError('Could not verify the scanner inputs') from error
    return {'directory': input_stamp(first), 'files': files}


def scanner_input(parent, name, digest):
    limit = 65_536 if name == 'sonar-project.properties' else REPORT_LIMIT
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
    with os.fdopen(os.open(name, flags, dir_fd=parent), 'rb') as stream:
        first = os.fstat(stream.fileno())
        if (not stat.S_ISREG(first.st_mode) or first.st_uid != os.getuid() or first.st_mode & 0o022
                or first.st_nlink != 1 or not 0 < first.st_size <= limit):
            raise PublishError('The scanner input is not a bounded single-link regular file')
        data = stream.read(limit + 1)
        if (len(data) != first.st_size or sha256(data).hexdigest() != digest
                or input_stamp(first) != input_stamp(os.fstat(stream.fileno()))
                or input_stamp(first) != input_stamp(os.stat(name, dir_fd=parent, follow_symlinks=False))):
            raise PublishError('A staged scanner input changed or does not match its digest')
    return input_stamp(first)


def input_stamp(info):
    return [info.st_dev, info.st_ino, info.st_mode, info.st_size, info.st_nlink, info.st_mtime_ns, info.st_ctime_ns]


def measurement_inputs(tooling, wheel_module, wheel_data, root_wheel_data=None):
    if sha256(wheel_data).hexdigest() != wheel_module.WHEEL_HASH:
        raise PublishError('Coverage.py wheel checksum mismatch')
    name = Path(wheel_module.WHEEL).name
    (tooling / name).write_bytes(wheel_data)
    (tooling / 'requirements.txt').write_text(
        f'/inputs/{name} --hash=sha256:{wheel_module.WHEEL_HASH}\n', encoding='ascii',
    )
    if root_wheel_data is not None:
        if sha256(root_wheel_data).hexdigest() != WHEEL_ROOT_X86_64_HASH:
            raise PublishError('Coverage.py root wheel checksum mismatch')
        root_name = Path(WHEEL_ROOT_X86_64).name
        (tooling / root_name).write_bytes(root_wheel_data)
        (tooling / 'requirements-root.txt').write_text(
            f'/inputs/{root_name} --hash=sha256:{WHEEL_ROOT_X86_64_HASH}\n', encoding='ascii',
        )
        (tooling / 'check_tracer.py').write_text(ROOT_TRACER_CHECK, encoding='ascii')
    (tooling / 'measure.py').write_text(wheel_module.COVERAGE_ENTRY, encoding='ascii')
    (tooling / 'coverage.ini').write_text(wheel_module.coverage_config('root'), encoding='ascii')
    (tooling / 'own.ini').write_text(wheel_module.coverage_config('own'), encoding='ascii')
