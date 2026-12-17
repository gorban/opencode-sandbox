"""Private rootless Podman environments for measuring and publishing coverage."""

from contextlib import contextmanager, suppress
from hashlib import sha256
import json
import os
from pathlib import Path
import posixpath
import pwd
import shutil
import stat
import sys
import tempfile
import time

import core_coverage as coverage_wheel
import sonar_cloud as cloud
import sonar_coverage as coverage
from sonar_coverage import REPORT_LIMIT, merge_reports
from sonar_exec import PublishError, capture
from sonar_state import owner_directory


# Debian, like the hosted runner the CI suites target: coreutils in /usr/bin, git and a C compiler.
PYTHON = 'docker.io/library/python:3.12-bookworm@sha256:5f0cc9bc924d72614831d2b1575de5d7c4114609a0d42ca60dfc2f0abca10dd6'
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
ROOT_SERIAL_JOBS = (('tests', 'tests', 'test_google_text_relay.py'),)
ROOT_BOOTSTRAP = r'''
trap 'exit 130' INT
trap 'exit 143' TERM
{
    mkdir /measure/home /src/work
    tar -C /work --exclude=./.git -cf /measure/tree.tar .
    tar -C /src/work -xf /measure/tree.tar
    rm /measure/tree.tar
    chmod -R a-w /src/work
    cd /src/work
    python -Im venv /measure/venv
    /measure/venv/bin/python -Im pip --isolated --disable-pip-version-check install \
        --no-index --no-deps --no-cache-dir --require-hashes -r /inputs/requirements.txt
} >/measure/measurement.log 2>&1
cd /src/work
exec /measure/venv/bin/python -IB /inputs/root-controller.py controller "$@"
'''
ROOT_CONTROLLER = r'''
"""Trusted root-role scheduler. Only the private container's PID 1 may run it."""
from collections import Counter
from contextlib import closing
import configparser
from fnmatch import fnmatchcase
import os
from pathlib import Path
import shutil
import signal
import stat
import subprocess
import sys
import time
import warnings

SERIAL_JOBS = (('tests', 'tests', 'test_google_text_relay.py'),)
POLL = 0.02
GRACE = 1.0
BARRIER_TIMEOUT = 5.0


def manifest(arguments):
    if not arguments or len(arguments) % 3:
        raise ValueError('Invalid root manifest framing')
    jobs = [tuple(arguments[i:i + 3]) for i in range(0, len(arguments), 3)]
    for start, top, name in jobs:
        if (start != 'tests' or top != 'tests' or not name or name in ('.', '..')
                or '/' in name or '\\' in name or '\x00' in name):
            raise ValueError('Invalid root discovery triple')
    if len(set(jobs)) != len(jobs):
        raise ValueError('Duplicate root discovery triple')
    return jobs


def schedule(jobs):
    require_directory(Path('tests'))
    parallel, serial, sizes = [], [], {}
    for index, job in enumerate(jobs):
        info = (Path('tests') / job[2]).lstat()
        if not stat.S_ISREG(info.st_mode):
            raise ValueError('Root discovery file is not regular')
        sizes[job] = info.st_size
        (serial if job in SERIAL_JOBS else parallel).append((index, job))
    buckets = [[] for _ in range(min(4, len(parallel)))]
    loads = [0] * len(buckets)
    for position, (_, job) in enumerate(sorted(parallel, key=lambda item: (-sizes[item[1]], item[0]))):
        worker = (position if position < len(buckets) else
                  min(range(len(buckets)), key=lambda index: (loads[index], index)))
        buckets[worker].append(job)
        loads[worker] += sizes[job]
    serial = [job for _, job in serial]
    if Counter(job for bucket in buckets for job in bucket) + Counter(serial) != Counter(jobs):
        raise ValueError('Root schedule changed the manifest')
    return buckets, serial


def parse_process(text):
    _command, separator, remainder = text.rpartition(')')
    if not separator:
        raise ValueError('Missing process command delimiter')
    fields = remainder.split()
    state, parent = fields[0], int(fields[1])
    if not (len(state) == 1 and state.isascii() and state.isalpha()) or parent < 0:
        raise ValueError('Invalid process state or parent')
    return state, parent


def processes():
    """Return PID -> (state, parent), conservatively retaining unreadable entries."""
    found = {}
    for entry in Path('/proc').iterdir():
        if not entry.name.isascii() or not entry.name.isdecimal():
            continue
        pid = int(entry.name)
        if pid == 1:
            continue
        try:
            state, parent = parse_process((entry / 'stat').read_text())
        except FileNotFoundError:
            continue
        except (OSError, ValueError, IndexError):
            state, parent = '?', None
        found[pid] = (state, parent)
    return found


class CleanupState:
    def __init__(self):
        self.lost = set()
        self.failed = False


class Controller:
    def __init__(self):
        self.cancelled = False
        self.started = []
        self.collected = set()
        self.launched = []
        self.successful = []

    def require_pid1(self):
        if os.getpid() != 1:
            raise RuntimeError('Root controller requires private PID 1')

    def latch(self, _signum, _frame):
        self.cancelled = True

    def check(self):
        if self.cancelled:
            raise RuntimeError('Root measurement cancelled')

    def reap_orphans(self, state=None):
        self.require_pid1()
        # Never steal a Popen status: CPython treats ECHILD as successful exit.
        lost = set() if state is None else state.lost
        unreaped = {child.pid for child in self.started if child not in self.collected and child not in lost}
        for pid, (process_state, parent) in processes().items():
            if process_state == 'Z' and parent == 1 and pid not in unreaped:
                try:
                    os.waitpid(pid, os.WNOHANG)
                except ChildProcessError:
                    pass
                except BaseException:
                    if state is None:
                        raise
                    state.failed = True

    def collect(self, child):
        if child in self.collected:
            return child.returncode
        # Popen.poll treats ECHILD as exit zero. Require this supervisor to own
        # the actual status instead, and leave Popen no status to reap later.
        try:
            pid, status = os.waitpid(child.pid, os.WNOHANG)
        except ChildProcessError as error:
            raise RuntimeError('Root worker exit status was lost') from error
        if pid == 0:
            return None
        if pid != child.pid:
            raise RuntimeError('Unexpected root worker exit status')
        child.returncode = os.waitstatus_to_exitcode(status)
        self.collected.add(child)
        return child.returncode

    def launch(self, job, name, home, temporary):
        self.require_pid1()
        self.check()
        env = dict(os.environ, HOME=str(home), TMPDIR=str(temporary),
                   COVERAGE_FILE=str(Path('/measure/cov') / name))
        command = [sys.executable, '-IB', '/inputs/measure.py', 'run', '--append',
                   '-m', 'unittest', 'discover', '-s', job[0], '-t', job[1], '--pattern=' + job[2]]
        child = subprocess.Popen(command, env=env, stdin=subprocess.DEVNULL,
                                 stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                 start_new_session=True)
        self.started.append(child)
        self.launched.append(job)
        return child

    def run_queues(self, queues):
        active = {}
        pending = {name: list(jobs) for name, jobs, _, _ in queues}
        locations = {name: (home, temporary) for name, _, home, temporary in queues}
        while any(pending.values()) or active:
            self.check()
            for name in pending:
                if name not in active and pending[name]:
                    job = pending[name].pop(0)
                    active[name] = (self.launch(job, name, *locations[name]), job)
            for name, (child, job) in list(active.items()):
                status = self.collect(child)
                if status is not None:
                    del active[name]
                    if status:
                        raise RuntimeError('Root discovery worker failed')
                    self.successful.append(job)
            self.reap_orphans()
            if active:
                time.sleep(POLL)
        self.check()

    def cleanup_signal(self, signum, state):
        self.require_pid1()
        for child in self.started:
            if child in self.collected:
                continue
            try:
                os.killpg(child.pid, signum)
            except ProcessLookupError:
                pass
            except BaseException:
                state.failed = True

    def cleanup_collect(self, state):
        self.require_pid1()
        for child in self.started:
            if child in self.collected or child in state.lost:
                continue
            try:
                self.collect(child)
            except BaseException:
                state.lost.add(child)
                state.failed = True
        try:
            self.reap_orphans(state)
        except BaseException:
            state.failed = True

    def cleanup_wait(self, deadline, state, *, timeout_error=True):
        while True:
            self.cleanup_collect(state)
            if all(child in self.collected or child in state.lost for child in self.started):
                return
            if time.monotonic() >= deadline:
                state.failed |= timeout_error
                return
            time.sleep(POLL)

    def sweep(self, state=None):
        self.require_pid1()
        try:
            os.kill(-1, signal.SIGKILL)
        except ProcessLookupError:
            pass
        except BaseException:
            if state is None:
                raise
            state.failed = True

    def quiescent(self, state=None):
        try:
            self.reap_orphans(state)
            return not any(process_state != 'Z' for process_state, _ in processes().values())
        except BaseException:
            if state is None:
                raise
            state.failed = True
            return False

    def barrier(self, *, abort=False, state=None):
        self.require_pid1()
        if not abort and len(self.collected) != len(self.started):
            raise RuntimeError('Cannot sweep before collecting every worker status')
        state = (CleanupState() if state is None else state) if abort else None
        if not abort:
            self.check()
        self.sweep(state)
        deadline = time.monotonic() + BARRIER_TIMEOUT
        while True:
            if abort:
                self.cleanup_collect(state)
            else:
                self.check()
            if self.quiescent(state):
                return
            if time.monotonic() >= deadline:
                if abort:
                    state.failed = True
                    return
                raise RuntimeError('Root descendants did not become quiescent')
            time.sleep(POLL)

    def abort(self):
        self.require_pid1()
        state = CleanupState()
        for signum, duration in ((signal.SIGTERM, GRACE), (signal.SIGKILL, BARRIER_TIMEOUT)):
            try:
                self.cleanup_signal(signum, state)
            except BaseException:
                state.failed = True
            try:
                self.cleanup_wait(time.monotonic() + duration, state, timeout_error=signum == signal.SIGKILL)
            except BaseException:
                state.failed = True
        try:
            self.barrier(abort=True, state=state)
        except BaseException:
            state.failed = True
        if state.failed:
            raise RuntimeError('Root abort cleanup retained an error')

    def finish_success(self):
        self.require_pid1()
        cancellation = {signal.SIGINT, signal.SIGTERM}
        signal.pthread_sigmask(signal.SIG_BLOCK, cancellation)
        pending = signal.sigpending()
        # This intentional no-op mask drains CPython's deferred Python handlers.
        signal.pthread_sigmask(signal.SIG_BLOCK, set())
        if pending & cancellation:
            self.cancelled = True
        self.check()
        return 0

    def paths(self, buckets, serial):
        data = Path('/measure/cov')
        data.mkdir(mode=0o700)
        queues = []
        for index, jobs in enumerate(buckets):
            name = 'w-' + str(index)
            home, temporary = Path('/measure/home') / name, Path('/tmp') / name
            home.mkdir(mode=0o700)
            temporary.mkdir(mode=0o700)
            queues.append((name, jobs, home, temporary))
        serial_queue = []
        if serial:
            home = Path('/measure/home/serial')
            home.mkdir(mode=0o700)
            serial_queue = [('serial', serial, home, Path('/tmp'))]
        return queues, serial_queue

    def run(self, jobs):
        self.require_pid1()
        self.check()
        buckets, serial = schedule(jobs)
        queues, serial_queue = self.paths(buckets, serial)
        self.run_queues(queues)
        self.barrier()
        for _, _, home, temporary in queues:
            self.check()
            shutil.rmtree(home)
            shutil.rmtree(temporary)
            if home.exists() or temporary.exists():
                raise RuntimeError('Root worker paths remain')
        self.check()
        self.run_queues(serial_queue)
        self.barrier()
        if Counter(self.launched) != Counter(jobs) or Counter(self.successful) != Counter(jobs):
            raise RuntimeError('Root job completion differs from manifest')
        merge_data([name for name, _, _, _ in queues + serial_queue], self.check)
        self.check()
        emit_report(self.check)
        self.check()


def fatal_warning(*_args, **_kwargs):
    raise RuntimeError('Coverage.py warned during strict root merge')


def require_directory(path):
    if not stat.S_ISDIR(path.lstat().st_mode):
        raise ValueError('Root measurement directory is not a real directory')


def absent(path):
    try:
        path.lstat()
    except FileNotFoundError:
        return
    raise ValueError('Unexpected root measurement output entry')


def data_inventory(names):
    if not names or len(set(names)) != len(names):
        raise ValueError('Empty or duplicate root coverage input names')
    for name in names:
        if (not isinstance(name, str) or not name or name in ('.', '..')
                or '/' in name or '\\' in name or '\x00' in name):
            raise ValueError('Invalid root coverage input name')
    for name in ('.coverage', 'coverage.xml', '.coverage-journal', '.coverage-wal', '.coverage-shm'):
        absent(Path('/measure') / name)
    directory = Path('/measure/cov')
    require_directory(directory)
    if set(item.name for item in directory.iterdir()) != set(names):
        raise ValueError('Unexpected root coverage input inventory')
    for name in names:
        info = (directory / name).lstat()
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_size == 0:
            raise ValueError('Invalid root coverage input file')


def checked_arcs(arcs):
    if not isinstance(arcs, (list, tuple, set, frozenset)):
        raise ValueError('Invalid root coverage arcs')
    result = set()
    for arc in arcs:
        if (not isinstance(arc, (list, tuple)) or len(arc) != 2
                or any(type(endpoint) is not int for endpoint in arc)):
            raise ValueError('Invalid root coverage arc pair')
        result.add(tuple(arc))
    return result


def checked_contexts(data):
    contexts = data.measured_contexts()
    if (not isinstance(contexts, (list, tuple, set, frozenset)) or not contexts
            or any(not isinstance(context, str) for context in contexts)):
        raise ValueError('Invalid root coverage contexts')
    return set(contexts)


def checked_lines(lines):
    if (not isinstance(lines, (list, tuple, set, frozenset))
            or any(type(line) is not int for line in lines)):
        raise ValueError('Invalid root coverage lines')
    return lines


def check_line_contexts(value, contexts):
    if not isinstance(value, dict):
        raise ValueError('Invalid root coverage line contexts')
    for line, names in value.items():
        if (type(line) is not int or not isinstance(names, (list, tuple, set, frozenset))
                or any(not isinstance(name, str) or name not in contexts for name in names)):
            raise ValueError('Invalid root coverage line context entry')


def file_contributions(data, path, contexts, check):
    data.set_query_contexts(None)
    unrestricted = checked_arcs(data.arcs(path))
    lines = checked_lines(data.lines(path))
    check_line_contexts(data.contexts_by_lineno(path), contexts)
    contributions = {}
    try:
        for context in sorted(contexts):
            check()
            data.set_query_context(context)
            arcs = checked_arcs(data.arcs(path))
            checked_lines(data.lines(path))
            if arcs:
                contributions[path, context] = arcs
    finally:
        data.set_query_contexts(None)
    union = set().union(*contributions.values())
    if unrestricted != union:
        raise ValueError('Root coverage arcs differ from observable contexts')
    return unrestricted, contributions, bool(lines or unrestricted)


def data_contributions(data, check, include, omit):
    files = data.measured_files()
    if (not data.has_arcs() or not isinstance(files, (list, tuple, set, frozenset))
            or not files or any(not isinstance(path, str) for path in files)):
        raise ValueError('Empty or incompatible root coverage input')
    contexts = checked_contexts(data)
    contributions, unrestricted, nonempty = {}, {}, False
    for path in sorted(files):
        check()
        if (not any(fnmatchcase(path, pattern) for pattern in include)
                or any(fnmatchcase(path, pattern) for pattern in omit)):
            raise ValueError('Root coverage input names an unowned file')
        arcs, mapped, present = file_contributions(data, path, contexts, check)
        unrestricted[path] = arcs
        contributions.update(mapped)
        nonempty |= present
    if not nonempty:
        raise ValueError('Root coverage input has no measurement')
    return set(files), contributions, unrestricted


def consume_input(coverage, name, merged, check, include, omit):
    check()
    with closing(coverage.CoverageData(basename=str(Path('/measure/cov') / name), warn=fatal_warning)) as incoming:
        incoming.read()
        files, contributions, _unrestricted = data_contributions(incoming, check, include, omit)
        check()
        merged.update(incoming)
        return files, contributions


def ingest_data(coverage, names, check, include, omit):
    # Every expected contribution comes from an input snapshot, never merged output.
    expected_files, expected_contributions, consumed = set(), {}, 0
    with closing(coverage.CoverageData(basename='/measure/.coverage', warn=fatal_warning)) as merged:
        for name in names:
            files, contributions = consume_input(coverage, name, merged, check, include, omit)
            expected_files.update(files)
            for key, arcs in contributions.items():
                expected_contributions.setdefault(key, set()).update(arcs)
            consumed += 1
            check()
        files, contributions, unrestricted = data_contributions(merged, check, include, omit)
        expected_unrestricted = {path: set() for path in expected_files}
        for (path, _context), arcs in expected_contributions.items():
            expected_unrestricted[path].update(arcs)
        if (consumed != len(names) or files != expected_files or contributions != expected_contributions
                or unrestricted != expected_unrestricted):
            raise ValueError('Root coverage merge changed observable contributions')
        check()
        merged.write()
        check()


def merge_data(names, check):
    check()
    import coverage
    if not Path(coverage.__file__).resolve().is_relative_to(Path(sys.prefix).resolve()):
        raise RuntimeError('Coverage.py must load from the private virtual environment')
    data_inventory(names)
    config = configparser.ConfigParser()
    if config.read(os.environ['COVERAGE_RCFILE']) != [os.environ['COVERAGE_RCFILE']]:
        raise ValueError('Missing root coverage configuration')
    include = config['run']['include'].split()
    omit = config['run']['omit'].split()
    with warnings.catch_warnings():
        warnings.simplefilter('error')
        ingest_data(coverage, names, check, include, omit)
    check()
    reporter = coverage.Coverage(data_file='/measure/.coverage', config_file=os.environ['COVERAGE_RCFILE'])
    with closing(reporter.get_data()):
        reporter.load()
        check()
        reporter.xml_report(outfile='/measure/coverage.xml')
        check()
    check()


def emit_report(check):
    with Path('/measure/coverage.xml').open('rb') as report:
        check()
        sys.stdout.buffer.write(b'OC-COVERAGE-XML\n')
        while chunk := report.read(65536):
            check()
            sys.stdout.buffer.write(chunk)
        check()
        sys.stdout.buffer.flush()
    check()


def main(argv=None):
    arguments = sys.argv[1:] if argv is None else argv
    controller = Controller()
    # Refuse before touching paths or invoking abort: neither a host process nor an
    # incorrectly addressed namespace controller may perform a descendant sweep.
    if os.getpid() != 1 or not arguments or arguments[0] != 'controller':
        return 1
    try:
        controller.require_pid1()
        signal.signal(signal.SIGINT, controller.latch)
        signal.signal(signal.SIGTERM, controller.latch)
        signal.signal(signal.SIGCHLD, signal.SIG_DFL)
        jobs = manifest(arguments[1:])
        controller.run(jobs)
        return controller.finish_success()
    except BaseException:
        # Cleanup is latch-only even under repeated signals; it never emits a frame.
        if os.getpid() == 1:
            try:
                controller.abort()
            except BaseException:
                pass
        try:
            with Path('/measure/measurement.log').open('a') as log:
                log.write('Root coverage controller failed\n')
        except OSError:
            pass
        return 1


if __name__ == '__main__':
    raise SystemExit(main())
'''


def root_manifest(jobs):
    """Validate the closed root discovery argv before starting any measurement container."""
    checked = []
    for job in jobs:
        if (not isinstance(job, (tuple, list)) or len(job) != 3
                or any(not isinstance(value, str) for value in job)):
            raise PublishError('Invalid root discovery triple')
        start, top, name = job
        if (start != 'tests' or top != 'tests' or not name or name in ('.', '..')
                or '/' in name or '\\' in name or '\x00' in name):
            raise PublishError('Invalid root discovery triple')
        checked.append(tuple(job))
    if not checked or len(set(checked)) != len(checked):
        raise PublishError('Empty or duplicate root discovery manifest')
    return checked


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


def verified_host_dbus_address():
    """Verify the host user D-Bus Unix socket without symlink traversal; fail closed (no cgroupfs fallback)."""
    uid = os.geteuid()
    session = Path(f'/run/user/{uid}')
    owner_directory(session, private=True)
    bus = session / 'bus'
    try:
        info = os.lstat(bus)
    except OSError as error:
        raise PublishError(f'Host user D-Bus socket unavailable for systemd cgroups: {bus}') from error
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISSOCK(info.st_mode) or info.st_uid != uid:
        raise PublishError('Host user D-Bus path is not an owner-owned Unix socket')
    return f'unix:path={bus}'


def _host_mount_exposes_dbus_path(source):
    """Return True if a host bind-mount source is /run/user or any ancestor that exposes it."""
    if not source:
        return False
    norm = posixpath.normpath(source)
    if norm.startswith('//'):
        norm = '/' + norm.lstrip('/')
    return (
        norm in ('/', '/run', '/run/user', '/var', '/var/run', '/var/run/user')
        or norm.startswith('/run/user/')
        or norm.startswith('/var/run/user/')
    )


def verify_no_container_dbus(args):
    """Reject any D-Bus env forwarding, host/file env inheritance, or host D-Bus/ancestor socket mount."""
    args_tuple = tuple(str(item) for item in args)
    for index, token in enumerate(args_tuple):
        lower = token.lower()
        if 'dbus' in lower or '/run/user' in lower or '/var/run/user' in lower:
            raise PublishError('Container options must never expose host D-Bus environment or socket')
        if (
            lower == '--env-host'
            or lower.startswith('--env-host=')
            or lower == '--env-file'
            or lower.startswith('--env-file=')
            or lower == '--env-file-host'
            or lower.startswith('--env-file-host=')
        ):
            raise PublishError('Container options must never forward host environment or external env files')
        if token in ('-e', '-v') or lower in ('--env', '--volume', '--mount'):
            if index + 1 >= len(args_tuple):
                raise PublishError('Container option missing required value')
            val = args_tuple[index + 1]
            val_lower = val.lower()
            if 'dbus' in val_lower or '/run/user' in val_lower or '/var/run/user' in val_lower:
                raise PublishError('Container options must never expose host D-Bus environment or socket')
            if token == '-v' or lower == '--volume':
                if _host_mount_exposes_dbus_path(val.split(':', 1)[0]):
                    raise PublishError('Container volume mount must never expose /run or host D-Bus ancestor')
            elif lower == '--mount':
                for part in val.split(','):
                    key, sep, mval = part.partition('=')
                    if sep and key.strip().lower() in ('source', 'src') and _host_mount_exposes_dbus_path(mval.strip()):
                        raise PublishError('Container mount source must never expose /run or host D-Bus ancestor')
        elif lower.startswith('--volume='):
            if _host_mount_exposes_dbus_path(token.split('=', 1)[1].split(':', 1)[0]):
                raise PublishError('Container volume mount must never expose /run or host D-Bus ancestor')
        elif token.startswith('-v') and len(token) > 2:
            raw_v = token[3:] if token.startswith('-v=') else token[2:]
            if _host_mount_exposes_dbus_path(raw_v.split(':', 1)[0]):
                raise PublishError('Container volume mount must never expose /run or host D-Bus ancestor')
        elif lower.startswith('--mount='):
            for part in token.split('=', 1)[1].split(','):
                key, sep, mval = part.partition('=')
                if sep and key.strip().lower() in ('source', 'src') and _host_mount_exposes_dbus_path(mval.strip()):
                    raise PublishError('Container mount source must never expose /run or host D-Bus ancestor')


def podman_environment(root, runtime):
    dbus_address = verified_host_dbus_address()
    for path in (root / 'home', root / 'graph', runtime / 'xdg', runtime / 'tmp', runtime / 'run'):
        path.mkdir(mode=0o700)
    conf = root / 'containers.conf'
    conf.write_text('[engine]\nlock_type="file"\ncgroup_manager="systemd"\n', encoding='ascii')
    storage = root / 'storage.conf'
    storage.write_text(
        '[storage]\ndriver="vfs"\ngraphroot=' + json.dumps(str(root / 'graph'))
        + '\nrunroot=' + json.dumps(str(runtime / 'run')) + '\n', encoding='utf-8',
    )
    auth = root / 'auth.json'
    auth.write_text('{"auths":{}}\n', encoding='ascii')
    return {'PATH': '/usr/bin:/bin', 'HOME': str(root / 'home'), 'LANG': 'C',
            'XDG_CONFIG_HOME': str(root / 'home'), 'XDG_RUNTIME_DIR': str(runtime / 'xdg'),
            'DBUS_SESSION_BUS_ADDRESS': dbus_address,
            'TMPDIR': str(runtime / 'tmp'), 'CONTAINERS_CONF': str(conf),
            'CONTAINERS_STORAGE_CONF': str(storage), 'REGISTRY_AUTH_FILE': str(auth)}


PIN_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
MEASURE_STORE = 'measure-store'
MEASUREMENT_SCRATCH = 'measurement'
SCAN_STORE = 'scan-store'
PYTHON_COPY = 'python-copy'
CHILD_STORES = {'go': 'measure-go-store', 'js': 'measure-js-store'}
STORE_LEAVES = (MEASURE_STORE, *CHILD_STORES.values(), SCAN_STORE, PYTHON_COPY)
EMPTY_STORE_TIMEOUT = 30


class Store:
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

    def invoke(self, *args, **limits):
        self.check_pins()
        return capture([*self.flags, *args], env=self.env, cwd=self.root, **limits)

    def require(self, *args, **limits):
        status, out, _ = self.invoke(*args, **limits)
        if status:
            raise PublishError(f'Private Podman {args[0]} failed (exit {status})')
        return out

    def verify(self):
        expected = f'{self.root}/graph|{self.runtime}/run|vfs|true|systemd|v2'
        template = (
            '{{.Store.GraphRoot}}|{{.Store.RunRoot}}|{{.Store.GraphDriverName}}|'
            '{{.Host.Security.Rootless}}|{{.Host.CgroupManager}}|{{.Host.CgroupsVersion}}|'
            '{{join .Host.CgroupControllers ","}}'
        )
        raw = self.require('info', '--format', template).decode('ascii').strip()
        parts = raw.split('|')
        if len(parts) != 7 or '|'.join(parts[:6]) != expected:
            raise PublishError('Podman did not select the expected private rootless systemd v2 store')
        controllers = {item.strip() for item in parts[6].split(',') if item.strip()}
        if not {'cpu', 'memory', 'pids'}.issubset(controllers):
            raise PublishError('Podman systemd store does not expose required cpu/memory/pids controllers')

    def cleanup(self):
        try:
            # Each engine command rechecks the held paths through invoke.
            self.require('rm', '--force', '--all', timeout=45)
            if self.require('ps', '--all', '--quiet').strip():
                raise PublishError('A container remains in the private Podman store')
            self.require('rmi', '--force', '--all', timeout=45)
            if self.require('images', '--quiet').strip():
                raise PublishError('An image remains in the private Podman store')
            self.require('unshare', '/usr/bin/rm', '-rf', '--', str(self.root / 'graph'), timeout=45)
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
        self.require('rm', '--force', '--ignore', 'sonar-publisher', timeout=45)
        if self.require('ps', '--all', '--quiet').strip():
            raise PublishError('Podman did not confirm that the container was removed')

    def run(self, image, args, entry, *, limit, timeout, payload=None, user='0'):
        verify_no_container_dbus(args)
        with preserve_failure(self.remove_container, 'Private container removal failed'):
            options = ['run', '--rm', '--pull=never', '--name=sonar-publisher', f'--user={user}',
                       '--pid=private', '--ipc=private', '--uts=private', '--cgroupns=private',
                       '--cap-drop=all', '--security-opt=no-new-privileges', '--log-driver=none',
                       '--no-healthcheck', '--image-volume=ignore', '--read-only', '--read-only-tmpfs=false',
                       '--ulimit=core=0:0', '--entrypoint=/bin/sh']
            if payload is not None:
                options.append('--interactive')
            return self.invoke(*options, *args, image, *entry, limit=limit, timeout=timeout, payload=payload)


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
        deadline = time.monotonic() + EMPTY_STORE_TIMEOUT
        for command in (('images', '--quiet'), ('ps', '--all', '--quiet')):
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise PublishError('Generic Podman store inventory timed out')
            if store.require(*command, timeout=remaining).strip():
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


def prepare_tooling(tooling):
    tooling.mkdir(mode=0o700)
    wheel_data = cloud.download(coverage_wheel.WHEEL, 300_000, mode='wheel')
    measurement_inputs(tooling, coverage_wheel, wheel_data)


def measure_checkout(source, tooling, store_path, measured, *, assets=None, trusted_settings=None,
                     scanner_inputs=(), allow_git_worktree=False):
    """Measure and canonicalize one checkout using the common token-free harness."""
    if coverage.GENERIC_COHORTS:
        owners = coverage.generic_paths()
        if owners & (measured[0] | measured[1]):
            raise PublishError('Generic coverage overlaps Python coverage')
        return measure_with_native(source, tooling, store_path.parent, measured, owners, assets, trusted_settings,
                                   scanner_inputs, allow_git_worktree)
    prepare_tooling(tooling)
    with private_store(store_path) as store:
        raw = measure(store, source, tooling, coverage_wheel)
        return coverage.canonical_report(raw, source, measured, coverage_wheel.CORES)


def measure_with_native(source, tooling, scratch, measured, owners, assets, settings, scanner_inputs, allow_git_worktree):
    from sonar_r5_python_copy import python_copy_slot
    from sonar_r5_roles import collect_roles, coverage_scope

    asset_snapshot = coverage.bound_generic_assets(assets, coverage.generic_asset_digests())
    home = Path(pwd.getpwuid(os.getuid()).pw_dir)

    def python_report(parent, mount_source):
        raw = measure(parent, source, tooling, coverage_wheel, mount_source=mount_source)
        return coverage.canonical_report(raw, source, measured, coverage_wheel.CORES)

    with coverage_scope(source, settings, owners) as held:
        prepare_tooling(tooling)
        slot = python_copy_slot(held, scratch, scanner_inputs=scanner_inputs,
                                sandbox_home=home / 'opencode-sandbox', allow_git_worktree=allow_git_worktree)
        return collect_roles(held, scratch, python_report, asset_snapshot, slot)


def measure(store, source, tooling, wheel, *, mount_source=None):
    """The report of the measurement: one container for the root suites, one more for a package's own.

    The root suites run on PYTHON and the own suites, when the tree has any, on PYTHON_OWN with
    the settings of their package. The reports are merged, so the callers judge one report.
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
        --no-index --no-deps --no-cache-dir --require-hashes -r /inputs/requirements.txt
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
    options = ['--network=none', '--cpus=2', '--pids-limit=256', '--memory=2g',
               f'--userns=keep-id:uid={MEASURE_USER},gid={MEASURE_USER}',
               f'--passwd-entry=measure:*:$UID:$GID:measure:{MEASURE_HOME}:/bin/sh',
               f'--tmpfs={MEASURE_HOME}:rw,nosuid,nodev,noexec,size=128m,mode=0700,U',
               f'--tmpfs={MEASURE_SOURCE}:rw,exec,nosuid,nodev,size=256m,mode=0700,U',
               '--tmpfs=/measure:rw,exec,nosuid,nodev,size=512m,mode=1777',
               f'--tmpfs={CONTAINER_TMP}:rw,nosuid,nodev,size=256m,mode=1777',
               '--tmpfs=/dev/shm:rw,nosuid,nodev,noexec,size=64m,mode=1777',
               '--env=COVERAGE_RCFILE=/inputs/coverage.ini', '--env=COVERAGE_FILE=/measure/.coverage',
               *mounts(source if mount_source is None else mount_source, tooling, '/measure', CONTAINER_TMP)]
    try:
        jobs = wheel.suite_jobs(source)
    except (OSError, ValueError) as error:
        raise PublishError(f'Could not list package suites: {error}') from error
    root_jobs = root_manifest([job for job in jobs if job[1] != '.'])
    root_resources = {'--cpus=2': '--cpus=4', '--pids-limit=256': '--pids-limit=512', '--memory=2g': '--memory=4g'}
    root_options = [root_resources.get(option, option) for option in options]
    groups = [(PYTHON, root_options, root_jobs, ROOT_BOOTSTRAP)]
    if any(job[1] == '.' for job in jobs):
        groups.append((PYTHON_OWN, [*options, '--env=COVERAGE_RCFILE=/inputs/own.ini'],
                       [job for job in jobs if job[1] == '.'], test_script))
    outputs = []
    for image, group_options, group_jobs, script in groups:
        store.require('pull', '--quiet', image, timeout=PULL_TIMEOUT)
        entry = ['-ec', script, 'measure', *(argument for job in group_jobs for argument in job)]
        status, out, _ = store.run(image, group_options, entry, limit=REPORT_LIMIT, timeout=MEASURE_TIMEOUT,
                                   user=f'{MEASURE_USER}:{MEASURE_USER}')
        if status:
            raise PublishError(f'Coverage measurement failed (container exit {status})')
        outputs.append(out)
    accepts = [lambda name: wheel.reported_by('root', name)]
    if len(outputs) > 1:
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
    result = {key: revision, 'scanner': SCANNER, 'python': PYTHON, 'python_own': PYTHON_OWN,
              'wheel': coverage_wheel.WHEEL_HASH, 'properties': sha256(config).hexdigest(),
              'cores': sorted(coverage_wheel.INCLUDE)}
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


def measurement_inputs(tooling, wheel_module, wheel_data):
    if sha256(wheel_data).hexdigest() != wheel_module.WHEEL_HASH:
        raise PublishError('Coverage.py wheel checksum mismatch')
    name = Path(wheel_module.WHEEL).name
    (tooling / name).write_bytes(wheel_data)
    (tooling / 'requirements.txt').write_text(
        f'/inputs/{name} --hash=sha256:{wheel_module.WHEEL_HASH}\n', encoding='ascii',
    )
    (tooling / 'measure.py').write_text(wheel_module.COVERAGE_ENTRY, encoding='ascii')
    (tooling / 'root-controller.py').write_text(ROOT_CONTROLLER, encoding='ascii')
    (tooling / 'coverage.ini').write_text(wheel_module.coverage_config('root'), encoding='ascii')
    (tooling / 'own.ini').write_text(wheel_module.coverage_config('own'), encoding='ascii')
