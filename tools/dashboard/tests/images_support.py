"""A host runner for the real-Podman probes of the image tooling (OC_DASHBOARD_PODMAN=1 only).

box.HostRunner allows the build flags images.py writes and nothing else. The probe host builds through box.host_command with the build
configuration, so every call is still judged by box.podman_guard (own tags only, --pull=never, one --network=none, one --file the guard reads, a
context below a scratch directory or <persistent>/build), and adds raw_podman for the containers of the config probe (create, commit and rm by
exact ID).

Every argv here is built by box.host_command, whose default is box.use_wrapper(): through distrobox-host-exec inside a distrobox,
directly on a host that has none. Nothing in this file (and no probe) names the wrapper or decides for it.

The argv of each container the probes start is built by the functions below, so that the real probes and the stubbed test that
runs every one of them through the guard (test_images_run1fix) use the same words.
"""

import contextlib
import copy
import dis
import inspect
import os
import re
from pathlib import Path
from unittest import mock

from tools.dashboard import box, images


# What the probes' host calls must be built from (RF2-P3-1, RF3-P3-1), asked at every call of the probe host because no reading of the source can find
# every way to pin it: box.py's own `use_wrapper` (the function object, its code, no wrapper around it), the host's root as a distrobox shows it, and the
# machine's answer. A test class that pins any of them (a setUp, a setUpClass, a helper, a decorator, a name put together at run time, the environment
# variable or the marker files `use_wrapper` reads) brings run 1's failure back: a wrapped argv on a host that has no wrapper.
def disassembly(function):
    """The function's bytecode as text. Two functions with the same text have the same code; an in-place change of a function's code, or a wrapper
    (`functools.wraps` copies the name, the module and `__wrapped__`, not the code), reads differently. (The code object itself is not touched here: the
    scan of test_podman_safety bans `__code__`.)"""
    return dis.Bytecode(function).dis()


REAL_USE_WRAPPER = box.use_wrapper
REAL_USE_WRAPPER_TEXT = disassembly(box.use_wrapper)
REAL_HOST_ROOT = '/run/host'
if getattr(REAL_USE_WRAPPER, '__module__', None) != box.__name__ or getattr(REAL_USE_WRAPPER, '__qualname__', None) != 'use_wrapper' \
        or hasattr(REAL_USE_WRAPPER, '__wrapped__') or not inspect.getsourcefile(REAL_USE_WRAPPER) \
        or os.path.realpath(inspect.getsourcefile(REAL_USE_WRAPPER)) != os.path.realpath(box.__file__):
    raise ImportError('images_support was imported while box.use_wrapper was patched or wrapped: it cannot tell what box.py\'s own function is')
# The machine's actual answer when this process started (before any test ran): True inside a distrobox, False on a host without one.
STARTED_INSIDE = bool(REAL_USE_WRAPPER())
_DECLARED = []


@contextlib.contextmanager
def declared_machine(inside):
    """For the tests that simulate a machine (`machine()` of test_images_run1fix): inside this block the probe host expects the answer `inside`.
    Nothing else declares one; a real class that changes the answer on its own is refused."""
    _DECLARED.append(bool(inside))
    try:
        yield
    finally:
        _DECLARED.pop()


class ProbeHostPatched(RuntimeError):
    """A probe host call was made while box.use_wrapper, box.HOST_ROOT or the machine's answer was not what this process started with: the argv would be built for another machine."""


def check_unpatched():
    function = box.use_wrapper
    if function is not REAL_USE_WRAPPER or hasattr(function, '__wrapped__') or disassembly(function) != REAL_USE_WRAPPER_TEXT:
        raise ProbeHostPatched('box.use_wrapper is not box.py\'s own function (a test pinned it): the host argv would not be the one this machine needs')
    if box.HOST_ROOT != REAL_HOST_ROOT:
        raise ProbeHostPatched(f'box.HOST_ROOT is {box.HOST_ROOT!r}, not {REAL_HOST_ROOT!r} (a test pinned it): the mounts.conf check would read another root')
    expected = _DECLARED[-1] if _DECLARED else STARTED_INSIDE
    if bool(function()) != expected:
        raise ProbeHostPatched(f'box.use_wrapper() says {bool(function())} but this machine is {expected} (the process started with {STARTED_INSIDE}; a test changed '
                               'CONTAINER_ID or the container marker files that use_wrapper reads): the host argv would not be the one this machine needs')


# No networked step runs until the egress relay lands (docs/prds/prd_l1.md). The one network a build has is `--network=none` (images.build_argv writes it), which
# the guard judges like any other: the stubbed tests of the iidfile, the tags, the flags and the argv's shape go through it. The refusal of every other network is
# box.py's, tested in test_images_nonet and test_no_network.
REAL_PROBES_SKIPPED = ('no networked step runs until the egress relay lands (docs/prds/prd_l1.md): the real image build needs a network, which the '
                       'guard refuses for now; the probes come back with the relay')


class ProbeLeftovers(AssertionError):
    """A probe could not remove what it created: the names are in the message, so the operator can remove them by exact ID."""


CONTAINER_LINE = re.compile(r'[0-9a-f]{64}')


class ProbeHost(box.HostRunner):
    """The host of the real probes. Besides the calls of box.HostRunner it keeps the exact ID of every container it creates until it has removed it
    (`create_container`, `remove_container`) and removes images newest first (`cleanup`): nothing a probe makes may outlive it (run 2 left an exited
    tamper container, which kept the probe image from being removed, and 45 intermediate images of the build)."""

    def __init__(self):
        self.containers = []

    def podman(self, args, *, timeout, stdin=None, cwd=None):
        check_unpatched()
        if args and args[0] == 'build':
            # (the words are images.build_argv's, `--layers=false` among them: no intermediate image is committed)
            status, out, err = box.run_command(box.host_command([box.PODMAN, *args], conf='build'), timeout=timeout, stdin=stdin,
                                               cwd=cwd)
            return box.HostResult(status, out, err)
        return super().podman(args, timeout=timeout, stdin=stdin, cwd=cwd)

    def create_container(self, args, *, timeout=120):
        """`podman create ...`: the container's full ID, kept until `remove_container`. A create that did not print an ID has made nothing the guard
        recorded, so there is nothing to remove."""
        result = self.raw_podman(args, timeout=timeout)
        identifier = (result.stdout.decode('ascii', 'replace').strip().splitlines() or [''])[-1].strip()
        if result.status != 0 or not CONTAINER_LINE.fullmatch(identifier):
            raise AssertionError(f'podman create failed (status {result.status}): {result.stderr[-500:]!r}')
        self.containers.append(identifier)
        return identifier

    def remove_container(self, identifier):
        """`podman rm --force ID` (the exact ID, an exited or a created container: nothing else is named). True when it is gone."""
        result = self.raw_podman(['rm', '--force', identifier], timeout=120)
        if result.status == 0 and identifier in self.containers:
            self.containers.remove(identifier)
        return result.status == 0

    def cleanup(self, image_ids=()):
        """Remove every container this host created and has not removed, then the images (newest first: a committed image holds its parent), each by
        exact ID with a plain `rmi` (never forced). Everything is tried; what could not be removed is named in a ProbeLeftovers."""
        left = []
        for identifier in list(self.containers):
            try:
                if not self.remove_container(identifier):
                    left.append(f'container {identifier}')
            except Exception as exc:                  # a refusal of the guard (or a patched host) on one item must not stop the others
                left.append(f'container {identifier} ({exc.__class__.__name__}: {exc})')
        for identifier in reversed([i for i in image_ids if i]):
            try:
                if self.podman(['rmi', identifier], timeout=300).status != 0:
                    left.append(f'image {identifier}')
            except Exception as exc:
                left.append(f'image {identifier} ({exc.__class__.__name__}: {exc})')
        if left:
            raise ProbeLeftovers("the probe left behind, to be removed by exact ID one by one: " + ', '.join(left))

    def raw_podman(self, args, *, timeout):
        """Any podman command the guard allows (containers for the tamper and libatomic probes): host_command, so the guard."""
        check_unpatched()
        status, out, err = box.run_command(box.host_command([box.PODMAN, *args]), timeout=timeout)
        return box.HostResult(status, out, err)

    def canary_listener(self, code, words, *, timeout):
        check_unpatched()
        return super().canary_listener(code, words, timeout=timeout)

    def tree_hash(self, mode, mount, *extra, timeout):
        check_unpatched()
        return super().tree_hash(mode, mount, *extra, timeout=timeout)


# The words of the containers the real probes start (the guard judges each; every one carries exactly one `--network=none`).
def write_containerfile(path):
    """The Containerfile a build names, written before the build: the guard reads the file `--file` names (it must exist, a regular file) and refuses a
    `RUN --network` or `--security` in it. These are the verified bytes of images.py's own userspace Containerfile, which is what a real build writes."""
    path = Path(path)
    path.write_bytes(images.read_containerfile('userspace'))
    return path


TAMPERED_FILE = '/etc/ld.so.preload'


def tamper_containerfile(image_id):
    """The tamper without a writable box: a derived image, `FROM` the verified local image ID, whose one `RUN` creates the file (an empty one: that is what
    `ld.so.preload` needs to change what every program loads). Built with no network and no pull, so the one thing it needs is the image that is already there."""
    return f'FROM {image_id}\nRUN : > {TAMPERED_FILE}\n'


def write_tamper_containerfile(path, image_id):
    path = Path(path)
    path.write_text(tamper_containerfile(image_id))
    return path


def verification_refuses(host, record, tampered, entries, tag, created, verify=None):
    """The probe's check that `images.verify` refuses the tampered image: a record in a scratch directory that names it (with the verified tree and listing),
    and the probe's scratch tag `tag` moved onto it. The tag must be exactly a probe tag (`box.PROBE_TAG`) and is refused before anything is tagged otherwise: the
    guard lets a production tag be a target for any image this process built, and this probe must not depend on a patch of `tag_for` to stay off it. The
    verified image gets the tag back; if that fails, the scratch directory is still removed and the tampered image is still removed by its exact ID (the
    tag first: the image has two names then), and the failure is raised. Returns the refusal's text."""
    if not box.PROBE_TAG.fullmatch(str(tag)):
        raise AssertionError(f'refusing to move the tag {tag!r}: it is not the probe\'s own scratch tag (a probe tag of box.PROBE_TAG), so it could be a production tag')
    state = Path(box.make_scratch_dir('oc-box-scratch-'))
    state.chmod(0o700)
    try:
        try:
            images.write_record(state, 'userspace', dict(record, id=tampered), entries)
            images.host_ok(host.podman(['tag', tampered, tag], timeout=60), 'podman tag of the tampered image')
            try:
                (verify or images.verify)('userspace', host=host, directory=state)
            except images.CheckError as exc:
                return str(exc)
            raise AssertionError('images.verify accepted the tampered image')
        finally:
            try:
                images.host_ok(host.podman(['tag', record['id'], tag], timeout=60), 'podman tag back onto the verified image')
            except BaseException:
                for target in (tag, tampered):                      # the tag names the tampered image: untag it, then remove the image, by exact name and ID
                    try:
                        host.podman(['rmi', target], timeout=60)
                    except BaseException:
                        pass
                if tampered in created:
                    created.remove(tampered)
                raise
    finally:
        box.remove_scratch_tree(str(state))


def tamper_build(tag, containerfile, context, iidfile):
    """`podman build` of the derived image: the flags of images.build_argv without its label and build args (nothing in it needs the lock), `--network=none`
    and `--pull=never`; the guard reads the Containerfile it names and the ID comes back through `--iidfile`."""
    return ['build', '--pull=never', '--no-cache', '--layers=false', '--network=none', '--no-hosts', '--http-proxy=false', '--iidfile', str(iidfile),
            '--tag', tag, '--file', str(containerfile), str(context)]


def config_create(name, image):
    return ['create', '--name', name, '--network=none', '--pull=never', '--cap-drop=all', image]


CONFIG_COMMIT_CHANGES = ('--change', 'ENTRYPOINT ["/bin/sh"]', '--change', 'ENV LD_PRELOAD=/x')


def config_commit(name):
    return ['commit', *CONFIG_COMMIT_CHANGES, name]


def libatomic_flags(node_copy):
    return ['run', '--rm', '--network=none', '--pull=never', '--cap-drop=all', '--security-opt', 'no-new-privileges',
            '--read-only', '--env', 'PATH=/opt/node/bin:/usr/bin:/bin', '-v', f'{node_copy}:/opt/node:ro,z']


def variant_build(variant, containerfile, context):
    """The libatomic probe's build: images.build_argv itself (the flags, the label, every build arg) with the package set left unlocked. The
    probe starts no listener, so no canary words: the Containerfile's canary then skips (its defaults), as the variant is not a verified build."""
    lock = copy.deepcopy(images.read_images_lock())
    lock['userspace']['package_set_sha256'] = images.UNLOCKED
    return images.build_argv('userspace', containerfile=containerfile, context=context, tag=variant, lock=lock)
