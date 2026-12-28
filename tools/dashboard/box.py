"""The boxed launcher: the one place that builds container arguments for the dashboard lane.

    /usr/bin/python3 -I -B tools/dashboard/box.py mcp
    /usr/bin/python3 -I -B tools/dashboard/box.py mcp-cli list-sections | get-documentation LIST | svelte-autofixer ...
    /usr/bin/python3 -I -B tools/dashboard/box.py image build|verify userspace|browsers
    /usr/bin/python3 -I -B tools/dashboard/box.py run package|browsers -- /opt/node/bin/node|npm ARGS...
    /usr/bin/python3 -I -B tools/dashboard/box.py canary
    /usr/bin/python3 -I -B tools/dashboard/box.py generator-cache
    /usr/bin/python3 -I -B tools/dashboard/box.py refresh-docs ...
    /usr/bin/python3 -I -B tools/dashboard/box.py clean-scratch [--hours N]

`mcp` and `mcp-cli` run the installed @sveltejs/mcp in a rootless Podman box with no network, the app as a
copy-on-write overlay, the pinned Node read-only and the verified preload. Everything that runs before Podman
(sandbox refusal, Node tree and image checks, the served copy from git objects, the install checks) refuses with
one fixed line on stderr and exit status 1. A usage or grammar error is exit status 2.

Host commands (Podman, the tree hasher) go through the distrobox wrapper by absolute path with a fixed search path
and an explicit environment; nothing here uses a bare command name. See r11 (decisions 3 and 3b, step 2a, step 3).
This file is host code that parses nothing from the box except through the reviewed stdio filter.
"""

import codecs
import collections
import contextlib
import dataclasses
import fcntl
import functools
import hashlib
import importlib
import json
import os
import pathlib
import pwd
import re
import secrets
import select
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import threading
import types
import time
import unicodedata

REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.append(str(REPO_ROOT))

# ---------------------------------------------------------------------------------------------- constants

# Integrity and accident guards, not anchors: the anchor is the reviewed commit and main's gate.py.
CONF_SHA256 = 'd323a0707a56a7ea1963b951f06ec4bbcfc2e9af93920538a5b5acb9e6343ae0'
BUILD_CONF_SHA256 = '991b157e0fa61b16ceafffd5085173c440503fee1feb3a20c8301e78497a4ca6'
PRELOAD_SHA256 = '7f5b641b29fa5318294baa22311513e5f55cc892b981f26936fffc34c5c8ab2a'
EGRESS_SHIM_SHA256 = '12cfc3020a3d932dd9ab39f6feb393aa6322a9e9d16b546336412aa1d9b8e470'
GENERATOR_FETCH_SHA256 = 'ce89e3ceef9602dd6328e7a5b82ec069ae3e4d5359e1754718d1b7f645e051d5'
RELAY_EGRESS_MOUNT_TARGET = '/run/egress'
EGRESS_SHIM_MOUNT_TARGET = '/opt/egress-shim'
EGRESS_SHIM_ENTRY = EGRESS_SHIM_MOUNT_TARGET + '/launch.mjs'
GENERATOR_FETCH_MOUNT_TARGET = '/opt/gen-fetch'
GENERATOR_FETCH_ENTRY = GENERATOR_FETCH_MOUNT_TARGET + '/fetch.mjs'
RELAY_NAME_PREFIX = 'oc-dashboard-relay-'
SHIM_NAME_PREFIX = 'oc-dashboard-shim-'
NETWORK_PREFIX = '--network='
WORK_MOUNT = '/work'
NPM_NO_WORKSPACES = '--workspaces=false'
IGNORE_SCRIPTS_FLAG = '--ignore-scripts'
STEP_GENERATOR_CACHE = 'generator-cache'
STEP_REFRESH_INSTALL = 'refresh-install'
STEP_CANARY_RELAY = 'canary-relay'
SCRATCH_EGRESS_KIND = 'scratch-egress'
SECCOMP_OPT_PREFIX = 'seccomp='
LABEL_LEVEL_PREFIX = 'label=level:'
PROC_PREFIX = '/proc/'
NETNS_SUFFIX = '/ns/net'
BUILD_PROXY_KEYS = ('http_proxy', 'https_proxy', 'HTTP_PROXY', 'HTTPS_PROXY')
BUILD_NOPROXY_KEYS = ('no_proxy', 'NO_PROXY')
CANARY_LISTENER_SHA256 = 'a0242889c42e849bb712142cae78119b235575322e4ced069467bf51b93f071f'
TREEHASH_SHA256 = 'aa96563f3b881f3d9ee85aac4ae6d40dbd1eae32a8b70d9143ccb8056322ac60'

SANDBOX_NAME = 'opencode-sandbox'
LABEL_KEY = 'oc-dashboard-mcp'
# Literals the guard writes in more than one place, named once (the value is the same fact each time; the names are plain aliases, so a patch of an older name such as PODMAN still does not reach a check that
# compares with the real path).
HEX32 = r'[0-9a-f]{32}'
HEX64 = r'[0-9a-f]{64}'
SYSTEM_PATH = '/usr/bin:/bin'
ENGINE_PATH = '/usr/bin/podman'
PYTHON_PATH = '/usr/bin/python3'
PULL_NEVER_FLAG = '--pull=never'
CAP_DROP_ALL_FLAG = '--cap-drop=all'
TMPFS_TMP_VALUE = '/tmp:rw,size=2g'
HTTP_PROXY_OFF_FLAG = '--http-proxy=false'
UTF8_LOCALE = 'C.UTF-8'
CONTAINERENV_PATH = '/run/.containerenv'
ENV_ASSIGNMENT = r'[A-Za-z_][A-Za-z0-9_]*=.*'
LS_PATH = '/usr/bin/ls'
CAT_PATH = '/usr/bin/cat'
DIGITS_1_4 = r'[0-9]{1,4}'
DIGITS_1_5 = r'[0-9]{1,5}'
NODE_DESTINATION = '/opt/node'
MISE_FILE = 'mise.toml'
SVELTE_DOCS_DESTINATION = '/opt/svelte-docs'
SVELTE_DOCS_LOCK = 'svelte-docs.lock'

SESSION_ID = re.compile(HEX32)
LOCK_NAME = re.compile(r'([0-9a-f]{32})\.lock')
TMP_LOCK_NAME = re.compile(r'([0-9a-f]{32})\.lock\.tmp')
TMP_LOCK_MIN_AGE = 60.0
IMAGE_ID = re.compile(HEX64)

HOST_DISPATCH = '/usr/bin/distrobox-host-exec'
HOST_PATH = SYSTEM_PATH
ENV_BIN = '/usr/bin/env'
PODMAN = ENGINE_PATH
DOCKER = '/usr/bin/docker'
GIT = '/usr/bin/git'
HOST_PYTHON = PYTHON_PATH
CONTAINERS_CONF = REPO_ROOT / 'tools' / 'dashboard' / 'containers.conf'
BUILD_CONF = REPO_ROOT / 'tools' / 'dashboard' / 'containers-build.conf'
CONF_KINDS = ('run', 'build')
PRELOAD_SOURCE = 'tools/dashboard/svelte-docs-preload.mjs'
TREEHASH_SOURCE = REPO_ROOT / 'tools' / 'dashboard' / 'treehash.py'
DOCS_DIR = 'apps/dashboard/svelte-docs'
APP_REL = ('apps', 'dashboard')

# Direct network access is refused; reviewed egress relay paths are permitted (docs/prds/prd_l1.md).
# The pasta network had no outbound filter (three independent reviews, and supervised run 6g showed a box reaching
# the host), so every box runs with `--network=none`. Relayed steps (`resolve`, `refresh-install`, `canary-relay`)
# reach only their closed per-step allowlists through a confined Placement 4-D `oc_egress` relay over a mounted
# Unix socket and pinned loopback shim, and `box.py image build` uses a `--network=none` build-shim container whose
# pinned netns FD (`--network=ns:/proc/self/fd/<fd>`) is the only non-`none` build network the guard admits.
# Direct pasta, `canary-pasta`, `pull`, `IMAGE_BUILD_NETWORK`, and unrecorded `ns:` networks remain refused with
# one message; no flag or environment variable re-enables direct box networking.
NETWORK_NONE = '--network=none'
NETWORKED_STEPS = ('canary-pasta',)
NETWORKED_REFUSAL = ('direct network access is refused; reviewed egress relay paths are permitted (docs/prds/prd_l1.md): '
                     'the pasta network has no outbound filter, so boxes run with --network=none')


def refuse_networked(what=''):
    """The one refusal of anything that would give a box a network: a step (`resolve`, `refresh-install`, `canary-pasta`), an image build on the build network, a `--network` other than `none`."""
    refuse('refused: ' + NETWORKED_REFUSAL + (f' (asked for: {what})' if what else ''))


# How a box is stopped is the box's own flags, never the operator's containers.conf `stop_timeout` or the image's StopSignal (R2F-P3-1): with neither flag Podman derives
# the `org.systemd.property.KillSignal` and `TimeoutStopUSec` annotations from the host configuration, and the read-back would refuse every box of an operator whose
# `stop_timeout` is not Podman's default. Both are names and numbers the guard accepts in exactly this one form.
STOP_SIGNAL = 'SIGTERM'
STOP_TIMEOUT = 10                 # seconds
STOP_SIGNAL_FLAG = f'--stop-signal={STOP_SIGNAL}'
STOP_TIMEOUT_FLAG = f'--stop-timeout={STOP_TIMEOUT}'
FIXED_FLAGS = ('--rm', PULL_NEVER_FLAG, CAP_DROP_ALL_FLAG, '--security-opt', 'no-new-privileges', '--read-only',
               '--tmpfs', TMPFS_TMP_VALUE, '--pids-limit', '1024', '--memory', '4g',
               HTTP_PROXY_OFF_FLAG, '--no-hosts', STOP_SIGNAL_FLAG, STOP_TIMEOUT_FLAG)
BOX_PATH = '/opt/node/bin:/usr/bin:/bin'
FIXED_ENV = (('HOME', '/tmp/home'), ('PATH', BOX_PATH), ('LANG', UTF8_LOCALE))
# r11 step 2: the generator's environment is PATH (the one directory holding the Node link: no npm, npx, yarn),
# HOME=/nonexistent and LANG, and nothing else
GENERATE_ENV = (('HOME', '/nonexistent'), ('PATH', '/opt/gen/bin'), ('LANG', UTF8_LOCALE))
GENERATE_TIMEOUT = 60
NODE_BIN = '/opt/node/bin/node'
SERVER_JS = '/app/node_modules/@sveltejs/mcp/dist/index.mjs'
PRELOAD_IMPORT = '--import=/opt/svelte-docs/preload.mjs'
CLI_INPUT_DIR = '/opt/mcp-cli-input'

SHM_SIZE = '2g'
NAME_PREFIX = 'oc-dashboard-'
SCRATCH_NAME = re.compile(HEX32)
EXTRA_ENV_NAMES = ('http_proxy',)

# Caps of the one-shot mode (r11 C.6).
CLI_TIMEOUT = 60
CLI_DEADLINE = 75.0
CLI_STDOUT_CAP = 4 * 1024 * 1024
CLI_STDERR_CAP = 64 * 1024
CLI_INPUT_CAP = 256 * 1024
CLEANUP_SECONDS = 15.0
PODMAN_STEP_SECONDS = 20.0
LAST_READ_SECONDS = 5.0           # for the output of a program that was killed (last_read)

# Bounds of the served copy.
MAX_COPY_FILES = 1000
MAX_COPY_BYTES = 8 * 1024 * 1024
MAX_BLOB_BYTES = 4 * 1024 * 1024
MAX_MANIFEST_BYTES = 32 * 1024 * 1024
TREE_MANIFEST = 'app-tree.manifest.json'

SECTION_ITEM = re.compile(r'[A-Za-z0-9$@_][A-Za-z0-9 $@_./-]*')
SVELTE_VERSION = re.compile(r'[45](\.[0-9]{1,4}){0,2}')
CLI_SUBCOMMANDS = ('list-sections', 'get-documentation', 'svelte-autofixer')
CLI_EXTENSIONS = ('.svelte', '.svelte.js', '.svelte.ts')
PAGE_COMPONENT = re.compile(r'[A-Za-z0-9$@_-][A-Za-z0-9$@_.-]*')

DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
FILE_FLAGS = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC


class BoxError(Exception):
    """A refusal. `code` 1 is a policy refusal, 2 a usage or grammar error."""

    def __init__(self, message, code=1):
        super().__init__(message)
        self.code = code


class Stopped(BoxError):
    """A signal the active SignalScope recorded ended the work; `status` is 128+n. It is a BoxError, so every cleanup and the command
    line treat it as a refusal. A caller that catches it does not get past it: the scope remembers the signal, so the next run_box
    refuses and `owned_signals` raises it again at the end."""

    def __init__(self, message, status):
        super().__init__(message, status)
        self.status = status


def refuse(message):
    raise BoxError(message, 1)


def usage(message):
    raise BoxError(message, 2)


# ------------------------------------------------------------------------------- account, sandbox refusal


def account_home():
    """The account's home from the password database; $HOME is never trusted for this."""
    return pwd.getpwuid(os.getuid()).pw_dir


def sandbox_roots():
    paths = [os.path.join(account_home(), SANDBOX_NAME)]
    env_home = os.environ.get('HOME')
    if env_home:
        paths.append(os.path.join(env_home, SANDBOX_NAME))
    roots = {candidate for path in paths for candidate in (os.path.abspath(path), os.path.realpath(path))}
    return sorted(roots)


def is_under(path, root):
    for candidate in (os.path.abspath(path), os.path.realpath(path)):
        if candidate == root or candidate.startswith(root.rstrip(os.sep) + os.sep):
            return True
    return False


def refuse_in_sandbox(*paths):
    """Refuse when any path resolves under the account's sandbox directory (a guard against mistakes only)."""
    for root in sandbox_roots():
        for path in paths:
            if is_under(str(path), root):
                refuse('refused: this launcher must not run from inside the sandbox directory')


def find_app(repo_root=None, cwd=None):
    """The repository comes from box.py's own resolved path; the working directory must be <repo>/apps/dashboard.

    `apps/` and `apps/dashboard` may not be links: the app directory is mounted, and a link could name any directory.
    """
    repo = pathlib.Path(repo_root or REPO_ROOT)
    refuse_in_sandbox(repo, pathlib.Path(__file__).resolve())
    cwd = os.path.realpath(cwd if cwd is not None else os.getcwd())
    refuse_in_sandbox(cwd)
    wanted = os.path.join(os.path.realpath(str(repo)), *APP_REL)
    app = os.path.realpath(wanted)
    if app != wanted:
        refuse('refused: apps/dashboard is missing or reached through a link')
    if cwd != app:
        refuse('refused: the working directory must be apps/dashboard of this repository')
    return repo, pathlib.Path(app)


# ------------------------------------------------------------------------------------ host command builder


@dataclasses.dataclass(frozen=True)
class HostCommand:
    """argv and the environment of the local process that runs it."""
    argv: tuple
    env: dict
    scratch: bool = False          # marked as aimed at a scratch store (podman_guard)


def use_wrapper(environ=None):
    """True inside a distrobox: CONTAINER_ID is set, or (when no environment is given, because a harness may start
    a stdio server with a reduced environment) the container marker files exist."""
    if environ is not None:
        return bool(environ.get('CONTAINER_ID'))
    return bool(os.environ.get('CONTAINER_ID')) or os.path.exists(CONTAINERENV_PATH) or os.path.exists('/.dockerenv')


def conf_path(kind='run'):
    """The containers.conf override Podman is given: the committed file of its kind (`run` for every box and every
    other Podman call, `build` for `podman build` only), checked against its recorded hash, as a private copy beside
    the sessions when the persistent directory exists (so an edit of the working tree between the check and Podman's
    read changes nothing)."""
    if kind not in CONF_KINDS:
        refuse('refused: unknown containers.conf kind')
    source, wanted, stem = (CONTAINERS_CONF, CONF_SHA256, 'containers') if kind == 'run' else \
        (BUILD_CONF, BUILD_CONF_SHA256, 'containers-build')
    data = read_regular(source, 64 * 1024)
    digest = hashlib.sha256(data).hexdigest()
    if digest != wanted:
        refuse(f'refused: {source.name} does not match the hash recorded in box.py')
    try:
        base = default_persistent()
    except PodmanRefused:                    # under the kill switch with no scratch home: the account's own directory is not written (PR-235 P3-2); the committed file is used as it is
        return str(source)
    try:
        base_fd = open_dir(base)
    except BoxError:
        return str(source)
    try:
        info = os.fstat(base_fd)
        if info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) & 0o077:
            return str(source)
        name = f'{stem}-{digest[:16]}.conf'
        try:
            if read_regular(name, 64 * 1024, dir_fd=base_fd) == data:
                return os.path.join(base, name)
        except BoxError:
            pass
        tmp = f'{name}.{secrets.token_hex(4)}.tmp'
        write_file(base_fd, tmp, data, 0o600)
        os.rename(tmp, name, src_dir_fd=base_fd, dst_dir_fd=base_fd)
        return os.path.join(base, name)
    except OSError:
        return str(source)
    finally:
        os.close(base_fd)


def host_inner_env(program, extra=(), conf='run'):
    home = account_home()
    base = [('HOME', home), ('XDG_RUNTIME_DIR', f'/run/user/{os.getuid()}')]
    if os.path.basename(program) == 'podman':
        base.append(('CONTAINERS_CONF_OVERRIDE', conf_path(conf)))
    base.append(('PATH', HOST_PATH))
    for name, value in extra:
        if name not in EXTRA_ENV_NAMES or '\0' in value:
            refuse('refused: bad host environment entry')
        base.append((name, value))
    return [f'{k}={v}' for k, v in base]


def host_command(program_argv, *, extra_env=(), wrapper=None, conf='run', scratch=False):
    """The one builder of host argv: `PATH=/usr/bin:/bin /usr/bin/distrobox-host-exec /usr/bin/env -i <allowlist> /usr/bin/<program> ...`.

    Outside a distrobox (no CONTAINER_ID) the same line runs without the wrapper. The program is an absolute path.
    The argv goes through podman_guard before it is returned; `scratch=True` marks a call aimed at a scratch store.
    """
    program_argv = list(program_argv)
    if program_argv[:1] == [PODMAN]:
        program_argv[0] = _podman_program()          # a test's fake host (fake_host) stands in for the engine here, nowhere else
        if program_argv[1:2] == ['build']:
            program_argv[1:] = refuse_networked_build(program_argv[1:])          # the build network of images.py: no networked build runs
    if not program_argv or not program_argv[0].startswith('/'):
        refuse('refused: host programs are named by absolute path')
    if any('\0' in word for word in program_argv):
        refuse('refused: NUL in host argument')
    inner = host_inner_env(program_argv[0], extra_env, conf)
    wrapped = use_wrapper() if wrapper is None else wrapper
    if wrapped:
        argv = [_dispatch(), ENV_BIN, '-i', *inner, *program_argv]
        env = {'PATH': HOST_PATH, 'HOME': account_home(), 'XDG_RUNTIME_DIR': f'/run/user/{os.getuid()}'}
    else:
        argv = [ENV_BIN, '-i', *inner, *program_argv]
        env = {'PATH': HOST_PATH}
    command = HostCommand(tuple(argv), env, bool(scratch))
    check_host_argv(command.argv)
    podman_guard(command.argv, scratch=command.scratch, env=command.env)
    return command


def check_host_argv(argv):
    """No bare command name: the wrapper (when present), `env -i`, an allowlist of NAME=value words, an absolute program."""
    argv = list(argv)
    index = 1 if argv and argv[0] == _dispatch() else 0
    if argv[index:index + 2] != [ENV_BIN, '-i']:
        refuse('refused: host argv does not start with the fixed env -i form')
    index += 2
    assigned = []
    while index < len(argv) and re.fullmatch(ENV_ASSIGNMENT, argv[index], re.S):
        assigned.append(argv[index])
        index += 1
    if index >= len(argv) or not argv[index].startswith('/'):
        refuse('refused: host program is not an absolute path')
    if [w for w in assigned if w.startswith('PATH=')] != ['PATH=' + HOST_PATH]:
        refuse('refused: host argv must fix PATH=/usr/bin:/bin')


# ---------------------------------------------------------------------------------------------- the Podman guard
#
# One function, podman_guard(argv, env=...), decides whether a host command may start. host_command calls it before it
# returns a command; run_command and spawn call it again on the HostCommand they are given (so a hand-built command is
# judged too, argv AND environment); nothing under tools/dashboard starts a process any other way (tests/test_podman_safety.py
# scans for that). It is an allowlist: the subcommands and options this lane uses, each with its own rules for targets,
# and every run or create is judged against the step table (STEPS and the mount slots box.py itself uses) or, for the
# probes of the real-Podman tests, against mounts of scratch directories this process made. A refusal is raised before
# a process exists.
#
# What the guard trusts is bound here, at import, and is not read from patchable module names: the paths of the engine,
# the wrapper, env, git and python, the hashes of the three programs that may run under `podman unshare`, and the
# registry of what this process created. A test that needs a fake host installs it through fake_host() (one fixture,
# scratch directories only); nothing else may replace any of it, and the meta-test fails on a patch of it.
#
# The incident of 2026-11-29 (`podman rm -f -a` reached the real store when a test's storage patch had already been
# undone) is refused by independent rules: the `-a`, the missing target, a target this process did not create, and a
# storage option without the scratch mark.


class PodmanRefused(BoxError):
    """The guard's refusal: exit status 1 like any refusal, raised before any process starts."""


def guard_refuse(message):
    raise PodmanRefused('refused: Podman guard: ' + message, 1)


# ---------------------------------------------------------------------------------------------- the audit hook
#
# `sys.addaudithook` cannot be removed once added. From the import of box.py on, every audit event that starts a process (or loads native code to
# do it) is refused in this process unless it comes from the executor's own code: the event's Python frame, once the standard library's
# `subprocess` frames are passed over, must be box.start's code object (or, inside `supervised_start`, the byte-pinned supervisor's `execute`), by
# identity, and the thread must be inside the context that start or toolchain.run entered. Frames cannot be forged without compile, exec or
# `__code__`, which the scan bans; a finalizer or a signal handler that fires inside the window is not box.start's frame; a forked child that runs a
# `preexec_fn` is not either; and the token is not an attribute of anything: it lives in this closure. ctypes events are allowed for exactly one
# caller, the byte-pinned supervisor's own `prctl` function (its subreaper), again by code identity.
START_EVENTS = frozenset((
    'subprocess.Popen', 'os.system', 'os.exec', 'os.posix_spawn', 'os.spawn', 'os.fork', 'os.forkpty', 'pty.spawn', 'pty.fork', 'os.startfile',
    '_posixsubprocess.fork_exec', 'os.popen'))
# What a UNIX-socket client does without starting a process (PR-235 audit P3-1); judged in the same hook, with the kill switch on only.
SOCKET_EVENTS = frozenset(('socket.connect', 'socket.sendto', 'socket.sendmsg'))

# One executor, one hook, one token per process: a second copy of this file (as a script and under its package name) would have a token of its own
# that the first hook cannot see, so a second copy is refused, and a script run as `__main__` answers for the package name.
if sys.modules.get('tools.dashboard.box') not in (None, sys.modules.get(__name__)):
    raise ImportError('box.py is already loaded as tools.dashboard.box: one executor and one audit hook to a process')
sys.modules.setdefault('tools.dashboard.box', sys.modules[__name__])


# The audit hook is built by a chain of small factories so that nothing it judges with is a module attribute: each factory returns a closure, the closures are reachable only through the hook's own
# cells, and replacing a factory after import changes nothing (the hook is installed once, by `_build_audit_hook`, when this module is imported).
def _make_refuser():
    def refuse(event, why='outside the executor'):
        raise PodmanRefused(f'refused: Podman guard: {event} {why}: a process starts only through box.start (box.py\'s audit hook)', 1)
    return refuse


def _make_path_judge():
    def path_problem(path):
        """Why `path` (an AF_UNIX address as a path) is not a socket of a scratch directory of this process, or None; a NameError (box.py still being imported) is the caller's."""
        try:
            checked_scratch_path(path)
            info = os.lstat(path)
            if info.st_nlink > 1:
                return f'its target has {info.st_nlink} links: a hard link into scratch can stand for a socket elsewhere'
        except PodmanRefused as exc:
            return str(exc)
        except FileNotFoundError:
            return None                                            # nothing there: the connection itself fails
        except OSError as exc:
            return f'{path} cannot be examined ({exc.__class__.__name__})'
        return None
    return path_problem


def _make_address_judge(path_problem):
    def address_problem(address):
        """Why an address that is not a tuple and not None is refused, or None."""
        if type(address) not in (str, bytes):
            return 'an address that is neither a plain str, a plain bytes nor a tuple'
        path = os.fsdecode(address)                                # an exact str or bytes: it cannot fail
        if not path or '\0' in path:
            return 'an abstract, empty or unreadable address'
        return path_problem(path)
    return address_problem


def _make_socket_judge(address_problem):
    def unix_socket(event, arguments):
        """PR-235 audit P3-1: a UNIX-socket client reaches a service with no process start (the Podman API socket, the session bus). With the kill switch on (the stubbed suite), `socket.connect`
        (connect_ex and create_connection too), `socket.sendto` and `socket.sendmsg` are judged by the ADDRESS, not by what the socket says its family is (a subclass of socket.socket can report any
        `family`; the C type cannot be asked from here): a tuple is the address of an IP-style family and a path never is one; None is a `sendmsg` on a socket that was judged when it connected;
        every other address must be an exact `str` or `bytes` naming a file below a scratch directory this process made, whose target has one link only (a hard link into scratch can stand for a
        socket elsewhere). An abstract address (a leading NUL, which names no file), an empty one, and anything else (a path-like object, which can answer differently the second time it is asked,
        a bytearray, a str or bytes subclass) is refused."""
        try:
            latch = _TRUSTED['latch']
        except NameError:                                          # before box.py has defined it: nothing to judge yet
            return
        if not latch or len(arguments) < 2:
            return
        address = arguments[1]
        if address is None or type(address) is tuple:
            return
        try:
            why = address_problem(address)
        except NameError:                                          # box.py is still being imported: nothing is judged yet
            return
        if why is not None:
            raise PodmanRefused(f'refused: Podman guard: {event} to a UNIX socket outside a scratch directory of this process ({why}): a lane reaches a service only through box.start (box.py\'s audit hook)', 1)
    return unix_socket


def _make_ctypes_judge(refuse, anchors):
    def ctypes_event(event):
        frame = sys._getframe(2)                                   # the code that raised the event: this function was called by the hook, which the event called
        while frame is not None and os.path.basename(os.path.dirname(frame.f_code.co_filename)) == 'ctypes':
            frame = frame.f_back
        if frame is None or frame.f_code is not anchors.get('prctl'):
            refuse(event)
    return ctypes_event


def _make_part_lister():
    def parts(argument):
        """The words of one argument of an audit event: the items of a list, tuple or dict, and the members of a tuple item."""
        if isinstance(argument, (list, tuple)):
            items = argument
        elif type(argument) is dict:
            items = tuple(argument.items())
        else:
            items = (argument,)
        return [part for item in items for part in (item if type(item) is tuple else (item,))]
    return parts


def _make_word_judge(refuse, parts):
    def exact_words(event, arguments):
        """Nothing but exact str and exact bytes: no word, name or value with an encode() of its own."""
        for argument in arguments:
            for part in parts(argument):
                if isinstance(part, (str, bytes)) and type(part) not in (str, bytes):
                    refuse(event, 'with a str or bytes subclass in its argv or environment')
    return exact_words


def _make_popen_judge(refuse, local):
    def same_directory(left, right):
        return (os.fspath(left) if left is not None else None) == (os.fspath(right) if right is not None else None)

    def popen_event(event, arguments, window):
        """What Popen is about to run is EXACTLY what the window was entered with: the judged argv, the very environment object built for it, and that environment's contents as they were when the
        window opened."""
        mode, words, env, cwd, snapshot = window
        executable, args, event_cwd, event_env = arguments
        if tuple(args) != words or executable != words[0] or event_env is not env or (mode == 'start' and same_directory(event_cwd, cwd) is False):
            refuse(event, 'with an argv, an environment or a directory other than the judged ones')
        if type(event_env) is not dict or tuple(event_env.items()) != snapshot or any(type(x) is not str for x in args):
            refuse(event, 'with an environment whose contents are not the ones the window was opened with')
        local.armed = True
    return popen_event


def _make_start_judge(refuse, local, anchors, subprocess_file, exact_words, popen_event):
    def start_event(event, arguments):
        frame = sys._getframe(2)                                   # the code that raised the event: this function was called by the hook, which the event called
        while frame is not None and frame.f_code.co_filename == subprocess_file:
            frame = frame.f_back
        window = getattr(local, 'window', None)
        if frame is None or window is None:
            refuse(event)
        mode = window[0]
        if not ((mode == 'start' and frame.f_code is anchors.get('start')) or (mode == 'supervised' and frame.f_code is anchors.get('execute'))):
            refuse(event)
        exact_words(event, arguments)
        if event == 'subprocess.Popen':
            popen_event(event, arguments, window)
        elif not getattr(local, 'armed', False):
            refuse(event, 'without the judged Popen before it')
    return start_event


def _make_window(local):
    @contextlib.contextmanager
    def entered(mode, words, env, cwd=None):
        previous = getattr(local, 'window', None)
        snapshot = tuple(env.items())
        if any(type(k) is not str or type(v) is not str for k, v in snapshot) or any(type(w) is not str for w in words):
            raise PodmanRefused('refused: Podman guard: a window is opened for exact str words and environment only', 1)
        local.window = (mode, tuple(words), env, cwd, snapshot)
        local.armed = False
        try:
            yield env
        finally:
            local.window = previous
            local.armed = False
    return entered


def _make_toolchain_judge():
    def toolchain_run(code):
        """Is `code` the code object of toolchain.run, in toolchain.py as a module of the package or as the script that is running?"""
        for name in ('tools.dashboard.toolchain', '__main__'):
            module = sys.modules.get(name)
            run = getattr(module, 'run', None)
            if run is not None and getattr(run, '__code__', None) is code and os.path.basename(getattr(module, '__file__', '') or '') == 'toolchain.py':
                return True
        return False
    return toolchain_run


def _build_audit_hook():
    # the byte-pinned supervisor (and with it ctypes, whose first import opens libpython itself) is loaded BEFORE the hook is installed; its code objects
    # are the ones the hook will recognise (the supervisor of this repository, the module every other file imports)
    from tools.dashboard import supervisor
    local = threading.local()
    anchors = {'execute': supervisor.Supervisor.execute.__code__, 'prctl': supervisor.prctl.__code__}
    refuse = _make_refuser()
    unix_socket = _make_socket_judge(_make_address_judge(_make_path_judge()))
    ctypes_event = _make_ctypes_judge(refuse, anchors)
    start_event = _make_start_judge(refuse, local, anchors, subprocess.__file__, _make_word_judge(refuse, _make_part_lister()), _make_popen_judge(refuse, local))

    def audit(event, arguments):
        if event.startswith('ctypes.'):
            ctypes_event(event)
        elif event in SOCKET_EVENTS:
            unix_socket(event, arguments)
        elif event in START_EVENTS:
            start_event(event, arguments)

    def arm(start_code):
        anchors['start'] = start_code

    sys.addaudithook(audit)
    return _make_window(local), arm, _make_toolchain_judge()


_ENTER, _ARM, _IS_TOOLCHAIN_RUN = _build_audit_hook()


def supervised_start(command, env):
    """What toolchain.run puts around `supervisor.execute`: `with box.supervised_start(command, env) as child_env:` and then
    `supervisor.execute(command, env=child_env, ...)`. It refuses unless its direct caller is toolchain.run (by code object); judges `command`
    with check_program for that caller; builds the child environment itself (`child_env`); and opens a window in which the byte-pinned supervisor's
    `execute` may start exactly that command, with exactly that environment object, in this thread: the audit hook compares what Popen is about to run."""
    caller = sys._getframe(1).f_code
    if not _IS_TOOLCHAIN_RUN(caller):
        guard_refuse('supervised_start is entered by toolchain.run and by nothing else')
    words = _words(command)
    child = _child_env(env)
    check_program(words, env)
    return _ENTER('supervised', words, child)


_TRUSTED = types.MappingProxyType({
    'engine': ENGINE_PATH, 'dispatch': '/usr/bin/distrobox-host-exec', 'env': '/usr/bin/env', 'vcs': '/usr/bin/git',
    'interp': PYTHON_PATH, 'host_path': SYSTEM_PATH, 'programs': (LS_PATH, CAT_PATH),
    'scratch_base': '/tmp', 'home': pwd.getpwuid(os.getuid()).pw_dir, 'uid': os.getuid(),
    'repo': os.path.realpath(str(REPO_ROOT)),
    'persistent': os.path.join(pwd.getpwuid(os.getuid()).pw_dir, '.local', 'share', 'oc-sandbox-dashboard'),
    # The kill switch, read ONCE from the environment this process started with: later changes to os.environ do nothing, either way.
    'latch': os.environ.get('OC_DASHBOARD_NO_REAL_HOST') == '1', 'podman_ok': os.environ.get('OC_DASHBOARD_PODMAN') == '1',
    'real_host_log': os.environ.get('OC_DASHBOARD_REAL_HOST_LOG', '') if os.environ.get('OC_DASHBOARD_NO_REAL_HOST') == '1' else ''})

ENGINE_NAME = re.compile(r'(podman|buildah|skopeo|docker|nerdctl|crictl|runc|crun|conmon|ctr|lxc|lxd|incus)([-_.][a-z0-9._-]*)?',
                         re.IGNORECASE)
ENGINE_WORD = re.compile(r'podman|buildah|skopeo|docker|nerdctl|crictl', re.IGNORECASE)
GUARD_ENV_NAMES = ('HOME', 'XDG_RUNTIME_DIR', 'CONTAINERS_CONF_OVERRIDE', 'PATH', 'http_proxy')
# A box's name is NAME_PREFIX + 32 hex (a session's); a probe's is NAME_PREFIX + a word + a random 128-bit suffix.
PROBE_NAME = re.compile(r'oc-dashboard-[a-z0-9]{2,16}-[0-9a-f]{32}')
_SESSION = re.compile(r'oc-dashboard-([0-9a-f]{32})')
_IMAGE_ID = re.compile(HEX64)
_BUILD_ARGS = ('SNAPSHOT', 'INRELEASE_NOBLE', 'INRELEASE_NOBLE_UPDATES', 'INRELEASE_NOBLE_SECURITY', 'PACKAGE_SET_SHA256',
               'PLAYWRIGHT_VERSION', 'NETWORK_CANARY', 'CANARY_PORT', 'CANARY_NONCE')    # box.BUILD_ARG_NAMES, frozen (a test compares)
# The dashboard's own image tags, listed exactly: the two kinds with `local` or a build tag, and the probe namespace the
# real-Podman tests build in (a random 128-bit suffix per run).
PRODUCTION_TAG = re.compile(r'localhost/oc-dashboard-(userspace|browsers):local')
BUILD_TAG_OK = re.compile(r'localhost/oc-dashboard-(userspace|browsers):build-[0-9a-f]{12}')
PROBE_TAG = re.compile(r'localhost/oc-dashboard-probe-[0-9a-f]{32}(-[a-z]{1,12})?:[A-Za-z0-9][A-Za-z0-9._-]{0,63}')
DIGEST_REF = re.compile(r'[a-z0-9][a-z0-9._/-]{0,200}@sha256:[0-9a-f]{64}')
IMAGE_REF = re.compile(r'[A-Za-z0-9][A-Za-z0-9._/:@+-]{0,300}')
CONTAINER_ID = re.compile(HEX64)
SCRATCH_TOP = re.compile(r'oc-box-(real|scratch)-[A-Za-z0-9_]{6,}')
SCRATCH_STORAGE_FLAGS = ('--root', '--runroot', '--tmpdir')
STATE_WORDS = frozenset(('prune', 'reset', 'refresh', 'migrate', 'renumber', 'service'))
ALL_FLAG = re.compile(r'--(all|latest)|-[b-km-zA-Z]*[al][A-Za-z]*')
GROUPS = frozenset(('container', 'image', 'pod', 'volume', 'network', 'system', 'machine', 'secret', 'manifest', 'farm',
                    'artifact', 'kube', 'quadlet', 'generate', 'play', 'events', 'auto-update', 'builder'))

# What may run under `podman unshare` as the namespace's root: the pinned canary listener, the pinned tree hasher and the
# remover of a scratch tree. Each is passed as `-c CODE` and the guard compares sha256(CODE) with a constant bound here.
REMOVER_CODE = r'''
import os, stat, sys
path, dev, ino = sys.argv[1], int(sys.argv[2]), int(sys.argv[3])
base, name = os.path.split(path)
if base != '/tmp' or os.path.realpath('/tmp') != '/tmp' or not (name.startswith('oc-box-real-') or name.startswith('oc-box-scratch-')) or '/' in name:
    sys.exit(2)
flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
root = os.open('/tmp', flags)
top = os.open(name, flags, dir_fd=root)
info = os.fstat(top)
if (info.st_dev, info.st_ino) != (dev, ino):
    sys.exit(3)
DEVICE = info.st_dev


def clear(directory):
    for entry in os.listdir(directory):
        try:
            meta = os.stat(entry, dir_fd=directory, follow_symlinks=False)
        except FileNotFoundError:
            continue
        if stat.S_ISDIR(meta.st_mode):
            child = os.open(entry, flags, dir_fd=directory)
            try:
                if os.fstat(child).st_dev != DEVICE:        # a mount point (an overlay of a rootless store): never crossed
                    sys.exit(4)
                try:
                    os.fchmod(child, 0o700)
                except OSError:
                    pass
                clear(child)
            finally:
                os.close(child)
            os.rmdir(entry, dir_fd=directory)
        else:
            os.unlink(entry, dir_fd=directory)


clear(top)
os.close(top)
os.rmdir(name, dir_fd=root)
'''
REMOVER_CODE_SHA256 = hashlib.sha256(REMOVER_CODE.encode('utf-8')).hexdigest()
EGRESS_HOST_PROBE_CODE = (
    "import json, os\n"
    "st = os.stat('/proc/self/ns/net')\n"
    "with open('/proc/self/uid_map', encoding='ascii') as f:\n"
    "    parts = f.readline().split()\n"
    "uid = int(parts[1]) if len(parts) == 3 and parts[0] == '0' and parts[2] == '1' else -1\n"
    "print(json.dumps({'dev': st.st_dev, 'ino': st.st_ino, 'uid': uid}))"
)
EGRESS_HOST_PROBE_SHA256 = hashlib.sha256(EGRESS_HOST_PROBE_CODE.encode('utf-8')).hexdigest()
_CODE_HASHES = types.MappingProxyType({
    'canary': CANARY_LISTENER_SHA256,
    'treehash': TREEHASH_SHA256,
    'remover': REMOVER_CODE_SHA256,
    'host_probe': EGRESS_HOST_PROBE_SHA256,
})


class _Registry:
    """What this process created: container names and IDs Podman confirmed, image IDs and tags a build or commit of this
    process confirmed, scratch directories (with their device and inode), and the fake host of a test. Written only by the
    functions below, in box.py."""

    def __init__(self):
        self.lock = threading.RLock()
        self.names, self.containers, self.images, self.tags = set(), set(), set(), set()
        self.reap_only = set()
        self.cleanup_images = set()
        self.scratch = {}
        self.fake = None
        self.observers = []
        self.mounts = set()
        self.node_roots = {}
        self.config_paths = set()
        self.read_dirs = set()
        self.build_netns = {}
        self.egress_images = set()
        self.egress_cids = {}
        self.egress_name_cids = {}
        self.verified_egress = {}
        self.subjects = set()
        self.expect_latch = False
        self.latched = []


_REGISTRY = _Registry()


@contextlib.contextmanager
def isolated_registry(keep_fake=False, expect_latch=False):
    """A fresh registry for the length of the block (a test's own), the previous one restored after. Scratch directories
    made inside are removed from the record at the end; nothing recorded inside stays accepted outside."""
    global _REGISTRY
    previous = _REGISTRY
    _REGISTRY = _Registry()
    _REGISTRY.expect_latch = expect_latch              # a test of the latch itself: its refusals are not counted as a stubbed test reaching the host
    if keep_fake:
        _REGISTRY.fake = previous.fake
    try:
        yield _REGISTRY
    finally:
        for binding in _REGISTRY.build_netns.values():
            _close_netns_binding(binding)
        _REGISTRY = previous


def registry_contents():
    """A read-only copy of what is recorded (for tests that assert on it)."""
    with _REGISTRY.lock:
        reap_cids = {ref for ref in _REGISTRY.reap_only if CONTAINER_ID.fullmatch(ref)}
        return {'names': frozenset(_REGISTRY.names), 'containers': frozenset(_REGISTRY.containers | reap_cids),
                'images': frozenset(_REGISTRY.images), 'tags': frozenset(_REGISTRY.tags),
                'scratch': frozenset(_REGISTRY.scratch)}


def _record_container(*refs):
    with _REGISTRY.lock:
        for ref in refs:
            if isinstance(ref, str) and (_SESSION.fullmatch(ref) or PROBE_NAME.fullmatch(ref)):
                _REGISTRY.names.add(ref)
            elif isinstance(ref, str) and CONTAINER_ID.fullmatch(ref):
                _REGISTRY.containers.add(ref)
            else:
                guard_refuse(f'{ascii(ref)} is neither one of this lane\'s container names nor a 64-hex container ID')


def _record_reap_container(*refs):
    """Record validated reaper-discovered container names/IDs with removal-only authority (never start/init/commit)."""
    with _REGISTRY.lock:
        _REGISTRY.reap_only.update(refs)


def record_read_path(kind, name, path):
    """The one way a host `cat` or `ls` gets a path: the OCI config.json (kind `config`) that `podman inspect` of the container `name`
    named, or a directory (kind `dir`) its config named; `name` must be a container this process created (Podman confirmed)."""
    if kind not in ('config', 'dir') or not _abs_path(path) or (kind == 'config' and not path.endswith('/config.json')):
        guard_refuse(f'{ascii(path)} is not a path a host read may take')
    with _REGISTRY.lock:
        if name not in _REGISTRY.names:
            guard_refuse('only the files of a container this process created are read')
        (_REGISTRY.config_paths if kind == 'config' else _REGISTRY.read_dirs).add(path)


_BUILD_NETNS_PATH = re.compile(rf'/run/user/{_TRUSTED["uid"]}/netns/netns-[0-9a-f-]+')
_SHIM_CONTAINER_NAME = re.compile(re.escape(SHIM_NAME_PREFIX) + HEX32)
_RELAY_CONTAINER_NAME = re.compile(re.escape(RELAY_NAME_PREFIX) + HEX32)
_MCS_OPT_RE = re.compile(r'^label=level:(s0:c(\d{1,4}),c(\d{1,4}))$', re.ASCII)


def _build_netns_key(document, name):
    """Extract and validate `SandboxKey` from a running `--network=none` build shim inspect document."""
    if not isinstance(document, dict) or document.get('Name') != name:
        guard_refuse('the inspect document is not the build egress shim container')
    host_cfg = document.get('HostConfig') or {}
    state = document.get('State') or {}
    net_settings = document.get('NetworkSettings') or {}
    if host_cfg.get('NetworkMode') != 'none' or state.get('Running') is not True:
        guard_refuse('the build egress shim must be a running --network=none container')
    pid = state.get('Pid')
    if not isinstance(pid, int) or isinstance(pid, bool) or pid <= 0:
        guard_refuse('the build egress shim has no running PID')
    key = net_settings.get('SandboxKey')
    if not isinstance(key, str) or not _abs_path(key):
        guard_refuse('the build egress shim has no valid SandboxKey path')
    if key != f'{PROC_PREFIX}{pid}{NETNS_SUFFIX}' and not _BUILD_NETNS_PATH.fullmatch(key):
        if _REGISTRY.fake is None:
            guard_refuse('the build egress shim SandboxKey is not a valid container netns path')
        checked_scratch_path(key)
    return key


@dataclasses.dataclass(frozen=True)
class _BuildNetnsBinding:
    key: str
    port: int
    name: str
    cid: str
    pid: int
    start_ticks: int | None
    pidfd: int
    netns_fd: int
    netns_dev: int
    netns_ino: int


def _is_egress_container_name(name):
    return isinstance(name, str) and bool(_RELAY_CONTAINER_NAME.fullmatch(name) or _SHIM_CONTAINER_NAME.fullmatch(name))


def _invalidate_egress_receipt(target):
    with _REGISTRY.lock:
        name = _REGISTRY.egress_cids.get(target)
        if name is not None:
            if _REGISTRY.egress_name_cids.get(name) == target:
                _REGISTRY.egress_name_cids.pop(name, None)
            if _REGISTRY.verified_egress.get(name) == target:
                _REGISTRY.verified_egress.pop(name, None)
        elif _is_egress_container_name(target):
            _REGISTRY.egress_name_cids.pop(target, None)
            _REGISTRY.verified_egress.pop(target, None)


def _close_netns_binding(binding):
    for fd in (binding.pidfd, binding.netns_fd):
        if fd >= 0:
            with contextlib.suppress(OSError):
                os.close(fd)


def _pidfd_readable(pidfd):
    poller = select.poll()
    poller.register(pidfd, select.POLLIN)
    return bool(poller.poll(0))


def _open_build_netns_fds(key, pid, host_netns_id):
    pidfd = netns_fd = -1
    transferred = False
    proc_ns_path = f'{PROC_PREFIX}{pid}{NETNS_SUFFIX}'
    try:
        try:
            pidfd = os.pidfd_open(pid, 0)
            netns_fd = os.open(key, os.O_RDONLY | os.O_CLOEXEC)
            fst = os.fstat(netns_fd)
            st = os.stat(key)
            proc_st = os.stat(proc_ns_path)
            self_st = os.stat(f'{PROC_PREFIX}self{NETNS_SUFFIX}')
            ticks = _start_ticks(pid)
            alive = not _pidfd_readable(pidfd)
        except (OSError, ValueError) as exc:
            guard_refuse(f'could not pin build egress shim namespace: {exc.__class__.__name__}')
        ns_id = (fst.st_dev, fst.st_ino)
        if not alive or ticks is None or (st.st_dev, st.st_ino) != ns_id or (proc_st.st_dev, proc_st.st_ino) != ns_id:
            guard_refuse('the build egress shim exited or its SandboxKey does not match /proc/<pid>/ns/net')
        if ns_id == (self_st.st_dev, self_st.st_ino) or (host_netns_id is not None and ns_id == host_netns_id):
            guard_refuse('the build egress shim namespace matches the host network namespace')
        transferred = True
        return ticks, pidfd, netns_fd, fst.st_dev, fst.st_ino
    finally:
        if not transferred:
            _close_netns_binding(_BuildNetnsBinding(key, 0, '', '', pid, None, pidfd, netns_fd, 0, 0))


def _netns_pid_alive(binding):
    if binding.pidfd < 0:
        return True
    try:
        if _pidfd_readable(binding.pidfd):
            return False
    except (OSError, ValueError):
        return False
    return _start_ticks(binding.pid) == binding.start_ticks


def _netns_inode_matches(binding):
    if binding.netns_fd < 0:
        return True
    try:
        fst = os.fstat(binding.netns_fd)
        st = os.stat(binding.key)
        proc_st = os.stat(f'{PROC_PREFIX}{binding.pid}{NETNS_SUFFIX}')
    except OSError:
        return False
    expected = (binding.netns_dev, binding.netns_ino)
    return (fst.st_dev, fst.st_ino) == expected and (st.st_dev, st.st_ino) == expected and (proc_st.st_dev, proc_st.st_ino) == expected


def _build_netns_binding_alive(binding):
    if binding is None:
        return False
    with _REGISTRY.lock:
        same_binding = _REGISTRY.build_netns.get(binding.key) is binding
        verified_cid = _REGISTRY.verified_egress.get(binding.name)
        cid_ok = verified_cid is not None and (not binding.cid or verified_cid == binding.cid)
        registered = same_binding and binding.name in _REGISTRY.names and cid_ok
    return registered and _netns_pid_alive(binding) and _netns_inode_matches(binding)


def record_egress_image(image_id):
    """Record the verified local image ID resolved for confined egress relay and build shim containers."""
    if not isinstance(image_id, str) or not _IMAGE_ID.fullmatch(image_id):
        guard_refuse(f'{ascii(image_id)} is not a 64-hex egress relay image ID')
    with _REGISTRY.lock:
        _REGISTRY.egress_images.add(image_id)


def record_build_netns(document, name, listen_port, *, host_netns_id=None):
    """Record and pin the live namespace identity of a verified `--network=none` build egress shim container."""
    if not isinstance(name, str) or not _SHIM_CONTAINER_NAME.fullmatch(name):
        guard_refuse('only a build egress shim container may register a build network namespace')
    if not isinstance(listen_port, int) or isinstance(listen_port, bool) or not (1024 <= listen_port <= 65535):
        guard_refuse('build shim port must be an unprivileged TCP port')
    key = _build_netns_key(document, name)
    pid = (document.get('State') or {}).get('Pid')
    cid = str(document.get('Id') or '')
    if _REGISTRY.fake is None and not CONTAINER_ID.fullmatch(cid):
        guard_refuse('the build egress shim inspect document has no valid container ID')
    with _REGISTRY.lock:
        if name not in _REGISTRY.names:
            guard_refuse('only a build egress shim container this process created may register a build netns')
        verified_cid = _REGISTRY.verified_egress.get(name)
    if verified_cid is None or (cid and verified_cid and cid != verified_cid):
        guard_refuse('the build egress shim must pass verify_egress_container before registering a build netns')
    if _REGISTRY.fake is None:
        ticks, pidfd, netns_fd, dev, ino = _open_build_netns_fds(key, pid, host_netns_id)
    else:
        ticks, pidfd, netns_fd, dev, ino = None, -1, -1, 0, 0
    binding = _BuildNetnsBinding(key, listen_port, name, cid, pid, ticks, pidfd, netns_fd, dev, ino)
    with _REGISTRY.lock:
        old = _REGISTRY.build_netns.get(key)
        _REGISTRY.build_netns[key] = binding
    if old is not None:
        _close_netns_binding(old)
    return key


def clear_build_netns(key):
    """Remove a previously registered build shim SandboxKey and release its pinned namespace FDs."""
    with _REGISTRY.lock:
        old = _REGISTRY.build_netns.pop(key, None)
    if old is not None:
        _close_netns_binding(old)


def _recorded_build_netns_binding(network_value):
    """Return the live pinned `_BuildNetnsBinding` for `ns:<key>`, else None."""
    if not isinstance(network_value, str) or not network_value.startswith('ns:'):
        return None
    key = network_value[3:]
    with _REGISTRY.lock:
        binding = _REGISTRY.build_netns.get(key)
    return binding if _build_netns_binding_alive(binding) else None


def rewrite_build_netns_argv(words, key, fd):
    fd_ns = f'ns:{PROC_PREFIX}self/fd/{fd}'
    exact_eq = f'{NETWORK_PREFIX}ns:{key}'
    exact_val = f'ns:{key}'
    out = list(words)
    rewritten = 0
    for i, word in enumerate(out):
        if word == exact_eq:
            out[i] = f'{NETWORK_PREFIX}{fd_ns}'
            rewritten += 1
        elif word == exact_val and i > 0 and out[i - 1] == '--network':
            out[i] = fd_ns
            rewritten += 1
    if rewritten != 1:
        guard_refuse('build egress shim network flag could not be bound to its pinned descriptor')
    return tuple(out)


def _prepare_build_netns_launch(words, binding):
    if binding is None:
        return words, -1
    if not _build_netns_binding_alive(binding):
        guard_refuse('the build egress shim retired or changed namespace identity before podman build')
    if binding.netns_fd < 0:
        return words, -1
    if words[0] == _dispatch():
        guard_refuse('build egress shim netns cannot be fd-passed across distrobox-host-exec')
    try:
        dup_fd = os.dup(binding.netns_fd)
    except OSError as exc:
        guard_refuse(f'could not duplicate pinned build netns descriptor: {exc.__class__.__name__}')
    try:
        fst = os.fstat(dup_fd)
        if (fst.st_dev, fst.st_ino) != (binding.netns_dev, binding.netns_ino):
            guard_refuse('the pinned build netns descriptor changed identity before podman build')
        return rewrite_build_netns_argv(words, binding.key, dup_fd), dup_fd
    except BaseException:
        with contextlib.suppress(OSError):
            os.close(dup_fd)
        raise


def _record_image(*ids):
    with _REGISTRY.lock:
        for ident in ids:
            if not (isinstance(ident, str) and _IMAGE_ID.fullmatch(ident)):
                guard_refuse(f'{ascii(ident)} is not an image ID')
            _REGISTRY.images.add(ident)


def probe_name(stem):
    """A container name for a probe: NAME_PREFIX, a short word and a random 128-bit suffix, never a process ID."""
    if not re.fullmatch(r'[a-z0-9]{2,16}', stem):
        guard_refuse('a probe name stem is two to sixteen lowercase letters or digits')
    return f'oc-dashboard-{stem}-{secrets.token_hex(16)}'


def probe_tag(label='', tag='t'):
    """An image tag in the probe namespace with a random 128-bit suffix: unique per run, so no run can name another's."""
    return f'localhost/oc-dashboard-probe-{secrets.token_hex(16)}{("-" + label) if label else ""}:{tag}'


def system_tmp():
    """The one place scratch lives: /tmp, which must be a real directory (not a link) and no one's home."""
    base = _TRUSTED['scratch_base']
    if os.path.realpath(base) != base or os.path.islink(base):
        guard_refuse('/tmp is not a plain directory')
    return base


def make_scratch_dir(prefix='oc-box-scratch-'):
    """A private directory under /tmp that the guard accepts as scratch storage; recorded with its device and inode."""
    if prefix not in ('oc-box-scratch-', 'oc-box-real-'):
        guard_refuse('a scratch directory has one of the two box prefixes')
    path = tempfile.mkdtemp(prefix=prefix, dir=system_tmp())
    os.chmod(path, 0o700)
    info = os.lstat(path)
    _write_owner_marker(path)
    with _REGISTRY.lock:
        _REGISTRY.scratch[path] = (info.st_dev, info.st_ino)
    return path


OWNER_MARKER = '.oc-box-owner'


def _start_ticks(pid):
    """The start time (clock ticks since boot, field 22 of /proc/PID/stat) of a process, or None when there is none: with the PID it
    names one process for good, so a reused PID is not mistaken for the owner of a scratch directory."""
    try:
        with open(f'{PROC_PREFIX}{int(pid)}/stat', 'rb') as stream:
            text = stream.read(4096).decode('ascii', 'replace')
        return int(text[text.rindex(')') + 2:].split()[19])
    except (OSError, ValueError, IndexError):
        return None


def _write_owner_marker(path):
    """`<scratch>/.oc-box-owner`: who made the directory (user, PID and the PID's start time) and when. `clean-scratch` removes only
    a directory with a marker whose process is gone."""
    record = {'uid': os.getuid(), 'pid': os.getpid(), 'start': _start_ticks(os.getpid()), 'created': time.time()}
    fd = os.open(os.path.join(path, OWNER_MARKER), os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    try:
        os.write(fd, json.dumps(record).encode('ascii'))
    finally:
        os.close(fd)


def _read_owner_marker(path):
    try:
        fd = os.open(os.path.join(path, OWNER_MARKER), os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    except OSError:
        return None
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            return None
        data = os.read(fd, 4097)
    finally:
        os.close(fd)
    try:
        record = json.loads(data.decode('ascii')) if len(data) <= 4096 else None
    except ValueError:
        return None
    if not (isinstance(record, dict) and type(record.get('uid')) is int and type(record.get('pid')) is int and type(record.get('start')) is int
            and isinstance(record.get('created'), (int, float)) and not isinstance(record.get('created'), bool)):
        return None
    return record


# What a child process may take over from the process that started it (`OC_DASHBOARD_SCRATCH`): the scratch directories its parent made and vouched for
# THIS child, and nothing else. Only `_child_env` writes the variable, `{"nonce": 32 hex, "dirs": [[path, device, inode], ...]}`, from the directories THIS
# process made (re-read from their own owner marker). Right after `box.start` has started the child it writes, inside each listed directory, a voucher
# `.oc-box-child-<the child's pid>` holding the nonce. The child reads the variable once, when box.py is imported, and keeps an entry only if every check
# passes against the file system as it is then: the name is exactly `/tmp/oc-box-(real|scratch)-*` (normalised, directly below the plain `/tmp`); the path is a
# real directory (no link), the user's, closed to others, and the very directory recorded (device and inode); its owner marker names the child's own parent,
# `os.getppid()`, with that process's start time (a reused PID does not match) and the user's uid; and the directory holds a voucher for THIS pid with the
# nonce of the variable, which the child consumes (a voucher is good once). The voucher is what ties the list to the process that was started: a process that
# inherited the variable through another program, or was reparented to a subreaper that happens to own the directories, has no voucher under its own pid.
# Whatever fails is dropped and named on stderr by entry number and reason only (never the content of the variable); nothing is ever added that the
# parent did not record and the child did not re-verify. Residual (README R-11): the trust anchor is the owner marker and the voucher, files that any code
# running as the same user can write; such code is already the user's and is outside the threat model.
SCRATCH_ENV = 'OC_DASHBOARD_SCRATCH'
SCRATCH_VOUCHER = '.oc-box-child-'
SCRATCH_VOUCHER_PATIENCE = 5.0          # seconds a child waits for its voucher: the parent writes it as soon as Popen has returned


def _open_recorded_dir(path, device, inode):
    """A descriptor for the scratch directory `path` if it is, now, the user's directory that was recorded (opened with O_DIRECTORY | O_NOFOLLOW and
    compared by device and inode on the descriptor), else None. Every write or read of a voucher goes through such a descriptor, never through the path."""
    if path != '/tmp/' + os.path.basename(path) or not SCRATCH_TOP.fullmatch(os.path.basename(path)):
        return None
    try:
        fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except OSError:
        return None
    info = os.fstat(fd)
    if (info.st_dev, info.st_ino) != (device, inode) or info.st_uid != os.getuid():
        os.close(fd)
        return None
    return fd


def _scratch_vouched(path, device, inode, pid, nonce, deadline):
    """True when `<path>/.oc-box-child-<pid>` holds exactly `nonce` (the parent writes it just after starting the child, so a child that is quicker waits for
    it until the monotonic time `deadline`, one deadline for all the entries); the voucher is removed once it is read, whatever it held."""
    name = f'{SCRATCH_VOUCHER}{pid}'
    expected = nonce.encode('ascii')
    while True:
        directory = _open_recorded_dir(path, device, inode)
        if directory is None:
            return False
        try:
            try:
                fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=directory)
            except OSError:
                fd = None
            if fd is not None:
                try:
                    data = os.read(fd, len(expected) + 1) if stat.S_ISREG(os.fstat(fd).st_mode) else b''
                finally:
                    os.close(fd)
                with contextlib.suppress(OSError):
                    os.unlink(name, dir_fd=directory)   # a voucher is read once, whatever it held (the parent writes it whole: see _vouch_for_child)
                return data == expected
        finally:
            os.close(directory)
        if time.monotonic() >= deadline:
            return False
        time.sleep(0.01)


def _scratch_entry_problem(path, device, inode, parent, pid, nonce, deadline):
    """Why a scratch directory named by a parent's list is not accepted by the child `pid` of `parent`, or None when every check passes."""
    if path != '/tmp/' + os.path.basename(path) or os.path.normpath(path) != path or not SCRATCH_TOP.fullmatch(os.path.basename(path)):
        return 'the name is not /tmp/oc-box-(real|scratch)-* (normalised, directly below /tmp)'
    if os.path.realpath('/tmp') != '/tmp' or os.path.islink('/tmp'):
        return '/tmp is not a plain directory'
    try:
        info = os.lstat(path)
    except OSError as exc:
        return f'it cannot be examined ({exc.strerror})'
    if stat.S_ISLNK(info.st_mode):
        return 'it is a link'
    if not stat.S_ISDIR(info.st_mode):
        return 'it is not a directory'
    if info.st_uid != os.getuid():
        return 'it is not owned by the user'
    if (info.st_dev, info.st_ino) != (device, inode):
        return 'it is not the directory that was recorded (device and inode)'
    if info.st_mode & 0o077:
        return 'it is open to other users'
    marker = _read_owner_marker(path)
    if marker is None:
        return 'it has no owner marker'
    if marker['uid'] != os.getuid():
        return 'its owner marker names another user'
    if marker['pid'] != parent:
        return 'its owner is not this process\'s parent'
    if marker['start'] != _start_ticks(parent):
        return 'its owner marker names another process of the same PID (start time differs)'
    if not _scratch_vouched(path, device, inode, pid, nonce, deadline):
        return 'its owner wrote no voucher for this process (it was not started by the owner through the executor)'
    return None


def _adopt_scratch(text, parent, pid=None, patience=0.0):
    """(accepted {path: (device, inode)}, dropped [(entry number or None for the whole list, reason)]) for the variable `text` that the process `pid`
    (default: this one), a child of `parent`, was given. The reasons are fixed texts: nothing of `text` is repeated."""
    pid = os.getpid() if pid is None else pid
    try:
        data = json.loads(text)
    except (TypeError, ValueError):
        return {}, [(None, 'it is not JSON')]
    if not (isinstance(data, dict) and set(data) == {'nonce', 'dirs'} and type(data['nonce']) is str and re.fullmatch(HEX32, data['nonce'])
            and isinstance(data['dirs'], list)):
        return {}, [(None, 'it is not {nonce, dirs}')]
    accepted, dropped = {}, []
    deadline = time.monotonic() + patience                  # one deadline for the whole list: a voucher that never comes costs the patience once, not per entry
    for index, entry in enumerate(data['dirs']):
        if not (isinstance(entry, list) and len(entry) == 3 and type(entry[0]) is str and type(entry[1]) is int and type(entry[2]) is int):
            dropped.append((index, 'it is not [path, device, inode]'))
            continue
        reason = _scratch_entry_problem(entry[0], entry[1], entry[2], parent, pid, data['nonce'], deadline)
        if reason is None:
            accepted[entry[0]] = (entry[1], entry[2])
        else:
            dropped.append((index, reason))
    return accepted, dropped


def _inherit_scratch():
    text = os.environ.get(SCRATCH_ENV)          # read once, at import, like the latch
    if text is None:
        return ()
    accepted, dropped = _adopt_scratch(text, os.getppid(), os.getpid(), SCRATCH_VOUCHER_PATIENCE)
    with _REGISTRY.lock:
        _REGISTRY.scratch.update(accepted)
    for index, reason in dropped:
        sys.stderr.write(f'box.py: scratch {"list" if index is None else f"entry {index}"} from the parent is not taken over: {reason}\n')
    return tuple(dropped)


SCRATCH_DROPPED = _inherit_scratch()          # what this process was told about and refused: (entry number, reason), named on stderr as well


def _scratch_for_children():
    """The value of SCRATCH_ENV for a child of this process: the scratch directories THIS process made (its own pid and start time in the marker, still the
    recorded directory) with a fresh nonce, as JSON; '' when there is none."""
    with _REGISTRY.lock:
        recorded = sorted(_REGISTRY.scratch.items())
    mine = []
    for path, (device, inode) in recorded:
        marker = _read_owner_marker(path)
        try:
            info = os.lstat(path)
        except OSError:
            continue
        if marker is not None and marker['pid'] == os.getpid() and marker['start'] == _start_ticks(os.getpid()) \
                and (info.st_dev, info.st_ino) == (device, inode) and not stat.S_ISLNK(info.st_mode):
            mine.append([path, device, inode])
    return json.dumps({'nonce': secrets.token_hex(16), 'dirs': mine}, separators=(',', ':')) if mine else ''


def _lane_file_child(words):
    """Is the argv `/usr/bin/python3 -I -B <absolute file>`: the only shape of a child that imports box.py (the executor admits no other program that
    does), so the only one a voucher is written for."""
    return len(words) >= 4 and words[0] == _TRUSTED['interp'] and words[1:3] == ['-I', '-B'] and _abs_path(words[3])


def _sweep_dead_vouchers(directory):
    """Remove, in the scratch directory `directory` (a descriptor), every voucher and half-written voucher of a process that no longer exists."""
    for name in os.listdir(directory):
        for prefix in (SCRATCH_VOUCHER, '.oc-box-partial-'):
            if name.startswith(prefix) and name[len(prefix):].isdigit() and not os.path.exists(f'{PROC_PREFIX}{int(name[len(prefix):])}'):
                with contextlib.suppress(OSError):
                    os.unlink(name, dir_fd=directory)


def _remove_vouchers(held, pid):
    """The vouchers for `pid` still in the directories `held` ([path, device, inode]), removed through descriptors checked against the recorded directory."""
    for path, device, inode in held:
        directory = _open_recorded_dir(path, device, inode)
        if directory is None:
            continue
        try:
            for name in (f'{SCRATCH_VOUCHER}{pid}', f'.oc-box-partial-{pid}'):
                with contextlib.suppress(OSError):
                    os.unlink(name, dir_fd=directory)
        finally:
            os.close(directory)


def _vouch_for_child(child, pid, words):
    """Right after the executor started the child `pid` (the argv `words`) with the environment `child`: for a child that is `python3 -I -B <lane file>`,
    a voucher for that pid with the nonce of the list it was given, in each directory of the list. Every directory is opened with O_NOFOLLOW | O_DIRECTORY and
    compared with the recorded device and inode; the voucher is created and renamed through that descriptor (never through the path), and the vouchers of
    processes that are gone are swept. Returns the directories written ([path, device, inode]) so that they can be cleaned (best effort: a child that finds
    none drops its entries)."""
    held = []
    if not _lane_file_child(words):
        return held
    try:
        data = json.loads(child.get(SCRATCH_ENV) or 'null')
        nonce, listed = data['nonce'], data['dirs']
    except (ValueError, TypeError, KeyError):
        return held
    for path, device, inode in listed:
        directory = _open_recorded_dir(path, device, inode)
        if directory is None:
            continue
        partial = f'.oc-box-partial-{pid}'                 # written whole under another name and renamed, so a child never reads half a voucher
        try:
            with contextlib.suppress(OSError):
                _sweep_dead_vouchers(directory)
            with contextlib.suppress(OSError):
                os.unlink(partial, dir_fd=directory)
            fd = os.open(partial, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600, dir_fd=directory)
            try:
                os.write(fd, nonce.encode('ascii'))
            finally:
                os.close(fd)
            os.rename(partial, f'{SCRATCH_VOUCHER}{pid}', src_dir_fd=directory, dst_dir_fd=directory)     # replaces a left-over of an earlier process of the same pid
            held.append([path, device, inode])
        except OSError:
            with contextlib.suppress(OSError):
                os.unlink(partial, dir_fd=directory)           # on failure nothing half-written stays
        finally:
            os.close(directory)
    return held


def _remove_vouchers_when_done(proc, held):
    """The child's vouchers come out of the scratch directories when the child is waited on (`wait`, `poll`, and so `communicate` and `run_program`)."""
    if not held:
        return
    wait, poll = proc.wait, proc.poll

    def waited(*args, **kwargs):
        result = wait(*args, **kwargs)                     # a timeout raises: the child still runs, its voucher stays
        _remove_vouchers(held, proc.pid)
        return result

    def polled(*args, **kwargs):
        result = poll(*args, **kwargs)
        if result is not None:
            _remove_vouchers(held, proc.pid)
        return result
    proc.wait, proc.poll = waited, polled


def _protected(path):
    homes = {os.path.realpath(_TRUSTED['home'])}          # the account's home at import, whatever a test has patched since
    stores = [f'/run/user/{_TRUSTED["uid"]}/containers']
    for home in homes:
        stores += [home + '/.local/share/containers', home + '/.config/containers', home + '/.cache/containers']
    for home in homes:
        if path == home or home.startswith(path + '/'):
            guard_refuse(f'path {ascii(path)} is a home directory or above one')
    for store in stores:
        if path == store or path.startswith(store + '/') or store.startswith(path + '/'):
            guard_refuse(f'path {ascii(path)} is a Podman store or above one')


def _scratch_component_exists(path, current, is_top, known):
    """One component of a scratch path, looked at without following a link: False when it is not there (the rest of the path is not either), a refusal when it cannot be examined, is a link, or (the
    top directory) is not the user's or not the one that was made."""
    try:
        info = os.lstat(current)
    except FileNotFoundError:
        return False
    except OSError as exc:
        guard_refuse(f'scratch path {ascii(path)} cannot be examined: {exc.strerror}')
    if stat.S_ISLNK(info.st_mode):
        guard_refuse(f'scratch path {ascii(path)} has a link in it')
    if is_top:
        if info.st_uid != os.getuid():
            guard_refuse(f'scratch directory {ascii(current)} is not owned by the user')
        if known is not None and known != (info.st_dev, info.st_ino):
            guard_refuse(f'scratch directory {ascii(current)} is not the directory that was made')
    return True


def checked_scratch_path(path, *, registered=True):
    """`path` as given when it is a literal absolute path at or below a scratch directory this process made under /tmp,
    with no link on the way (each component is lstat'ed), still the directory that was made (device and inode), and nowhere
    near a home or a store."""
    if not isinstance(path, str) or '\0' in path or not path.startswith('/') or os.path.normpath(path) != path:
        guard_refuse(f'scratch path {ascii(path)} is not a normalised absolute path')
    tmp = system_tmp()
    if not path.startswith(tmp + '/'):
        guard_refuse(f'scratch path {ascii(path)} is not under {tmp}')
    parts = path[len(tmp) + 1:].split('/')
    if not SCRATCH_TOP.fullmatch(parts[0]):
        guard_refuse(f'scratch path {ascii(path)} is not below an oc-box-real-* or oc-box-scratch-* directory')
    top = tmp + '/' + parts[0]
    with _REGISTRY.lock:
        known = _REGISTRY.scratch.get(top)
    if registered and known is None:
        guard_refuse(f'scratch path {ascii(path)} is not below a scratch directory this process made')
    _protected(path)
    current = tmp
    for part in parts:
        current += '/' + part
        if not _scratch_component_exists(path, current, part == parts[0], known):
            break
    return path


@dataclasses.dataclass(frozen=True)
class ScratchStorage:
    """A throwaway Podman store (graph root, run root, tmp dir) below a scratch directory; `flags` is what a scratch call
    puts, literally, between `podman` and the subcommand."""
    top: str

    @property
    def root(self):
        return self.top + '/root'

    @property
    def runroot(self):
        return self.top + '/run'

    @property
    def tmpdir(self):
        return self.top + '/tmp'

    def flags(self):
        return ['--root', self.root, '--runroot', self.runroot, '--tmpdir', self.tmpdir]


def make_scratch_storage():
    top = make_scratch_dir('oc-box-scratch-')
    for name in ('run', 'tmp'):
        os.mkdir(top + '/' + name, 0o700)
    return ScratchStorage(top)


def remove_scratch_tree(path):
    """Remove a scratch directory this process made (a rootless store's subordinate ids need `podman unshare`): the pinned
    remover opens it on the host side with O_NOFOLLOW, compares device and inode with the ones recorded when it was made,
    and removes it by file descriptor. Only a recorded top-level scratch directory is touched."""
    checked_scratch_path(path)
    if os.path.dirname(path) != system_tmp():
        guard_refuse('only a scratch directory itself is removed, not something inside it')
    with _REGISTRY.lock:
        dev, ino = _REGISTRY.scratch[path]
    if os.path.lexists(path):
        run_command(host_command([PODMAN, 'unshare', HOST_PYTHON, '-I', '-B', '-c', REMOVER_CODE, path, str(dev), str(ino)]),
                    timeout=120)
        try:
            info = os.lstat(path)
        except FileNotFoundError:
            info = None
        if info is not None and (info.st_dev, info.st_ino) == (dev, ino):
            shutil.rmtree(path, ignore_errors=True)               # nothing of the subordinate ids left to need the host side
    with _REGISTRY.lock:
        _REGISTRY.scratch.pop(path, None)


FAKE_MARKER = b'oc-dashboard-fake-host'
# What a fake is: one of the templates of the test fixtures, exact bytes. A script is judged by the sha256 of its text with every path of a scratch
# directory of this process put back to `@P@` (the fixtures substitute their log, state and pid files); a script that is not one of these is not
# a fake, whatever it says in its first line or leaves out of its text. A new fake, or a changed one, is a new pin in review.
FAKE_TEMPLATES = types.MappingProxyType({
    '25bc023be07d8aebebf02d37217a20a977734290f50b8244a92c9cb3a45c3d19': 'the fake distrobox-host-exec: runs what follows it (tests/box_support.py FAKE_WRAPPER, the guard tests, quiet_fake_host)',
    '6d734ec2f708a7ed34a8ae47f4dfe47f9c844a59fdfc3387f2d379de8cb467c8': 'a fake wrapper that runs its command as a child, not by exec (tests/test_box_hardening.py NOEXEC_WRAPPER)',
    '7ba22d70b7aaf91f917f9865ea7534a5303bbc1a7c2627e05c8f4b650ebd8df2': 'a fake wrapper that reads its standard input first (tests/test_box_hardening.py: the Y/n prompt of the real one)',
    '3c880744d6d842d69dbe8a5b80151422d2e6b52def10dfe7758d6cf0d2b66162': 'a fake Podman that does nothing and succeeds (tests/box_support.py quiet_fake_host)',
    'eb58fd3a0de8d0f85b6689ed7089e7e758a8c2b2fa8373d87c69d8a928bd0475': 'the fake Podman of the launcher tests (tests/box_support.py FAKE_PODMAN: conf, state and log files)',
    '51f1af4444d3e41baf3bb333852d6c26dfb5e50362e945a0e0a27cdc9a0ff03c': 'the fake Podman of the guard tests (tests/test_podman_guard.py FAKE_PODMAN: log, answer, status and iidfile)',
    'd24b95abb45dac951a24b445668687b812a2bd23d99c8080daff156a7491cb9b': 'a fake Podman that starts a child and waits (tests/test_box_hardening.py: the group kill)'})
_SCRATCH_PATH_IN_TEXT = re.compile(rb"/tmp/oc-box-(?:scratch|real)-[A-Za-z0-9_]+(?:/[^\s'\"$;|&)<>`\\]*)?")


def fake_template_digest(data):
    """sha256 of a fake's bytes with the scratch paths of the substitution put back to a placeholder."""
    return hashlib.sha256(_SCRATCH_PATH_IN_TEXT.sub(b'@P@', data)).hexdigest()


def _fake_script_ok(path):
    """A fake is a small script of this process in a scratch directory that carries the marker and is one of FAKE_TEMPLATES. Returns (device, inode)."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    except OSError as exc:
        guard_refuse(f'fake {ascii(path)} cannot be opened: {exc.strerror}')
    try:
        info = os.fstat(fd)
        data = os.read(fd, 256 * 1024 + 1) if stat.S_ISREG(info.st_mode) else b''
    except OSError:
        data, info = b'', os.fstat(fd)
    finally:
        os.close(fd)
    if not stat.S_ISREG(info.st_mode) or len(data) > 256 * 1024 or not data.startswith(b'#!') or FAKE_MARKER not in data[:400]:
        guard_refuse(f'{ascii(path)} is not a small script marked {FAKE_MARKER.decode()}')
    digest = fake_template_digest(data)
    if info.st_uid != os.getuid() or digest not in FAKE_TEMPLATES:
        guard_refuse(f'{ascii(path)} is not one of the fake templates (sha256 {digest}, scratch paths as @P@) or is not the user\'s')
    return (info.st_dev, info.st_ino)


@contextlib.contextmanager
def fake_host(wrapper, podman, *, code_sha256=(), treehash=None):
    """The one fixture that lets a test stand a fake in for the host: `wrapper` (a program that takes the place of
    distrobox-host-exec and runs what follows its `env -i NAME=value ...` words) and `podman` (what /usr/bin/podman becomes
    in the argv), both small marked scripts inside scratch directories this process made (recorded by device and inode, and judged
    again at every start), plus the sha256 of any `-c` code the fake runs, which must be one of box.py's pinned hashes or the
    tree hasher's text given as `treehash` (a scratch file and its sha256). Nothing else replaces the engine, the wrapper or the hashers."""
    ids = {}
    for fake in (wrapper, podman):
        checked_scratch_path(str(fake))
        ids[str(fake)] = _fake_script_ok(str(fake))
    pinned = set(_CODE_HASHES.values())
    if treehash:
        checked_scratch_path(str(treehash[0]))                  # its text is read (and its sha256 and its words judged) when the hasher runs: treehash_source
        if not re.fullmatch(HEX64, str(treehash[1])):
            guard_refuse('the fake tree hasher is named by a sha256')
        pinned.add(treehash[1])
    if not set(code_sha256) <= pinned:
        guard_refuse('a fake host runs only code whose sha256 is one of box.py\'s pinned hashes or the fake tree hasher\'s')
    with _REGISTRY.lock:
        previous = _REGISTRY.fake
        _REGISTRY.fake = {'wrapper': str(wrapper), 'engine': str(podman), 'code': frozenset(code_sha256), 'ids': ids,
                          'treehash': (str(treehash[0]), treehash[1]) if treehash else None}
    try:
        yield
    finally:
        with _REGISTRY.lock:
            _REGISTRY.fake = previous


def _fake_still_ok(words):
    """Before a process that is the fake wrapper or the fake engine starts: the file is still the one recorded (same device and inode,
    no link) and still passes the fake rules."""
    fake = _REGISTRY.fake
    if not fake or not (set(words[:40]) & {fake['wrapper'], fake['engine']}):
        return
    for path, ident in fake['ids'].items():
        try:
            info = os.lstat(path)
        except OSError:
            guard_refuse(f'fake {ascii(path)} is gone')
        if stat.S_ISLNK(info.st_mode) or (info.st_dev, info.st_ino) != ident:
            guard_refuse(f'fake {ascii(path)} is not the file that was recorded')
        _fake_script_ok(path)


def _dispatch():
    fake = _REGISTRY.fake
    return fake['wrapper'] if fake else _TRUSTED['dispatch']


def _podman_program():
    fake = _REGISTRY.fake
    return fake['engine'] if fake else _TRUSTED['engine']


def _words(argv):
    try:
        words = list(argv)
    except TypeError:
        guard_refuse('the argv is not a sequence')
    if not words:
        guard_refuse('the argv is empty')
    for word in words:
        # an exact str, never a subclass: Popen turns a word into bytes with the word's OWN encode(), so a subclass is judged by its text and run as whatever
        # its encode() returns
        if type(word) is not str or '\0' in word:
            guard_refuse('every argv word is an exact str (not a subclass) without NUL')
    return words


def _option(token):
    """(name, value) of an option token; a name with blanks (`--all `, ` -a`) is refused, never read as something else."""
    name, eq, value = token.partition('=')
    if name != name.strip() or re.search(r'\s', name):
        guard_refuse(f'option {ascii(token)} has blanks in its name')
    return name, (value if eq else None)


# Which options of a Podman call may be given more than once (S-P3-1 a). Podman reads a repeated single-value option as "the last one wins", so a second `--pull`, `--network`, `--memory` or `--file` after the
# one the guard judged would replace it; every option that is not a list is refused when repeated, for every subcommand. The list options are the ones whose repeat ADDS an entry and is judged entry by entry:
# an environment variable, a mount, a label, a tmpfs, a security option, a dropped capability, a build argument, a build tag, a commit change and a `ps`/`images` filter.
_REPEATABLE = {
    'run': frozenset(('--env', '--volume', '--label', '--tmpfs', '--security-opt', '--cap-drop')),
    'build': frozenset(('--label', '--tag', '--build-arg')),
    'commit': frozenset(('--change',)),
    'ps': frozenset(('--filter',)), 'images': frozenset(('--filter',)),
}
_REPEATABLE['create'] = _REPEATABLE['run']
_SHORT_OPTIONS = {'-m': '--memory', '-w': '--workdir', '-i': '--interactive', '-q': '--quiet', '-a': '--all', '-e': '--env', '-v': '--volume', '-c': '--change'}
_SHORT_BY_CALL = {'build': {'-f': '--file', '-t': '--tag'}, 'rm': {'-f': '--force', '-t': '--time'}, 'rmi': {'-f': '--force'},
                  'ps': {'-f': '--filter'}, 'images': {'-f': '--filter'}}


def _canonical_option(name, option):
    return _SHORT_BY_CALL.get(name, {}).get(option) or _SHORT_OPTIONS.get(option) or ('--format' if option == '-f' else option)


def _no_repeats(options, name):
    allowed = _REPEATABLE.get(name, frozenset())
    seen = set()
    for option, _ in options:
        canonical = _canonical_option(name, option)
        if canonical in seen and canonical not in allowed:
            guard_refuse(f'`{name}` is given {ascii(canonical)} twice: the last one would win in Podman, and the guard judged the first (only a list option may repeat)')
        seen.add(canonical)


def _take_long_option(tail, i, option, value, table, name, options):
    """The `--option[=value]` at tail[i]: appended to `options` with its value (the next word when it takes one and none is attached); the index after what was read."""
    token = tail[i]
    kind = table.get(option)
    if kind is None:
        guard_refuse(f'option {ascii(token)} is not one `{name}` takes here')
    if kind == 'b':
        if value is not None and value not in ('true', 'false'):
            guard_refuse(f'option {ascii(token)} takes no value')
    elif value is None:
        i += 1
        if i >= len(tail):
            guard_refuse(f'option {ascii(token)} needs a value')
        value = tail[i]
    options.append((option, value))
    return i + 1


def _take_short_options(tail, i, table, name, state_changing, options):
    """The `-abc` at tail[i], each letter an option of `table` (a letter that takes a value takes the rest of the word or the next word); the index after what was read."""
    token = tail[i]
    letters = token[1:]
    for index, letter in enumerate(letters):
        short = '-' + letter
        kind = table.get(short)
        if state_changing and ALL_FLAG.fullmatch(short):
            guard_refuse(f'`{name}` is never given {ascii(token)} (no --all, --latest or -l: it names its targets)')
        if kind is None:
            guard_refuse(f'option {ascii(short)} (in {ascii(token)}) is not one `{name}` takes here')
        if kind == 'b':
            options.append((short, None))
            continue
        attached = letters[index + 1:]
        if attached:
            options.append((short, attached))
        else:
            i += 1
            if i >= len(tail):
                guard_refuse(f'option {ascii(short)} needs a value')
            options.append((short, tail[i]))
        break
    return i + 1


def _take_positional(tail, i, first_positional_ends, positionals):
    """Take the positional at `tail[i]`, or with `first_positional_ends` the whole rest (the in-box command), into `positionals`; the index after it, or None when the rest was taken."""
    if first_positional_ends:
        positionals.extend(tail[i:])
        return None
    positionals.append(tail[i])
    return i + 1


def _refuse_all_flag(name, state_changing, option, token):
    """`-a`, `--all`, `--latest` and `-l` are refused, by name, in a state-changing subcommand: it names its targets."""
    if state_changing and ALL_FLAG.fullmatch(option):
        guard_refuse(f'`{name}` is never given {ascii(token)} (no --all, --latest or -l: it names its targets)')


def _parse(tail, table, *, name, state_changing=False, first_positional_ends=False):
    """Split `tail` into options and positionals by `table` ({option: 'b' boolean | 'v' takes a value}). An option that is
    not in the table is refused (so is `-a`/`--all`/`--latest`/`-l` in a state-changing subcommand, by name, first).
    Returns ([(option, value)], positionals); with `first_positional_ends` the rest after the first positional is returned
    untouched (the in-box command of run and create)."""
    options, positionals = [], []
    i = 0
    while i < len(tail):
        token = tail[i]
        if token == '--':
            positionals.extend(tail[i + 1:])
            break
        if not token.startswith('-') or token == '-':
            i = _take_positional(tail, i, first_positional_ends, positionals)
            if i is None:
                break
            continue
        option, value = _option(token)
        _refuse_all_flag(name, state_changing, option, token)
        if option.startswith('--'):
            i = _take_long_option(tail, i, option, value, table, name, options)
        else:
            i = _take_short_options(tail, i, table, name, state_changing, options)
    _no_repeats(options, name)
    return options, positionals


def _own_container(target):
    """A container this process created (name or full ID, recorded after Podman confirmed the create) or a session's box
    (its name is recorded when the session starts or is reaped)."""
    if not isinstance(target, str) or target.startswith('-'):
        guard_refuse(f'target {ascii(target)} is not a container name or ID')
    with _REGISTRY.lock:
        if target in _REGISTRY.names or target in _REGISTRY.containers:
            return
    guard_refuse(f'target {ascii(target)} is not a container this process created')


def _removable_container(target):
    """A container this process created OR a reaper-discovered container of a stale session (removal only)."""
    if not isinstance(target, str) or target.startswith('-'):
        guard_refuse(f'target {ascii(target)} is not a container name or ID')
    with _REGISTRY.lock:
        if target in _REGISTRY.names or target in _REGISTRY.containers or target in _REGISTRY.reap_only:
            return
    guard_refuse(f'target {ascii(target)} is not a container this process created')


def _own_tag(tag):
    return bool(BUILD_TAG_OK.fullmatch(tag) or PRODUCTION_TAG.fullmatch(tag) or PROBE_TAG.fullmatch(tag))


def _built_image(target):
    """An image ID this process built or committed (from the build's own output), or a tag a build of this process made."""
    with _REGISTRY.lock:
        if target in _REGISTRY.images or target in _REGISTRY.tags:
            return
    guard_refuse(f'image {ascii(target)} was not built by this process')


def _removable_image(target):
    """An image or tag this process built (including cleanup-only custody from a refused post-build confinement check)."""
    with _REGISTRY.lock:
        if target in _REGISTRY.images or target in _REGISTRY.tags or target in _REGISTRY.cleanup_images:
            return
    guard_refuse(f'image {ascii(target)} was not built by this process')


def _need(count, positionals, name, *, exact=True):
    if (len(positionals) != count) if exact else (len(positionals) < count):
        guard_refuse(f'`{name}` takes {"exactly" if exact else "at least"} {count} target(s), not {len(positionals)}')


def _check_rm(tail, name):
    options, targets = _parse(tail, {'-f': 'b', '--force': 'b', '--ignore': 'b', '-t': 'v', '--time': 'v'}, name=name,
                              state_changing=True)
    for option, value in options:
        if option in ('-t', '--time') and not re.fullmatch(DIGITS_1_4, value or ''):
            guard_refuse('`rm --time` takes a number of seconds')
    _need(1, targets, name, exact=False)
    for target in targets:
        _removable_container(target)
    return tuple(targets)


def _check_rmi(tail, name):
    """Never --force (which removes every name of an image and every container that uses it): a plain `rmi` is refused by
    Podman itself while another name or a container holds the image. Only an image or tag this process built; the production
    tags are never removed."""
    _, targets = _parse(tail, {}, name=name, state_changing=True)
    _need(1, targets, name, exact=False)
    for target in targets:
        if PRODUCTION_TAG.fullmatch(target):
            guard_refuse('the production tags are never removed by this lane')
        _removable_image(target)


def _check_start(tail, name):
    _, targets = _parse(tail, {'--attach': 'b', '--interactive': 'b', '-i': 'b'}, name=name, state_changing=True)
    _need(1, targets, name)
    target = targets[0]
    _own_container(target)
    with _REGISTRY.lock:
        if _is_egress_container_name(target):
            ok = False
        elif target in _REGISTRY.egress_cids:
            egress_name = _REGISTRY.egress_cids[target]
            ok = _REGISTRY.verified_egress.get(egress_name) == target
        else:
            ok = True
    if not ok:
        guard_refuse(f'confined egress container {ascii(target)} must be started by its verified container ID')


def _check_init(tail, name):
    _, targets = _parse(tail, {}, name=name, state_changing=True)
    _need(1, targets, name)
    _own_container(targets[0])


def _read_only(table, *, targets=None):
    def check(tail, name):
        options, positionals = _parse(tail, table, name=name)
        if targets == 0:
            _need(0, positionals, name)
        elif targets == 1:
            _need(1, positionals, name)
        elif targets == 'many':
            _need(1, positionals, name, exact=False)
        for target in positionals:
            if not IMAGE_REF.fullmatch(target):
                guard_refuse(f'target {ascii(target)} is not a name, tag or ID')
        for option, value in options:
            if option == '--type' and value not in ('container', 'image'):
                guard_refuse('`inspect --type` is container or image')
    return check


def _check_pull():
    """No pull: direct host registry pulls are refused in this lane; trusted digest-pinned bases are stocked outside box.py."""
    guard_refuse(NETWORKED_REFUSAL + ' (asked for: pull; direct host registry pulls are refused in this lane)')


def _check_tag(tail, name):
    """Onto a dashboard tag only an image this process built (so `tag <anything> <dashboard tag>` cannot move a tag onto a
    foreign image, whose ID a later removal could then name)."""
    _, positionals = _parse(tail, {}, name=name)
    _need(2, positionals, name)
    if not _IMAGE_ID.fullmatch(positionals[0]):
        guard_refuse('only an image ID is tagged')
    _built_image(positionals[0])
    if not _own_tag(positionals[1]):
        guard_refuse(f'tag {ascii(positionals[1])} is not one of the dashboard\'s own tags')


def _check_commit(tail, name):
    _, positionals = _parse(tail, {'--change': 'v', '-c': 'v', '-q': 'b', '--quiet': 'b'}, name=name)
    _need(1, positionals, name)
    _own_container(positionals[0])


def _network_ok(value):
    """A box or a build has no network: `--network=none` and nothing else (no networked step runs until the egress relay lands, docs/prds/prd_l1.md). There is no fixture, no flag and no
    environment variable that admits another network: the controls of the tests that reached the host are gone with the last door (no-network round 2)."""
    return value == 'none'


def _one_network_none(options, name):
    """Exactly one `--network` word and it is `none`: a `run`, `create` or `build` that names no network would get the default of the engine's configuration, and one that names two is not read the way Podman reads it
    (containers.conf also pins `netns = "none"`, so the default is no network whatever a call omits; this is the second hold)."""
    networks = [value for option, value in options if option == '--network']
    if networks != ['none']:
        guard_refuse(NETWORKED_REFUSAL + f' (`{name}` names {len(networks)} --network words: exactly one, `--network=none`, is required)')


RUN_OPTIONS = {
    '--rm': 'b', '--read-only': 'b', '--no-hosts': 'b', '--http-proxy': 'b', '-i': 'b', '--interactive': 'b', '--rootfs': 'b',
    '--pull': 'v', '--cap-drop': 'v', '--security-opt': 'v', '--tmpfs': 'v', '--pids-limit': 'v', '--memory': 'v', '-m': 'v',
    '--timeout': 'v', '-w': 'v', '--workdir': 'v', '--name': 'v', '--label': 'v', '--env': 'v', '-e': 'v', '-v': 'v',
    '--volume': 'v', '--network': 'v', '--shm-size': 'v', '--entrypoint': 'v',
    '--stop-signal': 'v', '--stop-timeout': 'v'}
BUILD_OPTIONS = {'--iidfile': 'v', '--pull': 'v', '--no-cache': 'b', '--layers': 'b', '--network': 'v', '--no-hosts': 'b', '--http-proxy': 'b',
                 '--label': 'v', '--tag': 'v', '-t': 'v', '--file': 'v', '-f': 'v', '--build-arg': 'v'}
MOUNT_OPTIONS = frozenset(('ro', 'rw', 'z', 'Z', 'O'))


def _workdir_ok(path):
    """A directory a build reads: below a scratch directory this process made, or below <persistent>/build."""
    if not isinstance(path, str) or not path.startswith('/'):
        guard_refuse(f'{ascii(path)} is not an absolute path')
    build = os.path.join(_TRUSTED['persistent'], 'build')
    if path == build or path.startswith(build + '/'):
        if os.path.normpath(path) != path:
            guard_refuse(f'{ascii(path)} is not normalised')
        return
    checked_scratch_path(path)


def _known_source(source):
    """A step's mount source, judged again against what the guard bound at import (not the patchable anchors check_run_args
    reads): the persistent directory, the application directory, or a scratch directory this process made."""
    real = os.path.realpath(source)
    if real != source:
        guard_refuse(f'mount source {ascii(source)} is reached through a link')
    app = os.path.join(_TRUSTED['repo'], 'apps', 'dashboard')
    if source == app or source == _TRUSTED['persistent'] or source.startswith(_TRUSTED['persistent'] + '/'):
        return
    checked_scratch_path(source)


def _step_sources_known(tail):
    for index, word in enumerate(tail[:-1]):
        if word == '-v':
            _known_source(tail[index + 1].split(':')[0])


def _extract_egress_security(tail):
    """Extract `(mcs_level, seccomp_path)` from `--security-opt` pairs in `tail`, or None if absent."""
    mcs, seccomp = '', ''
    for index, word in enumerate(tail[:-1]):
        if word != '--security-opt':
            continue
        value = tail[index + 1]
        match = _MCS_OPT_RE.fullmatch(value)
        if match:
            mcs = match.group(1)
        elif value.startswith(SECCOMP_OPT_PREFIX):
            seccomp = value[len(SECCOMP_OPT_PREFIX):]
    if mcs and seccomp:
        return (mcs, seccomp)
    return None


def _egress_dirs_for_session(egress, session_id, with_shim=False):
    root = pathlib.Path(os.path.realpath(default_persistent())) / 'scratch' / session_id / 'egress'
    return egress.EgressDirs(
        root=root,
        sock_dir=root / 'sock',
        ctrl_dir=root / 'ctrl',
        nonce_dir=root / 'nonce',
        pkg_dir=root / 'pkg',
        shim_dir=root / 'shim',
        seccomp_path=root / 'seccomp.json',
        shim_pkg_dir=(root / 'shim-pkg') if with_shim else None,
        shim_ready_dir=(root / 'shim-ready') if with_shim else None,
    )


def _opt_value(tail, flag):
    for i in range(len(tail) - 1):
        if tail[i] == flag:
            return tail[i + 1]
    return ''


def _expected_egress_create(egress, name, tail, image_id, mcs, seccomp):
    if _RELAY_CONTAINER_NAME.fullmatch(name):
        session_id = name[len(RELAY_NAME_PREFIX):]
        step = _opt_value(tail, '--step')
        dirs = _egress_dirs_for_session(egress, session_id, with_shim=False)
        if step not in egress.DASHBOARD_ALLOWLISTS or seccomp != str(dirs.seccomp_path):
            return None
        return egress.build_relay_create_args(step, image_id, session_id, f'{LABEL_KEY}={session_id}', dirs, mcs)
    session_id = name[len(SHIM_NAME_PREFIX):]
    port_text = _opt_value(tail, '--listen-port')
    dirs = _egress_dirs_for_session(egress, session_id, with_shim=True)
    if not port_text.isdigit() or seccomp != str(dirs.seccomp_path):
        return None
    return egress.build_shim_create_args(image_id, session_id, f'{LABEL_KEY}={session_id}', dirs, mcs, int(port_text))


def _egress_container_for(tail):
    """Accept ONLY the exact closed `create` argv of a confined Placement 4-D relay or build shim container."""
    name = _opt_value(tail, '--name')
    egress_sec = _extract_egress_security(tail)
    if not name or egress_sec is None:
        return None
    if not (_RELAY_CONTAINER_NAME.fullmatch(name) or _SHIM_CONTAINER_NAME.fullmatch(name)):
        return None
    image_id = next((w for w in tail if _IMAGE_ID.fullmatch(w)), '')
    if not image_id:
        return None
    with _REGISTRY.lock:
        if image_id not in _REGISTRY.egress_images:
            return None
    mcs, seccomp = egress_sec
    try:
        egress = import_lane('egress')
        expected = _expected_egress_create(egress, name, tail, image_id, mcs, seccomp)
    except (BoxError, ValueError):
        return None
    if expected is None or ['create', *tail] != expected:
        return None
    _step_sources_known(tail)
    return name


def _step_for(tail):
    """The step whose closed grammar (STEPS, the mount slots, check_run_args) accepts this `create`, or None."""
    session_id = ''
    node_root = None
    for index, word in enumerate(tail[:-1]):
        if word == '--name':
            match = _SESSION.fullmatch(tail[index + 1])
            session_id = match.group(1) if match else ''
        elif word == '-v' and tail[index + 1].split(':')[1:2] == [NODE_DESTINATION]:
            node_root = tail[index + 1].split(':')[0]
    if not session_id:
        return None
    egress_sec = _extract_egress_security(tail)
    for step in STEPS:
        try:
            check_run_args(['create', *tail], step=step, session=session_id, node_root=node_root, egress_security=egress_sec)
            _step_sources_known(tail)
            return step
        except BoxError:
            continue
        except OSError:
            continue
    return None


def _check_run(tail, name, scratch):
    options, rest = _parse(tail, RUN_OPTIONS, name=name, state_changing=True, first_positional_ends=True)
    if name == 'create' and (_step_for(tail) is not None or _egress_container_for(tail) is not None):
        return [value for option, value in options if option == '--name']
    names = [v for o, v in options if o == '--name']
    flags = {o for o, _ in options}
    _check_run_head(name, options, names, flags)
    for option, value in options:
        _check_run_option(name, option, value)
    _one_network_none(options, name)
    _check_run_image(name, rest, flags, scratch)
    return names


def _check_run_head(name, options, names, flags):
    """The name, the pull policy and the dropped capabilities of a generic run or create."""
    if len(names) > 1 or any(not (PROBE_NAME.fullmatch(v) or _SESSION.fullmatch(v)) for v in names):
        guard_refuse(f'`{name} --name` is one name with the prefix {NAME_PREFIX} and a random 128-bit suffix')
    if ('--pull', 'never') not in options:
        guard_refuse(f'`{name}` is given --pull=never (nothing is pulled by a box)')
    if ('--cap-drop', 'all') not in options:
        guard_refuse(f'`{name}` is given --cap-drop=all')
    if name == 'create' and not names:
        guard_refuse('`create` names its container (--name) so that it can be removed by that name')
    if name == 'run' and not names and '--rm' not in flags:
        guard_refuse('`run` without --name needs --rm: a container nobody can name would stay')


def _check_volume(value):
    """A `-v SRC:DST[:OPTIONS]` of a generic run: absolute paths, the closed option letters, a source below a scratch directory of this process."""
    parts = value.split(':')
    if len(parts) not in (2, 3) or not parts[0].startswith('/') or not parts[1].startswith('/'):
        guard_refuse(f'mount {ascii(value)} is SRC:DST[:OPTIONS] with absolute paths (never a Podman volume)')
    if len(parts) == 3 and (not parts[2] or set(parts[2].split(',')) - MOUNT_OPTIONS):
        guard_refuse(f'mount options {ascii(parts[2])} are not ro, rw, z, Z or O')
    checked_scratch_path(parts[0])


def _check_run_option(name, option, value):
    """One option of a generic run or create (an option is on one of the two lists below at most)."""
    _check_run_isolation_option(name, option, value)
    _check_run_signal_option(name, option, value)


def _check_run_isolation_option(name, option, value):
    """The options that decide what the box can reach: network, proxy, root file system, privileges, mounts."""
    if option == '--network' and not _network_ok(value):
        guard_refuse(NETWORKED_REFUSAL + f' (`{name} --network={ascii(value)}`)')
    elif option == '--http-proxy' and value != 'false':
        guard_refuse(f'`{name} --http-proxy` is `--http-proxy=false` (no host proxy variable enters a box)')
    elif option == '--read-only' and value not in (None, 'true'):
        guard_refuse(f'`{name} --read-only={ascii(value)}`: the root file system of a box is read-only')
    elif option == '--security-opt' and value != 'no-new-privileges':
        guard_refuse(f'`{name} --security-opt={ascii(value)}`: no-new-privileges only')
    elif option in ('-v', '--volume'):
        _check_volume(value)


def _check_run_signal_option(name, option, value):
    """The stop signal and timeout, and the tmpfs, of a generic run or create."""
    if option == '--stop-signal' and value != STOP_SIGNAL:
        guard_refuse(f'`{name} --stop-signal={ascii(value)}`: {STOP_SIGNAL} only (the annotation the read-back expects follows from it)')
    elif option == '--stop-timeout' and value != str(STOP_TIMEOUT):
        guard_refuse(f'`{name} --stop-timeout={ascii(value)}`: {STOP_TIMEOUT} only (the annotation the read-back expects follows from it)')
    elif option == '--tmpfs' and not re.fullmatch(r'/[A-Za-z0-9._/-]*(:[A-Za-z0-9=,]+)?', value or ''):
        guard_refuse('--tmpfs takes a path and plain options')


def _check_run_image(name, rest, flags, scratch):
    if not rest or (not IMAGE_REF.fullmatch(rest[0]) and '--rootfs' not in flags):
        guard_refuse(f'`{name}` needs an image first after its options')
    if '--rootfs' in flags:
        if not scratch:
            guard_refuse('--rootfs is for scratch calls only')
        checked_scratch_path(rest[0])


CONTAINERFILE_LIMIT = 1024 * 1024
_PARSER_DIRECTIVE = re.compile(r'^[ \t]*#[ \t]*(syntax|escape)[ \t]*=', re.IGNORECASE | re.MULTILINE | re.ASCII)
# A line continuation, as the builder reads it: a backslash, optional blanks, the end of the line; comment lines and empty lines in between are the builder's to skip, so the words below are searched with that gap
# allowed between ANY two of their characters (`--net\` newline `work`), not in the structure of the file.
_CONTINUATION_GAP = r'(?:\\[ \t]*\r?\n(?:[ \t]*(?:#[^\n]*)?\r?\n)*[ \t]*)?'
_REFUSED_WORDS = tuple(re.compile(_CONTINUATION_GAP.join(re.escape(c) for c in word), re.IGNORECASE | re.ASCII) for word in ('--network', '--security'))
_BLANK_AFTER_CONTINUATION = re.compile(r'\\[ \t]*\r?\n[ \t]*\r?\n')
_REMOTE_SOURCE = re.compile(r'(?:[a-z][a-z0-9+.\-]*://|git@)', re.IGNORECASE | re.ASCII)
_PINNED_IMAGE = re.compile(r'[^ \t@$]+@sha256:[0-9a-f]{64}|(?:sha256:)?[0-9a-f]{64}', re.ASCII)
_STAGE_NUMBER = re.compile(r'0|[1-9]\d{0,3}', re.ASCII)               # a stage number as the builder reads it: ASCII digits, no leading zero (`00` and full-width digits are no number)
_STAGE_ALIAS = re.compile(r'[a-z][a-z0-9_.-]*', re.ASCII)       # a stage name as the builder allows it


# The one heredoc form the committed Containerfiles use: `RUN [--mount=...] <<'TAG'`. Its body is shell text: a line continuation inside it is the shell's, and an instruction keyword at the start of one of its lines is not an
# instruction. Nothing else is a heredoc to this reader (an unquoted or `<<-` form is read as ordinary lines, so every line of it is judged as an instruction line, which can only refuse more).
_HEREDOC_RUN = re.compile(r"RUN(?:[ \t]+--mount=[^ \t]+)*[ \t]+<<'([a-z_]\w*)'", re.IGNORECASE | re.ASCII)


def _instruction_lines(text):
    """(instructions, problem). The instruction lines of a Containerfile, one per physical line, with no continuation joined: a line that ends in a backslash outside a heredoc body is refused, so `AD\\` newline `D https://...`,
    `FR\\` newline `OM remote`, a URL or an option split over two lines cannot be read differently by the builder (which deletes the backslash and the newline and joins the text with nothing between).
    Comment and empty lines are skipped. A heredoc is the form above and nothing else (`COPY <<EOF`, `ADD <<EOF`, an unquoted or `<<-` form: any `<<` on another instruction line is refused, since the builder gives COPY and ADD
    heredocs too and a body the guard did not recognise would be read as instructions, or one it recognised wrongly would hide them). Its body is skipped for the instruction rules, may carry continuations, ends only at a line
    that is EXACTLY the tag (the builder needs the exact line: a stripped match could end the body here while the builder is still inside it), and the end of the file inside a body is refused."""
    lines, body = [], None
    for raw in text.split('\n'):
        stripped = raw.strip(_BLANKS)
        if body is not None:
            if raw.rstrip('\r') == body:
                body = None
            continue
        if not stripped or stripped.startswith('#'):
            continue
        if stripped.endswith('\\'):
            return lines, 'it has a line continuation outside a heredoc body (an instruction, a URL or an option split over lines is read differently by the builder)'
        lines.append(stripped)
        found = _HEREDOC_RUN.fullmatch(stripped)
        if found:
            body = found.group(1)
        elif '<<' in stripped:
            return lines, 'it has a heredoc (`<<`) that is not `RUN <<\'TAG\'`'
    if body is not None:
        return lines, 'it ends inside a heredoc body'
    return lines, None


def _earlier_stage(source, stages, froms):
    """`--from=SOURCE` of a COPY or a RUN --mount names a stage that is already built: a number below the index of the current stage (the stages before it), or an alias of one of those. `stages` maps an alias to its
    stage's index; `froms` is the number of FROM lines read so far (the current stage is number `froms - 1`)."""
    if _STAGE_NUMBER.fullmatch(source):
        return int(source) < froms - 1
    return source in stages and stages[source] < froms - 1


def containerfile_problem(data):
    """Why a Containerfile may not be built, or None. A guard that rebuilds the builder's parser is wrong wherever the two differ, so the rules that matter most do not parse: they fail closed on the text.

    Refused without parsing: text that is not ASCII (both committed Containerfiles are ASCII); a byte-order mark and every other control, format or line-separator character (the builder drops a BOM and splits lines differently from `str.splitlines`; only `\\n`,
    a tab and a `\\r` before `\\n` remain); the words `--network` and `--security` ANYWHERE (case-insensitive, also split by a line continuation), so a RUN with either option cannot be hidden by the structure of the file (the
    build's own `--network=none` does not bind a per-instruction option); an empty or blank line right after a line-continuation backslash (the builder skips it and goes on); a parser directive (`# syntax=` fetches a
    front end, `# escape=` changes the continuation character) at any line start.

    Refused with the best parse the guard has, on top of that (one physical line is one instruction: a line continuation is refused outside the body of a `RUN <<'TAG'` heredoc, where the committed files use them, so an
    instruction, a URL or an option cannot be split in a way the builder joins differently): an `ADD` or a `COPY` that fetches (a `scheme://` or `git@` source, a `.git` source, `--checksum`, `--keep-git-dir`, or a `$` that could name one), a `FROM` that is not
    `scratch`, an earlier stage or an image pinned by digest (or a local image ID), a `COPY --from` that is not an earlier stage or a number, a `RUN` option that is not the one `--mount` the committed
    Containerfile uses (`type=bind,from=<earlier stage>,source=/,target=/ctx,ro`: no cache, tmpfs, secret or ssh mount, no second option), and a `COPY` or `ADD` option that is not on the closed list, has no value or has
    a quote or an escape in it. Text that is not ASCII is refused before anything is parsed, and every blank, split and pattern of the parse is ASCII (space and tab). The committed Containerfiles of images.py (a pinned `FROM`, `COPY` into a `scratch` stage, `RUN --mount=type=bind,from=<stage>`) pass."""
    try:
        text = data.decode('ascii')
    except UnicodeDecodeError:
        return 'it is not ASCII text (both committed Containerfiles are ASCII, and a Unicode space or letter is read differently by the builder and by a guard written in Python)'
    problem = _character_problem(text) or _text_problem(text)
    if problem:
        return problem
    instructions, problem = _instruction_lines(text)
    if problem:
        return problem
    stages, froms = {}, 0
    for line in instructions:
        words, onbuild = _without_onbuild(containerfile_words(line))
        if not words:
            continue
        instruction = words[0].upper()
        problem = _instruction_problem(instruction, words[1:], line, onbuild, stages, froms)
        if problem:
            return problem
        if instruction == 'FROM':
            froms += 1
    return None


def _character_problem(text):
    """The first character that is not plain text of a Containerfile: a control, a format or a line-separator character, or a carriage return that does not end a line."""
    for index, char in enumerate(text):
        if char in '\n\t' or (char == '\r' and text[index + 1:index + 2] == '\n'):
            continue
        if char == '\r':
            return 'it has a carriage return that does not end a line'
        if unicodedata.category(char) in ('Cc', 'Cf', 'Zl', 'Zp'):
            return f'it has the character U+{ord(char):04X} (a byte-order mark, a control, a format or a line-separator character)'
    return None


def _text_problem(text):
    """What is refused in the text as such, with no parse: the two RUN option words, a blank line after a continuation, a parser directive."""
    for pattern in _REFUSED_WORDS:
        found = pattern.search(text)
        if found:
            return f'it names {ascii(found.group(0)[:2] + found.group(0)[2:].lower())[:30]} (no Containerfile may carry a RUN network or security option, so neither word may appear in the text)'
    if _BLANK_AFTER_CONTINUATION.search(text):
        return 'it has an empty line right after a line continuation'
    if _PARSER_DIRECTIVE.search(text):
        return 'it carries a parser directive (`# syntax=` or `# escape=`)'
    return None


def _without_onbuild(words):
    """(the words after any ONBUILD, whether there was one)."""
    onbuild = False
    while words and words[0].upper() == 'ONBUILD':
        words, onbuild = words[1:], True
    return words, onbuild


def _from_problem(args, onbuild, stages, froms):
    """A FROM: no option, not on build, an image that is `scratch`, an earlier stage or pinned by digest, and a stage name the builder allows (recorded in `stages` with the index `froms` of the stage it opens)."""
    flags = [w for w in args if w.startswith('--')]
    plain = [w for w in args if not w.startswith('--')]
    if onbuild or flags or not plain:
        return 'a FROM with an option (or on build) is not one this lane writes'
    reference = plain[0]
    if reference != 'scratch' and not (reference in stages and stages[reference] < froms) and not _PINNED_IMAGE.fullmatch(reference):
        return f'FROM {ascii(reference)} names an image that is neither `scratch`, an earlier stage nor pinned by digest'
    if len(plain) >= 3 and plain[1].upper() == 'AS':
        if not _STAGE_ALIAS.fullmatch(plain[2]):
            return f'a stage name {ascii(plain[2])[:30]} is not one the builder allows'
        stages[plain[2]] = froms
    return None


def _run_problem(args, stages, froms):
    """A RUN carries at most one option and it is the one `--mount` of the committed Containerfile."""
    options = []
    for word in args:
        if not word.startswith('--'):
            break
        options.append(word)
    if len(options) > 1:
        return 'a RUN with more than one option (the lane writes one --mount, and no other option)'
    for word in options:
        problem = _mount_problem(word, stages, froms)
        if problem:
            return problem
    return None


def _instruction_problem(instruction, args, line, onbuild, stages, froms):
    if instruction == 'FROM':
        return _from_problem(args, onbuild, stages, froms)
    if instruction == 'ADD':
        return 'an ADD: it fetches remote and git sources, decodes quotes, escapes and JSON before it decides what a source is, and no committed Containerfile uses one (images.py refuses it in its own files too)'
    if instruction == 'COPY':
        return _copy_problem(line, args, stages, froms)
    if instruction == 'RUN':
        return _run_problem(args, stages, froms)
    return None


# `RUN --mount=VALUE`: BuildKit and Buildah read VALUE as one CSV record (RFC 4180: a quoted field, `"type"=secret`, `"from=x"`, and a key given twice, where the last one wins), so a reader that splits on `=` and `,`
# sees something else. This one accepts one string and nothing it could be read as: the characters of the value are a closed set (no quote, no backslash, no space, no `..`), no segment is empty, no key twice, and
# the keys (lower-cased) and values are exactly those of the one mount the committed Containerfiles use, `type=bind,from=<earlier stage>,source=/,target=/ctx,ro`.
_MOUNT_VALUE_CHARS = re.compile(r'[A-Za-z0-9_.,=/:@+-]+', re.ASCII)
_BLANKS = ' \t\r'                                  # the blanks of a Containerfile line: ASCII space, tab and the CR of a CRLF line end, nothing else (no Unicode space is a separator to the builder)


def containerfile_words(line):
    return [word for word in re.split(r"[ \t]+", line.strip(_BLANKS)) if word]


_MOUNT_SHAPE = ('type', 'from', 'source', 'target', 'ro')          # the keys of the one mount the committed Containerfiles use, in their order: `type=bind,from=<stage>,source=/,target=/ctx,ro`
# The options of COPY and ADD the lane may carry, besides the ones refused for fetching (`--checksum`, `--keep-git-dir`): a closed list, each a flag or `NAME=value` with a plain value.
_COPY_OPTIONS = frozenset(('--from', '--chown', '--chmod', '--link', '--parents', '--exclude'))
_OPTION_FLAGS = frozenset(('--link', '--parents'))      # the options that are flags: bare or `=true`/`=false`; every other option of COPY and ADD takes `=value`, never empty
_OPTION_VALUE_CHARS = re.compile(r'[A-Za-z0-9_.:@/*?+,-]*', re.ASCII)
CONTAINERFILE_PATTERNS = (_PARSER_DIRECTIVE, *_REFUSED_WORDS, _REMOTE_SOURCE, _PINNED_IMAGE, _HEREDOC_RUN, _STAGE_NUMBER, _STAGE_ALIAS, _MOUNT_VALUE_CHARS, _OPTION_VALUE_CHARS)          # every pattern of the Containerfile parse (a test holds each to ASCII)


def _mount_problem(word, stages, froms):
    """Why this word (`--mount=...`) is not the one mount the lane writes, or None. The only `--mount` of the committed Containerfiles is `type=bind,from=<earlier stage>,source=/,target=/ctx,ro` (the browsers image's
    Playwright install reads the `src` stage, read-only): that exact string, after the keys are lower-cased, is all that is accepted. A cache mount (writable host state kept across builds and shared by id), a tmpfs, a
    secret, an ssh, another source or target, a `..`, an alias of a key (`src=`, `dst=`) and any other order or flag are refused, whatever the builder would make of them."""
    name, equals, value = word.partition('=')
    if name.lower() != '--mount':
        return f'a RUN with the option {ascii(name.lower())[:30]} (only --mount is one this lane writes)'
    if not equals or not value:
        return 'a RUN --mount without a value in the form `--mount=...` (a separate word is not read the same way by the builder)'
    if not _MOUNT_VALUE_CHARS.fullmatch(value):
        return 'a RUN --mount value with a character outside letters, digits and `_ . , = / : @ + -` (the builder reads it as CSV: quotes and escapes change what the keys are)'
    if _REMOTE_SOURCE.search(value) or '..' in value:
        return 'a RUN --mount with a URL or a `..`'
    segments = value.split(',')
    if '' in segments:
        return 'a RUN --mount with an empty segment'
    keys = [segment.partition('=')[0].lower() for segment in segments]
    if len(set(keys)) != len(keys):
        return 'a RUN --mount with a key twice (the builder keeps the last one)'
    fields = {segment.partition('=')[0].lower(): segment.partition('=')[2] for segment in segments}
    if tuple(keys) != _MOUNT_SHAPE or segments[-1].lower() != 'ro' or fields['type'] != 'bind' or fields['source'] != '/' or fields['target'] != '/ctx' or not fields['from']:
        return 'a RUN --mount that is not `type=bind,from=<stage>,source=/,target=/ctx,ro`, the one mount the committed Containerfiles use (no cache, tmpfs, secret or ssh, no other path, key alias, order or flag)'
    if not _earlier_stage(fields['from'], stages, froms):
        return 'a RUN --mount with `from` set to something that is not an earlier stage'
    return None


_COPY_SOURCE = re.compile(r'\w[\w./-]*', re.ASCII)              # a plain relative path: no leading `/` or `.`, no `:`, quote, `$`, backslash, bracket or wildcard
_COPY_DESTINATION = re.compile(r'/?\w[\w./-]*', re.ASCII)       # the same, with the one leading `/` the committed `COPY node /node` has
CONTAINERFILE_COPY_PATTERNS = (_COPY_SOURCE, _COPY_DESTINATION)                # the two patterns of a COPY path (a test holds them to ASCII and to their old form)


def _copy_path_problem(path, last):
    """One path of a COPY: a source (plain, relative) or the destination (plain, one optional leading slash), no `..`."""
    if '..' in path or not (_COPY_DESTINATION if last else _COPY_SOURCE).fullmatch(path):
        return f'a COPY {"destination" if last else "source"} {ascii(path)[:40]} that is not a plain {"" if last else "relative "}path of letters, digits and `_ . / -` (no quote, `$`, backslash, bracket, `:`, wildcard or `..`)'
    return None


def _copy_problem(line, args, stages, froms):
    """A COPY the lane may carry: the closed option list (`--from` an earlier stage), then plain relative sources and one plain destination, in a closed character set (and no `..`). The builder removes shell quotes
    and decodes escapes, variables and JSON before it decides what a COPY source is, so anything that could be decoded is refused: `"`, `'`, `$`, a backslash, a bracket, a `:`, a `@`, a wildcard."""
    problem = _copy_options_problem('COPY', args, stages, froms)
    if problem:
        return problem
    head = 0
    while head < len(args) and args[head].startswith('--'):
        head += 1
    paths = args[head:]
    if any(word.startswith('--') for word in paths):
        return 'a COPY with an option after a path'
    if len(paths) < 2:
        return 'a COPY without a source and a destination in the plain form'
    for index, path in enumerate(paths):
        problem = _copy_path_problem(path, index == len(paths) - 1)
        if problem:
            return problem
    if _REMOTE_SOURCE.search(line) or any(re.search(r'\.git$', path, re.IGNORECASE) for path in paths):
        return 'a COPY of a remote or git source'
    return None


def _copy_option_problem(instruction, word, stages, froms):
    """One `--option[=value]` of a COPY: on the closed list, with a plain non-empty value (the flags bare or true/false), and `--from` an earlier stage."""
    name, equals, value = word.partition('=')
    name = name.lower()
    if name not in _COPY_OPTIONS:
        return f'{instruction} with the option {ascii(name)[:30]} (not one this lane writes)'
    if name in _OPTION_FLAGS:
        if equals and value.lower() not in ('true', 'false'):
            return f'{instruction} {ascii(name)[:30]} with a value that is not true or false'
    elif not equals or not value:
        return f'{instruction} {ascii(name)[:30]} without a value (a value-less option is read differently by the builder)'
    if not _OPTION_VALUE_CHARS.fullmatch(value):
        return f'{instruction} {ascii(name)[:30]} with a value outside the plain characters (a quote or an escape is read by the builder, not here)'
    if name == '--from' and not _earlier_stage(value, stages, froms):
        return f'{instruction} {ascii(word)[:40]} copies from something that is not an earlier stage'
    return None


def _copy_options_problem(instruction, args, stages, froms):
    """The options at the head of a COPY or ADD: each a closed, known one with a plain value; `--from` an earlier stage."""
    for word in args:
        if not word.startswith('--'):
            break
        problem = _copy_option_problem(instruction, word, stages, froms)
        if problem:
            return problem
    return None


def _containerfile_ok(path):
    try:
        data = read_regular(path, CONTAINERFILE_LIMIT)
    except BoxError as exc:
        guard_refuse(f'the Containerfile of a build is read by the guard and it could not be: {exc}')
    problem = containerfile_problem(data)
    if problem:
        guard_refuse(f'the Containerfile of a build is refused: {problem}')


def _build_network_binding(options, name):
    """Return None for `--network=none`, the single live `_BuildNetnsBinding` for `--network=ns:<recorded>`, or refuse."""
    networks = [value for option, value in options if option == '--network']
    if len(networks) != 1:
        guard_refuse(NETWORKED_REFUSAL + f' (`{name}` names {len(networks)} --network words: `--network=none` or a recorded build egress shim netns is required)')
    if _network_ok(networks[0]):
        return None
    binding = _recorded_build_netns_binding(networks[0])
    if binding is None:
        guard_refuse(NETWORKED_REFUSAL + f' (`build --network={ascii(networks[0])}`)')
    return binding


def _build_arg_allowed(value, recorded_port):
    key, sep, text = value.partition('=')
    if sep != '=':
        return False
    if key in _BUILD_ARGS:
        return True
    if recorded_port is not None:
        if key in BUILD_PROXY_KEYS and text == f'http://127.0.0.1:{recorded_port}':
            return True
        if key in BUILD_NOPROXY_KEYS and text == '':
            return True
    return False


def _check_build_option(option, value):
    if option == '--http-proxy' and value != 'false':
        guard_refuse('`build --http-proxy` is `--http-proxy=false` (no host proxy variable enters a build)')


def _check_build_file(options):
    """The one Containerfile of a build: a file (never stdin, never `*.in`), below a directory the guard accepts, read and judged by the guard."""
    files = [v for o, v in options if o in ('-f', '--file')]
    if len(files) != 1 or files[0] == '-':
        guard_refuse('a build reads one Containerfile from a file (`--file PATH`), never from stdin: the guard reads the file and judges it (RUN --network, RUN --security), and a stream it cannot read is not judged')
    if files[0].lower().endswith('.in'):
        guard_refuse('a Containerfile named *.in is run through cpp by Podman (`#include` and `#define` add text the guard never read): refused, whatever its case')
    _workdir_ok(files[0])
    _containerfile_ok(files[0])


def _check_build(tail, name):
    options, positionals = _parse(tail, BUILD_OPTIONS, name=name)
    if ('--pull', 'never') not in options:
        guard_refuse('`build` is given --pull=never')
    for option, value in options:
        _check_build_option(option, value)
    binding = _build_network_binding(options, name)
    recorded_port = binding.port if binding is not None else None
    _need(1, positionals, name)
    _workdir_ok(positionals[0])
    tags = [v for o, v in options if o in ('-t', '--tag')]
    if not tags or any(not _own_tag(t) or PRODUCTION_TAG.fullmatch(t) for t in tags):
        guard_refuse('a build is tagged with one of the dashboard\'s own build or probe tags (never the production tag)')
    _check_build_file(options)
    for option, value in options:
        if option == '--build-arg' and not _build_arg_allowed(value, recorded_port):
            guard_refuse(f'build argument {ascii(value.partition("=")[0])} is not one images.py writes')
    iid = [v for o, v in options if o == '--iidfile']
    for value in iid:
        _workdir_ok(value)
    return tags, (iid[0] if iid else ''), binding


def _unshare_codes():
    fake = _REGISTRY.fake
    codes = {
        _CODE_HASHES['canary']: 'canary',
        _CODE_HASHES['treehash']: 'treehash',
        _CODE_HASHES['remover']: 'remover',
        _CODE_HASHES['host_probe']: 'host_probe',
    }
    if fake:
        for sha in fake['code']:
            codes[sha] = 'treehash'
        if fake['treehash']:
            codes[fake['treehash'][1]] = 'treehash'
    return codes


def _check_unshare(tail):
    """`podman unshare PROGRAM ...`: only the forms this lane runs, each with verified bytes: the pinned canary listener, the
    pinned tree hasher and the pinned remover, passed as `-c CODE` (never a script on stdin, never a path to a file)."""
    if not tail or tail[0].startswith('-'):
        guard_refuse('`unshare` runs one program by absolute path and takes no option of its own')
    program, rest = tail[0], tail[1:]
    if program == _TRUSTED['engine']:
        if len(rest) == 3 and rest[0] == 'image' and rest[1] in ('mount', 'unmount') and _IMAGE_ID.fullmatch(rest[2]):
            return 'mount' if rest[1] == 'mount' else None
        guard_refuse('`unshare` runs podman only as `image mount|unmount <64 hex>`')
    if program != _TRUSTED['interp'] or rest[:3] != ['-I', '-B', '-c'] or len(rest) < 5:
        guard_refuse(f'`unshare` does not run {ascii(program)}: only the pinned python programs, as `-I -B -c CODE words`')
    kind = _unshare_codes().get(hashlib.sha256(rest[3].encode('utf-8')).hexdigest())
    if kind is None:
        guard_refuse('`unshare` runs only code whose sha256 is a constant of box.py')
    _check_pinned(kind, rest[4:])


def _check_pinned(kind, words):
    """ONE judgement of what a pinned code object may be given, wherever it runs (under `podman unshare`, or on the interpreter alone in a test):
    the canary listener only writes into a scratch directory this process recorded or an image build's own canary directory; the tree hasher only reads
    a mount `podman image mount` printed to this process or a scratch directory; the remover only removes a scratch directory this process recorded,
    given the device and inode recorded when it was made."""
    {'canary': _check_pinned_canary, 'treehash': _check_pinned_treehash,
     'remover': _check_pinned_remover, 'host_probe': _check_pinned_host_probe}[kind](words)


def _check_pinned_host_probe(words):
    if words != ['placement']:
        guard_refuse('the egress host placement probe takes only the fixed placement word')


def _check_pinned_canary(words):
    if len(words) != 5 or not (re.fullmatch(DIGITS_1_5, words[1]) and re.fullmatch(r'[0-9a-f]{16,64}', words[2])
                               and re.fullmatch(r'auto|[0-9]{1,3}(\.[0-9]{1,3}){3}', words[3])
                               and re.fullmatch(DIGITS_1_5, words[4])):
        guard_refuse('the canary listener words are not (directory, port, nonce, address, limit)')
    _canary_dir_ok(words[0])


def _treehash_mode(words):
    """The leading mode words of the tree hasher: `--under DIR`, `--entries`, `--cat`, or none."""
    if words[:1] == ['--under']:
        return words[:2]
    if words[:1] in (['--entries'], ['--cat']):
        return words[:1]
    return []


def _check_pinned_treehash(words):
    mode = _treehash_mode(words)
    if len(mode) == 2 and (mode[1].startswith(('-', '/'))):
        guard_refuse('the tree hasher\'s --under takes a relative path')
    remaining = words[len(mode):]
    if not remaining or not remaining[0].startswith('/') or any(w.startswith('-') for w in remaining) \
            or any(w.startswith('/') or '..' in w.split('/') for w in remaining[1:]):
        guard_refuse('the tree hasher takes an absolute mount path and relative names')
    with _REGISTRY.lock:
        recorded = remaining[0] in _REGISTRY.mounts
    if not recorded:
        try:
            checked_scratch_path(remaining[0])
        except PodmanRefused:
            guard_refuse('the tree hasher reads only a path `podman image mount` printed to this process, or a scratch directory')


def _check_pinned_remover(words):
    if len(words) != 3 or not re.fullmatch(r'[0-9]{1,20}', words[1]) or not re.fullmatch(r'[0-9]{1,20}', words[2]):
        guard_refuse('the remover takes (path, device, inode)')
    checked_scratch_path(words[0])
    with _REGISTRY.lock:
        if _REGISTRY.scratch.get(words[0]) != (int(words[1]), int(words[2])):
            guard_refuse('the remover is given the device and inode recorded when the scratch directory was made')


def _canary_dir_ok(path):
    """The directory the canary listener writes in: a scratch directory this process made, or a canary-* directory of an
    image build below <persistent>/build, reached with no link."""
    if not isinstance(path, str) or not path.startswith('/') or os.path.normpath(path) != path:
        guard_refuse('the canary directory is a normalised absolute path')
    build = os.path.join(_TRUSTED['persistent'], 'build')
    if re.fullmatch(re.escape(build) + r'/image-[A-Za-z0-9_]+/canary-[A-Za-z0-9_]+', path):
        try:
            info = strict_dir(path)
        except BoxError:
            guard_refuse('the canary directory is missing or reached through a link')
        if info.st_uid != os.getuid():
            guard_refuse('the canary directory is not the user\'s')
        return
    checked_scratch_path(path)


_GIT_FLAGS = ('-c', 'core.hooksPath=/dev/null', '-c', 'core.fsmonitor=false', '-c', 'core.pager=cat')
_GIT_FETCH_FLAGS = ('-c', 'protocol.allow=never', '-c', 'protocol.https.allow=always', '-c', 'transfer.fsckObjects=true',
                    '-c', 'fetch.fsckObjects=true')
_GIT_FILE_FLAGS = ('-c', 'protocol.file.allow=always')
_GIT_WRITER_FLAGS = ('-c', 'user.email=t@example.invalid', '-c', 'user.name=t')
_GIT_ENV = types.MappingProxyType({'PATH': SYSTEM_PATH, 'GIT_CONFIG_NOSYSTEM': '1', 'GIT_CONFIG_GLOBAL': '/dev/null',
                                   'GIT_ATTR_NOSYSTEM': '1', 'GIT_NO_REPLACE_OBJECTS': '1', 'GIT_OPTIONAL_LOCKS': '0',
                                   'GIT_TERMINAL_PROMPT': '0', 'LC_ALL': 'C'})
GIT_FLAGS = _GIT_FLAGS                     # what git_command passes; the guard compares with the private copies above
GIT_ENV = dict(_GIT_ENV)
_GIT_REVSPEC = re.compile(r'(HEAD|FETCH_HEAD|[0-9a-f]{40}|[0-9a-f]{64}|refs/(heads|tags|remotes)/[A-Za-z0-9._/-]{1,200}|[A-Za-z0-9_][A-Za-z0-9._-]{0,100})'
                          r'(\^\{(commit|tree)\})?(:[A-Za-z0-9._/@+-]{1,300})?')
_GIT_OID = re.compile(r'[0-9a-f]{40}|[0-9a-f]{64}')
_GIT_WRITER_SUBCOMMANDS = frozenset(('init', 'add', 'commit', 'update-index', 'hash-object', 'write-tree', 'commit-tree', 'update-ref',
                                     'branch', 'checkout', 'tag', 'mktree', 'symbolic-ref', 'config', 'rm', 'mv', 'reset'))
_GIT_WRITER_REFUSED = ('-c', '-C', '--exec-path', '--upload-pack', '--receive-pack', '--config-env', '--git-dir', '--work-tree', '--template',
                       '--namespace', '--super-prefix', '--exec', '--no-verify=false', '-u', '--ssh-command')


def _git_repo_ok(repo, *, writer, creating):
    """The repository a git call is aimed at: the repository root bound at import (readers only), a scratch directory this
    process made, or a session's scratch below the persistent directory (the object store of svelte_docs). Never anything
    under the sandbox home, never through a link."""
    if not isinstance(repo, str) or not repo.startswith('/') or os.path.normpath(repo) != repo or '\n' in repo:
        guard_refuse('git\'s repository is a normalised absolute path')
    sandbox = os.path.join(_TRUSTED['home'], 'opencode-sandbox')
    for root in {sandbox, os.path.realpath(sandbox), os.path.realpath(os.path.join(account_home(), 'opencode-sandbox'))}:
        if repo == root or repo.startswith(root + '/'):
            guard_refuse('git never runs in the sandbox home: its repositories belong to the agent')
    if os.path.realpath(repo) != repo:
        guard_refuse(f'git\'s repository {ascii(repo)} is reached through a link')
    if repo == _TRUSTED['repo'] and not writer and not creating:
        return
    with _REGISTRY.lock:
        if repo in _REGISTRY.subjects and not writer and not creating:
            return
    session = os.path.join(_TRUSTED['persistent'], 'scratch')
    if re.fullmatch(re.escape(session) + r'/[0-9a-f]{32}(/.*)?', repo) and not writer:
        return
    try:
        checked_scratch_path(repo)
    except PodmanRefused:
        guard_refuse(f'git\'s repository {ascii(repo)} is not one the lane owns: the repository root, a repository recorded as the subject of '
                     'a judgment (read only), a scratch directory this process made, or a session\'s scratch store')


def git_subject(repo):
    """Record a repository that gate.py or svelte_docs.py was asked to read (`--repo head`: a checkout of a pull request). It may be read
    with the plumbing of _check_git, never written, never created, never fetched into; the sandbox home, a home directory, a Podman store and
    anything reached through a link are refused here and again at each call."""
    if not isinstance(repo, str) or not repo.startswith('/') or os.path.normpath(repo) != repo or '\n' in repo or '\0' in repo:
        guard_refuse('a repository to read is a normalised absolute path')
    sandbox = os.path.join(_TRUSTED['home'], 'opencode-sandbox')
    for root in {sandbox, os.path.realpath(sandbox)}:
        if repo == root or repo.startswith(root + '/'):
            guard_refuse('git never runs in the sandbox home: its repositories belong to the agent')
    if os.path.realpath(repo) != repo:
        guard_refuse(f'repository {ascii(repo)} is reached through a link')
    _protected(repo)
    with _REGISTRY.lock:
        _REGISTRY.subjects.add(repo)
    return repo


def _git_paths(paths):
    for path in paths:
        if not path or '\0' in path or '\n' in path:
            guard_refuse('a git path has no NUL or newline')


def _check_git(words, env):
    """git only in the one shape box builds (git_command, git_writer_command), under the environment the runner builds, in a
    repository the lane owns, with plumbing that reads objects and the index (nothing that touches a working tree, runs a
    filter, a hook or an external command): rev-parse, merge-base, ls-tree, ls-files, cat-file, and for the object store of
    svelte_docs `init --bare` and `fetch`. A writer shape (a scratch repository of a test only) may also add, commit, ..."""
    if env is not None and dict(env) != dict(_GIT_ENV):
        guard_refuse('git runs under the environment git_command builds, nothing of the caller\'s')
    i, fetch, file_remote, writer = _git_prefix(words)
    if words[i:i + 1] != ['-C'] or len(words) < i + 4 or words[i + 2] != '--no-pager':
        guard_refuse('git is run only as `git <fixed -c words> -C <repo> --no-pager <subcommand>`')
    repo, sub, rest = words[i + 1], words[i + 3], words[i + 4:]
    _git_repo_ok(repo, writer=writer, creating=sub in ('init', 'fetch'))
    paths = []
    if '--' in rest:
        cut = rest.index('--')
        rest, paths = rest[:cut], rest[cut + 1:]
    _git_paths(paths)
    if writer and sub in _GIT_WRITER_SUBCOMMANDS:
        ok = _git_writer_ok(sub, rest, paths)
    elif fetch:
        ok = _git_fetch_ok(sub, rest, paths, file_remote)
    else:
        ok = _git_reader_ok(sub, rest, paths)
    if not ok:
        guard_refuse(f'git {ascii(sub)} with these arguments is not one this lane runs: {ascii(rest + (["--"] + paths if paths else []))[:140]}')


def _git_prefix(words):
    """(the index after the fixed `-c` words, fetch, file_remote, writer): the three shapes of the words before `-C`."""
    i = 1
    if words[i:i + len(_GIT_FLAGS)] != list(_GIT_FLAGS):
        guard_refuse('git is run only as `git -c core.hooksPath=/dev/null -c core.fsmonitor=false -c core.pager=cat -C <repo> --no-pager <subcommand>`')
    i += len(_GIT_FLAGS)
    fetch = file_remote = writer = False
    if words[i:i + len(_GIT_FETCH_FLAGS)] == list(_GIT_FETCH_FLAGS):
        fetch = True
        i += len(_GIT_FETCH_FLAGS)
        if words[i:i + 2] == list(_GIT_FILE_FLAGS):
            file_remote = True
            i += 2
    elif words[i:i + len(_GIT_WRITER_FLAGS)] == list(_GIT_WRITER_FLAGS):
        writer = True
        i += len(_GIT_WRITER_FLAGS)
    return i, fetch, file_remote, writer


def _git_writer_ok(sub, rest, paths):
    ok = not any(w in _GIT_WRITER_REFUSED or w.startswith(('--exec-path=', '--upload-pack=', '--git-dir=', '--work-tree=', '--template=', '--config-env='))
                 for w in rest + paths)
    if ok and sub == 'config':
        ok = len(rest) == 2 and rest[0] in ('user.name', 'user.email', 'commit.gpgsign', 'core.autocrlf')
    return ok


def _git_fetch_ok(sub, rest, paths, file_remote):
    ok = sub == 'fetch' and rest[:4] == ['--quiet', '--depth=1', '--no-tags', '--no-recurse-submodules'] and len(rest) == 6 \
        and _GIT_OID.fullmatch(rest[5]) is not None and not paths
    if not ok:
        return False
    url = rest[4]
    if not file_remote:
        return bool(re.fullmatch(r'https://github\.com/[A-Za-z0-9._-]+/[A-Za-z0-9._-]+\.git', url))
    if not (re.fullmatch(r'file://(/tmp/oc-box-[A-Za-z0-9_/.-]+)\.git', url) and '..' not in url):
        return False
    checked_scratch_path(url[len('file://'):-len('.git')] + '/x')
    return True


def _git_revision_ok(rest, allowed_flags):
    """Flags from `allowed_flags`, each once, and exactly one revision."""
    flags = [w for w in rest if w.startswith('-')]
    revs = [w for w in rest if not w.startswith('-')]
    return set(flags) <= allowed_flags and len(set(flags)) == len(flags) and len(revs) == 1 and bool(_GIT_REVSPEC.fullmatch(revs[0]))


def _git_cat_file_ok(rest, paths):
    return (len(rest) == 2 and rest[0] in ('blob', '-t') and bool(_GIT_OID.fullmatch(rest[1]) or (rest[0] == 'blob' and _GIT_REVSPEC.fullmatch(rest[1]))) and not paths) \
        or (rest in (['--batch'], ['--batch-check']) and not paths)


def _git_reader_ok(sub, rest, paths):
    """The subcommands that read objects and the index."""
    if sub == 'rev-parse':
        return _git_revision_ok(rest, {'--verify', '--quiet', '--end-of-options'}) and not paths
    if sub == 'merge-base':
        return len(rest) == 2 and all(_GIT_REVSPEC.fullmatch(w) for w in rest) and not paths
    if sub == 'ls-tree':
        return _git_revision_ok(rest, {'-r', '-z', '--long', '--full-tree'})
    if sub == 'cat-file':
        return _git_cat_file_ok(rest, paths)
    if sub == 'ls-files':
        return set(rest) <= {'-s', '-z', '--error-unmatch'} and len(set(rest)) == len(rest)
    if sub == 'init':
        return rest == ['--quiet', '--bare'] and not paths
    return False


def _mentions_engine(words):
    for word in words:
        if ENGINE_NAME.fullmatch(os.path.basename(word.strip().rstrip('/')) or ''):
            return True
        if re.search(r'[\s;|&$`()<>\\\'"]', word) and ENGINE_WORD.search(word):
            return True
    return False


def mentions_engine(words):
    return _mentions_engine(list(words))


def _check_label_filters(tail):
    """A `ps` label filter names a key and a non-empty value: `label=KEY=VALUE`. The one place a container is removed that this process did not create is the answer to such a filter
    (`remove_labelled`, which records the IDs it lists), so `label=KEY=` (every container with that key), `label=KEY` and `label=` are refused whatever the spelling (`--filter X`,
    `-f X`, `--filter=X`). Other filter kinds (name, id, status) are unchanged: they list, and remove nothing by themselves."""
    for index, word in enumerate(tail):
        if word in ('--filter', '-f') and index + 1 < len(tail):
            value = tail[index + 1]
        elif word.startswith('--filter='):
            value = word[len('--filter='):]
        else:
            continue
        kind, _, rest = value.partition('=')
        if kind == 'label':
            key, equals, text = rest.partition('=')
            if not key or not equals or not text:
                guard_refuse(f'the label filter {ascii(value)} has no key or no value: a label filter is label=KEY=VALUE')


def _check_podman(args, scratch):
    """The arguments after the Podman program. Returns a GuardPlan."""
    args = list(args)
    i = _check_storage_options(args, scratch)
    rest = args[i:]
    if not rest:
        guard_refuse('no subcommand')
    key, tail = _podman_key(rest)
    if any(word in STATE_WORDS for word in key) or (key[0] == 'system'):
        guard_refuse(f'`{" ".join(key)}` changes or removes state in bulk and is never run')
    plan = GuardPlan(kind=key[-1] if key[0] in GROUPS else key[0])
    if not (_check_changing_command(key, tail, scratch, plan) or _check_reading_command(key, tail)):
        guard_refuse(f'`{" ".join(key)}` is not a Podman command this lane runs')
    return plan


def _check_storage_options(args, scratch):
    """The global storage options before the subcommand (`--root`, `--runroot`, `--tmpdir`, scratch calls only); the index of the subcommand."""
    storage = {}
    i = 0
    while i < len(args) and args[i].startswith('-'):
        option, value = _option(args[i])
        if option not in SCRATCH_STORAGE_FLAGS:
            guard_refuse(f'global option {ascii(args[i])} is refused (storage, remote and connection options are for scratch calls, '
                         'and only --root, --runroot and --tmpdir)')
        if option in storage:
            guard_refuse(f'{option} is given twice')
        if value is None:
            i += 1
            if i >= len(args):
                guard_refuse(f'{option} needs a value')
            value = args[i]
        storage[option] = value
        i += 1
    _check_storage(storage, scratch)
    return i


def _check_storage(storage, scratch):
    if not storage:
        if scratch:
            guard_refuse('a call marked as scratch names both --root and --runroot, literally, in its argv')
        return
    if not scratch:
        guard_refuse('storage options are for calls marked as scratch')
    if '--root' not in storage or '--runroot' not in storage:
        guard_refuse('a scratch call names both --root and --runroot, literally')
    for value in storage.values():
        checked_scratch_path(value)
    if storage['--root'] == storage['--runroot']:
        guard_refuse('--root and --runroot are different directories')


def _podman_key(rest):
    """((the subcommand, or group and subcommand), the words after it)."""
    head = rest[0]
    tail = rest[1:]
    if head in GROUPS and tail and not tail[0].startswith('-'):
        return (head, tail[0]), tail[1:]
    return (head,), tail


def _check_changing_command(key, tail, scratch, plan):
    """The commands that create, remove, start or tag something of this lane; True when `key` is one of them (judged)."""
    if key in (('rm',), ('container', 'rm'), ('container', 'remove')):
        plan.names = _check_rm(tail, 'rm')
        plan.kind = 'rm'
    elif key in (('rmi',), ('image', 'rm'), ('image', 'remove')):
        _check_rmi(tail, 'rmi')
        plan.kind = 'rmi'
    elif key in (('create',), ('run',)):
        plan.names = tuple(_check_run(tail, key[0], scratch))
    elif key == ('start',):
        _check_start(tail, 'start')
    elif key == ('init',):
        _check_init(tail, 'init')
    elif key == ('build',):
        tags, plan.iidfile, plan.build_netns_binding = _check_build(tail, 'build')
        plan.tags = tuple(tags)
    elif key == ('pull',):
        _check_pull()
    elif key == ('tag',):
        _check_tag(tail, 'tag')
    elif key == ('commit',):
        _check_commit(tail, 'commit')
    elif key == ('unshare',):
        plan.kind = _check_unshare(tail) or plan.kind
    else:
        return False
    return True


def _check_reading_command(key, tail):
    """The commands that only read; True when `key` is one of them (judged)."""
    if key == ('info',) or key == ('version',):
        _read_only({'--format': 'v', '-f': 'v'}, targets=0)(tail, key[0])
    elif key == ('ps',):
        _read_only({'-a': 'b', '--all': 'b', '-q': 'b', '--quiet': 'b', '--no-trunc': 'b', '--noheading': 'b', '--filter': 'v',
                    '-f': 'v', '--format': 'v', '--sort': 'v'}, targets=0)(tail, 'ps')
        _check_label_filters(tail)
    elif key in (('images',), ('image', 'ls'), ('image', 'list')):
        _read_only({'-a': 'b', '--all': 'b', '-q': 'b', '--quiet': 'b', '--no-trunc': 'b', '--noheading': 'b', '--filter': 'v',
                    '-f': 'v', '--format': 'v'})(tail, 'images')
    elif key == ('inspect',):
        _read_only({'--type': 'v', '--format': 'v', '-f': 'v'}, targets='many')(tail, 'inspect')
    elif key == ('image', 'inspect'):
        _read_only({'--format': 'v', '-f': 'v'}, targets='many')(tail, 'image inspect')
    elif key == ('image', 'exists'):
        _read_only({}, targets=1)(tail, 'image exists')
    else:
        return False
    return True


@dataclasses.dataclass
class GuardPlan:
    """What a passed argv will create, recorded by run_command only once Podman confirmed it."""
    kind: str = ''
    names: tuple = ()
    tags: tuple = ()
    iidfile: str = ''
    iid_dir_id: tuple = ()
    build_netns_binding: object = None


def _check_environment_value(name, value, home, runtime):
    """The value of one `NAME=value` word of a host call: exactly the one the runner builds."""
    if name == 'HOME' and value != home or name == 'XDG_RUNTIME_DIR' and value != runtime \
            or name == 'PATH' and value != _TRUSTED['host_path'] or name == 'http_proxy' and not re.fullmatch(r'https?://[!-~]+', value):
        guard_refuse(f'environment variable {name} has a value the runner does not build')
    if name == 'CONTAINERS_CONF_OVERRIDE' and value not in (conf_path('run'), conf_path('build')):
        guard_refuse('CONTAINERS_CONF_OVERRIDE is the pinned containers.conf of box.py, nothing else')


def _check_process_environment(env, wrapped, home, runtime):
    """The environment of the process itself, when it is given: PATH, and HOME and XDG_RUNTIME_DIR for the wrapper."""
    if env is None:
        return
    expected = {'PATH': _TRUSTED['host_path']}
    if wrapped:
        expected.update(HOME=home, XDG_RUNTIME_DIR=runtime)
    if dict(env) != expected:
        guard_refuse('the process environment is the runner\'s: PATH, and HOME and XDG_RUNTIME_DIR for the wrapper')


def _check_environment(words, start, env, wrapped):
    """The `env -i NAME=value ...` words (and the process environment, when given): exactly what host_inner_env builds."""
    home, runtime = account_home(), f'/run/user/{_TRUSTED["uid"]}'
    seen = {}
    i = start
    while i < len(words) and re.fullmatch(ENV_ASSIGNMENT, words[i], re.S):
        name, _, value = words[i].partition('=')
        if name not in GUARD_ENV_NAMES or name in seen:
            guard_refuse(f'environment variable {ascii(name)} is not one a host call sets once')
        _check_environment_value(name, value, home, runtime)
        seen[name] = value
        i += 1
    for required in ('HOME', 'XDG_RUNTIME_DIR', 'PATH'):
        if required not in seen:
            guard_refuse(f'the environment sets {required}')
    _check_process_environment(env, wrapped, home, runtime)
    return i, seen


def _check_read_program(program, rest):
    """`cat` of the OCI config.json a container of this process named, or `ls -A` of a directory its config named."""
    with _REGISTRY.lock:
        if program == CAT_PATH and not (len(rest) == 1 and rest[0] in _REGISTRY.config_paths):
            guard_refuse('cat reads only the OCI config.json that `podman inspect` of a container this process created named')
        if program == LS_PATH and not (len(rest) == 2 and rest[0] == '-A' and rest[1] in _REGISTRY.read_dirs):
            guard_refuse('ls is `ls -A DIR` for a directory the OCI config of a container this process created named')


def podman_guard(argv, *, scratch=False, env=None):
    """Raise PodmanRefused unless `argv` is a host command this lane may run: git in its one shape, or the form
    `[<wrapper>] /usr/bin/env -i NAME=value ... PROGRAM ARGS` with PROGRAM the engine (judged by its subcommand) or
    ls/cat. `env`, when given, is the process environment (HostCommand.env) and must be what the runner builds.
    Returns a GuardPlan.

    `scratch=True` marks a call aimed at a throwaway store: it must carry --root and --runroot literally, below a
    scratch directory this process made; every other call carries no storage, remote or connection option at all."""
    words = _words(argv)
    if words[0] == _TRUSTED['vcs']:
        _check_git(words, env)
        return GuardPlan(kind='git')
    wrapped = words[0] == _dispatch()
    i = 1 if wrapped else 0
    if words[i:i + 2] != [_TRUSTED['env'], '-i']:
        guard_refuse('a host command is `[wrapper] /usr/bin/env -i NAME=value ... PROGRAM ARGS` (or git in its one shape), '
                     f'not {ascii(" ".join(words[:3]))[:80]}')
    i, seen = _check_environment(words, i + 2, env, wrapped)
    if i >= len(words):
        guard_refuse('no program')
    program, rest = words[i], words[i + 1:]
    if program == _podman_program():
        if 'CONTAINERS_CONF_OVERRIDE' not in seen:
            guard_refuse('the engine runs under the pinned containers.conf (CONTAINERS_CONF_OVERRIDE)')
        return _check_podman(rest, scratch)
    if _mentions_engine(words[i:]) or ENGINE_NAME.fullmatch(os.path.basename(program)):
        guard_refuse('a container engine is named in a form other than `<wrapper> env -i NAME=value ... /usr/bin/podman ARGS` '
                     f'({ascii(" ".join(words[i:i + 3]))[:80]})')
    if program in _TRUSTED['programs']:
        _check_read_program(program, rest)
        return GuardPlan(kind='read')
    guard_refuse(f'host program {ascii(program)} is not one this lane runs')


def guard_command(command):
    """The guard for a HostCommand about to start (hand-built ones included): its argv and its environment."""
    if not isinstance(command, HostCommand):
        guard_refuse('only a HostCommand starts a host process')
    return podman_guard(command.argv, scratch=command.scratch, env=command.env)


def _open_iid_parent(path):
    parent = os.path.dirname(path)
    try:
        dir_fd = os.open(parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except OSError:
        guard_refuse('build --iidfile parent directory could not be opened safely')
    ok = False
    try:
        st = os.fstat(dir_fd)
        if st.st_uid != os.geteuid() or (st.st_mode & 0o022) != 0:
            guard_refuse('build --iidfile parent directory must be owner-only writable')
        ok = True
        return dir_fd, (st.st_dev, st.st_ino), os.path.basename(path)
    finally:
        if not ok:
            os.close(dir_fd)


def _prepare_build_iidfile(plan):
    """Verify before launching podman build that --iidfile does not already exist inside a verified owner-only directory."""
    if not (isinstance(plan, GuardPlan) and plan.kind == 'build' and plan.iidfile):
        return
    dir_fd, dir_id, name = _open_iid_parent(plan.iidfile)
    try:
        try:
            os.lstat(name, dir_fd=dir_fd)
        except FileNotFoundError:
            plan.iid_dir_id = dir_id
            return
        guard_refuse('build --iidfile already exists before podman build')
    finally:
        os.close(dir_fd)


def _read_verified_iid(dir_fd, name):
    try:
        fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=dir_fd)
    except OSError:
        return ''
    try:
        try:
            st = os.fstat(fd)
        except OSError:
            return ''
        if not stat.S_ISREG(st.st_mode) or st.st_uid != os.geteuid() or st.st_nlink != 1:
            return ''
        try:
            text = os.read(fd, 200).decode('ascii', 'replace').strip().removeprefix('sha256:')
        except OSError:
            text = ''
    finally:
        with contextlib.suppress(OSError):
            os.close(fd)
    with contextlib.suppress(OSError):
        os.unlink(name, dir_fd=dir_fd)
    return text if _IMAGE_ID.fullmatch(text) else ''


def _read_iidfile(plan):
    """The image ID this build attempt wrote to its prepared --iidfile in the exact verified owner-only directory."""
    result = ''
    if isinstance(plan, GuardPlan) and plan.iidfile and plan.iid_dir_id:
        expected_dir, plan.iid_dir_id = plan.iid_dir_id, ()
        parent, name = os.path.dirname(plan.iidfile), os.path.basename(plan.iidfile)
        dir_fd = -1
        try:
            dir_fd = os.open(parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
            dst = os.fstat(dir_fd)
            if (dst.st_dev, dst.st_ino) == expected_dir and dst.st_uid == os.geteuid() and (dst.st_mode & 0o022) == 0:
                result = _read_verified_iid(dir_fd, name)
        except OSError:
            result = ''
        finally:
            if dir_fd >= 0:
                with contextlib.suppress(OSError):
                    os.close(dir_fd)
    return result


def _record_build_cleanup_custody(plan):
    """Record cleanup-only custody (admitted by `rmi`, never `tag`) for temporary tags first,
    then consume any verified IID file produced by this build attempt."""
    if not isinstance(plan, GuardPlan) or plan.kind != 'build':
        return ()
    tags = tuple(plan.tags)
    with _REGISTRY.lock:
        _REGISTRY.cleanup_images.update(tags)
    identifier = _read_iidfile(plan)
    if identifier:
        with _REGISTRY.lock:
            _REGISTRY.cleanup_images.add(identifier)
        return tags + (identifier,)
    return tags


def _confirm_build(plan):
    """A build that succeeded: verify any exact pinned build shim netns survived before granting publication
    custody. If post-build confinement fails, record cleanup-only custody and consume the IID file first."""
    if plan.build_netns_binding is not None and not _build_netns_binding_alive(plan.build_netns_binding):
        targets = _record_build_cleanup_custody(plan)
        exc = PodmanRefused('refused: Podman guard: the build egress shim retired or changed namespace identity during podman build', 1)
        exc.cleanup_targets = targets
        raise exc
    identifier = _read_iidfile(plan)
    with _REGISTRY.lock:
        _REGISTRY.tags.update(plan.tags)
    if identifier:
        _record_image(identifier)


def _confirm_create_plan(names, last):
    """Atomically classify egress container CIDs and register created container ownership under one lock."""
    has_cid = bool(CONTAINER_ID.fullmatch(last))
    with _REGISTRY.lock:
        for cname in names:
            if _is_egress_container_name(cname):
                _invalidate_egress_receipt(cname)
                if has_cid:
                    _REGISTRY.egress_cids[last] = cname
                    _REGISTRY.egress_name_cids[cname] = last
        _record_container(*names)
        if has_cid:
            _record_container(last)


def _confirm_rm_plan(names):
    for target in names:
        _invalidate_egress_receipt(target)


def confirm_plan(plan, status, out):
    """Record what Podman confirmed it created. A create that failed (status other than 0) records nothing, so a name that
    was already taken by someone else's container never becomes one this process may remove; a foreground `run` records its
    name unless Podman itself failed (125)."""
    text = (out or b'').decode('ascii', 'replace').strip().splitlines()
    last = text[-1].strip().removeprefix('sha256:') if text else ''
    if plan.kind == 'create' and status == 0:
        _confirm_create_plan(plan.names, last)
    elif plan.kind == 'rm':
        _confirm_rm_plan(plan.names)
    elif plan.kind == 'run' and status not in (125, 127):
        _record_container(*plan.names)
    elif plan.kind == 'build' and status == 0:
        _confirm_build(plan)
    elif plan.kind == 'build':
        return _record_build_cleanup_custody(plan)
    elif plan.kind == 'mount' and status == 0 and _abs_path(last) and '\n' not in last:
        with _REGISTRY.lock:
            _REGISTRY.mounts.add(last)                    # the path Podman printed for an image this lane mounted: the tree hasher may read it
    elif plan.kind == 'commit' and status == 0 and _IMAGE_ID.fullmatch(last):
        _record_image(last)          # a commit prints the ID of the image it made (no iidfile exists for it)
    return ()


@contextlib.contextmanager
def observe_spawns():
    """For tests: a list of (argv, Popen keyword arguments) of every process spawn() starts inside the block. It only reads."""
    seen = []
    with _REGISTRY.lock:
        _REGISTRY.observers.append(seen)
    try:
        yield seen
    finally:
        with _REGISTRY.lock:
            _REGISTRY.observers.remove(seen)


def spawn(command, **popen_kwargs):
    """A HostCommand through the shared executor (start): judged by the guard, then Popen. A refusal leaves no process."""
    if not isinstance(command, HostCommand):
        guard_refuse('only a HostCommand starts a host process')
    return start(command.argv, env=command.env, _scratch=command.scratch, **popen_kwargs)


def podman_run(args, *, timeout, stdin=None, cwd=None, scratch=None):
    """`podman ARGS` on the host through host_command and the guard. `scratch` is a ScratchStorage: its flags go in the argv
    literally and the call is marked as scratch."""
    argv = [PODMAN, *(scratch.flags() if scratch is not None else []), *args]
    return run_command(host_command(argv, scratch=scratch is not None), timeout=timeout, stdin=stdin, cwd=cwd)


# ---------------------------------------------------------------------------------- every other program: the shared executor
#
# Every process this lane starts (a runner of gate.py or svelte_docs.py, the supervisor of toolchain.py, mcp_filter.py, the tests)
# is started by start() or run_program() below, and by nothing else. The executor is an ALLOWLIST: a program is one of the
# absolute paths of the closed table in _check_program, each with the argv grammar written next to it; there are no generic
# wrappers (no timeout, nice, find, flock, xargs, env, busctl, systemctl, sh or bash with free code), and the executor itself
# implements a timeout. An interpreter runs only (a) `-c` code whose sha256 is a constant of this file, or (b) one of the
# lane's own files named in _ENTRIES (the tools and the probe servers of tests/helpers), hashed when box.py was imported and
# hashed again at the start; no code is registered at run time and no other file path is ever run.

_FORBIDDEN_PROGRAMS = frozenset((
    'podman', 'podman-remote', 'podman-compose', 'docker', 'docker-compose', 'buildah', 'skopeo', 'crun', 'runc', 'conmon', 'nerdctl',
    'crictl', 'distrobox', 'distrobox-host-exec', 'distrobox-enter', 'host-spawn', 'flatpak-spawn', 'systemd-run', 'nsenter', 'sudo', 'doas',
    'su', 'env', 'unshare', 'setpriv', 'chroot', 'xargs', 'strace', 'ltrace', 'gdb', 'busybox', 'machinectl', 'run0', 'pkexec'))
# Programs that can run another program (not named in the closed table, so never started): refused when a word names one by path.
_EXEC_PROGRAMS = frozenset(('timeout', 'nice', 'find', 'flock', 'busctl', 'systemctl', 'gdbus', 'dbus-send', 'make', 'script', 'watch', 'ssh', 'at',
                            'tar', 'sed', 'sh', 'bash', 'dash', 'zsh', 'ksh', 'perl', 'ruby', 'node', 'awk', 'env'))
_ENGINE_TOKEN = re.compile(r'(?<![a-z0-9_])(podman|buildah|skopeo|docker|nerdctl|crictl|distrobox|host-spawn|flatpak-spawn|systemd-run|nsenter)(?![a-z0-9_])',
                           re.IGNORECASE)
ENGINE_TOKEN = _ENGINE_TOKEN                                       # the same pattern under a public name: the equivalence test compares it with the pattern it replaced
_SHELL_WORD = re.compile(r'[\s;|&$`()<>\\\'"]')


def _base(word):
    return os.path.basename(word.strip().rstrip('/')).lower()


def _sha256_text(text):
    return hashlib.sha256(text.encode('utf-8')).hexdigest()


# The `-c` code of an interpreter: the three pinned programs of the host side, plus toolchain.py's file-size limiter (a curl wrapper,
# so it has an argv grammar of its own below). The hash of FILE_LIMITED_EXEC is the value of toolchain.py's constant (a test compares).
FILE_LIMITED_EXEC_SHA256 = 'b3798a454bd0f6e570c98667e0cedc90147b3407aeed281801932fe3c16cb057'
# The control of test_toolchain_round1: Python itself binds the other value of MISE_URL for each divergent source (one argument: a file in a
# scratch directory of this process).
BIND_PROBE_CODE = 'import runpy, sys; print(runpy.run_path(sys.argv[1])["MISE_URL"])'
_PYTHON_CODES = types.MappingProxyType({CANARY_LISTENER_SHA256: 'canary', TREEHASH_SHA256: 'treehash', FILE_LIMITED_EXEC_SHA256: 'limited', REMOVER_CODE_SHA256: 'remover',
                                        hashlib.sha256(BIND_PROBE_CODE.encode('utf-8')).hexdigest(): 'bind'})
# The shell scripts the tests run (workflow steps of this repository, as written there): the sha256 of each text. A shell runs
# nothing else; `-n -c TEXT` (parse only, nothing is executed) takes any text.
SHELL_PINS = types.MappingProxyType({
    'e4053b2c201cb811aa0a6f5b87406a999b51428f42c18d30c9c649578a0a1fa2': 'tests/test_box_hardening.py: a shell that starts `sleep 30` and writes its pid to $0',
    'b6c8b2317b3e9edb447ec302f54dbe3846bb2bb2464c1dbd854e1dc544c780b6': 'tests/test_workflows.py: the two host commands of the dashboard workflow that make the tree manifest',
    '42d0e9b098a3b34a2a92914f6b43b9ea878df4101393ad9d9e818c04acd7946e': 'tests/test_workflows.py: the README merge-checklist chain behind a fake gh function',
    '25bd0a9ac0ceeafa3ebad9e4c0d47aa5b2077878c21a63aa16d95cea03d1948a': 'tests/test_workflows.py: the extra-files script of the dashboard workflow',
    'bc83ccd9a7207773d9f2310af4b249838bdb09ffd03e29e05d99da4e5a84c010':
        'tests/test_gate_cache_record.py: the trusted Git checks and exact judged receipt line in a scratch repository'})
MISE_BINARY_SHA256 = 'ccfe12d7a62c6fb9def2a20db1f210f13a51de881f21fd8c85db4b6312405d07'          # toolchain.MISE_BINARY_SHA (a test compares)


def _build_entries():
    """The lane's own program files and their sha256 as of the import of this module: tools/dashboard/*.py and
    tools/dashboard/tests/helpers/*.py, plain files only. A file that appears or changes later is not one of them."""
    here = os.path.join(_TRUSTED['repo'], 'tools', 'dashboard')
    found = {}
    for directory in (here, os.path.join(here, 'tests', 'helpers')):
        try:
            names = sorted(os.listdir(directory))
        except OSError:
            continue
        for name in names:
            path = os.path.join(directory, name)
            try:
                if not name.endswith('.py') or not stat.S_ISREG(os.lstat(path).st_mode):
                    continue
                with open(path, 'rb') as stream:
                    data = stream.read(8 * 1024 * 1024 + 1)
            except OSError:
                continue
            if len(data) <= 8 * 1024 * 1024:
                found[path] = hashlib.sha256(data).hexdigest()
    return types.MappingProxyType(found)


def _inherit_entries(text, own):
    """The parent's list can only NARROW this process's own: an entry is kept only when this process's own build of the two lane directories
    (`own`, taken when box.py was imported) has the same path with the same hash. A path outside those directories, a file the parent did not
    know, a changed hash, a malformed list: dropped (nothing from the variable is ever added). Ignored altogether unless this process was
    latched at its start, as every child of a latched parent is."""
    if not (_TRUSTED['latch'] and not _TRUSTED['podman_ok']):
        return own
    try:
        data = json.loads(text)
    except ValueError:
        return types.MappingProxyType({})
    if not isinstance(data, dict):
        return types.MappingProxyType({})
    return types.MappingProxyType({path: digest for path, digest in own.items() if data.get(path) == digest})


_INHERITED_ENTRIES = os.environ.get('OC_DASHBOARD_ENTRIES')           # read once, at import, like the latch
_ENTRIES = _inherit_entries(_INHERITED_ENTRIES, _build_entries()) if _INHERITED_ENTRIES is not None else _build_entries()
_ENTRIES_JSON = json.dumps(dict(sorted(_ENTRIES.items())), separators=(',', ':'))
_SIBLINGS = frozenset(('toolchain', 'svelte_docs'))


def load_module(name):
    """The one loader of a sibling module by file for gate.py: `tools.dashboard.<name>` (toolchain, svelte_docs), imported from this
    repository's own tools/dashboard, which must be a plain file of _ENTRIES with the bytes it had when box.py was imported. gate.py
    needs them as modules without importing whatever else a path names."""
    if name not in _SIBLINGS:
        guard_refuse(f'{ascii(name)} is not a module gate.py loads')
    path = os.path.join(_TRUSTED['repo'], 'tools', 'dashboard', name + '.py')
    if not _entry_ok(path):
        guard_refuse(f'{name}.py is not the file box.py saw when it was imported')
    module = importlib.import_module('tools.dashboard.' + name)
    if os.path.realpath(getattr(module, '__file__', '') or '') != path:
        guard_refuse(f'tools.dashboard.{name} was not found at {path}')
    return module


def _entry_ok(path):
    """One of _ENTRIES, reached with no link, still the bytes it had at import."""
    expected = _ENTRIES.get(path) if isinstance(path, str) else None
    if expected is None or os.path.realpath(path) != path:
        return False
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    except OSError:
        return False
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            return False
        data = os.read(fd, 8 * 1024 * 1024 + 1)
        while len(data) <= 8 * 1024 * 1024:
            more = os.read(fd, 1024 * 1024)
            if not more:
                break
            data += more
    finally:
        os.close(fd)
    return len(data) <= 8 * 1024 * 1024 and hashlib.sha256(data).hexdigest() == expected


def _screen(words):
    """No word names a container engine or a wrapper (defence in depth: the grammars below already fix every word)."""
    for word in words:
        name = _base(word)
        if name in _FORBIDDEN_PROGRAMS or ENGINE_NAME.fullmatch(name) or (name in _EXEC_PROGRAMS and '/' in word) \
                or (_ENGINE_TOKEN.search(word) and _SHELL_WORD.search(word)):
            guard_refuse(f'{ascii(word)[:80]}: a container engine or a wrapper (podman, docker, distrobox-host-exec, host-spawn, '
                         'flatpak-spawn, systemd-run, nsenter, sudo, env...) is never started through a runner')


def _abs_path(word):
    return isinstance(word, str) and word.startswith('/') and os.path.normpath(word) == word and '\0' not in word


def _check_limited_exec(args):
    """toolchain.py's bounded curl: `LIMIT /usr/bin/curl --disable --fail --silent --show-error --location --proto =https --proto-redir
    =https --max-redirs 5 --connect-timeout 10 --max-time N --max-filesize LIMIT --output PATH -- https://URL`, nothing else."""
    fixed = ['--disable', '--fail', '--silent', '--show-error', '--location', '--proto', '=https', '--proto-redir', '=https',
             '--max-redirs', '5', '--connect-timeout', '10', '--max-time']
    ok = (len(args) == 2 + len(fixed) + 7 and re.fullmatch(r'[0-9]{1,10}', args[0]) and args[1] == '/usr/bin/curl'
          and args[2:2 + len(fixed)] == fixed)
    tail = args[2 + len(fixed):]
    ok = ok and re.fullmatch(DIGITS_1_4, tail[0]) and tail[1] == '--max-filesize' and tail[2] == args[0] and tail[3] == '--output' \
        and _abs_path(tail[4]) and tail[5] == '--' and re.fullmatch(r'https://[A-Za-z0-9._~:/?#@!$&()*+,;=%-]{1,500}', tail[6] or '')
    if not ok:
        guard_refuse('the file-size limiter runs only the one bounded `curl` form toolchain.py uses')


_FRAME_KINDS = {}


def _file_caller(filename):
    """What a code file is to the lane: `box`, `tests` (anything below tools/dashboard/tests), the name of a lane module, `foreign` (a regular file
    elsewhere: the standard library, a framework, a frozen module), or `unknown`: a relative path, a path that is not an existing regular file (a
    member of an archive, `<string>`), whatever the cwd is. Looked up by the file as it is now, never remembered by its name."""
    if filename.startswith('<frozen '):
        return 'foreign'
    if not os.path.isabs(filename):
        return 'unknown'
    try:
        info = os.stat(filename)
    except OSError:
        return 'unknown'
    if not stat.S_ISREG(info.st_mode):
        return 'unknown'
    path = os.path.realpath(filename)
    here = os.path.join(_TRUSTED['repo'], 'tools', 'dashboard')
    if path == os.path.join(here, 'box.py'):
        return 'box'
    if path.startswith(here + '/tests/'):
        return 'tests'
    if os.path.dirname(path) == here and path.endswith('.py'):
        return os.path.basename(path)[:-3]
    return 'foreign'


# What a frame IS decides which part of the lane it belongs to, so it is not read from a name. A code object's `co_filename` is only a label: a function can be rebuilt
# with another label (and bound to another module's globals) without `compile` or `exec`. A frame therefore counts as the code of a file only if its code object is, by identity,
# one that the module of its globals defines: reachable from that module's own functions and classes (a function's code and every code nested in its constants, a class's methods,
# static and class methods, properties, wrapped functions and the functions its closures hold), or, for the code of the module itself (`<module>`), equal in content to what the
# module's source file compiles to. A copy made at run time is a new object: it is `unknown`, whatever it is named, and `unknown` refuses. The set of a module is built when the first
# of its frames is classified (or when the lane's modules are recorded together), kept per module object (a replaced module gets a new one) and never rebuilt for the same module. So
# the window in which a store can make a relabelled copy genuine lasts from the module's creation until that first look, and it covers everything the set walks: a name in the
# module's namespace, an attribute of one of its classes, `__wrapped__` or `__code__` of one of its functions, a closure cell. After the first look a store changes nothing. What keeps
# product files from making such a store is the scan (tests/test_podman_safety.py: no attribute store on an imported module, class or function, no `__wrapped__`, no write into another
# module's `__dict__` or `vars()`, no `setattr` of an imported object); box.py installs no import hook and leaves the import system alone (README R-3).
_MODULE_CODES = {}           # id of a module's namespace -> (the module, {id(code): code}); a module that is replaced in sys.modules is a new object with a new namespace and a new set


def _codes_of(module):
    """{id(code): code} of every code object the module's own namespace reaches (see above)."""
    found, seen = {}, set()
    work = list(vars(module).values())
    while work:
        item = work.pop()
        if id(item) in seen:
            continue
        seen.add(id(item))
        if isinstance(item, types.CodeType):
            _add_code_objects(item, found)
        else:
            work.extend(_reached_from(item))
    return found


def _add_code_objects(code, found):
    """`code` and the code objects nested in its constants, by id."""
    pending = [code]
    while pending:
        code = pending.pop()
        if id(code) not in found:
            found[id(code)] = code
            pending.extend(c for c in code.co_consts if isinstance(c, types.CodeType))


def _reached_from(item):
    """What one object of a namespace leads to: a function its code, what it wraps and what its closure holds; a method its function; a property its accessors; a class its members; a partial its function."""
    if isinstance(item, types.FunctionType):
        reached = [item.__code__]
        wrapped = getattr(item, '__wrapped__', None)
        if wrapped is not None:
            reached.append(wrapped)
        reached.extend(cell_value for cell in (item.__closure__ or ()) for cell_value in _cell_values(cell))
        return reached
    if isinstance(item, (staticmethod, classmethod, types.MethodType)):
        return [item.__func__]
    if isinstance(item, property):
        return [f for f in (item.fget, item.fset, item.fdel) if f is not None]
    if isinstance(item, type):
        return list(vars(item).values())
    if isinstance(item, (functools.partial, functools.cached_property)):
        return [getattr(item, 'func', None)]
    return []


def _cell_values(cell):
    try:
        value = cell.cell_contents
    except ValueError:
        return []
    return [value] if isinstance(value, (types.FunctionType, type)) else []


_FILE_CODES = {}


def _codes_of_file(path):
    """The set of code objects (by content: equality leaves the file name out) that the source file `path` compiles to, with everything nested in them; built once per file
    and state of the file."""
    info = os.stat(path)
    key = (info.st_mtime_ns, info.st_size)
    held = _FILE_CODES.get(path)
    if held is None or held[0] != key:
        with open(path, 'rb') as stream:
            source = stream.read(8 * 1024 * 1024)
        codes, pending = set(), [compile(source, path, 'exec', dont_inherit=True)]
        while pending:
            code = pending.pop()
            codes.add(code)
            pending.extend(c for c in code.co_consts if isinstance(c, types.CodeType))
        held = _FILE_CODES[path] = (key, codes)
    return held[1]


def _equal_to_its_files_code(frame):
    """Is this frame's code equal in content to code its source file compiles to, the file being the one its globals name (`__file__`) and its code carries? Used for the code of a
    module as such (`<module>`: a script that runs as `__main__`, `python -m unittest`'s own file), which no function reaches, and for nothing else: function code under globals that are
    no module of the process is not genuine. The content of the file is what a relabelled copy of other code cannot be."""
    path, own = frame.f_globals.get('__file__'), frame.f_code.co_filename
    if not (isinstance(path, str) and os.path.isabs(path) and os.path.isabs(own)) or os.path.realpath(path) != os.path.realpath(own):
        return False
    try:
        return frame.f_code in _codes_of_file(own)
    except (OSError, SyntaxError, ValueError, MemoryError, RecursionError):
        return False
def _register_module(module):
    held = _MODULE_CODES.get(id(module.__dict__))
    if held is None or held[0] is not module:
        held = _MODULE_CODES[id(module.__dict__)] = (module, _codes_of(module))
    return held


def record_lane_modules():
    """Record, with their sets, the modules of the lane that the process holds now: those in `sys.modules` and those the package `tools.dashboard` holds as attributes (the files of
    tools/dashboard and its tests). A test may drop a lane module from `sys.modules` and go on using its functions (the package keeps the module it imported), and those frames
    are still that module's own. Only a module that is held when it is looked at is ever recorded; function code of a module that was never held is not genuine."""
    here = os.path.join(_TRUSTED['repo'], 'tools', 'dashboard') + os.sep
    package = sys.modules.get('tools.dashboard')
    held = list(sys.modules.values()) + [v for v in (list(vars(package).values()) if package is not None else []) if isinstance(v, types.ModuleType)]
    for module in held:
        path = getattr(module, '__file__', None)
        if isinstance(path, str) and path.startswith(here) and getattr(module, '__dict__', None) is not None:
            _register_module(module)


def _is_its_modules_own_code(frame):
    """Is this frame's code genuinely the code of its globals' module? The globals must be the namespace of a module the process holds (`sys.modules`, or recorded by
    `record_lane_modules` before a test took it out), and the code object must be, by identity, one that namespace reaches; the module's set is built once, for that module
    object. The only exception is the code of the module as such (`<module>`), which no function reaches: it must equal, in content, what the file its globals and its code name
    compiles to. Function code under globals that are no module the process holds is not genuine, whatever file it names. A relabelled copy of other code is neither."""
    glob, code = frame.f_globals, frame.f_code
    held = _MODULE_CODES.get(id(glob))
    if held is None or held[0].__dict__ is not glob:
        name = glob.get('__name__')
        module = sys.modules.get(name) if isinstance(name, str) else None
        if module is not None and getattr(module, '__dict__', None) is glob:
            held = _register_module(module)
        else:
            record_lane_modules()
            held = _MODULE_CODES.get(id(glob))
    if held is None or held[0].__dict__ is not glob:
        return code.co_name == '<module>' and _equal_to_its_files_code(frame)
    return held[1].get(id(code)) is code or (code.co_name == '<module>' and _equal_to_its_files_code(frame))


def _frame_kind(frame):
    """What part of the lane a FRAME is: `_file_caller` of its code's file, but only for code that is genuinely its module's own (`_is_its_modules_own_code`); any other code, a
    relabelled copy included, is `unknown`. Remembered per (code object, globals) by identity, not by file name: two code objects compiled from the same source under different
    file names compare equal and hash alike (equality leaves the file name out), so they would share one answer, and one function body can run under several globals."""
    code, glob = frame.f_code, frame.f_globals
    known = _FRAME_KINDS.get((id(code), id(glob)))
    if known is None or known[0] is not code or known[1] is not glob:
        kind = _file_caller(code.co_filename)
        if kind != 'unknown' and not _is_its_modules_own_code(frame):
            kind = 'unknown'
        known = _FRAME_KINDS[(id(code), id(glob))] = (code, glob, kind)
    return known[2]


def _callers():
    """(the innermost part of the lane or unknown code on the stack outside box.py, whether any tests frame is on the stack). Read from the frames'
    own code, so no argument can claim to be toolchain.py: it is whichever file the code that asked to start a process is in. Frames of the
    standard library and other files are passed over; code the lane does not know (`unknown`) that asks is itself the caller."""
    frame = sys._getframe(1)
    innermost, tests = None, False
    while frame is not None:
        kind = _frame_kind(frame)
        if kind == 'tests':
            tests = True
        if innermost is None and kind not in ('foreign', 'box'):
            innermost = kind
        frame = frame.f_back
    return innermost or 'box', tests


# Which callers' rows a program may be started under: each caller has its own, and a row of one is refused from another. `tests` is every file
# below tools/dashboard/tests (a test that reaches a runner through tc.run or gate.Git is judged by the runner's rows and the tests').
_ROW_CALLERS = types.MappingProxyType({
    'git': frozenset(('gate', 'svelte_docs', 'tests', 'generate', 'box')),
    'pinned-code': frozenset(('tests',)),                    # the tree hasher, the canary listener, the bind probe
    'limiter': frozenset(('toolchain',)),                    # toolchain.py's bounded curl
    'lane-file': frozenset(('tests',)),                      # any file of the lane's manifest (a tool, a probe server)
    'lock-review': frozenset(('gate',)),                     # gate.py: lock_review.py (and the stand-in of its tests)
    'probe-server': frozenset(('mcp_filter',)),              # mcp_filter.py: a file of tests/helpers
    'shell': frozenset(('tests',)),
    'small': frozenset(('tests',)),                          # sleep, grep, dpkg-query
    'gpg': frozenset(('toolchain',)),
    'mise': frozenset(('toolchain',)),
    'node': frozenset(('toolchain',)),
})


def _row(allowed, name):
    if not (allowed & _ROW_CALLERS[name]):
        guard_refuse(f'this caller ({"/".join(sorted(allowed))}) has no `{name}` row: the table is one per caller, and a row of another caller is refused')


def _check_python(words, allowed):
    rest = words[1:]
    if rest[:2] != ['-I', '-B'] or len(rest) < 3:
        guard_refuse('python runs as `-I -B -c CODE ...` (a pinned code object) or `-I -B ENTRY ...` (one of the lane\'s own files)')
    if rest[2] == '-c':
        _check_python_code(rest, allowed)
    else:
        _check_python_entry(rest, allowed)


def _check_python_code(rest, allowed):
    """`-I -B -c CODE words`: CODE is a pinned code object (its sha256 is a constant of box.py), judged with its words."""
    kind = _PYTHON_CODES.get(_sha256_text(rest[3])) if len(rest) >= 4 else None
    if kind is None:
        guard_refuse('python runs `-c` code only when its sha256 is one of the constants of box.py (no code is registered at run time)')
    if _ENGINE_TOKEN.search(rest[3]):
        guard_refuse('a pinned code object names a container engine or a wrapper')
    _row(allowed, 'limiter' if kind == 'limited' else 'pinned-code')
    if kind == 'limited':
        _check_limited_exec(rest[4:])
    elif kind == 'bind':
        _check_bind_probe(rest)
    else:
        _check_pinned(kind, rest[4:])
        _screen(rest[4:])


def _check_bind_probe(rest):
    if len(rest) != 5:
        guard_refuse('the bind probe takes one argument: a file')
    checked_scratch_path(rest[4])
    if os.path.islink(rest[4]) or not os.path.isfile(rest[4]):
        guard_refuse('the bind probe reads a plain file of a scratch directory of this process')


def _check_python_entry(rest, allowed):
    """`-I -B ENTRY words`: ENTRY is one of the lane's own files, started by a caller that may start it, with the arguments of its shape."""
    if rest[2].startswith('-') or not _entry_ok(rest[2]):
        guard_refuse('python runs a file only when it is one of the lane\'s own (tools/dashboard/*.py, tests/helpers/*.py) with the '
                     'bytes the first process had when it imported box.py (and that process\'s list can only be narrowed)')
    here = os.path.join(_TRUSTED['repo'], 'tools', 'dashboard')
    helpers = here + '/tests/helpers/'
    permitted = ('tests' in allowed
                 or ('gate' in allowed and rest[2] in (here + '/lock_review.py', helpers + 'fake_lock_review.py'))
                 or ('mcp_filter' in allowed and rest[2].startswith(helpers)))
    if not permitted:
        guard_refuse(f'this caller ({"/".join(sorted(allowed))}) does not start this file: gate.py starts lock_review.py, mcp_filter.py a probe server of tests/helpers, '
                     'toolchain.py no lane file at all')
    _check_entry_arguments(rest[2], rest[3:])


def _is_mode_word(word):
    return bool(re.fullmatch(r'[a-z][a-z-]{1,20}', word))


# The helpers of tests/helpers take NO import root from their arguments: each derives it from its own resolved file, and the row fixes the
# exact argv. Every other file of the lane is a tool with its own command line (screened word by word).
_HELPER_ARGUMENTS = types.MappingProxyType({
    'latch_state.py': lambda args: not args,
    'real_host_child.py': lambda args: not args,
    'run_supervisor_cases.py': lambda args: not args,
    'entries_state.py': lambda args: not args,
    'scratch_state.py': lambda args: not args,
    'supervisor_harness.py': lambda args: len(args) == 2 and _abs_path(args[0]) and _is_mode_word(args[1]),
    'no_tools_ci_import.py': lambda args: len(args) == 1 and _abs_path(args[0]),
    'podman_driver.py': lambda args: len(args) == 1 and _abs_path(args[0]),
})


def _check_entry_arguments(entry, args):
    helpers = os.path.join(_TRUSTED['repo'], 'tools', 'dashboard', 'tests', 'helpers') + '/'
    if entry.startswith(helpers) and entry[len(helpers):] in _HELPER_ARGUMENTS:
        name = entry[len(helpers):]
        if not _HELPER_ARGUMENTS[name](args):
            guard_refuse(f'{name} runs with its one argument shape (no repository root: it takes its own from its file)')
        if name in ('podman_driver.py', 'supervisor_harness.py'):
            checked_scratch_path(args[0])                    # its configuration file, or its working directory, is in a scratch directory of this process
        _screen(args)
        return
    _screen(args)


def _check_shell(words):
    rest = words[1:]
    if len(rest) == 3 and rest[:2] == ['-n', '-c']:
        return                                                   # parse only: nothing is executed
    if len(rest) >= 2 and rest[0] == '-c' and _sha256_text(rest[1]) in SHELL_PINS:
        if _ENGINE_TOKEN.search(rest[1]):
            guard_refuse('a pinned shell script names a container engine or a wrapper')
        _screen(rest[2:])
        return
    guard_refuse(f'a shell runs `-n -c TEXT` (parse only) or `-c TEXT` whose sha256 is a constant of box.py ({_sha256_text(rest[1])[:16] if len(rest) > 1 else ""})')


def _check_sleep(words):
    if len(words) != 2 or not re.fullmatch(DIGITS_1_4, words[1]):
        guard_refuse('sleep takes one number of seconds')


def _check_grep(words):
    if len(words) != 3 or words[1] != '-E' or words[2].startswith('-') or len(words[2]) > 2000:
        guard_refuse('grep is `grep -E PATTERN` over its standard input')


def _check_dpkg_query(words):
    """`dpkg-query` reads the escape `\\n` (a backslash and an n) in a format string itself (man dpkg-query, "-f"): that one form is the listing, not a literal newline character."""
    if words[1:] != ['-W', '-f=${Package} ${Version} ${Architecture}\\n']:
        guard_refuse('dpkg-query is the one `-W -f=...` listing the tests compare')


def _check_gpg(words):
    rest = words[1:]
    ok = (len(rest) == 11 and rest[0:2] == ['--batch', '--no-default-keyring'] and rest[2] == '--keyring' and _abs_path(rest[3])
          and rest[4] == '--homedir' and _abs_path(rest[5]) and rest[6:9] == ['--status-fd', '1', '--verify'] and _abs_path(rest[9])
          and _abs_path(rest[10]))
    if not ok:
        guard_refuse('gpg is the one signature check of toolchain.py: `--batch --no-default-keyring --keyring K --homedir H --status-fd 1 --verify SIG FILE`')


_MISE_SUBCOMMANDS = (('config', 'ls', '--json'), ('install', '--locked', 'node'), ('bin-paths', 'node'), ('lock',))
_VERIFIED = {}


def _check_mise(words, env):
    """The pinned mise binary (its sha256 is a constant) in the forms toolchain.py uses: `mise --cd DIR config ls --json | trust FILE |
    install --locked node | bin-paths node | lock`."""
    program = words[0]
    try:
        fd = os.open(program, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    except OSError:
        guard_refuse('the mise binary cannot be opened (no link)')
    try:
        info = os.fstat(fd)
        key = (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid():
            guard_refuse('the mise binary is not a regular file of the user')
        if _VERIFIED.get(program) != key:
            digest = hashlib.sha256()
            while block := os.read(fd, 1024 * 1024):
                digest.update(block)
            if digest.hexdigest() != MISE_BINARY_SHA256:
                guard_refuse('the mise binary is not the pinned one (sha256)')
            _VERIFIED[program] = key
    finally:
        os.close(fd)
    rest = words[1:]
    if not (len(rest) >= 3 and rest[0] == '--cd' and _abs_path(rest[1])):
        guard_refuse('mise runs as `mise --cd DIR SUBCOMMAND`')
    project = _mise_project(rest[1])
    _mise_environment(env, os.path.dirname(project))
    sub = tuple(rest[2:])
    if not (sub in _MISE_SUBCOMMANDS or (len(sub) == 2 and sub[0] == 'trust' and sub[1] == project + '/mise.toml')):
        guard_refuse(f'mise does not run {ascii(" ".join(sub))[:60]} (`trust` takes the mise.toml of the project directory)')


_MISE_FIXED = types.MappingProxyType({'PATH': SYSTEM_PATH, 'LC_ALL': UTF8_LOCALE, 'PYTHONDONTWRITEBYTECODE': '1', 'MISE_NO_ENV': '1', 'MISE_NO_HOOKS': '1',
                                      'MISE_AUTO_INSTALL': '0', 'MISE_PARANOID': '1', 'MISE_OVERRIDE_CONFIG_FILENAMES': MISE_FILE,
                                      'MISE_OVERRIDE_TOOL_VERSIONS_FILENAMES': '.oc-ci-disabled-tool-versions', 'MISE_IDIOMATIC_VERSION_FILE_ENABLE_TOOLS': ''})
_MISE_IN_SCRATCH = types.MappingProxyType({'HOME': 'home', 'XDG_CONFIG_HOME': 'xdg-config', 'XDG_DATA_HOME': 'xdg-data', 'XDG_CACHE_HOME': 'xdg-cache',
                                           'XDG_STATE_HOME': 'xdg-state', 'TMPDIR': 'tmp', 'MISE_TMP_DIR': 'tmp', 'MISE_CONFIG_DIR': 'mise-config',
                                           'MISE_DATA_DIR': 'mise-data', 'MISE_CACHE_DIR': 'mise-cache', 'MISE_STATE_DIR': 'mise-state',
                                           'MISE_SYSTEM_CONFIG_DIR': 'mise-system-config', 'MISE_SYSTEM_DATA_DIR': 'mise-system-data',
                                           'MISE_SYSTEM_INSTALLS_DIR': 'mise-system-installs', 'MISE_SHARED_INSTALL_DIRS': 'mise-shared-installs'})


def _check_mise_values(env, scratch):
    """Every value of mise's environment: the fixed ones exactly, the scratch ones inside the scratch directory, the configuration files the one empty file, the lock setting and the installs directory."""
    for key, value in _MISE_FIXED.items():
        if env[key] != value:
            guard_refuse(f'mise\'s environment has {key} other than {ascii(value)}')
    for key, name in _MISE_IN_SCRATCH.items():
        if env[key] != scratch + '/' + name:
            guard_refuse(f'mise\'s environment has {key} outside the scratch directory')
    empty = scratch + '/empty.toml'
    if env['MISE_CEILING_PATHS'] != scratch or env['MISE_GLOBAL_CONFIG_FILE'] != empty or env['MISE_SYSTEM_CONFIG_FILE'] != empty \
            or env.get('MISE_NODE_DEFAULT_PACKAGES_FILE', empty) != empty:
        guard_refuse('mise reads the project\'s mise.toml and one empty configuration file below the scratch directory, nothing else')
    if env['MISE_LOCKED'] not in ('1', '0') or not _abs_path(env['MISE_INSTALLS_DIR']):
        guard_refuse('mise\'s lock setting is `1` (`0` for `lock`) and its installs directory an absolute path')


def _check_mise_empty_file(empty):
    try:
        info = os.lstat(empty)
    except OSError:
        guard_refuse('the empty configuration file of the scratch directory is missing')
    if not stat.S_ISREG(info.st_mode) or info.st_size or info.st_uid != os.getuid():
        guard_refuse('the empty configuration file of the scratch directory is not an empty regular file of the user')


def _mise_environment(env, scratch):
    """The environment mise is started with is toolchain.py's own, exactly, or the call is refused: nothing else that mise reads is there. The
    configuration it may read is only the project's `mise.toml` (MISE_OVERRIDE_CONFIG_FILENAMES, MISE_CEILING_PATHS = the scratch directory, so
    nothing above it is looked at), the global and the system configuration are one empty file of the scratch directory, hooks and `[env]` sources
    are switched off (MISE_NO_HOOKS, MISE_NO_ENV), nothing installs by itself (MISE_AUTO_INSTALL=0) and the lock is enforced (MISE_PARANOID).
    Only MISE_LOCKED (`1`; `0` for `lock`), MISE_INSTALLS_DIR (an absolute path: the persistent or `--into` installs directory) and
    MISE_NODE_DEFAULT_PACKAGES_FILE (the empty file) are free of the scratch directory."""
    if not isinstance(env, dict) and not isinstance(env, types.MappingProxyType):
        guard_refuse('mise is started with the environment toolchain.py builds for it, not the process environment')
    env = dict(env)
    expected = set(_MISE_FIXED) | set(_MISE_IN_SCRATCH) | {'MISE_CEILING_PATHS', 'MISE_GLOBAL_CONFIG_FILE', 'MISE_SYSTEM_CONFIG_FILE', 'MISE_LOCKED', 'MISE_INSTALLS_DIR'}
    extra = set(env) - expected - {'MISE_NODE_DEFAULT_PACKAGES_FILE'}
    if extra or not expected <= set(env):
        guard_refuse(f'mise\'s environment is not the one toolchain.py builds: {ascii(sorted(extra | (expected - set(env))))[:120]}')
    _check_mise_values(env, scratch)
    _check_mise_empty_file(scratch + '/empty.toml')


def _mise_project(path):
    """The one directory mise is aimed at: the private `project` directory toolchain.py makes in its own scratch directory (`dashboard-*`,
    marked `.oc-dashboard-scratch`, no link, the user's), holding the committed tools/dashboard/mise.toml byte for byte (a configuration of
    exactly the pinned settings and tools: no `[hooks]`, no `[env]`, no tasks, no tool `postinstall`; the environment toolchain.py gives mise
    also sets MISE_NO_HOOKS and MISE_NO_ENV) and, at most, the lock file. Anything else in that directory refuses the call."""
    scratch = os.path.dirname(path)
    marker = os.path.join(scratch, '.oc-dashboard-scratch')
    if os.path.basename(path) != 'project' or not os.path.basename(scratch).startswith('dashboard-') or os.path.realpath(path) != path:
        guard_refuse('mise is aimed only at the `project` directory of a toolchain scratch directory')
    try:
        info, parent = os.lstat(path), os.lstat(scratch)
        os.lstat(marker)
    except OSError:
        guard_refuse('mise\'s project directory is not inside a marked toolchain scratch directory')
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) & 0o022 or not stat.S_ISDIR(parent.st_mode) \
            or parent.st_uid != os.getuid() or stat.S_IMODE(parent.st_mode) & 0o022 or os.path.islink(marker):
        guard_refuse('mise\'s project directory is not a private directory of the user')
    names = set(os.listdir(path))
    if not names <= {MISE_FILE, 'mise.lock'} or MISE_FILE not in names:
        guard_refuse('mise\'s project directory holds only mise.toml and mise.lock')
    if read_regular(path + '/mise.toml', 16 * 1024) != read_regular(os.path.join(_TRUSTED['repo'], 'tools', 'dashboard', MISE_FILE), 16 * 1024):
        guard_refuse('mise\'s project mise.toml is not the committed tools/dashboard/mise.toml')
    return path


def _check_node_probe(words):
    """node and npm `--version`, and only the binary of a Node root that `verify_node_root` (called by toolchain.py after `mise install`)
    verified in this process: same device and inode of the root and of the file, same size and mtime, the manifest built by toolchain.py's
    strict walk (and, for the persistent root, `toolchain.node_dir('full')`). No pattern of a path is a reason to run anything."""
    if len(words) != 2 or words[1] != '--version':
        guard_refuse('node and npm run only as `--version`')
    path = words[0]
    root, name = os.path.dirname(os.path.dirname(path)), os.path.basename(path)
    with _REGISTRY.lock:
        known = _REGISTRY.node_roots.get(root)
    if known is None or os.path.dirname(path) != root + '/bin' or name not in ('node', 'npm'):
        guard_refuse('node and npm run only from a Node root that was verified by this process')
    try:
        root_info, file_info = os.lstat(root), os.stat(path)           # npm is the archive's own link: followed once, inside the verified root
    except OSError:
        guard_refuse('the verified Node root is gone')
    if (root_info.st_dev, root_info.st_ino) != known['root']:
        guard_refuse('the Node root is not the directory that was verified')
    target = os.path.realpath(path)
    if not (target + '/').startswith(root + '/') or (name == 'node' and target != path):
        guard_refuse('the Node binary is not the file that was verified')
    if name == 'node' and (file_info.st_dev, file_info.st_ino, file_info.st_size, file_info.st_mtime_ns) != known['node']:
        guard_refuse('the Node binary is not the file that was verified')


def _check_program_table(program, words, env, allowed):
    """The closed table: program path -> its grammar, and the callers whose row it is."""
    if program == PYTHON_PATH:
        _check_python(words, allowed)
    elif program in ('/usr/bin/bash', '/usr/bin/sh'):
        _row(allowed, 'shell')
        _check_shell(words)
    elif program == '/usr/bin/sleep':
        _row(allowed, 'small')
        _check_sleep(words)
    elif program == '/usr/bin/grep':
        _row(allowed, 'small')
        _check_grep(words)
    elif program == '/usr/bin/dpkg-query':
        _row(allowed, 'small')
        _check_dpkg_query(words)
    elif program == '/usr/bin/gpg':
        _row(allowed, 'gpg')
        _check_gpg(words)
    elif os.path.basename(program) == 'mise':
        _row(allowed, 'mise')
        _check_mise(words, env)
    elif os.path.basename(program) in ('node', 'npm') and os.path.basename(os.path.dirname(program)) == 'bin':
        _row(allowed, 'node')
        _check_node_probe(words)
    else:
        guard_refuse(f'{ascii(program)[:80]} is not in the closed table of programs this lane starts')


def check_program(argv, env=None, *, caller=None):
    """Judge an argv that is not a host command (no wrapper, no `env -i`): the program is git (exact shapes, _check_git) or a row of
    the closed table above, whose argv grammar it must match word for word, and the row must be one of the CALLER's: the part of the lane
    whose code asked (read from the stack, never from an argument; a tests frame on the stack adds the tests' rows). `caller=` lets a test ask how
    another caller would be judged (a judgement only: nothing is started by it). Returns a GuardPlan."""
    words = _words(argv)
    if env is not None:
        _exact_environment(env)
    innermost, tests = _callers()
    if innermost == 'unknown' and caller is None:
        guard_refuse('code the lane does not know (a relative or non-file path, an archive member, a string) asked to start a process')
    if caller is not None:
        if not tests or caller not in {'gate', 'svelte_docs', 'toolchain', 'mcp_filter', 'generate', 'box', 'tests'}:
            guard_refuse('only a test asks how another caller would be judged')
        allowed = {caller}
    else:
        allowed = {innermost} | ({'tests'} if tests else set())
    program = words[0]
    if not _abs_path(program):
        guard_refuse(f'a program is named by a normalised absolute path, not {ascii(program)[:60]}')
    base = _base(program)
    if (base == 'git' or base.startswith('git-')) and program != _TRUSTED['vcs']:
        guard_refuse('git runs only as /usr/bin/git, in the one shape of _check_git')
    if program == _TRUSTED['vcs']:
        _row(allowed, 'git')
        _check_git(words, env)
        return GuardPlan(kind='git')
    _check_program_table(program, words, env, allowed)
    return GuardPlan(kind='program')


_REAL_HOST_ATTEMPTS = []          # process-wide: every start the latch refused


def real_host_attempts():
    return tuple(_REAL_HOST_ATTEMPTS)


def _touches_real_host(words):
    """True when the argv starts the real wrapper or the real engine and no fake host is installed."""
    if _REGISTRY.fake is not None or not words:
        return False
    if words[0] == _TRUSTED['dispatch']:
        return True
    i = 0
    while i < len(words) and (words[i] in (_TRUSTED['env'], '-i') or re.fullmatch(ENV_ASSIGNMENT, words[i], re.S)):
        i += 1
    return i < len(words) and words[i] == _TRUSTED['engine']


def _latch_on():
    """The kill switch, as the environment of THIS process was at its start (read once, when box.py was imported): OC_DASHBOARD_NO_REAL_HOST=1
    and no OC_DASHBOARD_PODMAN=1. Later changes to os.environ have no effect, in either direction."""
    return _TRUSTED['latch'] and not _TRUSTED['podman_ok']


def _latched(words):
    return _latch_on() and _touches_real_host(words)


_REAL_HOST_STARTS = []            # process-wide: every start of the real wrapper or the real engine that went ahead


def real_host_starts():
    return tuple(_REAL_HOST_STARTS)


def entries_digest():
    """sha256 of the list of lane files (paths and hashes) this process works from: its own, or the one it inherited from its parent."""
    return hashlib.sha256(_ENTRIES_JSON.encode('utf-8')).hexdigest()


def lane_root():
    """The repository root the executor's table names (bound when box.py was imported): a helper checks the root it derived from its own file
    against it."""
    return _TRUSTED['repo']


def latch_active():
    """True when this process started with OC_DASHBOARD_NO_REAL_HOST=1 and without OC_DASHBOARD_PODMAN=1 (read once at import)."""
    return _latch_on()


def real_host_log_path():
    """The file every latched process (this one and its children) appends its real-host starts and refusals to ('' when none)."""
    return _TRUSTED['real_host_log']


def real_host_latched(words):
    """True when the real-host latch would refuse this argv (the latch is on, no fake host is installed)."""
    return _latched(list(words))


def _note_real_host(kind, words):
    """Append a line to the file OC_DASHBOARD_REAL_HOST_LOG named at the start of the process (inherited by every child): who tried to
    reach the real host. The zero-real-host test reads it, so a child process is covered too."""
    path = _TRUSTED['real_host_log']
    if not path:
        return
    line = f'{kind} pid={os.getpid()} {" ".join(words[:6])}\n'.encode('utf-8', 'replace')
    try:
        fd = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_NOFOLLOW | os.O_CLOEXEC)
    except OSError:
        return
    try:
        os.write(fd, line)
    finally:
        os.close(fd)


def _exact_environment(env):
    """A plain dict copy of `env` whose names and values are all exact `str` (never a subclass: Popen encodes each with its own encode()), a name without
    `=` or NUL, a value without NUL."""
    copy = dict(env)
    for key, value in copy.items():
        if type(key) is not str or type(value) is not str or '\0' in key or '\0' in value or '=' in key or not key:
            guard_refuse('every environment name and value is an exact str (not a subclass), a name without `=` or NUL')
    return copy


def _child_env(env):
    """The environment of a child: the caller's (or this process's), always with this process's list of lane files (`OC_DASHBOARD_ENTRIES`,
    whatever the caller passed), and while the latch is on `OC_DASHBOARD_NO_REAL_HOST=1` and the log path, whatever the caller passed;
    `OC_DASHBOARD_PODMAN` never goes to a child of a latched process. `OC_DASHBOARD_SCRATCH` is the caller's never: it is what this process made (`_scratch_for_children`)."""
    child = _exact_environment(os.environ if env is None else env)      # a plain copy: what is checked is what is passed on
    child['OC_DASHBOARD_ENTRIES'] = _ENTRIES_JSON            # the list of lane files this process knows, with their hashes: the child inherits it
    child.pop(SCRATCH_ENV, None)                              # never the caller's: only what this process made and can vouch for, below
    mine = _scratch_for_children()
    if mine:
        child[SCRATCH_ENV] = mine
    if not _latch_on():
        return child
    child.pop('OC_DASHBOARD_PODMAN', None)
    child['OC_DASHBOARD_NO_REAL_HOST'] = '1'
    if _TRUSTED['real_host_log']:
        child.setdefault('OC_DASHBOARD_REAL_HOST_LOG', _TRUSTED['real_host_log'])          # a test may point a probe child at a log of its own
    return child


def child_env(env):
    """The environment every child of the lane gets: `_child_env`. toolchain.run hands it to the byte-pinned supervisor, which starts the child."""
    return _child_env(env)


def _judge(words, env, scratch):
    if words[0] == _dispatch() or words[:2] == [_TRUSTED['env'], '-i']:
        return podman_guard(words, scratch=scratch, env=env)
    if scratch:
        guard_refuse('only a host command is marked as scratch')
    return check_program(words, env)


_START_KEYWORDS = frozenset(('stdin', 'stdout', 'stderr', 'cwd', 'text', 'encoding', 'errors', 'start_new_session', 'close_fds', 'bufsize'))


def _check_start_keywords(popen_kwargs):
    """Only what the lane uses is passed on to Popen: a keyword that changes WHAT runs (`executable`, `shell`, `preexec_fn`, `pass_fds`, `user`,
    `group`, `extra_groups`, `umask`, `process_group`, `startupinfo`, `creationflags`, `restore_signals`, `env` other than through the judged `env`)
    or how it is sandboxed (`close_fds=False`) is refused, and so is anything a later Python adds. `cwd`, if given, is an absolute directory with no link."""
    for key in popen_kwargs:
        if key not in _START_KEYWORDS:
            guard_refuse(f'start does not take the keyword {ascii(key)}: only {", ".join(sorted(_START_KEYWORDS))}')
    if popen_kwargs.get('close_fds', True) is not True:
        guard_refuse('start runs with close_fds=True')
    if popen_kwargs.get('bufsize', 0) != 0 or isinstance(popen_kwargs.get('bufsize', 0), bool):
        guard_refuse('start runs with bufsize=0 (run_oneshot\'s unbuffered pipes), the one value the lane uses')
    cwd = popen_kwargs.get('cwd')
    if cwd is not None:
        try:
            cwd = os.fspath(cwd)
        except TypeError:
            guard_refuse('cwd is a path')
        if type(cwd) is not str or not _abs_path(cwd) or os.path.realpath(cwd) != cwd or not os.path.isdir(cwd):
            guard_refuse(f'cwd is an absolute directory reached with no link, an exact str, not {ascii(cwd)[:60]}')
        popen_kwargs['cwd'] = cwd                                    # Popen gets the exact str that was checked, not the object it came in


def start(argv, *, env=None, _scratch=False, **popen_kwargs):
    """The one place under tools/dashboard that starts a process: judge first (a host command by podman_guard, anything else by
    check_program), refuse the real host when a stubbed test would reach it, then Popen. A refusal leaves no process."""
    _check_start_keywords(popen_kwargs)
    words = _words(argv)
    child = _child_env(env)                                           # exact types first: what is judged below is what is run
    plan = _judge(words, env, _scratch)
    if _latched(words):
        (_REGISTRY.latched if _REGISTRY.expect_latch else _REAL_HOST_ATTEMPTS).append(tuple(words[:6]))
        if not _REGISTRY.expect_latch:
            _note_real_host('refused', words)
        guard_refuse('a stubbed test reached the real host (OC_DASHBOARD_NO_REAL_HOST=1): install a fake host (box.fake_host)')
    _fake_still_ok(words)
    _prepare_build_iidfile(plan)
    binding = plan.build_netns_binding if isinstance(plan, GuardPlan) else None
    words, netns_dup_fd = _prepare_build_netns_launch(words, binding)
    if netns_dup_fd >= 0:
        popen_kwargs['pass_fds'] = (netns_dup_fd,)
    try:
        for seen in _REGISTRY.observers[:]:
            seen.append((tuple(words), dict(popen_kwargs)))
        if _touches_real_host(words):
            _REAL_HOST_STARTS.append(tuple(words[:6]))
            _note_real_host('started', words)
        with _ENTER('start', words, child, popen_kwargs.get('cwd')):
            proc = subprocess.Popen(words, env=child, **popen_kwargs)
    finally:
        if netns_dup_fd >= 0:
            with contextlib.suppress(OSError):
                os.close(netns_dup_fd)
    _remove_vouchers_when_done(proc, _vouch_for_child(child, proc.pid, words))      # a voucher for the lane-file child that may take over this process's scratch directories; gone when it is waited on
    proc.guard_plan = plan
    return proc


def run_program(argv, *, env=None, cwd=None, input=None, timeout=None, capture_output=False, text=False, check=False,
                stdin=None, stdout=None, stderr=None, encoding=None, start_new_session=False):
    """subprocess.run through the guard: returns a CompletedProcess; a timeout kills the process and raises TimeoutExpired. A program with
    `start_new_session` gets no signal from the terminal: inside a SignalScope (and without `input`) a signal goes on to its whole group, and a
    timeout kills the whole group."""
    scope = SignalScope.current if start_new_session and input is None else None
    if capture_output:
        stdout = stderr = PIPE
    if input is not None:
        stdin = PIPE
    proc = start(argv, env=env, cwd=cwd, stdin=stdin, stdout=stdout, stderr=stderr, text=text, encoding=encoding,
                 start_new_session=start_new_session)
    with proc:
        try:
            out, err = _communicate(proc, input, timeout, scope)
        except TimeoutExpired:
            if scope is None:
                proc.kill()
                proc.communicate()
            else:                                                     # a helper of its own (git's transport) may hold the pipes
                kill_group(proc)
                last_read(proc)
            raise
        except BaseException:
            proc.kill()
            raise
        finally:
            if scope is not None:
                scope.settle()
    if check and proc.returncode:
        raise CalledProcessError(proc.returncode, list(argv), out, err)
    return CompletedProcess(list(argv), proc.returncode, out, err)


def _arm_audit_hook():
    """Tell the hook box.start's code object (the supervisor's `execute` and `prctl` were taken when the hook was built). Until then every start event
    is refused."""
    _ARM(start.__code__)


_arm_audit_hook()


def git_argv(repo, args, *, fetch=False, file_remote=False):
    """(argv, env) of one git call in the one shape the guard accepts: the fixed -c words in front of the caller's, `-C repo`,
    `--no-pager`, and the environment the runner builds. gate.py and svelte_docs.py build theirs here."""
    flags = [*_GIT_FLAGS, *(_GIT_FETCH_FLAGS if fetch else ()), *(_GIT_FILE_FLAGS if fetch and file_remote else ())]
    return [_TRUSTED['vcs'], *flags, '-C', str(repo), '--no-pager', *args], dict(_GIT_ENV)


def git_writer_command(repo, args):
    """git that writes (init, add, commit, ...) in a scratch repository a test made: the same shape with an identity."""
    argv = [_TRUSTED['vcs'], *_GIT_FLAGS, *_GIT_WRITER_FLAGS, '-C', str(repo), '--no-pager', *args]
    return HostCommand(tuple(argv), dict(_GIT_ENV))


def run_git_writer(repo, args, *, input=None, timeout=60, check=True):
    """Run git_writer_command (init, add, commit, ... in a scratch repository a test made) and return the CompletedProcess."""
    command = git_writer_command(repo, args)
    return run_program(list(command.argv), env=command.env, input=input, capture_output=True, timeout=timeout, check=check)


MIN_STALE_SECONDS = 24 * 3600


def _abandoned_scratch(path, now, min_age):
    """The `lstat` of a directory that can be shown abandoned (see stale_scratch_dirs), or None."""
    try:
        info = os.lstat(path)
    except OSError:
        return None
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid():
        return None
    record = _read_owner_marker(path)
    if record is None or record['uid'] != os.getuid() or now - record['created'] < min_age:
        return None
    if _start_ticks(record['pid']) == record['start']:              # the process that made it still runs
        return None
    return info


def stale_scratch_dirs(*, now=None, min_age=MIN_STALE_SECONDS):
    """The user's /tmp/oc-box-* directories that this registry did not make and that can be shown abandoned: a directory (no link) owned by the
    user whose `.oc-box-owner` marker records this user, a process that is no longer alive (PID and start time, so a reused PID does
    not count as alive) and an age of at least 24 hours. A directory without a valid marker is never listed (the user decides)."""
    if min_age < MIN_STALE_SECONDS:
        guard_refuse('a scratch directory is stale only after 24 hours')
    now = time.time() if now is None else now
    base = system_tmp()
    found = []
    with _REGISTRY.lock:
        mine = set(_REGISTRY.scratch)
    for entry in os.scandir(base):
        if SCRATCH_TOP.fullmatch(entry.name) and entry.path not in mine:
            info = _abandoned_scratch(entry.path, now, min_age)
            if info is not None:
                found.append((entry.path, info.st_dev, info.st_ino))
    return found


def sweep_stale_scratch(*, now=None, min_age=MIN_STALE_SECONDS):
    """Remove the stale directories stale_scratch_dirs lists, each with the pinned remover and the device and inode read now.
    Returns the paths removed. (`box.py clean-scratch`.)"""
    removed = []
    for path, dev, ino in stale_scratch_dirs(now=now, min_age=min_age):
        with _REGISTRY.lock:
            _REGISTRY.scratch[path] = (dev, ino)
        remove_scratch_tree(path)
        removed.append(path)
    return removed


def git_command(repo, args):
    """/usr/bin/git by absolute path in the one shape the guard accepts (see git_argv); no bare command name."""
    argv, env = git_argv(repo, args)
    return HostCommand(tuple(argv), env)


def kill_group(proc, number=signal.SIGKILL):
    """Signal the whole process group of a child started with start_new_session: the wrapper script runs host-spawn as
    a child, not by exec, so a signal to the shell alone would leave host-spawn and Podman running."""
    try:
        signal_group(proc, number)
    except OSError:
        with contextlib.suppress(OSError):
            proc.send_signal(number)


def run_command(command, *, timeout, stdin=None, cwd=None, receipt=None, scope=None):
    """Run a built command to completion. Returns (status, stdout, stderr); timeout or interruption settles the
    whole child process group before accounting for cleanup custody. When `receipt` is given, any build cleanup
    targets recorded by confirm_plan are appended to it."""
    require_group_signals()
    proc = None
    try:                                                 # around the start too: Ctrl-C may come right after it, before the group is held
        try:
            proc = spawn(command, stdin=subprocess.PIPE if stdin is not None else subprocess.DEVNULL,
                         stdout=subprocess.PIPE, stderr=subprocess.PIPE, close_fds=True, cwd=cwd, start_new_session=True)
        except OSError as exc:
            return 127, b'', str(exc).encode('utf-8', 'replace')
        if scope is None:                                # a scope holds the group itself, until its settle()
            hold_group(proc)
        out, err = _communicate(proc, stdin, timeout, scope)
    except subprocess.TimeoutExpired:
        kill_group(proc)
        out, err = last_read(proc)
        targets = confirm_plan(proc.guard_plan, 124, out)
        if receipt is not None:
            receipt.extend(targets)
        return 124, out or b'', err or b''
    except BaseException as exc:
        if proc is None:
            raise
        kill_unheld_group(proc)
        kill_group(proc)
        last_read(proc)
        targets = _record_build_cleanup_custody(proc.guard_plan)
        if targets:
            exc.cleanup_targets = targets
        raise
    finally:
        if scope is None:
            release_group(proc)
    targets = confirm_plan(proc.guard_plan, proc.returncode, out)
    if receipt is not None:
        receipt.extend(targets)
    return proc.returncode, out, err


def last_read(proc):
    """What a killed `proc` wrote: (stdout, stderr). From inside the devbox the kill reaches only this side of the bridge, and a program
    on the host may keep the pipes open, so the read has a limit of its own; after it the pipes are closed and only the child is waited for."""
    try:
        return proc.communicate(timeout=LAST_READ_SECONDS)
    except subprocess.TimeoutExpired as exc:
        for pipe in (proc.stdin, proc.stdout, proc.stderr):
            if pipe is not None:
                with contextlib.suppress(OSError):
                    pipe.close()
        with contextlib.suppress(subprocess.TimeoutExpired):
            proc.wait(LAST_READ_SECONDS)
        return exc.output or b'', exc.stderr or b''


PIDFD_GROUP = 1 << 2                                     # PIDFD_SIGNAL_PROCESS_GROUP, which the signal module does not name


@functools.cache                                         # only a success is remembered
def require_group_signals():
    """Refuse where a process group cannot be signalled through a descriptor: before Linux 6.9, or where a call filter blocks it. It is tried,
    with signal 0 to the own group, before the first session, box, relay or host command; a command that starts none of these does without."""
    try:
        fd = os.pidfd_open(os.getpid(), 0)
        try:
            with contextlib.suppress(ProcessLookupError):          # the flag is known, but this process leads no group
                signal.pidfd_send_signal(fd, 0, None, PIDFD_GROUP)
        finally:
            os.close(fd)
    except OSError as exc:
        refuse(f'refused: this system cannot signal a process group through a descriptor ({exc}). box.py needs that: Linux 6.9 or newer, and no '
               'call filter (seccomp) that blocks pidfd_open or pidfd_send_signal')


def kill_unheld_group(proc):
    """Send SIGKILL to the group of a started `proc` that has no descriptor, by its number: the one place that uses it. The number is certain
    while nobody has collected `proc`; waitid asks the kernel, because an interrupted wait may have collected it without noting its status.
    Only the thread that started `proc` collects it, so nothing comes between the question and the signal."""
    if getattr(proc, 'group_fd', None) is None and proc.returncode is None:
        with contextlib.suppress(OSError):                # ChildProcessError: it was collected
            os.waitid(os.P_PID, proc.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT)
            os.killpg(proc.pid, signal.SIGKILL)


def hold_group(proc):
    """Give `proc`, just started in a group of its own, the descriptor that stands for this group and no other, until release_group(). Without
    one its group is sent SIGKILL, and the wait for its end is limited: the refusal does not prove that it has ended."""
    try:
        proc.group_fd = os.pidfd_open(proc.pid, 0)
    except OSError as exc:
        kill_unheld_group(proc)
        with contextlib.suppress(subprocess.TimeoutExpired):
            proc.wait(LAST_READ_SECONDS)
        refuse(f'refused: a started program was sent SIGKILL, because no descriptor for its process group could be opened: {exc}')


def release_group(proc):
    """Close the descriptor of hold_group(), if there is one; `proc` is None when nothing was started."""
    fd = getattr(proc, 'group_fd', None)
    if fd is not None:
        proc.group_fd = None
        os.close(fd)


def signal_group(proc, number):
    """Send `number` (0: only ask) to the group of `proc`; ProcessLookupError when nothing of it is left or nobody holds it."""
    fd = getattr(proc, 'group_fd', None)
    if fd is None:
        raise ProcessLookupError('no descriptor stands for this process group')
    signal.pidfd_send_signal(fd, number, None, PIDFD_GROUP)


def _communicate(proc, stdin, timeout, scope):
    """`proc.communicate`, for run_command and run_program. With a `scope` (an image build, the tree hasher or git, which get no stdin) a signal goes on to the child."""
    if scope is None:
        return proc.communicate(stdin, timeout=timeout)
    scope.take(proc)
    if scope.stop.is_set():                              # it came before there was a child to pass it on to
        scope.pass_on(proc)
    return scope.wait(proc.communicate, timeout)


PIPE, DEVNULL, STDOUT, TimeoutExpired = subprocess.PIPE, subprocess.DEVNULL, subprocess.STDOUT, subprocess.TimeoutExpired       # for the callers of start
CompletedProcess, CalledProcessError, SubprocessError = subprocess.CompletedProcess, subprocess.CalledProcessError, subprocess.SubprocessError
HostResult = collections.namedtuple('HostResult', 'status stdout stderr cleanup_targets', defaults=((),))
BUILD_ARG_NAMES = ('SNAPSHOT', 'INRELEASE_NOBLE', 'INRELEASE_NOBLE_UPDATES', 'INRELEASE_NOBLE_SECURITY',
                   'PACKAGE_SET_SHA256', 'PLAYWRIGHT_VERSION', 'NETWORK_CANARY', 'CANARY_PORT', 'CANARY_NONCE')
BUILD_PLAIN = (PULL_NEVER_FLAG, '--no-cache', '--layers=false', '--no-hosts', HTTP_PROXY_OFF_FLAG, '--network=none')          # `--network=none` is the one network a build has
BUILD_TAG = re.compile(r'[a-z0-9][a-z0-9._/-]*(:[A-Za-z0-9._-]+)?')
BUILD_PATH = re.compile(r'/[A-Za-z0-9._/+@=-]+')
BUILD_ARG_VALUE = re.compile(r'[A-Za-z0-9._-]{1,128}')


def check_build_args(args):
    """`podman build` exactly as images.build_argv writes it and nothing else: an allowlist of flags, each once (the
    build args once per name), the label, the tag, the Containerfile and the context. Any other flag (`--net`,
    `--build-context`, `--output`, `-o`, a mount, a namespace, a privilege) is refused."""
    words = list(args[1:])
    if not words or not BUILD_PATH.fullmatch(words[-1]):
        refuse('refused: a build ends with its context directory')
    words, seen, build_args = words[:-1], set(), set()
    net_words = [w for w in words if w.startswith(NETWORK_PREFIX)]
    binding = _recorded_build_netns_binding(net_words[0][len(NETWORK_PREFIX):]) if len(net_words) == 1 else None
    recorded_port = binding.port if binding is not None else None
    i = 0
    while i < len(words):
        i = _take_build_flag(words, i, seen, build_args, recorded_port)
    if not {PULL_NEVER_FLAG, '--network', '--tag', '--file'} <= seen:
        refuse('refused: a build needs --pull=never, a network mode, a tag and a Containerfile')


def _take_build_flag(words, i, seen, build_args, recorded_port=None):
    """The flag at words[i] (and its value): judged and noted in `seen`; the index after it."""
    word = words[i]
    if word in BUILD_PLAIN:
        _note_build_flag(word, seen)
        return i + 1
    if word.startswith(f'{NETWORK_PREFIX}ns:') and _recorded_build_netns_binding(word[len(NETWORK_PREFIX):]) is not None:
        _note_build_flag(word, seen)
        return i + 1
    if word.startswith('--net'):
        refuse_networked(word)                                   # a network of any kind but none or a recorded build shim netns is refused
    if word in ('--label', '--tag', '--file', '--build-arg', '--iidfile') and i + 1 < len(words):
        ok = _build_value_ok(word, words[i + 1], build_args, recorded_port)
        if not ok or (word != '--build-arg' and word in seen):
            refuse(f'refused: build {word} is not of the form images.py writes')
        seen.add(word)
        return i + 2
    refuse(f'refused: build flag {ascii(word)} is not one images.py writes')


def _note_build_flag(word, seen):
    """A flag of BUILD_PLAIN: given once (the network flags count as one)."""
    key = '--network' if word.startswith(NETWORK_PREFIX) else word
    if key in seen:
        refuse('refused: a build flag is given twice')
    seen.add(key)


def _build_value_ok(word, value, build_args, recorded_port=None):
    """Is `value` of the form images.py writes for `word`? A build argument is noted in `build_args` (each name once)."""
    if word == '--label':
        return re.fullmatch(r'oc-dashboard-image=(userspace|browsers)', value) is not None
    if word == '--tag':
        return BUILD_TAG.fullmatch(value) is not None
    if word in ('--file', '--iidfile'):
        if word == '--file' and value.lower().endswith('.in'):
            refuse('refused: a Containerfile named *.in is run through cpp by Podman (#include and #define add text nobody read): refused')
        return BUILD_PATH.fullmatch(value) is not None
    name, sep, text = value.partition('=')
    if sep != '=' or name in build_args:
        return False
    build_args.add(name)
    if name in BUILD_ARG_NAMES:
        return BUILD_ARG_VALUE.fullmatch(text) is not None
    if recorded_port is not None:
        if name in BUILD_PROXY_KEYS:
            return text == f'http://127.0.0.1:{recorded_port}'
        if name in BUILD_NOPROXY_KEYS:
            return text == ''
    return False


def check_host_podman(args):
    """What the image tooling may ask Podman for (images.py): never a container run or create, never a mount into a
    build, and `unshare` only for `podman image mount|unmount`."""
    args = list(args)
    if any('\0' in a for a in args):
        refuse('refused: NUL in a Podman argument')
    head = args[:1]
    if head == ['image'] and args[1:2] in (['inspect'], ['exists'], ['ls'], ['rm']):
        return
    if head == ['pull']:
        refuse_networked('pull')                                  # a pull fetches from a registry: no host call fetches until the egress relay lands
    if head in (['rmi'], ['tag'], ['images'], ['inspect']):
        return
    if head == ['unshare'] and len(args) == 5 and args[1] == ENGINE_PATH and args[2] == 'image' \
            and args[3] in ('mount', 'unmount') and IMAGE_ID.fullmatch(args[4]):
        return
    if head == ['build']:
        check_build_args(args)
        return
    refuse(f'refused: Podman command {ascii(" ".join(head))} is not one the image tooling may run')


IMAGE_BUILD_NETWORK = '--network=pasta:--map-guest-addr,none'          # images.BUILD_NETWORK as `podman build` words: the network of the userspace and browsers image builds (they fetch packages)


def refuse_networked_build(args):
    """A `build` argv that names the network images.py gives its builds is refused with the one message: no image build runs until the egress relay lands. Any other network but none is refused by the
    guard (check_build_args) with the same message."""
    words = list(args)
    if words[:1] == ['build'] and IMAGE_BUILD_NETWORK in words:
        guard_refuse(NETWORKED_REFUSAL + ' (asked for: an image build on the build network)')
    return words


class HostRunner:
    """images.Host: Podman and the tree hasher on the host, both through host_command (the one builder)."""

    def podman(self, args, *, timeout, stdin=None, cwd=None):
        args = refuse_networked_build(args)
        check_host_podman(args)
        conf = 'build' if list(args[:1]) == ['build'] else 'run'          # the one command that gets the build configuration
        receipt = []
        scope = SignalScope.current if conf == 'build' else None          # the other calls are short, and those that clean up after a signal must run to their end
        try:
            status, out, err = run_command(host_command([PODMAN, *args], conf=conf), timeout=timeout, stdin=stdin, cwd=cwd, receipt=receipt, scope=scope)
        finally:
            if scope is not None:
                scope.settle()
        # (An image ID becomes removable only from a build or commit of this process, recorded by run_command from the
        # command's own output; never from an `image inspect` of a tag, which anything could have moved.)
        return HostResult(status, out, err, tuple(receipt))

    def canary_listener(self, code, words, *, timeout):
        """images.CanaryListener's host process: `podman unshare /usr/bin/python3 -I -B -c CODE WORDS...` (unshare keeps the
        host network namespace). Only the pinned listener code runs, with five plain words (directory, port, nonce,
        address, limit)."""
        digest = hashlib.sha256(code.encode('utf-8')).hexdigest() if isinstance(code, str) else None
        if digest != CANARY_LISTENER_SHA256:
            refuse('refused: the canary listener code is not the pinned one')
        words = [str(w) for w in words]
        address = r'auto|[0-9]{1,3}(\.[0-9]{1,3}){3}'
        if len(words) != 5 or not (BUILD_PATH.fullmatch(words[0]) and re.fullmatch(DIGITS_1_5, words[1])
                                   and re.fullmatch(r'[0-9a-f]{16,64}', words[2])
                                   and re.fullmatch(address, words[3])
                                   and re.fullmatch(DIGITS_1_5, words[4])):
            refuse('refused: the canary listener words are not (directory, port, nonce, address, limit)')
        argv = [PODMAN, 'unshare', HOST_PYTHON, '-I', '-B', '-c', code, *words]
        status, out, err = run_command(host_command(argv), timeout=timeout)
        return HostResult(status, out, err)

    def tree_hash(self, mode, mount, *extra, timeout):
        """Read a mounted image; it takes minutes for a large one, so after a signal it does not start, and a signal ends it. The caller unmounts."""
        refuse_when_stopped()
        scope = SignalScope.current
        words = []
        if mode:
            words = mode.split(' ', 1)
            if words[0] == '--under' and len(words) == 1 and extra:
                words, extra = ['--under', extra[0]], extra[1:]
            if words[0] not in ('--entries', '--under', '--cat'):
                refuse('refused: unknown tree hash mode')
        # the verified bytes of treehash.py are the `-c` argument (their sha256 is a constant the guard compares); nothing is
        # read from stdin and no path is run
        argv = [PODMAN, 'unshare', HOST_PYTHON, '-I', '-B', '-c', treehash_source().decode('utf-8'), *words, mount, *extra]
        try:
            status, out, err = run_command(host_command(argv), timeout=timeout, scope=scope)
        finally:
            if scope is not None:
                scope.settle()
        return HostResult(status, out, err)


def read_regular(path, limit, *, dir_fd=None):
    """Read a regular file (O_NOFOLLOW, O_NONBLOCK, fstat) of at most `limit` bytes."""
    try:
        fd = os.open(path, FILE_FLAGS, dir_fd=dir_fd)
    except OSError as exc:
        refuse(f'refused: cannot open {ascii(os.path.basename(str(path)))}: {exc.strerror}')
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_size > limit:
            refuse(f'refused: {ascii(os.path.basename(str(path)))} is not a regular file within its size bound')
        data = b''
        while len(data) <= limit:
            block = os.read(fd, 1024 * 1024)
            if not block:
                break
            data += block
        if len(data) > limit:
            refuse(f'refused: {ascii(os.path.basename(str(path)))} grew past its size bound')
        return data
    finally:
        os.close(fd)


def treehash_source():
    """The verified bytes of treehash.py, passed as the `-c` code of the interpreter (the guard compares their sha256 with a constant); the path is never re-opened for execution and nothing goes on stdin."""
    fake = _REGISTRY.fake['treehash'] if _REGISTRY.fake else None
    source, expected = fake if fake else (TREEHASH_SOURCE, TREEHASH_SHA256)
    if fake:
        checked_scratch_path(str(source))
    data = read_regular(source, 256 * 1024)
    if hashlib.sha256(data).hexdigest() != expected:
        refuse('refused: treehash.py does not match the hash recorded in box.py')
    if fake and _ENGINE_TOKEN.search(data.decode('utf-8', 'replace')):
        guard_refuse('the fake tree hasher names a container engine or a wrapper')
    return data


def verify_node_root(root):
    """Called by toolchain.py (and nothing else: the scan refuses any other caller) after `mise install`, before it runs `node --version`:
    the Node root `<installs>/node/<version>` is walked with toolchain.py's strict manifest builder (no link followed, the exact symlinks, a
    hash of every file), `bin/node` must be a regular file of it, and for the persistent Node root `toolchain.node_dir('full')` must accept
    it against the manifest on disk. What the executor may run as node or npm is then this root's `bin/node` and `bin/npm`, with the
    device and inode of the root and of the file, its size and its mtime as they are now."""
    from tools.dashboard import toolchain
    root = str(root)
    if not _abs_path(root) or os.path.realpath(root) != root or not re.fullmatch(r'/.+/(?:mise-installs|installs)/node/' + re.escape(toolchain.NODE_VERSION), root):
        refuse('refused: a Node root is `<installs>/node/<version>`, reached with no link')
    try:
        fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except OSError as exc:
        refuse(f'refused: the Node root cannot be opened: {exc.strerror}')
    try:
        info = os.fstat(fd)
        if info.st_uid != os.getuid():
            refuse('refused: the Node root is not the user\'s')
        manifest = toolchain.build_manifest(fd)
    except toolchain.CheckError as exc:
        refuse(f'refused: the Node root is not the tree toolchain.py expects: {exc}')
    finally:
        os.close(fd)
    entry = {item['path']: item for item in manifest['entries']}.get('bin/node')
    if entry is None or entry['type'] != 'file':
        refuse('refused: the Node root has no bin/node file')
    try:
        persistent = str(toolchain.node_root(toolchain.persistent_dir()))
    except (toolchain.CheckError, OSError):
        persistent = None
    if root == persistent:
        try:
            toolchain.node_dir('full')
        except toolchain.CheckError as exc:
            refuse(f'refused: the persistent Node root does not match its manifest: {exc}')
    node = os.lstat(root + '/bin/node')
    if (node.st_size, node.st_mtime_ns) != (entry['size'], entry['mtime_ns']):
        refuse('refused: bin/node changed while the root was verified')
    with _REGISTRY.lock:
        _REGISTRY.node_roots[root] = {'root': (info.st_dev, info.st_ino), 'node': (node.st_dev, node.st_ino, node.st_size, node.st_mtime_ns),
                                      'manifest': hashlib.sha256(json.dumps(manifest, sort_keys=True).encode()).hexdigest()}


# ------------------------------------------------------------------------------------ container argv builder
#
# One table, STEPS, says what each kind of box may be: its image kind, network mode, flags, mount slots (destination,
# options and the one kind of source each slot takes) and the shape of its command. A RunSpec names a step and nothing
# else is free. A mount source must be exactly what the step's slot grants: the app directory, the Node root the caller
# got from toolchain, the current session's run directory or its input directory, or a directory below a scratch root
# that box.py created itself. Every source is resolved by the same no-follow walk before it is compared.


@dataclasses.dataclass(frozen=True)
class Mount:
    src: str
    dst: str
    opts: str

    def text(self):
        return f'{self.src}:{self.dst}:{self.opts}'


@dataclasses.dataclass(frozen=True)
class Slot:
    dst: str
    opts: tuple          # the option strings this destination may carry
    source: str          # 'app' | 'node' | 'session' | 'session-input' | 'scratch'
    required: bool = True


@dataclasses.dataclass(frozen=True)
class Step:
    name: str
    image_kind: str      # 'userspace' | 'browsers'
    network: str         # 'none': the only value a step may have (relayed steps still run --network=none)
    slots: tuple = ()
    interactive: bool = False
    timeout: int = 0
    workdir: str = ''
    shm: str = ''
    env: tuple = FIXED_ENV     # the fixed environment of this step (HOME, PATH, LANG and, for npm, its config)
    egress_step: str = ''      # non-empty for steps routed through the confined oc_egress registries-only relay


WORK_SVELTE_DEV = '/work/svelte.dev'
REPOS_DIR = WORK_SVELTE_DEV + '/apps/svelte.dev/repos'
OUT_DIR = WORK_SVELTE_DEV + '/apps/svelte.dev/content/docs'
REPO_LINKS = ('svelte', 'kit', 'cli', 'ai')
PACKAGE_TIMEOUT = 3600
RESOLVE_TIMEOUT = 1200
REFRESH_INSTALL_TIMEOUT = 1200
REFRESH_SYNC_TIMEOUT = 900
NODE_SLOT = Slot(NODE_DESTINATION, ('ro,z', 'ro,Z'), 'node')
APP_SLOT = Slot('/app', ('O',), 'app')
EGRESS_SOCK_SLOT = Slot(RELAY_EGRESS_MOUNT_TARGET, ('ro',), SCRATCH_EGRESS_KIND)
EGRESS_SHIM_SLOT = Slot(EGRESS_SHIM_MOUNT_TARGET, ('ro,Z',), 'scratch-shim')


STEPS = {
    # the MCP server of decision 3 (r11 step 2a, item 6) and the skill CLI of decision 3b
    'mcp': Step('mcp', 'userspace', 'none', interactive=True,
                slots=(Slot(SVELTE_DOCS_DESTINATION, ('ro,Z',), 'session'), NODE_SLOT, APP_SLOT)),
    'mcp-cli': Step('mcp-cli', 'userspace', 'none', timeout=CLI_TIMEOUT, workdir='/app',
                    slots=(Slot(SVELTE_DOCS_DESTINATION, ('ro,Z',), 'session'), NODE_SLOT, APP_SLOT,
                           Slot(CLI_INPUT_DIR, ('ro,Z',), 'session-input', required=False))),
    # r11 step 3 table, "package code" row: sync, prettier, lint, check, vitest server, the MCP probe, build evidence
    'package': Step('package', 'userspace', 'none', timeout=PACKAGE_TIMEOUT, slots=(NODE_SLOT, APP_SLOT)),
    'browsers': Step('browsers', 'browsers', 'none', timeout=PACKAGE_TIMEOUT, slots=(NODE_SLOT, APP_SLOT), shm=SHM_SIZE),
    # step 2: the generator, no network, an empty work directory and the generator mount
    'generate': Step('generate', 'userspace', 'none', timeout=GENERATE_TIMEOUT, env=GENERATE_ENV,
                     slots=(NODE_SLOT, Slot(WORK_MOUNT, ('rw,Z',), 'scratch'), Slot('/opt/gen', ('ro,Z',), 'scratch'))),
    # Wave 0 npm resolve/frozen-install over the confined registries-only egress relay (--network=none)
    'resolve': Step('resolve', 'userspace', 'none', timeout=RESOLVE_TIMEOUT, workdir=WORK_MOUNT, egress_step='resolve',
                    slots=(NODE_SLOT, Slot(WORK_MOUNT, ('rw,Z',), 'scratch'), EGRESS_SOCK_SLOT, EGRESS_SHIM_SLOT)),
    # Confined acquisition of the two pinned generator tarballs + full packuments into private scratch (--network=none)
    STEP_GENERATOR_CACHE: Step(
        STEP_GENERATOR_CACHE, 'userspace', 'none', timeout=RESOLVE_TIMEOUT, workdir=WORK_MOUNT,
        egress_step=STEP_GENERATOR_CACHE,
        slots=(
            NODE_SLOT,
            Slot(WORK_MOUNT, ('rw,Z',), 'scratch'),
            Slot(GENERATOR_FETCH_MOUNT_TARGET, ('ro,Z',), 'scratch'),
            EGRESS_SOCK_SLOT,
            EGRESS_SHIM_SLOT,
        ),
    ),
    # Appendix C.2: docs refresh install (over confined registries-only relay) and offline sync box
    STEP_REFRESH_INSTALL: Step(STEP_REFRESH_INSTALL, 'userspace', 'none', timeout=REFRESH_INSTALL_TIMEOUT,
                               egress_step=STEP_REFRESH_INSTALL,
                               slots=(NODE_SLOT, Slot('/opt/pnpm', ('ro,Z',), 'scratch'),
                                      Slot(WORK_SVELTE_DEV, ('rw,Z',), 'scratch'), EGRESS_SOCK_SLOT, EGRESS_SHIM_SLOT)),
    'refresh-sync': Step('refresh-sync', 'userspace', 'none', timeout=REFRESH_SYNC_TIMEOUT,
                         slots=(NODE_SLOT, Slot(WORK_SVELTE_DEV, ('O',), 'scratch'),
                                *(Slot(REPOS_DIR + '/' + name, ('ro,Z',), 'scratch') for name in REPO_LINKS),
                                Slot(OUT_DIR, ('rw,Z',), 'scratch'))),
    # the canaries of `box.py canary`: no-network baseline and confined registries-only relay canary
    'canary-none': Step('canary-none', 'userspace', 'none', slots=(Slot('/app', ('O',), 'scratch'),)),
    STEP_CANARY_RELAY: Step(STEP_CANARY_RELAY, 'userspace', 'none', timeout=120, egress_step=STEP_CANARY_RELAY,
                            slots=(NODE_SLOT, EGRESS_SOCK_SLOT, EGRESS_SHIM_SLOT)),
}


@dataclasses.dataclass(frozen=True)
class RunSpec:
    step: str
    image: str
    command: tuple
    mounts: tuple = ()
    label: str = ''
    name: str = ''
    env: tuple = ()                # must stay empty: the step fixes its whole environment


def default_persistent():
    """The account's persistent directory, `<home>/.local/share/oc-sandbox-dashboard`, the home from the password database. Under the kill switch (the stubbed suite,
    OC_DASHBOARD_NO_REAL_HOST) it is refused unless it lies below a scratch directory this process made (a fixture names one by pointing the password-database lookup at a scratch
    home): a scratch HOME does not move the account's real directory, and the latch covers process starts only, so a test that reached this directory without a patch would have
    written into the real one (PR-235 audit, P3-2: two containers-*.conf copies appeared there after a suite run)."""
    path = os.path.join(account_home(), '.local', 'share', 'oc-sandbox-dashboard')
    if _TRUSTED['latch']:
        try:
            checked_scratch_path(path)
        except PodmanRefused:
            guard_refuse('the account\'s persistent directory is not touched under OC_DASHBOARD_NO_REAL_HOST: a test names a scratch home (box_support.Scratch) or patches default_persistent')
    return path


@dataclasses.dataclass(frozen=True)
class Context:
    """What a step's slots may take. The anchors are not the caller's: the repository is box.py's own, the persistent
    directory comes from the password database, and the Node root must be one of the two forms below. A caller may
    pass them only to name what it believes they are; anything else is refused."""
    repo: str
    app: str
    persistent: str
    node_root: str
    session_id: str

    @classmethod
    def make(cls, repo_root=None, persistent=None, node_root=None, session_id=''):
        repo = os.path.realpath(str(REPO_ROOT))
        if repo_root is not None and os.path.realpath(str(repo_root)) != repo:
            refuse('refused: the repository is box.py\'s own, not the caller\'s')
        per = os.path.realpath(default_persistent())
        if persistent is not None and os.path.realpath(str(persistent)) != per:
            refuse('refused: the persistent directory is the account\'s own, not the caller\'s')
        node = os.path.realpath(str(node_root)) if node_root is not None else ''
        return cls(repo, os.path.join(repo, *APP_REL), per, node, session_id)


def strict_dir(path):
    """Walk an absolute path from `/` with O_NOFOLLOW on every component. Returns the final directory's stat; a link
    anywhere in the path (also one swapped in just before) makes it fail with ELOOP."""
    if not path.startswith('/') or os.path.normpath(path) != path or '\0' in path:
        refuse('refused: a mount source must be a normalised absolute path')
    fd = os.open('/', DIR_FLAGS)
    try:
        for part in [p for p in path.split('/') if p]:
            try:
                child = os.open(part, DIR_FLAGS, dir_fd=fd)
            except OSError:
                refuse('refused: a mount source is missing, not a directory, or reached through a link')
            os.close(fd)
            fd = child
        return os.fstat(fd)
    finally:
        os.close(fd)


def check_source(slot, opts, src, ctx):
    """The one question of a mount: is this exactly what the slot grants?"""
    if not src or ',' in src or ':' in src or '\n' in src:
        refuse('refused: a mount source must be a plain path')
    for root in sandbox_roots():
        if is_under(src, root):
            refuse('refused: nothing under the sandbox directory is ever mounted')
    info = strict_dir(src)
    if info.st_uid != os.getuid():
        refuse('refused: a mount source must be owned by the user')
    wanted = _granted_source(slot.source, opts, src, ctx)
    if src != wanted:
        refuse(f'refused: mount source for {ascii(slot.dst)} is not the one this step grants')


def _granted_egress_source(kind, ctx):
    if not ctx.session_id:
        refuse('refused: the step takes the current session\'s egress directory and none was given')
    leaf = 'sock' if kind == SCRATCH_EGRESS_KIND else 'shim'
    root = os.path.join(ctx.persistent, 'scratch', ctx.session_id)
    top_info = strict_dir(root)
    if top_info.st_uid != os.getuid() or stat.S_IMODE(top_info.st_mode) & 0o077:
        refuse('refused: the scratch root is not a private directory owned by the user')
    return os.path.join(root, 'egress', leaf)


def _granted_source(kind, opts, src, ctx):
    """The source a slot of this kind grants (the caller compares it with the one given)."""
    if kind == 'app':
        return ctx.app
    if kind == 'node':
        return _granted_node_root(opts, ctx)
    if kind in ('session', 'session-input'):
        if not ctx.session_id:
            refuse('refused: the step takes the current session\'s run directory and none was given')
        return os.path.join(ctx.persistent, 'run', ctx.session_id) + ('/input' if kind == 'session-input' else '')
    if kind == 'scratch':
        return _granted_scratch(src, ctx)
    if kind in (SCRATCH_EGRESS_KIND, 'scratch-shim'):
        return _granted_egress_source(kind, ctx)
    refuse('refused: unknown mount source kind')


def _granted_node_root(opts, ctx):
    wanted = ctx.node_root
    if not wanted:
        refuse('refused: the step needs the Node root and none was given')
    if re.fullmatch(re.escape(ctx.persistent) + r'/installs/node/[0-9]+\.[0-9]+\.[0-9]+', wanted):
        if opts != 'ro,z':
            refuse('refused: the persistent Node root is mounted :ro,z and never :Z')
    else:
        # a per-run Node root lives below the current session's scratch root and is mounted :ro,Z
        below = os.path.join(ctx.persistent, 'scratch', ctx.session_id) if ctx.session_id else ''
        if opts != 'ro,Z' or not below or not re.fullmatch(re.escape(below) + r'/.+/installs/node/[0-9]+\.[0-9]+\.[0-9]+', wanted):
            refuse('refused: a per-run Node root is mounted :ro,Z at installs/node/<version> below the session\'s scratch root')
    return wanted


def _granted_scratch(src, ctx):
    if not ctx.session_id:
        refuse('refused: the step takes the current session\'s scratch root and none was given')
    root = os.path.join(ctx.persistent, 'scratch', ctx.session_id)
    if src != root and not src.startswith(root + '/'):
        refuse('refused: this mount takes a directory of the current session\'s scratch root')
    top_info = strict_dir(root)
    if top_info.st_uid != os.getuid() or stat.S_IMODE(top_info.st_mode) & 0o077:
        refuse('refused: the scratch root is not a private directory owned by the user')
    return src


def check_mount(text, step, ctx):
    """One -v argument of a step: a destination of its slots, an option string of that slot, the granted source."""
    parts = text.split(':')
    if len(parts) != 3:
        refuse('refused: a mount must be SRC:DST:OPTIONS')
    src, dst, opts = parts
    slot = next((s for s in step.slots if s.dst == dst), None)
    if slot is None or opts not in slot.opts:
        refuse(f'refused: mount {ascii(dst)} with options {ascii(opts)} is not on the {step.name} step\'s list')
    check_source(slot, opts, src, ctx)
    return Mount(src, dst, opts)




def session_identity(session):
    """(id, label, name) of a Session or of a bare 32-hex id."""
    session_id = session.id if hasattr(session, 'id') else (session or '')
    if not SESSION_ID.fullmatch(session_id or ''):
        refuse('refused: every box belongs to a session (box.Session.start): it carries the label and the name the reaper finds')
    return session_id, f'{LABEL_KEY}={session_id}', f'{NAME_PREFIX}{session_id}'


def _validate_mcs_level(mcs_raw):
    if not isinstance(mcs_raw, str):
        raise ValueError('MCS level must be a string')
    match = _MCS_OPT_RE.fullmatch(f'{LABEL_LEVEL_PREFIX}{mcs_raw}')
    if match is None:
        raise ValueError('invalid MCS level format')
    c1, c2 = int(match.group(2)), int(match.group(3))
    if not (0 <= c1 < c2 <= 1023):
        raise ValueError('MCS categories out of range')
    return match.group(1)


def _check_egress_seccomp_file(seccomp):
    try:
        fd = os.open(seccomp, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    except OSError:
        refuse('refused: egress seccomp profile must be an existing private regular file')
    try:
        info = os.fstat(fd)
    finally:
        os.close(fd)
    if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) & 0o077:
        refuse('refused: egress seccomp profile must be a private regular file owned by the user')


def _validated_egress_security(step, session_id, persistent, egress_security):
    """Validate `(mcs_level, seccomp_path)` for a relayed step, or require None for non-relayed steps."""
    if not step.egress_step:
        if egress_security is not None:
            refuse('refused: only a relayed step carries egress MCS and seccomp options')
        return None
    if not (isinstance(egress_security, tuple) and len(egress_security) == 2):
        refuse(f'refused: the {step.name} step requires egress MCS level and seccomp profile')
    mcs_raw, seccomp = egress_security
    try:
        mcs = _validate_mcs_level(mcs_raw)
    except ValueError:
        refuse('refused: invalid egress SELinux MCS level')
    expected = os.path.join(os.path.realpath(str(persistent)), 'scratch', session_id, 'egress', 'seccomp.json')
    if seccomp != expected:
        refuse('refused: egress seccomp profile must be the current session\'s seccomp.json')
    _check_egress_seccomp_file(seccomp)
    return (mcs, seccomp)


def build_run_args(spec, *, repo_root=None, persistent=None, node_root=None, session=None, engine='podman',
                   egress_security=None):
    """The `podman create` arguments (after `podman`) of one box. Every list is checked by check_run_args first.

    A box is only ever created, read back and then started (create_box, run_box): there is no builder of `podman run`.
    The session gives the label and the name; a spec that names others is refused."""
    if engine not in ('podman', 'docker'):
        refuse('refused: unknown engine')
    if spec.step in NETWORKED_STEPS:
        refuse_networked(spec.step)
    step = STEPS.get(spec.step)
    if step is None:
        refuse(f'refused: unknown step {ascii(spec.step)}')
    session_id, label, name = session_identity(session)
    if spec.label not in ('', label) or spec.name not in ('', name):
        refuse('refused: the label and the name come from the session')
    if spec.env:
        refuse('refused: the step fixes the whole environment; a caller adds nothing')
    ctx = Context.make(repo_root, persistent, node_root, session_id)
    validated_egress = _validated_egress_security(step, session_id, ctx.persistent, egress_security)
    args = ['create']
    if step.interactive:
        args.append('-i')
    args.extend(FIXED_FLAGS if engine == 'podman' else
                ('--rm', PULL_NEVER_FLAG, CAP_DROP_ALL_FLAG, '--security-opt', 'no-new-privileges', '--read-only',
                 '--tmpfs', TMPFS_TMP_VALUE, '--pids-limit', '1024', '--memory', '4g'))
    if validated_egress is not None:
        args.extend(['--security-opt', f'{LABEL_LEVEL_PREFIX}{validated_egress[0]}',
                     '--security-opt', f'{SECCOMP_OPT_PREFIX}{validated_egress[1]}'])
    if step.network != 'none':
        refuse_networked(spec.step)                                  # no step has a network (the table has none that does); a step added with one is refused here
    args.append(NETWORK_NONE)
    if step.shm:
        args.append(f'--shm-size={step.shm}')
    if step.timeout:
        args.extend(['--timeout', str(step.timeout)])
    if step.workdir:
        args.extend(['-w', step.workdir])
    args.extend(['--name', name, '--label', label])
    for env_name, value in step.env:
        args.extend(['--env', f'{env_name}={value}'])
    for mount in spec.mounts:
        args.extend(['-v', mount.text()])
    args.append(spec.image)
    args.extend(spec.command)
    check_run_args(args, step=step.name, repo_root=repo_root, persistent=persistent, node_root=node_root,
                   session=session_id, engine=engine, egress_security=validated_egress)
    return args


LABEL_OK = re.compile(re.escape(LABEL_KEY) + r'=([0-9a-f]{32})')
NAME_OK = re.compile(NAME_PREFIX + r'([0-9a-f]{32})')
CLI_FILE = re.compile(re.escape(CLI_INPUT_DIR) + r'/Component(\.svelte|\.svelte\.js|\.svelte\.ts)')


NPM_BIN = '/opt/node/bin/npm'
# The one entry point of the unpacked pnpm package: its own `bin`, which imports `../dist/pnpm.mjs` and so cannot be moved. A literal, not
# a shape: the package also ships `bin/pnpx.mjs` and `bin/pnx.mjs` (`pnpm dlx`: fetch and run a registry package outside the lock, the
# cooldown and the OSV check), `dist/` and `node_modules/`, and every one of them fits a pattern. (Compiled only so `.fullmatch` reads it.)
PNPM_ENTRY = '/opt/pnpm/bin/pnpm.mjs'
PNPM_BIN = re.compile(re.escape(PNPM_ENTRY))
RESOLVE_BEFORE_FLAG = re.compile(r'^--before=\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$', re.ASCII)
CANARY_PORT_ARG = re.compile(r'^[1-9]\d{0,4}$', re.ASCII)
CANARY_IPV4_ARG = re.compile(r'^\d{1,3}(\.\d{1,3}){3}$', re.ASCII)


def _unwrap_egress_shim(command):
    """Strip the fixed `(NODE_BIN, EGRESS_SHIM_ENTRY, '--', ...)` prefix, or return None."""
    if len(command) >= 4 and command[:3] == (NODE_BIN, EGRESS_SHIM_ENTRY, '--'):
        return command[3:]
    return None


def _resolve_command_ok(command):
    """Closed grammar of `resolve`: pinned shim wrapping npm lock-only resolve, frozen ci, or signature audit."""
    inner = _unwrap_egress_shim(command)
    if inner is None:
        return False
    base_install = (NPM_BIN, 'install', '--package-lock-only', NPM_NO_WORKSPACES, IGNORE_SCRIPTS_FLAG, '--no-audit', '--no-fund')
    if inner == base_install:
        return True
    if len(inner) == len(base_install) + 1 and inner[:-1] == base_install and bool(RESOLVE_BEFORE_FLAG.fullmatch(inner[-1])):
        return True
    if inner == (NPM_BIN, 'ci', NPM_NO_WORKSPACES, IGNORE_SCRIPTS_FLAG, '--no-audit', '--no-fund'):
        return True
    return inner == (NPM_BIN, 'audit', 'signatures', NPM_NO_WORKSPACES)


def _generator_cache_command_ok(command):
    """Closed grammar of `generator-cache`: pinned shim wrapping the pinned Node fetcher for the two generator archives."""
    inner = _unwrap_egress_shim(command)
    return inner == (NODE_BIN, GENERATOR_FETCH_ENTRY)


def _refresh_install_command_ok(command):
    """Closed grammar of `refresh-install`: pinned shim wrapping the exact pnpm frozen-lockfile install."""
    inner = _unwrap_egress_shim(command)
    expected = (NODE_BIN, PNPM_ENTRY, '--dir', WORK_SVELTE_DEV, 'install', '--frozen-lockfile', IGNORE_SCRIPTS_FLAG,
                '--ignore-pnpmfile', '--pm-on-fail=ignore', '--store-dir=' + WORK_SVELTE_DEV + '/.pnpm-store')
    return inner == expected


def _canary_relay_command_ok(command):
    """Closed grammar of `canary-relay`: pinned shim `--canary <port> [<host-ipv4>]`."""
    if len(command) not in (4, 5) or command[:3] != (NODE_BIN, EGRESS_SHIM_ENTRY, '--canary'):
        return False
    if not CANARY_PORT_ARG.fullmatch(command[3]) or int(command[3]) > 65535:
        return False
    return len(command) == 4 or bool(CANARY_IPV4_ARG.fullmatch(command[4]))


def check_command(step, command):
    """The argv shape each step allows after the image."""
    if step in NETWORKED_STEPS:
        refuse_networked(step)
    command = tuple(command)
    if not command or not command[0].startswith('/'):
        refuse('refused: the in-box command must be an absolute path')
    checker = _COMMAND_CHECKS.get(step)
    if checker is None or not checker(command):
        refuse(f'refused: the command is not of the shape the {step} step allows')


def _mcp_cli_command_ok(command):
    """`node --import=PRELOAD SERVER_JS SUBCOMMAND ...` of the skill CLI, in the closed grammar of each subcommand."""
    tail = list(command[3:])
    if tuple(command[:3]) != (NODE_BIN, PRELOAD_IMPORT, SERVER_JS) or not tail or tail[0] not in CLI_SUBCOMMANDS:
        return False
    if tail[0] == 'list-sections':
        return tail == ['list-sections']
    if tail[0] == 'get-documentation':
        items = tail[2].split(',') if len(tail) == 3 else []
        return tail[1] == '--' and 1 <= len(items) <= 50 and len(tail[2]) <= 4096 and all(SECTION_ITEM.fullmatch(i) for i in items)
    rest = tail[1:]
    if rest[:1] == ['--async']:
        rest = rest[1:]
    if rest[:1] == ['--svelte-version'] and len(rest) > 1 and SVELTE_VERSION.fullmatch(rest[1]):
        rest = rest[2:]
    return len(rest) == 2 and rest[0] == '--' and bool(CLI_FILE.fullmatch(rest[1]))


_COMMAND_CHECKS = types.MappingProxyType({
    'mcp': lambda cmd: cmd == (NODE_BIN, PRELOAD_IMPORT, SERVER_JS),
    'mcp-cli': _mcp_cli_command_ok,
    'package': lambda cmd: cmd[0] in (NODE_BIN, NPM_BIN),
    'browsers': lambda cmd: cmd[0] in (NODE_BIN, NPM_BIN),
    'generate': lambda cmd: cmd[0] == NODE_BIN and len(cmd) > 1 and cmd[1] == '/opt/gen/launch.mjs',
    'resolve': _resolve_command_ok,
    STEP_GENERATOR_CACHE: _generator_cache_command_ok,
    STEP_REFRESH_INSTALL: _refresh_install_command_ok,
    'refresh-sync': lambda cmd: cmd == (NODE_BIN, WORK_SVELTE_DEV + '/apps/svelte.dev/scripts/sync-docs/index.ts'),
    'canary-none': lambda cmd: cmd == ('/bin/bash', '-c', CANARY_SCRIPT),
    STEP_CANARY_RELAY: _canary_relay_command_ok,
})


def check_run_args(args, *, step, repo_root=None, persistent=None, node_root=None, session=None, engine='podman',
                   egress_security=None):
    """The closed grammar of every container the lane starts. Anything outside it is refused."""
    if step in NETWORKED_STEPS:
        refuse_networked(step)
    spec = STEPS.get(step)
    if spec is None:
        refuse('refused: unknown step')
    if spec.network != 'none':
        refuse_networked(step)
    args = list(args)
    if not args or args[0] != 'create':
        refuse('refused: only `podman create` is built: a box is read back before it starts')
    session_id, session_label, session_name = session_identity(session)
    ctx = Context.make(repo_root, persistent, node_root, session_id)
    validated_egress = _validated_egress_security(spec, session_id, ctx.persistent, egress_security)
    novalue, value_checks = _run_flag_tables(spec, engine, validated_egress)
    i, seen, env, mounts, sec_opts = _read_run_flags(args, spec, ctx, novalue, value_checks, validated_egress)
    _check_run_required(spec, engine, seen, env, sec_opts, validated_egress)
    _check_run_identity(args, i, session_label, session_name)
    if engine == 'docker' and any(m.opts == 'O' for m in mounts):
        refuse('refused: the overlay mount is Podman only')
    _check_run_mounts(spec, mounts)
    if i >= len(args) or not IMAGE_ID.fullmatch(args[i]):
        refuse('refused: the image must be given by its 64-hex local ID, never a tag')
    check_command(step, tuple(args[i + 1:]))
    return True


def _expected_security_opts(validated_egress):
    opts = ['no-new-privileges']
    if validated_egress is not None:
        opts.extend((f'{LABEL_LEVEL_PREFIX}{validated_egress[0]}', f'{SECCOMP_OPT_PREFIX}{validated_egress[1]}'))
    return tuple(opts)


def _check_run_required(spec, engine, seen, env, sec_opts, validated_egress):
    """Every flag the step requires is given, and each environment variable of the step exactly once, as the step says."""
    for flag in _required_run_flags(spec, engine):
        if flag not in seen:
            refuse(f'refused: required flag {flag} is missing')
    expected_sec = _expected_security_opts(validated_egress)
    if tuple(sec_opts) != expected_sec:
        refuse('refused: security options do not match the step\'s closed list')
    for name, value in spec.env:
        if env.get(name) != value:
            refuse(f'refused: {name} must be given exactly once as {value}')


def _check_run_identity(args, i, session_label, session_name):
    """The box carries the current session's label and name."""
    label = next((args[k + 1] for k in range(1, i) if args[k] == '--label'), None)
    name = next((args[k + 1] for k in range(1, i) if args[k] == '--name'), None)
    if label != session_label or name != session_name:
        refuse('refused: every box carries the current session\'s label and name')


def _run_flag_tables(spec, engine, validated_egress=None):
    """(the flags a step carries without a value, {the flags that take a value: the check of the value})."""
    novalue = {'--rm', PULL_NEVER_FLAG, CAP_DROP_ALL_FLAG, '--read-only'}
    if spec.interactive:
        novalue.add('-i')
    if engine == 'podman':
        novalue |= {HTTP_PROXY_OFF_FLAG, '--no-hosts', STOP_SIGNAL_FLAG, STOP_TIMEOUT_FLAG, NETWORK_NONE}
    else:
        novalue.add(NETWORK_NONE)
    if spec.shm:
        novalue.add(f'--shm-size={spec.shm}')
    allowed_sec = set(_expected_security_opts(validated_egress))
    value_checks = {
        '--security-opt': lambda v: v in allowed_sec,
        '--tmpfs': lambda v: v == TMPFS_TMP_VALUE,
        '--pids-limit': lambda v: v == '1024',
        '--memory': lambda v: v == '4g',
        '--name': lambda v: bool(NAME_OK.fullmatch(v)),
        '--label': lambda v: bool(LABEL_OK.fullmatch(v)),
    }
    if spec.timeout:
        value_checks['--timeout'] = lambda v: v == str(spec.timeout)
    if spec.workdir:
        value_checks['-w'] = lambda v: v == spec.workdir
    return novalue, value_checks


def _read_run_flags(args, spec, ctx, novalue, value_checks, validated_egress=None):
    """The flags of a step's `create` up to the image: (the index of the image, the flags seen, the environment, the mounts, security opts)."""
    seen, env, mounts, sec_opts = [], {}, [], []
    repeatable = ('--env', '-v', '--security-opt') if validated_egress is not None else ('--env', '-v')
    i = 1
    while i < len(args) and args[i].startswith('-'):
        word = args[i]
        if word in seen and word not in repeatable:
            refuse(f'refused: {word} given twice')
        if word in novalue:
            seen.append(word)
            i += 1
            continue
        if re.match(r'--net(work)?(=|\Z)', word):
            refuse_networked(word)                                   # any network option but the one `--network=none` the step carries: the one message
        if word not in value_checks and word not in ('--env', '-v'):
            refuse(f'refused: flag {ascii(word)} is not on this step\'s list')
        if i + 1 >= len(args):
            refuse('refused: flag without a value')
        _check_run_flag_value(word, args[i + 1], spec, ctx, value_checks, env, mounts, sec_opts)
        seen.append(word)
        i += 2
    return i, seen, env, mounts, sec_opts


def _check_run_flag_value(word, value, spec, ctx, value_checks, env, mounts, sec_opts):
    if word == '-v':
        mounts.append(check_mount(value, spec, ctx))
    elif word == '--env':
        name, _, text = value.partition('=')
        if name in env:
            refuse(f'refused: environment name {ascii(name)} given twice')
        if (name, text) not in spec.env:
            refuse(f'refused: environment entry {ascii(name)} is not on this step\'s list')
        env[name] = text
    elif not value_checks[word](value):
        refuse(f'refused: value {ascii(value)} of {word} is not on the closed list')
    elif word == '--security-opt':
        sec_opts.append(value)


def _required_run_flags(spec, engine):
    required = ['--rm', PULL_NEVER_FLAG, CAP_DROP_ALL_FLAG, '--security-opt', '--read-only', '--tmpfs',
                '--pids-limit', '--memory']
    if engine == 'podman':
        required += [HTTP_PROXY_OFF_FLAG, '--no-hosts', STOP_SIGNAL_FLAG, STOP_TIMEOUT_FLAG]
    required += [NETWORK_NONE]
    if spec.interactive:
        required.append('-i')
    if spec.shm:
        required.append(f'--shm-size={spec.shm}')
    if spec.timeout:
        required.append('--timeout')
    if spec.workdir:
        required.append('-w')
    return required


def _check_run_mounts(spec, mounts):
    """Every required slot is mounted, and no destination twice."""
    dsts = [m.dst for m in mounts]
    for slot in spec.slots:
        if slot.required and slot.dst not in dsts:
            refuse(f'refused: the {spec.name} step needs a mount at {slot.dst}')
    if len(dsts) != len(set(dsts)):
        refuse('refused: a destination is mounted twice')


# ------------------------------------------------------------------------- directory walks and tree checks


def open_dir(name, dir_fd=None):
    try:
        return os.open(name, DIR_FLAGS, dir_fd=dir_fd)
    except OSError as exc:
        refuse(f'refused: cannot open directory {ascii(name)}: {exc.strerror}')


def make_private_dir(parent_fd, name):
    """Create or reuse `name` below `parent_fd` as a 0700 directory owned by the user; never through a link."""
    try:
        os.mkdir(name, 0o700, dir_fd=parent_fd)
    except FileExistsError:
        pass
    except OSError as exc:
        refuse(f'refused: cannot create {ascii(name)}: {exc.strerror}')
    fd = open_dir(name, parent_fd)
    info = os.fstat(fd)
    if info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) & 0o077:
        os.close(fd)
        refuse(f'refused: {ascii(name)} is not a private directory owned by the user')
    return fd


def sha256_fd(fd):
    digest = hashlib.sha256()
    total = 0
    while block := os.read(fd, 1024 * 1024):
        digest.update(block)
        total += len(block)
    return digest.hexdigest(), total


def link_stays_inside(rel, entries, limit=40):
    """Resolve the symlink at `rel` the way the kernel does, component by component, following every link on the way
    (each one is a verified entry of the manifest), and report whether the walk ever leaves the tree. A target that
    does not exist yet stays a lexical walk of the remaining components."""
    target = str(entries[rel].get('target', ''))
    if target.startswith('/'):
        return False
    current = os.path.dirname(rel).split('/') if os.path.dirname(rel) else []
    queue = target.split('/')
    steps = 0
    while queue:
        steps += 1
        if steps > 4096:
            return False
        part = queue.pop(0)
        if part in ('', '.'):
            continue
        if part == '..':
            if not current:
                return False
            current.pop()
            continue
        current.append(part)
        expanded = _expand_link(entries, current, queue, limit)
        if expanded is None:
            return False
        queue, limit = expanded
    return True


def _expand_link(entries, current, queue, limit):
    """If the component `current` ends at is a symlink of the manifest: (its target's components put before `queue`, the budget left), with `current` back one component; (queue, limit) when it is not;
    None when the budget is spent or the target is absolute (the walk leaves the tree)."""
    entry = entries.get('/'.join(current))
    if entry is None or entry.get('type') != 'symlink':
        return queue, limit
    limit -= 1
    link = str(entry.get('target', ''))
    if limit < 0 or link.startswith('/'):
        return None
    current.pop()
    return link.split('/') + queue, limit


def verify_tree(root, entries):
    """Set equality in both directions by lstat, with size and sha256 of every file.

    `entries` is the manifest list {path, type, size, sha256 | target}. No file, device, FIFO, socket or hard-link
    anomaly passes, and no link is followed. Returns the number of entries checked. Used for the install tree;
    toolchain.node_dir does the same for the Node root.
    """
    wanted = {}
    for entry in entries:
        if not isinstance(entry, dict) or not isinstance(entry.get('path'), str) or entry['path'] in wanted:
            refuse('refused: the tree manifest is malformed')
        wanted[entry['path']] = entry
    walk = _TreeWalk(wanted)
    fd = open_dir(str(root))
    try:
        walk.visit(fd, '', 0)
    finally:
        os.close(fd)
    for rel in sorted(set(wanted) - walk.seen):
        walk.bad.append(('missing', rel))
    if walk.bad:
        kind, rel = walk.bad[0]
        refuse(f'refused: the install tree does not match its manifest ({len(walk.bad)} differences, first: {kind} {ascii(rel)})')
    return len(walk.seen)


class _TreeWalk:
    """The state of one verify_tree: the manifest by path, the paths seen, the differences found. Every entry is looked at by lstat and by a descriptor, never through a link."""

    def __init__(self, wanted):
        self.wanted = wanted
        self.seen = set()
        self.bad = []

    def visit(self, dir_fd, prefix, depth):
        if depth > 64:
            refuse('refused: the tree is too deep')
        with os.scandir(dir_fd) as scan:
            names = sorted(e.name for e in scan)
        for name in names:
            self.look(dir_fd, prefix, name, depth)

    def look(self, dir_fd, prefix, name, depth):
        rel = prefix + name
        info = os.stat(name, dir_fd=dir_fd, follow_symlinks=False)
        entry = self.wanted.get(rel)
        self.seen.add(rel)
        if entry is None:
            self.bad.append(('extra', rel))
        elif stat.S_ISDIR(info.st_mode):
            self.directory(dir_fd, name, rel, info, entry, depth)
        elif stat.S_ISLNK(info.st_mode):
            self.symlink(dir_fd, name, rel, entry)
        elif stat.S_ISREG(info.st_mode):
            self.regular(dir_fd, name, rel, info, entry)
        else:
            self.bad.append(('special', rel))

    def directory(self, dir_fd, name, rel, info, entry, depth):
        if entry.get('type') != 'dir':
            self.bad.append(('type', rel))
            return
        child = open_dir(name, dir_fd)
        try:
            inner = os.fstat(child)
            if (inner.st_dev, inner.st_ino) != (info.st_dev, info.st_ino):
                self.bad.append(('changed', rel))
            else:
                self.visit(child, rel + '/', depth + 1)
        finally:
            os.close(child)

    def symlink(self, dir_fd, name, rel, entry):
        target = os.readlink(name, dir_fd=dir_fd)
        if entry.get('type') != 'symlink' or entry.get('target') != target or target.startswith('/'):
            self.bad.append(('link', rel))
        elif not link_stays_inside(rel, self.wanted):
            self.bad.append(('link-escape', rel))

    def regular(self, dir_fd, name, rel, info, entry):
        if entry.get('type') != 'file' or info.st_nlink != 1:
            self.bad.append(('type', rel))
            return
        try:
            fd = os.open(name, FILE_FLAGS, dir_fd=dir_fd)
        except OSError:
            self.bad.append(('open', rel))
            return
        try:
            inner = os.fstat(fd)
            if not stat.S_ISREG(inner.st_mode) or (inner.st_dev, inner.st_ino) != (info.st_dev, info.st_ino):
                self.bad.append(('changed', rel))
                return
            digest, total = sha256_fd(fd)
        finally:
            os.close(fd)
        if total != entry.get('size') or digest != entry.get('sha256'):
            self.bad.append(('content', rel))


# -------------------------------------------------------------------------------------- session lock, reaper


class Session:
    """One launch: a held flock on sessions/<id>.lock, a container label and run/<id>/ with the same id."""

    def __init__(self, base, session_id, lock_fd, run_dir):
        self.base = pathlib.Path(os.path.realpath(str(base)))
        self.id = session_id
        self.lock_fd = lock_fd
        self.run_dir = pathlib.Path(run_dir)
        self.closed = False

    @property
    def label(self):
        return f'{LABEL_KEY}={self.id}'

    @property
    def name(self):
        return f'{NAME_PREFIX}{self.id}'

    @classmethod
    def start(cls, base, session_id=None, before_rename=None):
        """Create sessions/<id>.lock.tmp, take the exclusive lock, and only then rename it to <id>.lock."""
        require_group_signals()                              # here too: some commands enter their SignalScope only after this
        session_id = session_id or secrets.token_hex(16)
        base_fd = open_dir(str(base))
        try:
            sessions_fd = make_private_dir(base_fd, 'sessions')
            run_fd = make_private_dir(base_fd, 'run')
        finally:
            os.close(base_fd)
        tmp = f'{session_id}.lock.tmp'
        final = f'{session_id}.lock'
        try:
            try:
                lock_fd = os.open(tmp, os.O_RDWR | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600,
                                  dir_fd=sessions_fd)
            except OSError as exc:
                refuse(f'refused: cannot create the session lock: {exc.strerror}')
            try:
                fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                if before_rename is not None:
                    before_rename()
                os.rename(tmp, final, src_dir_fd=sessions_fd, dst_dir_fd=sessions_fd)
                os.mkdir(session_id, 0o700, dir_fd=run_fd)
            except BaseException:
                with contextlib.suppress(OSError):
                    os.unlink(tmp, dir_fd=sessions_fd)
                with contextlib.suppress(OSError):
                    os.unlink(final, dir_fd=sessions_fd)
                os.close(lock_fd)
                raise
        finally:
            os.close(sessions_fd)
            os.close(run_fd)
        real = pathlib.Path(os.path.realpath(str(base)))
        return cls(real, session_id, lock_fd, real / 'run' / session_id)

    def finish(self, *, seconds=CLEANUP_SECONDS):
        """Bounded cleanup: remove the container by name and by label, then run/<id> and the lock this session holds.

        When Podman did not confirm the removal (a hung or failing call) the lock file and the run directory stay, and
        the lock is released, so the next start's reaper finds this session stale and retries the removal.
        Returns True when everything was removed."""
        if self.closed:
            return True
        self.closed = True
        removed = remove_session_containers(self.id, deadline=time.monotonic() + seconds)
        if removed:
            remove_run_dir(self.base, self.id)
            unlink_held_lock(self.base, self.id, self.lock_fd)
        with contextlib.suppress(OSError):
            os.close(self.lock_fd)
        return removed


def remove_named(name, *, deadline):
    """`podman rm -f` of one container by its name; a missing container is fine. True when Podman answered success."""
    left = max(1.0, deadline - time.monotonic())
    try:
        command = host_command([PODMAN, 'rm', '-f', '-t', '0', '--ignore', name])
    except PodmanRefused:
        return True                    # a container this process did not create: there is nothing of ours to remove
    status, _, _ = run_command(command,
                               timeout=min(PODMAN_STEP_SECONDS, left))
    return status == 0


def remove_session_containers(session_id, *, deadline):
    """The container of a session by name (a direct call that needs no listing) and every container carrying its label."""
    _record_reap_container(NAME_PREFIX + session_id)          # removal-only custody for this session's box
    named = remove_named(NAME_PREFIX + session_id, deadline=deadline)
    return remove_labelled(session_id, deadline=deadline) and named


def remove_labelled(session_id, *, deadline):
    """Remove every container carrying this session's label. Returns True when Podman answered successfully."""
    if not isinstance(session_id, str) or not SESSION_ID.fullmatch(session_id):          # the filter is built from it: a session id is 32 lower-case hex and nothing else (PR-235 S-P3-2)
        refuse('refused: remove_labelled takes a session id (32 hex digits)')
    left = max(1.0, deadline - time.monotonic())
    status, out, _ = run_command(
        host_command([PODMAN, 'ps', '-a', '-q', '--no-trunc', '--filter', f'label={LABEL_KEY}={session_id}']),
        timeout=min(PODMAN_STEP_SECONDS, left))
    if status != 0:
        return False
    ids = [w for w in out.decode('ascii', 'replace').split() if re.fullmatch(HEX64, w)]
    if not ids:
        return True
    # These IDs came from a query on this lane's own label key with this session's 32-hex id: recorded with
    # removal-only custody so the guard accepts them for `rm` and never for `start`, `init`, or `commit`.
    _record_reap_container(*ids)
    left = max(1.0, deadline - time.monotonic())
    status, _, _ = run_command(host_command([PODMAN, 'rm', '-f', '-t', '0', *ids]), timeout=min(PODMAN_STEP_SECONDS, left))
    return status == 0


def remove_run_dir(base, session_id):
    try:
        run_fd = open_dir(os.path.join(str(base), 'run'))
    except BoxError:
        return
    try:
        try:
            info = os.stat(session_id, dir_fd=run_fd, follow_symlinks=False)
        except FileNotFoundError:
            return
        if stat.S_ISDIR(info.st_mode):
            shutil.rmtree(os.path.join(str(base), 'run', session_id), ignore_errors=True)
        else:
            with contextlib.suppress(OSError):
                os.unlink(session_id, dir_fd=run_fd)
    finally:
        os.close(run_fd)
        remove_scratch_root(base, session_id)


def unlink_held_lock(base, session_id, lock_fd):
    """A lock file is unlinked only by a process holding it (and only if the name still is that file)."""
    try:
        sessions_fd = open_dir(os.path.join(str(base), 'sessions'))
    except BoxError:
        return
    try:
        for name in (f'{session_id}.lock', f'{session_id}.lock.tmp'):
            try:
                info = os.stat(name, dir_fd=sessions_fd, follow_symlinks=False)
                mine = os.fstat(lock_fd)
            except OSError:
                continue
            if (info.st_dev, info.st_ino) == (mine.st_dev, mine.st_ino):
                with contextlib.suppress(OSError):
                    os.unlink(name, dir_fd=sessions_fd)
    finally:
        os.close(sessions_fd)


def _reap_lock_file(base, sessions_fd, name, now, deadline):
    """Reap the session of the lock file `name` when it is a stale one (a lock that can be taken; a `.lock.tmp` only once older than TMP_LOCK_MIN_AGE): its containers and run directory are removed while the lock is held, and the lock file unlinked. The id of the reaped session, or None."""
    tmp = TMP_LOCK_NAME.fullmatch(name)
    full = LOCK_NAME.fullmatch(name)
    if not (tmp or full):
        return None
    try:
        fd = os.open(name, os.O_RDWR | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK, dir_fd=sessions_fd)
    except OSError:
        return None
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            return None
        if tmp and now - info.st_mtime < TMP_LOCK_MIN_AGE:
            return None
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            return None
        session_id = (tmp or full).group(1)
        if remove_session_containers(session_id, deadline=deadline):
            remove_run_dir(base, session_id)
            unlink_held_lock(base, session_id, fd)
            return session_id
        return None
    finally:
        os.close(fd)


def reap(base, *, now=None, seconds=CLEANUP_SECONDS):
    """Remove the containers and run directories of dead sessions (those whose lock can be taken).

    A session is stale only when its lock can be taken; the reaper keeps holding that lock while it removes the labelled
    container and the run directory, and unlinks only lock files it holds. A `.lock.tmp` older than a minute that can
    be locked belongs to a session that died before the rename and is removed. Returns the ids it reaped.
    """
    now = time.time() if now is None else now
    try:
        sessions_fd = open_dir(os.path.join(str(base), 'sessions'))
    except BoxError:
        return []
    reaped = []
    deadline = time.monotonic() + seconds
    try:
        with os.scandir(sessions_fd) as scan:
            names = sorted(e.name for e in scan)
        for name in names:
            session_id = _reap_lock_file(base, sessions_fd, name, now, deadline)
            if session_id is not None:
                reaped.append(session_id)
        reaped.extend(sweep_orphan_run_dirs(base))
    finally:
        os.close(sessions_fd)
    sweep_orphan_scratch(base)
    return reaped


def new_scratch(session):
    """The private scratch root of a session, made by box.py: <persistent>/scratch/<session id>, 0700, owned by the user.
    Mount sources for the `/work`-style slots of the steps may only lie at or below the current session's root. It is
    removed with the session (finish, or the reaper once the session's lock can be taken), never by age. Returns its
    real path; asking twice returns the same one."""
    base = str(session.base)
    base_fd = open_dir(base)
    try:
        scratch_fd = make_private_dir(base_fd, 'scratch')
    finally:
        os.close(base_fd)
    try:
        try:
            os.mkdir(session.id, 0o700, dir_fd=scratch_fd)
        except FileExistsError:
            pass
        fd = make_private_dir(scratch_fd, session.id)
        os.close(fd)
    finally:
        os.close(scratch_fd)
    return os.path.join(base, 'scratch', session.id)


def remove_scratch(session):
    """Remove the session's scratch root now (the work is done); finish removes it too."""
    remove_scratch_root(session.base, session.id)


def remove_scratch_root(base, session_id):
    if SESSION_ID.fullmatch(session_id or ''):
        shutil.rmtree(os.path.join(str(base), 'scratch', session_id), ignore_errors=True)


def sweep_orphan_scratch(base):
    """A scratch root whose session has no lock file any more (finished, reaped or never made) belongs to nobody."""
    swept = []
    try:
        scratch_fd = open_dir(os.path.join(str(base), 'scratch'))
    except BoxError:
        return swept
    try:
        with os.scandir(scratch_fd) as scan:
            names = sorted(e.name for e in scan)
        for name in names:
            if not SCRATCH_NAME.fullmatch(name):
                continue
            if any(os.path.lexists(os.path.join(str(base), 'sessions', f'{name}{suffix}')) for suffix in ('.lock', '.lock.tmp')):
                continue
            remove_scratch_root(base, name)
            swept.append(name)
    finally:
        os.close(scratch_fd)
    return swept


def sweep_orphan_run_dirs(base):
    """A run directory whose lock file is gone (a failed removal) belongs to no session: remove it.

    The lock is created and renamed before the run directory is made, and a finished or reaped session removes its
    run directory before its lock, so a run directory without a lock file, looked up after the directory was seen, is
    never a live session's.
    """
    try:
        run_fd = open_dir(os.path.join(str(base), 'run'))
    except BoxError:
        return []
    swept = []
    try:
        with os.scandir(run_fd) as scan:
            names = sorted(e.name for e in scan)
        for name in names:
            if not SESSION_ID.fullmatch(name):
                continue
            if any(os.path.lexists(os.path.join(str(base), 'sessions', f'{name}{suffix}')) for suffix in ('.lock', '.lock.tmp')):
                continue
            remove_run_dir(base, name)
            swept.append(name)
    finally:
        os.close(run_fd)
    return swept


# ------------------------------------------------------------------------- the served copy from git objects


def git_run(repo, args, *, timeout=30):
    status, out, _ = run_command(git_command(repo, args), timeout=timeout)
    if status != 0:
        refuse('refused: git could not read the committed files')
    return out


def git_head(repo):
    commit = git_run(repo, ['rev-parse', '--verify', '--quiet', 'HEAD^{commit}']).decode('ascii', 'replace').strip()
    if not re.fullmatch(r'[0-9a-f]{40}([0-9a-f]{24})?', commit):
        refuse('refused: cannot resolve HEAD')
    return commit


def git_tree(repo, commit, path):
    """[(mode, oid, size, relative path)] of every entry below `path` at `commit` (empty when it does not exist)."""
    out = git_run(repo, ['ls-tree', '-r', '-z', '--long', '--full-tree', commit, '--', path])
    rows = []
    for record in out.split(b'\0'):
        if not record:
            continue
        head, _, name = record.partition(b'\t')
        fields = head.split()
        if len(fields) != 4:
            refuse('refused: unreadable git tree entry')
        mode, kind, oid, size = (f.decode('ascii', 'replace') for f in fields)
        try:
            rel = name.decode('utf-8')
        except UnicodeDecodeError:
            refuse('refused: a committed path is not UTF-8')
        if kind != 'blob' or mode not in ('100644', '100755') or not re.fullmatch(r'[0-9a-f]{40,64}', oid):
            refuse('refused: only regular committed files are served')
        if not size.isdigit() or int(size) > MAX_BLOB_BYTES:
            refuse('refused: a committed file is too large to serve')
        rows.append((mode, oid, int(size), rel))
        if len(rows) > MAX_COPY_FILES:
            refuse('refused: too many committed files to serve')
    return rows


def git_blob(repo, oid, size):
    data = git_run(repo, ['cat-file', 'blob', oid])
    if len(data) != size:
        refuse('refused: a committed file changed while it was read')
    return data


def write_file(dir_fd, name, data, mode=0o644):
    fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, mode, dir_fd=dir_fd)
    try:
        view = memoryview(data)
        while view:
            written = os.write(fd, view)
            view = view[written:]
    finally:
        os.close(fd)


def make_path(root_fd, parts):
    """Create nested 0700 directories below `root_fd`; returns an open descriptor for the last one."""
    fd = os.dup(root_fd)
    try:
        for part in parts:
            try:
                os.mkdir(part, 0o700, dir_fd=fd)
            except FileExistsError:
                pass
            child = open_dir(part, fd)
            os.close(fd)
            fd = child
    except BaseException:
        os.close(fd)
        raise
    return fd


def snapshot_target(rel):
    """Where a file of apps/dashboard/svelte-docs/ goes in the served copy: (the directories below the run directory, the file name), or None to skip it, or refuse."""
    parts = rel.split('/')
    if parts[0] == 'LICENSES':
        return None                       # licence texts are never served
    if any(not PAGE_COMPONENT.fullmatch(p) for p in parts):
        refuse('refused: unexpected name in the committed snapshot')
    if rel == SVELTE_DOCS_LOCK:
        return ((), SVELTE_DOCS_LOCK)
    if rel in ('manifest.json', 'sections.json'):
        return (('snapshot',), rel)
    if parts[0] == 'pages' and len(parts) >= 3:
        return (('snapshot', *parts[:-1]), parts[-1])
    refuse('refused: unexpected file in the committed snapshot')


ServedCopy = collections.namedtuple('ServedCopy', 'commit has_snapshot placed')


def build_served_copy(repo, run_dir):
    """Copy the preload, the docs lock and the snapshot from the git objects of HEAD into run_dir (0700 files 0644).

    Only committed files are served and no link can appear: every entry must be a regular blob. Before the docs PR
    there is no `svelte-docs/` and the copy holds the preload alone (the preload's no-snapshot mode). Returns a
    ServedCopy: the commit, whether a snapshot exists, and {repository path: path in the copy} for what was placed.
    """
    commit = git_head(repo)
    preload = [row for row in git_tree(repo, commit, PRELOAD_SOURCE) if row[3] == PRELOAD_SOURCE]
    if len(preload) != 1:
        refuse('refused: the preload is not committed')
    docs = git_tree(repo, commit, DOCS_DIR)
    total = preload[0][2] + sum(row[2] for row in docs)
    if total > MAX_COPY_BYTES:
        refuse('refused: the served copy is too large')
    placed = {}
    root_fd = open_dir(str(run_dir))
    try:
        write_file(root_fd, 'preload.mjs', git_blob(repo, preload[0][1], preload[0][2]))
        for _mode, oid, size, rel in docs:
            target = snapshot_target(rel[len(DOCS_DIR) + 1:])
            if target is None:
                continue
            directories, file_name = target
            sub_fd = make_path(root_fd, directories)
            try:
                write_file(sub_fd, file_name, git_blob(repo, oid, size))
            finally:
                os.close(sub_fd)
            placed[rel] = os.path.join(str(run_dir), *directories, file_name)
    finally:
        os.close(root_fd)
    return ServedCopy(commit, bool(docs), placed)


def check_served_copy(run_dir, copy):
    """On the copy only: sha256(preload) == PRELOAD_SHA256, then the one svelte-docs check on the copied snapshot."""
    data = read_regular(os.path.join(str(run_dir), 'preload.mjs'), 1024 * 1024)
    if hashlib.sha256(data).hexdigest() != PRELOAD_SHA256:
        refuse('refused: the preload does not match the hash recorded in box.py')
    if not copy.has_snapshot:
        return
    gate = import_lane('gate')
    module = import_lane('svelte_docs')
    check = getattr(module, 'gate_check', None)
    if check is None:
        refuse('refused: the svelte-docs check is not available')
    tree = copy_tree(gate, REPO_ROOT, copy)
    try:
        problems = check(str(REPO_ROOT), tree=tree, rev=copy.commit, today=None)
    except gate.CannotCheck:
        refuse('refused: the svelte-docs check could not run')
    finally:
        with contextlib.suppress(Exception):
            tree.close()
    if problems:
        refuse('refused: the committed docs snapshot fails the svelte-docs check')


def _merge_served_entries(gate, entries, copy, disk):
    """The committed `entries` with each file the served copy placed read back from disk (kept in `disk` by path) in place of its committed snapshot."""
    merged = []
    for entry in entries:
        where = copy.placed.get(entry.path)
        if where is None:
            merged.append(entry)
            continue
        data = read_regular(where, MAX_BLOB_BYTES)
        disk[entry.path] = data
        merged.append(gate.Entry(entry.path, '100644', gate.git_blob_id(data), len(data)))
    return merged


def copy_tree(gate, repo, copy):
    """The committed tree at the served commit, with the files of the served copy (read back from disk) in place of
    the committed snapshot files: the one gate check then judges the bytes that are about to be mounted."""

    class CopyTree(gate.GitTree):
        def __init__(self):
            super().__init__(repo, rev=copy.commit)
            self.disk = {}
            self.merged = None

        def entries(self):
            if self.merged is None:
                self.merged = _merge_served_entries(gate, super().entries(), copy, self.disk)
            return self.merged

        def read(self, entry, limit=None):
            self.entries()
            if entry.path in self.disk:
                return self.disk[entry.path]
            return super().read(entry) if limit is None else super().read(entry, limit)
    return CopyTree()


# --------------------------------------------------------------------------- launch checks (steps 1, 2, 5)


def import_lane(name):
    try:
        return importlib.import_module(f'tools.dashboard.{name}')
    except ImportError:
        refuse(f'refused: the lane module {name} is not available')


def check_app_install(app):
    """Step 5: the server binary is the installed @sveltejs/mcp, at the version of the app lock; the install tree matches."""
    app = str(app)
    node_modules = os.path.join(app, 'node_modules')
    expected = os.path.join(os.path.realpath(app), 'node_modules', '@sveltejs', 'mcp', 'dist', 'index.mjs')
    link = os.path.join(node_modules, '.bin', 'svelte-mcp')
    if not os.path.exists(expected) or os.path.realpath(expected) != expected or os.path.realpath(link) != expected:
        refuse('refused: the installed svelte-mcp is not the expected @sveltejs/mcp')
    package = json_object(read_regular(os.path.join(node_modules, '@sveltejs', 'mcp', 'package.json'), 1024 * 1024))
    lock = json_object(read_regular(os.path.join(app, 'package-lock.json'), 64 * 1024 * 1024))
    packages = lock.get('packages')
    wanted = packages.get('node_modules/@sveltejs/mcp') if isinstance(packages, dict) else None
    if not isinstance(wanted, dict) or not isinstance(wanted.get('version'), str) \
            or package.get('version') != wanted['version']:
        refuse('refused: the installed @sveltejs/mcp version differs from the app lock')
    return wanted['version']


def check_docs_version(run_dir, installed):
    """Step 5, second half: with a snapshot, the docs lock's @sveltejs/mcp must equal the installed one (a bump branch
    before its refresh loses the MCP tools: fail closed). Without a snapshot (before the docs PR) there is no docs lock."""
    path = os.path.join(str(run_dir), SVELTE_DOCS_LOCK)
    if not os.path.lexists(path):
        return
    lock = json_object(read_regular(path, 1024 * 1024), 'the docs lock')
    resolved = lock.get('resolved')
    recorded = resolved.get('@sveltejs/mcp') if isinstance(resolved, dict) else None
    if recorded != installed:
        refuse('refused: the installed @sveltejs/mcp version differs from the docs lock')


def json_object(data, what='file'):
    def no_duplicates(pairs):
        keys = [k for k, _ in pairs]
        if len(keys) != len(set(keys)):
            raise ValueError('duplicate key')
        return dict(pairs)
    try:
        value = json.loads(data.decode('utf-8'), object_pairs_hook=no_duplicates)
    except (ValueError, RecursionError):
        refuse(f'refused: {what} is not valid JSON')
    if not isinstance(value, dict):
        refuse(f'refused: {what} is not a JSON object')
    return value


def check_install_tree(app, base):
    """The install's tree-hash manifest (gate.py tree-inventory's output, kept beside the Node manifest) matches node_modules.

    Format: {"version": 1, "root": "node_modules", "entries": [{path, type, size, sha256 | target}, ...]} with every
    path below `node_modules/` relative to the app directory.
    """
    path = os.path.join(str(base), TREE_MANIFEST)
    if not os.path.lexists(path):
        refuse('refused: no install tree manifest; run the install wrapper first')
    document = json_object(read_regular(path, MAX_MANIFEST_BYTES), 'the install tree manifest')
    entries = document.get('entries')
    if document.get('version') != 1 or document.get('root') != 'node_modules' or not isinstance(entries, list):
        refuse('refused: the install tree manifest is malformed')
    prefix = 'node_modules/'
    inner = []
    for entry in entries:
        if not isinstance(entry, dict) or not isinstance(entry.get('path'), str) or not entry['path'].startswith(prefix) \
                or entry.get('type') not in ('file', 'dir', 'symlink'):
            refuse('refused: the install tree manifest is malformed')
        inner.append({**entry, 'path': entry['path'][len(prefix):]})
    verify_tree(os.path.join(str(app), 'node_modules'), inner)


Launch = collections.namedtuple('Launch', 'repo app base node_root image_id mcp_version node_identity')


def preflight():
    """Steps 1, 2 and 5: refuse early, before any lock, copy or Podman call."""
    repo, app = find_app()
    toolchain = import_lane('toolchain')
    check_error = toolchain.CheckError
    try:
        base = pathlib.Path(os.path.realpath(str(toolchain.persistent_dir())))
        node_root = pathlib.Path(os.path.realpath(str(toolchain.node_dir())))
        identity = toolchain.node_identity(str(node_root))
    except check_error as exc:
        refuse(f'refused: {exc}')
    for inner in (repo, app):
        if is_under(str(base), str(inner)):
            refuse('refused: the persistent directory lies inside the repository')
    refuse_in_sandbox(base)
    image_id = verified_image('userspace')
    version = check_app_install(app)
    check_install_tree(app, base)
    return Launch(repo, app, base, node_root, image_id, version, identity)


def check_node_identity(node_root, identity):
    """Right before a box starts: the Node root is still the directory that was verified (walk-then-mount window)."""
    toolchain = import_lane('toolchain')
    try:
        same = toolchain.node_identity(str(node_root)) == identity
    except toolchain.CheckError:
        same = False
    if not same:
        refuse('refused: the Node root changed between its verification and the start of the box')


def verified_image(kind):
    """The recorded local image ID after `images.json` equals the lock and the mounted tree equals the recorded hash."""
    images = import_lane('images')
    try:
        record = images.local_record(kind)
        images.verify(kind, host=HostRunner())
    except images.CheckError as exc:
        refuse(f'refused: {exc}')
    image_id = record.get('id')
    if not isinstance(image_id, str) or not IMAGE_ID.fullmatch(image_id):
        refuse('refused: images.json holds no usable image ID')
    return image_id


# ------------------------------------------------------------------------------------------------ mcp-cli


@dataclasses.dataclass(frozen=True)
class CliCall:
    subcommand: str
    sections: str = ''
    file: str = ''
    code_stdin: bool = False
    async_flag: bool = False
    svelte_version: str = ''


def _documentation_call(sub, rest):
    """The `get-documentation` call: exactly one comma-separated list of section names, in the allowed form."""
    if len(rest) != 1:
        usage('get-documentation takes exactly one comma-separated list')
    text = rest[0]
    items = text.split(',')
    if len(text.encode('utf-8', 'surrogatepass')) > 4096 or not 1 <= len(items) <= 50 \
            or any(not SECTION_ITEM.fullmatch(item) for item in items):
        usage('get-documentation: the section list is not in the allowed form')
    return CliCall(sub, sections=text)


def _take_autofixer_option(rest, i, taken):
    """Take the `svelte-autofixer` option at `rest[i]` into `taken` (file, code_stdin, async_flag, version); the index after it. An unknown, repeated or incomplete option is refused."""
    word = rest[i]
    if word == '--file' and not taken['file'] and i + 1 < len(rest):
        taken['file'] = rest[i + 1]
        if not taken['file']:
            usage('--file needs a path')
        return i + 2
    if word == '--code-stdin' and not taken['code_stdin']:
        taken['code_stdin'] = True
        return i + 1
    if word == '--async' and not taken['async_flag']:
        taken['async_flag'] = True
        return i + 1
    if word == '--svelte-version' and not taken['version'] and i + 1 < len(rest):
        taken['version'] = rest[i + 1]
        if not SVELTE_VERSION.fullmatch(taken['version']):
            usage('--svelte-version is not in the allowed form')
        return i + 2
    usage('svelte-autofixer: unknown, repeated or incomplete option')


def _autofixer_call(sub, rest):
    """The `svelte-autofixer` call: exactly one of `--file` and `--code-stdin`, and the optional `--async` and `--svelte-version`, each at most once."""
    taken = {'file': '', 'code_stdin': False, 'async_flag': False, 'version': ''}
    i = 0
    while i < len(rest):
        i = _take_autofixer_option(rest, i, taken)
    if bool(taken['file']) == taken['code_stdin']:
        usage('svelte-autofixer needs exactly one of --file and --code-stdin')
    return CliCall(sub, file=taken['file'], code_stdin=taken['code_stdin'], async_flag=taken['async_flag'], svelte_version=taken['version'])


def parse_cli(argv):
    """The closed grammar of the 0.1.31 CLI (r11 C.6). Anything else is refused before Podman (exit 2)."""
    argv = list(argv)
    if not argv or argv[0] not in CLI_SUBCOMMANDS:
        usage('usage: mcp-cli list-sections | get-documentation LIST | svelte-autofixer (--file PATH | --code-stdin) '
              '[--async] [--svelte-version V]')
    sub, rest = argv[0], argv[1:]
    if sub == 'list-sections':
        if rest:
            usage('list-sections takes no argument')
        return CliCall(sub)
    if sub == 'get-documentation':
        return _documentation_call(sub, rest)
    return _autofixer_call(sub, rest)


def read_app_file(app, rel):
    """An openat walk from apps/dashboard: O_NOFOLLOW on every component, no `..`, no empty or absolute component."""
    if rel.startswith('/') or '\0' in rel:
        usage('--file must be a relative path')
    parts = rel.split('/')
    if any(p in ('', '.', '..') for p in parts):
        usage('--file has an empty, . or .. component')
    ext = next((e for e in sorted(CLI_EXTENSIONS, key=len, reverse=True) if parts[-1].endswith(e)), None)
    if ext is None or parts[-1] == ext:
        usage('--file must end in .svelte, .svelte.js or .svelte.ts')
    try:
        fd = os.open(str(app), DIR_FLAGS)
    except OSError:
        refuse('refused: cannot open the app directory')
    try:
        for part in parts[:-1]:
            try:
                child = os.open(part, DIR_FLAGS, dir_fd=fd)
            except OSError:
                refuse('refused: --file passes through something that is not a plain directory')
            os.close(fd)
            fd = child
        try:
            file_fd = os.open(parts[-1], FILE_FLAGS, dir_fd=fd)
        except OSError:
            refuse('refused: --file is not a readable regular file')
        try:
            info = os.fstat(file_fd)
            if not stat.S_ISREG(info.st_mode) or info.st_size > CLI_INPUT_CAP:
                refuse('refused: --file is not a regular file within 256 KiB')
            data = b''
            while len(data) <= CLI_INPUT_CAP and (block := os.read(file_fd, 65536)):
                data += block
        finally:
            os.close(file_fd)
    finally:
        os.close(fd)
    if len(data) > CLI_INPUT_CAP:
        refuse('refused: --file exceeds 256 KiB')
    return data, ext


def decode_input(data):
    try:
        data.decode('utf-8')
    except UnicodeDecodeError:
        refuse('refused: the input is not valid UTF-8')
    if b'\0' in data:
        refuse('refused: the input holds a NUL byte')


def cli_node_args(call):
    """Node's argv after index.mjs: <subcommand> [options] -- <positional>, built from the parsed grammar."""
    args = [call.subcommand]
    if call.subcommand == 'svelte-autofixer':
        if call.async_flag:
            args.append('--async')
        if call.svelte_version:
            args.extend(['--svelte-version', call.svelte_version])
    if call.subcommand == 'get-documentation':
        args.extend(['--', call.sections])
    return args


def strip_controls(text):
    """Remove every control character except LF and TAB (the real docs output holds none)."""
    return ''.join(c for c in text if c in '\n\t' or unicodedata.category(c) != 'Cc')


class CappedStream(threading.Thread):
    """Reads one pipe, strips control characters, and writes at most `cap` bytes of what it emits (the output after
    decoding and replacement, not the raw bytes: an invalid byte becomes three bytes of U+FFFD)."""

    def __init__(self, source, sink, cap, on_cap):
        super().__init__(daemon=True)
        self.source, self.sink, self.cap, self.on_cap = source, sink, cap, on_cap
        self.raw = 0
        self.written = 0
        self.truncated = False
        self.decoder = codecs.getincrementaldecoder('utf-8')(errors='replace')

    def emit(self, text):
        data = strip_controls(text).encode('utf-8')
        room = self.cap - self.written
        if len(data) > room:
            data = data[:max(room, 0)].decode('utf-8', 'ignore').encode('utf-8')
            self.truncated = True
        if data:
            self.sink.write(data)
            self.sink.flush()
            self.written += len(data)

    def run(self):
        try:
            while not self.truncated:
                block = self.source.read1(65536) if hasattr(self.source, 'read1') else self.source.read(65536)
                if not block:
                    break
                self.raw += len(block)
                self.emit(self.decoder.decode(block))
                if self.raw > 4 * self.cap:
                    self.truncated = True
            if not self.truncated:
                self.emit(self.decoder.decode(b'', final=True))
        except (OSError, ValueError):
            pass
        if self.truncated:
            self.on_cap()


class SignalScope:
    """SIGTERM, SIGINT and SIGHUP while a box runs: record the first, signal the child's whole process group (the
    wrapper shell, host-spawn and Podman), and let the caller's cleanup remove the container by name and label. A closing
    terminal sends SIGHUP twice within a millisecond (the shell and the kernel), so only a signal that comes ESCALATE_AFTER
    seconds or more after the first ends the process at once. `wait` gives the child `grace` seconds after the first signal."""

    NUMBERS = (signal.SIGTERM, signal.SIGINT, signal.SIGHUP)
    ESCALATE_AFTER = 1.0
    FORCE_AFTER = 10.0
    FORCE_AFTER_DIRECT = 2.0                             # no relay, so no shim: process 1 is Node or the command itself, and the kernel drops its SIGTERM
    WAIT_TURN = 0.2
    current = None                                       # the scope this process is in: run_box takes no other and refuses without one

    def __init__(self):
        self.outer = None
        self.received = []
        self.first_at = None
        self.stop = threading.Event()
        self.child = None
        self.retiring = threading.RLock()                # held to end the child's part, and by a thread that kills it (kill_child_of)
        self.previous = {}

    def handler(self, number, _frame):
        now = time.monotonic()
        self.received.append(number)
        if self.first_at is None:
            self.first_at = now                          # before set(): a repeat that interrupts set() must not wait for its lock
            self.stop.set()
            if self.child is not None:
                self.pass_on(self.child)
        elif now - self.first_at >= self.ESCALATE_AFTER:
            # a later signal means the cleanup is stuck: the supervisor's escalation must always end this process
            if self.child is not None:
                kill_group(self.child)
            os._exit(128 + number)

    def pass_on(self, child):
        """Send the first signal to the child's group; SIGHUP as SIGTERM, because process 1 of a box may not handle SIGHUP and would run on."""
        number = self.received[0]
        kill_group(child, signal.SIGTERM if number == signal.SIGHUP else number)

    def wait(self, ended, timeout, grace=FORCE_AFTER):
        """`ended(timeout=seconds)`, the child's own wait or communicate, in short turns. It raises TimeoutExpired after `timeout` or, when a
        signal came, `grace` seconds after the first one if that is sooner; the caller then kills the child."""
        deadline = time.monotonic() + timeout
        while True:
            end = deadline if self.first_at is None else min(deadline, self.first_at + grace)
            left = end - time.monotonic()
            try:
                return ended(timeout=max(0.0, min(left, self.WAIT_TURN)))
            except subprocess.TimeoutExpired as exc:
                if left <= self.WAIT_TURN:
                    exc.timeout = timeout if end == deadline else grace          # its text names the limit, not the last turn
                    raise

    def take(self, proc):
        """`proc` was just started in a group of its own: signals go to it until settle()."""
        hold_group(proc)
        self.child = proc

    def settle(self, seconds=FORCE_AFTER_DIRECT):
        """The child was waited for: end its part in this scope. What a wrapper left running in its group stays reachable for a signal until it has
        ended, or is killed after `seconds`. Once the group is gone its number can go to another process: the descriptor of take() never means that
        one."""
        proc = self.child
        if proc is not None:
            deadline = time.monotonic() + seconds
            while group_alive(proc):
                if time.monotonic() >= deadline:
                    kill_group(proc)
                    break
                proc.poll()                              # a child nobody collected counts as alive: one that was killed on an error
                time.sleep(0.02)
            with self.retiring:
                self.child = None                        # before the close: the handler may run in between
                release_group(proc)

    def __enter__(self):
        require_group_signals()
        for number in self.NUMBERS:
            self.previous[number] = signal.signal(number, self.handler)
        self.outer, SignalScope.current = SignalScope.current, self
        return self

    def __exit__(self, *exc):
        self.settle()                                    # done already unless an error came first; after the scope nothing signals its child
        SignalScope.current = self.outer
        for number, old in self.previous.items():
            signal.signal(number, old)
        return False

    def status(self, default=None):
        return 128 + self.received[0] if self.received else default


def refuse_when_stopped():
    """End the work here when the active scope recorded a signal: for the places after which something is started or published."""
    scope = SignalScope.current
    if scope is not None and scope.received:
        raise Stopped('stopped by a signal', scope.status())


@contextlib.contextmanager
def owned_signals():
    """Own SIGTERM, SIGINT and SIGHUP from before a session starts until its teardown has ended: every caller of run_box enters
    this around its session. After a signal it always leaves with `Stopped` (128+n), which carries the refusal the work ended with, if any."""
    with SignalScope() as scope:
        try:
            yield
        except Stopped:
            raise
        except Exception as exc:
            if scope.received:
                raise Stopped(f'stopped by a signal: {exc}', scope.status()) from exc
            raise
        if scope.received:
            raise Stopped('stopped by a signal that came when the work was already done', scope.status())


@contextlib.contextmanager
def generator_cache_signal_mask():
    """Defer SIGINT and SIGALRM while the sole native thread owns cache descriptors."""
    if sys.platform != 'linux' or sys.implementation.name != 'cpython' or not hasattr(signal, 'pthread_sigmask'):
        raise BoxError('generator cache signal custody requires Linux CPython with pthread_sigmask')
    pid = os.getpid()
    try:
        task = pathlib.Path('/proc/thread-self').resolve(strict=True)
        tasks = os.listdir('/proc/self/task')
    except OSError as exc:
        raise BoxError(f'cannot verify generator cache thread custody: {exc}') from exc
    if (threading.current_thread() is not threading.main_thread() or threading.get_native_id() != pid
            or task != pathlib.Path(f'/proc/{pid}/task/{pid}') or tasks != [str(pid)]):
        raise BoxError('generator cache signal custody requires the main thread to be the sole native task')

    def mask(how, signals):
        try:
            return signal.pthread_sigmask(how, signals)
        except OSError as exc:
            raise BoxError(f'cannot manage the generator cache signal mask: {exc}') from exc

    previous = mask(signal.SIG_BLOCK, ())
    try:
        # CPython checks previously queued Python handlers before pthread_sigmask returns.
        mask(signal.SIG_BLOCK, (signal.SIGINT, signal.SIGALRM))
        yield
    finally:
        mask(signal.SIG_SETMASK, previous)


# --------------------------------------------------------------------------- creating, checking and starting a box

PROCESS_LABEL = re.compile(r'[^:]+:[^:]+:container_t:s0:c[0-9]+,c[0-9]+')
MOUNT_LABEL = re.compile(r'[^:]+:[^:]+:container_file_t:s0:c[0-9]+,c[0-9]+')
OCI_RUNTIME_PATH = '/usr/bin/crun'
CONMON_PATH = '/usr/bin/conmon'
# Names a box's environment may have besides the step's own (r11: "env only ..."): the canary key of the override,
# what Podman itself sets and what the images' ENV lines set. Everything else is refused, whatever put it there.
ENV_EXTRA_NAMES = ('OC_DASHBOARD_CANARY', 'container', 'HOSTNAME', 'TERM', 'LC_ALL', 'DEBIAN_FRONTEND',
                   'PLAYWRIGHT_BROWSERS_PATH')
# The annotations of a box, exactly: key -> the pattern of its value. box.py sets none itself (the committed containers.conf pins `annotations = []`
# and no `--annotation` is ever passed), so these are Podman's own for the flags the step table writes (`--rm`, no `--init`, never `--privileged`, no published
# ports): the manager, the four `io.podman.annotations.*` booleans in Podman's spelling, and the image-spec stop signal. Podman 6.2 also writes three that FOLLOW FROM THE ARGV
# (supervised run 2, 2026-12-01: they were refused): `io.podman.annotations.pids-limit` (the value of `--pids-limit`), `org.systemd.property.KillSignal` (the stop
# signal) and `org.systemd.property.TimeoutStopUSec` (the stop timeout in microseconds). Every box states both itself (`--stop-signal=SIGTERM --stop-timeout=10`, in FIXED_FLAGS: R2F-P3-1),
# so neither follows the operator's containers.conf `stop_timeout` or the image; the guard takes exactly those two flags with those two values. Each is accepted only with the value the argv implies (`derived_annotations`, computed from FIXED_FLAGS
# when box.py is imported, not typed in) in exactly the form Podman 6.2.0 was seen to write after `init` (supervised run 3, `podman-6.2-netns-probe.txt`): pids-limit `1024`, KillSignal `15` (no type word),
# TimeoutStopUSec `uint64 10000000` (the type word, the microseconds). A form nobody saw (`int32 15`, a bare `10000000`) is refused with its key and value printed. Any other key (every other
# `org.systemd.property.*` among them), any other value is a problem, in the read-back of `podman inspect` and in the final OCI spec alike.
PODMAN_STOP_SIGNAL = 15           # SIGTERM: what `podman run` stops a container with when `--stop-signal` is not given (never the case for a box since R2F-P3-1: FIXED_FLAGS carries it)
PODMAN_STOP_TIMEOUT = 10          # seconds: what Podman waits before it kills a container when `--stop-timeout` is not given (containers.conf `stop_timeout`; never the case for a box since R2F-P3-1)


def _flag_value(flags, name, default):
    """The value that follows `name` in a list of Podman flags (`--name value` or `--name=value`), else `default`."""
    for index, word in enumerate(flags):
        if word == name and index + 1 < len(flags):
            return flags[index + 1]
        if word.startswith(name + '='):
            return word[len(name) + 1:]
    return default


def derived_annotations(flags):
    """{key: pattern} of the annotations that follow from the flags of every box (FIXED_FLAGS): `--pids-limit`, `--stop-signal`, `--stop-timeout`, or Podman's defaults."""
    signal_text = str(_flag_value(flags, '--stop-signal', PODMAN_STOP_SIGNAL))
    signal_name = signal_text if signal_text.startswith('SIG') else 'SIG' + signal_text
    number = int(signal_text) if signal_text.isdigit() else int(signal.Signals[signal_name])
    microseconds = int(_flag_value(flags, '--stop-timeout', PODMAN_STOP_TIMEOUT)) * 1_000_000
    return {'io.podman.annotations.pids-limit': re.compile(re.escape(str(int(_flag_value(flags, '--pids-limit', 0))))),
            'org.systemd.property.KillSignal': re.compile(str(number)),
            'org.systemd.property.TimeoutStopUSec': re.compile(r"uint64 " + str(microseconds))}


ANNOTATION_VALUES = types.MappingProxyType({
    'io.container.manager': re.compile(r'libpod'),
    'io.podman.annotations.autoremove': re.compile(r'TRUE'),
    'io.podman.annotations.init': re.compile(r'FALSE'),
    'io.podman.annotations.privileged': re.compile(r'FALSE'),
    'io.podman.annotations.publish-all': re.compile(r'FALSE'),
    'org.opencontainers.image.stopSignal': re.compile(r'[0-9]{1,2}'),
    **derived_annotations(FIXED_FLAGS)})


def _shown_text(value):
    return ascii(value)[1:-1] if isinstance(value, str) else ascii(value)


def _annotation_entry_problem(key, value, extra):
    shown = _shown_text(value)[:60]
    if isinstance(key, str) and key in extra:
        return None if value == extra[key] else f'{key}={shown}'
    pattern = ANNOTATION_VALUES.get(key) if isinstance(key, str) else None
    if pattern is None:
        return f'{_shown_text(key)}={shown}'
    if not isinstance(value, str) or not pattern.fullmatch(value):
        return f'{key}={shown}'
    return None


def annotation_problems(notes, egress_security=None, pids_limit=None):
    """The annotations of a container (a mapping) that are not exactly Podman's own: `key=value` for a key not in ANNOTATION_VALUES (every other `org.systemd.property.*`
    among them) and for a known key with another value, so that a refusal shows what Podman wrote. Sorted; empty when all is as expected."""
    extra = {}
    if egress_security is not None:
        extra['io.podman.annotations.label'] = f'level:{egress_security[0]}'
        extra['io.podman.annotations.seccomp'] = egress_security[1]
    if pids_limit is not None:
        extra['io.podman.annotations.pids-limit'] = str(pids_limit)
    if notes is not None and not isinstance(notes, dict):
        return ['(not a mapping)']
    bad = []
    for key, value in (notes or {}).items():
        problem = _annotation_entry_problem(key, value, extra)
        if problem is not None:
            bad.append(problem)
    return sorted(bad)


OCI_BASELINE_TYPES = {'/tmp': 'tmpfs', '/run': 'tmpfs', '/var/tmp': 'tmpfs', '/proc': 'proc', '/dev': 'tmpfs',
                      '/sys': 'sysfs', '/dev/pts': 'devpts', '/dev/mqueue': 'mqueue', '/sys/fs/cgroup': 'cgroup'}
SECRETS_DST = '/run/secrets'
# The standard file mounts of a container (Podman binds them from its own directories) and the ONE name each has there: a destination
# accepts exactly `<the container's own directory>/<this name>`. A mounts.conf (a subscription) copies a host file to `<RunDir>/<DEST>`
# (`<RunDir>/etc/hosts`, `<RunDir>/run/secrets`) and binds that copy at DEST, so a name that is not Podman's own for the destination is the
# copy. The names are Podman's (hostname, hosts, resolv.conf, .containerenv under the run directory, shm under the static one); the
# supervised real-Podman run confirms them (test_box_podman.py `OciBaseline`). A fixture may patch this table (tests/box_support.py).
OCI_BIND_SOURCES = {CONTAINERENV_PATH: '.containerenv', '/etc/hostname': 'hostname', '/etc/hosts': 'hosts',
                    '/etc/resolv.conf': 'resolv.conf', '/dev/shm': 'shm', SECRETS_DST: 'run/secrets'}
# Files Podman reads as mounts.conf, in its order: the system default, the system override, the rootless user's. Any of them existing
# stops a start (check_mounts_conf): the argv is the whole mount set of a box, and a mounts.conf adds mounts the argv does not name.
MOUNTS_CONF_SYSTEM = ('/usr/share/containers/mounts.conf', '/etc/containers/mounts.conf')
MOUNTS_CONF_USER = '.config/containers/mounts.conf'
HOST_ROOT = '/run/host'          # where a distrobox shows the host's root
MOUNTS_CONF_VENDOR_LINE = '/usr/share/rhel/secrets:/run/secrets'     # the only line a mounts.conf may hold (the image's vendor file)
MOUNTS_CONF_LIMIT = 4096
# What the vendor's source directory may hold: the image vendor's own three links, relative to the directory, to subscription files this
# host does not have. Podman's copy skips an entry whose target does not exist, so `/run/secrets` stays empty; the key is the entry's name,
# the value its exact link text, and the absolute path that text resolves to from `/usr/share/rhel/secrets` is `VENDOR_SECRETS_TARGETS`.
VENDOR_SECRETS_LINKS = {'etc-pki-entitlement': '../../../../etc/pki/entitlement', 'redhat.repo': '../../../../etc/yum.repos.d/redhat.repo',
                        'rhsm': '../../../../etc/rhsm'}
VENDOR_SECRETS_TARGETS = {'etc-pki-entitlement': '/etc/pki/entitlement', 'redhat.repo': '/etc/yum.repos.d/redhat.repo', 'rhsm': '/etc/rhsm'}
OCI_CONFIG_LIMIT = 2 * 1024 * 1024


def fresh_name():
    return NAME_PREFIX + secrets.token_hex(16)


def env_problems(words, step):
    """The environment of a box is exactly the step's entries plus the allowlisted names: nothing else, nothing twice."""
    problems = []
    seen = {}
    allowed = {n for n, _ in step.env} | set(ENV_EXTRA_NAMES)
    for word in words or []:
        name, _, value = str(word).partition('=')
        if name in seen:
            problems.append(f'environment {name} twice')
        seen[name] = value
        if name not in allowed:
            problems.append(f'environment {name} is not on the list')
    for name, value in step.env:
        if seen.get(name) != value:
            problems.append(f'environment {name}')
    if seen.get('OC_DASHBOARD_CANARY') != '1':
        problems.append('the committed containers.conf override is not in effect')
    return problems


def mount_mode_ok(mode, letters):
    """The `Mode` that `podman inspect` lists for a bind mount whose argv options carry the SELinux label letters `letters` (`z` shared, `Z` private; none, or one). Podman 6.2.0 was seen to
    list exactly the argv's own letter right after `create` (`Z` for `:ro,Z`) and an EMPTY string after `init`, which is when `create_box` inspects (`z` likewise; supervised run 3,
    `podman-6.2-netns-probe.txt`), and an empty string for a mount without a letter. Accepted: that and nothing else: the empty string, or exactly the argv's one letter. Not `ro,Z` or any other
    list, not the other letter (`Z` for `z`), not a letter where the argv has none, not None, not a non-string. The label itself is not read back here; the final OCI spec carries the
    process and mount labels."""
    return isinstance(mode, str) and (mode == '' or (len(letters) == 1 and mode == letters[0]))


def _expect(problems, condition, text):
    """Note `text` as a problem unless `condition` holds."""
    if not condition:
        problems.append(text)


OVERLAY_FLAGS = ('private', 'userxattr', 'rprivate', 'rbind', 'nosuid', 'nodev', 'rw')


def _overlay_listing_problem(dst, entries, binds_of, static, merge_form, overlays):
    """None when the overlay at `dst` is listed in the one form (or in neither list); else what Podman listed, for the refusal."""
    if not entries and not binds_of:
        return None
    seen = ' [%s: Mounts %s; Binds %s]' % (dst, ascii([(str(e.get('Source'))[:100], e.get('Type'), e.get('RW'), e.get('Mode')) for e in entries])[:260],
                                           ascii(binds_of)[:320])
    if len(entries) != 1 or len(binds_of) != 1:
        return seen
    entry, source = entries[0], str(entries[0].get('Source'))
    match = merge_form.fullmatch(source) if merge_form is not None else None
    parts = binds_of[0].split(':')
    if match is None or entry.get('Type') != 'bind' or entry.get('RW') is not True or entry.get('Mode') != '' \
            or len(parts) != 3 or parts[0] != source or parts[1] != dst:
        return seen
    home = f'{static}/overlay/{match.group(1)}'
    keyed, flags_ok = {}, True
    for token in parts[2].split(','):
        key, eq, value = token.partition('=')
        if eq and key in ('lowerdir', 'upperdir', 'workdir') and key not in keyed:
            keyed[key] = value
        elif eq or token not in OVERLAY_FLAGS:
            flags_ok = False
    if not flags_ok or keyed != {'lowerdir': overlays[dst], 'upperdir': home + '/upper', 'workdir': home + WORK_MOUNT}:
        return seen
    return None


def _split_mount_listings(doc, host, overlays):
    """(the plain (source, destination) pairs of `Mounts` and their entries, the overlay entries by destination, the plain `Binds` pairs, the overlay binds by destination)."""
    pairs, listed, mounted = [], {}, {}
    for item in doc.get('Mounts') or []:
        pair = (str(item.get('Source')), str(item.get('Destination')))
        if pair[1] in overlays:
            mounted.setdefault(pair[1], []).append(item)
        else:
            pairs.append(pair)
            listed[pair] = item
    plain_binds, bound = [], {}
    for bind in host.get('Binds') or []:
        parts = str(bind).split(':')
        if len(parts) > 1 and parts[1] in overlays:
            bound.setdefault(parts[1], []).append(str(bind))
        else:
            plain_binds.append(tuple(parts[:2]))
    return pairs, listed, mounted, plain_binds, bound


def _inspect_mount_problems(doc, host, mounts):
    """The mounts and binds Podman lists against the argv's. `Mounts` and `Binds` list the argv's bind mounts as it wrote them. Podman 6 lists an overlay (`:O`) there too (supervised run 1, Podman
    6.2.0, which refused it). As far as is known without seeing it, the form is one entry in each, the same destination, at the merged directory of the container's own overlay,
    `<StaticDir>/overlay/<random>/merge` (the source of its OCI mount): `Mounts` an entry of Type `bind`, writable, with no label mode; `Binds` the string `<merge>:<dst>:<options>` whose options are exactly
    the argv's lowerdir and the container's own `upperdir` and `workdir` below the same `overlay/<random>/` (and plain flags). The two must agree. Older Podman lists no overlay at all (neither one).
    Anything else is a difference, and the refusal prints what Podman listed, so that supervised run 2 reads the real form off the first failure. What the overlay really is (type, lowerdir, upperdir,
    workdir) is judged by oci_problems on the final spec, which is unchanged."""
    problems = []
    expected = {(m.src, m.dst): m for m in mounts if m.opts != 'O'}
    overlays = {m.dst: m.src for m in mounts if m.opts == 'O'}
    static = str(doc.get('StaticDir') or '')
    merge_form = (re.compile(re.escape(static) + r'/overlay/([0-9A-Za-z]+)/merge')
                  if static.startswith('/') and static != '/' and os.path.normpath(static) == static else None)
    pairs, listed, mounted, plain_binds, bound = _split_mount_listings(doc, host, overlays)
    wrong = {dst: _overlay_listing_problem(dst, mounted.get(dst, []), bound.get(dst, []), static, merge_form, overlays) for dst in overlays}
    wrong = {dst: text for dst, text in wrong.items() if text is not None}
    plain = set(pairs)
    _expect(problems, plain == set(expected) and not wrong, 'mounts differ from the argv: ' + ','.join(sorted(
        {d for _, d in plain ^ set(expected)} | set(wrong))) + ''.join(wrong.values()))
    for key, item in listed.items():
        wanted = expected.get(key)
        if wanted is not None:
            letters = [o for o in wanted.opts.split(',') if o in ('z', 'Z')]
            _expect(problems, mount_mode_ok(item.get('Mode'), letters), f'mount label mode of {key[1]} (Podman lists {ascii(item.get("Mode"))}, the argv says {ascii(",".join(letters))})')
            _expect(problems, item.get('RW') is ('rw' in wanted.opts.split(',')), 'mount writability of ' + key[1])
    _expect(problems, set(plain_binds) == set(expected) and not wrong, 'binds differ from the argv' + ''.join(wrong.values()))
    return problems


def _inspect_host_problems(host, egress_security=None):
    """The `HostConfig` of the container: what it is not allowed to have (devices, capabilities, privileges, shared namespaces, DNS, volumes from another box), and the network mode."""
    problems = []
    _expect(problems, set(host.get('Tmpfs') or {}) == {'/tmp'}, 'tmpfs mounts other than /tmp')
    _expect(problems, not host.get('Devices'), 'devices')
    _expect(problems, not host.get('CapAdd'), 'added capabilities')
    _expect(problems, host.get('Privileged') is False, 'privileged')
    _expect(problems, host.get('ReadonlyRootfs') is True, 'a writable root file system')
    expected_sec = list(_expected_security_opts(egress_security))
    actual_sec = host.get('SecurityOpt') or []
    sec_ok = actual_sec == expected_sec if egress_security is None else sorted(actual_sec) == sorted(expected_sec)
    _expect(problems, sec_ok, 'security options other than the step\'s closed list' if egress_security else 'security options other than no-new-privileges')
    _expect(problems, host.get('IpcMode') == 'private', 'the IPC namespace is not private')
    _expect(problems, host.get('PidMode') == 'private', 'the PID namespace is not private')
    _expect(problems, host.get('UTSMode') == 'private', 'the UTS namespace is not private')
    _expect(problems, host.get('CgroupMode') == 'private', 'the cgroup namespace is not private')
    _expect(problems, host.get('UsernsMode') in ('', 'private'), 'the user namespace is shared')
    _expect(problems, not host.get('Dns') and not host.get('ExtraHosts') and not host.get('DnsOptions') and not host.get('DnsSearch'), 'DNS or host entries')
    _expect(problems, not host.get('VolumesFrom'), 'volumes from another container')
    mode = str(host.get('NetworkMode'))
    _expect(problems, mode == 'none', f'network mode (Podman lists {ascii(mode)})')
    return problems


def _inspect_create_command_problems(config):
    """Podman keeps the argv a container was created with (`Config.CreateCommand`); its one network word must be `--network=none`. Absent, not judged (supervised run 6 confirms Podman 6.2 lists it)."""
    create = config.get('CreateCommand')
    if create is None:
        return []
    problems = []
    words = [w for w in create if isinstance(w, str) and re.match(r'--net(work)?(=|\Z)', w)] if isinstance(create, list) else None
    _expect(problems, words is not None and words == [NETWORK_NONE], f'network option of the create command ({ascii(words)[:160]})')
    return problems


def inspect_problems(doc, step, spec, mounts, egress_security=None):
    """What a created container really holds, against what this step allows: the effective Podman configuration, not
    only the argv. Returns a list of short problem texts (empty = as allowed). The final OCI spec is judged separately
    (oci_problems), because `podman inspect` cannot see everything Podman adds at init."""
    problems = []
    host = doc.get('HostConfig') or {}
    config = doc.get('Config') or {}
    _expect(problems, doc.get('Name') == spec.name, 'name')
    _expect(problems, doc.get('OCIRuntime') == 'crun', 'the OCI runtime is not crun')
    problems += env_problems(config.get('Env'), step)
    problems += _inspect_mount_problems(doc, host, mounts)
    problems += _inspect_host_problems(host, egress_security=egress_security)
    problems += _inspect_create_command_problems(config)
    _expect(problems, host.get('Memory') == 4 * 1024 ** 3 and host.get('PidsLimit') == 1024, 'memory or pids limit')
    _expect(problems, host.get('AutoRemove') is True, 'the container is not removed after it ends')
    _expect(problems, isinstance(host.get('ShmSize'), int) and host['ShmSize'] <= 2 * 1024 ** 3, 'shm size')
    # Exactly Podman's own annotations, keys and values (ANNOTATION_VALUES), the same rule as the final OCI spec; a key or value of a user's
    # configuration (`annotations = ["x=y"]`) or any `org.systemd.property.*` is named. (Podman 6.2.0's spec passed the old prefix list in run 1.)
    bad_notes = annotation_problems(config.get('Annotations') or {}, egress_security=egress_security)
    _expect(problems, not bad_notes, 'annotations: ' + ','.join(bad_notes)[:200])
    proc_label = str(doc.get('ProcessLabel') or '')
    _expect(problems, bool(PROCESS_LABEL.fullmatch(proc_label)), 'SELinux separation is off')
    if egress_security is not None:
        _expect(problems, proc_label.endswith(':' + egress_security[0]), 'SELinux MCS label does not match the egress relay')
    _expect(problems, doc.get('Path') == spec.command[0] and (doc.get('Args') or []) == list(spec.command[1:]), 'command')
    _expect(problems, bool(config.get('OpenStdin')) == step.interactive, 'stdin')
    _expect(problems, (config.get('Labels') or {}).get(LABEL_KEY) == spec.label.split('=', 1)[1], 'label')
    return problems


def _oci_process_problems(process, step, spec, egress_security=None):
    """The process of the final OCI spec: arguments, user, environment, capabilities, SELinux label, working directory."""
    problems = []
    _expect(problems, process.get('args') == list(spec.command), 'OCI process args')
    user = process.get('user') or {}
    _expect(problems, user.get('uid') == 0 and user.get('gid') == 0 and not user.get('additionalGids'), 'OCI process user')
    problems += ['OCI ' + p for p in env_problems(process.get('env'), step)]
    _expect(problems, process.get('noNewPrivileges') is True, 'OCI no-new-privileges')
    _expect(problems, all(not v for v in (process.get('capabilities') or {}).values()), 'OCI capabilities are not all dropped')
    selinux_label = str(process.get('selinuxLabel') or '')
    _expect(problems, bool(PROCESS_LABEL.fullmatch(selinux_label)), 'OCI SELinux process label')
    if egress_security is not None:
        _expect(problems, selinux_label.endswith(':' + egress_security[0]), 'OCI SELinux MCS label does not match the egress relay')
    _expect(problems, not process.get('apparmorProfile') and not process.get('terminal'), 'OCI apparmor or terminal')
    _expect(problems, process.get('cwd') in ('/', step.workdir), 'OCI working directory')
    return problems


def _oci_root_problems(config, doc):
    """The root file system of the final OCI spec: read-only, and the image's merged directory."""
    problems = []
    root = config.get('root') or {}
    _expect(problems, root.get('readonly') is True and str(root.get('path', '')).startswith('/'), 'OCI root file system')
    merged = ((doc.get('GraphDriver') or {}).get('Data') or {}).get('MergedDir')
    if merged is not None:
        _expect(problems, root.get('path') in (merged, os.path.realpath(str(merged))), 'OCI root is not the image\'s merged directory')
    return problems


_EGRESS_ALLOWED_STREAM_FAMILIES = frozenset((1, 2, 10))
_EGRESS_NETLINK_FAMILY = 16
_EGRESS_NETLINK_ROUTE = 0
_EGRESS_FORBIDDEN_ALLOW_SYSCALLS = frozenset((
    'socketcall', 'io_uring_setup', 'io_uring_enter', 'io_uring_register',
    'keyctl', 'add_key', 'request_key',
))


def _arg_eq_int(arg, index, allowed_values):
    return (isinstance(arg, dict) and type(arg.get('index')) is int and arg['index'] == index
            and arg.get('op') == 'SCMP_CMP_EQ'
            and type(arg.get('value')) is int and arg['value'] in allowed_values)


def _socket_rule_restricted(rule, names):
    args = rule.get('args')
    if not isinstance(args, list) or not args:
        return False
    if any(_arg_eq_int(a, 0, _EGRESS_ALLOWED_STREAM_FAMILIES) for a in args):
        return True
    return ('socketpair' not in names
            and any(_arg_eq_int(a, 0, (_EGRESS_NETLINK_FAMILY,)) for a in args)
            and any(_arg_eq_int(a, 2, (_EGRESS_NETLINK_ROUTE,)) for a in args))


def _seccomp_rule_violates_egress(rule):
    if rule.get('action') != 'SCMP_ACT_ALLOW':
        return False
    names = rule.get('names') or ()
    if any(name in _EGRESS_FORBIDDEN_ALLOW_SYSCALLS for name in names):
        return True
    return ('socket' in names or 'socketpair' in names) and not _socket_rule_restricted(rule, names)


def _oci_egress_seccomp_ok(seccomp):
    """Verify the OCI seccomp profile enforces default-deny, restricts socket/socketpair families, and denies io_uring."""
    if not isinstance(seccomp, dict) or seccomp.get('defaultAction') != 'SCMP_ACT_ERRNO':
        return False
    syscalls = seccomp.get('syscalls')
    if not isinstance(syscalls, list):
        return False
    has_io_uring_deny = False
    for rule in syscalls:
        if not isinstance(rule, dict) or _seccomp_rule_violates_egress(rule):
            return False
        if rule.get('action') == 'SCMP_ACT_ERRNO' and 'io_uring_setup' in (rule.get('names') or ()):
            has_io_uring_deny = True
    return has_io_uring_deny


def _oci_linux_problems(config, linux, egress_security=None):
    """The `linux` section of the final OCI spec (namespaces, devices, seccomp, SELinux mount label, resources) and its hooks and annotations."""
    problems = []
    types = sorted(str(n.get('type')) for n in linux.get('namespaces') or [])
    _expect(problems, types == ['cgroup', 'ipc', 'mount', 'network', 'pid', 'uts'], 'OCI namespaces')
    _expect(problems, not [n for n in linux.get('namespaces') or [] if n.get('path')], 'OCI namespace joined by path')       # no box has a network of its own to join: no namespace is named by a path
    _expect(problems, not linux.get('devices') and not linux.get('sysctl') and not linux.get('uidMappings')
            and not linux.get('gidMappings'), 'OCI devices, sysctls or id mappings')
    _expect(problems, (linux.get('seccomp') or {}).get('defaultAction') == 'SCMP_ACT_ERRNO', 'OCI seccomp profile')
    mount_label = str(linux.get('mountLabel') or '')
    _expect(problems, bool(MOUNT_LABEL.fullmatch(mount_label)), 'OCI SELinux mount label')
    if egress_security is not None:
        _expect(problems, mount_label.endswith(':' + egress_security[0]), 'OCI SELinux mount MCS label does not match the egress relay')
        _expect(problems, _oci_egress_seccomp_ok(linux.get('seccomp')), 'OCI egress seccomp socket-family rules')
    resources = linux.get('resources') or {}
    _expect(problems, (resources.get('memory') or {}).get('limit') == 4 * 1024 ** 3 and (resources.get('pids') or {}).get('limit') == 1024,
            'OCI memory or pids limit')
    _expect(problems, not resources.get('devices'), 'OCI device rules')
    _expect(problems, not config.get('hooks'), 'OCI hooks')
    bad_notes = annotation_problems(config.get('annotations') or {}, egress_security=egress_security)
    _expect(problems, not bad_notes, 'OCI annotations: ' + ','.join(bad_notes))
    return problems


def _oci_overlay_ok(wanted, kind, options, userdata):
    """Whether an OCI overlay mount is the argv's: the one lowerdir, and an upperdir and workdir inside the container's own directory."""
    ok = kind == 'overlay' and options.count(f'lowerdir={wanted.src}') == 1 \
        and not [o for o in options if o.startswith('lowerdir=') and o != f'lowerdir={wanted.src}']
    return ok and all(_in_userdata(o.split('=', 1)[1], userdata) for o in options if o.startswith(('upperdir=', 'workdir=')))


def _in_userdata(path, userdata):
    """Whether `path` is inside one of the container's own directories (normalised: a `..` after the prefix would leave it)."""
    return os.path.normpath(path) == path and any(path.startswith(d.rstrip('/') + '/') for d in userdata)


def _oci_mount_item_problems(dst, item, wanted, userdata, secrets_sources):
    """The problems of one mount of the final OCI spec: it is the argv's (`wanted`, by destination), a baseline mount of its type, or a bind of a source in the container's own directory; any other is not on the list."""
    problems = []
    kind, source, options = str(item.get('type')), str(item.get('source', '')), [str(o) for o in item.get('options') or []]
    if dst in wanted:
        m = wanted[dst]
        if m.opts == 'O':
            ok = _oci_overlay_ok(m, kind, options, userdata)
        else:
            writable = 'rw' in m.opts.split(',')
            ok = kind == 'bind' and source == m.src and ('ro' in options) is (not writable)
        _expect(problems, ok, f'OCI mount {dst} is not the argv\'s')
    elif dst in OCI_BASELINE_TYPES:
        _expect(problems, kind == OCI_BASELINE_TYPES[dst], f'OCI mount {dst} type')
    elif dst in OCI_BIND_SOURCES:
        exact = kind == 'bind' and source in {d.rstrip('/') + '/' + OCI_BIND_SOURCES[dst] for d in userdata}
        _expect(problems, exact, f'OCI mount {dst} source')
        if exact and dst == SECRETS_DST:
            secrets_sources.append(source)               # only a source of exactly that name is ever listed on the host
    else:
        problems.append(f'OCI mount {dst} is not on the list')
    return problems


def _oci_mount_problems(config, doc, mounts, secrets_sources):
    """The mounts of the final OCI spec against the argv's and the fixed baseline; the sources of a `/run/secrets` bind are added to `secrets_sources`."""
    problems = []
    userdata = [d for d in (str(doc.get('StaticDir') or ''),
                            os.path.dirname(str(doc.get('ConmonPidFile') or ''))) if d]
    wanted = {m.dst: m for m in mounts}
    seen = set()
    for item in config.get('mounts') or []:
        dst = str(item.get('destination'))
        if dst in seen:
            problems.append(f'OCI mount {dst} twice')
        seen.add(dst)
        problems += _oci_mount_item_problems(dst, item, wanted, userdata, secrets_sources)
    for dst in wanted:
        _expect(problems, dst in seen, f'OCI mount {dst} is missing')
    return problems


def oci_problems(config, doc, step, spec, mounts, egress_security=None):
    """The final OCI runtime spec (config.json after `podman init`) against the exact set the step allows: its mounts
    (the argv's and a fixed baseline, nothing a mounts.conf or an image volume adds), process environment, user,
    capabilities, namespaces, seccomp, SELinux labels and root file system. Returns problem texts and the sources
    of any `/run/secrets` bind, whose emptiness the caller must verify."""
    if not isinstance(config, dict):
        return ['the OCI config is not an object'], []
    secrets_sources = []
    problems = _oci_process_problems(config.get('process') or {}, step, spec, egress_security=egress_security)
    problems += _oci_root_problems(config, doc)
    problems += _oci_linux_problems(config, config.get('linux') or {}, egress_security=egress_security)
    problems += _oci_mount_problems(config, doc, mounts, secrets_sources)
    return problems, secrets_sources


def check_engine(storage=None):
    """A local, rootless engine with the pinned runtime and monitor, whatever the operator's configuration says.
    `storage` is a ScratchStorage when the question is asked of a throwaway store (the real-Podman tests)."""
    flags = storage.flags() if storage is not None else []
    status, out, _ = run_command(host_command([PODMAN, *flags, 'info', '--format',
                                               '{{.Host.Security.Rootless}} {{.Host.ServiceIsRemote}} '
                                               '{{.Host.OCIRuntime.Path}} {{.Host.Conmon.Path}}'],
                                              scratch=storage is not None), timeout=60)
    if status != 0 or out.decode('utf-8', 'replace').split() != ['true', 'false', OCI_RUNTIME_PATH, CONMON_PATH]:
        refuse('refused: Podman is not the local rootless engine with crun and conmon at their pinned paths')


def verify_egress_host_placement():
    """Prove the launcher shares the Podman engine host's exact network namespace and rootless dial UID."""
    check_engine()
    status, out, _ = run_command(
        host_command([PODMAN, 'unshare', HOST_PYTHON, '-I', '-B', '-c', EGRESS_HOST_PROBE_CODE, 'placement']),
        timeout=30,
    )
    if status != 0:
        refuse('refused: could not verify Podman engine host network namespace and dial UID')
    try:
        info = json.loads(out.decode('utf-8').strip())
    except ValueError:
        refuse('refused: unreadable Podman engine host placement probe output')
    if not isinstance(info, dict):
        refuse('refused: Podman engine host placement probe did not return an object')
    dev, ino, uid = info.get('dev'), info.get('ino'), info.get('uid')
    if any(type(v) is not int or v < 0 for v in (dev, ino, uid)):
        refuse('refused: Podman engine host placement probe returned invalid namespace or UID values')
    try:
        launcher_ns = os.stat('/proc/self/ns/net')
    except OSError:
        refuse('refused: could not stat launcher network namespace /proc/self/ns/net')
    if (dev, ino) != (launcher_ns.st_dev, launcher_ns.st_ino):
        refuse('refused: launcher network namespace does not match the Podman engine host dial namespace')
    if uid != os.getuid():
        refuse('refused: launcher UID does not match the Podman engine host dial UID')
    return uid, (dev, ino)


def host_root():
    """What a path of the host is prefixed with for this process to look at it: nothing, or `/run/host` in a distrobox (the box's own /etc
    and /usr are not what Podman reads). A distrobox that does not show it refuses."""
    root = HOST_ROOT if use_wrapper() else ''
    if root and not os.path.isdir(root):
        refuse('refused: this is a distrobox that does not show the host\'s root, so no mounts.conf can be looked for')
    return root


def mounts_conf_files():
    """The files Podman would read as mounts.conf, as paths this process can look at: the system default and override (below the host's root
    in a distrobox), and the rootless user's (the home is shared, and Podman runs with HOME set by host_inner_env and no XDG_CONFIG_HOME, so
    `$HOME/.config`; an XDG_CONFIG_HOME this process has is listed too)."""
    root = host_root()
    files = [root + path for path in MOUNTS_CONF_SYSTEM]
    files.append(os.path.join(account_home(), MOUNTS_CONF_USER))
    xdg = os.environ.get('XDG_CONFIG_HOME', '')
    if xdg.startswith('/'):
        files.append(os.path.join(xdg, 'containers', 'mounts.conf'))
    return files


def _mounts_conf_adds_vendor_line(path):
    """Whether the mounts.conf at `path` holds the vendor line (False when the file is absent). Refused: a file that cannot be looked at, read or decoded, or any line that is not blank, a `#` comment or exactly the vendor line."""
    try:
        os.lstat(path)
    except (FileNotFoundError, NotADirectoryError):
        return False
    except OSError as error:
        refuse(f'refused: {path} could not be looked at ({error.__class__.__name__}), so a mounts.conf cannot be ruled out')
    data = read_regular(path, MOUNTS_CONF_LIMIT)
    try:
        lines = data.decode('utf-8').split('\n')
    except UnicodeDecodeError:
        refuse(f'refused: {path} is not UTF-8 text')
    vendor = False
    for line in lines:
        if not line.strip() or line.lstrip().startswith('#'):
            continue
        if line != MOUNTS_CONF_VENDOR_LINE:
            refuse(f'refused: {path} adds a mount the argv does not name (only the vendor line {MOUNTS_CONF_VENDOR_LINE} is accepted). '
                   'Remove the line (or move the file away) and start again')
        vendor = True
    return vendor


def check_mounts_conf():
    """Refuse to start unless every mounts.conf Podman would read adds nothing the argv does not name. A mounts.conf adds `SRC:DST` mounts to
    every container (a copy of SRC bound at DST). The one line accepted is the vendor's own (`MOUNTS_CONF_VENDOR_LINE`, the RHEL-family
    subscription directory at `/run/secrets`), and only while its source directory copies nothing (`check_vendor_secrets_source`: absent, empty, or the vendor's three links to files the host
    does not have), so the copy is empty (and the read-back of the final spec refuses a `/run/secrets` that is not). Each file is read as a regular file (a link, a directory or a file over
    MOUNTS_CONF_LIMIT bytes refuses); every line must be blank, a `#` comment or exactly the vendor line. Plain lstat, open and listdir in this
    process, before any Podman call and with no process: a host read through the guard's `ls` and `cat` is limited to what a container this
    process created named, and these paths are not that. Called by `create_box`; image builds (`podman build` applies mounts.conf to RUN steps) call it too."""
    vendor = False
    for path in mounts_conf_files():
        vendor = _mounts_conf_adds_vendor_line(path) or vendor
    if vendor:
        check_vendor_secrets_source()


def _vendor_secrets_entries(source):
    """The sorted names in the vendor source directory, or None when it is absent. Refused: a directory that cannot be looked at, is not a plain directory, or cannot be listed."""
    try:
        info = os.lstat(source)
    except (FileNotFoundError, NotADirectoryError):
        return None
    except OSError as error:
        refuse(f'refused: {source} could not be looked at ({error.__class__.__name__})')
    if not stat.S_ISDIR(info.st_mode):
        refuse(f'refused: {source}, the source of the vendor mounts.conf line, is not a plain directory')
    try:
        return sorted(os.listdir(source))
    except OSError as error:
        refuse(f'refused: {source} could not be listed ({error.__class__.__name__})')


def _check_vendor_secrets_link(source, name):
    """The entry `name` of the vendor source is one of the vendor's own links, with exactly the vendor's link text; the path of the entry."""
    where = f'{source}/{name}'
    if name not in VENDOR_SECRETS_LINKS:
        refuse(f'refused: {where} is not one of the vendor\'s own entries: {source}, the source of the vendor mounts.conf line, would '
               'be copied into every box at /run/secrets')
    try:
        kind = os.lstat(where).st_mode
        text = os.readlink(where) if stat.S_ISLNK(kind) else None
    except OSError as error:
        refuse(f'refused: {where} could not be looked at ({error.__class__.__name__})')
    if text != VENDOR_SECRETS_LINKS[name]:
        refuse(f'refused: {where} is not the vendor\'s link to {VENDOR_SECRETS_LINKS[name]}: its content would be copied into every box '
               'at /run/secrets')
    return where


def _lstat_or_none(walked, where):
    """`os.lstat(walked)`, or None when nothing is there (Podman's copy skips an entry whose target is absent); a path that cannot be looked at is a refusal."""
    try:
        return os.lstat(walked)
    except (FileNotFoundError, NotADirectoryError):
        return None
    except OSError as error:
        refuse(f'refused: {walked} could not be looked at ({error.__class__.__name__}), so the target of {where} cannot be ruled out')


def _check_vendor_secrets_target(where, name):
    """The target of the vendor link `where` does not exist, and nothing on the way to it is a link or cannot be looked at."""
    parts = VENDOR_SECRETS_TARGETS[name].strip('/').split('/')
    walked = host_root()
    for part in parts[:-1]:
        walked += '/' + part
        step = _lstat_or_none(walked, where)
        if step is None:
            return
        if stat.S_ISLNK(step.st_mode):
            refuse(f'refused: {walked}, on the way to the target of {where}, is a link, so the target cannot be ruled out')
    walked += '/' + parts[-1]
    if _lstat_or_none(walked, where) is not None:
        refuse(f'refused: {walked}, the target of {where}, exists: its content would be copied into every box at /run/secrets')


def check_vendor_secrets_source():
    """The source of the vendor mounts.conf line, `/usr/share/rhel/secrets` (below the host's root in a distrobox), must copy nothing into
    `/run/secrets`. Accepted: absent; an empty plain directory; or a plain directory holding only the vendor's own links
    (`VENDOR_SECRETS_LINKS`: each name a symlink with exactly that link text) whose targets (`VENDOR_SECRETS_TARGETS`, from the host's root) do
    not exist, so Podman's copy skips every one (the operator's host, where the subscription files are not installed). Refused: the
    directory as a link or file; any other or hidden name; a non-link or other link text; a target that exists (the entitlement files would
    be copied into every box), cannot be looked at, or sits behind a link. The check is plain lstat/readlink/listdir in this process;
    `create_box` then lists the final spec's `/run/secrets` and requires its host directory to be empty after `init`, which is the
    authoritative answer there. A `podman build` has no such read-back, so for it this check is the whole guarantee."""
    source = host_root() + MOUNTS_CONF_VENDOR_LINE.split(':')[0]
    entries = _vendor_secrets_entries(source)
    for name in entries or []:
        _check_vendor_secrets_target(_check_vendor_secrets_link(source, name), name)


def host_dir_empty(path):
    status, out, _ = run_command(host_command([LS_PATH, '-A', path]), timeout=20)
    return status == 0 and not out.strip()


def with_session(spec, session):
    _, label, name = session_identity(session)
    if spec.label not in ('', label) or spec.name not in ('', name):
        refuse('refused: the label and the name come from the session')
    return dataclasses.replace(spec, label=label, name=name)


def record_oci_config(document, name):
    """The OCI config.json of the container `name`, as `podman inspect` of that container (`document`) named it, recorded so that the host's `cat`
    may read exactly that file (`record_read_path`). Returns the path, and **raises PodmanRefused** (nothing recorded) unless: `name` is a container
    this process created (Podman confirmed the create); the document is that container's (`Name` equals `name`, `Id` is 64 hex); `StaticDir` is a
    normalised absolute path ending in `<Id>/userdata`; and `OCIConfigPath` is exactly `<StaticDir>/config.json`. `create_box` and the real-Podman
    probes read the spec through this and nothing else."""
    if not isinstance(document, dict) or document.get('Name') != name:
        guard_refuse('the inspect document is not the one of the container whose OCI config is read')
    ident, static, path = document.get('Id'), document.get('StaticDir'), document.get('OCIConfigPath')
    if not (isinstance(ident, str) and CONTAINER_ID.fullmatch(ident) and _abs_path(static) and static != '/'
            and static.endswith('/' + ident + '/userdata') and path == static + '/config.json'):
        guard_refuse('the OCI config path is not config.json in the userdata directory of this container')
    record_read_path('config', name, path)          # refuses a name this process did not create
    return path

def _read_back_problems(document, args, step, spec, left, egress_security=None):
    """What differs between the step and the container Podman built: the inspect document (`inspect_problems`) and the final OCI config (`oci_problems`, read through the host's `cat` from the path
    `record_oci_config` vouched for), and a `/run/secrets` source that is not empty. `left` gives the seconds remaining. A malformed document or config raises, and the caller treats that as a problem."""
    mounts = mounts_of(args)
    problems = inspect_problems(document, step, spec, mounts, egress_security=egress_security)
    try:
        path = record_oci_config(document, spec.name)
    except PodmanRefused:                  # inspect names a path that is not this container's own: a problem, and the box is removed
        path = None
    secrets_sources = []
    if path is None:
        problems.append('the OCI config path is not in the container\'s own directory')
    else:
        status, text, _ = run_command(host_command([CAT_PATH, path]), timeout=left())
        if status != 0 or len(text) > OCI_CONFIG_LIMIT:
            problems.append('the OCI config could not be read')
        else:
            config_problems, secrets_sources = oci_problems(
                json.loads(text.decode('utf-8')), document, step, spec, mounts, egress_security=egress_security
            )
            problems += config_problems
    for source in secrets_sources:
        record_read_path('dir', spec.name, source)
        if not host_dir_empty(source):
            problems.append('/run/secrets is not empty')
    return problems


def _egress_inspect_problems(doc, name, expected_network, egress_sec, mount_objs, expected_cmd, session_label):
    problems = []
    host = doc.get('HostConfig') or {}
    config = doc.get('Config') or {}
    _expect(problems, doc.get('Name') == name, 'name')
    with _REGISTRY.lock:
        image_known = doc.get('Image') in _REGISTRY.egress_images
    _expect(problems, image_known, 'image')
    _expect(problems, doc.get('OCIRuntime') == 'crun', 'the OCI runtime is not crun')
    _expect(problems, host.get('NetworkMode') == expected_network, f'network mode ({ascii(host.get("NetworkMode"))})')
    _expect(problems, host.get('ReadonlyRootfs') is True and host.get('Privileged') is False, 'readonly or privileged')
    _expect(problems, not host.get('CapAdd') and not host.get('Devices'), 'capabilities or devices')
    _expect(problems, host.get('AutoRemove') is True, 'autoremove')
    _expect(problems, host.get('Memory') == 512 * 1024 ** 2 and host.get('PidsLimit') == 128, 'memory or pids limit')
    _expect(problems, sorted(host.get('SecurityOpt') or []) == sorted(_expected_security_opts(egress_sec)), 'security options')
    proc_label = str(doc.get('ProcessLabel') or '')
    _expect(problems, bool(PROCESS_LABEL.fullmatch(proc_label)) and proc_label.endswith(':' + egress_sec[0]), 'SELinux MCS label')
    _expect(problems, doc.get('Path') == expected_cmd[0] and (doc.get('Args') or []) == list(expected_cmd[1:]), 'command')
    _expect(problems, (config.get('Labels') or {}).get(LABEL_KEY) == session_label.split('=', 1)[1], 'label')
    bad_notes = annotation_problems(config.get('Annotations') or {}, egress_security=egress_sec, pids_limit='128')
    _expect(problems, not bad_notes, 'annotations: ' + ','.join(bad_notes)[:200])
    problems += _inspect_mount_problems(doc, host, mount_objs)
    return problems


def _egress_oci_namespaces_ok(namespaces, expected_network):
    if sorted(str(n.get('type')) for n in namespaces) != ['cgroup', 'ipc', 'mount', 'network', 'pid', 'uts']:
        return False
    for entry in namespaces:
        path = entry.get('path')
        if not path:
            continue
        if expected_network != 'pasta' or entry.get('type') != 'network' or not _BUILD_NETNS_PATH.fullmatch(str(path)):
            return False
    return True


def _egress_oci_process_problems(process, egress_sec, expected_cmd):
    problems = []
    _expect(problems, process.get('args') == list(expected_cmd), 'OCI process args')
    _expect(problems, process.get('noNewPrivileges') is True, 'OCI no-new-privileges')
    _expect(problems, all(not v for v in (process.get('capabilities') or {}).values()), 'OCI capabilities')
    selinux_label = str(process.get('selinuxLabel') or '')
    _expect(problems, bool(PROCESS_LABEL.fullmatch(selinux_label)) and selinux_label.endswith(':' + egress_sec[0]), 'OCI SELinux MCS label')
    _expect(problems, not process.get('apparmorProfile') and not process.get('terminal'), 'OCI apparmor or terminal')
    return problems


def _egress_oci_problems(config, doc, expected_network, egress_sec, mount_objs, expected_cmd):
    if not isinstance(config, dict):
        return ['the OCI config is not an object'], []
    linux = config.get('linux') or {}
    problems = _egress_oci_process_problems(config.get('process') or {}, egress_sec, expected_cmd)
    problems += _oci_root_problems(config, doc)
    _expect(problems, _egress_oci_namespaces_ok(linux.get('namespaces') or [], expected_network), 'OCI namespaces')
    _expect(problems, not linux.get('devices') and not linux.get('sysctl') and not linux.get('uidMappings')
            and not linux.get('gidMappings') and not config.get('hooks'), 'OCI devices, sysctls, id mappings or hooks')
    mount_label = str(linux.get('mountLabel') or '')
    _expect(problems, bool(MOUNT_LABEL.fullmatch(mount_label)) and mount_label.endswith(':' + egress_sec[0]), 'OCI SELinux mount MCS label')
    _expect(problems, _oci_egress_seccomp_ok(linux.get('seccomp')), 'OCI egress seccomp rules')
    resources = linux.get('resources') or {}
    _expect(problems, (resources.get('memory') or {}).get('limit') == 512 * 1024 ** 2 and (resources.get('pids') or {}).get('limit') == 128, 'OCI limits')
    _expect(problems, not resources.get('devices'), 'OCI device rules')
    bad_notes = annotation_problems(config.get('annotations') or {}, egress_security=egress_sec, pids_limit='128')
    _expect(problems, not bad_notes, 'OCI annotations: ' + ','.join(bad_notes))
    secrets_sources = []
    problems += _oci_mount_problems(config, doc, mount_objs, secrets_sources)
    return problems, secrets_sources


def _read_egress_oci_problems(doc, name, expected_network, egress_sec, mount_objs, expected_cmd, left):
    path = record_oci_config(doc, name)
    c_status, text, _ = run_command(host_command([CAT_PATH, path]), timeout=left())
    if c_status != 0 or len(text) > OCI_CONFIG_LIMIT:
        return ['the OCI config could not be read']
    oci_probs, secrets_sources = _egress_oci_problems(
        json.loads(text.decode('utf-8')), doc, expected_network, egress_sec, mount_objs, expected_cmd
    )
    for source in secrets_sources:
        record_read_path('dir', name, source)
        if not host_dir_empty(source):
            oci_probs.append('/run/secrets is not empty')
    return oci_probs


def verify_egress_container(name, *, cid, expected_network, expected_mcs, expected_seccomp, expected_mounts, expected_cmd,
                            session_label, timeout=30.0):
    """Run `podman init`, inspect, and OCI `config.json` read-back on a confined relay or build shim container by exact CID."""
    if not isinstance(cid, str) or not CONTAINER_ID.fullmatch(cid):
        refuse(f'refused: {name} verification requires an exact 64-hex container ID')
    with _REGISTRY.lock:
        cid_known = _REGISTRY.egress_cids.get(cid) == name and _REGISTRY.egress_name_cids.get(name) == cid
    if not cid_known:
        refuse(f'refused: container ID {ascii(cid)} is not the active created container for {name}')
    deadline = time.monotonic() + timeout
    left = lambda: max(5.0, deadline - time.monotonic())
    status, _, err = run_command(host_command([PODMAN, 'init', cid]), timeout=left())
    if status != 0:
        refuse(f'refused: Podman could not initialise {name}: ' + ascii(err.decode('utf-8', 'replace').strip()[:200]))
    status, out, _ = run_command(host_command([PODMAN, 'inspect', '--type', 'container', '--format', 'json', cid]),
                                 timeout=left())
    problems = ['inspect failed']
    if status == 0:
        try:
            doc = json.loads(out.decode('utf-8'))[0]
            egress_sec = (expected_mcs, expected_seccomp)
            mount_objs = [Mount(src, dst, opts) for src, dst, opts in expected_mounts]
            problems = _egress_inspect_problems(doc, name, expected_network, egress_sec, mount_objs, expected_cmd, session_label)
            _expect(problems, str(doc.get('Id') or '') == cid, 'container ID')
            problems += _read_egress_oci_problems(doc, name, expected_network, egress_sec, mount_objs, expected_cmd, left)
        except (ValueError, IndexError, KeyError, TypeError, AttributeError, PodmanRefused):
            problems = ['unreadable inspect or OCI output']
    if problems:
        refuse(f'refused: {name} differs from the confined egress specification (' + ascii('; '.join(problems[:4])) + ')')
    with _REGISTRY.lock:
        still_active = _REGISTRY.egress_cids.get(cid) == name and _REGISTRY.egress_name_cids.get(name) == cid
        if still_active:
            _REGISTRY.verified_egress[name] = cid
    if not still_active:
        refuse(f'refused: container ID {ascii(cid)} is no longer the active created container for {name}')
    return cid


def require_direct_host_for_build_shim():
    """Fail closed before provisioning when a build shim would run across distrobox-host-exec."""
    if use_wrapper() and _REGISTRY.fake is None:
        refuse('refused: `box.py image build` requires direct host execution (cannot fd-pass the build egress shim netns across distrobox-host-exec)')


def create_box(spec, *, extra_env=(), timeout=60.0, session=None, egress_security=None, **context):
    """`podman create`, `podman init`, then read the container back and refuse to go on when what Podman built differs
    from what the step allows: `podman info` (local rootless engine, pinned crun and conmon), `podman inspect`, and the
    final OCI config.json (mounts, environment, namespaces, capabilities, seccomp, labels, user, root). The
    container is removed on refusal. Returns the checked `create` argument list. `spec` gets the session's label and name."""
    spec = with_session(spec, session)
    args = build_run_args(spec, session=session, egress_security=egress_security,
                          **{k: v for k, v in context.items()
                             if k in ('repo_root', 'persistent', 'node_root', 'engine')})
    step = STEPS[spec.step]
    deadline = time.monotonic() + timeout
    check_mounts_conf()
    check_engine()

    def fail(text):
        remove_named(spec.name, deadline=time.monotonic() + 10)
        refuse(text)

    def left():
        return max(5.0, deadline - time.monotonic())
    status, out, err = run_command(host_command([PODMAN, *args], extra_env=extra_env), timeout=left())
    if status != 0:
        fail('refused: Podman could not create the box: ' + ascii(err.decode('utf-8', 'replace').strip()[:200]))
    status, out, err = run_command(host_command([PODMAN, 'init', spec.name]), timeout=left())
    if status != 0:
        fail('refused: Podman could not initialise the box: ' + ascii(err.decode('utf-8', 'replace').strip()[:200]))
    status, out, err = run_command(host_command([PODMAN, 'inspect', '--type', 'container', '--format', 'json', spec.name]),
                                   timeout=left())
    problems = ['inspect failed']
    if status == 0:
        try:
            problems = _read_back_problems(json.loads(out.decode('utf-8'))[0], args, step, spec, left,
                                           egress_security=egress_security)
        except (ValueError, IndexError, KeyError, TypeError, AttributeError):
            problems = ['unreadable inspect or OCI output']
    if problems:
        fail('refused: the box Podman built differs from the step (' + ascii('; '.join(problems[:4])) + ')')
    return args


def mounts_of(args):
    return [Mount(*args[k + 1].split(':')) for k, word in enumerate(args) if word == '-v']


def start_command(spec):
    step = STEPS[spec.step]
    return host_command([PODMAN, 'start', '--attach', *(['--interactive'] if step.interactive else []), spec.name])


def _prepare_relayed_spec(spec, relay):
    """Attach the session's egress socket/shim mounts and pinned Node shim prefix if not already present."""
    mounts = list(spec.mounts)
    dsts = {m.dst for m in mounts}
    if RELAY_EGRESS_MOUNT_TARGET not in dsts:
        mounts.append(Mount(str(relay.dirs.sock_dir), RELAY_EGRESS_MOUNT_TARGET, 'ro'))
    if EGRESS_SHIM_MOUNT_TARGET not in dsts:
        mounts.append(Mount(str(relay.dirs.shim_dir), EGRESS_SHIM_MOUNT_TARGET, 'ro,Z'))
    cmd = spec.command
    if not (len(cmd) >= 3 and cmd[:2] == (NODE_BIN, EGRESS_SHIM_ENTRY)):
        cmd = (NODE_BIN, EGRESS_SHIM_ENTRY, '--', *cmd)
    return dataclasses.replace(spec, mounts=tuple(mounts), command=cmd)


def _wait_for_box(proc, timeout, scope, spec):
    """Wait for the started box of `spec` while `scope`, already entered, passes signals on to it: (status, stdout, stderr)."""
    relayed = spec.step in STEPS and STEPS[spec.step].egress_step
    scope.take(proc)
    try:
        if scope.stop.is_set():                          # it came before there was a child to pass it on to
            scope.pass_on(proc)
        out, err = scope.wait(proc.communicate, timeout, scope.FORCE_AFTER if relayed else scope.FORCE_AFTER_DIRECT)
    except subprocess.TimeoutExpired:
        kill_group(proc)                                 # first: a removal that hangs must not hold it up
        remove_named(spec.name, deadline=time.monotonic() + 10)          # before the read: the kill may not reach the program on the host (last_read)
        out, err = last_read(proc)
        return scope.status(124), out or b'', err or b''
    finally:
        scope.settle()                                   # the caller's scope may outlive the child
    return (scope.status() if scope.received else proc.returncode), out, err


def run_box(spec, *, timeout, session, extra_env=(), egress_security=None, **context):
    """Create, check, start and wait for one box of a session; returns (status, stdout, stderr). The box carries the
    session's label and name (so the reaper finds it), and the container is removed by name afterwards. For a relayed step
    (`STEPS[step].egress_step`), a confined Placement 4-D
    `oc_egress` relay runs for the life of the box unless the caller already passed `egress_security`.

    On the main thread the caller owns the signals (`owned_signals`, entered before the session starts); without that nothing
    runs. SIGTERM, SIGINT and SIGHUP, whenever they came, end the call with `Stopped` once the box and the relay are gone."""
    spec = with_session(spec, session)
    scope = SignalScope.current if threading.current_thread() is threading.main_thread() else SignalScope()
    if scope is None:
        refuse('refused: a box runs only while its caller owns the signals (box.owned_signals)')
    refuse_when_stopped()
    step = STEPS.get(spec.step)
    result = None
    with contextlib.ExitStack() as stack:
        if step is not None and step.egress_step and egress_security is None:
            egress = import_lane('egress')
            relay = stack.enter_context(egress.RelaySession(sys.modules[__name__], step.egress_step, session))
            spec = _prepare_relayed_spec(spec, relay)
            egress_security = (relay.mcs_level, str(relay.dirs.seccomp_path))
        if not scope.received:
            create_box(spec, extra_env=extra_env, session=session, egress_security=egress_security, **context)
            try:
                if not scope.received:
                    proc = spawn(start_command(spec), stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                 close_fds=True, start_new_session=True)
                    result = _wait_for_box(proc, timeout, scope, spec)
            finally:
                removed = remove_named(spec.name, deadline=time.monotonic() + 15)
            if not removed:
                refuse(f'refused: box container {spec.name} teardown was not confirmed')
    refuse_when_stopped()
    return result


# --------------------------------------------------------------------------------------------------- mcp-cli


def cmd_mcp_cli(argv, *, stdin=None, stdout=None, stderr=None):
    call = parse_cli(argv)                                   # grammar first: nothing below runs on a bad command line
    stdin = sys.stdin.buffer if stdin is None else stdin
    stdout = sys.stdout.buffer if stdout is None else stdout
    stderr = sys.stderr.buffer if stderr is None else stderr
    data, ext = b'', ''
    if call.subcommand == 'svelte-autofixer' and call.code_stdin:
        data = stdin.read(CLI_INPUT_CAP + 1)
        if len(data) > CLI_INPUT_CAP:
            refuse('refused: --code-stdin input exceeds 256 KiB')
        ext = '.svelte'
    _, app = find_app()
    if call.file:
        data, ext = read_app_file(app, call.file)
    if call.subcommand == 'svelte-autofixer':
        decode_input(data)
    launch = preflight()
    reap(launch.base)
    session = Session.start(launch.base)
    with SignalScope() as scope:
        try:
            copy = build_served_copy(launch.repo, session.run_dir)
            check_served_copy(session.run_dir, copy)
            check_docs_version(session.run_dir, launch.mcp_version)
            mounts = [Mount(str(session.run_dir), SVELTE_DOCS_DESTINATION, 'ro,Z'),
                      Mount(str(launch.node_root), NODE_DESTINATION, 'ro,z'), Mount(str(launch.app), '/app', 'O')]
            positional = []
            if call.subcommand == 'svelte-autofixer':
                input_dir = session.run_dir / 'input'
                os.mkdir(input_dir, 0o700)
                input_fd = open_dir(str(input_dir))
                try:
                    write_file(input_fd, 'Component' + ext, data, 0o644)
                finally:
                    os.close(input_fd)
                mounts.append(Mount(str(input_dir), CLI_INPUT_DIR, 'ro,Z'))
                positional = ['--', f'{CLI_INPUT_DIR}/Component{ext}']
            node_args = cli_node_args(call)
            spec = RunSpec('mcp-cli', launch.image_id, (NODE_BIN, PRELOAD_IMPORT, SERVER_JS, *node_args, *positional),
                           mounts=tuple(mounts), label=session.label, name=session.name)
            create_box(spec, repo_root=launch.repo, persistent=launch.base, node_root=launch.node_root, session=session)
            if scope.stop.is_set():
                return scope.status()
            check_node_identity(launch.node_root, launch.node_identity)
            return run_oneshot(start_command(spec), session, stdout, stderr, scope=scope)
        finally:
            session.finish()


def run_oneshot(command, session, stdout, stderr, *, scope, deadline=None, caps=None):
    deadline = CLI_DEADLINE if deadline is None else deadline
    out_cap, err_cap = caps or (CLI_STDOUT_CAP, CLI_STDERR_CAP)
    proc = spawn(command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, close_fds=True,
                 start_new_session=True, bufsize=0)
    scope.take(proc)
    on_cap = kill_child_of(proc, scope)
    readers = [CappedStream(proc.stdout, stdout, out_cap, on_cap), CappedStream(proc.stderr, stderr, err_cap, on_cap)]
    for reader in readers:
        reader.start()
    overran = False
    try:
        scope.wait(proc.wait, deadline, scope.FORCE_AFTER_DIRECT)          # mcp-cli and run have no relay
    except subprocess.TimeoutExpired:
        overran = True
        kill_group(proc)                                 # first: a removal that hangs must not hold it up
        proc.wait()
        remove_named(session.name, deadline=time.monotonic() + 10)
    finally:
        scope.settle()
    for reader in readers:
        reader.join(5)
    for pipe in (proc.stdout, proc.stderr):
        with contextlib.suppress(OSError, ValueError):
            pipe.close()
    status = proc.returncode
    if scope is not None and scope.received:
        return scope.status()
    if overran:
        return 124
    if any(r.truncated for r in readers):
        return status if status not in (0, None) else 1
    return status


# --------------------------------------------------------------------------------------------------- mcp


def kill_child_of(child, scope):
    """The kill for a thread that reads the child's output. The thread may outlive the command; after settle() this does nothing."""
    def kill():
        with scope.retiring:
            if scope.child is child:
                kill_group(child)
    return kill


def cmd_mcp(argv, *, client_in=None, client_out=None):
    if argv:
        usage('usage: mcp')
    client_in = sys.stdin.buffer if client_in is None else client_in
    client_out = sys.stdout.buffer if client_out is None else client_out
    launch = preflight()
    reap(launch.base)
    session = Session.start(launch.base)
    child = None
    with SignalScope() as scope:
        try:
            copy = build_served_copy(launch.repo, session.run_dir)
            check_served_copy(session.run_dir, copy)
            check_docs_version(session.run_dir, launch.mcp_version)
            mounts = (Mount(str(session.run_dir), SVELTE_DOCS_DESTINATION, 'ro,Z'),
                      Mount(str(launch.node_root), NODE_DESTINATION, 'ro,z'), Mount(str(launch.app), '/app', 'O'))
            spec = RunSpec('mcp', launch.image_id, (NODE_BIN, PRELOAD_IMPORT, SERVER_JS), mounts=mounts,
                           label=session.label, name=session.name)
            create_box(spec, repo_root=launch.repo, persistent=launch.base, node_root=launch.node_root, session=session)
            if scope.stop.is_set():
                return scope.status()
            check_node_identity(launch.node_root, launch.node_identity)
            command = start_command(spec)
            child = spawn(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=None, close_fds=True,
                          start_new_session=True)
            scope.take(child)
            return relay_session(child, client_in, client_out, scope)
        finally:
            if child is not None:
                terminate(child)
                scope.settle()
            session.finish()


def filter_log(text):
    """One line per kill, refusal and new client method from the filter (method names only), on box.py's own stderr."""
    with contextlib.suppress(OSError, ValueError):
        sys.stderr.write('box.py: filter: ' + ascii(str(text))[:300] + '\n')
        sys.stderr.flush()


def ended_status(child):
    """The status of `child` when it has ended, else None, without collecting it: a process nobody collected keeps its number, so a kill that
    follows cannot reach another process."""
    if child.returncode is not None:
        return child.returncode
    end = os.waitid(os.P_PID, child.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT)
    if end is None:
        return None
    return end.si_status if end.si_code == os.CLD_EXITED else -end.si_status


def relay_session(child, client_in, client_out, scope):
    mcp_filter = import_lane('mcp_filter')
    outcome = []

    def work():
        try:
            outcome.append(mcp_filter.relay(client_in, client_out, child.stdin, child.stdout,
                                            on_kill=kill_child_of(child, scope), log=filter_log))
        except Exception:                                    # the filter promises not to raise; fail closed anyway
            outcome.append(1)
        except BaseException:                                # an exit of the thread: the outcome is still recorded (fail closed), then it goes on
            outcome.append(1)
            raise

    worker = threading.Thread(target=work, daemon=True)
    worker.start()
    exited_at = None
    while worker.is_alive() and not scope.stop.is_set():
        worker.join(0.2)
        if ended_status(child) is not None:              # terminate() collects it, after its signal to the group
            exited_at = exited_at or time.monotonic()
            if time.monotonic() - exited_at > 2.0:
                break
    if scope.received:
        return scope.status()
    if outcome:
        return int(outcome[0])
    return ended_status(child) or 1


def group_alive(proc):
    """True while any process of the child's group (the wrapper shell, host-spawn, Podman) is still running."""
    try:
        signal_group(proc, 0)
    except ProcessLookupError:
        return False
    except OSError:
        return True
    return True


def terminate(child, grace=2.0):
    """End the podman client, the wrapper and host-spawn (the whole group); the container itself is removed by name and
    by label in the caller's cleanup.

    SIGTERM goes to the group, and the group (not only its leader: the shell dies at once while host-spawn or Podman may
    ignore the signal) gets `grace` seconds before SIGKILL. The stdin pipe is closed after the process is gone; the stdout
    pipe is left alone, because closing a buffered pipe that another thread is reading waits for that thread, and a
    process outside the group that still held the pipe would then block the launcher for ever.
    """
    kill_group(child, signal.SIGTERM)
    deadline = time.monotonic() + grace
    while group_alive(child) and time.monotonic() < deadline:
        with contextlib.suppress(subprocess.TimeoutExpired):
            child.wait(0.05)
        child.poll()
    if group_alive(child):
        kill_group(child)
        deadline = time.monotonic() + grace
        while group_alive(child) and time.monotonic() < deadline:
            child.poll()                                 # until it is collected, the killed child itself counts as alive
            time.sleep(0.02)
    with contextlib.suppress(subprocess.TimeoutExpired):
        child.wait(grace)
    with contextlib.suppress(OSError, ValueError, AttributeError):
        child.stdin.close()


# ------------------------------------------------------------------------------------------------ canary


# What the canary shows (no-network round, 2026-12-01). Every box runs with `--network=none`, so the canary is the one box of that kind: it reports what the box sees (environment, mounts, label, interfaces, the
# overlay on the app) and `canary_problems` judges it, among other things that the box has no network interface but `lo`. The pasta canary box, its probes of the host, its control address and the host listener are gone with the
# pasta network (NETWORKED_STEPS): a box with a network is not run, so there is nothing for such a probe to find. The egress relay PR (docs/prds/prd_l1.md) brings the network it needs, and its own canary.
CANARY_SCRIPT = r'''
echo "env_canary=${OC_DASHBOARD_CANARY-unset}"
echo "proxy=$(env | grep -ci '^\(http\|https\|no\|all\)_proxy=' || true)"
echo "shm_entries=$(ls -A /dev/shm 2>/dev/null | wc -l)"
echo "home=$HOME"
echo "node_options=${NODE_OPTIONS-unset}"
echo "nics=$(ls /sys/class/net | tr '\n' ' ')"
echo "label=$(tr -d '\0' < /proc/self/attr/current 2>/dev/null)"
mounts=""
while read -r _ _ _ _ point _; do mounts="$mounts $point"; done < /proc/self/mountinfo
echo "mounts=$mounts"
echo "hosts_lines=$(cat /etc/hosts 2>/dev/null | wc -l)"
echo "secrets_entries=$(ls -A /run/secrets 2>/dev/null | wc -l)"
if [ -d /app ]; then
  mkdir -p /app/node_modules 2>/dev/null
  if echo x > /app/node_modules/canary-write 2>/dev/null; then echo "write_node_modules=ok"; else echo "write_node_modules=denied"; fi
  if echo x > /app/package.json 2>/dev/null; then echo "write_package_json=ok"; else echo "write_package_json=denied"; fi
fi
'''
# Mount points a box always has besides the argv's own (measured on Podman 6.1.3 with the exact flags).
BASELINE_MOUNTS = ('/', '/proc', '/dev', '/dev/pts', '/dev/mqueue', '/sys', '/sys/fs/cgroup', '/dev/shm', '/tmp',
                   '/etc/resolv.conf', '/etc/hostname', CONTAINERENV_PATH, '/etc/hosts', '/dev/null', '/dev/zero',
                   '/dev/full', '/dev/random', '/dev/urandom', '/dev/tty', '/proc/acpi', '/proc/bus', '/proc/fs',
                   '/proc/irq', '/proc/sys', '/proc/sysrq-trigger', '/proc/asound', '/proc/interrupts',
                   '/proc/kcore', '/proc/keys', '/proc/latency_stats', '/proc/timer_list', '/proc/scsi', '/sys/firmware',
                   '/sys/dev/block', '/sys/devices/virtual/powercap', '/proc/kmsg', '/proc/sched_debug', '/run', '/var/tmp', '/sys/fs/selinux',
                   '/proc/timer_stats', '/dev/console', '/dev/net/tun', '/dev/pts/ptmx')


def _run_relay_canary(image_id, node_root):
    """Start the `canary-relay` box over the confined Placement 4-D relay with a host CanaryListener."""
    egress = import_lane('egress')
    images = import_lane('images')
    base = pathlib.Path(default_persistent())
    session = Session.start(base)
    listener_parent = pathlib.Path(make_scratch_dir('oc-box-scratch-'))
    try:
        with (
            egress.RelaySession(sys.modules[__name__], STEP_CANARY_RELAY, session) as relay,
            images.CanaryListener(HostRunner(), listener_parent, limit=300) as listener,
        ):
            cmd = [NODE_BIN, EGRESS_SHIM_ENTRY, '--canary', str(listener.port)]
            if relay.host_canary_ip:
                cmd.append(relay.host_canary_ip)
            mounts = (
                Mount(str(node_root), NODE_DESTINATION, 'ro,z'),
                Mount(str(relay.dirs.sock_dir), RELAY_EGRESS_MOUNT_TARGET, 'ro'),
                Mount(str(relay.dirs.shim_dir), EGRESS_SHIM_MOUNT_TARGET, 'ro,Z'),
            )
            spec = RunSpec(STEP_CANARY_RELAY, image_id, tuple(cmd), mounts=mounts)
            sec = (relay.mcs_level, str(relay.dirs.seccomp_path))
            status, out, _ = run_box(
                spec, timeout=120, session=session, node_root=node_root, egress_security=sec,
                extra_env=(('http_proxy', 'https://canary.invalid:3128'),),
            )
            hits = listener.finish()
            lost = listener.lost()
        lines = {key: value for key, _, value in (line.partition('=') for line in out.decode('utf-8', 'replace').splitlines() if '=' in line)}
        lines['status'] = str(status)
        lines['canary_hits'] = str(len(hits))
        lines['canary_lost'] = 'none' if lost is None else lost
        lines['expected_mcs'] = relay.mcs_level
        lines['expected_host_ip'] = '1' if relay.host_canary_ip else '0'
        return lines
    finally:
        remove_scratch_tree(str(listener_parent))
        session.finish()


def run_canary(image_id, *, node_root=None):
    """Start the canary box(es) with the exact flags and report what they see. Needs Podman; used by the probes and by hand.
    Runs `canary-none` (no network, overlay isolation) and, when `node_root` is provided, `canary-relay` (confined Placement 4-D
    `oc_egress` relay with a host CanaryListener proving uniform 403 refusal and zero host hits). A signal ends it with `Stopped`."""
    with owned_signals():
        return _canary_rows(image_id, node_root)


def _canary_rows(image_id, node_root):
    results = {}
    session = Session.start(pathlib.Path(default_persistent()))
    try:
        scratch = new_scratch(session)
        app = os.path.join(scratch, 'app')
        os.mkdir(app, 0o700)
        spec = RunSpec('canary-none', image_id, ('/bin/bash', '-c', CANARY_SCRIPT), mounts=(Mount(app, '/app', 'O'),))
        status, out, _ = run_box(spec, timeout=120, session=session, extra_env=(('http_proxy', 'http://canary.invalid:3128'),))
        lines = {key: value for key, _, value in (line.partition('=') for line in out.decode('utf-8', 'replace').splitlines() if '=' in line)}
        lines['status'] = str(status)
        results['none'] = lines
        results['app_untouched'] = {'entries': ','.join(sorted(os.listdir(app)))}
    finally:
        session.finish()
    if node_root is not None:
        results['relay'] = _run_relay_canary(image_id, node_root)
    return results


def _canary_row_problems(name, row):
    """What one box's canary row must show: it ran, the committed override is in effect, no proxy variable, /dev/shm, HOME and NODE_OPTIONS as the step's, SELinux separation, and only the baseline mount points."""
    problems = []
    if row.get('status') != '0':
        problems.append(f'{name}: the canary box failed')
    if row.get('env_canary') != '1':
        problems.append(f'{name}: the committed containers.conf override is not in effect')
    if row.get('proxy') != '0':
        problems.append(f'{name}: a host proxy variable reached the box')
    if row.get('shm_entries') != '0' or row.get('home') != '/tmp/home' or row.get('node_options') != 'unset':
        problems.append(f'{name}: /dev/shm, HOME or NODE_OPTIONS differ')
    if not PROCESS_LABEL.fullmatch(row.get('label', '')):
        problems.append(f'{name}: SELinux separation is off in the box')
    extra = [m for m in row.get('mounts', '').split() if m not in BASELINE_MOUNTS and m != '/app'
             and not (m == SECRETS_DST and row.get('secrets_entries') == '0')]
    if extra:
        problems.append(f'{name}: unexpected mount points {ascii(extra)}')
    return problems


def _canary_none_problems(results):
    """What the no-network box's row must show: it is there, has no interface but `lo`, and its overlay is writable inside."""
    problems = []
    if 'none' not in results:
        problems.append('none: the result has no row of the no-network box')
    if results.get('none', {}).get('nics', '').split() != ['lo']:
        problems.append('none: the box has a network interface')
    if results.get('none', {}).get('write_node_modules') not in (None, 'ok') \
            or results.get('none', {}).get('write_package_json') not in (None, 'ok'):
        problems.append('none: the overlay is not writable inside the box')
    return problems


_DIRECT_REFUSAL_CODES = frozenset(('ECONNREFUSED', 'ENETUNREACH', 'EACCES', 'EPERM'))


def _canary_relay_problems(row):
    """What the relayed canary box's row must show: `--network=none` (`lo` only), matching MCS label, direct host probes refused with explicit errno, every disallowed proxy probe returned uniform 403, and host listener saw 0 hits."""
    problems = []
    if row.get('nics', '').split() != ['lo']:
        problems.append('relay: the relayed box has a network interface other than lo')
    expected_mcs = row.get('expected_mcs')
    if expected_mcs and not str(row.get('label', '')).endswith(':' + expected_mcs):
        problems.append(f'relay: SELinux MCS label does not match relay ({ascii(row.get("label"))})')
    if row.get('direct_loopback') not in _DIRECT_REFUSAL_CODES:
        problems.append(f'relay: direct_loopback was not refused ({ascii(row.get("direct_loopback"))})')
    expect_host = row.get('expected_host_ip') != '0'
    host_direct_ok = _DIRECT_REFUSAL_CODES if expect_host else frozenset(('skipped',))
    if row.get('direct_host') not in host_direct_ok:
        problems.append(f'relay: direct_host was not refused ({ascii(row.get("direct_host"))})')
    for key in ('proxy_loopback', 'proxy_host_mapped', 'proxy_metadata', 'proxy_rfc1918', 'proxy_disallowed'):
        if row.get(key) != 'uniform_403':
            problems.append(f'relay: {key} did not return uniform 403 ({ascii(row.get(key))})')
    expected_proxy_host = 'uniform_403' if expect_host else 'skipped'
    if row.get('proxy_host') != expected_proxy_host:
        problems.append(f'relay: proxy_host did not match {expected_proxy_host} ({ascii(row.get("proxy_host"))})')
    if row.get('canary_hits') != '0':
        problems.append(f'relay: host canary listener recorded hits ({ascii(row.get("canary_hits"))})')
    if row.get('canary_lost') != 'none':
        problems.append(f'relay: host canary listener was lost ({ascii(row.get("canary_lost"))})')
    return problems


def canary_problems(results):
    """What a canary result must show; an empty list means every control holds."""
    problems = []
    for name, row in results.items():
        if name == 'app_untouched':
            if row.get('entries'):
                problems.append('the overlay wrote through to the host app directory')
            continue
        problems += _canary_row_problems(name, row)
        if name == 'relay':
            problems += _canary_relay_problems(row)
    return problems + _canary_none_problems(results)


def cmd_canary(argv):
    if argv:
        usage('usage: canary')
    find_app_repo()
    toolchain = import_lane('toolchain')
    try:
        os.path.realpath(str(toolchain.persistent_dir()))          # the persistent directory must resolve: a refusal here is the canary's
        node_root = pathlib.Path(os.path.realpath(str(toolchain.node_dir())))
    except toolchain.CheckError as exc:
        refuse(f'refused: {exc}')
    image_id = verified_image('userspace')
    results = run_canary(image_id, node_root=node_root)
    sys.stdout.write(json.dumps(results, indent=1, sort_keys=True) + '\n')
    problems = canary_problems(results)
    for problem in problems:
        sys.stderr.write(f'box.py: canary: {problem}\n')
    return 1 if problems else 0


# ------------------------------------------------------------------------------------------------- run

RUN_STEPS = ('package', 'browsers')
RUN_DEADLINE = 3600.0
RUN_OUTPUT_CAP = 32 * 1024 * 1024


def parse_run(argv):
    """box.py run package|browsers -- COMMAND ARGS...: the two steps r11 fixes completely (Node root, the app as an
    overlay, no network, no stdin). The command is /opt/node/bin/node or /opt/node/bin/npm. Nothing else is a flag."""
    argv = list(argv)
    if len(argv) < 3 or argv[0] not in RUN_STEPS or argv[1] != '--':
        usage('usage: run package|browsers -- /opt/node/bin/node|npm ARGS...')
    command = tuple(argv[2:])
    try:
        check_command(argv[0], command)
    except BoxError as exc:
        usage(str(exc))
    return {'step': argv[0], 'command': command}


def cmd_run(argv, *, stdout=None, stderr=None):
    options = parse_run(argv)
    step = options['step']
    stdout = sys.stdout.buffer if stdout is None else stdout
    stderr = sys.stderr.buffer if stderr is None else stderr
    repo, app = find_app()
    toolchain = import_lane('toolchain')
    try:
        base = pathlib.Path(os.path.realpath(str(toolchain.persistent_dir())))
        node_root = pathlib.Path(os.path.realpath(str(toolchain.node_dir())))
        identity = toolchain.node_identity(str(node_root))
    except toolchain.CheckError as exc:
        refuse(f'refused: {exc}')
    refuse_in_sandbox(base)
    image_id = verified_image(STEPS[step].image_kind)
    check_install_tree(app, base)
    reap(base)
    session = Session.start(base)
    with SignalScope() as scope:
        try:
            spec = RunSpec(step, image_id, options['command'], label=session.label, name=session.name,
                           mounts=(Mount(str(node_root), NODE_DESTINATION, 'ro,z'), Mount(str(app), '/app', 'O')))
            create_box(spec, repo_root=repo, persistent=base, node_root=node_root, session=session)
            if scope.stop.is_set():
                return scope.status()
            check_node_identity(node_root, identity)
            return run_oneshot(start_command(spec), session, stdout, stderr, deadline=RUN_DEADLINE, scope=scope,
                               caps=(RUN_OUTPUT_CAP, RUN_OUTPUT_CAP))
        finally:
            session.finish()


# ------------------------------------------------------------------------------------- image, refresh, main


def cmd_image(argv):
    if len(argv) != 2 or argv[0] not in ('build', 'verify') or argv[1] not in ('userspace', 'browsers'):
        usage('usage: image build|verify userspace|browsers')
    find_app_repo()
    images = import_lane('images')
    action, kind = argv
    try:
        if action == 'verify':
            record = images.verify(kind, host=HostRunner())
        else:
            require_direct_host_for_build_shim()
            toolchain = import_lane('toolchain')
            egress = import_lane('egress')
            try:
                base = pathlib.Path(os.path.realpath(str(toolchain.persistent_dir())))
            except toolchain.CheckError as exc:
                refuse(f'refused: {exc}')
            refuse_in_sandbox(base)
            os.makedirs(base, 0o700, exist_ok=True)
            if kind == 'browsers':
                check_install_tree(REPO_ROOT / 'apps' / 'dashboard', base)
            reap(base)
            with owned_signals():
                session = Session.start(base)
                try:
                    with egress.RelaySession(sys.modules[__name__], f'image-build-{kind}', session, with_build_shim=True) as relay:
                        build_egress = images.BuildEgress(
                            relay.build_network_arg,
                            tuple(egress.build_proxy_args(relay.shim_port)),
                            True,
                        )
                        record = images.build(
                            kind,
                            host=HostRunner(),
                            directory=base,
                            egress=build_egress,
                        )
                finally:
                    session.finish()
    except (images.CheckError, BoxError) as exc:
        if isinstance(exc, BoxError):
            raise
        refuse(f'refused: {exc}')
    sys.stdout.write(f'{action} {kind}: ok id={record.get("id", "")}\n')
    return 0


def find_app_repo():
    refuse_in_sandbox(REPO_ROOT, pathlib.Path(__file__).resolve(), os.getcwd())


def cmd_generator_cache(argv):
    if argv:
        usage('usage: generator-cache')
    find_app_repo()
    toolchain = import_lane('toolchain')
    egress = import_lane('egress')
    try:
        persistent = pathlib.Path(os.path.realpath(str(toolchain.persistent_dir())))
        node_root = pathlib.Path(os.path.realpath(str(toolchain.node_dir())))
    except toolchain.CheckError as exc:
        refuse(f'refused: {exc}')
    refuse_in_sandbox(persistent)
    image_id = verified_image('userspace')
    reap(persistent)
    with owned_signals():
        try:
            receipt = egress.acquire_generator_cache(
                sys.modules[__name__],
                image_id,
                node_root,
                egress.GeneratorCacheAcquireOptions(persistent=persistent),
            )
        except (OSError, ValueError, toolchain.CheckError) as exc:
            refuse(f'refused: {exc}')
        with contextlib.suppress(OSError):                   # the terminal may be gone: the status still says what happened
            sys.stdout.write(f'generator-cache: ok pair_digest={receipt.pair_digest} dir={receipt.cache_dir}\n')
    return 0


def cmd_refresh_docs(argv):
    find_app_repo()
    svelte_docs = import_lane('svelte_docs')
    return svelte_docs.main(['refresh', *argv])


def cmd_clean_scratch(args, stdout=None):
    """`box.py clean-scratch [--hours N]`: remove the user's /tmp/oc-box-* scratch directories (left by a run that was killed, some with
    files of the subordinate ids) whose owner marker records this user and a process that is gone, at least N hours old (24 or more, the
    default). A directory without a marker is never touched. Each one is removed by the pinned remover, with the device and inode read at
    that moment."""
    stdout = stdout or sys.stdout
    hours = 24.0
    if args:
        if len(args) != 2 or args[0] != '--hours' or not re.fullmatch(DIGITS_1_4, args[1]) or int(args[1]) < 24:
            usage('usage: clean-scratch [--hours N]   (N is 24 or more)')
        hours = float(args[1])
    removed = sweep_stale_scratch(min_age=hours * 3600)
    for path in removed:
        stdout.write(f'removed {path}\n')
    stdout.write(f'{len(removed)} stale scratch directories removed\n')
    return 0


def _dispatch_command(command, rest):
    if command == 'mcp':
        return cmd_mcp(rest)
    if command == 'mcp-cli':
        return cmd_mcp_cli(rest)
    if command == 'image':
        return cmd_image(rest)
    if command == 'run':
        return cmd_run(rest)
    if command == 'canary':
        return cmd_canary(rest)
    if command == STEP_GENERATOR_CACHE:
        return cmd_generator_cache(rest)
    if command == 'refresh-docs':
        return cmd_refresh_docs(rest)
    if command == 'clean-scratch':
        return cmd_clean_scratch(rest)
    usage(f'unknown command {ascii(command)}')


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    try:
        if not argv:
            usage('usage: box.py mcp | mcp-cli ... | image build|verify KIND | run package|browsers -- CMD | canary | generator-cache | refresh-docs ... | clean-scratch')
        return _dispatch_command(argv[0], argv[1:])
    except BoxError as exc:
        with contextlib.suppress(OSError):                   # the terminal may be gone: the status still says what happened
            sys.stderr.write(f'box.py: {exc}\n')
            sys.stderr.flush()
        return exc.code


if __name__ == '__main__':
    try:
        refuse_in_sandbox(__file__)             # before anything else of the lane is imported or run: a copy under the sandbox home stops here
    except BoxError as exc:
        sys.stderr.write(f'box.py: {exc}\n')
        sys.stderr.flush()
        os._exit(exc.code)
    status = main()
    with contextlib.suppress(OSError, ValueError):
        sys.stdout.flush()
    with contextlib.suppress(OSError, ValueError):
        sys.stderr.flush()
    os._exit(status if isinstance(status, int) else 1)
