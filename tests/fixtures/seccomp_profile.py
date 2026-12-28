"""Fixtures several suites share: a stored seccomp profile, and the guard around the workstation's real accounts.

The account commands find their state through the passwd database, so a scratch `HOME` protects nothing.
A suite that uses the provider packages sets `setUpModule = guard_real_accounts`. From then on a test fails
when it touches the real account state, the real Claude program or the network. Tests that need the default
roots use `account_home`, and tests of the launcher use `launcher_checkout`.

What the guard sees: this process, its forks, and the Python children that `subprocess` starts from a list of
words in one of these forms: `-c` and the code as the next word, a file, a program file with a `#!` line, or
standard input, each also behind `env -i NAME=value`. They run the guard first, with the arguments and names
they would have without it. Python in any other form is refused where its name shows in the words. A child
whose exact command line matters is named with `guard_real_accounts(exact=(CODE,))` and starts without the guard.

What it cannot see: a Python script that only a `PATH=` behind `env` finds, and Python under a name like `pypy3`;
a launcher of oc-sandbox behind `env`, `timeout` or `bash -c`; other programs (a shell, bwrap, a systemd unit) and
what they start, also when that is Python; what `os.system`, `os.exec` and `os.posix_spawn` start, beyond the name
of the program; native calls such as ctypes; and memory or descriptors that were opened before.

Two weaker barriers stand there, and they protect accounts only. Such a program can use the network, and it
finds the real home when it asks the passwd database.
- When `subprocess` starts it, a real `HOME` is replaced by an empty one, and any other `HOME` stays. Before the
  first folder in `PATH` that has an installed Claude program stands one with a `claude` that records the start
  and refuses, unless a namespace hides it. The three `os` calls keep the environment. The guard's folder goes
  away when the suite ends, so a program that is still running then can find the installed one.
- The suite fails when entries of the product's state folder are new, gone, or have another kind, permissions,
  size or time afterwards. Another owner, or new content of the same size with the old time put back, stays
  unnoticed. Of the OpenAI sign-in folder only the folder itself is compared, so a file that is overwritten in
  place there stays unnoticed too. The Claude folders are not compared. A mere read is never seen.
"""

import atexit
from contextlib import contextmanager, suppress
import functools
import hashlib
import importlib.machinery
import ipaddress
import itertools
import json
import os
from pathlib import Path
import posixpath
import pwd
import re
import shlex
import shutil
import stat
import subprocess
import sys
import tempfile
import threading
import traceback

BODY = b'{"defaultAction":"SCMP_ACT_ERRNO","syscalls":[]}'
DIGEST = hashlib.sha256(BODY).hexdigest()
HARDENING = f"seccomp-{DIGEST[:32]}-core0"
_directory = None


def profile_path() -> Path:
    """The stored profile, written once per test process and removed at exit."""
    global _directory
    if _directory is None:
        _directory = Path(tempfile.mkdtemp(prefix="oc-seccomp-fixture-"))
        atexit.register(shutil.rmtree, _directory, ignore_errors=True)
    path = _directory / f"seccomp-{DIGEST[:32]}.json"
    if not path.is_file() or path.read_bytes() != BODY:
        path.unlink(missing_ok=True)
        # The mode is set on the descriptor: some suites patch os.chmod while building a spec.
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC, 0o600)
        with os.fdopen(fd, "wb") as output:
            os.fchmod(output.fileno(), 0o644)
            output.write(BODY)
    return path


def hardening_spec() -> dict:
    return {"seccomp": str(profile_path()), "seccomp_digest": DIGEST, "hardening": HARDENING}


STATE = "real account state"
PROGRAM = "real Claude program"
NETWORK = "network"
COMMAND = "real account command"
RUNNER = "default Claude runner"
UNWATCHED = "child the guard cannot follow"
CHANGED = "changed account state"

_CHECKOUT = Path(__file__).resolve().parents[2]
_SOURCE = str(Path(__file__).resolve())
_LAUNCHER = str(_CHECKOUT / "oc-sandbox")
_SESSION_HELPER = str(_CHECKOUT / "oc-openai-session.py")
# The launcher looks for provider state in the passwd home as well, unless one of these options comes along.
_ACCOUNT_LOOKUP = "account_home = pwd.getpwuid(os.geteuid()).pw_dir"
_NO_LOOKUP = frozenset((
    "--provider", "--mini", "--no-mini", "--remote", "--build-images", "--rebuild", "--migrate-postgres",
    "-d", "-h", "-k", "-l", "-x",
))
_SESSION_MODES = ("--admission", "--remote-session")
_ACCOUNT_ENTRIES = frozenset(
    str(_CHECKOUT / name) for name in ("oc_claude/cli_entry.py", "oc_google/cli_entry.py", "oc-openai.py")
)
_ACCOUNT_COMMANDS = ("claude", "google", "openai")
_HOME_ROOTS = (
    (".local/state/oc-sandbox", STATE),
    (".config/oc-sandbox/openai", STATE),
    (".local/bin/claude", PROGRAM),
    (".local/share/claude", PROGRAM),
    (".claude/local", PROGRAM),
    # The first match names the kind, so the program inside the folder comes before the folder.
    (".claude", STATE),
    (".claude.json", STATE),
    ("opencode-sandbox/.claude", STATE),
    ("opencode-sandbox/.claude.json", STATE),
)
_SYSTEM_PROGRAMS = ("/usr/bin/claude", "/usr/local/bin/claude")
# Where a shell that gets no PATH looks for programs.
_DEFAULT_PATH = "/usr/local/bin:/usr/bin:/bin"
# It writes into a pipe: that works with a full disk and with a read-only view of the folder too.
_REFUSING_PROGRAM = """\
#!/bin/sh
echo started >> {started}
echo 'A test may not start the installed Claude program.' >&2
exit 1
"""
# The state whose names, kinds, permissions, sizes and times are compared. The sign-in folder itself is never opened.
_COMPARED = ((".local/state/oc-sandbox", True), (".config/oc-sandbox/openai", False))
# Audit events with the position of each path and of the directory descriptor that a relative path starts from.
_PATH_EVENTS = {
    "open": ((0, None),),
    "os.chdir": ((0, None),),
    "os.chmod": ((0, 2),),
    "os.chown": ((0, 3),),
    "os.link": ((0, 2), (1, 3)),
    "os.listdir": ((0, None),),
    "os.mkdir": ((0, 2),),
    "os.remove": ((0, 1),),
    "os.rename": ((0, 2), (1, 3)),
    "os.rmdir": ((0, 1),),
    "os.scandir": ((0, None),),
    "os.symlink": ((1, 2),),
    "os.truncate": ((0, None),),
    "os.utime": ((0, 3),),
}
# These work on a link itself. Every other call works on what the link names.
_LINK_EVENTS = ("os.link", "os.mkdir", "os.remove", "os.rename", "os.rmdir", "os.symlink")
_START_EVENTS = {"subprocess.Popen": 3, "os.exec": 2, "os.posix_spawn": 2}
_PEER_EVENTS = ("socket.connect", "socket.sendto", "socket.sendmsg")
_LOOKUP_EVENTS = ("socket.getaddrinfo", "socket.gethostbyname", "socket.gethostbyaddr")
# These calls report nothing, or not the descriptor, to an audit hook.
_WATCHED_CALLS = ("open", "stat", "lstat", "access", "readlink")
_OPTIONS = re.compile(r"-[BEIOPSbdiqsuvx]+\Z")
_CODE_OPTION = re.compile(r"-[BEIOPSbdiqsuvx]*c\Z")
_PYTHON = re.compile(r"(?:^|[\s/])python[0-9.]*(?=\s|\Z)")
_MAX_CODE = 100_000
_UNRECORDED = 119
_ADAPTER = "oc_claude.t2c_session_adapter"
_CHILD_START = """\
import sys as _sys
_keep, _sys.dont_write_bytecode = _sys.dont_write_bytecode, True
try:
    import importlib.util as _util
    _spec = _util.spec_from_file_location("_account_guard", {source!r})
    _guard = _sys.modules["_account_guard"] = _util.module_from_spec(_spec)
    _spec.loader.exec_module(_guard)
    _guard._guard_child({homes!r}, {scratch!r}, {report!r}, {exact!r})
finally:
    _sys.dont_write_bytecode = _keep
"""
# What `python FILE` and `python -` do, for a start that became `python -c`.
_CHILD_PROGRAM = """\
import os, sys
sys.argv[:] = sys.argv[1:]
main = sys.modules["__main__"].__dict__
if sys.argv[0] in ("", "-"):
    name, code = "<stdin>", sys.stdin.buffer.read()
else:
    name = main["__file__"] = os.path.abspath(sys.argv[0])
    with open(name, "rb") as stream:
        code = stream.read()
    if not sys.flags.safe_path:
        sys.path[0] = os.path.dirname(os.path.realpath(name))
exec(compile(code, name, "exec", dont_inherit=True), main)
"""

_real_open, _real_readlink, _real_write = os.open, os.readlink, os.write
_LINK_CALLS = (os.lstat, os.readlink)
_numbers = itertools.count()
_active = []
_undo = []
_exact = set()
# A guarded child can load this file again as a module. Neither guard judges the work of the other.
_thread = getattr(sys.modules.get("_account_guard"), "_thread", None) or threading.local()
_hooked = False


class RealAccountAccess(AssertionError):
    """A test reached something that belongs to the person at this workstation."""


def _account_home():
    with suppress(KeyError):
        return pwd.getpwuid(os.getuid()).pw_dir
    return None


_ACCOUNT_HOME = _account_home()


def _spellings(home):
    """Every absolute name of a home: /home can be a link to /var/home."""
    names = {posixpath.normpath(home), os.path.realpath(home)}
    for name in tuple(names):
        if name.startswith("/var/home/"):
            names.add(name.removeprefix("/var"))
        elif name.startswith("/home/"):
            names.add("/var" + name)
    return sorted(names)


def _absolute(path, dir_fd=None):
    """The absolute name of what a call names, or None for a descriptor or a name that cannot be resolved."""
    if isinstance(path, int):
        return None
    try:
        text = os.fsdecode(path)
        if not text.startswith("/"):
            start = dir_fd if isinstance(dir_fd, int) and dir_fd >= 0 else None
            text = _real_readlink("/proc/self/cwd" if start is None else f"/proc/self/fd/{start}") + "/" + text
    except (OSError, TypeError):
        return None
    return "/" + text.lstrip("/")


def _names(path, follow):
    """The name as it is written, then each name the kernel passes on the way, with the links on it followed.

    The caller stops at the first protected name, so nothing below a protected folder is looked at. Linux
    follows 40 links in one name and fails at the next one, so what comes after that is never reached.
    """
    yield posixpath.normpath(path)
    where, links = "", 0
    rest = path.split("/")[::-1]
    while rest and links <= 40:
        part = rest.pop()
        if part in ("", "."):
            continue
        if part == "..":
            where = where.rpartition("/")[0]
            continue
        where = f"{where}/{part}"
        yield where
        if rest or follow:
            try:
                target = _real_readlink(where)
            except OSError:
                continue
            links += 1
            where = "" if target.startswith("/") else where.rpartition("/")[0]
            rest.extend(target.split("/")[::-1])


def _account_state(home):
    """Names, kinds, permissions, sizes and times of the compared state. No content is read."""
    found = {}

    def add(path, entries):
        try:
            info = os.lstat(path)
            found[path] = (info.st_mode, info.st_size, info.st_mtime_ns)
            below = sorted(os.listdir(path)) if entries and stat.S_ISDIR(info.st_mode) else ()
        except OSError as error:
            found.setdefault(path, error.errno)
            return
        for name in below:
            add(posixpath.join(path, name), entries)

    with _quiet():
        for relative, entries in _COMPARED if home else ():
            add(posixpath.join(home, relative), entries)
    return found


class AccountGuard:
    """Refuses and records each access. `home` can be a scratch stand-in; a child gets its `scratch` and `report`."""

    def __init__(self, home, scratch=None, report=None):
        self.home = home
        names = _spellings(home) if home else ()
        roots = {}
        for path, kind in ((f"{name}/{relative}", kind) for name in names for relative, kind in _HOME_ROOTS):
            folder, _, last = path.rpartition("/")
            with _quiet():
                roots |= {path: kind, f"{os.path.realpath(folder)}/{last}": kind}
        self.roots = tuple(roots.items())
        with _quiet():
            # A tool can keep programs below ~/.claude and name that folder in PATH: see `may_ask`.
            self.searched = {
                name for folder in os.environ.get("PATH", "").split(os.pathsep)
                if any(folder.startswith(f"{home}/.claude/") for home in names)
                for name in (folder, os.path.realpath(folder))
            }
            self.installed = {
                *_SYSTEM_PROGRAMS, *map(os.path.realpath, _SYSTEM_PROGRAMS),
                *(root for root, kind in self.roots if kind is PROGRAM),
            }
        self.owner = os.getpid() if report is None else None
        self.scratch, self.report = scratch, report
        self.started = None
        self.found = []
        self.read = {}

    def start(self):
        if self.scratch is None:
            self.scratch = tempfile.mkdtemp(prefix="oc-account-guard-")
            for name in ("home", "reports", "programs"):
                os.mkdir(os.path.join(self.scratch, name), 0o700)
            self.report = self.new_report()
            program, started = Path(self.scratch, "programs", "claude"), os.path.join(self.scratch, "started")
            program.write_text(_REFUSING_PROGRAM.format(started=shlex.quote(started)), encoding="utf-8")
            program.chmod(0o700)
            # A shell passes over a program that it may not run, and goes on to the next one.
            if shutil.which(program.name, path=str(program.parent)) is None:
                shutil.rmtree(self.scratch, ignore_errors=True)
                raise RealAccountAccess(f"no program can run in {self.scratch}: choose another TMPDIR")
            os.mkfifo(started, 0o600)
            # Open for writing as well, so that the pipe keeps a line when no program has it open.
            self.started = _real_open(started, os.O_RDWR | os.O_NONBLOCK | os.O_CLOEXEC)
        if not _active:
            _install()
        _guard_runner()
        _active.append(self)

    def stop(self):
        """End the guard and return what no test has reported yet."""
        _active.remove(self)
        if not _active:
            _uninstall()
        found = self.take()
        if self.started is not None:
            os.close(self.started)
            self.started = None
        shutil.rmtree(self.scratch, ignore_errors=True)
        return found

    def may_ask(self, path, name):
        """Whether `name` is an entry of a PATH folder, or a folder above it, while a program is searched there."""
        folder, last = posixpath.split(path)
        return folder in self.searched and any(f"{one}/{last}/".startswith(name + "/") for one in self.searched)

    def has_installed(self, program):
        """Whether a program is the installed Claude Code, or a link to it."""
        with _quiet():
            names = (posixpath.normpath(program), os.path.realpath(program))
        return any(name == root or name.startswith(root + "/") for root in self.installed for name in names)

    def new_report(self):
        """The file of one child. The process that started this one knows of it before the child runs."""
        path = os.path.join(self.scratch, "reports", f"{os.getpid()}-{next(_numbers)}")
        os.close(_real_open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC, 0o600))
        if os.getpid() == self.owner:
            self.read[path] = 0
        else:
            self.record({"child": path})
        return path

    def refuse(self, kind, detail):
        text = f"{kind}: {detail}\n" + "".join(traceback.format_stack(limit=14)[:-3])
        if os.getpid() == self.owner:
            self.found.append(text)
        else:
            self.record(text)
        raise RealAccountAccess(f"{kind}: {detail}")

    def record(self, entry):
        """Write a child's record. A child that cannot must not go on: its code may hide the refusal."""
        line = json.dumps(entry).encode("ascii") + b"\n"
        try:
            fd = _real_open(self.report, os.O_WRONLY | os.O_APPEND | os.O_CLOEXEC)
            try:
                if _real_write(fd, line) != len(line):
                    raise OSError("short write")
            finally:
                os.close(fd)
        except OSError:
            with suppress(OSError):
                os.unlink(self.report)
            os._exit(_UNRECORDED)

    def take(self):
        """The new records. The files stay, so a record that arrives meanwhile is found the next time."""
        found, self.found = self.found, []
        if self.started is not None:
            with suppress(BlockingIOError):
                starts = os.read(self.started, 1 << 16).count(b"\n")
                found += [f"{PROGRAM}: claude, found in PATH by a program the guard cannot follow"] * starts
        waiting = sorted(self.read)
        for path in waiting:
            try:
                # A child that may not write its file could not record anything, so that is a failure as well.
                with open(path, "r+b") as stream:
                    stream.seek(self.read[path])
                    lines = stream.read().rpartition(b"\n")[:2]
                entries = [json.loads(line) for line in lines[0].splitlines()]
                self.read[path] += sum(map(len, lines))
            except (OSError, ValueError) as error:
                del self.read[path]
                entries = [f"{UNWATCHED}: its record is missing or unreadable ({type(error).__name__})"]
            for entry in entries:
                if isinstance(entry, str):
                    found.append(entry)
                elif entry["child"] not in self.read:
                    self.read[entry["child"]] = 0
                    waiting.append(entry["child"])
        return found

    def check(self):
        found = self.take()
        if found:
            raise RealAccountAccess("this test must use injected roots, runners and terminals\n" + "\n".join(found))


@contextmanager
def _quiet():
    """Mark this thread as doing the guard's own work, which the guard does not judge."""
    before, _thread.busy = getattr(_thread, "busy", False), True
    try:
        yield
    finally:
        _thread.busy = before


def _check_path(path, dir_fd=None, follow=True, search=False):
    if not _active or getattr(_thread, "busy", False):
        return
    with _quiet():
        where = _absolute(path, dir_fd)
        if where is None:
            return
        for name in _names(where, follow):
            for guard in reversed(_active):
                for root, kind in guard.roots:
                    if (name == root or name.startswith(root + "/")) and not (
                        search and kind is STATE and guard.may_ask(where, name)
                    ):
                        guard.refuse(kind, name)


def _refuse_program(name):
    """Refuse a program that is the installed Claude Code, or a link to it."""
    path = _absolute(name)
    for guard in reversed(_active if path else ()):
        if guard.has_installed(path):
            guard.refuse(PROGRAM, path)
    return path and os.path.realpath(path)


def _names_account(options):
    """Whether launcher options ask for Claude or Google, whose accounts the launcher finds through passwd."""
    values = [word.removeprefix("--provider=") for word in options if word.startswith("--provider=")]
    values += [value for word, value in zip(options, options[1:]) if word == "--provider"]
    return any(value.partition("/")[0] in ("claude", "google") for value in values)


def _looks_up_account(argv):
    """Whether this starts a launcher, from any folder, that would look into the passwd home of the workstation."""
    index = 0
    if posixpath.basename(argv[0]) in ("bash", "sh"):
        index = next((at for at, word in enumerate(argv) if at and "/" in word), 0)
        if not index or "-c" in argv[:index]:
            return False
    options = [word.partition("=")[0] for word in argv[index + 1:]]
    if posixpath.basename(argv[index]) != "oc-sandbox" or not _NO_LOOKUP.isdisjoint(options):
        return False
    if options and not options[0].startswith("-"):
        return False
    with suppress(OSError):
        return _ACCOUNT_LOOKUP in Path(argv[index]).read_text(encoding="utf-8", errors="replace")
    return False


def _check_start(program, argv, env):
    """Refuse the installed Claude program and the account commands of this checkout, however they are wrapped."""
    words = [os.fsdecode(word) for word in (program, *argv) if isinstance(word, (str, bytes, os.PathLike))]
    if words and words[0] == "claude":
        found = shutil.which("claude", path=(env if isinstance(env, dict) else os.environ).get("PATH"))
        if found is not None:
            real = _refuse_program(found)
            if not Path(real).is_relative_to(os.path.realpath(tempfile.gettempdir())):
                _active[-1].refuse(PROGRAM, found)
    if len(words) > 1 and _looks_up_account(words[1:]):
        _active[-1].refuse(COMMAND, f"{words[1:]}: use a copy with launcher_uses_only_home")
    for index, word in enumerate(words):
        if "/" not in word or len(word) > 4096:
            continue
        real = _refuse_program(word)
        following = words[index + 1] if index + 1 < len(words) else ""
        if (
            real in _ACCOUNT_ENTRIES
            or (real == _LAUNCHER and (following in _ACCOUNT_COMMANDS or _names_account(words[index + 1:])))
            or (real == _SESSION_HELPER and following in _SESSION_MODES)
        ):
            _active[-1].refuse(COMMAND, " ".join(words[index:index + 3]))


def _is_local(host):
    if host is None:
        return True
    name = os.fsdecode(host).partition("%")[0].lower()
    if name in ("", "localhost"):
        return True
    try:
        address = ipaddress.ip_address(name)
    except ValueError:
        return False
    return address.is_loopback or address.is_unspecified


def _is_address(host):
    try:
        ipaddress.ip_address(os.fsdecode(host).partition("%")[0])
    except (TypeError, ValueError):
        return False
    return True


def _check_network(event, args):
    if event in _PEER_EVENTS:
        # A UNIX address is a string, and a netlink or VSOCK address starts with a number.
        peer = args[1]
        if isinstance(peer, tuple) and peer and isinstance(peer[0], (str, bytes)) and not _is_local(peer[0]):
            _active[-1].refuse(NETWORK, f"{event} {peer!r}")
    elif not _is_local(args[0]) and not (event == "socket.getaddrinfo" and _is_address(args[0])):
        _active[-1].refuse(NETWORK, f"{event} {args[0]!r}")


def _audit(event, args):
    if not _active or getattr(_thread, "busy", False):
        return
    places = _PATH_EVENTS.get(event)
    if places is not None:
        for path, dir_fd in places:
            _check_path(args[path], None if dir_fd is None else args[dir_fd], event not in _LINK_EVENTS)
    elif event in _START_EVENTS:
        with _quiet():
            _check_start(args[0], args[1], args[_START_EVENTS[event]])
    elif event in _PEER_EVENTS or event in _LOOKUP_EVENTS:
        with _quiet():
            _check_network(event, args)


def _watched(real):
    @functools.wraps(real)
    def call(path, *args, dir_fd=None, **kwargs):
        _check_path(path, dir_fd, kwargs.get("follow_symlinks", real not in _LINK_CALLS), real.__name__ in ("stat", "access"))
        if dir_fd is not None:
            kwargs["dir_fd"] = dir_fd
        return real(path, *args, **kwargs)
    return call


def _python_start(argv, folder, env):
    """What a start runs, with the words that a `#!` line adds: (words, kind, index of the program).

    The kind is None for another program, and "refused" for Python in a form the guard does not go along with.
    """
    at, odd = 0, False
    for _ in range(5):
        if _PYTHON.search(argv[at]):
            break
        if posixpath.basename(argv[at]) == "env":
            at = next((i for i in range(at + 1, len(argv)) if argv[i] != "-i" and "=" not in argv[i]), None)
            if at is None or argv[at].startswith("-"):
                return argv, "refused" if at and any(map(_PYTHON.search, argv[at:])) else None, 0
            continue
        with _quiet():
            search = os.pathsep.join(os.get_exec_path(env))
            program = shutil.which(posixpath.join(folder, argv[at]) if "/" in argv[at] else argv[at], path=search)
            line = b""
            with suppress(OSError, TypeError), open(program, "rb") as stream:
                line = stream.readline(256)
        if not line.startswith(b"#!") or not line[2:].strip():
            return argv, None, 0
        odd = odd or "/" not in argv[at]
        argv = [*argv[:at], *os.fsdecode(line[2:].strip()).split(None, 1), *argv[at:]]
    else:
        return argv, "refused", 0
    at += 1
    while at < len(argv) and argv[at].startswith("-") and argv[at] != "-":
        if _CODE_OPTION.match(argv[at]):
            return argv, "refused" if odd or at + 1 == len(argv) else "code", at + 1
        if not _OPTIONS.match(argv[at]) and argv[at] not in ("-W", "-X"):
            return argv, "refused", at
        at += 1 if _OPTIONS.match(argv[at]) else 2
    if at >= len(argv) or argv[at] == "-":
        return argv, "refused" if odd else "input", at
    return argv, "refused" if odd or not os.path.isfile(posixpath.join(folder, argv[at])) else "file", at


def _guarded_argv(words, folder, env, plain):
    """The same start with the guard ahead of the program, or None for another program than Python."""
    argv, kind, index = _python_start(words, folder, env)
    if kind is None or (kind == "code" and argv[index] in _exact):
        return None
    if not plain or kind == "refused" or (kind == "code" and len(argv[index]) > _MAX_CODE):
        _active[-1].refuse(UNWATCHED, "start Python from a list, with a file or with -c and shorter code as the next word")
    try:
        report = _active[-1].new_report()
    except OSError as error:
        _active[-1].refuse(UNWATCHED, f"no place for its records ({type(error).__name__})")
    start = _CHILD_START.format(
        source=_SOURCE, homes=[guard.home for guard in _active], scratch=_active[-1].scratch, report=report,
        exact=sorted(_exact),
    )
    if kind == "code":
        argv[index] = f"exec({start!r}, {{}})\nexec(compile({argv[index]!r}, '<string>', 'exec'))"
    else:
        program = f"exec({start!r}, {{}})\nexec({_CHILD_PROGRAM!r}, {{}})"
        argv[index:index + 1] = ["-c", program, argv[index] if index < len(argv) else ""]
    return argv


def _unwatched_env(env, folder):
    """The environment for a child the guard cannot follow: an empty HOME, and a refusing `claude` in PATH.

    No folder is taken out, because the system's programs can stand beside an installed Claude. An empty entry
    means the folder the child starts in. Without an installed Claude, PATH stays as it is, also when it is missing.
    """
    result = dict(os.environ if env is None else env)
    if any(result.get("HOME") in _spellings(guard.home) for guard in _active if guard.home):
        result["HOME"] = os.path.join(_active[-1].scratch, "home")
    path = result.get("PATH", _DEFAULT_PATH).split(os.pathsep)
    for at, entry in enumerate(path):
        program = posixpath.join(folder, entry, "claude")
        with _quiet():
            installed = os.path.lexists(program) and any(guard.has_installed(program) for guard in _active)
        if installed:
            result["PATH"] = os.pathsep.join([*path[:at], os.path.join(_active[-1].scratch, "programs"), *path[at:]])
            break
    return result


def _guarded_popen(real):
    @functools.wraps(real)
    def start(self, args, *rest, **kwargs):
        if not _active or getattr(_thread, "busy", False):
            return real(self, args, *rest, **kwargs)
        one = isinstance(args, (str, bytes, os.PathLike))
        args = args if one else list(args)
        words = [os.fsdecode(word) for word in ([args] if one else args)]
        program = kwargs.get("executable") or (rest[1] if len(rest) > 1 else None)
        plain = not (one or rest or program or kwargs.get("shell"))
        words[:1] = [os.fsdecode(program or words[0])]
        env, folder = kwargs.get("env"), os.fsdecode(kwargs.get("cwd") or ".")
        if "/" in words[0]:
            _check_path(posixpath.join(folder, words[0]))
        guarded = _guarded_argv(words, folder, env, plain)
        if guarded is not None:
            return real(self, guarded, **kwargs)
        if len(rest) < 10:
            with _quiet():
                _check_start(words[0], words, env)
            kwargs["env"] = _unwatched_env(env, folder)
        return real(self, args, *rest, **kwargs)
    return start


def _guarded_runner(module, real):
    """The runner that starts a real unit: tests may call it, but an adapter may not fall back to it."""
    @functools.wraps(real)
    def run(*args, **kwargs):
        if sys._getframe(1).f_globals is vars(module):
            _active[-1].refuse(RUNNER, "an adapter or broker without an injected runner_factory")
        return real(*args, **kwargs)
    return run


class _AdapterImport:
    """Guards the default runner of the adapter module as soon as something imports the module."""

    @staticmethod
    def find_spec(name, path=None, target=None):
        if name != _ADAPTER:
            return None
        spec = importlib.machinery.PathFinder.find_spec(name, path, target)
        if spec is not None and spec.loader is not None:
            load = spec.loader.exec_module

            def exec_module(module):
                load(module)
                if _active:
                    _guard_runner()

            spec.loader.exec_module = exec_module
        return spec


def _swap(owner, name, value):
    _undo.append((owner, name, getattr(owner, name)))
    setattr(owner, name, value)


def _install():
    global _hooked
    if not _hooked:
        # An audit hook cannot be removed. It does nothing while no guard is active.
        sys.addaudithook(_audit)
        _hooked = True
    for name in _WATCHED_CALLS:
        real = getattr(os, name)
        watched = _watched(real)
        for supported in (os.supports_dir_fd, os.supports_fd, os.supports_follow_symlinks, os.supports_effective_ids):
            if real in supported:
                supported.add(watched)
        _swap(os, name, watched)
    _swap(subprocess.Popen, "__init__", _guarded_popen(subprocess.Popen.__init__))
    sys.meta_path.insert(0, _AdapterImport)


def _guard_runner():
    adapter = sys.modules.get(_ADAPTER)
    if adapter is not None and all(entry[:2] != (adapter, "_default_namespace_runner") for entry in _undo):
        _swap(adapter, "_default_namespace_runner", _guarded_runner(adapter, adapter._default_namespace_runner))


def _uninstall():
    with suppress(ValueError):
        sys.meta_path.remove(_AdapterImport)
    while _undo:
        owner, name, value = _undo.pop()
        for supported in (os.supports_dir_fd, os.supports_fd, os.supports_follow_symlinks, os.supports_effective_ids):
            supported.discard(getattr(owner, name))
        setattr(owner, name, value)


def _guard_child(homes, scratch, report, exact):
    _exact.update(exact)
    for home in homes:
        AccountGuard(home, scratch, report).start()


def guard_real_accounts(exact=()):
    """Guard every test of the calling module; use it as `setUpModule`. Children with `exact` code start unchanged."""
    import unittest

    # In a child that is guarded already, the process that started it compares.
    compared = _ACCOUNT_HOME if "_account_guard" not in sys.modules else None
    before = _account_state(compared)
    guard = AccountGuard(_ACCOUNT_HOME)
    guard.start()
    _exact.update(exact)
    real_run = unittest.TestCase.run

    @functools.wraps(real_run)
    def run(case, result=None):
        # The first cleanup runs last, so it also sees what the other cleanups and tearDown did.
        case.addCleanup(guard.check)
        return real_run(case, result)

    unittest.TestCase.run = run

    def finish():
        unittest.TestCase.run = real_run
        _exact.difference_update(exact)
        found = guard.stop()
        if found:
            raise RealAccountAccess("outside a test\n" + "\n".join(found))
        after = _account_state(compared)
        changes = sorted(path for path in before.keys() | after.keys() if before.get(path) != after.get(path))
        if changes:
            raise RealAccountAccess(
                f"{CHANGED}: something changed it while this suite ran. That was a program the suite started, "
                "or another program of this account, such as an open oc-sandbox session.\n" + "\n".join(changes)
            )

    unittest.addModuleCleanup(finish)


@contextmanager
def account_home(home):
    """Let this process find a scratch home in the passwd database, where the account state is looked up."""
    real = pwd.getpwuid

    def lookup(uid):
        if uid != os.getuid():
            return real(uid)
        return pwd.struct_passwd(("account", "x", uid, os.getgid(), "", str(home), "/bin/sh"))

    pwd.getpwuid = lookup
    try:
        yield Path(home)
    finally:
        pwd.getpwuid = real


_HELPER_STUB = """\
import json
import sys

print(json.dumps([{name!r}, *sys.argv[1:]]))
"""
_HELPERS = ("oc_claude/cli_entry.py", "oc_google/cli_entry.py", "oc-openai.py", "oc-openai-session.py")


def launcher_uses_only_home(launcher):
    """Make a copied launcher look for provider state in its HOME alone, not in the passwd home too."""
    text = launcher.read_text(encoding="utf-8")
    if text.count(_ACCOUNT_LOOKUP) != 1:
        raise AssertionError("the launcher finds the account home in another way now")
    launcher.chmod(launcher.stat().st_mode | 0o200)  # a copy keeps the mode of its source, which may be read-only
    launcher.write_text(text.replace(_ACCOUNT_LOOKUP, "account_home = sys.argv[1]"), encoding="utf-8")


def launcher_checkout(base) -> Path:
    """A scratch checkout with the real launcher, whose account and session helpers only print their arguments."""
    checkout = Path(base) / "launcher-checkout"
    checkout.mkdir(mode=0o700)
    shutil.copytree(_CHECKOUT / "oc_claude", checkout / "oc_claude", ignore=shutil.ignore_patterns("__pycache__"))
    (checkout / "oc_claude").chmod(0o700)  # a copy keeps the modes of its source, which may be read-only
    for name in _HELPERS:
        helper = checkout / name
        helper.parent.mkdir(mode=0o700, exist_ok=True)
        helper.unlink(missing_ok=True)
        helper.write_text(_HELPER_STUB.format(name=name), encoding="ascii")
        helper.chmod(0o600)
    launcher = checkout / "oc-sandbox"
    shutil.copyfile(_CHECKOUT / launcher.name, launcher)
    launcher.chmod(0o700)
    launcher_uses_only_home(launcher)
    return launcher
