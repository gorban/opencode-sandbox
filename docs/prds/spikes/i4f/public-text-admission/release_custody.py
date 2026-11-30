"""Scratch-only model of the shell and owner release roles on Linux."""

from contextlib import ExitStack, contextmanager, suppress
import fcntl
import hashlib
import json
import os
from pathlib import Path
import secrets
import select
import signal
import stat
import subprocess
import sys
import tempfile
import time

from release_transport import Stage, encode_frame, receive_frame


_OPEN = os.O_NOFOLLOW | os.O_CLOEXEC
_WINDOW = 5.0
_HELPER_EXIT_UNVERIFIED = "helper exit unverified"
_CHILD = """\
import fcntl
import os
import sys

control, path, mode, status = sys.argv[1:]
if path:
    lock = os.open(path, os.O_NOFOLLOW | os.O_CLOEXEC | os.O_RDWR)
    flag = fcntl.LOCK_EX if mode == "WRITE" else fcntl.LOCK_SH
    fcntl.flock(lock, flag | fcntl.LOCK_NB)
# The lock descriptor stays open through process exit.
sys.exit(int(status) if os.read(int(control), 1) == b"" else 1)
"""


class CustodyRefused(ValueError):
    """The modeled release cannot activate."""


def _require(condition, reason):
    if not condition:
        raise CustodyRefused(reason)


def _identity(info):
    return info.st_dev, info.st_ino


def _proc_identity(proc):
    fields = (proc / "stat").read_text(encoding="ascii").rpartition(") ")[2].split()
    return int(fields[1]), int(fields[19])  # PPID and starttime


def _ready(fd, timeout_ms=0):
    poller = select.poll()
    poller.register(fd, select.POLLIN)
    return bool(poller.poll(timeout_ms))


def _bound_lock(proc, fd, identity, mode):
    fd_path = proc / "fd" / str(fd)
    if _identity(fd_path.stat()) != identity:
        return False
    device, inode = identity
    with (proc / "fdinfo" / str(fd)).open(encoding="ascii") as info:
        for line in info:
            fields = line.split()
            if len(fields) < 7 or fields[0] != "lock:":
                continue
            if fields[2:6] != ["FLOCK", "ADVISORY", mode, proc.name]:
                continue
            major, minor, found = fields[6].split(":")
            if (int(major, 16), int(minor, 16), int(found)) == (
                os.major(device), os.minor(device), inode
            ):
                return True
    return False


class _Pipe:
    def __init__(self, stack):
        self.reader, self.writer = os.pipe2(os.O_CLOEXEC | os.O_NONBLOCK)
        stack.callback(self.close)

    def take_reader(self):
        fd, self.reader = self.reader, None
        return fd

    def close_writer(self):
        if self.writer is not None:
            fd, self.writer = self.writer, None
            os.close(fd)

    def send(self, payload):
        try:
            _require(os.write(self.writer, payload) == len(payload), "short frame write")
        finally:
            self.close_writer()

    def close(self):
        self.close_writer()
        if self.reader is not None:
            os.close(self.take_reader())


class _Child:
    def __init__(self, stack, path=None, mode="", status=0):
        self.control = _Pipe(stack)
        reader = self.control.take_reader()
        try:
            os.set_blocking(reader, True)
            self.process = subprocess.Popen(
                [sys.executable, "-IB", "-c", _CHILD, str(reader), str(path or ""), mode, str(status)],
                pass_fds=(reader,), close_fds=True, env={}, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
        finally:
            os.close(reader)
        self.pidfd = None
        self._exit_verified = False
        stack.callback(self.cleanup)
        self.pidfd = os.pidfd_open(self.process.pid)
        self.proc = Path("/proc") / str(self.process.pid)

    def pin_lock(self, identity, mode, deadline):
        parent, started = _proc_identity(self.proc)
        _require(parent == os.getpid() and started > 0 and self.live(), "unverified helper")
        while time.monotonic() < deadline and self.live():
            with suppress(FileNotFoundError):
                descriptors = [
                    entry.name for entry in (self.proc / "fd").iterdir()
                    if _identity(entry.stat()) == identity
                ]
                if len(descriptors) == 1 and _bound_lock(self.proc, descriptors[0], identity, mode):
                    _require(_proc_identity(self.proc) == (parent, started) and self.live(),
                             "helper changed while pinning")
                    return [self.process.pid, parent, started, int(descriptors[0]), mode]
            time.sleep(0.005)
        raise CustodyRefused("helper lock absent")

    def live(self):
        return not _ready(self.pidfd)

    def require_live_control(self):
        _require(self.control.writer is not None and self.live(), "helper control not live and owned")

    def exit_ok(self):
        return self._exit_verified and not self.live()

    def finish(self, deadline):
        self.require_live_control()
        self.control.close_writer()
        remaining = deadline - time.monotonic()
        _require(remaining > 0 and _ready(self.pidfd, int(remaining * 1000)), "helper exit timeout")
        _require(time.monotonic() < deadline, "helper exit timeout")
        flags = os.WEXITED | os.WNOHANG
        try:
            evidence = os.waitid(os.P_PIDFD, self.pidfd, flags | os.WNOWAIT)
            _require(evidence is not None and evidence.si_pid == self.process.pid, _HELPER_EXIT_UNVERIFIED)
            reaped = os.waitid(os.P_PIDFD, self.pidfd, flags)
        except ChildProcessError:
            raise CustodyRefused(_HELPER_EXIT_UNVERIFIED) from None
        _require(evidence == reaped, "helper reap unverified")
        exited = evidence.si_code == os.CLD_EXITED
        # Keep Popen's bookkeeping in sync after the explicit kernel reap.
        self.process.returncode = evidence.si_status if exited else -evidence.si_status
        _require(exited and evidence.si_status == 0, "helper exit failed")
        self._exit_verified = True

    def cleanup(self):
        try:
            self.control.close_writer()
            try:
                self.process.wait(timeout=0.5)
            except subprocess.TimeoutExpired:
                if self.pidfd is None:
                    self.process.kill()
                else:
                    with suppress(ProcessLookupError):
                        signal.pidfd_send_signal(self.pidfd, signal.SIGKILL)
                self.process.wait(timeout=_WINDOW)
        finally:
            if self.pidfd is not None:
                os.close(self.pidfd)


def _exclusive(path, identity):
    fd = os.open(path, _OPEN | os.O_RDWR)
    try:
        _require(_identity(os.fstat(fd)) == identity, "scratch lock inode changed")
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return False
        return True
    finally:
        os.close(fd)


def _publish(root, payload):
    path = root / "custody.json"
    with os.fdopen(os.open(path, _OPEN | os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as stream:
        stream.write(payload)
        stream.flush()
        os.fsync(stream.fileno())
        identity = _identity(os.fstat(stream.fileno()))
    directory = os.open(root, _OPEN | os.O_DIRECTORY)
    try:
        os.fsync(directory)
    finally:
        os.close(directory)
    return path, identity


class ScratchRelease:
    """The test owns fault injection. This model can only increment a local counter."""

    def __init__(self, stack, root, *, helper_status=0, separate_parent=False):
        self.root = root
        self.generation = secrets.token_hex(16).encode("ascii")
        self.owner_pidfd = os.pidfd_open(os.getpid())
        stack.callback(os.close, self.owner_pidfd)
        self.parent = _Child(stack) if separate_parent else None
        self.created = _Pipe(stack)
        self.released = _Pipe(stack)
        self.ordinary = _Pipe(stack)
        self.exit_order = []
        self.activations = 0
        self._accepted_created = False
        self._release_attempted = False

        locks = {}
        self.helpers = {}
        self.paths = {}
        self.identities = {}
        deadline = time.monotonic() + _WINDOW
        for role, mode in (("worktree", "WRITE"), ("lifecycle", "READ")):
            path = root / (role + ".lock")
            with os.fdopen(os.open(path, _OPEN | os.O_RDWR | os.O_CREAT | os.O_EXCL, 0o600), "rb") as stream:
                identity = _identity(os.fstat(stream.fileno()))
            child = _Child(stack, path, mode, helper_status if role == "worktree" else 0)
            locks[role] = [identity, child.pin_lock(identity, mode, deadline)]
            self.paths[role] = path
            self.identities[role] = identity
            self.helpers[role] = child

        self.owner_guard = os.open(self.paths["lifecycle"], _OPEN | os.O_RDWR)
        stack.callback(self.close_owner_guard)
        fcntl.flock(self.owner_guard, fcntl.LOCK_SH | fcntl.LOCK_NB)
        proc = Path("/proc") / str(os.getpid())
        _require(_bound_lock(proc, self.owner_guard, self.identities["lifecycle"], "READ"),
                 "owner lock absent")
        payload = {
            "case": root.name,
            "generation": self.generation.decode("ascii"),
            "locks": locks,
            "owner": [os.getpid(), *_proc_identity(proc)],
        }
        self.payload = (json.dumps(payload, sort_keys=True, separators=(",", ":")) + "\n").encode("ascii")
        self.receipt, self.receipt_inode = _publish(root, self.payload)
        readback = self._verify_receipt()
        self.digest = hashlib.sha256(readback).hexdigest().encode("ascii")
        self.deadline = time.monotonic() + _WINDOW

    def _verify_receipt(self):
        fd = os.open(self.receipt, _OPEN | os.O_RDONLY | os.O_NONBLOCK)
        with os.fdopen(fd, "rb") as stream:
            info = os.fstat(fd)
            _require(stat.S_ISREG(info.st_mode) and _identity(info) == self.receipt_inode
                     and info.st_uid == os.geteuid() and stat.S_IMODE(info.st_mode) == 0o600
                     and info.st_nlink == 1, "custody identity changed")
            readback = stream.read(len(self.payload) + 1)
            _require(readback == self.payload and _identity(self.receipt.lstat()) == self.receipt_inode,
                     "custody changed")
            return readback

    def _owner_current(self):
        return not _ready(self.owner_pidfd) and (self.parent is None or self.parent.live())

    def _current(self):
        return self._owner_current() and not _ready(self.ordinary.reader)

    def frame(self, stage):
        return encode_frame(stage, self.generation, self.digest)

    def accept_created(self):
        receive_frame(self.created.take_reader(), Stage.CREATED, self.generation, self.digest,
                      deadline=self.deadline, checkpoint=self._owner_current)
        self._verify_receipt()
        self._accepted_created = True

    def shell_release(self):
        _require(self._accepted_created, "CREATED absent")
        self.helpers["lifecycle"].require_live_control()
        self.finish_helper("worktree")
        self.finish_helper("lifecycle")
        self.released.send(self.frame(Stage.RELEASED))

    def finish_helper(self, role):
        self.helpers[role].finish(self.deadline)
        self.exit_order.append(role)

    def close_owner_guard(self):
        if self.owner_guard is not None:
            fd, self.owner_guard = self.owner_guard, None
            os.close(fd)

    def probe(self, role):
        return _exclusive(self.paths[role], self.identities[role])

    def accept_release(self):
        _require(not self._release_attempted, "release already decided")
        self._release_attempted = True
        _require(self._accepted_created, "CREATED absent")
        _require(self.owner_guard is None, "owner still holds lifecycle")
        receive_frame(self.released.take_reader(), Stage.RELEASED, self.generation, self.digest,
                      deadline=self.deadline, checkpoint=self._current)
        _require(all(helper.exit_ok() for helper in self.helpers.values()), _HELPER_EXIT_UNVERIFIED)
        _require(self.exit_order == ["worktree", "lifecycle"], "helper exit order changed")
        _require(all(self.probe(role) for role in self.paths), "scratch lock still held")
        self._verify_receipt()
        _require(time.monotonic() < self.deadline and self._current(), "activation no longer current")
        self.activations += 1


@contextmanager
def scratch_release(**options):
    with ExitStack() as stack:
        root = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix="i4f-release-")))
        yield ScratchRelease(stack, root, **options)
