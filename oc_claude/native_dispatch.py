"""One use of a synthetic Claude native holder authorization."""

from contextlib import contextmanager
import ctypes
import fcntl
import hashlib
import json
import os
import re
import select
import signal
import stat
import time

from .native_text import HolderRefused, require


_DIRECTORY = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
_ID = re.compile(r"[0-9a-f]{32}")
_STOP_SIGNALS = frozenset({signal.SIGINT, signal.SIGTERM})
_LIBC = ctypes.CDLL(None, use_errno=True)
_WRITE = _LIBC.write
_WRITE.argtypes = (ctypes.c_int, ctypes.c_char_p, ctypes.c_size_t)
_WRITE.restype = ctypes.c_ssize_t


def identity(info):
    return info.st_dev, info.st_ino


def live(pidfd):
    with select.epoll() as poller:
        poller.register(pidfd, select.EPOLLIN)
        return not poller.poll(0)


def pidfd_pid(fd):
    with open(f"/proc/self/fdinfo/{fd}", encoding="ascii") as stream:
        pids = [line.removeprefix("Pid:\t").strip() for line in stream if line.startswith("Pid:\t")]
    require(len(pids) == 1)
    return int(pids[0])


def pipe_identity(fd, mode):
    info = os.fstat(fd)
    flags = fcntl.fcntl(fd, fcntl.F_GETFL)
    require(stat.S_ISFIFO(info.st_mode) and flags & os.O_ACCMODE == mode)
    return identity(info)


def nonrestarting_write(fd, payload, authorized):
    require(fcntl.fcntl(fd, fcntl.F_GETFL) & os.O_NONBLOCK)
    require(0 < len(payload) <= min(os.fpathconf(fd, "PC_PIPE_BUF"), 4096))
    # The single-threaded owner masks stop only around the final sample and
    # one atomic nonblocking syscall. A signal after the sample can coincide
    # with that syscall. Restoring the mask delivers it before later work.
    previous = signal.pthread_sigmask(signal.SIG_BLOCK, _STOP_SIGNALS)
    try:
        require(not previous & _STOP_SIGNALS and authorized())
        require(not signal.sigpending() & _STOP_SIGNALS)
        # os.write may retry EINTR. The direct libc call is made once.
        require(_WRITE(fd, payload, len(payload)) == len(payload))
    finally:
        signal.pthread_sigmask(signal.SIG_SETMASK, previous)


def private(info, kind, mode):
    return kind(info.st_mode) and info.st_uid == os.geteuid() and stat.S_IMODE(info.st_mode) == mode


class OfflineAuthorization:
    """An already-authorized fixture can register exactly one local owner."""

    def __init__(self, registry, grant_id, binding, deadline):
        require(type(grant_id) is str and _ID.fullmatch(grant_id))
        require(type(binding) is bytes and 0 < len(binding) <= 1024 and deadline > time.monotonic())
        self.registry = registry
        self.grant_id = grant_id
        self.binding = binding
        self.deadline = deadline
        self.root = None
        self.directory = None
        self.lock = None
        self.owner = None
        self.spent = False
        self.claim = None
        self.holder = None
        self.written = False
        self.stopped = False

    def __enter__(self):
        try:
            self.root = os.open(self.registry, _DIRECTORY)
            require(private(os.fstat(self.root), stat.S_ISDIR, 0o700))
            # The canonical directory itself is the durable pre-admission hold.
            # A restarted owner cannot open an existing authorization for use.
            os.mkdir(self.grant_id, 0o700, dir_fd=self.root)
            self.directory = os.open(self.grant_id, _DIRECTORY, dir_fd=self.root)
            require(private(os.fstat(self.directory), stat.S_ISDIR, 0o700))
            self.lock = os.open("fence", os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_RDWR,
                                0o600, dir_fd=self.directory)
            self.owner = os.getpid()
            self._publish("binding", self.binding)
            os.fsync(self.root)
        except (OSError, HolderRefused):
            self.__exit__()
            raise HolderRefused() from None
        return self

    def __exit__(self, *_error):
        for name in ("lock", "directory", "root"):
            descriptor = getattr(self, name)
            if descriptor is not None:
                os.close(descriptor)
                setattr(self, name, None)

    def _verify_names(self):
        require(self.owner == os.getpid())
        require(identity(os.stat(self.registry, follow_symlinks=False)) == identity(os.fstat(self.root)))
        require(identity(os.stat(self.grant_id, dir_fd=self.root, follow_symlinks=False))
                == identity(os.fstat(self.directory)))
        require(identity(os.stat("fence", dir_fd=self.directory, follow_symlinks=False))
                == identity(os.fstat(self.lock)))

    @contextmanager
    def _fence(self):
        try:
            self._verify_names()
            fcntl.flock(self.lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            try:
                self._verify_names()
                yield
            finally:
                fcntl.flock(self.lock, fcntl.LOCK_UN)
        except OSError:
            raise HolderRefused() from None

    def _publish(self, name, data):
        fd = os.open(name, os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_WRONLY,
                     0o600, dir_fd=self.directory)
        with os.fdopen(fd, "wb") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
            expected = identity(os.fstat(stream.fileno()))
        os.fsync(self.directory)
        self._readback(name, data, expected)

    def _readback(self, name, data, expected=None):
        fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=self.directory)
        with os.fdopen(fd, "rb") as stream:
            info = os.fstat(stream.fileno())
            require(private(info, stat.S_ISREG, 0o600) and info.st_nlink == 1)
            require(expected is None or identity(info) == expected)
            require(stream.read(len(data) + 1) == data)

    def cancel(self):
        # Signal handling can latch this before waiting for the authority fence.
        require(self.owner == os.getpid())
        self.stopped = True

    def _check(self, owner_fd, holder_fd, stdin_fd, stdin_identity, check_binding, stopped):
        self._verify_names()
        self._readback("binding", self.binding)
        require(pidfd_pid(owner_fd) == self.owner and pidfd_pid(holder_fd) > 0)
        require(live(owner_fd) and live(holder_fd))
        require(pipe_identity(stdin_fd, os.O_WRONLY) == stdin_identity)
        require(check_binding() is True)
        require(self._still_authorized(stopped))

    def _still_authorized(self, stopped):
        return time.monotonic() < self.deadline and not self.stopped and not stopped()

    def send(self, payload, *, owner_fd, holder_fd, stdin_fd, stdin_identity, check_binding, stopped):
        with self._fence():
            require(not self.spent)
            self._check(owner_fd, holder_fd, stdin_fd, stdin_identity, check_binding, stopped)
            self.spent = True
            self.holder = identity(os.fstat(holder_fd))
            self.claim = json.dumps({
                "authorization": self.grant_id,
                "binding_sha256": hashlib.sha256(self.binding).hexdigest(),
                "owner": identity(os.fstat(owner_fd)),
                "holder": self.holder,
                "pipe": stdin_identity,
                "request_sha256": hashlib.sha256(payload).hexdigest(),
                "request_size": len(payload),
            }, sort_keys=True, separators=(",", ":")).encode("ascii")
            self._publish("possibly-sent", self.claim)
            self._check(owner_fd, holder_fd, stdin_fd, stdin_identity, check_binding, stopped)
            require(identity(os.fstat(holder_fd)) == self.holder)
            nonrestarting_write(stdin_fd, payload, lambda: self._still_authorized(stopped))
            self.written = True

    def settle(self, usage, *, holder_fd, retirement_verified, stopped):
        with self._fence():
            require(self.written and self.claim is not None)
            require(identity(os.fstat(holder_fd)) == self.holder and pidfd_pid(holder_fd) <= 0 and not live(holder_fd))
            require(self._still_authorized(stopped))
            require(retirement_verified() is True)
            self._readback("possibly-sent", self.claim)
            body = json.dumps({
                "source": "synthetic",
                "claim_sha256": hashlib.sha256(self.claim).hexdigest(),
                "reply_sha256": hashlib.sha256(b"ok").hexdigest(),
                "usage": usage,
            }, sort_keys=True, separators=(",", ":")).encode("ascii")
            require(self._still_authorized(stopped))
            self._publish("settled", body)
            # The durable record survives cancellation. Only the post-readback
            # authority sample can make this call successful.
            require(self._still_authorized(stopped))
