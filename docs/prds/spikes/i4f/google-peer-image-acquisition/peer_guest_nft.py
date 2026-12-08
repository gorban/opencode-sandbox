"""Execute the fixed nft operations inside the owned acquisition guest.

The dedicated root supervisor separately pins trusted procfs, the exact raw
nft ABI and inherited libraries, the package mount and absence of other root
writers, and the process model for this nft binary. It stays the sole reaper.
The outer watchdog bounds kernel launch and retains ambiguity or pending
custody for quarantine. The firewall adapter owns table-name/handle evidence.
"""

from contextlib import ExitStack, contextmanager
from dataclasses import dataclass
import fcntl
import hashlib
import os
import re
import selectors
import signal
import stat
import subprocess
import sys
import threading
import time

from peer_acquisition_exec import AcquisitionExecError, CommandCustody
from peer_acquisition_firewall import render_firewall
from peer_acquisition_plan import AcquisitionPlan, _SHA256
from peer_guest_firewall import (
    _FAMILY, _LIST, _LIST_POLICY, _LIST_TABLES, _MAX_HANDLE, _MAX_READBACK,
    NetNamespace, NftResult, _install_batch,
)
from peer_guest_supervisor import _close_even_on_stop, _defer_stop_signals
from peer_image_archive import _file_fingerprint
from peer_origin_proxy import ValidatedOrigins


_PATHS = ("/usr/bin/nft", "/usr/sbin/nft")
_SELF_NETNS = "/proc/thread-self/ns/net"
_DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
_BIN_FLAGS = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
_MAX_BINARY = 32 * 1024 * 1024
_CHUNK = 64 * 1024
_LIST_RULESET = (*_LIST, "ruleset")
_INSTALL = ("--file", "-")
_DELETE = ("delete", "table", _FAMILY, "handle")
_HANDLE = re.compile(r"[1-9][0-9]{0,19}")
_STOP_SIGNALS = {signal.SIGINT, signal.SIGTERM}


class GuestNftError(RuntimeError):
    """The exact guest nft execution boundary did not settle."""


@dataclass(frozen=True, slots=True)
class NftBinary:
    """The independently pinned canonical executable on this Fedora guest."""

    path: str
    dev: int
    ino: int
    sha256: str

    def __post_init__(self):
        if (type(self.path) is not str or self.path not in _PATHS
                or type(self.dev) is not int or self.dev < 0 or type(self.ino) is not int or self.ino <= 0
                or type(self.sha256) is not str or _SHA256.fullmatch(self.sha256) is None):
            raise GuestNftError("Missing exact pinned guest nft binary")


def _valid_deadline(deadline):
    return type(deadline) in (int, float) and 0 < deadline <= sys.float_info.max


def _remaining(deadline, stop_requested=None):
    if not _valid_deadline(deadline) or (left := deadline - time.monotonic()) <= 0:
        raise GuestNftError("Guest nft deadline expired or invalid")
    if stop_requested is not None and stop_requested() is not False:
        raise GuestNftError("Guest nft stop requested")
    return left


def _close_fd(fd):
    with _defer_stop_signals():
        os.close(fd)


def _open_owned(stack, path, flags, **kwargs):
    with _defer_stop_signals():
        fd = os.open(path, flags, **kwargs)
        stack.enter_context(_close_even_on_stop(lambda: _close_fd(fd)))
    return fd


def _require_root_ancestor(fd):
    info = os.fstat(fd)
    if (not stat.S_ISDIR(info.st_mode) or info.st_uid != 0
            or info.st_mode & 0o022 or info.st_nlink == 0):
        raise GuestNftError("Guest nft ancestor was mutable by an untrusted account")


def _hash_binary(fd, size, deadline):
    digest = hashlib.sha256()
    offset = 0
    while offset < size:
        _remaining(deadline)
        chunk = os.pread(fd, min(_CHUNK, size - offset), offset)
        if not chunk:
            raise GuestNftError("Guest nft executable ended while hashing")
        digest.update(chunk)
        offset += len(chunk)
    return digest.hexdigest()


def _verify_binary(pin, deadline):
    _remaining(deadline)
    root = pin.path.split("/")[1:]
    with ExitStack() as closes:
        parent = _open_owned(closes, "/", _DIR_FLAGS)
        _require_root_ancestor(parent)
        for component in root[:-1]:
            parent = _open_owned(closes, component, _DIR_FLAGS, dir_fd=parent)
            _require_root_ancestor(parent)
        basename = root[-1]
        fd = _open_owned(closes, basename, _BIN_FLAGS, dir_fd=parent)
        before = os.fstat(fd)
        if (not stat.S_ISREG(before.st_mode) or before.st_uid != 0 or before.st_nlink == 0
                or not (before.st_mode & 0o100) or before.st_mode & 0o7022
                or (before.st_dev, before.st_ino) != (pin.dev, pin.ino)
                or not 0 < before.st_size <= _MAX_BINARY):
            raise GuestNftError("Guest nft executable identity or mode changed")
        if (_hash_binary(fd, before.st_size, deadline) != pin.sha256
                or _file_fingerprint(before) != _file_fingerprint(os.fstat(fd))
                or _file_fingerprint(before)
                != _file_fingerprint(os.stat(basename, dir_fd=parent, follow_symlinks=False))):
            raise GuestNftError("Guest nft executable bytes or pathname changed")
    _remaining(deadline)


def _verify_namespace(fd, expected, deadline):
    _remaining(deadline)
    held = os.fstat(fd)
    actual = os.stat(_SELF_NETNS)
    for info in (held, actual):
        if not stat.S_ISREG(info.st_mode) or (info.st_dev, info.st_ino) != (expected.dev, expected.ino):
            raise GuestNftError("Guest nft network namespace did not match")
    _remaining(deadline)


def _batch_for_plan(plan):
    if type(plan) is not AcquisitionPlan or type(plan.origins) is not ValidatedOrigins:
        raise GuestNftError("Expected the exact acquisition firewall plan")
    addresses = tuple({address for group in plan.origins.values() for address in group})
    rendered = render_firewall(acquisition_uid=plan.acquisition_uid, proxy_uid=plan.proxy_uid,
                               proxy_address=plan.proxy_address, proxy_port=plan.proxy_port,
                               origin_addresses=addresses)
    if rendered != plan.firewall:
        raise GuestNftError("Guest nft policy did not match its fixed renderer")
    return _install_batch(rendered)


def _output_limit(args, stdin, batch, *, cleanup):
    if type(args) is not tuple or any(type(part) is not str for part in args):
        raise GuestNftError("Unexpected guest nft command")
    if not cleanup and args == _INSTALL and type(stdin) is bytes and stdin == batch:
        return 0
    if stdin is None:
        if args in (_LIST_TABLES, _LIST_POLICY, _LIST_RULESET):
            return _MAX_READBACK
        if (cleanup and len(args) == 5 and args[:-1] == _DELETE and _HANDLE.fullmatch(args[-1])
                and int(args[-1]) <= _MAX_HANDLE):
            return 0
    raise GuestNftError("Unexpected guest nft command or input")


@contextmanager
def _batch_input(payload, deadline):
    if payload is None:
        yield subprocess.DEVNULL
        return
    fd = None
    with _close_even_on_stop(lambda: _close_fd(fd) if fd is not None else None):
        with _defer_stop_signals():
            _remaining(deadline)
            fd = os.memfd_create("oc-peer-nft", os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING)
            if os.write(fd, payload) != len(payload) or os.lseek(fd, 0, os.SEEK_SET) != 0:
                raise GuestNftError("Could not bind the exact guest nft input batch")
            seals = fcntl.F_SEAL_WRITE | fcntl.F_SEAL_SHRINK | fcntl.F_SEAL_GROW | fcntl.F_SEAL_SEAL
            fcntl.fcntl(fd, fcntl.F_ADD_SEALS, seals)
            if fcntl.fcntl(fd, fcntl.F_GET_SEALS) & seals != seals:
                raise GuestNftError("Could not confirm immutable guest nft stdin")
        yield fd


def _capture(process, limit, deadline, stop_requested):
    stdout = bytearray()
    with selectors.PollSelector() as ready:
        for stream, kind in ((process.stdout, "stdout"), (process.stderr, "stderr")):
            os.set_blocking(stream.fileno(), False)
            ready.register(stream, selectors.EVENT_READ, kind)
        while ready.get_map():
            events = ready.select(min(_remaining(deadline, stop_requested), 0.05))
            _remaining(deadline, stop_requested)
            for key, _ in events:
                _remaining(deadline, stop_requested)
                count = 1 if key.data == "stderr" else min(_CHUNK, limit - len(stdout) + 1)
                try:
                    if key.data == "stderr":
                        if os.read(key.fd, count):
                            raise GuestNftError("Guest nft emitted diagnostics")
                        ready.unregister(key.fileobj)
                        continue
                    block = os.read(key.fd, count)
                except BlockingIOError:
                    continue
                if block:
                    stdout.extend(block)
                    if len(stdout) > limit:
                        raise GuestNftError("Guest nft stdout exceeded its cap")
                else:
                    ready.unregister(key.fileobj)
    _remaining(deadline, stop_requested)
    return bytes(stdout)


def _await_clean_exit(custody, deadline, stop_requested):
    while True:
        left = _remaining(deadline, stop_requested)
        result = custody._observe_exit()
        _remaining(deadline, stop_requested)
        if result is not None:
            if type(result.si_pid) is not int or result.si_pid != custody._process.pid:
                custody._lost = True
                raise GuestNftError("Unexpected owned nft child identity")
            if (type(result.si_code) is not int or result.si_code != os.CLD_EXITED
                    or type(result.si_status) is not int or result.si_status != 0):
                raise GuestNftError("Guest nft child did not exit successfully")
            return
        time.sleep(min(left, 0.01))


def _retire_child(custody):
    with _defer_stop_signals():
        custody.retire()


class GuestNft:
    """Bound private run callback for GuestFirewall and preboot inspection.

    Active calls use the nonraising supervisor stop latch. At the distinct
    cleanup deadline, readback and the adapter's previously proven delete
    may proceed despite a latched stop. The outer authority supplies cleanup
    only after owned socket retirement. A stop after launch does not establish
    whether nft performed its requested action.
    """

    def __init__(self, binary: NftBinary, plan: AcquisitionPlan, netns_fd: int, namespace: NetNamespace,
                 *, deadline: float, cleanup_deadline: float, stop_requested):
        if (type(binary) is not NftBinary or type(namespace) is not NetNamespace
                or type(netns_fd) is not int or netns_fd < 3 or not callable(stop_requested)
                or not _valid_deadline(deadline) or not _valid_deadline(cleanup_deadline)
                or deadline >= cleanup_deadline):
            raise GuestNftError("Expected exact guest nft binary, namespace and deadline authority")
        self._binary = binary
        self._batch = _batch_for_plan(plan)
        self._netns_fd = netns_fd
        self._namespace = namespace
        self._deadline = deadline
        self._cleanup_deadline = cleanup_deadline
        self._stop_requested = stop_requested
        self._custody = CommandCustody()

    @property
    def pending(self) -> bool:
        return self._custody.pending

    def _verify(self, deadline):
        _verify_binary(self._binary, deadline)
        _verify_namespace(self._netns_fd, self._namespace, deadline)

    def _execute(self, args, stdin, limit, deadline, stop_requested):
        custody = self._custody
        custody._group_signalled = False
        custody._lost = False
        with _close_even_on_stop(lambda: _retire_child(custody)):
            with _batch_input(stdin, deadline) as source, _defer_stop_signals():
                _remaining(deadline, stop_requested)
                if stop_requested is not None and signal.sigpending().intersection(_STOP_SIGNALS):
                    raise GuestNftError("Guest nft stop pending before launch")
                custody._process = subprocess.Popen(
                    (self._binary.path, *args), cwd="/", env={"PATH": "/usr/bin", "LC_ALL": "C"},
                    stdin=source, stdout=subprocess.PIPE, stderr=subprocess.PIPE, close_fds=True,
                    start_new_session=True, bufsize=0, umask=0o077,
                )
            process = custody._process
            stdout = _capture(process, limit, deadline, stop_requested)
            _await_clean_exit(custody, deadline, stop_requested)
        if custody.pending or process.returncode != 0:
            raise GuestNftError("Guest nft exact reap or pipe closure did not settle")
        return stdout

    def run(self, args, stdin, deadline) -> NftResult:
        """Return only clean, bounded evidence after exact child retirement."""
        if not _valid_deadline(deadline) or deadline not in (self._deadline, self._cleanup_deadline):
            raise GuestNftError("Unexpected guest nft deadline")
        cleanup = deadline == self._cleanup_deadline
        stop_requested = None if cleanup else self._stop_requested
        limit = _output_limit(args, stdin, self._batch, cleanup=cleanup)
        if (self.pending or os.getresuid() != (0, 0, 0) or threading.active_count() != 1
                or threading.get_native_id() != os.getpid()
                or signal.getsignal(signal.SIGCHLD) != signal.SIG_DFL):
            raise GuestNftError("Expected an idle sole-parent root nft supervisor")
        try:
            _remaining(deadline, stop_requested)
            self._verify(deadline)
            with _close_even_on_stop(lambda: self._verify(deadline)):
                output = self._execute(args, stdin, limit, deadline, stop_requested)
        except (OSError, AcquisitionExecError):
            raise GuestNftError("Guest nft execution could not be confirmed") from None
        _remaining(deadline, stop_requested)
        return NftResult(self._namespace, 0, output, b"")

    __call__ = run
