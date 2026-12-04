"""Own the exact held child and check each release from outside its namespaces."""

from contextlib import ExitStack
import ctypes
import os
from pathlib import Path
import select
import signal
import stat
import time

from fixture_case import FixtureRefused
from fixture_peer import poll_now, remaining, require_restricted_status, status_fields
from fixture_protocol import encode_release, make_case, require_case_budget
from fixture_scope import ScopePins, _mounts, _namespaces, _require_network_empty


_DIR = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
_BASE_MOUNTS = {
    "/",
    "/proc",
    "/tmp",  # NOSONAR(S5443) — a mountinfo label for the child's private 0700 tmpfs.
    "/work",
    "/dev/null",
}


class RetirementUnverified(FixtureRefused):
    """Preserve the exact disposable outer scope for independent inspection."""


def _bounded(proc, name, limit=65536):
    descriptor = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=proc)
    try:
        raw = bytearray()
        while len(raw) <= limit:
            piece = os.read(descriptor, min(8192, limit + 1 - len(raw)))
            if not piece:
                return raw.decode("ascii")
            raw.extend(piece)
        raise FixtureRefused()
    finally:
        os.close(descriptor)


def _identity(info):
    return info.st_dev, info.st_ino


def _require_held(proc, pid, pidfd):
    if poll_now(pidfd):
        raise FixtureRefused()
    pins = _bounded(None, f"/proc/self/fdinfo/{pidfd}", 4096)
    status = _bounded(proc, "status", 8192)
    proof = status_fields(pins)
    fields = status_fields(status)
    if proof.get("Pid", "").split() != [str(pid)] or proof.get("NSpid", "").split() != [str(pid), "1"]:
        raise FixtureRefused()
    if fields.get("PPid", "").split() != [str(os.getpid())] or fields.get("Threads", "").split() != ["1"]:
        raise FixtureRefused()
    if _bounded(proc, f"task/{pid}/children", 1024).strip():
        raise FixtureRefused()
    return status


def _map_child(proc):
    if os.geteuid() == 0 or os.getegid() == 0 or os.getuid() != os.geteuid() or os.getgid() != os.getegid():
        raise FixtureRefused()
    for name, value in (("uid_map", f"0 {os.getuid()} 1\n"), ("setgroups", "deny"),
                        ("gid_map", f"0 {os.getgid()} 1\n")):
        descriptor = os.open(name, os.O_WRONLY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=proc)
        try:
            raw = value.encode("ascii")
            if os.write(descriptor, raw) != len(raw):
                raise FixtureRefused()
        finally:
            os.close(descriptor)
        if _bounded(proc, name, 256).split() != value.split():
            raise FixtureRefused()


def _readiness(ready, pidfd, byte, cutoff_ns):
    watcher = select.poll()
    watcher.register(ready, select.POLLIN)
    watcher.register(pidfd, select.POLLIN)
    while True:
        timeout = min(250, max(1, int(remaining(cutoff_ns) * 1000)))
        events = dict(watcher.poll(timeout))
        if pidfd in events:
            raise FixtureRefused()
        if ready in events:
            if not events[ready] & select.POLLIN or os.read(ready, 1) != byte:
                raise FixtureRefused()
            remaining(cutoff_ns)
            return


def _send(gate, raw, cutoff_ns):
    remaining(cutoff_ns)
    if len(raw) > os.fpathconf(gate, "PC_PIPE_BUF") or os.write(gate, raw) != len(raw):
        raise FixtureRefused()


def _require_root(proc, root_fd, libexec_fd, *, installed):
    path = Path(f"/proc/self/fd/{proc}/root")
    mounts = _mounts(_bounded(proc, "mountinfo"))
    targets = _BASE_MOUNTS | ({"/usr/libexec"} if installed else set())
    if set(mounts) != targets or "ro" not in mounts["/"]:
        raise FixtureRefused()
    if _identity(path.stat()) != _identity(os.fstat(root_fd)):
        raise FixtureRefused()
    if installed:
        if "ro" not in mounts["/usr/libexec"]:
            raise FixtureRefused()
        if _identity((path / "usr/libexec").stat()) != _identity(os.fstat(libexec_fd)):
            raise FixtureRefused()
    elif any((path / "usr/libexec").iterdir()):
        raise FixtureRefused()
    return _namespaces(path / "proc/1")


def _require_namespace_pins(outside, inside):
    if any(old[0] != current[0] or old[1] == current[1]
           for old, current in zip(outside, inside, strict=True)):
        raise FixtureRefused()


def _release(proc, pid, pidfd, gate, ready, root, libexec, case, attempt, cutoff):
    path = Path(f"/proc/self/fd/{proc}")
    outside = _namespaces(Path("/proc/self"))
    _readiness(ready, pidfd, b"H", cutoff)
    _require_held(proc, pid, pidfd)
    _map_child(proc)
    inside = _namespaces(path)
    _require_namespace_pins(outside, inside)
    _require_network_empty(path / "net")
    _send(gate, b"R", cutoff)

    _readiness(ready, pidfd, b"P", cutoff)
    _require_held(proc, pid, pidfd)
    if _require_root(proc, root, libexec, installed=False) != inside:
        raise FixtureRefused()
    _require_network_empty(path / "net")
    _send(gate, b"M", cutoff)

    _readiness(ready, pidfd, b"C", cutoff)
    status = _require_held(proc, pid, pidfd)
    require_restricted_status(status)
    if _require_root(proc, root, libexec, installed=True) != inside:
        raise FixtureRefused()
    _require_network_empty(path / "net")
    scope = ScopePins(outside, inside, *_identity(os.fstat(libexec)))
    _send(gate, encode_release(case, attempt, cutoff, scope), cutoff)


def _poll_exit(pidfd, cutoff):
    watcher = select.poll()
    watcher.register(pidfd, select.POLLIN)
    while True:
        timeout = min(250, max(1, int(remaining(cutoff) * 1000)))
        for descriptor, flags in watcher.poll(timeout):
            if descriptor != pidfd or not flags & select.POLLIN:
                raise FixtureRefused()
            remaining(cutoff)
            return


def _retire(pidfd, pid):
    try:
        try:
            signal.pidfd_send_signal(pidfd, signal.SIGKILL)
        except ProcessLookupError:
            pass
        _poll_exit(pidfd, time.clock_gettime_ns(time.CLOCK_BOOTTIME) + 2_000_000_000)
        result = os.waitid(os.P_PIDFD, pidfd, os.WEXITED)
        if result.si_pid != pid:
            raise FixtureRefused()
    except (OSError, FixtureRefused):
        raise RetirementUnverified() from None

def run_prepared_case(*, native, root, libexec, case, attempt, cutoff):
    """Use pinned, separately reviewed package descriptors from an exclusive owner."""
    require_case_budget(cutoff)
    _, bootstrap, expected = make_case(case, attempt, cutoff)
    remaining(cutoff)
    if os.listdir("/proc/self/task") != [str(os.getpid())]:
        raise FixtureRefused()
    if _bounded(root, "fixture/client-intent.json", len(bootstrap)).encode("ascii") != bootstrap:
        raise FixtureRefused()
    library = ctypes.CDLL(f"/proc/self/fd/{native}", use_errno=True)
    launch = library.ordinary_fixture_clone
    launch.argtypes = (ctypes.POINTER(ctypes.c_int), ctypes.POINTER(ctypes.c_int))
    launch.restype = ctypes.c_int
    with ExitStack() as stack:
        null = os.open("/dev/null", os.O_RDWR | os.O_NOFOLLOW | os.O_CLOEXEC)
        stack.callback(os.close, null)
        device = os.fstat(null)
        if not stat.S_ISCHR(device.st_mode) or (os.major(device.st_rdev), os.minor(device.st_rdev)) != (1, 3):
            raise FixtureRefused()
        with ExitStack() as parent_ownership, ExitStack() as child_ownership:
            gate_read, gate = os.pipe2(os.O_CLOEXEC)
            child_ownership.callback(os.close, gate_read)
            parent_ownership.callback(os.close, gate)
            ready, ready_write = os.pipe2(os.O_CLOEXEC)
            parent_ownership.callback(os.close, ready)
            child_ownership.callback(os.close, ready_write)
            os.set_blocking(gate, False)
            pidfd = ctypes.c_int(-1)
            pid = launch(ctypes.byref(pidfd), (ctypes.c_int * 5)(gate_read, ready_write, root, libexec, null))
            if pid <= 1 or pidfd.value < 0:
                raise FixtureRefused()
            stack.callback(os.close, pidfd.value)
            reaped = False
            try:
                child_ownership.close()
                proc = os.open(f"/proc/{pid}", _DIR)
                stack.callback(os.close, proc)
                _release(proc, pid, pidfd.value, gate, ready, root, libexec, case, attempt, cutoff)
                parent_ownership.close()
                _poll_exit(pidfd.value, cutoff)
                result = os.waitid(os.P_PIDFD, pidfd.value, os.WEXITED)
                reaped = True
                if result.si_pid != pid or result.si_code != os.CLD_EXITED or result.si_status != expected:
                    raise FixtureRefused()
            finally:
                if not reaped:
                    _retire(pidfd.value, pid)
    return "passed"
