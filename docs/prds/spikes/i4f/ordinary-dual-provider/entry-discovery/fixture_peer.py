"""Fixture-owned process and endpoint checks for the two stopped client stages."""

from contextlib import contextmanager
import errno
import fcntl
import os
from pathlib import Path
import select
import signal
import socket
import stat
import subprocess
import time

from fixture_case import FixtureRefused

CLIENT_FD = 64
RETIRED_STATUS = 76


def remaining(cutoff_ns):
    now = time.clock_gettime_ns(time.CLOCK_BOOTTIME)
    if type(cutoff_ns) is not int or not 0 < now < cutoff_ns:
        raise FixtureRefused()
    return (cutoff_ns - now) / 1_000_000_000


def socket_identity(info):
    if not stat.S_ISSOCK(info.st_mode):
        raise FixtureRefused()
    return info.st_dev, info.st_ino


def fd_layout(directory=Path("/proc/self/fd")):
    scan = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        if directory != Path("/proc/self/fd"):
            return {int(entry) for entry in os.listdir(scan)}
        descriptors = set()
        transient = 0
        for entry in os.listdir(scan):
            descriptor = int(entry)
            if descriptor == scan:
                continue
            try:
                fcntl.fcntl(descriptor, fcntl.F_GETFD)
            except OSError as error:
                # CPython can duplicate the listing descriptor and close that copy
                # before returning its name. These call sites have a single thread.
                if error.errno != errno.EBADF or transient:
                    raise FixtureRefused() from None
                transient += 1
            else:
                descriptors.add(descriptor)
        return descriptors
    finally:
        os.close(scan)


def status_fields(text):
    fields = (line.partition(":") for line in text.splitlines())
    return {name: value for name, separator, value in fields if separator}


def require_restricted_status(text):
    status = status_fields(text)
    if status.get("NoNewPrivs", "").strip() != "1":
        raise FixtureRefused()
    for field in ("CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb"):
        value = status.get(field, "").strip()
        if len(value) != 16 or value.strip("0"):
            raise FixtureRefused()


def poll_now(descriptor):
    check = select.poll()
    check.register(descriptor, select.POLLIN | select.POLLHUP | select.POLLERR)
    return tuple(check.poll(0))


def live_and_empty(endpoint, pidfd):
    return not poll_now(pidfd) and not poll_now(endpoint)


def wait_readable(endpoint, pidfd, cutoff_ns):
    ready = select.poll()
    ready.register(endpoint, select.POLLIN | select.POLLHUP | select.POLLERR)
    ready.register(pidfd, select.POLLIN)
    while True:
        milliseconds = int(remaining(cutoff_ns) * 1000)
        events = dict(ready.poll(min(250, max(1, milliseconds))))
        if pidfd in events:
            raise FixtureRefused()
        if endpoint.fileno() in events:
            if events[endpoint.fileno()] != select.POLLIN:
                raise FixtureRefused()
            return


def _launch_descriptor(sender):
    try:
        try:
            os.fstat(CLIENT_FD)
        except OSError as error:
            if error.errno != errno.EBADF:
                raise
        else:
            raise FixtureRefused()
        descriptor = fcntl.fcntl(sender.fileno(), fcntl.F_DUPFD_CLOEXEC, CLIENT_FD)
        if descriptor != CLIENT_FD:
            os.close(descriptor)
            raise FixtureRefused()
        return descriptor
    finally:
        sender.close()


def _require_alias_closed():
    try:
        os.fstat(CLIENT_FD)
    except OSError as error:
        if error.errno == errno.EBADF:
            return
        raise
    raise FixtureRefused()


class HeldFixtureClient:
    def __init__(self, process, pidfd, identity, cutoff_ns):
        self.process = process
        self.pidfd = pidfd
        self.identity = identity
        self.cutoff_ns = cutoff_ns

    def wait_for_stop(self):
        while self.process.poll() is None and not poll_now(self.pidfd):
            result = os.waitid(os.P_PIDFD, self.pidfd, os.WSTOPPED | os.WNOHANG)
            if result is not None:
                if (result.si_pid, result.si_code, result.si_status) != (
                    self.process.pid, os.CLD_STOPPED, signal.SIGSTOP,
                ):
                    raise FixtureRefused()
                if self.process.poll() is not None or poll_now(self.pidfd):
                    raise FixtureRefused()
                return
            time.sleep(min(0.01, remaining(self.cutoff_ns)))
        raise FixtureRefused()

    def require_client_view(self):
        root = Path("/proc") / str(self.process.pid) / "fd"
        _require_alias_closed()
        if fd_layout(root) != {0, 1, 2, CLIENT_FD}:
            raise FixtureRefused()
        if socket_identity((root / str(CLIENT_FD)).stat()) != self.identity:
            raise FixtureRefused()
        for name in ("user", "pid", "mnt", "net"):
            own = (Path("/proc/self/ns") / name).stat().st_ino
            observed = (root.parent / "ns" / name).stat().st_ino
            if own != observed:
                raise FixtureRefused()
        require_restricted_status((root.parent / "status").read_text())

    def resume(self):
        remaining(self.cutoff_ns)
        signal.pidfd_send_signal(self.pidfd, signal.SIGCONT)

    def finish(self, expected_status=RETIRED_STATUS):
        self.resume()
        status = self.process.wait(timeout=remaining(self.cutoff_ns))
        if status != expected_status or not poll_now(self.pidfd):
            raise FixtureRefused()
        for output in (self.process.stdout, self.process.stderr):
            descriptor = output.fileno()
            os.set_blocking(descriptor, False)
            if os.read(descriptor, 1):
                raise FixtureRefused()
        _require_alias_closed()


@contextmanager
def start_client(entry, argv, workdir, sender, cutoff_ns):
    """Transfer the test-only launch fd. The outer case separately pins the root."""
    try:
        identity = socket_identity(os.fstat(sender.fileno()))
    except BaseException:
        sender.close()
        raise
    launch_fd = _launch_descriptor(sender)
    process = pidfd = None
    try:
        try:
            process = subprocess.Popen(
                [str(entry), *argv], env={}, cwd=workdir, close_fds=True, pass_fds=(launch_fd,),
                stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            )
        finally:
            os.close(launch_fd)
        pidfd = os.pidfd_open(process.pid)
        client = HeldFixtureClient(process, pidfd, identity, cutoff_ns)
        client.wait_for_stop()
        client.require_client_view()
        yield client
    finally:
        try:
            if process is not None and process.poll() is None:
                try:
                    if pidfd is None:
                        process.kill()
                    else:
                        signal.pidfd_send_signal(pidfd, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                process.wait(timeout=2)
        finally:
            try:
                if process is not None:
                    try:
                        process.stdout.close()
                    finally:
                        process.stderr.close()
            finally:
                if pidfd is not None:
                    os.close(pidfd)
