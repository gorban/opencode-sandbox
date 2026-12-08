"""Bounded command execution within the reviewed acquisition guest.

The supervisor must run under the dedicated acquisition UID and own child
reaping exclusively. It must verify the executable, helpers, filesystem
paths, guest namespaces and effective configuration before invoking this
module. An outer watchdog must bound synchronous launch and the handoff of
the child handle. The transaction adapter must independently confirm that
ALL command processes are gone before reporting success, through dedicated
cgroup closure or an independently verified owned process census. A group
signal and leader reap do not establish closure of the group or its escaped
descendants.
"""

import os
import re
import selectors
import signal
import subprocess
import time
from types import MappingProxyType

from peer_acquisition_commands import (
    AcquisitionCommand, AcquisitionCommandError, _PODMAN_NO_PAUSE_PROCESS, _check_path,
)


_PATH_KEYS = ("HOME", "XDG_RUNTIME_DIR", "TMPDIR")
_BASE_KEYS = frozenset((*_PATH_KEYS, "PATH", "LC_ALL", _PODMAN_NO_PAUSE_PROCESS))
_PROXY = re.compile(r"http://127\.0\.0\.1:([1-9][0-9]{3,4})")
_OUTPUT_CEILING = 128 * 1024
_CHUNK = 16 * 1024
_MAX_TIMEOUT = 300
_REAP_TIMEOUT = 2


class AcquisitionExecError(RuntimeError):
    """The command could not complete within the reviewed execution boundary."""


class CommandCustody:
    """Retain one child until group-signal delivery and leader reap are confirmed.

    A pending holder must stay with the exclusive supervisor, including after
    an exception. Failed retirement requires a retry or guest quarantine.
    """

    __slots__ = ("_process", "_group_signalled", "_lost")

    def __init__(self) -> None:
        self._process = None
        self._group_signalled = False
        self._lost = False

    @property
    def pending(self) -> bool:
        return self._process is not None

    def _observe_exit(self):
        try:
            if self._lost:
                raise ChildProcessError
            # The waitable leader pins the process-group identity until signal delivery.
            return os.waitid(os.P_PID, self._process.pid, os.WEXITED | os.WNOWAIT | os.WNOHANG)
        except ChildProcessError:
            self._lost = True
            raise AcquisitionExecError("Lost acquisition child custody") from None

    def _signal_and_reap(self) -> None:
        process = self._process
        if not self._group_signalled:
            self._observe_exit()
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                # No signalable group member while the owned leader ID is pinned.
                pass
            self._group_signalled = True
        process.wait(timeout=_REAP_TIMEOUT)

    def retire(self) -> None:
        """Attempt bounded retirement and preserve any handle with uncertain custody."""
        process = self._process
        if process is None:
            return
        try:
            try:
                self._signal_and_reap()
            except BaseException as primary:
                try:
                    _close_pipes(process)
                except Exception:
                    primary.add_note("Acquisition command pipe closure was not confirmed")
                raise
            _close_pipes(process)
        except (OSError, subprocess.TimeoutExpired):
            raise AcquisitionExecError("Acquisition process-group cleanup was not confirmed") from None
        self._process = None


def _validated_launch(command: AcquisitionCommand) -> tuple[tuple[str, ...], dict[str, str]]:
    if type(command) is not AcquisitionCommand or type(command.env) is not MappingProxyType:
        raise AcquisitionExecError("Expected an immutable acquisition command")
    argv = command.argv
    if (type(argv) is not tuple or not 1 <= len(argv) <= 32
            or any(type(arg) is not str or len(arg) > 8192 or "\0" in arg for arg in argv)):
        raise AcquisitionExecError("Invalid acquisition command arguments")
    env = dict(command.env)
    if any(type(key) is not str or type(value) is not str for key, value in env.items()):
        raise AcquisitionExecError("Invalid acquisition command environment types")
    if env.keys() not in (_BASE_KEYS, _BASE_KEYS | {"HTTPS_PROXY"}):
        raise AcquisitionExecError("Invalid acquisition command environment keys")
    try:
        _check_path(argv[0])
        for key in _PATH_KEYS:
            _check_path(env[key])
    except AcquisitionCommandError:
        raise AcquisitionExecError("Invalid acquisition command path") from None
    if (env["PATH"] != "/usr/bin" or env["LC_ALL"] != "C"
            or env[_PODMAN_NO_PAUSE_PROCESS] != "1"):
        raise AcquisitionExecError("Invalid acquisition command environment values")
    if "HTTPS_PROXY" in env:
        proxy = _PROXY.fullmatch(env["HTTPS_PROXY"])
        if proxy is None or not 1024 <= int(proxy[1]) <= 65535:
            raise AcquisitionExecError("Invalid acquisition command proxy endpoint")
    return argv, env


def _remaining(deadline: float) -> float:
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise AcquisitionExecError("Acquisition command exceeded its deadline")
    return remaining


def _drain(process: subprocess.Popen, deadline: float, stdout_limit: int) -> bytes:
    stdout = bytearray()
    left = {process.stdout: stdout_limit, process.stderr: _OUTPUT_CEILING}
    with selectors.DefaultSelector() as ready:
        for stream in left:
            os.set_blocking(stream.fileno(), False)
            ready.register(stream, selectors.EVENT_READ)
        while ready.get_map():
            for event, _ in ready.select(_remaining(deadline)):
                _remaining(deadline)
                stream = event.fileobj
                try:
                    block = os.read(event.fd, min(_CHUNK, left[stream] + 1))
                except BlockingIOError:
                    continue
                if not block:
                    ready.unregister(stream)
                elif len(block) > left[stream]:
                    raise AcquisitionExecError("Acquisition command exceeded its output limit")
                else:
                    left[stream] -= len(block)
                    if stream is process.stdout:
                        stdout.extend(block)
    return bytes(stdout)


def _wait_for_exit(custody: CommandCustody, deadline: float) -> None:
    while True:
        remaining = _remaining(deadline)
        result = custody._observe_exit()
        if result is not None:
            if result.si_code != os.CLD_EXITED or result.si_status != 0:
                raise AcquisitionExecError("Acquisition command exited unsuccessfully")
            return
        time.sleep(min(remaining, 0.01))


def _close_pipes(process: subprocess.Popen) -> None:
    failure = None
    for stream in (process.stdout, process.stderr):
        if stream.closed:
            continue
        try:
            stream.close()
        except BaseException as error:
            if failure is None or isinstance(failure, Exception) and not isinstance(error, Exception):
                failure = error
    if failure is not None:
        raise failure


def run_command(command: AcquisitionCommand, *, stdout_limit: int, timeout: float,
                custody: CommandCustody) -> bytes:
    """Return bounded stdout after local success, subject to adapter closure checks."""
    if type(custody) is not CommandCustody or custody.pending:
        raise AcquisitionExecError("Acquisition command requires idle supervisor custody")
    if (type(stdout_limit) is not int or not 0 <= stdout_limit <= _OUTPUT_CEILING
            or type(timeout) not in (int, float) or not 0 < timeout <= _MAX_TIMEOUT):
        raise AcquisitionExecError("Invalid acquisition command limits")
    if signal.getsignal(signal.SIGCHLD) != signal.SIG_DFL:
        raise AcquisitionExecError("Acquisition execution requires exclusive child reaping")
    argv, env = _validated_launch(command)
    deadline = time.monotonic() + timeout
    # Initialize both flags while the holder is still idle.
    custody._group_signalled = False
    custody._lost = False
    try:
        custody._process = subprocess.Popen(
            argv, cwd="/", env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
            stderr=subprocess.PIPE, close_fds=True, start_new_session=True, bufsize=0, umask=0o077,
        )
    except (ValueError, OSError):
        raise AcquisitionExecError("Acquisition command could not start") from None

    try:
        try:
            stdout = _drain(custody._process, deadline, stdout_limit)
            _wait_for_exit(custody, deadline)
        except OSError:
            raise AcquisitionExecError("Acquisition command I/O failed") from None
    except BaseException as primary:
        try:
            custody.retire()
        except Exception:
            primary.add_note("Acquisition process-group cleanup was not confirmed")
        raise
    custody.retire()
    _remaining(deadline)
    return stdout
