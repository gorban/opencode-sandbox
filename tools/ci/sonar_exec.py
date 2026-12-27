"""Bounded subprocess I/O for the trusted Sonar publisher."""

from contextlib import suppress
from dataclasses import dataclass
import math
import os
import selectors
import signal
import subprocess
import time


DEFAULT_TIMEOUT = 30
DEFAULT_LIMIT = 1_000_000
UNKNOWN = 'unknown'
# Fixed call-site names. A timeout record carries one of these or `unknown`, never anything derived
# from a command, URL, path or output.
LABELS = frozenset({
    'git_checkout', 'git_fetch', 'git_read', 'git_diff',
    'github_api', 'sonar_api', 'ce_api', 'wheel',
    'store_info', 'store_inventory', 'container_remove',
    'retire_rm', 'retire_ps', 'retire_rmi', 'retire_images', 'retire_unshare',
    'pull_py_root', 'run_py_root', 'pull_py_own', 'run_py_own',
    'inspect_c', 'run_c', 'pull_go', 'inspect_go', 'run_go', 'pull_js', 'inspect_js', 'run_js',
    'retire_inventory',
})
# Store retirement names its fixed store role. The roles and steps are closed tables, so these
# labels are as fixed as the ones above.
RETIRE_STEPS = ('rm', 'ps', 'inventory', 'rmi', 'images', 'unshare')
RETIRE_ROLES = ('measure', 'own', 'go', 'js', 'scan')
LABELS = LABELS | {f'retire_{step}_{role}' for step in RETIRE_STEPS for role in RETIRE_ROLES}
EXPIRIES = ('drain', 'wait')
CHILD_STATES = ('exited', 'unknown')
MILLISECONDS_CAP = 1_000_000_000
NOTICE_FIELDS = ('label', 'expiry', 'budget_ms', 'elapsed_ms', 'spawn_ms', 'payload_ms',
                 'origin_budget_ms', 'origin_elapsed_ms', 'open', 'child')


class PublishError(RuntimeError):
    pass


@dataclass(frozen=True, slots=True)
class TimeoutRecord:
    """Bounded scalars about one expired command. It holds no text from the command or the child."""
    label: str
    expiry: str
    budget_ms: int
    elapsed_ms: int
    spawn_ms: int
    payload_ms: int
    origin_budget_ms: int | None
    origin_elapsed_ms: int | None
    open: int
    child: str


def _instant(value):
    return type(value) in (int, float) and math.isfinite(value)


def _span_ms(start, end):
    """Whole milliseconds from `start` to `end`: 0 when unknown or negative, at most the cap."""
    if not (_instant(start) and _instant(end)):
        return 0
    seconds = end - start
    if not math.isfinite(seconds) or seconds <= 0:
        return 0
    if seconds >= MILLISECONDS_CAP / 1000:
        return MILLISECONDS_CAP
    return round(seconds * 1000)


class _Timing:
    """The original clock of one capture, and of the caller's outer budget when it passes one."""
    __slots__ = ('label', 'start', 'deadline', 'origin', 'spawned', 'written')

    def __init__(self, label, start, deadline, origin):
        self.label = label
        self.start = start
        self.deadline = deadline
        self.origin = origin
        self.spawned = self.written = None

    def record(self, expiry, now, open_streams, returncode):
        """Never raises: a record that cannot be built is left out, and teardown still runs."""
        try:
            if now is None:
                now = time.monotonic()
            label = self.label if type(self.label) is str and self.label in LABELS else UNKNOWN
            origin = self.origin
            if not (type(origin) is tuple and len(origin) == 2 and all(map(_instant, origin))
                    and origin[1] >= origin[0]):
                origin = None
            return TimeoutRecord(
                label=label,
                expiry=expiry,
                budget_ms=_span_ms(self.start, self.deadline),
                elapsed_ms=_span_ms(self.start, now),
                spawn_ms=_span_ms(self.start, self.spawned),
                payload_ms=0 if self.written is None else _span_ms(self.spawned, self.written),
                origin_budget_ms=None if origin is None else _span_ms(origin[0], origin[1]),
                origin_elapsed_ms=None if origin is None else _span_ms(origin[0], now),
                open=open_streams,
                child='exited' if type(returncode) is int else UNKNOWN,
            )
        except Exception:
            return None


def _drain_record(timing, now, selector, process):
    """Snapshot the still-registered pipes (1 stdout, 2 stderr) before any teardown."""
    try:
        registered = selector.get_map()
        open_streams = (1 if process.stdout in registered else 0) | (2 if process.stderr in registered else 0)
    except Exception:
        return None
    return timing.record('drain', now, open_streams, _observed_exit(process))


def _observed_exit(process):
    """The direct child's status if it has already exited, else None. Never reaps it.

    WNOWAIT leaves the exit pending, so the pid and its process group stay reserved for the kill
    and wait that follow. None means only "not observed to have exited", never "still running".
    An exited child with a pipe still registered does not show who holds the pipe.
    """
    if process.returncode is not None:
        return process.returncode
    try:
        observed = os.waitid(os.P_PID, process.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT)
    except Exception:
        return None
    if observed is None or observed.si_pid != process.pid or type(observed.si_status) is not int:
        return None
    return observed.si_status


def timeout_notice(error):
    """The one safe line for an expired command, or None. Renders validated scalars only."""
    record = getattr(error, 'timeout_record', None)
    if type(record) is not TimeoutRecord:
        return None
    values = [getattr(record, name) for name in NOTICE_FIELDS]
    label, expiry, *amounts, open_streams, child = values
    budgets, origins = amounts[:4], amounts[4:]
    if (type(label) is not str or (label != UNKNOWN and label not in LABELS)
            or type(expiry) is not str or expiry not in EXPIRIES
            or type(child) is not str or child not in CHILD_STATES
            or type(open_streams) is not int or not 0 <= open_streams <= 3
            or any(type(value) is not int or not 0 <= value <= MILLISECONDS_CAP for value in budgets)
            or any(value is not None and (type(value) is not int or not 0 <= value <= MILLISECONDS_CAP)
                   for value in origins)):
        return None
    # A wait expiry follows a fully drained read, and a drain expiry leaves a pipe open. The outer
    # budget and its elapsed share come together or not at all.
    if (open_streams == 0) != (expiry == 'wait') or (origins[0] is None) != (origins[1] is None):
        return None
    rendered = ['none' if value is None else str(value) for value in values]
    return '::notice::measure-timeout v1 ' + ' '.join(
        f'{name}={value}' for name, value in zip(NOTICE_FIELDS, rendered, strict=True))


def _wait_process(process, command, timeout, deadline, monitor):
    if monitor is None:
        return process.wait(timeout=max(0, deadline - time.monotonic()))
    while True:
        monitor()
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise subprocess.TimeoutExpired(command, timeout)
        try:
            return process.wait(timeout=min(remaining, 0.25))
        except subprocess.TimeoutExpired:
            continue


def capture(command, *, cwd, env, timeout=DEFAULT_TIMEOUT, limit=DEFAULT_LIMIT, payload=None, monitor=None,
            label=UNKNOWN, origin=None):
    """Read both streams under one byte and time budget. Never print child output.

    A timeout raises PublishError('Command timed out') carrying a TimeoutRecord built before
    teardown. `origin` is an optional (start, deadline) of an outer budget this command shares.
    """
    stdin = subprocess.DEVNULL if payload is None else subprocess.PIPE
    start = time.monotonic()
    deadline = start + timeout
    timing = _Timing(label, start, deadline, origin)
    with subprocess.Popen(command, cwd=cwd, env=env, stdin=stdin, stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE, start_new_session=True) as process:
        waiting = False
        try:
            timing.spawned = time.monotonic()
            if payload is not None:
                with suppress(BrokenPipeError), process.stdin as stream:
                    stream.write(payload)
                timing.written = time.monotonic()
            stdout, stderr = drain_output(process, deadline, limit, monitor, timing)
            waiting = True
            code = _wait_process(process, command, timeout, deadline, monitor)
            waiting = False
        except BaseException as error:
            expired = None
            if waiting and isinstance(error, subprocess.TimeoutExpired):
                # Only the timed wait above. Its message would name the whole command.
                expired = PublishError('Command timed out')
                expired.timeout_record = timing.record('wait', None, 0, process.returncode)
            with suppress(ProcessLookupError):
                os.killpg(process.pid, signal.SIGKILL)
            process.wait()
            if expired is not None:
                raise expired from None
            raise
    return code, stdout, stderr


def drain_output(process, deadline, budget, monitor, timing=None):
    streams = {process.stdout: bytearray(), process.stderr: bytearray()}
    with selectors.DefaultSelector() as selector:
        for stream, buffer in streams.items():
            selector.register(stream, selectors.EVENT_READ, buffer)
        while selector.get_map():
            now = time.monotonic()
            remaining = deadline - now
            if remaining <= 0:
                expired = PublishError('Command timed out')
                if timing is not None:
                    expired.timeout_record = _drain_record(timing, now, selector, process)
                raise expired
            if monitor is not None:
                monitor()
            for key, _ in selector.select(min(remaining, 0.25)):
                budget -= append_output(selector, key, budget)
    return bytes(streams[process.stdout]), bytes(streams[process.stderr])


def append_output(selector, key, budget):
    chunk = os.read(key.fd, min(65_536, budget + 1))
    if not chunk:
        selector.unregister(key.fileobj)
    elif len(chunk) > budget:
        raise PublishError('Command exceeded the output limit')
    else:
        key.data.extend(chunk)
    return len(chunk)
