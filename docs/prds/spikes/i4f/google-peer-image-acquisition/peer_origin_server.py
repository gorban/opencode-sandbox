"""Bounded Linux loopback supervisor for the acquisition CONNECT primitive.

Run in a dedicated, single-threaded process with exclusive child reaping.
The guest package owns the UID, firewall and recovery after abrupt process
death. This supervisor handles normal return, SIGINT and SIGTERM.
"""

from collections import Counter
from dataclasses import dataclass, field
import errno
import os
import signal
import socket
import threading
import time

from peer_origin_proxy import ProxyPolicyError, ProxyRequestDenied, ValidatedOrigins, handle_one


LOOPBACK_ADDRESS = "127.0.0.1"
_POLL_SECONDS = 0.05
_REAP_SECONDS = 0.25
_STOP_SIGNALS = (signal.SIGTERM, signal.SIGINT)
_RELEASE = b"\x01"
_CLEAN_EXIT = 0
_DENIED_EXIT = 10
_FAILED_EXIT = 11
_HELD_STOP_EXIT = 12
_UNKNOWN_EXIT = 125
_RELEASED_OUTCOMES = {
    _CLEAN_EXIT: "authorized_clean",
    _DENIED_EXIT: "policy_denied",
    _FAILED_EXIT: "operational_failure",
}


class OriginServerError(RuntimeError):
    """The local listener or owned worker lifecycle failed."""


@dataclass(frozen=True, slots=True)
class ServeOutcome:
    """Socket outcome counts. A clean tunnel does not attest to TLS or HTTP results."""

    accepted: int
    authorized_clean: int = 0
    policy_denied: int = 0
    operational_failure: int = 0
    endpoint_rejected: int = 0
    parent_stopped: int = 0


@dataclass(slots=True)
class _Worker:
    released: bool = False
    sent_signals: set = field(default_factory=set)


def _owned_client(client, peer, local):
    return (client.family == socket.AF_INET and client.getsockname() == local
            and type(peer) is tuple and len(peer) == 2 and peer[0] == LOOPBACK_ADDRESS
            and type(peer[1]) is int and 0 < peer[1] <= 65535
            and client.getpeername() == peer)


def _run_worker(listener, client, origins, release_fd, previous_mask):
    status = _UNKNOWN_EXIT
    try:
        for signum in _STOP_SIGNALS:
            signal.signal(signum, signal.SIG_DFL)
        signal.pthread_sigmask(signal.SIG_SETMASK, previous_mask)
        listener.close()
        # The accepted socket and the release reader are the only worker FDs.
        client_fd = client.fileno()
        for entry in os.listdir("/proc/self/fd"):
            descriptor = int(entry)
            if descriptor in (client_fd, release_fd):
                continue
            try:
                os.close(descriptor)
            except OSError as error:
                if error.errno != errno.EBADF:
                    raise
        release = os.read(release_fd, 1)
        os.close(release_fd)
        if not release:
            status = _HELD_STOP_EXIT
        elif release == _RELEASE:
            try:
                handle_one(client, origins)
            except ProxyRequestDenied:
                status = _DENIED_EXIT
            except (ProxyPolicyError, OSError):
                status = _FAILED_EXIT
            else:
                status = _CLEAN_EXIT
    finally:
        # In particular, never resume the inherited supervisor stack.
        os._exit(status)


def _worker_outcome(worker, status):
    if os.WIFEXITED(status):
        code = os.WEXITSTATUS(status)
        if worker.released:
            return _RELEASED_OUTCOMES.get(code)
        if code == _HELD_STOP_EXIT:
            return "parent_stopped"
    if os.WIFSIGNALED(status) and os.WTERMSIG(status) in worker.sent_signals:
        return "parent_stopped"
    return None


def _reap(workers, outcomes):
    unaccounted = False
    for pid in tuple(workers):
        try:
            finished, status = os.waitpid(pid, os.WNOHANG)
        except ChildProcessError:
            # Never signal a PID that is no longer our waitable child.
            del workers[pid]
            unaccounted = True
        else:
            if not finished:
                continue
            if finished != pid or not (os.WIFEXITED(status) or os.WIFSIGNALED(status)):
                unaccounted = True
                continue
            outcome = _worker_outcome(workers.pop(pid), status)
            if outcome is None:
                unaccounted = True
            else:
                outcomes[outcome] += 1
    return unaccounted


def _reap_until(workers, outcomes, deadline):
    unaccounted = _reap(workers, outcomes)
    while workers:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        time.sleep(min(remaining, _POLL_SECONDS))
        unaccounted |= _reap(workers, outcomes)
    return unaccounted


def _stop_workers(workers, outcomes):
    unaccounted = _reap(workers, outcomes)
    signal_failed = False
    for signum in (signal.SIGTERM, signal.SIGKILL):
        if not workers:
            break
        for pid in tuple(workers):
            try:
                os.kill(pid, signum)
            except ProcessLookupError:
                # A just-exited child remains waitable.
                continue
            except OSError:
                signal_failed = True
            else:
                workers[pid].sent_signals.add(signum)
        unaccounted |= _reap_until(workers, outcomes, time.monotonic() + _REAP_SECONDS)
    if workers or unaccounted or signal_failed:
        raise OriginServerError("Could not verify owned CONNECT worker shutdown")


def _start_held_worker(listener, client, origins, workers, stopped, deadline):
    release_fd, permission_fd = os.pipe2(os.O_CLOEXEC)
    try:
        previous_mask = signal.pthread_sigmask(signal.SIG_BLOCK, _STOP_SIGNALS)
        try:
            pid = os.fork()
            if pid == 0:
                _run_worker(listener, client, origins, release_fd, previous_mask)
            worker = workers[pid] = _Worker()
            pending_stop = signal.sigpending().intersection(_STOP_SIGNALS)
        finally:
            signal.pthread_sigmask(signal.SIG_SETMASK, previous_mask)
        # The final stop observation is the local commitment to release.
        # A stop observed after commitment retires this registered worker
        # through the bounded shutdown path.
        if time.monotonic() < deadline and not pending_stop and not stopped():
            if os.write(permission_fd, _RELEASE) != len(_RELEASE):
                raise OriginServerError("Could not deliver the worker release")
            worker.released = True
    finally:
        try:
            os.close(permission_fd)
        finally:
            os.close(release_fd)


def _serve(listener, endpoint, origins, workers, outcomes, stopped, deadline, max_workers,
           max_accepted):
    accepted = 0
    while accepted < max_accepted and not stopped():
        if _reap(workers, outcomes):
            raise OriginServerError("Unaccounted CONNECT worker outcome")
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        wait = min(remaining, _POLL_SECONDS)
        if len(workers) >= max_workers:
            time.sleep(wait)
            continue
        listener.settimeout(wait)
        try:
            client, peer = listener.accept()
        except TimeoutError:
            continue
        accepted += 1
        with client:
            if stopped() or time.monotonic() >= deadline:
                outcomes["parent_stopped"] += 1
                break
            if not _owned_client(client, peer, endpoint):
                outcomes["endpoint_rejected"] += 1
                continue
            if stopped() or time.monotonic() >= deadline:
                outcomes["parent_stopped"] += 1
                break
            _start_held_worker(listener, client, origins, workers, stopped, deadline)
    return accepted


def _drain_workers(workers, outcomes, stopped, deadline):
    while workers and not stopped():
        if _reap(workers, outcomes):
            raise OriginServerError("Unaccounted CONNECT worker outcome")
        remaining = deadline - time.monotonic()
        if not workers or remaining <= 0:
            return
        time.sleep(min(remaining, _POLL_SECONDS))


def _check_supervisor():
    if (threading.current_thread() is not threading.main_thread()
            or threading.active_count() != 1
            or signal.getsignal(signal.SIGCHLD) != signal.SIG_DFL
            or signal.getsignal(signal.SIGPIPE) != signal.SIG_IGN
            or signal.pthread_sigmask(signal.SIG_BLOCK, set()).intersection(_STOP_SIGNALS)):
        raise OriginServerError("CONNECT supervision requires a dedicated main thread")


def serve_loopback(address, port, origins, *, max_workers=4,
                   max_accepted=64, total_seconds=300, on_ready=None):
    """Bind the exact IPv4 endpoint and account for each accepted socket.

    All accepts count toward the cap even if a socket is rejected. On reaching
    the count cap, close the listener and let admitted workers drain within
    the same deadline. Shutdown adds at most two bounded reap windows.
    The optional private readiness hook runs once after exact bind and listen.
    An observed SIGINT raises after cleanup. SIGTERM requests a normal stop.
    """
    if type(address) is not str or address != LOOPBACK_ADDRESS:
        raise OriginServerError("CONNECT listener requires exact IPv4 loopback")
    if type(port) is not int or not 1 <= port <= 65535:
        raise OriginServerError("CONNECT listener requires a fixed TCP port")
    if (type(max_workers) is not int or not 1 <= max_workers <= 8
            or type(max_accepted) is not int or not 1 <= max_accepted <= 128
            or type(total_seconds) not in (int, float) or not 0 < total_seconds <= 300):
        raise OriginServerError("Invalid CONNECT service bounds")
    if type(origins) is not ValidatedOrigins:
        raise OriginServerError("CONNECT listener requires validated origins")
    if on_ready is not None and not callable(on_ready):
        raise OriginServerError("Invalid CONNECT readiness hook")
    _check_supervisor()
    endpoint = (address, port)
    deadline = time.monotonic() + total_seconds
    stopped = False
    interrupted = False
    workers = {}
    outcomes = Counter()
    previous = {}

    def request_stop(signum, _frame):
        nonlocal interrupted, stopped
        stopped = True
        if signum == signal.SIGINT:
            interrupted = True

    def stop_requested():
        return stopped

    try:
        for signum in _STOP_SIGNALS:
            previous[signum] = signal.signal(signum, request_stop)
        try:
            if time.monotonic() >= deadline or stopped:
                return ServeOutcome(0)
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
                listener.bind(endpoint)
                if listener.getsockname() != endpoint:
                    raise OriginServerError("CONNECT listener endpoint did not match")
                if time.monotonic() >= deadline or stopped:
                    return ServeOutcome(0)
                listener.listen(max_workers)
                # The stop observation after the clock sample commits readiness
                # locally. A later stop goes through normal bounded retirement.
                if time.monotonic() >= deadline or stopped:
                    return ServeOutcome(0)
                if on_ready is not None:
                    on_ready()
                accepted = _serve(listener, endpoint, origins, workers, outcomes, stop_requested,
                                  deadline, max_workers, max_accepted)
            _drain_workers(workers, outcomes, stop_requested, deadline)
        finally:
            _stop_workers(workers, outcomes)
        if sum(outcomes.values()) != accepted:
            raise OriginServerError("CONNECT service outcomes did not reconcile")
        return ServeOutcome(accepted, **outcomes)
    finally:
        try:
            for signum, handler in previous.items():
                signal.signal(signum, handler)
        finally:
            if interrupted:
                raise KeyboardInterrupt from None
