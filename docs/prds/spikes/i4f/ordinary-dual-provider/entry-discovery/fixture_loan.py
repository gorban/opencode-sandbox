"""Watch the held ingress peer while a direct child consumes the real admission loan."""

from contextlib import ExitStack
import json
import os
import select
import signal
import time

from fixture_admission import collect_discovery
from fixture_case import FixtureRefused
from fixture_display import MAX_RESULT, decode_display, encode_display
from fixture_peer import fd_layout, live_and_empty, remaining
from oc_openai.session_admission import AdmissionChannel, MAX_FRAME


def _close_all(descriptors):
    for descriptor in descriptors:
        os.close(descriptor)


def _write_result(descriptor, output):
    view = memoryview(output)
    while view:
        count = os.write(descriptor, view)
        if count <= 0:
            raise FixtureRefused()
        view = view[count:]


def _child(binding, controller_pid, reader, ack, display):
    exit_status = 1
    try:
        _close_all(fd_layout() - {0, 1, 2, reader, ack, display})
        channel = AdmissionChannel(reader, ack, controller_pid)
        try:
            result = collect_discovery(binding, channel, controller_pid=controller_pid)
        finally:
            channel.finish()
            os.close(reader)
            os.close(ack)
        events = [name for name, _ in binding.authority.calls]
        if events.count("open") != 1 or events.count("exit") != 1 or events[-1] != "exit":
            raise FixtureRefused()
        _write_result(display, encode_display(result))
        os.close(display)
        exit_status = 0
    finally:
        # The forked child must never unwind into the controller's code.
        os._exit(exit_status)


class _Descriptor:
    def __init__(self, descriptor):
        self.descriptor = descriptor

    def close(self):
        if self.descriptor is not None:
            descriptor, self.descriptor = self.descriptor, None
            os.close(descriptor)


def _pipe(stack):
    read, write = os.pipe2(os.O_CLOEXEC)
    read, write = _Descriptor(read), _Descriptor(write)
    stack.callback(read.close)
    stack.callback(write.close)
    return read, write


def _child_finished(pidfd, cutoff_ns):
    ready = select.poll()
    ready.register(pidfd, select.POLLIN)
    while True:
        timeout = min(250, max(1, int(remaining(cutoff_ns) * 1000)))
        if ready.poll(timeout) == [(pidfd, select.POLLIN)]:
            return


def _read_display(display, endpoint, peer_pidfd, cutoff_ns):
    raw = bytearray()
    watcher = select.poll()
    watcher.register(display, select.POLLIN)
    watcher.register(endpoint, select.POLLIN)
    watcher.register(peer_pidfd, select.POLLIN)
    while True:
        timeout = min(250, max(1, int(remaining(cutoff_ns) * 1000)))
        events = dict(watcher.poll(timeout))
        if endpoint.fileno() in events or peer_pidfd in events:
            raise FixtureRefused()
        if display in events:
            count = min(32768, MAX_RESULT + 1 - len(raw))
            chunk = os.read(display, count)
            if not chunk:
                return decode_display(bytes(raw))
            raw.extend(chunk)
            if len(raw) > MAX_RESULT:
                raise FixtureRefused()


def _wait_reap(pid, cutoff_ns):
    while os.waitpid(pid, os.WNOHANG)[0] != pid:
        pause_ns = cutoff_ns - time.clock_gettime_ns(time.CLOCK_BOOTTIME)
        if pause_ns <= 0:
            return False
        time.sleep(min(0.01, pause_ns / 1_000_000_000))
    return True


def _reap_failure(pid, pidfd):
    # A closed request pipe lets the real child's admission watcher cancel
    # and its finally revoke the reservation before any forced fallback.
    if _wait_reap(pid, time.clock_gettime_ns(time.CLOCK_BOOTTIME) + 250_000_000):
        return
    try:
        if pidfd is None:
            # This is the controller's own unreaped direct child.
            os.kill(pid, signal.SIGKILL)
        else:
            signal.pidfd_send_signal(pidfd, signal.SIGKILL)
    except ProcessLookupError:
        pass
    if not _wait_reap(pid, time.clock_gettime_ns(time.CLOCK_BOOTTIME) + 2_000_000_000):
        raise FixtureRefused()


def run_loan(binding, internal_intent, *, case, endpoint, peer_pidfd, cutoff_ns):
    """Return an unpublished display only after read, process and channel retirement."""
    if os.getpid() != 1 or not live_and_empty(endpoint, peer_pidfd):
        case.invalidate()
        raise FixtureRefused()
    frame = json.dumps(internal_intent, ensure_ascii=True, separators=(",", ":")).encode("ascii") + b"\n"
    if not 0 < len(frame) <= MAX_FRAME:
        case.invalidate()
        raise FixtureRefused()
    with ExitStack() as stack:
        request, submit = _pipe(stack)
        ack, reply = _pipe(stack)
        display, deliver = _pipe(stack)
        controller_pid = os.getpid()
        pid = os.fork()
        if pid == 0:
            _child(binding, controller_pid, request.descriptor, reply.descriptor, deliver.descriptor)
        pidfd = None
        reaped = False
        try:
            pidfd = os.pidfd_open(pid)
            stack.callback(os.close, pidfd)
            request.close()
            reply.close()
            deliver.close()
            os.set_blocking(submit.descriptor, False)
            if len(frame) > os.fpathconf(submit.descriptor, "PC_PIPE_BUF"):
                raise FixtureRefused()
            if os.write(submit.descriptor, frame) != len(frame):
                raise FixtureRefused()
            result = _read_display(display.descriptor, endpoint, peer_pidfd, cutoff_ns)
            _child_finished(pidfd, cutoff_ns)
            retired = os.waitid(os.P_PIDFD, pidfd, os.WEXITED)
            reaped = True
            if retired.si_pid != pid or retired.si_code != os.CLD_EXITED or retired.si_status != 0:
                raise FixtureRefused()
            if os.read(ack.descriptor, 1) or not live_and_empty(endpoint, peer_pidfd):
                raise FixtureRefused()
            return result
        except BaseException:
            case.invalidate()
            # EOF asks the real child owner to cancel before exact forced retirement.
            submit.close()
            raise
        finally:
            if not reaped:
                _reap_failure(pid, pidfd)
