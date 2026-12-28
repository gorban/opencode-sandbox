"""Carry a bounded native loopback connection to its private Unix connector."""

from contextlib import suppress
import os
from pathlib import Path
import select
import socket
import subprocess
import sys
from threading import Event, Semaphore, Thread
import time


_BLOCK = 16 * 1024
_WIRE_LIMIT = 512 * 1024
_INFERENCE_WIRE_LIMIT = 4 * 1024 * 1024 + 524_288
_MCP_WIRE_LIMIT = 512 * 1024
_MCP_PUMP_DEADLINE_S = 650.0
_MAX_INFERENCE_CONNECTIONS = 4096
_MAX_MCP_CONNECTIONS = 4096
_MAX_MCP_CONCURRENT = 8
_CONNECTOR = "/run/oc-transport/metadata.sock"
_LIFELINE = "/run/oc-transport/lifeline.sock"
_MCP_CONNECTOR = "/run/oc-transport/mcp.sock"
_NO_PROXY_HOSTS = "127.0.0.1,localhost"
_ENTRYPOINT = "/run/oc-native/agy_acp_server.par"
_UID_FLAG = "--uid="
_METADATA_SHIM = "/run/oc-native/metadata-proxy.py"
_INFERENCE_SHIM = "/run/oc-transport/metadata-proxy.py"


class NativeProxyError(RuntimeError):
    """The private native proxy failed to complete one bounded connection."""


def _parse_cap_eff(status_text: str) -> int:
    for line in status_text.splitlines():
        if line.startswith("CapEff:"):
            raw = line.split(":", 1)[1].strip()
            if not raw:
                break
            try:
                return int(raw, 16)
            except ValueError:
                break
    raise NativeProxyError("Google native namespace capability status is unreadable")


def _parse_net_interfaces(dev_text: str) -> tuple[str, ...]:
    lines = dev_text.splitlines()
    if len(lines) < 3:
        raise NativeProxyError("Google native namespace interface table is unreadable")
    names = []
    for line in lines[2:]:
        if ":" not in line:
            raise NativeProxyError("Google native namespace interface table is malformed")
        names.append(line.split(":", 1)[0].strip())
    return tuple(names)


def verify_namespace_isolation(*, proc_root: Path = Path("/proc")) -> None:
    """Confirm empty effective capabilities, loopback-only interfaces, and no routes before vendor start."""
    try:
        status_text = (proc_root / "self" / "status").read_text(encoding="ascii")
        dev_text = (proc_root / "net" / "dev").read_text(encoding="ascii")
        route_text = (proc_root / "net" / "route").read_text(encoding="ascii")
    except (OSError, UnicodeDecodeError):
        raise NativeProxyError("Google native namespace procfs verification is unavailable") from None
    if _parse_cap_eff(status_text) != 0:
        raise NativeProxyError("Google native namespace retained effective capabilities")
    if set(_parse_net_interfaces(dev_text)) != {"lo"}:
        raise NativeProxyError("Google native namespace exposed a non-loopback network interface")
    route_all = route_text.splitlines()
    if not route_all or not route_all[0].startswith("Iface"):
        raise NativeProxyError("Google native namespace route table is unreadable")
    if any(line.strip() for line in route_all[1:]):
        raise NativeProxyError("Google native namespace exposed active network routes")


def _time_left(deadline):
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise NativeProxyError("Google native connector deadline expired")
    return remaining


def _pump_slice_timeout(deadline: float, stop_event: Event | None) -> float:
    left = _time_left(deadline)
    return min(0.2, left) if stop_event is not None else left


def _pump(local, broker, deadline, *, wire_limit=None, stop_event=None):
    limit = _WIRE_LIMIT if wire_limit is None else wire_limit
    peers = {local: broker, broker: local}
    remaining = dict.fromkeys(peers, limit)
    while peers:
        if stop_event is not None and stop_event.is_set():
            return
        readable, _, _ = select.select(tuple(peers), (), (), _pump_slice_timeout(deadline, stop_event))
        for source in readable:
            target = peers[source]
            source.settimeout(min(2, _time_left(deadline)))
            data = source.recv(min(_BLOCK, remaining[source] + 1))
            if not data:
                target.shutdown(socket.SHUT_WR)
                del peers[source]
                continue
            remaining[source] -= len(data)
            if remaining[source] < 0:
                raise NativeProxyError("Google native connector exceeded its byte limit")
            target.settimeout(min(2, _time_left(deadline)))
            target.sendall(data)


def open_loopback_proxy(*, backlog=1):
    """Bind only inside the native network namespace, before starting the child."""
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM | socket.SOCK_CLOEXEC)
    try:
        listener.bind(("127.0.0.1", 0))
        listener.listen(backlog)
    except OSError:
        listener.close()
        raise NativeProxyError("Google native loopback proxy is unavailable") from None
    return listener


def relay_connection(listener, connector, deadline, *, wire_limit=None):
    """Relay one native stream to the fixed Unix mount, without DNS or outbound TCP."""
    try:
        listener.settimeout(_time_left(deadline))
        local, _ = listener.accept()
        with local, socket.socket(socket.AF_UNIX, socket.SOCK_STREAM | socket.SOCK_CLOEXEC) as broker:
            broker.settimeout(min(2, _time_left(deadline)))
            broker.connect(str(connector))
            _pump(local, broker, deadline, wire_limit=wire_limit)
    except OSError:
        raise NativeProxyError("Google native connector did not settle") from None


def monitor_lifeline(lifeline_sock, on_disconnect, stop_event):
    """Watch the host broker's Unix-socket lifeline and trigger immediate child kill on EOF/HUP."""
    poll = select.poll()
    poll.register(lifeline_sock.fileno(), select.POLLIN | select.POLLHUP | select.POLLERR | select.POLLNVAL)
    while not stop_event.is_set():
        events = poll.poll(100)
        if not events:
            continue
        mask = events[0][1]
        if mask & (select.POLLHUP | select.POLLERR | select.POLLNVAL):
            on_disconnect()
            return
        if mask & select.POLLIN:
            try:
                data = lifeline_sock.recv(1)
            except OSError:
                data = b""
            if not data:
                on_disconnect()
                return


def _serve_inference_loopback(listener, stop_event, failed):
    count = 0
    while not stop_event.is_set() and count < _MAX_INFERENCE_CONNECTIONS:
        listener.settimeout(0.2)
        try:
            local, _ = listener.accept()
        except TimeoutError:
            continue
        except OSError:
            if not stop_event.is_set():
                failed.set()
            return
        count += 1
        try:
            deadline = time.monotonic() + 200.0
            with local, socket.socket(socket.AF_UNIX, socket.SOCK_STREAM | socket.SOCK_CLOEXEC) as broker:
                broker.settimeout(2.0)
                broker.connect(_CONNECTOR)
                _pump(local, broker, deadline, wire_limit=_INFERENCE_WIRE_LIMIT)
        except (NativeProxyError, OSError):
            if not stop_event.is_set():
                failed.set()
            return


def _relay_mcp_one(local, stop_event: Event, slots: Semaphore) -> None:
    try:
        deadline = time.monotonic() + _MCP_PUMP_DEADLINE_S
        with local, socket.socket(socket.AF_UNIX, socket.SOCK_STREAM | socket.SOCK_CLOEXEC) as broker:
            broker.settimeout(2.0)
            broker.connect(_MCP_CONNECTOR)
            _pump(local, broker, deadline, wire_limit=_MCP_WIRE_LIMIT, stop_event=stop_event)
    except (NativeProxyError, OSError):
        # Per-connection close (including session/cancel socket abort) retires only this connection.
        return
    finally:
        slots.release()


def _serve_mcp_loopback(listener, stop_event: Event) -> None:
    slots = Semaphore(_MAX_MCP_CONCURRENT)
    count = 0
    while not stop_event.is_set() and count < _MAX_MCP_CONNECTIONS:
        listener.settimeout(0.2)
        try:
            local, _ = listener.accept()
        except TimeoutError:
            continue
        except OSError:
            return
        if not slots.acquire(blocking=False):
            with suppress(OSError):
                local.close()
            continue
        count += 1
        Thread(target=_relay_mcp_one, args=(local, stop_event, slots), daemon=True).start()


def _start_optional_mcp_relay(lifeline, stop_event: Event):
    if not os.path.exists(_MCP_CONNECTOR):
        return None
    mcp_listener = open_loopback_proxy(backlog=8)
    try:
        port = mcp_listener.getsockname()[1]
        lifeline.sendall(f"{port}\n".encode("ascii"))
    except OSError:
        mcp_listener.close()
        raise NativeProxyError("Google native MCP port handoff failed") from None
    Thread(target=_serve_mcp_loopback, args=(mcp_listener, stop_event), daemon=True).start()
    return mcp_listener


def _run_inference():
    """Run inside bubblewrap with a Unix-socket lifeline and multi-connection bounded relay."""
    verify_namespace_isolation()
    stop_event = Event()
    failed = Event()
    mcp_listener = None
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM | socket.SOCK_CLOEXEC) as lifeline:
        lifeline.settimeout(5.0)
        lifeline.connect(_LIFELINE)
        mcp_listener = _start_optional_mcp_relay(lifeline, stop_event)
        try:
            with open_loopback_proxy(backlog=8) as listener:
                proxy = f"http://127.0.0.1:{listener.getsockname()[1]}"
                extra_env = dict.fromkeys(("HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy"), proxy)
                if mcp_listener is not None:
                    extra_env["NO_PROXY"] = _NO_PROXY_HOSTS
                    extra_env["no_proxy"] = _NO_PROXY_HOSTS
                environment = os.environ | extra_env
                process = subprocess.Popen(
                    [_ENTRYPOINT, _UID_FLAG], env=environment, close_fds=True, stderr=subprocess.DEVNULL,
                )

                def on_lifeline_drop():
                    failed.set()
                    stop_event.set()
                    if process.poll() is None:
                        process.kill()

                life_thread = Thread(target=monitor_lifeline, args=(lifeline, on_lifeline_drop, stop_event), daemon=True)
                relay_thread = Thread(target=_serve_inference_loopback, args=(listener, stop_event, failed), daemon=True)
                life_thread.start()
                relay_thread.start()
                try:
                    while process.poll() is None:
                        if failed.wait(0.1):
                            raise NativeProxyError("Google native inference relay retired")
                    return 1 if failed.is_set() else process.returncode
                finally:
                    stop_event.set()
                    if process.poll() is None:
                        process.kill()
                        process.wait(timeout=2)
        finally:
            stop_event.set()
            if mcp_listener is not None:
                with suppress(OSError):
                    mcp_listener.close()


def _valid_invocation(entrypoint: str, mode: str) -> bool:
    if mode == "inference":
        return entrypoint == _INFERENCE_SHIM
    return entrypoint == _METADATA_SHIM and mode in {"enroll", "cold", "signed-out"}


def _serve_loopback(listener, deadline, exchanges, failed):
    try:
        for _ in range(exchanges):
            relay_connection(listener, _CONNECTOR, deadline)
    except NativeProxyError:
        failed.set()


def _run_metadata(mode):
    """Run inside bubblewrap. Connect only to the already-owned metadata socket."""
    verify_namespace_isolation()
    deadline = time.monotonic() + (195 if mode == "enroll" else 24)
    exchanges = 2 if mode == "enroll" else 3
    failed = Event()
    with open_loopback_proxy() as listener:
        proxy = f"http://127.0.0.1:{listener.getsockname()[1]}"
        environment = os.environ | dict.fromkeys(("HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy"), proxy)
        process = subprocess.Popen([_ENTRYPOINT, _UID_FLAG], env=environment, close_fds=True, stderr=subprocess.DEVNULL)
        worker = Thread(target=_serve_loopback, args=(listener, deadline, exchanges, failed), daemon=True)
        worker.start()
        try:
            while process.poll() is None:
                if failed.wait(min(.1, _time_left(deadline))):
                    raise NativeProxyError("Google native metadata relay retired early")
            return 1 if failed.is_set() else process.returncode
        finally:
            if process.poll() is None:
                process.kill()
                process.wait(timeout=2)


def _run_signed_out():
    """Verify namespace isolation inside bubblewrap before executing the signed-out vendor binary."""
    verify_namespace_isolation()
    os.execv(_ENTRYPOINT, [_ENTRYPOINT, _UID_FLAG])


if __name__ == "__main__":
    try:
        entrypoint, mode = sys.argv
        if not _valid_invocation(entrypoint, mode):
            raise NativeProxyError("Invalid private Google metadata relay mode")
        if mode == "signed-out":
            _run_signed_out()
        if mode == "inference":
            raise SystemExit(_run_inference())
        raise SystemExit(_run_metadata(mode))
    except (NativeProxyError, OSError, ValueError, subprocess.TimeoutExpired):
        raise SystemExit(1) from None
