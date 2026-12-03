"""Minimal untrusted sandbox loopback TCP -> Unix socket byte forwarder."""

from __future__ import annotations

from contextlib import suppress
import os
from pathlib import Path
import select
import socket
import threading
import time

DEFAULT_SHIM_MAX_CONNS = 64
DEFAULT_SHIM_IDLE_TIMEOUT_S = 60.0


def sendall_bounded(
    dst: socket.socket,
    data: bytes,
    idle_timeout_s: float,
    stop_event: threading.Event,
) -> bool:
    """Write all bytes to dst using select() readiness polling bounded by idle_timeout_s and stop_event."""
    view = memoryview(data)
    sent = 0
    deadline = time.monotonic() + idle_timeout_s
    while sent < len(view) and not stop_event.is_set():
        left = deadline - time.monotonic()
        if left <= 0:
            return False
        _, writable, _ = select.select([], [dst], [], min(0.1, left))
        if not writable:
            continue
        written = dst.send(view[sent:])
        if written <= 0:
            return False
        sent += written
    return sent == len(view)


def splice_streams(
    client_sock: socket.socket,
    uds_sock: socket.socket,
    idle_timeout_s: float,
    stop_event: threading.Event,
) -> None:
    """Bidirectionally splice two connected sockets until EOF, idle timeout, or stop_event."""
    last_activity = time.monotonic()
    sockets = [client_sock, uds_sock]
    while not stop_event.is_set():
        if time.monotonic() - last_activity > idle_timeout_s:
            return
        ready, _, _ = select.select(sockets, [], [], 0.1)
        if not ready:
            continue
        for src in ready:
            dst = uds_sock if src is client_sock else client_sock
            data = src.recv(65536)
            if not data or not sendall_bounded(dst, data, idle_timeout_s, stop_event):
                return
            last_activity = time.monotonic()


_splice_pair = splice_streams


class LoopbackUdsShim:
    """Untrusted in-sandbox loopback TCP proxy forwarding bytes verbatim to /run/egress/relay.sock."""

    def __init__(
        self,
        relay_sock_path: Path,
        listen_host: str = "127.0.0.1",
        listen_port: int = 0,
        max_conns: int = DEFAULT_SHIM_MAX_CONNS,
        idle_timeout_s: float = DEFAULT_SHIM_IDLE_TIMEOUT_S,
    ) -> None:
        if max_conns <= 0:
            raise ValueError("max_conns must be positive")
        if idle_timeout_s <= 0:
            raise ValueError("idle_timeout_s must be positive")
        self._relay_sock_path = relay_sock_path
        self._listen_host = listen_host
        self._listen_port = listen_port
        self._idle_timeout_s = idle_timeout_s
        self._slots = threading.BoundedSemaphore(max_conns)
        self._stop = threading.Event()
        self._srv: socket.socket | None = None
        self._thread: threading.Thread | None = None
        self._active_lock = threading.Lock()
        self._active_socks: set[socket.socket] = set()

    @property
    def bound_port(self) -> int:
        """Return the bound loopback TCP port."""
        if self._srv is None:
            raise RuntimeError("shim is not started")
        return int(self._srv.getsockname()[1])

    def start(self) -> int:
        """Bind loopback listener and launch accept thread. Returns bound port."""
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind((self._listen_host, self._listen_port))
        srv.listen(64)
        srv.settimeout(0.2)
        self._srv = srv
        self._thread = threading.Thread(target=self._accept_loop, name="oc-egress-shim", daemon=True)
        self._thread.start()
        return self.bound_port

    def _accept_loop(self) -> None:
        srv = self._srv
        if srv is None:
            return
        while not self._stop.is_set():
            try:
                client_sock, _ = srv.accept()
            except TimeoutError:
                continue
            except OSError:
                break
            if not self._slots.acquire(blocking=False):
                client_sock.close()
                continue
            worker = threading.Thread(
                target=self._handle_client,
                args=(client_sock,),
                name="oc-egress-shim-conn",
                daemon=True,
            )
            try:
                worker.start()
            except BaseException:
                with suppress(OSError):
                    client_sock.close()
                self._slots.release()
                raise

    def _register(self, sock: socket.socket) -> None:
        with self._active_lock:
            self._active_socks.add(sock)

    def _unregister_and_close(self, sock: socket.socket) -> None:
        with self._active_lock:
            self._active_socks.discard(sock)
        with suppress(OSError):
            sock.shutdown(socket.SHUT_RDWR)
        with suppress(OSError):
            sock.close()

    def _handle_client(self, client_sock: socket.socket) -> None:
        uds_sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self._register(client_sock)
        self._register(uds_sock)
        try:
            uds_sock.settimeout(5.0)
            uds_sock.connect(os.fspath(self._relay_sock_path))
            splice_streams(client_sock, uds_sock, self._idle_timeout_s, self._stop)
        except OSError:
            return
        finally:
            self._unregister_and_close(uds_sock)
            self._unregister_and_close(client_sock)
            self._slots.release()

    def stop(self) -> None:
        """Stop accepting and close all active forwarded sockets."""
        self._stop.set()
        if self._srv is not None:
            with suppress(OSError):
                self._srv.close()
            self._srv = None
        with self._active_lock:
            socks = list(self._active_socks)
        for sock in socks:
            # Shutdown only: worker thread's finally block owns sock.close() (no FD-reuse race)
            with suppress(OSError):
                sock.shutdown(socket.SHUT_RDWR)
        if self._thread is not None:
            self._thread.join(timeout=2.0)
            self._thread = None
