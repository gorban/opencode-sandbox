"""Minimal untrusted sandbox loopback TCP -> Unix socket byte forwarder."""

from __future__ import annotations

import argparse
from contextlib import suppress
import os
from pathlib import Path
import secrets
import select
import signal
import socket
import sys
import threading
import time
from typing import Any, Sequence

DEFAULT_SHIM_MAX_CONNS = 64
DEFAULT_SHIM_IDLE_TIMEOUT_S = 60.0
_SPLICE_BUF_BYTES = 65536


def _send_chunk_nonblocking(dst: socket.socket, chunk: memoryview) -> int | None:
    try:
        return dst.send(chunk)
    except BlockingIOError:
        return None


def _sendall_nonblocking(
    dst: socket.socket,
    data: bytes,
    idle_timeout_s: float,
    stop_event: threading.Event,
) -> bool:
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
        written = _send_chunk_nonblocking(dst, view[sent:])
        if written is None:
            continue
        if written <= 0:
            return False
        sent += written
    return sent == len(view)


def sendall_bounded(
    dst: socket.socket,
    data: bytes,
    idle_timeout_s: float,
    stop_event: threading.Event,
) -> bool:
    """Write all bytes to dst non-blockingly using select() bounded by idle_timeout_s and stop_event."""
    prev_timeout = dst.gettimeout()
    dst.setblocking(False)
    try:
        return _sendall_nonblocking(dst, data, idle_timeout_s, stop_event)
    finally:
        with suppress(OSError):
            dst.settimeout(prev_timeout)


def _half_close_write(sock: socket.socket) -> None:
    with suppress(OSError):
        sock.shutdown(socket.SHUT_WR)


def _splice_read(
    src: socket.socket,
    dst: socket.socket,
    buf: bytearray,
    read_open: list[bool],
    write_open: list[bool],
    idx: int,
) -> bool:
    try:
        chunk = src.recv(_SPLICE_BUF_BYTES)
    except BlockingIOError:
        return False
    if not chunk:
        read_open[idx] = False
        _half_close_write(dst)
        write_open[idx] = False
        return True
    buf.extend(chunk)
    return True


def _splice_write(
    dst: socket.socket,
    buf: bytearray,
    read_open: list[bool],
    write_open: list[bool],
    idx: int,
) -> bool:
    try:
        written = dst.send(buf)
    except BlockingIOError:
        return False
    if written <= 0:
        buf.clear()
        read_open[idx] = False
        write_open[idx] = False
        return False
    del buf[:written]
    return True


def _splice_ready_lists(
    pairs: tuple[tuple[socket.socket, socket.socket], tuple[socket.socket, socket.socket]],
    bufs: list[bytearray],
    read_open: list[bool],
    write_open: list[bool],
) -> tuple[list[socket.socket], list[socket.socket]]:
    rlist = [pairs[i][0] for i in (0, 1) if read_open[i] and write_open[i] and not bufs[i]]
    wlist = [pairs[i][1] for i in (0, 1) if write_open[i] and bufs[i]]
    return rlist, wlist


def _splice_step(
    pairs: tuple[tuple[socket.socket, socket.socket], tuple[socket.socket, socket.socket]],
    bufs: list[bytearray],
    read_open: list[bool],
    write_open: list[bool],
    timeout_s: float,
) -> bool:
    rlist, wlist = _splice_ready_lists(pairs, bufs, read_open, write_open)
    ready_r, ready_w, _ = select.select(rlist, wlist, [], timeout_s)
    if not ready_r and not ready_w:
        return False
    progressed = False
    for i in (0, 1):
        src, dst = pairs[i]
        if src in ready_r and _splice_read(src, dst, bufs[i], read_open, write_open, i):
            progressed = True
        if dst in ready_w and bufs[i] and _splice_write(dst, bufs[i], read_open, write_open, i):
            progressed = True
    return progressed


def splice_streams(
    client_sock: socket.socket,
    uds_sock: socket.socket,
    idle_timeout_s: float,
    stop_event: threading.Event,
    *,
    initial_a_to_b: bytes = b"",
    initial_b_to_a: bytes = b"",
) -> None:
    """Full-duplex, half-close-preserving non-blocking splice bounded by idle_timeout_s and stop_event."""
    client_sock.setblocking(False)
    uds_sock.setblocking(False)
    pairs = ((client_sock, uds_sock), (uds_sock, client_sock))
    bufs = [bytearray(initial_a_to_b), bytearray(initial_b_to_a)]
    read_open = [True, True]
    write_open = [True, True]
    last_activity = time.monotonic()
    while not stop_event.is_set() and (write_open[0] or write_open[1]):
        elapsed = time.monotonic() - last_activity
        if elapsed > idle_timeout_s:
            return
        step_timeout = min(0.1, max(0.0, idle_timeout_s - elapsed))
        if _splice_step(pairs, bufs, read_open, write_open, step_timeout):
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

    def _configure_listener(self, srv: socket.socket) -> threading.Thread:
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind((self._listen_host, self._listen_port))
        srv.listen(64)
        srv.settimeout(0.2)
        self._srv = srv
        thread = threading.Thread(target=self._accept_loop, name="oc-egress-shim", daemon=True)
        thread.start()
        return thread

    def start(self) -> int:
        """Bind loopback listener and launch accept thread. Returns bound port."""
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            self._thread = self._configure_listener(srv)
        except BaseException:
            self._srv = None
            srv.close()
            raise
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


READY_DIR = Path("/run/shim-ready")
READY_FILENAME = "ready"


def _write_ready_file(ready_dir: Path, port: int) -> None:
    dir_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | getattr(os, "O_NOFOLLOW", 0)
    dir_fd = os.open(os.fspath(ready_dir), dir_flags)
    try:
        tmp_name = f".{READY_FILENAME}.tmp.{os.getpid()}.{secrets.token_hex(8)}"
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(tmp_name, flags, 0o600, dir_fd=dir_fd)
        stream = None
        try:
            stream = os.fdopen(fd, "wb")
            with stream:
                os.fchmod(stream.fileno(), 0o600)
                stream.write(f"{port}\n".encode("ascii"))
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(tmp_name, READY_FILENAME, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
        except BaseException:
            if stream is None:
                with suppress(OSError):
                    os.close(fd)
            with suppress(OSError):
                os.unlink(tmp_name, dir_fd=dir_fd)
            raise
    finally:
        os.close(dir_fd)


def main(argv: Sequence[str] | None = None, *, ready_dir: Path | None = None) -> int:
    """Run the untrusted loopback TCP -> relay UDS shim until signalled."""
    parser = argparse.ArgumentParser(prog="oc_egress.shim")
    parser.add_argument("--relay-sock", required=True)
    parser.add_argument("--listen-port", type=int, default=0)
    parser.add_argument("--ready-file", default=None)
    args = parser.parse_args(argv)
    if not (0 <= args.listen_port <= 65535):
        raise ValueError("listen-port must be between 0 and 65535")
    target_dir = READY_DIR if ready_dir is None else ready_dir
    expected_ready = os.fspath(target_dir / READY_FILENAME)
    if args.ready_file is not None and args.ready_file != expected_ready:
        raise ValueError(f"ready-file must be {expected_ready!r}")
    stop_event = threading.Event()
    previous: dict[int, Any] = {}
    for sig in (signal.SIGTERM, signal.SIGINT):
        previous[int(sig)] = signal.signal(sig, lambda _signum, _frame: stop_event.set())
    shim = LoopbackUdsShim(Path(args.relay_sock), listen_host="127.0.0.1", listen_port=args.listen_port)
    try:
        try:
            port = shim.start()
            if args.ready_file is not None:
                _write_ready_file(target_dir, port)
            sys.stdout.write(f"READY port={port}\n")
            sys.stdout.flush()
            while not stop_event.is_set():
                stop_event.wait(timeout=0.5)
        finally:
            shim.stop()
    finally:
        for sig, handler in previous.items():
            signal.signal(sig, handler)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
