#!/usr/bin/python3 -IB
"""Unprivileged sandbox-side `claude` shim bridging stdio NDJSON to the isolated loopback relay."""

from collections.abc import Callable, Mapping, Sequence
import contextlib
import json
import os
from pathlib import Path
import select
import socket
import struct
import sys


DEFAULT_ROUTES_PATH = "/etc/oc-claude/routes.json"
MAX_ROUTES_BYTES = 64 * 1024
MAX_OPEN_PAYLOAD_BYTES = 64 * 1024
MAX_FRAME_BYTES = 16 * 1024 * 1024
CONNECT_TIMEOUT_S = 5.0
_FRAME_HDR = struct.Struct("!I")
_ENV_ALLOW_PREFIXES = ("CLAUDE_", "DISABLE_", "ENABLE_", "MAX_MCP_", "ANTHROPIC_", "MCP_")
_ENV_IGNORE_KEYS = frozenset({
    "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY", "no_proxy",
    "SSL_CERT_FILE", "SSL_CERT_DIR", "NODE_EXTRA_CA_CERTS", "NODE_OPTIONS", "LD_LIBRARY_PATH",
})


# OpenCode shows this text in the conversation.
STALE_MODEL_MESSAGE = (
    "route_not_found. This model entry belongs to an earlier session. Open /models and choose the Claude entry "
    "that ends with your account's name."
)


class ShimError(RuntimeError):
    """Typed sandbox shim error (written as a short line to stderr)."""


def _extract_model_arg(argv: Sequence[str]) -> str | None:
    idx = 1
    while idx < len(argv):
        tok = argv[idx]
        if tok.startswith("--model="):
            return tok.split("=", 1)[1]
        if tok == "--model" and idx + 1 < len(argv):
            return argv[idx + 1]
        idx += 1
    return None


def load_route(routes_path: str | Path, model_id: str | None) -> tuple[int, str]:
    """Resolve (loopback_port, worker_token) from read-only host-mounted routes.json."""
    try:
        raw = Path(routes_path).read_bytes()
    except OSError:
        raise ShimError("routes_unavailable") from None
    if len(raw) > MAX_ROUTES_BYTES:
        raise ShimError("routes_too_large")
    try:
        data = json.loads(raw.decode("utf-8", errors="strict"))
    except ValueError:
        raise ShimError("routes_invalid_json") from None
    if not isinstance(data, dict):
        raise ShimError("routes_invalid_shape")
    models = data.get("models")
    entry = models.get(model_id) if (model_id is not None and isinstance(models, dict)) else data.get("default_route")
    if not isinstance(entry, dict):
        raise ShimError(STALE_MODEL_MESSAGE)
    port = entry.get("port")
    token = entry.get("worker_token")
    if type(port) is not int or not 1 <= port <= 65535 or type(token) is not str or not token:
        raise ShimError("route_entry_invalid")
    return port, token


def build_open_payload(
    *, worker_token: str, argv: Sequence[str], cwd: str, env: Mapping[str, str],
) -> bytes:
    """Serialize the single bounded binary open frame sent to the host broker."""
    forwarded_env = {
        k: v for k, v in env.items()
        if isinstance(k, str) and isinstance(v, str) and (
            k.startswith(_ENV_ALLOW_PREFIXES) or k in _ENV_IGNORE_KEYS
        )
    }
    payload = json.dumps(
        {"worker_token": worker_token, "argv": list(argv), "cwd": cwd, "env": forwarded_env},
        ensure_ascii=True, separators=(",", ":"), allow_nan=False,
    ).encode("utf-8")
    if len(payload) > MAX_OPEN_PAYLOAD_BYTES:
        raise ShimError("open_payload_too_large")
    return _FRAME_HDR.pack(len(payload)) + payload


def _drain_stdin_lines(buf: bytearray, out_sock_buf: bytearray) -> None:
    if len(buf) > MAX_FRAME_BYTES and b"\n" not in buf:
        raise ShimError("stdin_line_too_large")
    while b"\n" in buf:
        idx = buf.index(b"\n") + 1
        line = bytes(buf[:idx])
        del buf[:idx]
        if len(line) > MAX_FRAME_BYTES:
            raise ShimError("stdin_line_too_large")
        out_sock_buf.extend(_FRAME_HDR.pack(len(line)))
        out_sock_buf.extend(line)


def _drain_sock_frames(buf: bytearray, out_stdout_buf: bytearray) -> None:
    while len(buf) >= 4:
        frame_len = _FRAME_HDR.unpack_from(buf, 0)[0]
        if frame_len == 0 or frame_len > MAX_FRAME_BYTES:
            raise ShimError("relay_frame_invalid")
        if len(buf) < 4 + frame_len:
            return
        out_stdout_buf.extend(buf[4 : 4 + frame_len])
        del buf[: 4 + frame_len]


def _flush_fd(fd: int, buf: bytearray) -> bool:
    try:
        sent = os.write(fd, buf)
    except BlockingIOError:
        return True
    except OSError:
        buf.clear()
        return False
    del buf[:sent]
    return True


def _flush_sock(sock: socket.socket, buf: bytearray) -> bool:
    try:
        sent = sock.send(buf)
    except BlockingIOError:
        return True
    except OSError:
        buf.clear()
        return False
    del buf[:sent]
    return True


def _read_stdin_chunk(stdin_fd: int, in_buf: bytearray, to_sock: bytearray) -> bool:
    try:
        chunk = os.read(stdin_fd, 65_536)
    except BlockingIOError:
        return True
    except OSError:
        return False
    if not chunk:
        if in_buf:
            in_buf.append(10)
            _drain_stdin_lines(in_buf, to_sock)
        return False
    in_buf.extend(chunk)
    _drain_stdin_lines(in_buf, to_sock)
    return True


def _read_sock_chunk(sock: socket.socket, sock_in_buf: bytearray, to_stdout: bytearray) -> bool:
    try:
        chunk = sock.recv(65_536)
    except BlockingIOError:
        return True
    except OSError:
        return False
    if not chunk:
        return False
    sock_in_buf.extend(chunk)
    _drain_sock_frames(sock_in_buf, to_stdout)
    return True


def _maybe_shutdown_write(sock: socket.socket, *, stdin_open: bool, to_sock: bytearray, closed: bool) -> bool:
    if not closed and not stdin_open and not to_sock:
        with contextlib.suppress(OSError):
            sock.shutdown(socket.SHUT_WR)
        return True
    return closed


def _build_shim_select_lists(
    stdin_fd: int, stdout_fd: int, sock_fd: int, *,
    stdin_open: bool, sock_open: bool, to_sock: bytearray, to_stdout: bytearray,
) -> tuple[list[int], list[int]]:
    rlist = ([stdin_fd] if stdin_open and not to_sock else []) + ([sock_fd] if sock_open and not to_stdout else [])
    wlist = ([sock_fd] if sock_open and to_sock else []) + ([stdout_fd] if to_stdout else [])
    return rlist, wlist


def _pump_shim_loop(
    sock: socket.socket,
    *,
    stdin_fd: int,
    stdout_fd: int,
    select_fn: Callable[..., tuple[list[int], list[int], list[int]]],
    poll_timeout_s: float,
) -> int:
    os.set_blocking(stdin_fd, False)
    os.set_blocking(stdout_fd, False)
    sock.setblocking(False)
    sock_fd = sock.fileno()
    in_buf, sock_in_buf = bytearray(), bytearray()
    to_sock, to_stdout = bytearray(), bytearray()
    stdin_open = sock_open = True
    sock_wr_closed = False
    while sock_open or to_stdout:
        sock_wr_closed = _maybe_shutdown_write(sock, stdin_open=stdin_open, to_sock=to_sock, closed=sock_wr_closed)
        rlist, wlist = _build_shim_select_lists(
            stdin_fd, stdout_fd, sock_fd,
            stdin_open=stdin_open, sock_open=sock_open, to_sock=to_sock, to_stdout=to_stdout,
        )
        r_ready, w_ready, _ = select_fn(rlist, wlist, [], poll_timeout_s)
        if sock_fd in w_ready and to_sock and not _flush_sock(sock, to_sock):
            sock_open = False
        if stdout_fd in w_ready and to_stdout and not _flush_fd(stdout_fd, to_stdout):
            return 1
        if stdin_fd in r_ready:
            stdin_open = _read_stdin_chunk(stdin_fd, in_buf, to_sock)
        if sock_fd in r_ready:
            sock_open = _read_sock_chunk(sock, sock_in_buf, to_stdout)
    return 1 if sock_in_buf else 0


def run_shim(
    argv: Sequence[str],
    *,
    env: Mapping[str, str],
    cwd: str,
    routes_path: str | Path = DEFAULT_ROUTES_PATH,
    stdin_fd: int = 0,
    stdout_fd: int = 1,
    connect_fn: Callable[[tuple[str, int], float], socket.socket] = socket.create_connection,
    select_fn: Callable[..., tuple[list[int], list[int], list[int]]] = select.select,
    poll_timeout_s: float = 0.05,
) -> int:
    """Connect to the slot loopback relay, send open frame, and bridge NDJSON until EOF."""
    port, token = load_route(routes_path, _extract_model_arg(argv))
    open_frame = build_open_payload(worker_token=token, argv=argv, cwd=cwd, env=env)
    try:
        sock = connect_fn(("127.0.0.1", port), CONNECT_TIMEOUT_S)
    except OSError:
        raise ShimError("relay_connect_failed") from None
    try:
        sock.sendall(open_frame)
        return _pump_shim_loop(sock, stdin_fd=stdin_fd, stdout_fd=stdout_fd, select_fn=select_fn, poll_timeout_s=poll_timeout_s)
    finally:
        sock.close()


def main(
    argv: Sequence[str] | None = None,
    *,
    env: Mapping[str, str] | None = None,
    cwd: str | None = None,
    routes_path: str | Path = DEFAULT_ROUTES_PATH,
    stdin_fd: int = 0,
    stdout_fd: int = 1,
    stderr_stream=None,
    connect_fn: Callable[[tuple[str, int], float], socket.socket] = socket.create_connection,
) -> int:
    err_out = sys.stderr if stderr_stream is None else stderr_stream
    try:
        return run_shim(
            sys.argv if argv is None else argv,
            env=os.environ if env is None else env,
            cwd=os.getcwd() if cwd is None else cwd,
            routes_path=routes_path,
            stdin_fd=stdin_fd,
            stdout_fd=stdout_fd,
            connect_fn=connect_fn,
        )
    except ShimError as exc:
        err_out.write(f"oc-claude shim error: {exc}\n")
        return 2


if __name__ == "__main__":
    status = main()
    if status:
        sys.stderr.flush()
    os._exit(status)
