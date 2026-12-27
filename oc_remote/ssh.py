"""Hardened OpenSSH transport, DNS pinning, and SSH agent/Keeper PTY lifecycle."""

import base64
from collections.abc import Callable, Collection, Iterator, Mapping, Sequence
from contextlib import contextmanager, suppress
from dataclasses import dataclass
import ipaddress
import os
from pathlib import Path
import pty
import re
import select
import shlex
import signal
import socket
import stat
import subprocess
import threading
import time

from .config import (
    RemoteConfigError,
    RemoteProfile,
    validate_instance_name,
    walk_trusted_path,
)


_DEFAULT_SSH_BIN = "/usr/bin/ssh"
_DEFAULT_SSH_ADD_BIN = "/usr/bin/ssh-add"
_DEFAULT_PODMAN_BIN = "/usr/bin/podman"
_PODMAN_BIN_RE = re.compile(r"\A/[A-Za-z0-9._/-]+\Z", re.ASCII)
_TERM_RE = re.compile(r"\A[A-Za-z0-9][A-Za-z0-9._+-]{0,63}\Z", re.ASCII)
_SYSTEM_PATH = "/usr/bin:/bin"
_OPT_REQUEST_TTY_NO = "RequestTTY=no"
_OPT_CLEAR_FWD_YES = "ClearAllForwardings=yes"
_MAX_REMOTE_SOCK_BYTES = 95
_MAX_PTY_CAPTURE_BYTES = 65_536
_MAX_REMOTE_ERROR_BYTES = 65_536
REMOTE_PYTHON_MISSING = "python3_missing"
REMOTE_PYTHON_MISSING_REASON = "Python 3 is unavailable on the remote host"
_REMOTE_PYTHON_EXEC = "/bin/sh -c " + shlex.quote(
    f"command -v python3 >/dev/null 2>&1 || {{ printf '%s\\n' {REMOTE_PYTHON_MISSING} >&2; exit 127; }}; "
    "exec python3 -IBS -"
)
_BUNDLE_HASH_RE = re.compile(r"^[0-9a-f]{64}\Z", re.ASCII)
_SESSION_ID_RE = re.compile(r"^[0-9a-f]{32}\Z", re.ASCII)
_AUTH_SOCK_RE = re.compile(r"SSH_AUTH_SOCK=([^\s;'\"]+)[\s;'\"]")
_EXPIRED_PATTERNS = (
    "not logged in",
    "please login",
    "login required",
    "session expired",
    "re-authenticate",
    "authentication required",
)
_FORBIDDEN_SOCK_CHARS = frozenset(" \t:%'\"\0\r\n")
_BROADCAST_V4 = ipaddress.IPv4Address("255.255.255.255")

_ATTACH_LOADER_TEMPLATE = (
    "import hashlib,os,pathlib,stat,sys\n"
    "sys.dont_write_bytecode=True\n"
    "h={bundle_hash!r}\n"
    "sub={subcmd!r}\n"
    "tid={target_id!r}\n"
    "pbin={podman_bin!r}\n"
    "uid=os.geteuid()\n"
    "def _odir(pfd,name,strict):\n"
    " fd=os.open(name,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC,dir_fd=pfd)\n"
    " st=os.fstat(fd)\n"
    " m=stat.S_IMODE(st.st_mode)\n"
    " if not stat.S_ISDIR(st.st_mode) or st.st_uid!=uid or (m&0o022) or (strict and m!=0o700):\n"
    "  os.close(fd);raise SystemExit('unsafe bundle dir')\n"
    " return fd\n"
    "def _rreg(pfd,name,cap):\n"
    " fd=os.open(name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC,dir_fd=pfd)\n"
    " try:\n"
    "  st=os.fstat(fd)\n"
    "  if not stat.S_ISREG(st.st_mode) or st.st_uid!=uid or (stat.S_IMODE(st.st_mode)&0o022) or st.st_nlink!=1 or st.st_size>cap:\n"
    "   raise SystemExit('bad bundle file')\n"
    "  buf=bytearray()\n"
    "  while True:\n"
    "   ch=os.read(fd,min(65536,cap-len(buf)+1))\n"
    "   if not ch:return bytes(buf)\n"
    "   buf.extend(ch)\n"
    "   if len(buf)>cap:raise SystemExit('oversized bundle file')\n"
    " finally:\n"
    "  os.close(fd)\n"
    "home=pathlib.Path.home()\n"
    "cfd=os.open(home,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC)\n"
    "hst=os.fstat(cfd)\n"
    "if hst.st_uid!=uid or (stat.S_IMODE(hst.st_mode)&0o022):\n"
    " os.close(cfd);raise SystemExit('unsafe home dir')\n"
    "for part,strict in (('.local',False),('share',False),('oc-sandbox-remote',True),('bundles',True),(h,True)):\n"
    " nfd=_odir(cfd,part,strict);os.close(cfd);cfd=nfd\n"
    "try:\n"
    " mdata=_rreg(cfd,'MANIFEST.sha256',131072)\n"
    " if hashlib.sha256(mdata).hexdigest()!=h:raise SystemExit('manifest digest mismatch')\n"
    " expected={{'MANIFEST.sha256'}}\n"
    " verified={{}}\n"
    " for ln in mdata.decode('ascii').splitlines():\n"
    "  d,n=ln.split('  ',1)\n"
    "  parts=n.split('/')\n"
    "  if not n or n.startswith('/') or any(p in ('','.','..') for p in parts):raise SystemExit('bad manifest path')\n"
    "  expected.add(n)\n"
    "  dfd=cfd\n"
    "  opened=[]\n"
    "  try:\n"
    "   for subp in parts[:-1]:\n"
    "    dfd=_odir(dfd,subp,False);opened.append(dfd)\n"
    "   raw=_rreg(dfd,parts[-1],4194304)\n"
    "  finally:\n"
    "   for x in opened:os.close(x)\n"
    "  if hashlib.sha256(raw).hexdigest()!=d:raise SystemExit('bundle file digest mismatch')\n"
    "  verified[n]=raw\n"
    " root=home/'.local'/'share'/'oc-sandbox-remote'/'bundles'/h\n"
    " actual={{p.relative_to(root).as_posix() for p in root.rglob('*') if p.is_symlink() or not p.is_dir()}}\n"
    " if actual!=expected:raise SystemExit('bundle membership mismatch')\n"
    " if 'oc_remote/worker.py' not in verified:raise SystemExit('missing worker entry')\n"
    "finally:\n"
    " os.close(cfd)\n"
    "ns={{'__name__':'__main__','OC_ATTACH_SUBCMD':sub,'OC_ATTACH_TARGET':tid,'OC_PODMAN_BIN':pbin,'OC_VERIFIED_BUNDLE':verified}}\n"
    "exec(compile(verified['oc_remote/worker.py'],'oc_remote/worker.py','exec'),ns)\n"
)


class SshTransportError(RuntimeError):
    """Raised when SSH pinning, agent setup, or transport execution fails."""


@dataclass(frozen=True)
class SshRunResult:
    """Bounded output from a non-interactive SSH exec call."""

    returncode: int
    stdout: bytes
    stderr: bytes


@dataclass(frozen=True)
class ManagedAgent:
    """Verified SSH agent socket for the current remote session."""

    ssh_auth_sock: Path
    mode: str
    pid: int | None


def host_key_alias(host: str, port: int) -> str:
    """Return port-aware HostKeyAlias matching ssh-keygen -F and known_hosts."""
    return host if port == 22 else f"[{host}]:{port}"


def _validate_ip(raw_ip: str, *, allow_test_loopback: bool) -> str:
    if "%" in raw_ip:
        raise SshTransportError("Refusing scoped IPv6 address with '%' token")
    try:
        parsed = ipaddress.ip_address(raw_ip)
    except ValueError as exc:
        raise SshTransportError("Resolved host address is not a valid IP") from exc
    if isinstance(parsed, ipaddress.IPv6Address) and parsed.ipv4_mapped is not None:
        addr: ipaddress.IPv4Address | ipaddress.IPv6Address = parsed.ipv4_mapped
    else:
        addr = parsed
    if addr.is_loopback and not allow_test_loopback:
        raise SshTransportError("Refusing loopback remote SSH target")
    if (
        addr.is_unspecified
        or addr.is_link_local
        or addr.is_multicast
        or addr.is_reserved
        or addr == _BROADCAST_V4
    ):
        raise SshTransportError("Refusing disallowed remote SSH IP address")
    return str(addr)


def resolve_and_pin_host_ip(
    host: str,
    *,
    allow_test_loopback: bool = False,
    resolver: Callable[..., list[tuple[object, ...]]] = socket.getaddrinfo,
) -> str:
    """Resolve host once, validate every returned IP, and pin the first address."""
    if "%" in host:
        raise SshTransportError("Refusing remote host containing '%'")
    try:
        ipaddress.ip_address(host)
    except ValueError:
        pass
    else:
        return _validate_ip(host, allow_test_loopback=allow_test_loopback)
    try:
        records = resolver(host, None, type=socket.SOCK_STREAM)
    except OSError as exc:
        raise SshTransportError("Failed to resolve remote SSH hostname") from exc
    if not records:
        raise SshTransportError("Remote SSH hostname resolved to no addresses")
    validated = [
        _validate_ip(str(rec[4][0]), allow_test_loopback=allow_test_loopback)
        for rec in records
    ]
    return validated[0]


def stripped_ssh_env(
    *,
    home: Path,
    ssh_auth_sock: Path,
    term: str | None = None,
) -> dict[str, str]:
    """Build a minimal deterministic environment for OpenSSH subprocesses."""
    env = {
        "PATH": _SYSTEM_PATH,
        "HOME": str(home),
        "SSH_AUTH_SOCK": str(ssh_auth_sock),
        "LC_ALL": "C",
        "SSH_ASKPASS_REQUIRE": "never",
    }
    if term is not None:
        if not isinstance(term, str) or not _TERM_RE.fullmatch(term):
            raise SshTransportError("TERM must be 1-64 ASCII characters in [A-Za-z0-9._+-]")
        env["TERM"] = term
    return env


def base_ssh_argv(
    profile: RemoteProfile,
    resolved_ip: str,
    *,
    ssh_bin: str = _DEFAULT_SSH_BIN,
) -> list[str]:
    """Build hardened base OpenSSH flags shared by exec, tunnel, and attach profiles."""
    return [
        ssh_bin,
        "-F", "/dev/null",
        "-o", "IdentityAgent=SSH_AUTH_SOCK",
        "-o", "IdentityFile=none",
        "-o", "BatchMode=yes",
        "-o", "PreferredAuthentications=publickey",
        "-o", "ForwardAgent=no",
        "-o", "ForwardX11=no",
        "-o", "PermitLocalCommand=no",
        "-o", "Tunnel=no",
        "-o", "ControlMaster=no",
        "-o", "ControlPath=none",
        "-o", "ControlPersist=no",
        "-o", "ProxyCommand=none",
        "-o", "ProxyJump=none",
        "-o", "StrictHostKeyChecking=yes",
        "-o", f"UserKnownHostsFile={profile.known_hosts_path}",
        "-o", "GlobalKnownHostsFile=/dev/null",
        "-o", "UpdateHostKeys=no",
        "-o", "VerifyHostKeyDNS=no",
        "-o", "CanonicalizeHostname=no",
        "-o", "CheckHostIP=no",
        "-o", "EnableEscapeCommandline=no",
        "-o", "EscapeChar=none",
        "-o", f"HostName={resolved_ip}",
        "-o", f"HostKeyAlias={host_key_alias(profile.host, profile.port)}",
        "-o", "ConnectTimeout=10",
        "-o", "ServerAliveInterval=10",
        "-o", "ServerAliveCountMax=3",
        "-p", str(profile.port),
    ]


def exec_ssh_argv(
    profile: RemoteProfile,
    resolved_ip: str,
    *,
    ssh_bin: str = _DEFAULT_SSH_BIN,
) -> list[str]:
    """Non-TTY one-shot exec SSH invocation with zero forwarding and shell-neutral Python stdin."""
    return [
        *base_ssh_argv(profile, resolved_ip, ssh_bin=ssh_bin),
        "-T",
        "-o", _OPT_REQUEST_TTY_NO,
        "-o", _OPT_CLEAR_FWD_YES,
        "--",
        f"{profile.user}@{profile.host}",
        _REMOTE_PYTHON_EXEC,
    ]


def last_remote_error_line(stderr: bytes, known_lines: Collection[bytes]) -> bytes | None:
    """Return the last exact, LF-terminated marker from the bounded stderr tail."""
    start = max(0, len(stderr) - _MAX_REMOTE_ERROR_BYTES)
    if start and stderr[start - 1] != 0x0A:
        newline = stderr.find(b"\n", start)
        if newline == -1:
            return None
        start = newline + 1
    return next((line for line in reversed(stderr[start:].split(b"\n")[:-1]) if line in known_lines), None)


def control_ssh_argv(
    profile: RemoteProfile,
    resolved_ip: str,
    *,
    ssh_bin: str = _DEFAULT_SSH_BIN,
) -> list[str]:
    """Persistent-stdin non-TTY control SSH invocation for bidirectional JSON-lines or binary streaming."""
    return [
        *base_ssh_argv(profile, resolved_ip, ssh_bin=ssh_bin),
        "-T",
        "-o", _OPT_REQUEST_TTY_NO,
        "-o", _OPT_CLEAR_FWD_YES,
        "--",
        f"{profile.user}@{profile.host}",
        'python3 -IBS -c "import sys;exec(sys.stdin.buffer.raw.readline(131072))"',
    ]


def _validate_socket_path(raw: str, *, max_bytes: int | None = None) -> str:
    if not raw.startswith("/") or ".." in Path(raw).parts:
        raise SshTransportError("Forwarded socket path must be clean and absolute")
    if any(ch in _FORBIDDEN_SOCK_CHARS or ord(ch) < 32 or ord(ch) >= 127 for ch in raw):
        raise SshTransportError("Forwarded socket path contains disallowed characters")
    if max_bytes is not None and len(raw.encode("ascii")) > max_bytes:
        raise SshTransportError("Remote Unix socket path exceeds AF_UNIX length budget")
    return raw


def tunnel_ssh_argv(
    profile: RemoteProfile,
    resolved_ip: str,
    socket_forwards: Sequence[tuple[str, str]],
    *,
    ssh_bin: str = _DEFAULT_SSH_BIN,
) -> list[str]:
    """Dedicated -N reverse Unix-socket tunnel SSH invocation."""
    if not socket_forwards:
        raise SshTransportError("At least one reverse Unix socket forward is required")
    argv = [
        *base_ssh_argv(profile, resolved_ip, ssh_bin=ssh_bin),
        "-N",
        "-o", _OPT_REQUEST_TTY_NO,
        "-o", "ClearAllForwardings=no",
        "-o", "ExitOnForwardFailure=yes",
        "-o", "GatewayPorts=no",
    ]
    seen_remote: set[str] = set()
    for remote_sock, local_sock in socket_forwards:
        r_path = _validate_socket_path(remote_sock, max_bytes=_MAX_REMOTE_SOCK_BYTES)
        l_path = _validate_socket_path(local_sock)
        if r_path in seen_remote:
            raise SshTransportError("Duplicate remote socket forward path")
        seen_remote.add(r_path)
        argv.extend(["-R", f"{r_path}:{l_path}"])
    argv.extend(["--", f"{profile.user}@{profile.host}"])
    return argv


def _validate_attach_podman_bin(podman_bin: str) -> str:
    if (
        not isinstance(podman_bin, str)
        or not _PODMAN_BIN_RE.fullmatch(podman_bin)
        or ".." in Path(podman_bin).parts
        or Path(podman_bin).as_posix() != podman_bin
    ):
        raise SshTransportError("Invalid podman_bin for attach loader")
    return podman_bin


def build_verified_attach_loader_urlsafe_b64(
    *,
    bundle_hash: str,
    subcmd: str,
    target_id: str,
    podman_bin: str = _DEFAULT_PODMAN_BIN,
) -> str:
    """Build a shell-neutral urlsafe-base64 attach loader carrying only non-secret IDs."""
    if not _BUNDLE_HASH_RE.fullmatch(bundle_hash):
        raise SshTransportError("Invalid bundle_hash for attach loader")
    if subcmd == "attach-tui":
        if not _SESSION_ID_RE.fullmatch(target_id):
            raise SshTransportError("Invalid session_id for attach-tui")
    elif subcmd == "attach-shell":
        try:
            validate_instance_name(target_id)
        except RemoteConfigError as exc:
            raise SshTransportError("Invalid instance name for attach-shell") from exc
    else:
        raise SshTransportError("Unsupported attach subcommand")
    safe_podman_bin = _validate_attach_podman_bin(podman_bin)
    source = _ATTACH_LOADER_TEMPLATE.format(
        bundle_hash=bundle_hash,
        subcmd=subcmd,
        target_id=target_id,
        podman_bin=safe_podman_bin,
    )
    return base64.urlsafe_b64encode(source.encode("ascii")).decode("ascii")


def attach_ssh_argv(
    profile: RemoteProfile,
    resolved_ip: str,
    *,
    bundle_hash: str,
    subcmd: str,
    target_id: str,
    ssh_bin: str = _DEFAULT_SSH_BIN,
) -> list[str]:
    """Interactive -tt PTY attach SSH invocation keeping PTY stdin dedicated to podman."""
    loader_b64 = build_verified_attach_loader_urlsafe_b64(
        bundle_hash=bundle_hash,
        subcmd=subcmd,
        target_id=target_id,
        podman_bin=profile.podman_bin,
    )
    return [
        *base_ssh_argv(profile, resolved_ip, ssh_bin=ssh_bin),
        "-tt",
        "-o", _OPT_CLEAR_FWD_YES,
        "--",
        f"{profile.user}@{profile.host}",
        f'python3 -IBS -c "import base64,sys;exec(base64.urlsafe_b64decode(sys.argv[1]))" {loader_b64}',
    ]


def _verify_auth_sock(raw_sock: str, *, sandbox_root: Path) -> Path:
    if not raw_sock or any(ord(ch) < 32 or ord(ch) == 127 for ch in raw_sock):
        raise SshTransportError("SSH_AUTH_SOCK is missing or contains control characters")
    sock_path = Path(raw_sock)
    try:
        phys = walk_trusted_path(sock_path, forbid_under=sandbox_root)
    except RemoteConfigError as exc:
        raise SshTransportError("SSH_AUTH_SOCK path failed trust checks") from exc
    parent_info = os.lstat(phys.parent)
    if parent_info.st_uid != os.geteuid() or stat.S_IMODE(parent_info.st_mode) != 0o700:
        raise SshTransportError("SSH_AUTH_SOCK parent directory must be owner-only 0700")
    info = os.lstat(phys)
    if not stat.S_ISSOCK(info.st_mode):
        raise SshTransportError("SSH_AUTH_SOCK must be a Unix domain socket")
    if info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o600:
        raise SshTransportError("SSH_AUTH_SOCK must be owner-only 0600")
    return phys


def _verify_agent_has_key(ssh_auth_sock: Path, *, ssh_add_bin: str) -> None:
    try:
        proc = subprocess.run(
            [ssh_add_bin, "-l"],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=10,
            check=False,
            env={
                "PATH": _SYSTEM_PATH,
                "LC_ALL": "C",
                "SSH_AUTH_SOCK": str(ssh_auth_sock),
                "SSH_ASKPASS_REQUIRE": "never",
            },
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise SshTransportError("Failed to query SSH agent with ssh-add") from exc
    if proc.returncode != 0:
        raise SshTransportError("SSH agent has no loaded public keys")


def _safe_group_leader_pgid(proc: subprocess.Popen[bytes]) -> int | None:
    """Return proc's pgid iff proc.pid is a real int > 1 leading its own group != caller's."""
    pid = getattr(proc, "pid", None)
    if type(pid) is not int or pid <= 1:
        return None
    try:
        pgid = os.getpgid(pid)
    except OSError:
        return None
    if type(pgid) is not int or pgid <= 1 or pgid == os.getpgrp() or pgid != pid:
        return None
    return pgid


def _signal_proc_or_group(
    proc: subprocess.Popen[bytes],
    pgid: int | None,
    sig: signal.Signals,
) -> bool:
    try:
        if pgid is not None:
            os.killpg(pgid, sig)
        elif sig == signal.SIGTERM:
            proc.terminate()
        else:
            proc.kill()
        return True
    except OSError:
        return False


def terminate_process_group(
    proc: subprocess.Popen[bytes] | None,
    *,
    grace_s: float = 2.0,
) -> None:
    """Terminate a process group cleanly with SIGTERM then SIGKILL fallback.

    Calls ``os.killpg`` only when ``proc.pid`` is a real ``int > 1`` leading its own
    process group distinct from the caller's; otherwise signals only ``proc`` via its
    own ``terminate()`` / ``kill()`` methods.
    """
    if proc is None or proc.poll() is not None:
        return
    pgid = _safe_group_leader_pgid(proc)
    if not _signal_proc_or_group(proc, pgid, signal.SIGTERM):
        return
    try:
        proc.wait(timeout=grace_s)
        return
    except subprocess.TimeoutExpired:
        pass
    if not _signal_proc_or_group(proc, pgid, signal.SIGKILL):
        return
    proc.wait()


def _read_pty_chunk(master_fd: int) -> bytes:
    try:
        return os.read(master_fd, 4096)
    except OSError:
        return b""


def _inspect_keeper_output(captured: bytearray, chunk: bytes) -> str | None:
    captured.extend(chunk[: max(0, _MAX_PTY_CAPTURE_BYTES - len(captured))])
    decoded = captured.decode("utf-8", errors="ignore")
    match = _AUTH_SOCK_RE.search(decoded)
    if match:
        return match.group(1)
    lowered = decoded.lower()
    if any(token in lowered for token in _EXPIRED_PATTERNS):
        raise SshTransportError("Keeper session requires re-authentication before remote launch")
    return None


def _wait_for_keeper_sock(
    proc: subprocess.Popen[bytes],
    master_fd: int,
    *,
    timeout_s: float,
) -> str:
    deadline = time.monotonic() + timeout_s
    captured = bytearray()
    while time.monotonic() < deadline:
        remaining = max(0.01, min(0.1, deadline - time.monotonic()))
        ready, _, _ = select.select([master_fd], [], [], remaining)
        if ready:
            chunk = _read_pty_chunk(master_fd)
            if chunk:
                found = _inspect_keeper_output(captured, chunk)
                if found is not None:
                    return found
        if proc.poll() is not None:
            raise SshTransportError("Keeper ssh-agent exited before publishing SSH_AUTH_SOCK")
    raise SshTransportError("Timed out waiting for Keeper ssh-agent; check Keeper login status")


def _drain_keeper_pty(master_fd: int, stop_event: threading.Event) -> None:
    """Discard post-startup Keeper PTY output so the kernel PTY buffer never fills."""
    while not stop_event.is_set():
        try:
            ready, _, _ = select.select([master_fd], [], [], 0.05)
        except (OSError, ValueError):
            return
        if ready and not _read_pty_chunk(master_fd):
            return


def _stop_keeper(proc: subprocess.Popen[bytes], master_fd: int) -> None:
    try:
        os.write(master_fd, b"q\n")
    except OSError:
        pass
    try:
        proc.wait(timeout=3.0)
    except subprocess.TimeoutExpired:
        terminate_process_group(proc, grace_s=1.0)


@contextmanager
def managed_ssh_agent(
    profile: RemoteProfile,
    *,
    sandbox_root: Path,
    env: Mapping[str, str] | None = None,
    ssh_add_bin: str = _DEFAULT_SSH_ADD_BIN,
    timeout_s: float = 15.0,
) -> Iterator[ManagedAgent]:
    """Provide a verified SSH agent socket in either env or managed Keeper PTY mode."""
    if profile.agent_mode == "env":
        source_env = os.environ if env is None else env
        sock = _verify_auth_sock(source_env.get("SSH_AUTH_SOCK", ""), sandbox_root=sandbox_root)
        _verify_agent_has_key(sock, ssh_add_bin=ssh_add_bin)
        yield ManagedAgent(ssh_auth_sock=sock, mode="env", pid=None)
        return
    if profile.keeper_bin is None or profile.keeper_config is None:
        raise SshTransportError("Keeper mode requires validated keeper_bin and keeper_config")
    master_fd, slave_fd = pty.openpty()
    proc: subprocess.Popen[bytes] | None = None
    drain_stop = threading.Event()
    drain_thread: threading.Thread | None = None
    try:
        proc = subprocess.Popen(
            [str(profile.keeper_bin), "--config", str(profile.keeper_config), "ssh-agent", "start"],
            stdin=slave_fd,
            stdout=slave_fd,
            stderr=slave_fd,
            start_new_session=True,
            umask=0o077,
            env={"PATH": _SYSTEM_PATH, "LC_ALL": "C", "HOME": str(Path.home())},
        )
        os.close(slave_fd)
        slave_fd = -1
        raw_sock = _wait_for_keeper_sock(proc, master_fd, timeout_s=timeout_s)
        sock = _verify_auth_sock(raw_sock, sandbox_root=sandbox_root)
        _verify_agent_has_key(sock, ssh_add_bin=ssh_add_bin)
        drain_thread = threading.Thread(target=_drain_keeper_pty, args=(master_fd, drain_stop), daemon=True)
        drain_thread.start()
        yield ManagedAgent(ssh_auth_sock=sock, mode="keeper", pid=proc.pid)
    finally:
        drain_stop.set()
        if drain_thread is not None:
            drain_thread.join(timeout=1.0)
        if slave_fd >= 0:
            os.close(slave_fd)
        if proc is not None:
            _stop_keeper(proc, master_fd)
        os.close(master_fd)


def _write_stdin_step(
    in_stream: object,
    view: memoryview,
    offset: int,
) -> tuple[int, bool]:
    """Write one non-blocking chunk to child stdin; return (new_offset, done)."""
    fd = in_stream.fileno()  # type: ignore[attr-defined]
    try:
        written = os.write(fd, view[offset : offset + 65_536])
    except BlockingIOError:
        return offset, False
    except BrokenPipeError:
        in_stream.close()  # type: ignore[attr-defined]
        return len(view), True
    offset += written
    if offset >= len(view):
        in_stream.close()  # type: ignore[attr-defined]
        return offset, True
    return offset, False


def _read_stream_step(
    fd: int,
    target: bytearray,
    *,
    limit: int,
    label: str,
) -> bool:
    """Read one non-blocking chunk from child stdout/stderr; return True on EOF."""
    try:
        chunk = os.read(fd, 65_536)
    except BlockingIOError:
        return False
    if not chunk:
        return True
    if len(target) + len(chunk) > limit:
        raise SshTransportError(f"SSH exec {label} exceeded byte limit")
    target.extend(chunk)
    return False


def _drain_ready_reads(
    r_ready: Sequence[int],
    read_fds: list[int],
    streams: Mapping[int, tuple[bytearray, int, str]],
) -> None:
    for fd in r_ready:
        target, limit, label = streams[fd]
        if _read_stream_step(fd, target, limit=limit, label=label):
            read_fds.remove(fd)


def _next_exec_wait(
    now: float,
    *,
    total_deadline: float,
    last_activity: float,
    got_output: bool,
    first_byte_timeout_s: float | None,
    idle_timeout_s: float | None,
) -> float:
    effective = total_deadline
    idle_cap = first_byte_timeout_s if (not got_output and first_byte_timeout_s is not None) else idle_timeout_s
    if idle_cap is not None:
        effective = min(effective, last_activity + idle_cap)
    remaining = effective - now
    if remaining <= 0:
        raise SshTransportError("SSH exec command timed out")
    return min(0.1, remaining)


def _pump_stdin_ready(
    in_stream: object,
    view: memoryview,
    offset: int,
    write_fds: list[int],
    last_activity: float,
) -> tuple[int, float]:
    new_offset, done = _write_stdin_step(in_stream, view, offset)
    if new_offset > offset:
        last_activity = time.monotonic()
    if done:
        write_fds.clear()
    return new_offset, last_activity


def _communicate_bounded(
    proc: subprocess.Popen[bytes],
    *,
    stdin_bytes: bytes,
    timeout_s: float,
    max_stdout: int,
    max_stderr: int,
    idle_timeout_s: float | None = None,
    first_byte_timeout_s: float | None = None,
    check_running: Callable[[], None] | None = None,
) -> tuple[bytes, bytes]:
    assert proc.stdin is not None and proc.stdout is not None and proc.stderr is not None
    in_fd = proc.stdin.fileno()
    out_fd = proc.stdout.fileno()
    err_fd = proc.stderr.fileno()
    for fd in (in_fd, out_fd, err_fd):
        os.set_blocking(fd, False)
    view = memoryview(stdin_bytes)
    offset = 0
    write_fds = [in_fd] if stdin_bytes else []
    if not write_fds:
        proc.stdin.close()
    read_fds = [out_fd, err_fd]
    out_buf = bytearray()
    err_buf = bytearray()
    streams = {out_fd: (out_buf, max_stdout, "stdout"), err_fd: (err_buf, max_stderr, "stderr")}
    start = time.monotonic()
    total_deadline = start + timeout_s
    last_activity = start
    got_output = False
    while read_fds or write_fds:
        if check_running is not None:
            check_running()
        wait_s = _next_exec_wait(
            time.monotonic(),
            total_deadline=total_deadline,
            last_activity=last_activity,
            got_output=got_output,
            first_byte_timeout_s=first_byte_timeout_s,
            idle_timeout_s=idle_timeout_s,
        )
        r_ready, w_ready, _ = select.select(read_fds, write_fds, [], wait_s)
        if w_ready:
            offset, last_activity = _pump_stdin_ready(proc.stdin, view, offset, write_fds, last_activity)
        prev_stdout = len(out_buf)
        _drain_ready_reads(r_ready, read_fds, streams)
        if len(out_buf) > prev_stdout:
            got_output = True
            last_activity = time.monotonic()
    return bytes(out_buf), bytes(err_buf)


def _read_nonblocking_chunk(fd: int) -> bytes | None:
    try:
        return os.read(fd, 65_536)
    except BlockingIOError:
        return None


def _emit_stream_lines(
    line_buf: bytearray,
    *,
    on_line: Callable[[bytes], None],
    max_line_bytes: int,
    max_lines: int,
    line_count: int,
) -> int:
    while True:
        nl = line_buf.find(b"\n")
        if nl < 0:
            break
        if nl > max_line_bytes:
            raise SshTransportError("SSH stream line exceeded byte cap")
        line = bytes(line_buf[:nl])
        del line_buf[: nl + 1]
        line_count += 1
        if line_count > max_lines:
            raise SshTransportError("SSH stream exceeded line count cap")
        on_line(line)
    if len(line_buf) > max_line_bytes:
        raise SshTransportError("SSH stream line exceeded byte cap")
    return line_count


def _stream_wait_seconds(
    now: float,
    *,
    total_deadline: float,
    last_activity: float,
    idle_timeout_s: float,
    poll_slice_s: float = 0.25,
) -> float:
    remaining = total_deadline - now
    if remaining <= 0:
        raise SshTransportError("SSH control stream timed out")
    idle_rem = (last_activity + idle_timeout_s) - now
    if idle_rem <= 0:
        raise SshTransportError("SSH control stream idle timed out")
    return min(remaining, idle_rem, poll_slice_s)


def _write_bootstrap_keep_open(in_stream, view: memoryview, offset: int) -> tuple[int, bool]:
    try:
        written = os.write(in_stream.fileno(), view[offset:])
    except BlockingIOError:
        return offset, False
    except BrokenPipeError:
        return len(view), True
    offset += written
    return offset, offset >= len(view)


@dataclass(frozen=True, slots=True)
class _ControlStreamLimits:
    """Line callback and framing/stderr bounds for one streaming control command."""

    on_line: Callable[[bytes], None]
    max_line_bytes: int
    max_lines: int
    max_stderr: int


def _drain_control_read(
    fd: int,
    *,
    out_fd: int,
    read_fds: list[int],
    line_buf: bytearray,
    err_buf: bytearray,
    limits: _ControlStreamLimits,
    line_count: int,
) -> tuple[int, bool]:
    chunk = _read_nonblocking_chunk(fd)
    if chunk is None:
        return line_count, False
    if not chunk:
        read_fds.remove(fd)
        return line_count, False
    if fd == out_fd:
        line_buf.extend(chunk)
        new_count = _emit_stream_lines(
            line_buf,
            on_line=limits.on_line,
            max_line_bytes=limits.max_line_bytes,
            max_lines=limits.max_lines,
            line_count=line_count,
        )
        return new_count, True
    err_buf.extend(chunk)
    if len(err_buf) > limits.max_stderr:
        raise SshTransportError("SSH stderr exceeded byte cap")
    return line_count, False


def _pump_control_step(
    proc: subprocess.Popen[bytes],
    *,
    view: memoryview,
    offset: int,
    write_fds: list[int],
    read_fds: list[int],
    out_fd: int,
    line_buf: bytearray,
    err_buf: bytearray,
    limits: _ControlStreamLimits,
    line_count: int,
    last_activity: float,
    wait_s: float,
) -> tuple[int, int, float]:
    assert proc.stdin is not None
    r_ready, w_ready, _ = select.select(read_fds, write_fds, [], wait_s)
    if w_ready:
        new_offset, done = _write_bootstrap_keep_open(proc.stdin, view, offset)
        if new_offset > offset:
            last_activity = time.monotonic()
        offset = new_offset
        if done:
            write_fds.clear()
    for fd in r_ready:
        line_count, had_stdout = _drain_control_read(
            fd,
            out_fd=out_fd,
            read_fds=read_fds,
            line_buf=line_buf,
            err_buf=err_buf,
            limits=limits,
            line_count=line_count,
        )
        if had_stdout:
            last_activity = time.monotonic()
    return offset, line_count, last_activity


def _stream_control_bounded(
    proc: subprocess.Popen[bytes],
    *,
    bootstrap_bytes: bytes,
    on_line: Callable[[bytes], None],
    wall_timeout_s: float,
    idle_timeout_s: float,
    max_line_bytes: int,
    max_lines: int,
    max_stderr: int,
) -> bytes:
    assert proc.stdin is not None and proc.stdout is not None and proc.stderr is not None
    in_fd, out_fd, err_fd = proc.stdin.fileno(), proc.stdout.fileno(), proc.stderr.fileno()
    for fd in (in_fd, out_fd, err_fd):
        os.set_blocking(fd, False)
    limits = _ControlStreamLimits(
        on_line=on_line,
        max_line_bytes=max_line_bytes,
        max_lines=max_lines,
        max_stderr=max_stderr,
    )
    view = memoryview(bootstrap_bytes)
    offset = 0
    write_fds = [in_fd] if bootstrap_bytes else []
    read_fds = [out_fd, err_fd]
    line_buf = bytearray()
    err_buf = bytearray()
    line_count = 0
    start = time.monotonic()
    total_deadline = start + wall_timeout_s
    last_activity = start
    while read_fds:
        wait_s = _stream_wait_seconds(
            time.monotonic(),
            total_deadline=total_deadline,
            last_activity=last_activity,
            idle_timeout_s=idle_timeout_s,
        )
        offset, line_count, last_activity = _pump_control_step(
            proc,
            view=view,
            offset=offset,
            write_fds=write_fds,
            read_fds=read_fds,
            out_fd=out_fd,
            line_buf=line_buf,
            err_buf=err_buf,
            limits=limits,
            line_count=line_count,
            last_activity=last_activity,
            wait_s=wait_s,
        )
    if line_buf:
        line_buf.append(10)
        _emit_stream_lines(
            line_buf,
            on_line=on_line,
            max_line_bytes=max_line_bytes,
            max_lines=max_lines,
            line_count=line_count,
        )
    return bytes(err_buf)


class HardenedSshClient:
    """Hardened non-interactive and reverse-tunnel OpenSSH client wrapper."""

    def __init__(
        self,
        profile: RemoteProfile,
        resolved_ip: str,
        agent: ManagedAgent,
        *,
        home: Path,
        ssh_bin: str = _DEFAULT_SSH_BIN,
    ) -> None:
        self.profile = profile
        self.resolved_ip = resolved_ip
        self.agent = agent
        self.home = home
        self.ssh_bin = ssh_bin

    def _env(self) -> dict[str, str]:
        return stripped_ssh_env(home=self.home, ssh_auth_sock=self.agent.ssh_auth_sock)

    def run_exec(
        self,
        *,
        stdin_bytes: bytes,
        timeout_s: float = 30.0,
        max_stdout: int = 1_048_576,
        max_stderr: int = 65_536,
        idle_timeout_s: float | None = None,
        first_byte_timeout_s: float | None = None,
        check_running: Callable[[], None] | None = None,
    ) -> SshRunResult:
        """Run one bounded non-TTY SSH exec call with non-blocking stdin/stdout/stderr."""
        argv = exec_ssh_argv(self.profile, self.resolved_ip, ssh_bin=self.ssh_bin)
        proc = subprocess.Popen(
            argv,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            start_new_session=True,
            env=self._env(),
        )
        try:
            stdout, stderr = _communicate_bounded(
                proc,
                stdin_bytes=stdin_bytes,
                timeout_s=timeout_s,
                max_stdout=max_stdout,
                max_stderr=max_stderr,
                idle_timeout_s=idle_timeout_s,
                first_byte_timeout_s=first_byte_timeout_s,
                check_running=check_running,
            )
            try:
                rc = proc.wait(timeout=2.0)
            except subprocess.TimeoutExpired as exc:
                raise SshTransportError("SSH exec process did not exit after closing streams") from exc
            return SshRunResult(returncode=rc, stdout=stdout, stderr=stderr)
        except BaseException:
            terminate_process_group(proc)
            raise
        finally:
            assert proc.stdin is not None and proc.stdout is not None and proc.stderr is not None
            proc.stdin.close()
            proc.stdout.close()
            proc.stderr.close()

    def open_control_process(self) -> subprocess.Popen[bytes]:
        """Start the persistent non-TTY SSH control channel for serve-session or streaming."""
        argv = control_ssh_argv(self.profile, self.resolved_ip, ssh_bin=self.ssh_bin)
        return subprocess.Popen(
            argv,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            start_new_session=True,
            env=self._env(),
        )

    def run_control_stream(
        self,
        *,
        bootstrap_bytes: bytes,
        on_line: Callable[[bytes], None],
        wall_timeout_s: float = 1800.0,
        idle_timeout_s: float = 300.0,
        max_line_bytes: int = 8192,
        max_lines: int = 2048,
        max_stderr: int = 65_536,
    ) -> SshRunResult:
        """Run a streaming remote worker command over open_control_process keeping stdin open."""
        proc = self.open_control_process()
        try:
            try:
                stderr = _stream_control_bounded(
                    proc,
                    bootstrap_bytes=bootstrap_bytes,
                    on_line=on_line,
                    wall_timeout_s=wall_timeout_s,
                    idle_timeout_s=idle_timeout_s,
                    max_line_bytes=max_line_bytes,
                    max_lines=max_lines,
                    max_stderr=max_stderr,
                )
            except OSError as exc:
                raise SshTransportError(f"SSH control stream I/O error: {exc}") from exc
            assert proc.stdin is not None
            proc.stdin.close()
            try:
                rc = proc.wait(timeout=2.0)
            except subprocess.TimeoutExpired as exc:
                raise SshTransportError("SSH control stream did not exit after EOF") from exc
            return SshRunResult(returncode=rc, stdout=b"", stderr=stderr)
        except BaseException:
            assert proc.stdin is not None
            with suppress(OSError):
                proc.stdin.close()
            terminate_process_group(proc)
            raise
        finally:
            assert proc.stdin is not None and proc.stdout is not None and proc.stderr is not None
            with suppress(OSError):
                proc.stdin.close()
            with suppress(OSError):
                proc.stdout.close()
            with suppress(OSError):
                proc.stderr.close()

    def start_reverse_tunnel(
        self,
        socket_forwards: Sequence[tuple[str, str]],
    ) -> subprocess.Popen[bytes]:
        """Start the dedicated -N reverse Unix-socket SSH tunnel process."""
        argv = tunnel_ssh_argv(
            self.profile,
            self.resolved_ip,
            socket_forwards,
            ssh_bin=self.ssh_bin,
        )
        return subprocess.Popen(
            argv,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
            start_new_session=True,
            env=self._env(),
        )
