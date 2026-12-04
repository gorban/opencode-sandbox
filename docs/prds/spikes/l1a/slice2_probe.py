#!/usr/bin/env python3
"""Empirical feasibility probes for PRD L1a Slice 2 (Option E TUN + userspace L3/L4 router).

Tests on the real rootless Podman host (SELinux enforcing) using locally cached images only:
  S2-1: Empirical SELinux proofs for TUN custody:
        (a) container_t direct open('/dev/net/tun') with --cap-add=NET_ADMIN -> EACCES (13)
        (b) host unconfined_t SCM_RIGHTS passing tun_tap_device_t FD to container_t -> dropped (0 FDs)
        (c) host unconfined_t podman unshare nsenter dumb TUN <-> AF_UNIX SOCK_SEQPACKET bridge to
            confined Placement 4-D container_t:s0:cX,cY router (distinct router_mcs != pod_mcs,
            --cap-drop=ALL, --read-only, socket-family seccomp, NO /dev/net/tun); cross-MCS EACCES.
  S2-2: Raw IPv4/IPv6 TCP:443, UDP:443 (QUIC), DNS:53, unprivileged ICMPv4 + ICMPv6 echo traverse
        agent -> tun0 -> SOCK_SEQPACKET -> confined router, and router injects a valid UDP DNS
        reply back delivered to the agent socket. Also tests router-side SOCK_DGRAM ICMPv4/ICMPv6
        socket creation under pasta + --sysctl net.ipv4.ping_group_range="0 65534" + seccomp.
  S2-3: Pod-local reachability for 127.0.0.1-only apps inside a --network=none + tun0 pod
        via a trusted in-pod --cap-drop=ALL loopback splicer (no route_localnet=1 needed;
        host-side -P and PRD D dynamic binding qualification remains open for Slice 2B/2C).
  S2-4: Nested Compose-style bridge network inside quay.io/podman/stable (-D sidecar) running in
        a --network=none + tun0 pod under a dedicated dind seccomp profile (+NETLINK_NETFILTER=12,
        keyring=false, read-only /etc/resolv.conf, isolated /work staging dir), verifying nested
        bridge egress packets arrive at the confined router AND directly asserting AF_VSOCK,
        AF_PACKET, NETLINK_AUDIT, (1<<32)|9, io_uring_setup, and keyctl are denied by the outer
        dind seccomp filter inside a --privileged --security-opt seccomp=unconfined nested
        container.
  S2-5: Real application workload matrix (python3, node/npm, golang, oc-agent/git, headless
        Chromium) under oc_egress.seccomp.write_seccomp_profile() (mode 0600).
  S2-6: Before/after Podman store inventory verification (always executed in finally, even on
        exceptions, preserving runtime_dir custody evidence on any cleanup or inventory error).
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field
import errno
import json
import os
from pathlib import Path
import secrets
import signal
import stat
import subprocess
import sys
import time

REPO_ROOT = Path(__file__).resolve().parents[4]
sys.path.insert(0, os.fspath(REPO_ROOT))

from oc_egress.launcher import (  # noqa: E402
    RELAY_NETWORK_ARG,
    SANDBOX_NETWORK_ARG,
    allocate_mcs_pair,
)
from oc_egress.seccomp import (  # noqa: E402
    AF_NETLINK,
    build_socket_family_seccomp,
    load_base_seccomp,
)

PY_IMAGE = "docker.io/library/python:3.14-bookworm"
PY_ALPINE_IMAGE = "docker.io/library/python:3.12-alpine"
NODE_IMAGE = "docker.io/library/node:24-alpine"
GO_IMAGE = "docker.io/library/golang:alpine"
AGENT_IMAGE = "localhost/oc-agent:latest"
CHROMIUM_IMAGE = "localhost/oc-chromium:latest"
DIND_IMAGE = "quay.io/podman/stable:latest"
PODMAN_BIN = "podman"
CAP_DROP_ALL = "--cap-drop=ALL"
NO_NEW_PRIVS = "--security-opt=no-new-privileges"
TUN_SOCK_NAME = "tun.sock"
ROUTER_READY_NAME = "router.ready"
BRIDGE_READY_NAME = "bridge.ready.json"
SH_BIN = "/bin/sh"
_DIR_OPEN_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
_FILE_CREATE_FLAGS = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC
_FILE_READ_FLAGS = os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK
_MAX_JSON_READ_BYTES = 65536
_PHASE_BEFORE_OPEN_SUBDIR = "before_open_subdir"
_PHASE_BEFORE_RMDIR_SUBDIR = "before_rmdir_subdir"
_PHASE_BEFORE_UNLINK_ENTRY = "before_unlink_entry"
_PHASE_BEFORE_RMDIR_ROOT = "before_rmdir_root"


def _same_inode(a: os.stat_result, b: os.stat_result) -> bool:
    return (a.st_dev, a.st_ino) == (b.st_dev, b.st_ino)


def _write_file_at(dir_fd: int, parent_path: Path, name: str, text: str, mode: int) -> tuple[Path, os.stat_result]:
    fd = os.open(name, _FILE_CREATE_FLAGS, mode, dir_fd=dir_fd)
    try:
        os.fchmod(fd, mode)
        data = text.encode("utf-8")
        view = memoryview(data)
        while view:
            written = os.write(fd, view)
            view = view[written:]
        st = os.fstat(fd)
    finally:
        os.close(fd)
    return parent_path / name, st


def _read_text_at(dir_fd: int, name: str) -> str | None:
    try:
        fd = os.open(name, _FILE_READ_FLAGS, dir_fd=dir_fd)
    except FileNotFoundError:
        return None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise OSError(f"refusing to read non-regular file: {name}")
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = os.read(fd, _MAX_JSON_READ_BYTES - total + 1)
            if not chunk:
                break
            total += len(chunk)
            if total > _MAX_JSON_READ_BYTES:
                raise OSError(f"file exceeds {_MAX_JSON_READ_BYTES} bytes: {name}")
            chunks.append(chunk)
        return b"".join(chunks).decode("utf-8")
    finally:
        os.close(fd)


_RemoveHook = Callable[[str, str], None]
_PathHook = Callable[[Path], None]


def _remove_subdir_at(
    dir_fd: int,
    entry: str,
    expected_st: os.stat_result,
    owner_uid: int,
    hook: _RemoveHook | None = None,
) -> None:
    if hook is not None:
        hook(_PHASE_BEFORE_OPEN_SUBDIR, entry)
    sub_fd = os.open(entry, _DIR_OPEN_FLAGS, dir_fd=dir_fd)
    try:
        sub_st = os.fstat(sub_fd)
        if not _same_inode(sub_st, expected_st) or sub_st.st_uid != owner_uid:
            raise OSError(f"subdirectory identity changed during removal: {entry}")
        _clear_dir_fd(sub_fd, owner_uid, hook=hook)
    finally:
        os.close(sub_fd)
    if hook is not None:
        hook(_PHASE_BEFORE_RMDIR_SUBDIR, entry)
    after_st = os.lstat(entry, dir_fd=dir_fd)
    if not _same_inode(after_st, sub_st) or after_st.st_uid != owner_uid:
        raise OSError(f"subdirectory changed before rmdir: {entry}")
    os.rmdir(entry, dir_fd=dir_fd)


def _remove_entry_at(
    dir_fd: int,
    entry: str,
    expected_st: os.stat_result,
    owner_uid: int,
    hook: _RemoveHook | None = None,
) -> None:
    if expected_st.st_uid != owner_uid:
        raise OSError(f"refusing to unlink foreign-owned entry: {entry}")
    if hook is not None:
        hook(_PHASE_BEFORE_UNLINK_ENTRY, entry)
    cur_st = os.lstat(entry, dir_fd=dir_fd)
    if not _same_inode(cur_st, expected_st) or cur_st.st_uid != owner_uid:
        raise OSError(f"entry identity changed before unlink: {entry}")
    os.unlink(entry, dir_fd=dir_fd)


def _clear_dir_fd(dir_fd: int, owner_uid: int, *, hook: _RemoveHook | None = None) -> None:
    for entry in sorted(os.listdir(dir_fd)):
        st = os.lstat(entry, dir_fd=dir_fd)
        if stat.S_ISDIR(st.st_mode):
            _remove_subdir_at(dir_fd, entry, st, owner_uid, hook=hook)
        else:
            _remove_entry_at(dir_fd, entry, st, owner_uid, hook=hook)


@dataclass(frozen=True)
class _PinnedFile:
    runtime: _PinnedRuntimeDir
    parent_fd: int
    name: str
    path: Path
    st: os.stat_result

    def assert_pinned(self) -> None:
        self.runtime.assert_pinned()
        entry_st = os.lstat(self.name, dir_fd=self.parent_fd)
        path_st = os.lstat(self.path)
        if not _same_inode(entry_st, self.st) or not _same_inode(path_st, self.st):
            raise OSError(f"pinned file changed: {self.path}")

    def pre_dispatch_path(self) -> Path:
        """Verify pinned identity immediately before passing a string path to external CLI tools."""
        self.assert_pinned()
        return self.path


@dataclass(frozen=True)
class _PinnedSubDir:
    runtime: _PinnedRuntimeDir
    name: str
    path: Path
    fd: int
    st: os.stat_result

    def assert_pinned(self) -> None:
        self.runtime.assert_pinned()
        entry_st = os.lstat(self.name, dir_fd=self.runtime.child_fd)
        path_st = os.lstat(self.path)
        if not _same_inode(entry_st, self.st) or not _same_inode(path_st, self.st):
            raise OSError(f"pinned subdirectory changed: {self.path}")

    def pre_dispatch_path(self) -> Path:
        """Verify pinned identity immediately before passing a string path to external CLI tools."""
        self.assert_pinned()
        return self.path

    def write_file(self, name: str, text: str, mode: int = 0o600) -> _PinnedFile:
        self.assert_pinned()
        file_path, file_st = _write_file_at(self.fd, self.path, name, text, mode)
        return _PinnedFile(self.runtime, self.fd, name, file_path, file_st)

    def exists(self, name: str) -> bool:
        self.assert_pinned()
        try:
            os.lstat(name, dir_fd=self.fd)
        except FileNotFoundError:
            return False
        return True

    def read_json_if_exists(self, name: str) -> dict[str, object]:
        self.assert_pinned()
        raw = _read_text_at(self.fd, name)
        return json.loads(raw) if raw is not None else {"missing": True}


@dataclass
class _PinnedRuntimeDir:
    path: Path
    base_path: Path
    child_name: str
    base_fd: int
    child_fd: int
    base_st: os.stat_result
    child_st: os.stat_result
    owner_uid: int
    _sub_fds: list[int] = field(default_factory=list)
    _closed: bool = False

    def assert_pinned(self) -> None:
        if self._closed:
            raise OSError("pinned runtime directory is closed")
        entry_st = os.lstat(self.child_name, dir_fd=self.base_fd)
        base_path_st = os.lstat(self.base_path)
        child_path_st = os.lstat(self.path)
        if (
            not _same_inode(entry_st, self.child_st)
            or not _same_inode(base_path_st, self.base_st)
            or not _same_inode(child_path_st, self.child_st)
        ):
            raise OSError(f"pinned runtime directory changed: {self.path}")

    def mkdir_sub(self, name: str, mode: int = 0o700) -> _PinnedSubDir:
        self.assert_pinned()
        os.mkdir(name, mode, dir_fd=self.child_fd)
        sub_fd = os.open(name, _DIR_OPEN_FLAGS, dir_fd=self.child_fd)
        try:
            sub_st = os.fstat(sub_fd)
            if sub_st.st_uid != self.owner_uid or stat.S_IMODE(sub_st.st_mode) != mode:
                raise RuntimeError(f"subdirectory {name!r} failed mode/owner verification")
        except BaseException:
            os.close(sub_fd)
            raise
        self._sub_fds.append(sub_fd)
        return _PinnedSubDir(self, name, self.path / name, sub_fd, sub_st)

    def write_file(self, name: str, text: str, mode: int = 0o600) -> _PinnedFile:
        self.assert_pinned()
        file_path, file_st = _write_file_at(self.child_fd, self.path, name, text, mode)
        return _PinnedFile(self, self.child_fd, name, file_path, file_st)

    def remove_pinned(self, *, _before_remove_hook: _RemoveHook | None = None) -> None:
        self.assert_pinned()
        _clear_dir_fd(self.child_fd, self.owner_uid, hook=_before_remove_hook)
        if _before_remove_hook is not None:
            _before_remove_hook(_PHASE_BEFORE_RMDIR_ROOT, self.child_name)
        self.assert_pinned()
        os.rmdir(self.child_name, dir_fd=self.base_fd)

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        for fd in reversed(self._sub_fds):
            os.close(fd)
        self._sub_fds.clear()
        os.close(self.child_fd)
        os.close(self.base_fd)


def podman_inventory() -> dict[str, list[str]]:
    def _lines(args: list[str]) -> list[str]:
        out = subprocess.check_output([PODMAN_BIN, *args], text=True, timeout=15.0)
        return sorted(line.strip() for line in out.splitlines() if line.strip())

    return {
        "containers": _lines(["ps", "-aq", "--no-trunc"]),
        "pods": _lines(["pod", "ps", "-q", "--no-trunc"]),
        "images": _lines(["images", "-q", "--no-trunc"]),
    }


def _run_cleanup_cmd(
    argv: list[str],
    target: str,
    cleanup_errors: list[dict[str, object]],
) -> None:
    try:
        proc = subprocess.run(argv, check=False, capture_output=True, text=True, timeout=15.0)
    except (OSError, subprocess.SubprocessError) as exc:
        cleanup_errors.append({"target": target, "cmd": argv, "error": repr(exc)})
        return
    if proc.returncode != 0:
        cleanup_errors.append(
            {
                "target": target,
                "cmd": argv,
                "rc": proc.returncode,
                "stderr": proc.stderr.strip()[-300:],
            }
        )


def _cleanup_containers(cids: list[str], cleanup_errors: list[dict[str, object]]) -> None:
    for cid in reversed(cids):
        _run_cleanup_cmd([PODMAN_BIN, "rm", "-f", "--ignore", cid], f"container:{cid}", cleanup_errors)


def _cleanup_pods(pod_ids: list[str], cleanup_errors: list[dict[str, object]]) -> None:
    for pid in reversed(pod_ids):
        _run_cleanup_cmd([PODMAN_BIN, "pod", "rm", "-f", "--ignore", pid], f"pod:{pid}", cleanup_errors)


def _cleanup_names(names: list[str], cleanup_errors: list[dict[str, object]]) -> None:
    for name in reversed(names):
        _run_cleanup_cmd([PODMAN_BIN, "rm", "-f", "--ignore", name], f"container-name:{name}", cleanup_errors)


def _pod_infra_pid(pod_id: str) -> int:
    infra_id = subprocess.check_output(
        [PODMAN_BIN, "pod", "inspect", "--format", "{{.InfraContainerID}}", pod_id],
        text=True,
        timeout=15.0,
    ).strip()
    pid = int(
        subprocess.check_output(
            [PODMAN_BIN, "inspect", "--format", "{{.State.Pid}}", infra_id],
            text=True,
            timeout=15.0,
        ).strip()
    )
    assert pid > 0, f"expected live infra pid, got {pid}"
    return pid


def _start_host_tun_seqpacket_bridge(
    pod_id: str,
    uds_sock_host: Path,
    ready_file: Path,
    ipv6: bool = True,
) -> subprocess.Popen[str]:
    """Start thin host-side unconfined_t podman unshare TUN <-> AF_UNIX SOCK_SEQPACKET byte pump."""
    infra_pid = _pod_infra_pid(pod_id)
    bridge_script = r"""
import errno, fcntl, json, os, select, socket, struct, subprocess, sys

uds_path = sys.argv[1]
ready_path = sys.argv[2]
enable_v6 = sys.argv[3] == "1"

TUNSETIFF = 0x400454CA
IFF_TUN = 0x0001
IFF_NO_PI = 0x1000
MTU = 1500

tun_fd = os.open("/dev/net/tun", os.O_RDWR)
ifr = struct.pack("16sH", b"tun0", IFF_TUN | IFF_NO_PI)
fcntl.ioctl(tun_fd, TUNSETIFF, ifr)
os.set_blocking(tun_fd, False)

subprocess.check_call(["/usr/bin/ip", "link", "set", "dev", "tun0", "mtu", str(MTU), "up"])
subprocess.check_call(["/usr/bin/ip", "addr", "add", "100.64.0.2/30", "dev", "tun0"])
subprocess.check_call(["/usr/bin/ip", "route", "replace", "default", "via", "100.64.0.1", "dev", "tun0"])
if enable_v6:
    subprocess.check_call(["/usr/bin/ip", "-6", "addr", "add", "fd00:c5a::2/126", "dev", "tun0"])
    subprocess.check_call(["/usr/bin/ip", "-6", "route", "replace", "default", "via", "fd00:c5a::1", "dev", "tun0"])

ping_group_ok = False
try:
    with open("/proc/sys/net/ipv4/ping_group_range", "w") as f:
        f.write("0 65534\n")
    ping_group_ok = True
except OSError:
    pass

uds = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
uds.connect(uds_path)
uds.setblocking(False)

with open(ready_path, "w") as f:
    json.dump({"tun_created": True, "ping_group_ok": ping_group_ok}, f)

try:
    while True:
        r, _, _ = select.select([tun_fd, uds], [], [], 0.5)
        if tun_fd in r:
            try:
                pkt = os.read(tun_fd, MTU + 1)
            except BlockingIOError:
                pkt = b""
            if pkt and len(pkt) <= MTU:
                try:
                    uds.send(pkt)
                except OSError as e:
                    if e.errno in (errno.EAGAIN, errno.EWOULDBLOCK, errno.ENOBUFS):
                        continue
                    break
        if uds in r:
            try:
                pkt, _, flags, _ = uds.recvmsg(MTU + 1)
            except BlockingIOError:
                continue
            except OSError:
                break
            if not pkt:
                break
            if (flags & socket.MSG_TRUNC) or len(pkt) > MTU:
                continue
            try:
                os.write(tun_fd, pkt)
            except OSError:
                pass
finally:
    uds.close()
    os.close(tun_fd)
"""
    return subprocess.Popen(
        [
            PODMAN_BIN,
            "unshare",
            "/usr/bin/nsenter",
            "-t",
            str(infra_pid),
            "-n",
            "--",
            sys.executable,
            "-IB",
            "-c",
            bridge_script,
            os.fspath(uds_sock_host),
            os.fspath(ready_file),
            "1" if ipv6 else "0",
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        start_new_session=True,
    )


def _stop_bridge_proc(
    proc: subprocess.Popen[str] | None,
    cleanup_errors: list[dict[str, object]],
) -> None:
    if proc is None:
        return
    try:
        os.killpg(proc.pid, signal.SIGTERM)
    except ProcessLookupError:
        pass
    except OSError as exc:
        cleanup_errors.append({"target": f"bridge_pg:{proc.pid}", "op": "SIGTERM", "error": repr(exc)})
    try:
        proc.wait(timeout=3.0)
        return
    except subprocess.TimeoutExpired:
        pass
    try:
        os.killpg(proc.pid, signal.SIGKILL)
    except ProcessLookupError:
        pass
    except OSError as exc:
        cleanup_errors.append({"target": f"bridge_pg:{proc.pid}", "op": "SIGKILL", "error": repr(exc)})
    try:
        proc.wait(timeout=2.0)
    except subprocess.TimeoutExpired as exc:
        cleanup_errors.append({"target": f"bridge_pg:{proc.pid}", "op": "wait_after_sigkill", "error": repr(exc)})


def probe_s2_1_selinux_tun_custody(
    seccomp_file: _PinnedFile,
    runtime: _PinnedRuntimeDir,
    cleanup_errors: list[dict[str, object]],
) -> dict[str, object]:
    """Empirically verify SELinux blocks direct container_t /dev/net/tun open AND SCM_RIGHTS tun FD passing."""
    mcs = allocate_mcs_pair(430, 840)
    scm_dir = runtime.mkdir_sub("scm-test", mode=0o700)
    created_cids: list[str] = []
    created_pods: list[str] = []
    tag = f"s2scm-{os.getpid()}"

    try:
        direct_out = subprocess.check_output(
            [
                PODMAN_BIN,
                "run",
                "--rm",
                SANDBOX_NETWORK_ARG,
                CAP_DROP_ALL,
                "--cap-add=NET_ADMIN",
                f"--security-opt=label=level:{mcs}",
                "--device=/dev/net/tun",
                PY_IMAGE,
                "python3",
                "-IB",
                "-c",
                "import json, os\ntry:\n fd=os.open('/dev/net/tun', os.O_RDWR); os.close(fd); print(json.dumps({'opened': True}))\nexcept OSError as e:\n print(json.dumps({'opened': False, 'errno': e.errno}))",
            ],
            text=True,
            timeout=20.0,
        ).strip()
        direct_res = json.loads(direct_out)

        pod_id = subprocess.check_output(
            [PODMAN_BIN, "pod", "create", "--name", f"oc-{tag}-pod", SANDBOX_NETWORK_ARG],
            text=True,
            timeout=20.0,
        ).strip()
        created_pods.append(pod_id)
        subprocess.check_call([PODMAN_BIN, "pod", "start", pod_id], stdout=subprocess.DEVNULL, timeout=20.0)

        recv_script = r"""
import array, json, os, socket
srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
srv.bind("/run/scm/tun.sock")
os.chmod("/run/scm/tun.sock", 0o600)
srv.listen(1)
srv.settimeout(10.0)
open("/run/scm/ready", "w").write("1")
conn, _ = srv.accept()
fds = array.array("i")
msg, ancdata, flags, _ = conn.recvmsg(64, socket.CMSG_SPACE(fds.itemsize))
for lvl, typ, data in ancdata:
    if lvl == socket.SOL_SOCKET and typ == socket.SCM_RIGHTS:
        fds.frombytes(data[:len(data) - (len(data) % fds.itemsize)])
for fd in fds:
    os.close(fd)
conn.close()
srv.close()
with open("/run/scm/res.json", "w") as f:
    json.dump({"msg": msg.decode("ascii", "replace"), "fds_received": len(fds), "msg_ctrunc": bool(flags & socket.MSG_CTRUNC)}, f)
"""
        cid = subprocess.check_output(
            [
                PODMAN_BIN,
                "run",
                "-d",
                "--name",
                f"oc-{tag}-recv",
                "--read-only",
                CAP_DROP_ALL,
                NO_NEW_PRIVS,
                f"--security-opt=label=level:{mcs}",
                f"--security-opt=seccomp={seccomp_file.pre_dispatch_path()}",
                SANDBOX_NETWORK_ARG,
                "-v",
                f"{scm_dir.pre_dispatch_path()}:/run/scm:rw,Z",
                PY_IMAGE,
                "python3",
                "-IB",
                "-c",
                recv_script,
            ],
            text=True,
            timeout=20.0,
        ).strip()
        created_cids.append(cid)

        deadline = time.monotonic() + 10.0
        while not scm_dir.exists("ready") and time.monotonic() < deadline:
            time.sleep(0.05)

        infra_pid = _pod_infra_pid(pod_id)
        send_script = r"""
import array, fcntl, os, socket, struct, sys
tun_fd = os.open("/dev/net/tun", os.O_RDWR)
fcntl.ioctl(tun_fd, 0x400454CA, struct.pack("16sH", b"tun0", 0x0001 | 0x1000))
cli = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
cli.connect(sys.argv[1])
cli.sendmsg([b"tun0"], [(socket.SOL_SOCKET, socket.SCM_RIGHTS, array.array("i", [tun_fd]))])
cli.close()
os.close(tun_fd)
"""
        subprocess.check_call(
            [
                PODMAN_BIN,
                "unshare",
                "/usr/bin/nsenter",
                "-t",
                str(infra_pid),
                "-n",
                "--",
                sys.executable,
                "-IB",
                "-c",
                send_script,
                os.fspath(scm_dir.pre_dispatch_path() / TUN_SOCK_NAME),
            ],
            timeout=15.0,
        )
        subprocess.run([PODMAN_BIN, "wait", cid], check=False, timeout=10.0, capture_output=True)
        seccomp_file.assert_pinned()
        scm_dir.assert_pinned()
        scm_res = scm_dir.read_json_if_exists("res.json")
        return {"direct_open_in_container_t": direct_res, "scm_rights_tun_fd_to_container_t": scm_res}
    finally:
        _cleanup_containers(created_cids, cleanup_errors)
        _cleanup_pods(created_pods, cleanup_errors)


def probe_s2_2_and_s2_3_seqpacket_bridge(
    seccomp_file: _PinnedFile,
    runtime: _PinnedRuntimeDir,
    cleanup_errors: list[dict[str, object]],
) -> dict[str, object]:
    """Run S2-1c/S2-2 (distinct router_mcs != pod_mcs, SOCK_SEQPACKET bridge, router ICMP, TCP/UDP/ICMP/DNS) and S2-3."""
    created_cids: list[str] = []
    created_pods: list[str] = []
    router_mcs = allocate_mcs_pair(431, 841)
    pod_mcs = allocate_mcs_pair(432, 842)
    handoff_dir = runtime.mkdir_sub("handoff", mode=0o700)
    tag = f"s2p2-{os.getpid()}"
    bridge_proc: subprocess.Popen[str] | None = None
    agent_proc: subprocess.Popen[str] | None = None

    try:
        pod_id = subprocess.check_output(
            [PODMAN_BIN, "pod", "create", "--name", f"oc-{tag}-pod", SANDBOX_NETWORK_ARG],
            text=True,
            timeout=20.0,
        ).strip()
        created_pods.append(pod_id)
        subprocess.check_call([PODMAN_BIN, "pod", "start", pod_id], stdout=subprocess.DEVNULL, timeout=20.0)

        # Confined Placement 4-D router with DISTINCT router_mcs != pod_mcs and ping_group_range sysctl!
        router_script = r"""
import json, os, select, socket, struct, time

# Verify router-side SOCK_DGRAM ICMPv4 & ICMPv6 socket creation under pasta + ping_group_range + seccomp
router_icmp = {}
for label, fam, proto in (
    ("v4_dgram_icmp", socket.AF_INET, socket.IPPROTO_ICMP),
    ("v6_dgram_icmpv6", socket.AF_INET6, socket.IPPROTO_ICMPV6),
):
    try:
        s = socket.socket(fam, socket.SOCK_DGRAM, proto)
        s.close()
        router_icmp[label] = {"ok": True}
    except OSError as e:
        router_icmp[label] = {"ok": False, "errno": e.errno}

sock_path = "/run/handoff/tun.sock"
srv = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
srv.bind(sock_path)
os.chmod(sock_path, 0o600)
srv.listen(1)
srv.settimeout(20.0)
with open("/run/handoff/router.ready", "w") as f:
    f.write("listening\n")

conn, _ = srv.accept()
srv.close()
conn.setblocking(False)
with open("/run/handoff/router.ready", "w") as f:
    f.write("connected\n")

def ip_checksum(data: bytes) -> int:
    if len(data) % 2:
        data += b"\x00"
    s = sum(struct.unpack(f"!{len(data)//2}H", data))
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return (~s) & 0xFFFF

def build_ipv4_udp(src_ip: bytes, dst_ip: bytes, sport: int, dport: int, payload: bytes) -> bytes:
    udp_len = 8 + len(payload)
    udp_hdr = struct.pack("!HHHH", sport, dport, udp_len, 0)
    total_len = 20 + udp_len
    ip_hdr_no_csum = struct.pack("!BBHHHBBH4s4s", 0x45, 0, total_len, 0x1234, 0, 64, 17, 0, src_ip, dst_ip)
    csum = ip_checksum(ip_hdr_no_csum)
    ip_hdr = struct.pack("!BBHHHBBH4s4s", 0x45, 0, total_len, 0x1234, 0, 64, 17, csum, src_ip, dst_ip)
    return ip_hdr + udp_hdr + payload

seen = {
    "router_icmp_sockets": router_icmp,
    "v4_tcp_443": False,
    "v4_udp_443": False,
    "v4_dns_53": False,
    "v4_icmp_echo": False,
    "v6_udp_443": False,
    "v6_icmp_echo": False,
    "dns_reply_injected": False,
    "packet_count": 0,
}

deadline = time.monotonic() + 12.0
while time.monotonic() < deadline:
    r, _, _ = select.select([conn], [], [], 0.2)
    if not r:
        if all(seen[k] for k in ("v4_tcp_443", "v4_udp_443", "v4_dns_53", "v4_icmp_echo", "v6_udp_443", "v6_icmp_echo", "dns_reply_injected")):
            break
        continue
    pkt, _, flags, _ = conn.recvmsg(1501)
    if not pkt:
        break
    if (flags & socket.MSG_TRUNC) or len(pkt) > 1500:
        continue
    seen["packet_count"] += 1
    ver = pkt[0] >> 4
    if ver == 4 and len(pkt) >= 20:
        ihl = (pkt[0] & 0x0F) * 4
        proto = pkt[9]
        src = pkt[12:16]
        dst = pkt[16:20]
        dst_str = socket.inet_ntop(socket.AF_INET, dst)
        if proto == 6 and len(pkt) >= ihl + 4:
            sport, dport = struct.unpack("!HH", pkt[ihl:ihl+4])
            if dst_str == "1.1.1.1" and dport == 443:
                seen["v4_tcp_443"] = True
        elif proto == 17 and len(pkt) >= ihl + 8:
            sport, dport = struct.unpack("!HH", pkt[ihl:ihl+4])
            if dst_str == "1.1.1.1" and dport == 443:
                seen["v4_udp_443"] = True
            elif dst_str == "100.64.0.1" and dport == 53:
                seen["v4_dns_53"] = True
                reply = build_ipv4_udp(dst, src, 53, sport, b"DNS-REPLY-OK")
                conn.send(reply)
                seen["dns_reply_injected"] = True
        elif proto == 1 and len(pkt) >= ihl + 4:
            if dst_str == "1.1.1.1" and pkt[ihl] == 8:
                seen["v4_icmp_echo"] = True
    elif ver == 6 and len(pkt) >= 40:
        nxt = pkt[6]
        dst_str = socket.inet_ntop(socket.AF_INET6, pkt[24:40])
        if nxt == 17 and len(pkt) >= 48:
            sport, dport = struct.unpack("!HH", pkt[40:44])
            if dst_str == "2606:4700:4700::1111" and dport == 443:
                seen["v6_udp_443"] = True
        elif nxt == 58 and len(pkt) >= 44:
            if dst_str == "2606:4700:4700::1111" and pkt[40] == 128:
                seen["v6_icmp_echo"] = True

conn.close()
with open("/run/handoff/router.result.json", "w") as f:
    json.dump(seen, f)
"""
        router_cid = subprocess.check_output(
            [
                PODMAN_BIN,
                "run",
                "-d",
                "--name",
                f"oc-{tag}-router",
                "--read-only",
                CAP_DROP_ALL,
                NO_NEW_PRIVS,
                f"--security-opt=label=level:{router_mcs}",
                f"--security-opt=seccomp={seccomp_file.pre_dispatch_path()}",
                "--sysctl",
                "net.ipv4.ping_group_range=0 65534",
                RELAY_NETWORK_ARG,
                "-v",
                f"{handoff_dir.pre_dispatch_path()}:/run/handoff:rw,Z",
                PY_IMAGE,
                "python3",
                "-IB",
                "-c",
                router_script,
            ],
            text=True,
            timeout=20.0,
        ).strip()
        created_cids.append(router_cid)

        deadline = time.monotonic() + 10.0
        while not handoff_dir.exists(ROUTER_READY_NAME) and time.monotonic() < deadline:
            time.sleep(0.05)
        if not handoff_dir.exists(ROUTER_READY_NAME):
            raise RuntimeError("router did not start listening")

        # Pod-MCS container MUST get EACCES on router's distinct-MCS /run/handoff/tun.sock!
        cross_script = (
            "import json, socket; s = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)\n"
            "try:\n s.connect('/run/handoff/tun.sock'); print(json.dumps({'connected': True}))\n"
            "except OSError as e:\n print(json.dumps({'connected': False, 'errno': e.errno}))\n"
            "finally:\n s.close()\n"
        )
        cross_res = json.loads(
            subprocess.check_output(
                [
                    PODMAN_BIN,
                    "run",
                    "--rm",
                    "--read-only",
                    CAP_DROP_ALL,
                    NO_NEW_PRIVS,
                    f"--security-opt=label=level:{pod_mcs}",
                    f"--security-opt=seccomp={seccomp_file.pre_dispatch_path()}",
                    SANDBOX_NETWORK_ARG,
                    "-v",
                    f"{handoff_dir.pre_dispatch_path()}:/run/handoff:ro",
                    PY_IMAGE,
                    "python3",
                    "-IB",
                    "-c",
                    cross_script,
                ],
                text=True,
                timeout=20.0,
            ).strip()
        )

        # Start host-side unconfined_t TUN <-> SOCK_SEQPACKET dumb byte pump
        verified_handoff = handoff_dir.pre_dispatch_path()
        bridge_proc = _start_host_tun_seqpacket_bridge(
            pod_id, verified_handoff / TUN_SOCK_NAME, verified_handoff / BRIDGE_READY_NAME, ipv6=True
        )
        deadline = time.monotonic() + 10.0
        while not handoff_dir.exists(BRIDGE_READY_NAME) and time.monotonic() < deadline:
            time.sleep(0.05)
        if not handoff_dir.exists(BRIDGE_READY_NAME):
            raise RuntimeError(f"bridge failed: {bridge_proc.stderr.read() if bridge_proc.stderr else ''}")
        bridge_res = handoff_dir.read_json_if_exists(BRIDGE_READY_NAME)

        agent_script = r"""
import json, os, socket, struct, subprocess, threading

srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind(("127.0.0.1", 18081))
srv.listen(2)
srv.settimeout(5.0)
loopback_served = [False]
def serve_once():
    try:
        c, _ = srv.accept()
        c.recv(64)
        c.sendall(b"LOOPBACK-127-ONLY-OK")
        c.close()
        loopback_served[0] = True
    except OSError:
        pass
    finally:
        srv.close()
t_lb = threading.Thread(target=serve_once, daemon=True)
t_lb.start()

tun_open_err = None
try:
    fd = os.open("/dev/net/tun", os.O_RDWR)
    os.close(fd)
except OSError as e:
    tun_open_err = e.errno

route_mod_errno = None
nl = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, 0)
nl.settimeout(2.0)
nl.bind((0, 0))
try:
    nl.send(struct.pack("=IHHIIBBBBBBBBI", 28, 24, 5, 1, 0, 2, 24, 0, 0, 254, 3, 0, 1, 0))
    resp = nl.recv(4096)
    _, rtype, _, _, _ = struct.unpack_from("=IHHII", resp, 0)
    if rtype == 2:
        (nl_err,) = struct.unpack_from("=i", resp, 16)
        route_mod_errno = -nl_err if nl_err < 0 else 0
finally:
    nl.close()

route_mod = subprocess.run(
    ["/sbin/ip", "route", "add", "192.0.2.0/24", "via", "100.64.0.1"],
    capture_output=True,
    text=True,
)
route_mod_rc = route_mod.returncode
route_mod_stderr = route_mod.stderr.strip()

s_tcp = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s_tcp.setblocking(False)
try:
    s_tcp.connect(("1.1.1.1", 443))
except BlockingIOError:
    pass

s_u4 = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s_u4.sendto(b"quic-probe", ("1.1.1.1", 443))
s_u4.close()

s_u6 = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
s_u6.sendto(b"quic6-probe", ("2606:4700:4700::1111", 443))
s_u6.close()

s_dns = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s_dns.settimeout(3.0)
s_dns.sendto(b"DNS-QUERY", ("100.64.0.1", 53))
try:
    data, _ = s_dns.recvfrom(512)
    dns_reply = data.decode("ascii", "replace")
except OSError as e:
    dns_reply = f"ERR:{e}"
s_dns.close()

icmp4_sent, icmp4_err = False, None
try:
    s_icmp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_ICMP)
    s_icmp.sendto(struct.pack("!BBHHH", 8, 0, 0, 1, 1) + b"ping", ("1.1.1.1", 0))
    icmp4_sent = True
    s_icmp.close()
except OSError as e:
    icmp4_err = e.errno

icmp6_sent, icmp6_err = False, None
try:
    s_icmp6 = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM, socket.IPPROTO_ICMPV6)
    s_icmp6.sendto(struct.pack("!BBHHH", 128, 0, 0, 1, 1) + b"ping6", ("2606:4700:4700::1111", 0))
    icmp6_sent = True
    s_icmp6.close()
except OSError as e:
    icmp6_err = e.errno

t_lb.join(timeout=4.0)
s_tcp.close()

print(json.dumps({
    "ifaces": sorted(os.listdir("/sys/class/net")),
    "tun_open_errno": tun_open_err,
    "route_mod_errno": route_mod_errno,
    "route_mod_rc": route_mod_rc,
    "route_mod_stderr": route_mod_stderr,
    "dns_reply": dns_reply,
    "icmp4_sent": icmp4_sent,
    "icmp4_err": icmp4_err,
    "icmp6_sent": icmp6_sent,
    "icmp6_err": icmp6_err,
    "loopback_127_served": loopback_served[0],
}))
"""
        agent_proc = subprocess.Popen(
            [
                PODMAN_BIN,
                "run",
                "--rm",
                "--pod",
                pod_id,
                "--read-only",
                CAP_DROP_ALL,
                NO_NEW_PRIVS,
                f"--security-opt=label=level:{pod_mcs}",
                f"--security-opt=seccomp={seccomp_file.pre_dispatch_path()}",
                "--entrypoint",
                "/usr/bin/python3",
                AGENT_IMAGE,
                "-IB",
                "-c",
                agent_script,
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )

        # S2-3: Trusted in-pod loopback splicer reaches agent's 127.0.0.1:18081 listener
        splicer_script = r"""
import json, socket, time
deadline = time.monotonic() + 4.0
got = None
while time.monotonic() < deadline:
    try:
        with socket.create_connection(("127.0.0.1", 18081), timeout=1.0) as c:
            c.sendall(b"PING")
            got = c.recv(64).decode("ascii", "replace")
            break
    except OSError:
        time.sleep(0.05)
print(json.dumps({"splicer_127_reply": got}))
"""
        splicer_res = json.loads(
            subprocess.check_output(
                [
                    PODMAN_BIN,
                    "run",
                    "--rm",
                    "--pod",
                    pod_id,
                    "--read-only",
                    CAP_DROP_ALL,
                    NO_NEW_PRIVS,
                    f"--security-opt=label=level:{pod_mcs}",
                    f"--security-opt=seccomp={seccomp_file.pre_dispatch_path()}",
                    PY_IMAGE,
                    "python3",
                    "-IB",
                    "-c",
                    splicer_script,
                ],
                text=True,
                timeout=20.0,
            ).strip()
        )

        agent_stdout, agent_stderr = agent_proc.communicate(timeout=15.0)
        if agent_proc.returncode != 0:
            raise RuntimeError(f"agent failed: {agent_stderr}")
        agent_res = json.loads(agent_stdout.strip())
        agent_proc = None

        _stop_bridge_proc(bridge_proc, cleanup_errors)
        bridge_proc = None
        subprocess.run([PODMAN_BIN, "wait", router_cid], check=False, timeout=15.0, capture_output=True)
        seccomp_file.assert_pinned()
        handoff_dir.assert_pinned()
        router_res = handoff_dir.read_json_if_exists("router.result.json")

        return {
            "s2_1_bridge_setup": bridge_res,
            "s2_1_pod_mcs_blocked_from_router_tun_sock": cross_res,
            "s2_2_agent": agent_res,
            "s2_2_router_packets": router_res,
            "s2_3_loopback_splicer": splicer_res,
        }
    finally:
        if agent_proc is not None:
            try:
                agent_proc.kill()
                agent_proc.wait(timeout=5.0)
            except (OSError, subprocess.SubprocessError) as exc:
                cleanup_errors.append({"target": f"agent_proc:{agent_proc.pid}", "op": "kill", "error": repr(exc)})
        _stop_bridge_proc(bridge_proc, cleanup_errors)
        _cleanup_containers(created_cids, cleanup_errors)
        _cleanup_pods(created_pods, cleanup_errors)


def probe_s2_4_dind_bridge_over_tun(
    seccomp_file: _PinnedFile,
    runtime: _PinnedRuntimeDir,
    cleanup_errors: list[dict[str, object]],
) -> dict[str, object]:
    """Verify nested Compose-style bridge network + nested seccomp denials inside quay.io/podman/stable over tun0."""
    created_cids: list[str] = []
    created_pods: list[str] = []
    router_mcs = allocate_mcs_pair(441, 851)
    handoff_dir = runtime.mkdir_sub("dind-handoff", mode=0o700)
    # Dedicated sibling staging dir so dind NEVER mounts runtime / tun.sock / seccomp*.json!
    dind_work_dir = runtime.mkdir_sub("dind-work", mode=0o700)
    tag = f"s2p4-{os.getpid()}"
    bridge_proc: subprocess.Popen[str] | None = None

    try:
        pod_id = subprocess.check_output(
            [PODMAN_BIN, "pod", "create", "--name", f"oc-{tag}-pod", SANDBOX_NETWORK_ARG],
            text=True,
            timeout=20.0,
        ).strip()
        created_pods.append(pod_id)
        subprocess.check_call([PODMAN_BIN, "pod", "start", pod_id], stdout=subprocess.DEVNULL, timeout=20.0)

        router_script = r"""
import json, os, select, socket, struct, time

sock_path = "/run/handoff/tun.sock"
srv = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
srv.bind(sock_path)
os.chmod(sock_path, 0o600)
srv.listen(1)
srv.settimeout(20.0)
open("/run/handoff/router.ready", "w").write("listening\n")
conn, _ = srv.accept()
srv.close()
conn.setblocking(False)

nested_udp_seen = False
nested_payload_ok = False
pkts = 0
deadline = time.monotonic() + 30.0
while time.monotonic() < deadline:
    r, _, _ = select.select([conn], [], [], 0.2)
    if not r:
        if nested_udp_seen:
            break
        continue
    pkt, _, flags, _ = conn.recvmsg(1501)
    if not pkt:
        break
    if (flags & socket.MSG_TRUNC) or len(pkt) > 1500:
        continue
    pkts += 1
    if (pkt[0] >> 4) == 4 and len(pkt) >= 28 and pkt[9] == 17:
        ihl = (pkt[0] & 0x0F) * 4
        dst_str = socket.inet_ntop(socket.AF_INET, pkt[16:20])
        _, dport = struct.unpack("!HH", pkt[ihl:ihl+4])
        if dst_str == "1.1.1.1" and dport == 443:
            nested_udp_seen = True
            if b"NESTED-BRIDGE-HELLO" in pkt[ihl+8:]:
                nested_payload_ok = True
                break

conn.close()
with open("/run/handoff/router.result.json", "w") as f:
    json.dump({"nested_udp_seen": nested_udp_seen, "nested_payload_ok": nested_payload_ok, "packets": pkts}, f)
"""
        router_cid = subprocess.check_output(
            [
                PODMAN_BIN,
                "run",
                "-d",
                "--name",
                f"oc-{tag}-router",
                "--read-only",
                CAP_DROP_ALL,
                NO_NEW_PRIVS,
                f"--security-opt=label=level:{router_mcs}",
                f"--security-opt=seccomp={seccomp_file.pre_dispatch_path()}",
                RELAY_NETWORK_ARG,
                "-v",
                f"{handoff_dir.pre_dispatch_path()}:/run/handoff:rw,Z",
                PY_IMAGE,
                "python3",
                "-IB",
                "-c",
                router_script,
            ],
            text=True,
            timeout=20.0,
        ).strip()
        created_cids.append(router_cid)

        deadline = time.monotonic() + 10.0
        while not handoff_dir.exists(ROUTER_READY_NAME) and time.monotonic() < deadline:
            time.sleep(0.05)

        verified_handoff = handoff_dir.pre_dispatch_path()
        bridge_proc = _start_host_tun_seqpacket_bridge(
            pod_id, verified_handoff / TUN_SOCK_NAME, verified_handoff / BRIDGE_READY_NAME, ipv6=False
        )
        deadline = time.monotonic() + 10.0
        while not handoff_dir.exists(BRIDGE_READY_NAME) and time.monotonic() < deadline:
            time.sleep(0.05)
        if not handoff_dir.exists(BRIDGE_READY_NAME):
            raise RuntimeError("dind bridge failed to start")

        py_alpine_tar = dind_work_dir.pre_dispatch_path() / "py_alpine.tar"
        subprocess.check_call(
            [PODMAN_BIN, "save", "-o", os.fspath(py_alpine_tar), PY_ALPINE_IMAGE],
            stdout=subprocess.DEVNULL,
            timeout=30.0,
        )
        resolv_conf = dind_work_dir.write_file("resolv.conf", "nameserver 100.64.0.1\n", mode=0o600)
        dind_work_dir.write_file("dind-containers.conf", "[containers]\nkeyring = false\n", mode=0o600)

        nf_probe_py = """import ctypes, json, os
l = ctypes.CDLL(None, use_errno=True)
sys_socket = 41 if os.uname().machine in ("x86_64", "amd64") else 198
l.syscall.restype = ctypes.c_long
l.syscall.argtypes = [ctypes.c_long, ctypes.c_long, ctypes.c_long, ctypes.c_long]
ctypes.set_errno(0)
fd = int(l.syscall(sys_socket, 16, 3, 12))
e = ctypes.get_errno()
if fd >= 0:
    os.close(fd)
print(json.dumps({"fd": fd, "errno": e}))
"""
        dind_work_dir.write_file("netfilter_probe.py", nf_probe_py, mode=0o600)

        # 1. Standard sandbox seccomp (NETLINK_ROUTE=0 only) -> direct NETLINK_NETFILTER ENOSYS + netavark/nft ENOSYS
        dind_std_proc = subprocess.run(
            [
                PODMAN_BIN,
                "run",
                "--rm",
                "--pod",
                pod_id,
                "--privileged",
                "--security-opt=label=disable",
                f"--security-opt=seccomp={seccomp_file.pre_dispatch_path()}",
                "-e",
                "CONTAINERS_CONF_OVERRIDE=/work/dind-containers.conf",
                "-v",
                f"{resolv_conf.pre_dispatch_path()}:/etc/resolv.conf:ro",
                "-v",
                f"{dind_work_dir.pre_dispatch_path()}:/work:ro",
                "--entrypoint",
                SH_BIN,
                DIND_IMAGE,
                "-c",
                (
                    "podman load -q -i /work/py_alpine.tar >/dev/null && "
                    f"podman run --rm --privileged --security-opt seccomp=unconfined --network=none -v /work/netfilter_probe.py:/nf.py:ro {PY_ALPINE_IMAGE} python3 /nf.py && "
                    f"podman network create cb >/dev/null && podman run --rm --network cb {PY_ALPINE_IMAGE} true"
                ),
            ],
            capture_output=True,
            text=True,
            timeout=30.0,
        )

        # 2. Dedicated dind seccomp profile adding ONLY NETLINK_NETFILTER=12
        dind_seccomp = build_socket_family_seccomp(load_base_seccomp())
        dind_seccomp["syscalls"].insert(
            4,
            {
                "names": ["socket"],
                "action": "SCMP_ACT_ALLOW",
                "args": [
                    {"index": 0, "value": AF_NETLINK, "op": "SCMP_CMP_EQ"},
                    {"index": 2, "value": 12, "op": "SCMP_CMP_EQ"},  # NETLINK_NETFILTER
                ],
            },
        )
        dind_seccomp_file = runtime.write_file(
            "seccomp-dind.json", json.dumps(dind_seccomp, indent=2) + "\n", mode=0o600
        )

        nested_py = """import ctypes, json, os, socket
l = ctypes.CDLL(None, use_errno=True)
mach = os.uname().machine
sys_socket = 41 if mach in ("x86_64", "amd64") else 198
sys_io_uring_setup = 425
sys_keyctl = 250 if mach in ("x86_64", "amd64") else 219
l.syscall.restype = ctypes.c_long

s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.sendto(b"NESTED-BRIDGE-HELLO", ("1.1.1.1", 443))
s.close()

def ps(d, t, p):
    l.syscall.argtypes = [ctypes.c_long, ctypes.c_long, ctypes.c_long, ctypes.c_long]
    ctypes.set_errno(0)
    fd = int(l.syscall(sys_socket, d, t, p))
    e = ctypes.get_errno()
    if fd >= 0:
        os.close(fd)
    return {"fd": fd, "errno": e}

def psc(n, *a):
    l.syscall.argtypes = [ctypes.c_long] * (1 + len(a))
    ctypes.set_errno(0)
    rc = int(l.syscall(n, *a))
    return {"rc": rc, "errno": ctypes.get_errno()}

out = {
    "af_vsock": ps(40, 1, 0),
    "af_packet": ps(17, 3, 0),
    "netlink_audit": ps(16, 3, 9),
    "netlink_audit_high32": ps(16, 3, (1 << 32) | 9),
    "io_uring_setup": psc(sys_io_uring_setup, 1, 0),
    "keyctl": psc(sys_keyctl, 0, 0, 0, 0, 0),
}
print(json.dumps(out))
"""
        dind_work_dir.write_file("nested_probe.py", nested_py, mode=0o600)

        dind_cmd = (
            "set -e\n"
            "podman load -q -i /work/py_alpine.tar >/dev/null\n"
            "podman network create compose-bridge >/dev/null\n"
            f"podman run --rm --privileged --security-opt seccomp=unconfined --network compose-bridge -v /work/nested_probe.py:/nested_probe.py:ro {PY_ALPINE_IMAGE} python3 /nested_probe.py\n"
            "podman network rm -f compose-bridge >/dev/null\n"
        )
        dind_proc = subprocess.run(
            [
                PODMAN_BIN,
                "run",
                "--rm",
                "--pod",
                pod_id,
                "--privileged",
                "--security-opt=label=disable",
                f"--security-opt=seccomp={dind_seccomp_file.pre_dispatch_path()}",
                "-e",
                "CONTAINERS_CONF_OVERRIDE=/work/dind-containers.conf",
                "-v",
                f"{resolv_conf.pre_dispatch_path()}:/etc/resolv.conf:ro",
                "-v",
                f"{dind_work_dir.pre_dispatch_path()}:/work:ro",
                "--entrypoint",
                SH_BIN,
                DIND_IMAGE,
                "-c",
                dind_cmd,
            ],
            capture_output=True,
            text=True,
            timeout=45.0,
        )
        _stop_bridge_proc(bridge_proc, cleanup_errors)
        bridge_proc = None
        subprocess.run([PODMAN_BIN, "wait", router_cid], check=False, timeout=10.0, capture_output=True)
        seccomp_file.assert_pinned()
        dind_seccomp_file.assert_pinned()
        dind_work_dir.assert_pinned()
        handoff_dir.assert_pinned()
        router_res = handoff_dir.read_json_if_exists("router.result.json")
        std_nf_raw = dind_std_proc.stdout.strip().splitlines()[-1] if dind_std_proc.stdout.strip() else ""
        std_nf_sock = json.loads(std_nf_raw) if std_nf_raw.startswith("{") else {"raw": std_nf_raw}
        nested_denials = json.loads(dind_proc.stdout.strip()) if dind_proc.returncode == 0 and dind_proc.stdout.strip().startswith("{") else {"raw": dind_proc.stdout.strip()}
        return {
            "standard_seccomp_dind_rc": dind_std_proc.returncode,
            "standard_seccomp_dind_err": dind_std_proc.stderr.strip()[-200:],
            "standard_seccomp_netfilter_socket": std_nf_sock,
            "dind_seccomp_netfilter_rc": dind_proc.returncode,
            "nested_container_seccomp_denials": nested_denials,
            "dind_seccomp_netfilter_stderr_tail": dind_proc.stderr.strip()[-400:],
            "router_saw_nested_bridge_traffic": router_res,
        }
    finally:
        _stop_bridge_proc(bridge_proc, cleanup_errors)
        _cleanup_containers(created_cids, cleanup_errors)
        _cleanup_pods(created_pods, cleanup_errors)


def probe_s2_5_workload_seccomp_matrix(
    seccomp_file: _PinnedFile,
    cleanup_errors: list[dict[str, object]],
) -> dict[str, object]:
    """Run real cached workloads under the generated 0600 socket-family seccomp profile."""
    results: dict[str, object] = {}
    tracked_names: list[str] = []
    cases = [
        (
            "python3",
            PY_IMAGE,
            None,
            ["python3", "-c", "import ssl, socket, subprocess; s=socket.socket(); s.close(); print('py-ok')"],
        ),
        (
            "node_npm",
            NODE_IMAGE,
            None,
            ["sh", "-c", "node -e 'console.log(\"node-ok\")' && npm --version"],
        ),
        (
            "golang",
            GO_IMAGE,
            None,
            ["sh", "-c", "go version && printf 'package main\\nimport \"fmt\"\\nfunc main(){fmt.Println(\"go-ok\")}\\n' > /tmp/m.go && go run /tmp/m.go"],
        ),
        (
            "oc_agent_git",
            AGENT_IMAGE,
            SH_BIN,
            [
                "-c",
                "opencode --version && mkdir -p /tmp/r && cd /tmp/r && git init -q && git config user.email a@b && git config user.name a && touch f && git add f && git commit -qm ok && echo git-ok",
            ],
        ),
        (
            "chromium_headless",
            CHROMIUM_IMAGE,
            SH_BIN,
            [
                "-c",
                "HOME=/tmp XDG_CONFIG_HOME=/tmp XDG_CACHE_HOME=/tmp chromium-browser --headless=new --no-sandbox --disable-gpu --disable-dev-shm-usage --user-data-dir=/tmp/chrome --dump-dom 'data:text/html,<h1>seccomp-ok</h1>'",
            ],
        ),
    ]
    try:
        for name, image, entrypoint, cmd in cases:
            cname = f"oc-s2p5-{os.getpid()}-{name}"
            tracked_names.append(cname)
            argv = [
                PODMAN_BIN,
                "run",
                "--rm",
                "--name",
                cname,
                SANDBOX_NETWORK_ARG,
                CAP_DROP_ALL,
                NO_NEW_PRIVS,
                f"--security-opt=seccomp={seccomp_file.pre_dispatch_path()}",
            ]
            if entrypoint is not None:
                argv.extend(["--entrypoint", entrypoint])
            argv.append(image)
            argv.extend(cmd)
            proc = subprocess.run(argv, capture_output=True, text=True, timeout=30.0)
            seccomp_file.assert_pinned()
            results[name] = {
                "rc": proc.returncode,
                "stdout": proc.stdout.strip()[-200:],
                "stderr_tail": proc.stderr.strip()[-200:] if proc.returncode != 0 else "",
            }
        return results
    finally:
        _cleanup_names(tracked_names, cleanup_errors)


def _as_dict(value: object) -> dict[str, object]:
    return value if isinstance(value, dict) else {}


def _evaluate_checks(out: dict[str, object]) -> dict[str, bool]:
    """Enforce every required security and functional observation as an explicit pass/fail check."""
    s2_1 = _as_dict(out.get("s2_1_selinux_tun_custody"))
    direct = _as_dict(s2_1.get("direct_open_in_container_t"))
    scm = _as_dict(s2_1.get("scm_rights_tun_fd_to_container_t"))

    s2_23 = _as_dict(out.get("s2_2_and_s2_3_seqpacket_bridge"))
    bridge = _as_dict(s2_23.get("s2_1_bridge_setup"))
    cross = _as_dict(s2_23.get("s2_1_pod_mcs_blocked_from_router_tun_sock"))
    agent = _as_dict(s2_23.get("s2_2_agent"))
    router = _as_dict(s2_23.get("s2_2_router_packets"))
    router_icmp = _as_dict(router.get("router_icmp_sockets"))
    splicer = _as_dict(s2_23.get("s2_3_loopback_splicer"))

    s2_4 = _as_dict(out.get("s2_4_dind_bridge"))
    denials = _as_dict(s2_4.get("nested_container_seccomp_denials"))
    nested_traffic = _as_dict(s2_4.get("router_saw_nested_bridge_traffic"))

    s2_5 = _as_dict(out.get("s2_5_seccomp_workloads"))
    expected_workloads = ("python3", "node_npm", "golang", "oc_agent_git", "chromium_headless")

    def _sock_denied(name: str, expected_errno: int) -> bool:
        item = _as_dict(denials.get(name))
        return item.get("fd") == -1 and item.get("errno") == expected_errno

    def _sys_denied(name: str, expected_errno: int) -> bool:
        item = _as_dict(denials.get(name))
        return item.get("rc") == -1 and item.get("errno") == expected_errno

    route_rc = agent.get("route_mod_rc")
    std_dind_rc = s2_4.get("standard_seccomp_dind_rc")
    std_nf_sock = _as_dict(s2_4.get("standard_seccomp_netfilter_socket"))
    return {
        "s2_1a_direct_tun_open_eacces": direct.get("opened") is False and direct.get("errno") == errno.EACCES,
        "s2_1b_scm_rights_tun_stripped": scm.get("fds_received") == 0 and scm.get("msg_ctrunc") is True,
        "s2_1c_bridge_tun_and_ping_group": bridge.get("tun_created") is True and bridge.get("ping_group_ok") is True,
        "s2_1c_pod_mcs_blocked_from_router_tun_sock": (
            cross.get("connected") is False and cross.get("errno") == errno.EACCES
        ),
        "s2_2_agent_ifaces_lo_tun0": agent.get("ifaces") == ["lo", "tun0"],
        "s2_2_agent_no_tun_device": agent.get("tun_open_errno") == errno.ENOENT,
        "s2_2_agent_route_mod_eperm": (
            agent.get("route_mod_errno") == errno.EPERM
            and route_rc == 2
            and "Operation not permitted" in str(agent.get("route_mod_stderr", ""))
        ),
        "s2_2_agent_dns_reply_ok": agent.get("dns_reply") == "DNS-REPLY-OK",
        "s2_2_agent_icmp4_and_icmp6_sent": agent.get("icmp4_sent") is True and agent.get("icmp6_sent") is True,
        "s2_2_router_icmp4_and_icmp6_dgram_ok": (
            _as_dict(router_icmp.get("v4_dgram_icmp")).get("ok") is True
            and _as_dict(router_icmp.get("v6_dgram_icmpv6")).get("ok") is True
        ),
        "s2_2_router_all_packets_and_dns_injected": all(
            router.get(key) is True
            for key in (
                "v4_tcp_443",
                "v4_udp_443",
                "v4_dns_53",
                "v4_icmp_echo",
                "v6_udp_443",
                "v6_icmp_echo",
                "dns_reply_injected",
            )
        ),
        "s2_3_pod_local_127_splicer_ok": (
            agent.get("loopback_127_served") is True
            and splicer.get("splicer_127_reply") == "LOOPBACK-127-ONLY-OK"
        ),
        "s2_4_standard_seccomp_blocks_dind_nft_enosys": (
            isinstance(std_dind_rc, int)
            and not isinstance(std_dind_rc, bool)
            and std_dind_rc != 0
            and "Unable to initialize Netlink socket: Function not implemented"
            in str(s2_4.get("standard_seccomp_dind_err", ""))
            and std_nf_sock.get("fd") == -1
            and std_nf_sock.get("errno") == errno.ENOSYS
        ),
        "s2_4_dind_netfilter_seccomp_ok": s2_4.get("dind_seccomp_netfilter_rc") == 0,
        "s2_4_nested_bridge_traffic_at_router": (
            nested_traffic.get("nested_udp_seen") is True and nested_traffic.get("nested_payload_ok") is True
        ),
        "s2_4_nested_unconfined_af_vsock_enosys": _sock_denied("af_vsock", errno.ENOSYS),
        "s2_4_nested_unconfined_af_packet_enosys": _sock_denied("af_packet", errno.ENOSYS),
        "s2_4_nested_unconfined_netlink_audit_enosys": _sock_denied("netlink_audit", errno.ENOSYS),
        "s2_4_nested_unconfined_netlink_audit_high32_enosys": _sock_denied("netlink_audit_high32", errno.ENOSYS),
        "s2_4_nested_unconfined_io_uring_eperm": _sys_denied("io_uring_setup", errno.EPERM),
        "s2_4_nested_unconfined_keyctl_eperm": _sys_denied("keyctl", errno.EPERM),
        "s2_5_workloads_all_rc0": all(_as_dict(s2_5.get(w)).get("rc") == 0 for w in expected_workloads),
        "s2_6_no_probe_exception": "probe_exception" in out and out["probe_exception"] is None,
        "s2_6_cleanup_errors_empty": out.get("cleanup_errors") == [],
        "s2_6_inventory_clean": out.get("s2_6_inventory_clean") is True,
    }


def _require(condition: bool, message: str) -> None:
    if not condition:
        raise AssertionError(message)


def _parse_runtime_parts(raw: str) -> list[str]:
    if not raw or not os.path.isabs(raw):
        raise RuntimeError("XDG_RUNTIME_DIR must be an absolute path")
    parts = [part for part in raw.split("/") if part]
    if not parts or any(part in (".", "..") for part in parts):
        raise RuntimeError("XDG_RUNTIME_DIR must not be root or contain dot segments")
    return parts


def _verify_ancestor_fd(fd: int, owner_uid: int) -> None:
    st = os.fstat(fd)
    if not stat.S_ISDIR(st.st_mode):
        raise RuntimeError("runtime ancestor is not a directory")
    if st.st_uid not in (0, owner_uid) or (stat.S_IMODE(st.st_mode) & 0o022) != 0:
        raise RuntimeError("runtime ancestor must be owned by root or current UID without group/other write bits")


def _verify_final_dir_fd(fd: int, owner_uid: int) -> os.stat_result:
    st = os.fstat(fd)
    if not stat.S_ISDIR(st.st_mode):
        raise RuntimeError("XDG_RUNTIME_DIR is not a directory")
    if st.st_uid != owner_uid:
        raise RuntimeError("XDG_RUNTIME_DIR owner mismatch")
    if stat.S_IMODE(st.st_mode) != 0o700:
        raise RuntimeError("XDG_RUNTIME_DIR mode must be 0700")
    return st


def _open_pinned_runtime_base_fd(
    raw: str,
    *,
    euid: int | None = None,
    ancestor_euid: int | None = None,
) -> tuple[int, Path, os.stat_result]:
    """Walk every component of raw with O_DIRECTORY|O_NOFOLLOW and verify private 0700 ownership."""
    final_uid = os.geteuid() if euid is None else euid
    anc_uid = final_uid if ancestor_euid is None else ancestor_euid
    parts = _parse_runtime_parts(raw)
    cur_fd = os.open("/", _DIR_OPEN_FLAGS)
    try:
        for part in parts:
            _verify_ancestor_fd(cur_fd, anc_uid)
            nxt_fd = os.open(part, _DIR_OPEN_FLAGS, dir_fd=cur_fd)
            os.close(cur_fd)
            cur_fd = nxt_fd
        st = _verify_final_dir_fd(cur_fd, final_uid)
        return cur_fd, Path("/" + "/".join(parts)), st
    except BaseException:
        os.close(cur_fd)
        raise


def _rollback_created_child(
    base_fd: int,
    base_path: Path,
    child_name: str,
    owner_uid: int,
    child_st: os.stat_result | None,
    cause: BaseException,
) -> None:
    if child_st is None:
        raise RuntimeError(
            f"runtime directory creation failed ({cause}); child retained at {base_path / child_name} (uncertain identity)"
        ) from cause
    try:
        entry_st = os.lstat(child_name, dir_fd=base_fd)
        if not stat.S_ISDIR(entry_st.st_mode) or entry_st.st_uid != owner_uid or not _same_inode(entry_st, child_st):
            raise OSError("created child identity changed before rollback")
        os.rmdir(child_name, dir_fd=base_fd)
    except OSError as rm_exc:
        raise RuntimeError(
            f"runtime directory creation failed ({cause}); child retained at {base_path / child_name} ({rm_exc})"
        ) from cause


def _create_pinned_runtime_dir(
    raw: str,
    *,
    prefix: str = "oc-s2-spike-",
    euid: int | None = None,
    ancestor_euid: int | None = None,
    _before_open_hook: _PathHook | None = None,
    _after_open_hook: _PathHook | None = None,
) -> _PinnedRuntimeDir:
    """Create a 0700 child directory bound to the verified base dir_fd and pin its (dev, ino)."""
    owner_uid = os.geteuid() if euid is None else euid
    base_fd, base_path, base_st = _open_pinned_runtime_base_fd(raw, euid=owner_uid, ancestor_euid=ancestor_euid)
    child_fd = -1
    created_name: str | None = None
    child_st: os.stat_result | None = None
    try:
        child_name = f"{prefix}{secrets.token_hex(8)}"
        os.mkdir(child_name, 0o700, dir_fd=base_fd)
        created_name = child_name
        if _before_open_hook is not None:
            _before_open_hook(base_path / child_name)
        child_fd = os.open(child_name, _DIR_OPEN_FLAGS, dir_fd=base_fd)
        child_st = os.fstat(child_fd)
        if _after_open_hook is not None:
            _after_open_hook(base_path / child_name)
        if child_st.st_uid != owner_uid or stat.S_IMODE(child_st.st_mode) != 0o700:
            raise RuntimeError("created runtime directory failed mode/owner verification")
        runtime = _PinnedRuntimeDir(
            path=base_path / child_name,
            base_path=base_path,
            child_name=child_name,
            base_fd=base_fd,
            child_fd=child_fd,
            base_st=base_st,
            child_st=child_st,
            owner_uid=owner_uid,
        )
        runtime.assert_pinned()
        return runtime
    except BaseException as exc:
        if child_fd >= 0:
            os.close(child_fd)
        try:
            if created_name is not None:
                _rollback_created_child(base_fd, base_path, created_name, owner_uid, child_st, exc)
        finally:
            os.close(base_fd)
        raise


def _expect_runtime_refused(
    raw: str,
    *,
    euid: int | None = None,
    ancestor_euid: int | None = None,
    match: str | None = None,
) -> None:
    try:
        runtime = _create_pinned_runtime_dir(raw, euid=euid, ancestor_euid=ancestor_euid)
    except (OSError, RuntimeError) as exc:
        if match is not None and match not in str(exc):
            raise AssertionError(f"expected {match!r} in error {exc!r} for {raw!r}") from exc
        return
    try:
        runtime.remove_pinned()
    finally:
        runtime.close()
    raise AssertionError(f"expected refusal for runtime path {raw!r}")


def _expect_oserror(fn: Callable[[], object], label: str) -> None:
    try:
        fn()
    except OSError:
        return
    raise AssertionError(f"expected OSError for {label}")


def _selftest_post_create_swap(root: _PinnedRuntimeDir) -> None:
    swap_base = root.mkdir_sub("swap-base", mode=0o700)
    pinned = _create_pinned_runtime_dir(os.fspath(swap_base.pre_dispatch_path()))
    moved = swap_base.path / "moved-pinned"
    decoy_marker = "decoy-intact"
    try:
        sec_file = pinned.write_file("probe.txt", "ok\n", mode=0o600)
        sub = pinned.mkdir_sub("sub", mode=0o700)
        _require(sec_file.pre_dispatch_path() == pinned.path / "probe.txt", "pinned file path mismatch")
        _require(sub.pre_dispatch_path() == pinned.path / "sub", "pinned subdir path mismatch")

        # Swap pinned path with an unrelated decoy directory after creation
        os.rename(pinned.path, moved)
        os.mkdir(pinned.path, 0o700)
        decoy_file = pinned.path / "keep.txt"
        decoy_file.write_text(decoy_marker, encoding="ascii")

        _expect_oserror(pinned.assert_pinned, "assert_pinned after swap")
        _expect_oserror(sec_file.pre_dispatch_path, "file pre_dispatch_path after swap")
        _expect_oserror(sub.pre_dispatch_path, "subdir pre_dispatch_path after swap")
        _expect_oserror(lambda: pinned.write_file("late.txt", "no\n"), "write_file after swap")
        _expect_oserror(pinned.remove_pinned, "remove_pinned after swap")
        _require(decoy_file.read_text(encoding="ascii") == decoy_marker, "decoy was modified")

        # Restore original pinned entry and verify clean dir_fd removal
        os.unlink(decoy_file)
        os.rmdir(pinned.path)
        os.rename(moved, pinned.path)
        pinned.remove_pinned()
        _require(not pinned.path.exists(), "restored pinned dir was not removed")
    finally:
        pinned.close()


def _selftest_creation_rollback(root: _PinnedRuntimeDir) -> None:
    rb_base = root.mkdir_sub("rollback-base", mode=0o700)
    base_str = os.fspath(rb_base.pre_dispatch_path())

    # 1. Identity-verified rollback after child_st is established -> cleanly removes matching empty child
    before_entries = sorted(os.listdir(rb_base.fd))

    def _fail_post_open(_p: Path) -> None:
        raise RuntimeError("injected post-open failure")

    try:
        _create_pinned_runtime_dir(base_str, _after_open_hook=_fail_post_open)
    except RuntimeError as exc:
        _require("injected post-open failure" in str(exc), f"unexpected rollback error: {exc}")
    else:
        raise AssertionError("expected injected post-open failure")
    _require(sorted(os.listdir(rb_base.fd)) == before_entries, "verified rollback left child behind")

    # 2. Uncertain identity (failure before child_st established) -> MUST retain child and report it
    uncertain_paths: list[Path] = []

    def _fail_before_open(child_path: Path) -> None:
        uncertain_paths.append(child_path)
        raise RuntimeError("injected pre-open failure")

    try:
        _create_pinned_runtime_dir(base_str, _before_open_hook=_fail_before_open)
    except RuntimeError as exc:
        _require("uncertain identity" in str(exc), f"expected uncertain identity report, got: {exc}")
    else:
        raise AssertionError("expected uncertain-identity failure")
    _require(uncertain_paths[0].is_dir(), "uncertain-identity child must be retained, not deleted")
    os.rmdir(uncertain_paths[0])

    # 3. Identity changed before rollback (swapped decoy) -> MUST retain decoy untouched and report it
    swapped_paths: list[Path] = []
    moved_orig = rb_base.path / "rb-moved-orig"

    def _swap_and_fail(child_path: Path) -> None:
        swapped_paths.append(child_path)
        os.rename(child_path, moved_orig)
        os.mkdir(child_path, 0o700)
        raise RuntimeError("injected swapped rollback failure")

    try:
        _create_pinned_runtime_dir(base_str, _after_open_hook=_swap_and_fail)
    except RuntimeError as exc:
        _require("identity changed before rollback" in str(exc), f"expected changed-identity report, got: {exc}")
    else:
        raise AssertionError("expected changed-identity rollback failure")
    _require(swapped_paths[0].is_dir(), "swapped decoy must be retained untouched")
    os.rmdir(swapped_paths[0])
    os.rmdir(moved_orig)


def _swap_dir_with_decoy(target: Path, moved: Path, decoy_text: str) -> None:
    os.rename(target, moved)
    os.mkdir(target, 0o700)
    (target / "guard").write_text(decoy_text, encoding="ascii")


def _verify_and_restore_dir_decoy(target: Path, moved: Path, decoy_text: str) -> None:
    guard = target / "guard"
    _require(guard.read_text(encoding="ascii") == decoy_text, "directory decoy was modified")
    os.unlink(guard)
    os.rmdir(target)
    os.rename(moved, target)


def _selftest_dir_removal_phase(base_str: str, rm_base: _PinnedSubDir, phase: str, is_root: bool) -> None:
    pinned = _create_pinned_runtime_dir(base_str)
    moved = rm_base.path / f"moved-{phase}"
    decoy_text = f"decoy-{phase}"
    try:
        sub = pinned.mkdir_sub("sub", mode=0o700)
        sub.write_file("leaf.txt", "orig", mode=0o600)
        target_path = pinned.path if is_root else sub.path
        target_name = pinned.child_name if is_root else "sub"

        def _hook(cur_phase: str, entry: str) -> None:
            if cur_phase == phase and entry == target_name:
                _swap_dir_with_decoy(target_path, moved, decoy_text)

        _expect_oserror(lambda: pinned.remove_pinned(_before_remove_hook=_hook), f"mid-removal swap {phase}")
        _verify_and_restore_dir_decoy(target_path, moved, decoy_text)
        pinned.remove_pinned()
    finally:
        pinned.close()


def _selftest_file_removal_swap(base_str: str, rm_base: _PinnedSubDir) -> None:
    pinned = _create_pinned_runtime_dir(base_str)
    moved = rm_base.path / "moved-leaf"
    leaf_name = "leaf.txt"
    decoy_text = "decoy-leaf"
    try:
        sub = pinned.mkdir_sub("sub", mode=0o700)
        leaf = sub.write_file(leaf_name, "orig", mode=0o600)

        def _hook(cur_phase: str, entry: str) -> None:
            if cur_phase == _PHASE_BEFORE_UNLINK_ENTRY and entry == leaf_name:
                os.rename(leaf.path, moved)
                leaf.path.write_text(decoy_text, encoding="ascii")

        _expect_oserror(lambda: pinned.remove_pinned(_before_remove_hook=_hook), "mid-removal file swap")
        _require(leaf.path.read_text(encoding="ascii") == decoy_text, "file decoy was modified")
        os.unlink(moved)
        pinned.remove_pinned()
    finally:
        pinned.close()


def _selftest_mid_removal_swap(root: _PinnedRuntimeDir) -> None:
    rm_base = root.mkdir_sub("mid-rm-base", mode=0o700)
    base_str = os.fspath(rm_base.pre_dispatch_path())
    _selftest_dir_removal_phase(base_str, rm_base, _PHASE_BEFORE_OPEN_SUBDIR, is_root=False)
    _selftest_dir_removal_phase(base_str, rm_base, _PHASE_BEFORE_RMDIR_SUBDIR, is_root=False)
    _selftest_dir_removal_phase(base_str, rm_base, _PHASE_BEFORE_RMDIR_ROOT, is_root=True)
    _selftest_file_removal_swap(base_str, rm_base)


def _selftest_runtime_refusals(root: _PinnedRuntimeDir) -> None:
    ok_dir = root.mkdir_sub("ok-dir", mode=0o700)
    created = _create_pinned_runtime_dir(os.fspath(ok_dir.pre_dispatch_path()))
    try:
        _require(created.path.parent == ok_dir.path, "created parent mismatch")
        _require(stat.S_IMODE(created.child_st.st_mode) == 0o700, "created mode mismatch")
        created.remove_pinned()
    finally:
        created.close()

    reg_file = root.write_file("regular-file", "x", mode=0o600)
    for bad in ("", "relative/dir", "/", "/var/../run", os.fspath(root.path / "missing"), os.fspath(reg_file.path)):
        _expect_runtime_refused(bad)

    sym = root.path / "sym"
    sym.symlink_to(ok_dir.path)
    nested_ok = ok_dir.path / "nested"
    os.mkdir(nested_ok, 0o700)
    _expect_runtime_refused(os.fspath(sym))
    _expect_runtime_refused(os.fspath(sym) + "/")
    _expect_runtime_refused(os.fspath(sym / "nested"))

    for mode in (stat.S_IRWXU | stat.S_IRGRP, stat.S_IRWXU | stat.S_ISGID, stat.S_IRUSR | stat.S_IWUSR):
        bad_mode_dir = root.path / f"mode-{oct(mode)}"
        os.mkdir(bad_mode_dir, 0o700)
        os.chmod(bad_mode_dir, mode)
        try:
            _expect_runtime_refused(os.fspath(bad_mode_dir), match="mode must be 0700")
        finally:
            os.chmod(bad_mode_dir, 0o700)

    # Ancestor ownership refusal vs final directory ownership refusal (reaching _verify_final_dir_fd)
    _expect_runtime_refused(os.fspath(ok_dir.path), euid=os.geteuid() + 1, match="runtime ancestor")
    _expect_runtime_refused(
        os.fspath(ok_dir.path),
        euid=os.geteuid() + 1,
        ancestor_euid=os.geteuid(),
        match="XDG_RUNTIME_DIR owner mismatch",
    )


def _selftest_bounded_json_reads(root: _PinnedRuntimeDir) -> None:
    read_dir = root.mkdir_sub("bounded-read", mode=0o700)
    prefix = '{"v":"'
    suffix = '"}'
    overhead = len(prefix) + len(suffix)
    exact_name = "exact.json"

    exact_payload = prefix + ("a" * (_MAX_JSON_READ_BYTES - overhead)) + suffix
    _require(exact_payload.isascii() and len(exact_payload) == _MAX_JSON_READ_BYTES, "exact payload length mismatch")
    read_dir.write_file(exact_name, exact_payload, mode=0o600)
    parsed = read_dir.read_json_if_exists(exact_name)
    _require(parsed.get("v") == "a" * (_MAX_JSON_READ_BYTES - overhead), "exact 64 KiB JSON read failed")

    over_payload = prefix + ("a" * (_MAX_JSON_READ_BYTES - overhead + 1)) + suffix
    _require(over_payload.isascii() and len(over_payload) == _MAX_JSON_READ_BYTES + 1, "over payload length mismatch")
    read_dir.write_file("over.json", over_payload, mode=0o600)
    _expect_oserror(lambda: read_dir.read_json_if_exists("over.json"), "64 KiB + 1 byte read must fail")

    fifo_path = read_dir.path / "pipe.json"
    os.mkfifo(fifo_path, 0o600)
    _expect_oserror(lambda: read_dir.read_json_if_exists("pipe.json"), "FIFO read must fail")

    sub_json = read_dir.path / "dir.json"
    os.mkdir(sub_json, 0o700)
    _expect_oserror(lambda: read_dir.read_json_if_exists("dir.json"), "directory read must fail")

    sym_json = read_dir.path / "sym.json"
    sym_json.symlink_to(read_dir.path / exact_name)
    _expect_oserror(lambda: read_dir.read_json_if_exists("sym.json"), "symlink read must fail")


def run_offline_self_test() -> int:
    """Offline regression test for runtime-dir custody, path swaps, rollback, mid-removal swaps, and gates."""
    root = _create_pinned_runtime_dir(os.environ.get("XDG_RUNTIME_DIR", ""), prefix="oc-s2-selftest-")
    try:
        _selftest_runtime_refusals(root)
        _selftest_post_create_swap(root)
        _selftest_creation_rollback(root)
        _selftest_mid_removal_swap(root)
        _selftest_bounded_json_reads(root)

        empty = _evaluate_checks({})
        _require(len(empty) == 25 and not any(empty.values()), "empty checks must all be False")
        fake = _evaluate_checks(
            {
                "s2_2_and_s2_3_seqpacket_bridge": {"s2_2_agent": {"route_mod_rc": 2, "route_mod_stderr": "not found"}},
                "s2_4_dind_bridge": {"standard_seccomp_dind_rc": 126, "standard_seccomp_dind_err": "unrelated"},
            }
        )
        _require(fake["s2_2_agent_route_mod_eperm"] is False, "generic route rc must fail")
        _require(fake["s2_4_standard_seccomp_blocks_dind_nft_enosys"] is False, "generic dind rc must fail")
    finally:
        try:
            root.remove_pinned()
        finally:
            root.close()
    print(json.dumps({"self_test_passed": True}))
    return 0


def main() -> int:
    runtime = _create_pinned_runtime_dir(os.environ.get("XDG_RUNTIME_DIR", ""))
    before: dict[str, list[str]] | None = None
    cleanup_errors: list[dict[str, object]] = []
    out: dict[str, object] = {}
    probe_exception: str | None = None
    try:
        before = podman_inventory()
        seccomp_profile = build_socket_family_seccomp(load_base_seccomp())
        seccomp_file = runtime.write_file("seccomp.json", json.dumps(seccomp_profile, indent=2) + "\n", mode=0o600)
        out["s2_1_selinux_tun_custody"] = probe_s2_1_selinux_tun_custody(seccomp_file, runtime, cleanup_errors)
        out["s2_2_and_s2_3_seqpacket_bridge"] = probe_s2_2_and_s2_3_seqpacket_bridge(
            seccomp_file, runtime, cleanup_errors
        )
        out["s2_4_dind_bridge"] = probe_s2_4_dind_bridge_over_tun(seccomp_file, runtime, cleanup_errors)
        out["s2_5_seccomp_workloads"] = probe_s2_5_workload_seccomp_matrix(seccomp_file, cleanup_errors)
    except Exception as exc:  # noqa: BLE001 - capture exception so final inventory and custody checks always run
        probe_exception = f"{type(exc).__name__}: {exc}"
    finally:
        out["probe_exception"] = probe_exception
        try:
            after = podman_inventory()
        except (OSError, subprocess.SubprocessError) as exc:
            cleanup_errors.append({"target": "podman_inventory_after", "error": repr(exc)})
            out["s2_6_inventory_clean"] = False
        else:
            out["s2_6_inventory_clean"] = before is not None and before == after
            if before != after:
                out["s2_6_diff"] = {"before": before, "after": after}
        out["cleanup_errors"] = cleanup_errors
        checks = _evaluate_checks(out)
        try:
            if all(checks.values()):
                try:
                    runtime.remove_pinned()
                except OSError as exc:
                    cleanup_errors.append({"target": os.fspath(runtime.path), "op": "remove_pinned", "error": repr(exc)})
                    out["preserved_runtime_dir"] = os.fspath(runtime.path)
                    checks = _evaluate_checks(out)
            else:
                out["preserved_runtime_dir"] = os.fspath(runtime.path)
        finally:
            runtime.close()
    out["checks"] = checks
    out["failed_checks"] = [name for name, passed in checks.items() if not passed]
    out["all_passed"] = all(checks.values())
    print(json.dumps(out, indent=2))
    return 0 if out["all_passed"] else 1


if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] == "--self-test":
        raise SystemExit(run_offline_self_test())
    raise SystemExit(main())
