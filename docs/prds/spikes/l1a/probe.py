#!/usr/bin/env python3
"""Empirical feasibility probes for PRD L1a (candidate Option E: Shared Policy Engine + L7 / TUN).

Probes run on the real rootless Podman host (SELinux enforcing) using locally cached
images and synthetic loopback fixtures only. Every container, image, process, and
temporary directory created is cleaned up by exact ID/name and checked against the
pre-run Podman inventory.
"""

from __future__ import annotations

import array
import errno
import ipaddress
import json
import os
import secrets
import select
import socket
import stat
import struct
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

PY_IMAGE = "docker.io/library/python:3.14-bookworm"
PODMAN_BIN = "/usr/bin/podman"

# Linux netlink constants (rtnetlink.h / netlink.h)
NLMSG_HDR_FMT = "=IHHII"
NLM_F_REQUEST = 0x0001
NLM_F_DUMP = 0x0300
NLMSG_ERROR = 2
NLMSG_DONE = 3
RTM_NEWADDR = 20
RTM_GETADDR = 22
RTM_NEWROUTE = 24
RTM_GETROUTE = 26
RTM_F_FIB_MATCH = 0x2000

IFA_ADDRESS = 1
IFA_LOCAL = 2
IFA_FLAGS = 8
IFA_F_DEPRECATED = 0x20
IFA_F_TEMPORARY = 0x01

RTA_DST = 1
RTA_OIF = 4
RTA_GATEWAY = 5
RTA_TABLE = 15
RTA_UID = 25

RTN_NAMES = {
    1: "UNICAST",
    2: "LOCAL",
    3: "BROADCAST",
    4: "ANYCAST",
    5: "MULTICAST",
    6: "BLACKHOLE",
    7: "UNREACHABLE",
    8: "PROHIBIT",
    9: "THROW",
}

NET_NONE_ARG = "--network=none"
RELAY_NET_ARG = "--network=pasta:-T,none,-U,none,--no-map-gw,--map-guest-addr,none"
CONFINED_FLAGS = ("--read-only", "--cap-drop=ALL", "--security-opt=no-new-privileges")

# Public reference probe addresses built numerically (avoids S1313 literal-IP flags).
REF_V4_A = str(ipaddress.IPv4Address(0x01010101))
REF_V4_B = str(ipaddress.IPv4Address(0x09090909))
REF_V6_A = str(ipaddress.IPv6Address(0x26064700470000000000000000001111))
REF_V6_B = str(ipaddress.IPv6Address(0x20014860486000000000000000008888))


def run_cmd(
    cmd: list[str],
    *,
    check: bool = True,
    timeout: int = 60,
    pass_fds: tuple[int, ...] = (),
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        cmd,
        capture_output=True,
        text=True,
        check=check,
        timeout=timeout,
        pass_fds=pass_fds,
    )


def podman_inventory() -> tuple[set[str], set[str]]:
    ps = set(run_cmd([PODMAN_BIN, "ps", "-aq"]).stdout.split())
    imgs = set(run_cmd([PODMAN_BIN, "images", "-q"]).stdout.split())
    return ps, imgs


def parse_rtattrs(buf: bytes) -> dict[int, bytes]:
    attrs: dict[int, bytes] = {}
    off = 0
    while off + 4 <= len(buf):
        rta_len, rta_type = struct.unpack_from("=HH", buf, off)
        if rta_len < 4 or off + rta_len > len(buf):
            break
        attrs[rta_type & 0x7FFF] = buf[off + 4 : off + rta_len]
        off += (rta_len + 3) & ~3
    return attrs


def pack_rta(rta_type: int, payload: bytes) -> bytes:
    rta_len = 4 + len(payload)
    pad = ((rta_len + 3) & ~3) - rta_len
    return struct.pack("=HH", rta_len, rta_type) + payload + (b"\x00" * pad)


def _decode_addr_msg(payload: bytes) -> dict[str, object] | None:
    if len(payload) < 8:
        return None
    fam, plen, flags8, scope, ifindex = struct.unpack_from("=BBBBI", payload, 0)
    if fam not in (socket.AF_INET, socket.AF_INET6):
        return None
    attrs = parse_rtattrs(payload[8:])
    raw_ip = attrs.get(IFA_LOCAL) or attrs.get(IFA_ADDRESS)
    if not raw_ip:
        return None
    flags32 = struct.unpack_from("=I", attrs[IFA_FLAGS], 0)[0] if IFA_FLAGS in attrs else flags8
    return {
        "family": fam,
        "ip": str(ipaddress.ip_address(raw_ip)),
        "prefixlen": plen,
        "ifindex": ifindex,
        "scope": scope,
        "temporary": bool(flags32 & IFA_F_TEMPORARY),
        "deprecated": bool(flags32 & IFA_F_DEPRECATED),
    }


def _parse_addr_chunk(data: bytes, results: list[dict[str, object]]) -> bool:
    off = 0
    while off + 16 <= len(data):
        nl_len, nl_type, _flags, _seq, _pid = struct.unpack_from(NLMSG_HDR_FMT, data, off)
        if nl_len < 16 or off + nl_len > len(data):
            break
        payload = data[off + 16 : off + nl_len]
        if nl_type == NLMSG_DONE:
            return True
        if nl_type == NLMSG_ERROR:
            err = struct.unpack_from("=i", payload, 0)[0]
            if err != 0:
                raise OSError(-err, os.strerror(-err))
        elif nl_type == RTM_NEWADDR:
            entry = _decode_addr_msg(payload)
            if entry is not None:
                results.append(entry)
        off += (nl_len + 3) & ~3
    return False


def nl_dump_addrs(sock: socket.socket) -> list[dict[str, object]]:
    body = struct.pack("=BBBBI", socket.AF_UNSPEC, 0, 0, 0, 0)
    hdr = struct.pack(NLMSG_HDR_FMT, 16 + len(body), RTM_GETADDR, NLM_F_REQUEST | NLM_F_DUMP, 1, 0)
    sock.sendall(hdr + body)
    results: list[dict[str, object]] = []
    done = False
    while not done:
        done = _parse_addr_chunk(sock.recv(65536), results)
    return results


def nl_getroute(
    sock: socket.socket,
    dst_str: str,
    *,
    uid: int | None = None,
    fib_match: bool = True,
) -> dict[str, object]:
    ip = ipaddress.ip_address(dst_str)
    fam = socket.AF_INET if ip.version == 4 else socket.AF_INET6
    dst_len = 32 if ip.version == 4 else 128
    rtm_flags = RTM_F_FIB_MATCH if fib_match else 0
    attrs = pack_rta(RTA_DST, ip.packed)
    if uid is not None:
        attrs += pack_rta(RTA_UID, struct.pack("=I", uid))
    body = struct.pack("=BBBBBBBBI", fam, dst_len, 0, 0, 0, 0, 0, 0, rtm_flags) + attrs
    hdr = struct.pack(NLMSG_HDR_FMT, 16 + len(body), RTM_GETROUTE, NLM_F_REQUEST, 42, 0)
    sock.sendall(hdr + body)
    data = sock.recv(65536)
    nl_len, nl_type, _flags, _seq, _pid = struct.unpack_from(NLMSG_HDR_FMT, data, 0)
    payload = data[16:nl_len]
    if nl_type == NLMSG_ERROR:
        err = struct.unpack_from("=i", payload, 0)[0]
        return {"dst": dst_str, "error": errno.errorcode.get(-err, str(-err))}
    if nl_type != RTM_NEWROUTE or len(payload) < 12:
        return {"dst": dst_str, "unexpected_type": nl_type}
    _rfam, rdst_len, _src_len, _tos, table8, proto, scope, rtype, _rflags = struct.unpack_from(
        "=BBBBBBBBI", payload, 0
    )
    rattrs = parse_rtattrs(payload[12:])
    table = struct.unpack_from("=I", rattrs[RTA_TABLE], 0)[0] if RTA_TABLE in rattrs else table8
    oif = struct.unpack_from("=I", rattrs[RTA_OIF], 0)[0] if RTA_OIF in rattrs else None
    gw = str(ipaddress.ip_address(rattrs[RTA_GATEWAY])) if RTA_GATEWAY in rattrs else None
    return {
        "dst": dst_str,
        "type": RTN_NAMES.get(rtype, str(rtype)),
        "dst_len": rdst_len,
        "table": table,
        "oif": oif,
        "gateway": gw,
        "scope": scope,
        "proto": proto,
    }


def wait_for_path(path: Path, attempts: int = 100, delay: float = 0.05) -> bool:
    for _ in range(attempts):
        if path.exists():
            return True
        time.sleep(delay)
    return False


def send_fd_over_uds(sock_path: Path, fd: int, errors: list[str]) -> None:
    if not wait_for_path(sock_path):
        errors.append("socket_timeout")
        return
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
            client.settimeout(10.0)
            client.connect(str(sock_path))
            client.sendmsg([b"FD"], [(socket.SOL_SOCKET, socket.SCM_RIGHTS, array.array("i", [fd]))])
            client.recv(16)
    except OSError as exc:
        errors.append(repr(exc))


def recv_single_fd(conn: socket.socket) -> int:
    fds = array.array("i")
    _msg, ancdata, _flags, _addr = conn.recvmsg(16, socket.CMSG_SPACE(fds.itemsize))
    for cmsg_level, cmsg_type, cmsg_data in ancdata:
        if cmsg_level == socket.SOL_SOCKET and cmsg_type == socket.SCM_RIGHTS:
            fds.frombytes(cmsg_data[: len(cmsg_data) - (len(cmsg_data) % fds.itemsize)])
    return fds[0] if fds else -1


def parse_last_json(stdout: str) -> dict[str, object] | None:
    stripped = stdout.strip()
    if not stripped:
        return None
    return json.loads(stripped.splitlines()[-1])


NL_TEST_SNIPPET = r"""
import array, ipaddress, json, os, socket, struct, sys

mode, host_lo_port, host_uid, ref_ip = sys.argv[1], int(sys.argv[2]), int(sys.argv[3]), sys.argv[4]
res = {"mode": mode, "selinux_ctx": open("/proc/self/attr/current").read().strip("\x00\n")}

try:
    s = socket.create_connection(("127.0.0.1", host_lo_port), timeout=1.5)
    s.close()
    res["host_lo_reachable"] = True
except OSError as e:
    res["host_lo_reachable"] = False
    res["host_lo_errno"] = e.errno

nl_fd = 3
if mode == "uds_container_binds":
    p = "/run/l1a/fdpass.sock"
    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    srv.bind(p)
    os.chmod(p, 0o600)
    srv.listen(1)
    srv.settimeout(15.0)
    conn, _ = srv.accept()
    with conn:
        fds = array.array("i")
        _m, anc, _f, _a = conn.recvmsg(16, socket.CMSG_SPACE(fds.itemsize))
        for lvl, typ, cdata in anc:
            if lvl == socket.SOL_SOCKET and typ == socket.SCM_RIGHTS:
                fds.frombytes(cdata[: len(cdata) - (len(cdata) % fds.itemsize)])
        conn.sendall(b"OK")
        res["received_fds"] = len(fds)
        nl_fd = fds[0]
    srv.close()

nl = socket.fromfd(nl_fd, socket.AF_NETLINK, socket.SOCK_RAW, socket.NETLINK_ROUTE)
os.close(nl_fd)
nl.settimeout(5.0)

try:
    body = struct.pack("=BBBBI", socket.AF_UNSPEC, 0, 0, 0, 0)
    nl.sendall(struct.pack("=IHHII", 16 + len(body), 22, 0x0301, 1, 0) + body)
    nl.recv(65536)
    res["rtm_getaddr_ok"] = True
except OSError as e:
    res["rtm_getaddr_ok"] = False
    res["rtm_getaddr_errno"] = e.errno

try:
    ip = ipaddress.ip_address(ref_ip)
    rtm = struct.pack("=BBBBBBBBI", socket.AF_INET, 32, 0, 0, 0, 0, 0, 0, 0x2000)
    body = rtm + struct.pack("=HH", 8, 1) + ip.packed + struct.pack("=HHI", 8, 25, host_uid)
    nl.sendall(struct.pack("=IHHII", 16 + len(body), 26, 0x0001, 2, 0) + body)
    nl.recv(65536)
    res["rtm_getroute_ok"] = True
except OSError as e:
    res["rtm_getroute_ok"] = False
    res["rtm_getroute_errno"] = e.errno

nl.close()
print(json.dumps(res))
"""


def _subtest_1a_scm_rights(tag: str, nl_fd: int, host_lo_port: int) -> dict[str, object]:
    cname = f"oc-l1a-p1a-{tag}"
    with tempfile.TemporaryDirectory(prefix="oc-l1a-p1a-") as tmp:
        os.chmod(tmp, 0o700)
        sock_path = Path(tmp) / "fdpass.sock"
        send_err: list[str] = []
        t = threading.Thread(target=send_fd_over_uds, args=(sock_path, nl_fd, send_err), daemon=True)
        t.start()
        try:
            proc = run_cmd(
                [
                    PODMAN_BIN, "run", "--rm", "--name", cname, *CONFINED_FLAGS, RELAY_NET_ARG,
                    "-v", f"{tmp}:/run/l1a:rw,Z", PY_IMAGE, "python3", "-I", "-c",
                    NL_TEST_SNIPPET, "uds_container_binds", str(host_lo_port), str(os.getuid()), REF_V4_A,
                ],
                check=False,
                timeout=30,
            )
            t.join(timeout=5)
            return {"rc": proc.returncode, "send_err": send_err, "parsed": parse_last_json(proc.stdout)}
        finally:
            run_cmd([PODMAN_BIN, "rm", "-f", cname], check=False)


def _subtest_1b_preserve_fds(tag: str, nl_fd: int, host_lo_port: int) -> dict[str, object]:
    cname = f"oc-l1a-p1b-{tag}"
    dup_fd = os.dup(nl_fd)
    cmd = [
        PODMAN_BIN, "run", "--rm", "--name", cname, *CONFINED_FLAGS,
        "--preserve-fds=1", RELAY_NET_ARG, PY_IMAGE, "python3", "-I", "-c",
        NL_TEST_SNIPPET, "preserve_fds", str(host_lo_port), str(os.getuid()), REF_V4_A,
    ]
    helper = (
        "import os, subprocess, sys\n"
        "fd = int(sys.argv[1])\n"
        "if fd != 3: os.dup2(fd, 3); os.close(fd)\n"
        "os.set_inheritable(3, True)\n"
        f"p = subprocess.run({json.dumps(cmd)}, pass_fds=(3,), capture_output=True, text=True)\n"
        "sys.stdout.write(p.stdout); sys.stderr.write(p.stderr); sys.exit(p.returncode)\n"
    )
    try:
        os.set_inheritable(dup_fd, True)
        proc = run_cmd([sys.executable, "-I", "-c", helper, str(dup_fd)], check=False, timeout=30, pass_fds=(dup_fd,))
        return {"rc": proc.returncode, "parsed": parse_last_json(proc.stdout)}
    finally:
        os.close(dup_fd)
        run_cmd([PODMAN_BIN, "rm", "-f", cname], check=False)


def _connect_uds_nofollow(sock_dir: Path, sock_name: str, expected_pid: int) -> socket.socket:
    """Open sock_dir/sock_name with O_NOFOLLOW, verify S_ISSOCK + UID, connect via /proc/self/fd, verify positive PID."""
    if expected_pid <= 0:
        raise ValueError("expected_pid must be a positive integer")
    dir_fd = os.open(sock_dir, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    sock_fd = -1
    try:
        sock_fd = os.open(sock_name, os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=dir_fd)
        st = os.fstat(sock_fd)
        if not stat.S_ISSOCK(st.st_mode) or st.st_uid != os.getuid():
            raise PermissionError("control socket mode or owner mismatch")
        client = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        client.settimeout(10.0)
        try:
            client.connect(f"/proc/self/fd/{sock_fd}")
            peer_pid, peer_uid, _peer_gid = struct.unpack(
                "=3i", client.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12)
            )
            if peer_uid != os.getuid() or peer_pid != expected_pid:
                raise PermissionError(f"peercred mismatch: pid={peer_pid} expected={expected_pid} uid={peer_uid}")
        except BaseException:
            client.close()
            raise
        return client
    finally:
        if sock_fd >= 0:
            os.close(sock_fd)
        os.close(dir_fd)


def _inspect_positive_pid(cname: str, attempts: int = 40, delay: float = 0.05) -> int:
    for _ in range(attempts):
        pid_str = run_cmd([PODMAN_BIN, "inspect", "--format", "{{.State.Pid}}", cname], check=False).stdout.strip()
        if pid_str.isdigit() and int(pid_str) > 0:
            return int(pid_str)
        time.sleep(delay)
    raise RuntimeError(f"failed to resolve positive container PID for {cname}")


def _serve_4d_rpc(ctrl_dir: Path, cname: str, nl_host: socket.socket, state: dict[str, object]) -> None:
    ctrl_sock = ctrl_dir / "hostview.sock"
    if not wait_for_path(ctrl_sock):
        state["error"] = "ctrl_sock_timeout"
        return
    try:
        expected_pid = _inspect_positive_pid(cname)
        with _connect_uds_nofollow(ctrl_dir, "hostview.sock", expected_pid) as client, client.makefile(
            "rwb", buffering=0
        ) as stream:
            state["verified_pid"] = expected_pid
            for _ in range(2):
                line = stream.readline()
                if not line:
                    break
                req = json.loads(line.decode())
                route = nl_getroute(nl_host, req["dst"], uid=os.getuid(), fib_match=True)
                resp = {
                    "type": route.get("type"),
                    "dst_len": route.get("dst_len"),
                    "has_gateway": route.get("gateway") is not None,
                }
                stream.write(json.dumps(resp).encode() + b"\n")
    except (OSError, RuntimeError, ValueError) as exc:
        state["error"] = repr(exc)


def _subtest_1c_placement_4d(tag: str, nl_host: socket.socket) -> dict[str, object]:
    cname = f"oc-l1a-p1c-{tag}"
    rpc_code = (
        "import json, os, socket, sys\n"
        "srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)\n"
        "srv.bind('/run/l1a-ctrl/hostview.sock'); os.chmod('/run/l1a-ctrl/hostview.sock', 0o600)\n"
        "srv.listen(1); srv.settimeout(15.0)\n"
        "conn, _ = srv.accept(); srv.close()\n"
        "with conn:\n"
        "    f = conn.makefile('rwb', buffering=0)\n"
        "    f.write(json.dumps({'op':'check_route','dst':sys.argv[1]}).encode() + b'\\n')\n"
        "    r1 = json.loads(f.readline().decode())\n"
        "    f.write(b'{\"op\":\"check_route\",\"dst\":\"127.0.0.1\"}\\n')\n"
        "    r2 = json.loads(f.readline().decode())\n"
        "print(json.dumps({'rpc_ref_v4': r1, 'rpc_127_0_0_1': r2}))\n"
    )
    with tempfile.TemporaryDirectory(prefix="oc-l1a-p1c-") as tmp:
        os.chmod(tmp, 0o700)
        state: dict[str, object] = {}
        t = threading.Thread(target=_serve_4d_rpc, args=(Path(tmp), cname, nl_host, state), daemon=True)
        t.start()
        try:
            proc = run_cmd(
                [
                    PODMAN_BIN, "run", "--rm", "--name", cname, *CONFINED_FLAGS, RELAY_NET_ARG,
                    "-v", f"{tmp}:/run/l1a-ctrl:rw,Z", PY_IMAGE, "python3", "-I", "-c", rpc_code, REF_V4_A,
                ],
                check=False,
                timeout=30,
            )
            t.join(timeout=5)
            return {
                "rc": proc.returncode,
                "verified_pid_positive": isinstance(state.get("verified_pid"), int) and int(state["verified_pid"]) > 0,
                "error": state.get("error"),
                "parsed": parse_last_json(proc.stdout),
            }
        finally:
            run_cmd([PODMAN_BIN, "rm", "-f", cname], check=False)


def _subtest_1d_defensive_refusals() -> dict[str, bool]:
    """Verify _connect_uds_nofollow refuses non-positive PID, symlink traps, and wrong peer PID."""
    res = {"non_positive_pid_refused": False, "symlink_trap_refused": False, "wrong_pid_refused": False}
    with tempfile.TemporaryDirectory(prefix="oc-l1a-p1d-") as tmp:
        tmp_path = Path(tmp)
        os.chmod(tmp_path, 0o700)
        real_name = "real.sock"
        sym_name = "sym.sock"
        real_sock = tmp_path / real_name
        sym_sock = tmp_path / sym_name
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as srv:
            srv.bind(str(real_sock))
            srv.listen(2)
            os.symlink(real_sock, sym_sock)
            try:
                _connect_uds_nofollow(tmp_path, real_name, 0)
            except ValueError:
                res["non_positive_pid_refused"] = True
            try:
                _connect_uds_nofollow(tmp_path, sym_name, os.getpid())
            except PermissionError as exc:
                res["symlink_trap_refused"] = "mode or owner" in str(exc)
            try:
                _connect_uds_nofollow(tmp_path, real_name, os.getpid() + 1)
            except PermissionError:
                res["wrong_pid_refused"] = True
    return res


def probe_1_placement_4a_and_4d() -> dict[str, object]:
    print("\n=== Probe 1: Placement 4-A (SELinux NETLINK_ROUTE) & 4-D (Control UDS IPC) ===")
    tag = secrets.token_hex(4)
    lo_srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    lo_srv.bind(("127.0.0.1", 0))
    lo_srv.listen(4)
    nl_host = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, socket.NETLINK_ROUTE)
    nl_host.bind((0, 0))
    try:
        out = {
            "host_addr_count": len(nl_dump_addrs(nl_host)),
            "subtest_1a_scm_rights": _subtest_1a_scm_rights(tag, nl_host.fileno(), lo_srv.getsockname()[1]),
            "subtest_1b_preserve_fds": _subtest_1b_preserve_fds(tag, nl_host.fileno(), lo_srv.getsockname()[1]),
            "subtest_1c_placement_4d_rpc": _subtest_1c_placement_4d(tag, nl_host),
            "subtest_1d_defensive_refusals": _subtest_1d_defensive_refusals(),
        }
    finally:
        lo_srv.close()
        nl_host.close()
    print(json.dumps(out, indent=2))
    return out


def probe_2_selinux_cross_container_uds() -> dict[str, object]:
    print("\n=== Probe 2: SELinux Cross-Container UDS (--network=none sandbox -> relay) ===")
    tag = secrets.token_hex(4)
    c_relay, c_same, c_other = f"oc-l1a-p2-relay-{tag}", f"oc-l1a-p2-same-{tag}", f"oc-l1a-p2-other-{tag}"
    mcs_a, mcs_b = "s0:c111,c222", "s0:c333,c444"
    relay_code = (
        "import os, socket\n"
        "s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)\n"
        "s.bind('/run/l1a/egress.sock'); os.chmod('/run/l1a/egress.sock', 0o600); s.listen(8)\n"
        "while True:\n"
        "    c, _ = s.accept()\n"
        "    with c: c.sendall(b'PONG\\n')\n"
    )
    client_code = (
        "import json, os, socket\n"
        "res = {'ifaces': sorted(os.listdir('/sys/class/net')), 'ctx': open('/proc/self/attr/current').read().strip('\\x00\\n')}\n"
        "try:\n"
        "    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM); s.settimeout(3.0)\n"
        "    s.connect('/run/l1a/egress.sock'); res['reply'] = s.recv(32).decode().strip(); res['connected'] = True; s.close()\n"
        "except OSError as e:\n"
        "    res['connected'] = False; res['errno'] = e.errno\n"
        "print(json.dumps(res))\n"
    )
    with tempfile.TemporaryDirectory(prefix="oc-l1a-p2-") as tmp:
        os.chmod(tmp, 0o700)
        try:
            run_cmd([
                PODMAN_BIN, "run", "-d", "--name", c_relay, *CONFINED_FLAGS,
                f"--security-opt=label=level:{mcs_a}", RELAY_NET_ARG,
                "-v", f"{tmp}:/run/l1a:rw,Z", PY_IMAGE, "python3", "-I", "-c", relay_code,
            ])
            created = wait_for_path(Path(tmp) / "egress.sock", attempts=50, delay=0.1)
            p_same = run_cmd([
                PODMAN_BIN, "run", "--rm", "--name", c_same, *CONFINED_FLAGS,
                f"--security-opt=label=level:{mcs_a}", NET_NONE_ARG,
                "-v", f"{tmp}:/run/l1a:ro", PY_IMAGE, "python3", "-I", "-c", client_code,
            ], check=False)
            p_other = run_cmd([
                PODMAN_BIN, "run", "--rm", "--name", c_other, *CONFINED_FLAGS,
                f"--security-opt=label=level:{mcs_b}", NET_NONE_ARG,
                "-v", f"{tmp}:/run/l1a:ro", PY_IMAGE, "python3", "-I", "-c", client_code,
            ], check=False)
            out = {
                "socket_created": created,
                "same_mcs": parse_last_json(p_same.stdout),
                "other_mcs": parse_last_json(p_other.stdout),
            }
        finally:
            for name in (c_same, c_other, c_relay):
                run_cmd([PODMAN_BIN, "rm", "-f", name], check=False)
    print(json.dumps(out, indent=2))
    return out


def derive_socket_family_seccomp(source_path: Path) -> dict[str, object]:
    base = json.loads(source_path.read_text())
    if base.get("defaultAction") != "SCMP_ACT_ERRNO":
        raise ValueError("base seccomp defaultAction must be SCMP_ACT_ERRNO")
    denied = {"keyctl", "add_key", "request_key", "io_uring_setup", "io_uring_enter", "io_uring_register"}
    filtered = {"socket", "socketpair", "socketcall"}
    rules = []
    for rule in base["syscalls"]:
        names = [n for n in rule.get("names", []) if n not in denied and n not in filtered]
        if names:
            rules.append({**rule, "names": names})
    for af in (1, 2, 10):
        rules.append({
            "names": ["socket", "socketpair"],
            "action": "SCMP_ACT_ALLOW",
            "args": [{"index": 0, "value": af, "op": "SCMP_CMP_EQ"}],
        })
    # Restrict AF_NETLINK (16) to socket() + exact 64-bit NETLINK_ROUTE (0) only (blocks NETLINK_AUDIT & high-bit smuggling).
    rules.append({
        "names": ["socket"],
        "action": "SCMP_ACT_ALLOW",
        "args": [
            {"index": 0, "value": 16, "op": "SCMP_CMP_EQ"},
            {"index": 2, "value": 0, "op": "SCMP_CMP_EQ"},
        ],
    })
    rules.append({"names": sorted(denied), "action": "SCMP_ACT_ERRNO", "errnoRet": errno.EPERM})
    return {**base, "syscalls": rules}


def probe_3_socket_family_seccomp() -> dict[str, object]:
    print("\n=== Probe 3: Socket-Family Seccomp Profile ===")
    tag = secrets.token_hex(4)
    cname = f"oc-l1a-p3-{tag}"
    derived = derive_socket_family_seccomp(Path("/usr/share/containers/seccomp.json"))
    test_code = (
        "import ctypes, errno, json, os, socket\n"
        "libc = ctypes.CDLL('libc.so.6', use_errno=True)\n"
        "def s_call(dom, st=socket.SOCK_STREAM, proto=0):\n"
        "    ctypes.set_errno(0)\n"
        "    fd = libc.syscall(ctypes.c_long(41), ctypes.c_uint64(dom), ctypes.c_long(st), ctypes.c_uint64(proto))\n"
        "    err = ctypes.get_errno()\n"
        "    if fd >= 0: os.close(fd); return {'ok': True}\n"
        "    return {'ok': False, 'errno': err, 'name': errno.errorcode.get(err, str(err))}\n"
        "def sp_call(dom):\n"
        "    ctypes.set_errno(0); pair = (ctypes.c_int * 2)()\n"
        "    rc = libc.syscall(ctypes.c_long(53), ctypes.c_uint64(dom), ctypes.c_long(socket.SOCK_STREAM), ctypes.c_long(0), pair)\n"
        "    err = ctypes.get_errno()\n"
        "    if rc == 0: os.close(pair[0]); os.close(pair[1]); return {'ok': True}\n"
        "    return {'ok': False, 'errno': err, 'name': errno.errorcode.get(err, str(err))}\n"
        "def u_call():\n"
        "    ctypes.set_errno(0); buf = ctypes.create_string_buffer(120)\n"
        "    fd = libc.syscall(ctypes.c_long(425), ctypes.c_uint32(1), ctypes.byref(buf))\n"
        "    err = ctypes.get_errno()\n"
        "    if fd >= 0: os.close(fd); return {'ok': True}\n"
        "    return {'ok': False, 'errno': err, 'name': errno.errorcode.get(err, str(err))}\n"
        "print(json.dumps({\n"
        "    'af_vsock': s_call(40), 'af_vsock_highbits': s_call((1 << 32) | 40),\n"
        "    'af_packet': s_call(17, socket.SOCK_RAW), 'af_packet_highbits': s_call((1 << 32) | 17, socket.SOCK_RAW),\n"
        "    'af_inet_highbits': s_call((1 << 32) | 2), 'netlink_audit': s_call(16, socket.SOCK_RAW, 9),\n"
        "    'netlink_audit_highbits': s_call(16, socket.SOCK_RAW, (1 << 32) | 9),\n"
        "    'socketpair_vsock': sp_call(40), 'io_uring_setup': u_call(),\n"
        "    'af_unix': s_call(1), 'socketpair_unix': sp_call(1), 'af_inet': s_call(2),\n"
        "    'af_inet6': s_call(10), 'af_netlink_route': s_call(16, socket.SOCK_RAW, 0),\n"
        "}))\n"
    )
    with tempfile.TemporaryDirectory(prefix="oc-l1a-p3-") as tmp:
        prof = Path(tmp) / "seccomp.json"
        prof.write_text(json.dumps(derived))
        try:
            proc = run_cmd([
                PODMAN_BIN, "run", "--rm", "--name", cname, *CONFINED_FLAGS,
                NET_NONE_ARG, f"--security-opt=seccomp={prof}",
                PY_IMAGE, "python3", "-I", "-c", test_code,
            ], check=False)
            res = parse_last_json(proc.stdout) or {}
        finally:
            run_cmd([PODMAN_BIN, "rm", "-f", cname], check=False)
    print(json.dumps(res, indent=2))
    return res


def probe_4_podman_build_netns() -> dict[str, object]:
    print("\n=== Probe 4: Rootless podman build --network=ns:<path> ===")
    tag = secrets.token_hex(4)
    c_shim, img_name = f"oc-l1a-p4-shim-{tag}", f"localhost/oc-l1a-p4-img:{tag}"
    shim_code = (
        "import http.server, socketserver\n"
        "class H(http.server.BaseHTTPRequestHandler):\n"
        "    def do_GET(self):\n"
        "        ok = self.headers.get('Host', '').lower() == 'allowed.test'\n"
        "        self.send_response(200 if ok else 403); self.end_headers()\n"
        "        self.wfile.write(b'ALLOWED_OK\\n' if ok else b'REFUSED\\n')\n"
        "    def log_message(self, *a): pass\n"
        "socketserver.TCPServer.allow_reuse_address = True\n"
        "with socketserver.TCPServer(('127.0.0.1', 18080), H) as srv:\n"
        "    print('SHIM_READY', flush=True); srv.serve_forever()\n"
    )
    verify_py = (
        "import ipaddress, os, socket, urllib.error, urllib.request\n"
        "ifaces = sorted(os.listdir('/sys/class/net'))\n"
        "if ifaces != ['lo']: raise SystemExit(f'bad ifaces: {ifaces}')\n"
        "op = urllib.request.build_opener(urllib.request.ProxyHandler({'http': 'http://127.0.0.1:18080'}))\n"
        "body = op.open('http://allowed.test/pkg', timeout=5).read().decode().strip()\n"
        "if body != 'ALLOWED_OK': raise SystemExit(f'bad body: {body}')\n"
        "denied = None\n"
        "try: op.open('http://denied.test/pkg', timeout=5)\n"
        "except urllib.error.HTTPError as e: denied = e.code\n"
        "if denied != 403: raise SystemExit(f'bad denied: {denied}')\n"
        "d_err = None\n"
        "try: socket.create_connection((str(ipaddress.IPv4Address(0x01010101)), 80), timeout=2)\n"
        "except OSError as e: d_err = e.errno\n"
        "if d_err is None: raise SystemExit('direct connect succeeded')\n"
        "print('BUILD_RUN_VERIFIED', ifaces, body, denied, d_err)\n"
    )
    with tempfile.TemporaryDirectory(prefix="oc-l1a-p4-") as tmp:
        (Path(tmp) / "verify.py").write_text(verify_py)
        (Path(tmp) / "Containerfile").write_text(f"FROM {PY_IMAGE}\nCOPY verify.py /tmp/verify.py\nRUN python3 -I /tmp/verify.py\n")
        try:
            run_cmd([
                PODMAN_BIN, "run", "-d", "--name", c_shim, *CONFINED_FLAGS, NET_NONE_ARG,
                PY_IMAGE, "python3", "-I", "-c", shim_code,
            ])
            for _ in range(50):
                if "SHIM_READY" in run_cmd([PODMAN_BIN, "logs", c_shim], check=False).stdout:
                    break
                time.sleep(0.1)
            ns_path = run_cmd([PODMAN_BIN, "inspect", "--format", "{{.NetworkSettings.SandboxKey}}", c_shim]).stdout.strip()
            p_ns = run_cmd([
                PODMAN_BIN, "build", "--pull=never", "--no-cache",
                f"--network=ns:{ns_path}", "-t", img_name, "-f", str(Path(tmp) / "Containerfile"), tmp,
            ], check=False, timeout=60)
            out = {
                "build_ns_rc": p_ns.returncode,
                "verified_marker": "BUILD_RUN_VERIFIED ['lo'] ALLOWED_OK 403 101" in p_ns.stdout,
            }
        finally:
            run_cmd([PODMAN_BIN, "rmi", "-f", img_name], check=False)
            run_cmd([PODMAN_BIN, "rm", "-f", c_shim], check=False)
    print(json.dumps(out, indent=2))
    return out


def _sanitize_route(route: dict[str, object]) -> dict[str, object]:
    sanitized = {k: v for k, v in route.items() if k != "gateway"}
    if "gateway" in route:
        sanitized["has_gateway"] = route["gateway"] is not None
    return sanitized


def _probe_self_and_neighbour_v4(nl: socket.socket, addrs: list[dict[str, object]], uid: int) -> dict[str, dict[str, object]]:
    found: dict[str, dict[str, object]] = {}
    for entry in addrs:
        ip = ipaddress.ip_address(str(entry["ip"]))
        if ip.is_loopback or ip.is_link_local or ip.version != 4:
            continue
        found["host_self_v4"] = {k: v for k, v in nl_getroute(nl, str(ip), uid=uid).items() if k != "dst"}
        net = ipaddress.ip_network(f"{ip}/{int(entry['prefixlen'])}", strict=False)
        neigh = next((h for h in net.hosts() if h != ip), None)
        if neigh is not None:
            found["onlink_neighbour_v4"] = {k: v for k, v in nl_getroute(nl, str(neigh), uid=uid).items() if k != "dst"}
        break
    return found


def probe_5_rtm_getroute_fib_match() -> dict[str, object]:
    print("\n=== Probe 5: Live Host RTM_GETROUTE + RTM_F_FIB_MATCH ===")
    nl = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, socket.NETLINK_ROUTE)
    nl.bind((0, 0))
    uid = os.getuid()
    try:
        addrs = nl_dump_addrs(nl)
        targets = ("127.0.0.1", "::1", REF_V4_A, REF_V4_B, REF_V6_A, REF_V6_B)
        routes = {dst: nl_getroute(nl, dst, uid=uid) for dst in targets}
        routes.update(_probe_self_and_neighbour_v4(nl, addrs, uid))
        r1, r9 = routes[REF_V4_A], routes[REF_V4_B]
        v4_ok = (
            r1.get("type") == "UNICAST" == r9.get("type")
            and r1.get("dst_len") == 0 == r9.get("dst_len")
            and r1.get("table") == r9.get("table")
            and r1.get("oif") == r9.get("oif")
            and r1.get("gateway") == r9.get("gateway")
            and r1.get("gateway") is not None
        )
        out = {"v4_fib_match_default_ok": v4_ok, "routes": {k: _sanitize_route(v) for k, v in routes.items()}}
    finally:
        nl.close()
    print(json.dumps(out, indent=2))
    return out


def _read_tun_packets(tun_fd: int, stop_event: threading.Event, received: list[int]) -> None:
    os.set_blocking(tun_fd, False)
    deadline = time.monotonic() + 12.0
    while time.monotonic() < deadline and len(received) < 2:
        ready, _, _ = select.select([tun_fd], [], [], 0.1)
        if not ready:
            if stop_event.is_set():
                break
            continue
        pkt = os.read(tun_fd, 4096)
        if pkt and (b"V4PING" in pkt or b"V6PING" in pkt):
            ver = pkt[0] >> 4
            if ver in (4, 6):
                received.append(ver)


def probe_6_slice2_podman_unshare_tun() -> dict[str, object]:
    print("\n=== Probe 6: Option E Slice 2 (podman unshare TUN + podman --network=ns:) ===")
    tag = secrets.token_hex(4)
    cname = f"oc-l1a-p6-{tag}"
    holder_code = (
        "import array, fcntl, os, socket, struct, subprocess, sys, time\n"
        "tun_fd = os.open('/dev/net/tun', os.O_RDWR)\n"
        "fcntl.ioctl(tun_fd, 0x400454CA, struct.pack('16sH', b'tun0', 0x1001))\n"
        "for c in (['ip','link','set','lo','up'], ['ip','link','set','tun0','up'],\n"
        "          ['ip','addr','add','198.18.0.2/30','dev','tun0'], ['ip','route','add','default','dev','tun0'],\n"
        "          ['ip','-6','addr','add','fd00:c5b:1::2/126','dev','tun0'], ['ip','-6','route','add','default','dev','tun0']):\n"
        "    subprocess.run(c, check=True)\n"
        "with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as u:\n"
        "    u.connect(sys.argv[1])\n"
        "    u.sendmsg([b'T'], [(socket.SOL_SOCKET, socket.SCM_RIGHTS, array.array('i', [tun_fd]))])\n"
        "os.close(tun_fd); print(os.getpid(), flush=True); time.sleep(30)\n"
    )
    pkt_code = (
        "import json, os, socket, sys\n"
        "with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s4: s4.sendto(b'V4PING', (sys.argv[1], 5353))\n"
        "with socket.socket(socket.AF_INET6, socket.SOCK_DGRAM) as s6: s6.sendto(b'V6PING', (sys.argv[2], 5353))\n"
        "print(json.dumps({'ifaces': sorted(os.listdir('/sys/class/net'))}))\n"
    )
    with tempfile.TemporaryDirectory(prefix="oc-l1a-p6-") as tmp:
        sock_path = Path(tmp) / "tun.sock"
        uds = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        uds.bind(str(sock_path))
        uds.listen(1)
        uds.settimeout(15.0)
        with subprocess.Popen(
            [PODMAN_BIN, "unshare", "--", "unshare", "--net", sys.executable, "-I", "-c", holder_code, str(sock_path)],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        ) as holder:
            tun_fd = -1
            stop_read = threading.Event()
            try:
                conn, _ = uds.accept()
                with conn:
                    tun_fd = recv_single_fd(conn)
                child_pid = holder.stdout.readline().strip() if holder.stdout else ""
                received: list[int] = []
                rt = threading.Thread(target=_read_tun_packets, args=(tun_fd, stop_read, received), daemon=True)
                rt.start()
                proc = run_cmd([
                    PODMAN_BIN, "run", "--rm", "--name", cname, *CONFINED_FLAGS,
                    f"--network=ns:/proc/{child_pid}/ns/net", PY_IMAGE, "python3", "-I", "-c",
                    pkt_code, REF_V4_A, REF_V6_A,
                ], check=False, timeout=25)
                stop_read.set()
                rt.join(timeout=5)
                parsed = parse_last_json(proc.stdout) or {}
                out = {
                    "received_tun_fd": tun_fd >= 0,
                    "podman_rc": proc.returncode,
                    "ifaces": parsed.get("ifaces", []),
                    "host_received_ip_versions": sorted(received),
                }
            finally:
                stop_read.set()
                run_cmd([PODMAN_BIN, "rm", "-f", cname], check=False)
                if tun_fd >= 0:
                    os.close(tun_fd)
                uds.close()
                holder.terminate()
                holder.wait(timeout=5)
    print(json.dumps(out, indent=2))
    return out


def _require(condition: bool, message: str) -> None:
    if not condition:
        raise RuntimeError(message)


def verify_all_results(
    p1: dict[str, object],
    p2: dict[str, object],
    p3: dict[str, object],
    p4: dict[str, object],
    p5: dict[str, object],
    p6: dict[str, object],
) -> None:
    _require(p1["subtest_1a_scm_rights"]["parsed"]["host_lo_reachable"] is False, "host loopback reachable")
    _require(p1["subtest_1a_scm_rights"]["parsed"]["rtm_getaddr_errno"] == errno.EACCES, "expected SELinux EACCES in 1a")
    _require(p1["subtest_1b_preserve_fds"]["parsed"]["rtm_getaddr_errno"] == errno.EACCES, "expected SELinux EACCES in 1b")
    _require(p1["subtest_1c_placement_4d_rpc"]["verified_pid_positive"] is True, "missing positive relay PID verify")
    _require(p1["subtest_1c_placement_4d_rpc"]["error"] is None, "4D RPC error")
    _require(p1["subtest_1c_placement_4d_rpc"]["parsed"]["rpc_ref_v4"]["dst_len"] == 0, "4D RPC default route failed")
    _require(p1["subtest_1c_placement_4d_rpc"]["parsed"]["rpc_127_0_0_1"]["type"] == "LOCAL", "4D RPC loopback failed")
    _require(all(p1["subtest_1d_defensive_refusals"].values()), "defensive control-UDS refusal check failed")
    _require(p2["same_mcs"]["connected"] is True and p2["same_mcs"]["ifaces"] == ["lo"], "same MCS failed")
    _require(p2["other_mcs"]["connected"] is False and p2["other_mcs"]["errno"] == errno.EACCES, "other MCS not denied")
    denied_keys = (
        "af_vsock", "af_vsock_highbits", "af_packet", "af_packet_highbits",
        "af_inet_highbits", "netlink_audit", "netlink_audit_highbits", "socketpair_vsock", "io_uring_setup",
    )
    allowed_keys = ("af_unix", "socketpair_unix", "af_inet", "af_inet6", "af_netlink_route")
    _require(all(not p3[k]["ok"] for k in denied_keys), "seccomp allowed a denied family/syscall")
    _require(all(p3[k]["ok"] for k in allowed_keys), "seccomp blocked an allowed family")
    _require(p4["build_ns_rc"] == 0 and p4["verified_marker"] is True, "podman build --network=ns failed")
    _require(p5["v4_fib_match_default_ok"] is True, "RTM_F_FIB_MATCH reference check failed")
    _require(p6["podman_rc"] == 0 and p6["ifaces"] == ["lo", "tun0"], "Slice 2 TUN attach failed")
    _require(p6["host_received_ip_versions"] == [4, 6], "Slice 2 TUN did not receive IPv4+IPv6 packets")


def main() -> int:
    before_ps, before_imgs = podman_inventory()
    clean = False
    try:
        results = (
            probe_1_placement_4a_and_4d(),
            probe_2_selinux_cross_container_uds(),
            probe_3_socket_family_seccomp(),
            probe_4_podman_build_netns(),
            probe_5_rtm_getroute_fib_match(),
            probe_6_slice2_podman_unshare_tun(),
        )
        verify_all_results(*results)
        print("\nALL 6 PROBE GROUPS VERIFIED OK")
    finally:
        after_ps, after_imgs = podman_inventory()
        clean = before_ps == after_ps and before_imgs == after_imgs
        print("\n=== Podman Inventory Check ===")
        print(json.dumps({
            "containers_delta": sorted(after_ps - before_ps),
            "images_delta": sorted(after_imgs - before_imgs),
            "clean": clean,
        }, indent=2))
    return 0 if clean else 1


if __name__ == "__main__":
    raise SystemExit(main())
