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

import errno
import json
import os
from pathlib import Path
import secrets
import shutil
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
    write_seccomp_profile,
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
SH_BIN = "/bin/sh"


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
    seccomp_path: Path,
    runtime_dir: Path,
    cleanup_errors: list[dict[str, object]],
) -> dict[str, object]:
    """Empirically verify SELinux blocks direct container_t /dev/net/tun open AND SCM_RIGHTS tun FD passing."""
    mcs = allocate_mcs_pair(430, 840)
    scm_dir = runtime_dir / "scm-test"
    scm_dir.mkdir(mode=0o700)
    ready_file = scm_dir / "ready"
    res_file = scm_dir / "res.json"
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
                f"--security-opt=seccomp={seccomp_path}",
                SANDBOX_NETWORK_ARG,
                "-v",
                f"{scm_dir}:/run/scm:rw,Z",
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
        while not ready_file.exists() and time.monotonic() < deadline:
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
                os.fspath(scm_dir / TUN_SOCK_NAME),
            ],
            timeout=15.0,
        )
        subprocess.run([PODMAN_BIN, "wait", cid], check=False, timeout=10.0, capture_output=True)
        scm_res = json.loads(res_file.read_text()) if res_file.exists() else {"missing": True}
        return {"direct_open_in_container_t": direct_res, "scm_rights_tun_fd_to_container_t": scm_res}
    finally:
        _cleanup_containers(created_cids, cleanup_errors)
        _cleanup_pods(created_pods, cleanup_errors)


def probe_s2_2_and_s2_3_seqpacket_bridge(
    seccomp_path: Path,
    runtime_dir: Path,
    cleanup_errors: list[dict[str, object]],
) -> dict[str, object]:
    """Run S2-1c/S2-2 (distinct router_mcs != pod_mcs, SOCK_SEQPACKET bridge, router ICMP, TCP/UDP/ICMP/DNS) and S2-3."""
    created_cids: list[str] = []
    created_pods: list[str] = []
    router_mcs = allocate_mcs_pair(431, 841)
    pod_mcs = allocate_mcs_pair(432, 842)
    handoff_dir = runtime_dir / "handoff"
    handoff_dir.mkdir(mode=0o700)
    router_ready = handoff_dir / "router.ready"
    bridge_ready = handoff_dir / "bridge.ready.json"
    result_file = handoff_dir / "router.result.json"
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
                f"--security-opt=seccomp={seccomp_path}",
                "--sysctl",
                "net.ipv4.ping_group_range=0 65534",
                RELAY_NETWORK_ARG,
                "-v",
                f"{handoff_dir}:/run/handoff:rw,Z",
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
        while not router_ready.exists() and time.monotonic() < deadline:
            time.sleep(0.05)
        assert router_ready.exists(), "router did not start listening"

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
                    f"--security-opt=seccomp={seccomp_path}",
                    SANDBOX_NETWORK_ARG,
                    "-v",
                    f"{handoff_dir}:/run/handoff:ro",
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
        bridge_proc = _start_host_tun_seqpacket_bridge(pod_id, handoff_dir / TUN_SOCK_NAME, bridge_ready, ipv6=True)
        deadline = time.monotonic() + 10.0
        while not bridge_ready.exists() and time.monotonic() < deadline:
            time.sleep(0.05)
        assert bridge_ready.exists(), f"bridge failed: {bridge_proc.stderr.read() if bridge_proc.stderr else ''}"
        bridge_res = json.loads(bridge_ready.read_text())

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
                f"--security-opt=seccomp={seccomp_path}",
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
                    f"--security-opt=seccomp={seccomp_path}",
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
        assert agent_proc.returncode == 0, f"agent failed: {agent_stderr}"
        agent_res = json.loads(agent_stdout.strip())
        agent_proc = None

        _stop_bridge_proc(bridge_proc, cleanup_errors)
        bridge_proc = None
        subprocess.run([PODMAN_BIN, "wait", router_cid], check=False, timeout=15.0, capture_output=True)
        router_res = json.loads(result_file.read_text()) if result_file.exists() else {"missing": True}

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
    seccomp_path: Path,
    runtime_dir: Path,
    cleanup_errors: list[dict[str, object]],
) -> dict[str, object]:
    """Verify nested Compose-style bridge network + nested seccomp denials inside quay.io/podman/stable over tun0."""
    created_cids: list[str] = []
    created_pods: list[str] = []
    router_mcs = allocate_mcs_pair(441, 851)
    handoff_dir = runtime_dir / "dind-handoff"
    handoff_dir.mkdir(mode=0o700)
    # Dedicated sibling staging dir so dind NEVER mounts runtime_dir / tun.sock / seccomp*.json!
    dind_work_dir = runtime_dir / "dind-work"
    dind_work_dir.mkdir(mode=0o755)
    router_ready = handoff_dir / "router.ready"
    bridge_ready = handoff_dir / "bridge.ready.json"
    result_file = handoff_dir / "router.result.json"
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
                f"--security-opt=seccomp={seccomp_path}",
                RELAY_NETWORK_ARG,
                "-v",
                f"{handoff_dir}:/run/handoff:rw,Z",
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
        while not router_ready.exists() and time.monotonic() < deadline:
            time.sleep(0.05)

        bridge_proc = _start_host_tun_seqpacket_bridge(pod_id, handoff_dir / TUN_SOCK_NAME, bridge_ready, ipv6=False)
        deadline = time.monotonic() + 10.0
        while not bridge_ready.exists() and time.monotonic() < deadline:
            time.sleep(0.05)
        assert bridge_ready.exists(), "dind bridge failed to start"

        py_alpine_tar = dind_work_dir / "py_alpine.tar"
        subprocess.check_call(
            [PODMAN_BIN, "save", "-o", os.fspath(py_alpine_tar), PY_ALPINE_IMAGE],
            stdout=subprocess.DEVNULL,
            timeout=30.0,
        )
        resolv_conf = dind_work_dir / "resolv.conf"
        resolv_conf.write_text("nameserver 100.64.0.1\n", encoding="ascii")
        dind_conf = dind_work_dir / "dind-containers.conf"
        dind_conf.write_text("[containers]\nkeyring = false\n", encoding="ascii")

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
        nf_probe_script = dind_work_dir / "netfilter_probe.py"
        nf_probe_script.write_text(nf_probe_py, encoding="ascii")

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
                f"--security-opt=seccomp={seccomp_path}",
                "-e",
                "CONTAINERS_CONF_OVERRIDE=/work/dind-containers.conf",
                "-v",
                f"{resolv_conf}:/etc/resolv.conf:ro",
                "-v",
                f"{dind_work_dir}:/work:ro",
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
        dind_seccomp_path = runtime_dir / "seccomp-dind.json"
        dind_seccomp_path.write_text(json.dumps(dind_seccomp, indent=2) + "\n", encoding="utf-8")
        os.chmod(dind_seccomp_path, 0o600)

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
        nested_script = dind_work_dir / "nested_probe.py"
        nested_script.write_text(nested_py, encoding="ascii")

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
                f"--security-opt=seccomp={dind_seccomp_path}",
                "-e",
                "CONTAINERS_CONF_OVERRIDE=/work/dind-containers.conf",
                "-v",
                f"{resolv_conf}:/etc/resolv.conf:ro",
                "-v",
                f"{dind_work_dir}:/work:ro",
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
        router_res = json.loads(result_file.read_text()) if result_file.exists() else {"missing": True}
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
    seccomp_path: Path,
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
                f"--security-opt=seccomp={seccomp_path}",
            ]
            if entrypoint is not None:
                argv.extend(["--entrypoint", entrypoint])
            argv.append(image)
            argv.extend(cmd)
            proc = subprocess.run(argv, capture_output=True, text=True, timeout=30.0)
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


_DIR_OPEN_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC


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


def _open_pinned_runtime_base_fd(raw: str, *, euid: int | None = None) -> tuple[int, Path, os.stat_result]:
    """Walk every component of raw with O_DIRECTORY|O_NOFOLLOW and verify private 0700 ownership."""
    owner_uid = os.geteuid() if euid is None else euid
    parts = _parse_runtime_parts(raw)
    cur_fd = os.open("/", _DIR_OPEN_FLAGS)
    try:
        for part in parts:
            _verify_ancestor_fd(cur_fd, owner_uid)
            nxt_fd = os.open(part, _DIR_OPEN_FLAGS, dir_fd=cur_fd)
            os.close(cur_fd)
            cur_fd = nxt_fd
        st = os.fstat(cur_fd)
        if not stat.S_ISDIR(st.st_mode) or st.st_uid != owner_uid or stat.S_IMODE(st.st_mode) != 0o700:
            raise RuntimeError("XDG_RUNTIME_DIR must be owned by current UID with exact mode 0700")
        return cur_fd, Path("/" + "/".join(parts)), st
    except BaseException:
        os.close(cur_fd)
        raise


def _create_pinned_runtime_dir(
    raw: str,
    *,
    prefix: str = "oc-s2-spike-",
    euid: int | None = None,
) -> tuple[Path, int, int, os.stat_result]:
    """Create a 0700 child directory bound to the verified base dir_fd and pin its (dev, ino)."""
    owner_uid = os.geteuid() if euid is None else euid
    base_fd, base_path, base_st = _open_pinned_runtime_base_fd(raw, euid=owner_uid)
    child_fd = -1
    try:
        child_name = f"{prefix}{secrets.token_hex(8)}"
        os.mkdir(child_name, 0o700, dir_fd=base_fd)
        child_fd = os.open(child_name, _DIR_OPEN_FLAGS, dir_fd=base_fd)
        child_st = os.fstat(child_fd)
        if child_st.st_uid != owner_uid or stat.S_IMODE(child_st.st_mode) != 0o700:
            raise RuntimeError("created runtime directory failed mode/owner verification")
        runtime_dir = base_path / child_name
        base_path_st = os.lstat(base_path)
        child_path_st = os.lstat(runtime_dir)
        if (base_path_st.st_dev, base_path_st.st_ino) != (base_st.st_dev, base_st.st_ino):
            raise RuntimeError("runtime base path changed during creation")
        if (child_path_st.st_dev, child_path_st.st_ino) != (child_st.st_dev, child_st.st_ino):
            raise RuntimeError("runtime child path changed during creation")
        return runtime_dir, base_fd, child_fd, child_st
    except BaseException:
        if child_fd >= 0:
            os.close(child_fd)
        os.close(base_fd)
        raise


def _remove_pinned_runtime_dir(runtime_dir: Path, expected_st: os.stat_result) -> None:
    cur_st = os.lstat(runtime_dir)
    if (cur_st.st_dev, cur_st.st_ino) != (expected_st.st_dev, expected_st.st_ino):
        raise OSError("runtime directory device/inode changed before removal")
    shutil.rmtree(runtime_dir)


def _expect_runtime_refused(raw: str, *, euid: int | None = None) -> None:
    try:
        runtime_dir, base_fd, child_fd, child_st = _create_pinned_runtime_dir(raw, euid=euid)
    except (OSError, RuntimeError):
        return
    try:
        _remove_pinned_runtime_dir(runtime_dir, child_st)
    finally:
        os.close(child_fd)
        os.close(base_fd)
    raise AssertionError(f"expected refusal for runtime path {raw!r}")


def run_offline_self_test() -> int:
    """Offline regression test for runtime-dir custody and observation gates (zero Podman calls)."""
    raw_base = os.environ.get("XDG_RUNTIME_DIR", "")
    root_dir, root_base_fd, root_child_fd, root_st = _create_pinned_runtime_dir(
        raw_base, prefix="oc-s2-selftest-"
    )
    try:
        # 1. Accepted: real 0700 owner-matched directory
        ok_dir = root_dir / "ok-dir"
        os.mkdir(ok_dir, 0o700)
        created, c_base_fd, c_child_fd, c_st = _create_pinned_runtime_dir(os.fspath(ok_dir))
        try:
            assert created.parent == ok_dir
            assert stat.S_IMODE(c_st.st_mode) == 0o700
            _remove_pinned_runtime_dir(created, c_st)
        finally:
            os.close(c_child_fd)
            os.close(c_base_fd)

        # 2. Refused: unset, relative, root, dot-segment, missing, regular file
        reg_file = root_dir / "regular-file"
        reg_file.write_text("x", encoding="ascii")
        for bad in ("", "relative/dir", "/", "/var/../run", os.fspath(root_dir / "missing"), os.fspath(reg_file)):
            _expect_runtime_refused(bad)

        # 3. Refused: final symlink, trailing-slash symlink, and intermediate symlink
        sym = root_dir / "sym"
        sym.symlink_to(ok_dir)
        nested_ok = ok_dir / "nested"
        os.mkdir(nested_ok, 0o700)
        _expect_runtime_refused(os.fspath(sym))
        _expect_runtime_refused(os.fspath(sym) + "/")
        _expect_runtime_refused(os.fspath(sym / "nested"))

        # 4. Refused: wrong modes (group-read 0740, setgid 02700, missing-exec 0600) and wrong owner
        for mode in (stat.S_IRWXU | stat.S_IRGRP, stat.S_IRWXU | stat.S_ISGID, stat.S_IRUSR | stat.S_IWUSR):
            bad_mode_dir = root_dir / f"mode-{oct(mode)}"
            os.mkdir(bad_mode_dir, 0o700)
            os.chmod(bad_mode_dir, mode)
            try:
                _expect_runtime_refused(os.fspath(bad_mode_dir))
            finally:
                os.chmod(bad_mode_dir, 0o700)
        _expect_runtime_refused(os.fspath(ok_dir), euid=os.geteuid() + 1)

        # 5. Refused: unobserved checks and generic nonzero exits without kernel errnos
        empty = _evaluate_checks({})
        assert len(empty) == 25 and not any(empty.values())
        fake = _evaluate_checks(
            {
                "s2_2_and_s2_3_seqpacket_bridge": {"s2_2_agent": {"route_mod_rc": 2, "route_mod_stderr": "not found"}},
                "s2_4_dind_bridge": {"standard_seccomp_dind_rc": 126, "standard_seccomp_dind_err": "unrelated"},
            }
        )
        assert fake["s2_2_agent_route_mod_eperm"] is False
        assert fake["s2_4_standard_seccomp_blocks_dind_nft_enosys"] is False
    finally:
        try:
            _remove_pinned_runtime_dir(root_dir, root_st)
        finally:
            os.close(root_child_fd)
            os.close(root_base_fd)
    print(json.dumps({"self_test_passed": True}))
    return 0


def main() -> int:
    runtime_dir, base_fd, child_fd, runtime_st = _create_pinned_runtime_dir(os.environ.get("XDG_RUNTIME_DIR", ""))
    before: dict[str, list[str]] | None = None
    cleanup_errors: list[dict[str, object]] = []
    out: dict[str, object] = {}
    probe_exception: str | None = None
    try:
        before = podman_inventory()
        seccomp_path = write_seccomp_profile(runtime_dir / "seccomp.json")
        out["s2_1_selinux_tun_custody"] = probe_s2_1_selinux_tun_custody(seccomp_path, runtime_dir, cleanup_errors)
        out["s2_2_and_s2_3_seqpacket_bridge"] = probe_s2_2_and_s2_3_seqpacket_bridge(
            seccomp_path, runtime_dir, cleanup_errors
        )
        out["s2_4_dind_bridge"] = probe_s2_4_dind_bridge_over_tun(seccomp_path, runtime_dir, cleanup_errors)
        out["s2_5_seccomp_workloads"] = probe_s2_5_workload_seccomp_matrix(seccomp_path, cleanup_errors)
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
                    _remove_pinned_runtime_dir(runtime_dir, runtime_st)
                except OSError as exc:
                    cleanup_errors.append({"target": os.fspath(runtime_dir), "op": "rmtree", "error": repr(exc)})
                    out["preserved_runtime_dir"] = os.fspath(runtime_dir)
                    checks = _evaluate_checks(out)
            else:
                out["preserved_runtime_dir"] = os.fspath(runtime_dir)
        finally:
            os.close(child_fd)
            os.close(base_fd)
    out["checks"] = checks
    out["failed_checks"] = [name for name, passed in checks.items() if not passed]
    out["all_passed"] = all(checks.values())
    print(json.dumps(out, indent=2))
    return 0 if out["all_passed"] else 1


if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] == "--self-test":
        raise SystemExit(run_offline_self_test())
    raise SystemExit(main())
