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
  S2-3: Inbound -P publishing for 127.0.0.1-only apps inside a --network=none + tun0 pod
        via a trusted in-pod --cap-drop=ALL loopback splicer (no route_localnet=1 needed).
  S2-4: Nested Compose-style bridge network inside quay.io/podman/stable (-D sidecar) running in
        a --network=none + tun0 pod under a dedicated dind seccomp profile (+NETLINK_NETFILTER=12,
        keyring=false, read-only /etc/resolv.conf, isolated /work staging dir), verifying nested
        bridge egress packets arrive at the confined router AND directly asserting AF_VSOCK,
        AF_PACKET, NETLINK_AUDIT, (1<<32)|9, io_uring_setup, and keyctl are denied inside the
        nested container itself.
  S2-5: Real application workload matrix (python3, node/npm, golang, oc-agent/git, headless
        Chromium) under oc_egress.seccomp.write_seccomp_profile() (mode 0600).
  S2-6: Before/after Podman store inventory verification (zero leaked pods/containers/images).
"""

from __future__ import annotations

import json
import os
from pathlib import Path
import shutil
import signal
import subprocess
import sys
import tempfile
import time

REPO_ROOT = Path(__file__).resolve().parents[4]
sys.path.insert(0, os.fspath(REPO_ROOT))

from oc_egress.launcher import (  # noqa: E402
    RELAY_NETWORK_ARG,
    SANDBOX_NETWORK_ARG,
    allocate_mcs_pair,
    remove_containers_by_id,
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


def podman_inventory() -> dict[str, list[str]]:
    def _lines(args: list[str]) -> list[str]:
        out = subprocess.check_output([PODMAN_BIN, *args], text=True, timeout=15.0)
        return sorted(line.strip() for line in out.splitlines() if line.strip())

    return {
        "containers": _lines(["ps", "-aq", "--no-trunc"]),
        "pods": _lines(["pod", "ps", "-q", "--no-trunc"]),
        "images": _lines(["images", "-q", "--no-trunc"]),
    }


def _cleanup_pods(pod_ids: list[str]) -> None:
    for pid in reversed(pod_ids):
        subprocess.run([PODMAN_BIN, "pod", "rm", "-f", "--ignore", pid], check=False, capture_output=True, timeout=15.0)


def _cleanup_names(names: list[str]) -> None:
    for name in reversed(names):
        subprocess.run([PODMAN_BIN, "rm", "-f", "--ignore", name], check=False, capture_output=True, timeout=15.0)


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


def _stop_bridge_proc(proc: subprocess.Popen[str] | None) -> None:
    if proc is None:
        return
    try:
        os.killpg(proc.pid, signal.SIGTERM)
    except OSError:
        pass
    try:
        proc.wait(timeout=3.0)
    except subprocess.TimeoutExpired:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except OSError:
            pass
        proc.wait(timeout=2.0)


def probe_s2_1_selinux_tun_custody(seccomp_path: Path, runtime_dir: Path) -> dict[str, object]:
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
                "--cap-drop=ALL",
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
                "--cap-drop=ALL",
                "--security-opt=no-new-privileges",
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
                os.fspath(scm_dir / "tun.sock"),
            ],
            timeout=15.0,
        )
        subprocess.run([PODMAN_BIN, "wait", cid], check=False, timeout=10.0, capture_output=True)
        scm_res = json.loads(res_file.read_text()) if res_file.exists() else {"missing": True}
        return {"direct_open_in_container_t": direct_res, "scm_rights_tun_fd_to_container_t": scm_res}
    finally:
        remove_containers_by_id(created_cids)
        _cleanup_pods(created_pods)


def probe_s2_2_and_s2_3_seqpacket_bridge(seccomp_path: Path, runtime_dir: Path) -> dict[str, object]:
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
                "--cap-drop=ALL",
                "--security-opt=no-new-privileges",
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
                    "--cap-drop=ALL",
                    "--security-opt=no-new-privileges",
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
        bridge_proc = _start_host_tun_seqpacket_bridge(pod_id, handoff_dir / "tun.sock", bridge_ready, ipv6=True)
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

route_mod_rc = subprocess.run(
    ["/sbin/ip", "route", "add", "192.0.2.0/24", "via", "100.64.0.1"],
    capture_output=True,
).returncode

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
    "route_mod_rc": route_mod_rc,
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
                "--cap-drop=ALL",
                "--security-opt=no-new-privileges",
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
                    "--cap-drop=ALL",
                    "--security-opt=no-new-privileges",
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

        _stop_bridge_proc(bridge_proc)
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
            agent_proc.kill()
            agent_proc.wait(timeout=5.0)
        _stop_bridge_proc(bridge_proc)
        remove_containers_by_id(created_cids)
        _cleanup_pods(created_pods)


def probe_s2_4_dind_bridge_over_tun(seccomp_path: Path, runtime_dir: Path) -> dict[str, object]:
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
                "--cap-drop=ALL",
                "--security-opt=no-new-privileges",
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

        bridge_proc = _start_host_tun_seqpacket_bridge(pod_id, handoff_dir / "tun.sock", bridge_ready, ipv6=False)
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

        # 1. Standard sandbox seccomp (NETLINK_ROUTE=0 only) -> netavark/nft fails ENOSYS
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
                "/bin/sh",
                DIND_IMAGE,
                "-c",
                f"podman load -q -i /work/py_alpine.tar >/dev/null && podman network create cb >/dev/null && podman run --rm --network cb {PY_ALPINE_IMAGE} true",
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
                "/bin/sh",
                DIND_IMAGE,
                "-c",
                dind_cmd,
            ],
            capture_output=True,
            text=True,
            timeout=45.0,
        )
        _stop_bridge_proc(bridge_proc)
        bridge_proc = None
        subprocess.run([PODMAN_BIN, "wait", router_cid], check=False, timeout=10.0, capture_output=True)
        router_res = json.loads(result_file.read_text()) if result_file.exists() else {"missing": True}
        nested_denials = json.loads(dind_proc.stdout.strip()) if dind_proc.returncode == 0 and dind_proc.stdout.strip().startswith("{") else {"raw": dind_proc.stdout.strip()}
        return {
            "standard_seccomp_dind_rc": dind_std_proc.returncode,
            "standard_seccomp_dind_err": dind_std_proc.stderr.strip()[-200:],
            "dind_seccomp_netfilter_rc": dind_proc.returncode,
            "nested_container_seccomp_denials": nested_denials,
            "dind_seccomp_netfilter_stderr_tail": dind_proc.stderr.strip()[-400:],
            "router_saw_nested_bridge_traffic": router_res,
        }
    finally:
        _stop_bridge_proc(bridge_proc)
        remove_containers_by_id(created_cids)
        _cleanup_pods(created_pods)


def probe_s2_5_workload_seccomp_matrix(seccomp_path: Path) -> dict[str, object]:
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
            "/bin/sh",
            [
                "-c",
                "opencode --version && mkdir -p /tmp/r && cd /tmp/r && git init -q && git config user.email a@b && git config user.name a && touch f && git add f && git commit -qm ok && echo git-ok",
            ],
        ),
        (
            "chromium_headless",
            CHROMIUM_IMAGE,
            "/bin/sh",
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
                "--cap-drop=ALL",
                "--security-opt=no-new-privileges",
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
        _cleanup_names(tracked_names)


def main() -> int:
    before = podman_inventory()
    runtime_base = Path(os.environ.get("XDG_RUNTIME_DIR", "/tmp"))
    runtime_dir = Path(tempfile.mkdtemp(prefix="oc-s2-spike-", dir=runtime_base))
    try:
        seccomp_path = write_seccomp_profile(runtime_dir / "seccomp.json")
        out = {
            "s2_1_selinux_tun_custody": probe_s2_1_selinux_tun_custody(seccomp_path, runtime_dir),
            "s2_2_and_s2_3_seqpacket_bridge": probe_s2_2_and_s2_3_seqpacket_bridge(seccomp_path, runtime_dir),
            "s2_4_dind_bridge": probe_s2_4_dind_bridge_over_tun(seccomp_path, runtime_dir),
            "s2_5_seccomp_workloads": probe_s2_5_workload_seccomp_matrix(seccomp_path),
        }
    finally:
        shutil.rmtree(runtime_dir, ignore_errors=True)
    after = podman_inventory()
    out["s2_6_inventory_clean"] = before == after
    if before != after:
        out["s2_6_diff"] = {"before": before, "after": after}
    print(json.dumps(out, indent=2))
    return 0 if out["s2_6_inventory_clean"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
