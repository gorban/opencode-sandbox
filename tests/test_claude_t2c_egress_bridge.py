"""Offline tests and real-host bwrap/systemd-run TLS proofs for Claude T2c egress bridge.

Strictly offline: uses fake `claude` and fake local TLS 1.3 responders only.
Zero live Claude logins, zero real credentials, zero external network traffic.
"""

from __future__ import annotations

import array
import hashlib
import io
import ipaddress
import json
import os
from pathlib import Path
import secrets
import shutil
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

from oc_claude import t2c_egress, t2c_egress_bridge, t2c_holder, t2c_launch, t2c_namespace, t2c_pin
from oc_egress.config import HostSnapshot, RouteLookupResult
from oc_egress.tls_inspect import TLS_CONTENT_TYPE_HANDSHAKE, TLS_EXT_ALPN, read_and_validate_client_hello
from tests.fixtures.seccomp_profile import guard_real_accounts

setUpModule = guard_real_accounts


def _make_client_hello_handshake(sni: str, *, alpn: bytes | None = None) -> bytes:
    host = sni.encode("ascii")
    sni_entry = b"\x00" + struct.pack("!H", len(host)) + host
    sni_list = struct.pack("!H", len(sni_entry)) + sni_entry
    ext = struct.pack("!HH", 0x0000, len(sni_list)) + sni_list
    if alpn is not None:
        ext += struct.pack("!HH", TLS_EXT_ALPN, len(alpn)) + alpn
    body = (
        b"\x03\x03" + (b"\x22" * 32) + b"\x00"
        + struct.pack("!H", 2) + b"\x13\x01"
        + b"\x01\x00"
        + struct.pack("!H", len(ext)) + ext
    )
    return b"\x01" + len(body).to_bytes(3, "big") + body


def _wrap_tls_records(handshake: bytes, *, chunk_size: int = 16384) -> bytes:
    out = bytearray()
    for i in range(0, len(handshake), chunk_size):
        frag = handshake[i : i + chunk_size]
        out.extend(bytes([TLS_CONTENT_TYPE_HANDSHAKE]) + b"\x03\x01" + struct.pack("!H", len(frag)) + frag)
    return bytes(out)


class _FakeHostView:
    def __init__(self, *, valid_route: bool = True, fail_snapshot: bool = False) -> None:
        self._valid_route = valid_route
        self._fail_snapshot = fail_snapshot
        self.closed = False
        self._ref4 = RouteLookupResult(family=4, rtype="UNICAST", scope=0, table=254, dst_len=0, gateway="203.0.113.1", oif=2)

    def capture_snapshot(self) -> HostSnapshot:
        if self._fail_snapshot:
            raise OSError("netlink unavailable")
        return HostSnapshot(
            captured_at=time.monotonic(),
            host_ips=frozenset({ipaddress.ip_address("198.51.100.10")}),
            host_and_onlink_prefixes=(ipaddress.ip_network("192.0.2.0/24"),),
            ipv6_only_nat64=False,
            network_specific_pref64s=(),
            ref_v4_low=self._ref4,
            ref_v4_high=self._ref4,
            ref_v6_low=None,
            ref_v6_high=None,
        )

    def check_route(self, ip):
        if not self._valid_route:
            return RouteLookupResult(family=4, rtype="UNICAST", scope=0, table=99, dst_len=24, gateway="10.0.0.1", oif=9)
        return self._ref4

    def close(self) -> None:
        self.closed = True


def _generate_local_tls_cert(tmpdir: Path) -> tuple[Path, Path]:
    cert = tmpdir / "fake-anthropic.crt"
    key = tmpdir / "fake-anthropic.key"
    cfg = tmpdir / "openssl.cnf"
    cfg.write_text(
        "[req]\n"
        "distinguished_name=dn\n"
        "x509_extensions=v3_req\n"
        "prompt=no\n"
        "[dn]\n"
        "CN=api.anthropic.com\n"
        "[v3_req]\n"
        "subjectAltName=DNS:api.anthropic.com,DNS:platform.claude.com\n",
        encoding="ascii",
    )
    subprocess.run(
        [
            "/usr/bin/openssl" if os.path.isfile("/usr/bin/openssl") else "openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-384",
            "-nodes", "-keyout", str(key), "-out", str(cert), "-days", "1", "-config", str(cfg),
        ],
        check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    return cert, key


class _FakeLocalTlsResponder:
    """Strictly local loopback TLS 1.3 responder echoing received SNI + payload bytes."""

    def __init__(self, cert: Path, key: Path) -> None:
        self._ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self._ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        self._ctx.load_cert_chain(str(cert), str(key))
        self.observed_snis: list[str] = []
        self._lock = threading.Lock()
        self._ctx.sni_callback = self._on_sni
        self._srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._srv.bind(("127.0.0.1", 0))
        self.port = self._srv.getsockname()[1]
        self._srv.listen(16)
        self._srv.settimeout(0.1)
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._loop, daemon=True)
        self._workers: list[threading.Thread] = []

    def _on_sni(self, ssl_sock, server_name, _ctx):
        with self._lock:
            self.observed_snis.append(server_name or "")
        ssl_sock._recorded_sni = server_name or ""

    def start(self) -> None:
        self._thread.start()

    def _loop(self) -> None:
        while not self._stop.is_set():
            try:
                conn, _ = self._srv.accept()
            except TimeoutError:
                continue
            except OSError:
                break
            w = threading.Thread(target=self._serve, args=(conn,), daemon=True)
            self._workers.append(w)
            w.start()

    def _serve(self, raw_conn: socket.socket) -> None:
        with raw_conn:
            raw_conn.settimeout(5.0)
            try:
                with self._ctx.wrap_socket(raw_conn, server_side=True) as tls:
                    tls.settimeout(5.0)
                    sni = getattr(tls, "_recorded_sni", "")
                    while True:
                        data = tls.recv(4096)
                        if not data:
                            break
                        tls.sendall(f"OK:{sni}:".encode("ascii") + data)
            except OSError:
                pass

    def close(self) -> None:
        self._stop.set()
        self._thread.join(timeout=2.0)
        self._srv.close()
        for w in self._workers:
            w.join(timeout=2.0)


class TestClaudeT2cEgressBridge(unittest.TestCase):
    def test_message_host_http11_gate_refuses_other_and_malformed_protocols_before_dial(self):
        for offered in (b"\x00\x03\x02h2", b"\x00\x0c\x08http/1.1\x02h2", b"\x00\x09\x09http/1.1", b""):
            with self.subTest(offered=offered):
                client, shim = socket.socketpair()
                refused = []
                dial = unittest.mock.Mock(side_effect=AssertionError("invalid ALPN reached the provider dial"))
                bridge = t2c_egress_bridge.ClaudeEgressBridge(
                    host_view=_FakeHostView(), dial_fn=dial,
                    on_egress_refusal=lambda host, reason: refused.append((host, reason)),
                )
                with client, shim:
                    shim.sendall(_wrap_tls_records(_make_client_hello_handshake("api.anthropic.com", alpn=offered)))
                    bridge.handle_connection(client, "api.anthropic.com")
                self.assertEqual(refused, [("api.anthropic.com", "alpn_not_http11")])
                self.assertEqual(bridge.snapshot_egress_activity().message_connections, 0)
                dial.assert_not_called()
                bridge.close()
        for offered in (None, b"\x00\x09\x08http/1.1"):
            client, shim = socket.socketpair()
            with client, shim:
                records = _wrap_tls_records(_make_client_hello_handshake("api.anthropic.com", alpn=offered))
                shim.sendall(records)
                self.assertEqual(read_and_validate_client_hello(client, "api.anthropic.com", http11_only=True), (records, None))

    def test_r11_connection_header_is_fixed_before_launcher_admission(self):
        from types import SimpleNamespace
        from oc_claude import t2c_launch, t2c_namespace, t2c_session_adapter

        key = t2c_launch.HOLDER_CUSTOM_HEADERS_ENV
        fixed = t2c_launch.HOLDER_CONNECTION_CLOSE_HEADER
        snapshot = SimpleNamespace(binary_pin=SimpleNamespace(entrypoint_relpath="claude"))
        host_env = {"CLAUDE_CODE_MAX_OUTPUT_TOKENS": "1024"}
        namespace_env = t2c_session_adapter._build_namespace_holder_env(snapshot, {**host_env, key: fixed})
        self.assertEqual(namespace_env[key], "Connection: close")
        for override in ("Connection: keep-alive", "Connection: close\nX-Probe: fixture"):
            with self.assertRaisesRegex(t2c_launch.T2cRefusal, "forbidden_holder_env"):
                t2c_namespace.validate_holder_env_for_bwrap({key: override})
        for supplied in (host_env, {**host_env, key: "Connection: keep-alive"}):
            with self.assertRaisesRegex(t2c_launch.T2cRefusal, "claude_connection_policy_missing"):
                t2c_session_adapter._build_namespace_holder_env(snapshot, supplied)
        sandbox_env = dict(t2c_launch.EXPECTED_SDK_ENV_CONSTANTS)
        sandbox_env["CLAUDE_CONFIG_DIR"] = t2c_launch.SANDBOX_EMPTY_CLAUDE_CONFIG_DIR
        sandbox_env[key] = fixed
        opaque = "oc-claude-0000000000000001"
        with self.assertRaisesRegex(t2c_launch.T2cRefusal, "disallowed_env_var"):
            t2c_launch.validate_launch_inputs(
                ["shim", f"--model={opaque}"], "/sandbox", sandbox_env, expected_derived_cwd="/sandbox",
                allowed_opaque_models={opaque: "claude-sonnet-4-6"},
            )

    def test_real_host_bwrap_tls_isolation_trampoline_and_block_fd_eof_proofs(self):
        """Real-host bwrap + NS_GET_USERNS + TLS 1.3 proof for api.anthropic.com & platform.claude.com,
        cross-host SNI refusal, unknown host DNS error, block-fd EOF SIGKILL, missing :443, and tcp6 gate."""
        bwrap_bin = shutil.which("bwrap")
        openssl_bin = "/usr/bin/openssl" if os.path.isfile("/usr/bin/openssl") else shutil.which("openssl")
        if bwrap_bin is None or openssl_bin is None:
            self.skipTest("requires host bwrap and openssl (in-process tests cover 100% of t2c_egress_bridge)")
        probe_ssl = subprocess.run([openssl_bin, "version"], capture_output=True, check=False)
        if probe_ssl.returncode != 0:
            self.skipTest("host openssl is not runnable (in-process tests cover 100% of t2c_egress_bridge)")
        probe_ns = subprocess.run(
            [bwrap_bin, "--unshare-all", "--unshare-user", "--ro-bind", "/", "/", "/bin/true"],
            capture_output=True,
            check=False,
        )
        if probe_ns.returncode != 0:
            self.skipTest("host lacks unprivileged user namespaces for bwrap (in-process tests cover 100% of t2c_egress_bridge)")

        with tempfile.TemporaryDirectory(prefix="oc-t2c-") as td:
            root = Path(td)
            root.chmod(0o700)
            cert, key = _generate_local_tls_cert(root)
            responder = _FakeLocalTlsResponder(cert, key)
            responder.start()
            try:
                inst = root / "inst"
                cfg_dir = root / "cfg"
                ns_root = root / "ns"
                for d in (inst, cfg_dir, ns_root):
                    d.mkdir(mode=0o700)
                # Copy local self-signed cert inside inst (read-only pinned tree) ONLY for this offline test's fake claude!
                shutil.copy2(cert, inst / "test-ca.crt")
                fake_claude = inst / "claude"
                fake_claude.write_text(
                    "#!/usr/bin/python3\n"
                    "import json, os, socket, ssl, sys\n"
                    "ca = os.path.join(os.path.dirname(__file__), 'test-ca.crt')\n"
                    "out = {}\n"
                    "for host, ip in (('api.anthropic.com', '127.0.0.1'), ('platform.claude.com', '127.0.0.2')):\n"
                    "    resolved = socket.gethostbyname(host)\n"
                    "    assert resolved == ip, (host, resolved, ip)\n"
                    "    ctx = ssl.create_default_context(cafile=ca)\n"
                    "    ctx.minimum_version = ssl.TLSVersion.TLSv1_3\n"
                    "    with socket.create_connection((host, 443), timeout=5.0) as s:\n"
                    "        with ctx.wrap_socket(s, server_hostname=host) as tls:\n"
                    "            tls.sendall(b'hello-' + host.encode('ascii'))\n"
                    "            out[host] = tls.recv(4096).decode('ascii')\n"
                    "# Cross-host SNI on wrong listener IP -> must be rejected by bridge!\n"
                    "for bad_ip, bad_sni, key_name in (\n"
                    "    ('127.0.0.1', 'platform.claude.com', 'cross_1'),\n"
                    "    ('127.0.0.2', 'api.anthropic.com', 'cross_2'),\n"
                    "    ('127.0.0.1', 'claude.ai', 'disallowed'),\n"
                    "):\n"
                    "    ctx = ssl.create_default_context(cafile=ca)\n"
                    "    ctx.minimum_version = ssl.TLSVersion.TLSv1_3\n"
                    "    try:\n"
                    "        with socket.create_connection((bad_ip, 443), timeout=3.0) as s:\n"
                    "            with ctx.wrap_socket(s, server_hostname=bad_sni) as tls:\n"
                    "                tls.sendall(b'bad')\n"
                    "                out[key_name] = 'UNEXPECTED_OK'\n"
                    "    except OSError:\n"
                    "        out[key_name] = 'REJECTED'\n"
                    "# Unknown host inside bwrap -> DNS fails immediately (no resolv.conf)!\n"
                    "try:\n"
                    "    socket.gethostbyname('unknown.invalid')\n"
                    "    out['unknown_dns'] = 'UNEXPECTED_OK'\n"
                    "except OSError as exc:\n"
                    "    out['unknown_dns'] = f'DNS_FAIL:{exc}'\n"
                    "print(json.dumps(out, sort_keys=True), flush=True)\n",
                    encoding="ascii",
                )
                fake_claude.chmod(0o700)
                digest = t2c_pin.compute_tree_digest(inst)

                plan = t2c_namespace.prepare_t2c_namespace(
                    ns_root,
                    pinned_tree_root=inst,
                    pinned_tree_sha256=digest,
                    entrypoint_relpath="claude",
                    claude_config_dir=cfg_dir,
                    derived_workspace_path="/sandbox/app",
                    holder_argv=("/run/oc-claude-bin/claude",),
                    holder_env={"PATH": "/run/oc-claude-bin:/usr/bin:/bin", "HOME": "/run/oc-holder-scratch/home"},
                    passwd_home="/home/synthetic-holder",
                    egress_bridge_required=True,
                )
                self.assertTrue((plan.etc_dir / "hosts").exists())
                self.assertTrue((plan.etc_dir / "nsswitch.conf").exists())
                self.assertFalse((plan.etc_dir / "resolv.conf").exists())
                _systemd_prefix, bwrap_argv = t2c_egress_bridge._split_systemd_and_bwrap(plan.argv)

                ctl_sock = ns_root / "control.sock"
                ctl_nonce = secrets.token_hex(32)
                ctl_srv = t2c_egress_bridge.BrokerControlServer(ctl_sock, ctl_nonce)
                ctl_srv.start()
                dial_count = [0]

                def _dial_local(_ip, _port, timeout_s):
                    dial_count[0] += 1
                    return socket.create_connection(("127.0.0.1", responder.port), timeout=timeout_s)

                def _bridge_factory(*, on_egress_refusal):
                    return t2c_egress_bridge.ClaudeEgressBridge(
                        host_view=_FakeHostView(),
                        dns_resolver=lambda _h, _p: [ipaddress.ip_address("160.79.104.10")],
                        dial_fn=_dial_local,
                        on_egress_refusal=on_egress_refusal,
                    )

                # Capture stdout of bwrap child via pipe redirection
                cap_r, cap_w = os.pipe()
                saved_stdout = os.dup(1)
                try:
                    os.dup2(cap_w, 1)
                    os.close(cap_w)
                    rc = t2c_egress_bridge.run_starter_session(
                        bwrap_argv=bwrap_argv,
                        control_sock=ctl_sock,
                        control_nonce=ctl_nonce,
                        bridge_factory=_bridge_factory,
                    )
                finally:
                    os.dup2(saved_stdout, 1)
                    os.close(saved_stdout)
                raw_out = os.read(cap_r, 65_536)
                os.close(cap_r)
                self.assertEqual(rc, 0)
                parsed = json.loads(raw_out.decode("ascii"))
                self.assertEqual(parsed["api.anthropic.com"], "OK:api.anthropic.com:hello-api.anthropic.com")
                self.assertEqual(parsed["platform.claude.com"], "OK:platform.claude.com:hello-platform.claude.com")
                self.assertEqual(parsed["cross_1"], "REJECTED")
                self.assertEqual(parsed["cross_2"], "REJECTED")
                self.assertEqual(parsed["disallowed"], "REJECTED")
                self.assertTrue(parsed["unknown_dns"].startswith("DNS_FAIL:"))
                # ONLY the 2 valid hosts were dialed upstream; cross-host & disallowed SNIs dialed 0 bytes!
                self.assertEqual(dial_count[0], 2)
                self.assertEqual(sorted(responder.observed_snis), ["api.anthropic.com", "platform.claude.com"])
                # Control channel received the 3 egress refusals from the starter!
                refusals = []
                deadline = time.monotonic() + 2.0
                while len(refusals) < 3 and time.monotonic() < deadline:
                    item = ctl_srv.consume_egress_refusal()
                    if item is None:
                        time.sleep(0.01)
                    else:
                        refusals.append(item)
                self.assertEqual(len(refusals), 3)
                ctl_srv.close()

                # (2) bwrap --block-fd EOF defense: error before release MUST SIGKILL + reap bwrap BEFORE closing block_w!
                marker = root / "cfg" / "must-not-exist"
                inst_m = root / "inst_m"
                ns_m = root / "ns_m"
                inst_m.mkdir(mode=0o700)
                ns_m.mkdir(mode=0o700)
                ex_m = inst_m / "claude"
                ex_m.write_text("#!/usr/bin/python3\nopen('/run/oc-claude-cfg/must-not-exist', 'w').write('RAN')\n", encoding="ascii")
                ex_m.chmod(0o700)
                plan_m = t2c_namespace.prepare_t2c_namespace(
                    ns_m, pinned_tree_root=inst_m, pinned_tree_sha256=t2c_pin.compute_tree_digest(inst_m),
                    entrypoint_relpath="claude", claude_config_dir=cfg_dir,
                    derived_workspace_path="/sandbox/app", holder_argv=("/run/oc-claude-bin/claude",),
                    holder_env={"PATH": "/run/oc-claude-bin:/usr/bin:/bin", "HOME": "/run/oc-holder-scratch/home"},
                    passwd_home="/home/synthetic-holder", egress_bridge_required=True,
                )
                _, bwrap_m = t2c_egress_bridge._split_systemd_and_bwrap(plan_m.argv)
                with self.assertRaises(t2c_egress_bridge.EgressBridgeError):
                    t2c_egress_bridge.run_starter_session(
                        bwrap_argv=bwrap_m,
                        control_sock=ns_m / "control.sock",
                        control_nonce=secrets.token_hex(32),
                        bind_fn=lambda _nfd: (_ for _ in ()).throw(t2c_egress_bridge.EgressBridgeError("injected_bind_fail")),
                    )
                self.assertFalse(marker.exists())

                # (3) Trampoline rejects missing :443 listener (only 127.0.0.1:443 bound, 127.0.0.2:443 missing -> exit 126!)
                ns_miss = root / "ns_miss"
                ns_miss.mkdir(mode=0o700)
                plan_miss = t2c_namespace.prepare_t2c_namespace(
                    ns_miss, pinned_tree_root=inst_m, pinned_tree_sha256=t2c_pin.compute_tree_digest(inst_m),
                    entrypoint_relpath="claude", claude_config_dir=cfg_dir,
                    derived_workspace_path="/sandbox/app", holder_argv=("/run/oc-claude-bin/claude",),
                    holder_env={"PATH": "/run/oc-claude-bin:/usr/bin:/bin", "HOME": "/run/oc-holder-scratch/home"},
                    passwd_home="/home/synthetic-holder", egress_bridge_required=True,
                )
                _, bwrap_miss = t2c_egress_bridge._split_systemd_and_bwrap(plan_miss.argv)
                ctl_miss = t2c_egress_bridge.BrokerControlServer(ns_miss / "control.sock", ctl_nonce)
                ctl_miss.start()
                try:
                    rc_miss = t2c_egress_bridge.run_starter_session(
                        bwrap_argv=bwrap_miss,
                        control_sock=ns_miss / "control.sock",
                        control_nonce=ctl_nonce,
                        bridge_factory=_bridge_factory,
                        bind_fn=lambda nfd: t2c_egress_bridge._bind_listeners_in_child_netns(
                            nfd, bindings=(("api.anthropic.com", "127.0.0.1", 443),),
                        ),
                    )
                    self.assertEqual(rc_miss, 126)
                    self.assertFalse(marker.exists())
                finally:
                    ctl_miss.close()

                # (4) Gate 2 Check #3: Trampoline rejects unexpected IPv6 listener in /proc/net/tcp6 -> exit 126!
                def _bind_with_extra_tcp6(net_fd: int) -> list[tuple[str, socket.socket]]:
                    return t2c_egress_bridge._bind_listeners_in_child_netns(
                        net_fd,
                        bindings=(*t2c_egress_bridge.HOST_LOOPBACK_BINDINGS, ("extra-v6", "::1", 8443)),
                    )

                ns_v6 = root / "ns_v6"
                ns_v6.mkdir(mode=0o700)
                plan_v6 = t2c_namespace.prepare_t2c_namespace(
                    ns_v6, pinned_tree_root=inst_m, pinned_tree_sha256=t2c_pin.compute_tree_digest(inst_m),
                    entrypoint_relpath="claude", claude_config_dir=cfg_dir,
                    derived_workspace_path="/sandbox/app", holder_argv=("/run/oc-claude-bin/claude",),
                    holder_env={"PATH": "/run/oc-claude-bin:/usr/bin:/bin", "HOME": "/run/oc-holder-scratch/home"},
                    passwd_home="/home/synthetic-holder", egress_bridge_required=True,
                )
                _, bwrap_v6 = t2c_egress_bridge._split_systemd_and_bwrap(plan_v6.argv)
                ctl_v6 = t2c_egress_bridge.BrokerControlServer(ns_v6 / "control.sock", ctl_nonce)
                ctl_v6.start()
                try:
                    rc_v6 = t2c_egress_bridge.run_starter_session(
                        bwrap_argv=bwrap_v6,
                        control_sock=ns_v6 / "control.sock",
                        control_nonce=ctl_nonce,
                        bridge_factory=_bridge_factory,
                        bind_fn=_bind_with_extra_tcp6,
                    )
                    self.assertEqual(rc_v6, 126)
                    self.assertFalse(marker.exists())
                finally:
                    ctl_v6.close()
            finally:
                responder.close()

    def test_gate2_check1_idle_only_limits_turn_begin_end_revoke_and_multi_ip_failover(self):
        """Active-turn-aware quiet close (>byte/age limits stay open during active turn, close when quiet),
        <1s revoke teardown, multi-IP failover without re-resolution, and fail-when-removed proofs."""
        ch_ok = _wrap_tls_records(_make_client_hello_handshake("api.anthropic.com"), chunk_size=32)

        # 1. Active-turn-aware idle-only byte/age limits + quiet close after turn_end
        now_box = [100.0]
        up_srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        up_srv.bind(("127.0.0.1", 0))
        up_srv.listen(4)
        up_port = up_srv.getsockname()[1]

        def _echo_up():
            up_srv.settimeout(5.0)
            try:
                conn, _ = up_srv.accept()
            except OSError:
                return
            with conn:
                conn.settimeout(5.0)
                while True:
                    try:
                        data = conn.recv(65_536)
                    except OSError:
                        break
                    if not data:
                        break
                    conn.sendall(data)

        up_t = threading.Thread(target=_echo_up, daemon=True)
        up_t.start()
        bridge = t2c_egress_bridge.ClaudeEgressBridge(
            host_view=_FakeHostView(),
            dns_resolver=lambda _h, _p: [ipaddress.ip_address("160.79.104.10")],
            dial_fn=lambda _ip, _p, t: socket.create_connection(("127.0.0.1", up_port), timeout=t),
            idle_byte_limit=1024,
            idle_age_limit_s=10.0,
            idle_silence_timeout_s=20.0,
            clock=lambda: now_box[0],
        )
        c_end, s_end = socket.socketpair()
        c_end.settimeout(5.0)
        s_end.settimeout(5.0)
        bridge.begin_turn()
        ht = threading.Thread(target=bridge.handle_connection, args=(s_end, "api.anthropic.com"), daemon=True)
        ht.start()
        try:
            c_end.sendall(ch_ok)
            self.assertEqual(c_end.recv(len(ch_ok)), ch_ok)
            # Send > idle_byte_limit (2048 > 1024) AND advance clock past idle_age_limit_s (15s > 10s) WHILE turn active!
            payload = b"X" * 2048
            c_end.sendall(payload)
            got = b""
            while len(got) < len(payload):
                got += c_end.recv(4096)
            self.assertEqual(got, payload)
            now_box[0] = 125.0
            time.sleep(0.15)
            # Still alive because turn is active! Send a second chunk on the SAME kept-alive connection!
            c_end.sendall(b"still-open")
            self.assertEqual(c_end.recv(64), b"still-open")
            # Now end turn -> connection closes cleanly when quiet in both directions!
            bridge.end_turn()
            self.assertEqual(c_end.recv(64), b"")
            ht.join(timeout=2.0)
            self.assertFalse(ht.is_alive())
        finally:
            c_end.close()
            up_srv.close()
            up_t.join(timeout=2.0)
            bridge.close()

        # 2. Immediate <1s revocation during active turn
        up_srv2 = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        up_srv2.bind(("127.0.0.1", 0))
        up_srv2.listen(4)
        up_port2 = up_srv2.getsockname()[1]
        up_hold = threading.Event()

        def _hold_up():
            up_srv2.settimeout(5.0)
            try:
                conn, _ = up_srv2.accept()
            except OSError:
                return
            with conn:
                up_hold.wait(timeout=5.0)

        up_t2 = threading.Thread(target=_hold_up, daemon=True)
        up_t2.start()
        bridge2 = t2c_egress_bridge.ClaudeEgressBridge(
            host_view=_FakeHostView(),
            dns_resolver=lambda _h, _p: [ipaddress.ip_address("160.79.104.10")],
            dial_fn=lambda _ip, _p, t: socket.create_connection(("127.0.0.1", up_port2), timeout=t),
        )
        c2, s2 = socket.socketpair()
        c2.settimeout(2.0)
        bridge2.begin_turn()
        ht2 = threading.Thread(target=bridge2.handle_connection, args=(s2, "api.anthropic.com"), daemon=True)
        ht2.start()
        try:
            c2.sendall(ch_ok)
            time.sleep(0.1)
            t0 = time.monotonic()
            bridge2.revoke_all()
            ht2.join(timeout=1.0)
            self.assertFalse(ht2.is_alive())
            self.assertLess(time.monotonic() - t0, 1.0)
        finally:
            up_hold.set()
            c2.close()
            up_srv2.close()
            up_t2.join(timeout=2.0)
            bridge2.close()

        # 3. Multi-IP failover without re-resolution (first verified IP fails -> second verified IP succeeds, dns_calls == 1)
        up_srv3 = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        up_srv3.bind(("127.0.0.1", 0))
        up_srv3.listen(4)
        up_port3 = up_srv3.getsockname()[1]
        up_t3 = threading.Thread(
            target=lambda: (up_srv3.settimeout(5.0), up_srv3.accept()[0].close()),
            daemon=True,
        )
        up_t3.start()
        dns_calls = [0]
        dial_ips: list[str] = []

        def _dns_multi(_h, _p):
            dns_calls[0] += 1
            return [ipaddress.ip_address("160.79.104.10"), ipaddress.ip_address("160.79.104.11")]

        def _dial_second(ip, _port, timeout_s):
            dial_ips.append(str(ip))
            if str(ip) == "160.79.104.10":
                return None
            return socket.create_connection(("127.0.0.1", up_port3), timeout=timeout_s)

        bridge3 = t2c_egress_bridge.ClaudeEgressBridge(
            host_view=_FakeHostView(), dns_resolver=_dns_multi, dial_fn=_dial_second,
        )
        c3, s3 = socket.socketpair()
        c3.settimeout(5.0)
        ht3 = threading.Thread(target=bridge3.handle_connection, args=(s3, "api.anthropic.com"), daemon=True)
        ht3.start()
        c3.sendall(ch_ok)
        self.assertEqual(c3.recv(16), b"")
        c3.close()
        ht3.join(timeout=2.0)
        up_srv3.close()
        up_t3.join(timeout=2.0)
        bridge3.close()
        self.assertEqual(dns_calls[0], 1)
        self.assertEqual(dial_ips, ["160.79.104.10", "160.79.104.11"])

        # 4. Fail-when-removed proofs: validate_egress_target, validate_client_hello_for_anthropic, filter_dns_answers
        refs: list[tuple[str, str]] = []
        b_fail = t2c_egress_bridge.ClaudeEgressBridge(
            host_view=_FakeHostView(),
            dns_resolver=lambda _h, _p: [ipaddress.ip_address("127.0.0.1")],
            dial_fn=lambda _ip, _p, _t: (_ for _ in ()).throw(AssertionError("must not dial")),
            on_egress_refusal=lambda h, r: refs.append((h, r)),
        )
        cf1, sf1 = socket.socketpair()
        cf1.sendall(ch_ok)
        b_fail.handle_connection(sf1, "api.anthropic.com")
        cf1.close()
        self.assertEqual(refs[-1], ("api.anthropic.com", "non_overridable_block"))
        # Bypassing filter_dns_answers still hits validate_egress_target inside _authorize_egress_ip!
        b_fail2 = t2c_egress_bridge.ClaudeEgressBridge(
            host_view=_FakeHostView(),
            dns_resolver=lambda _h, _p: [ipaddress.ip_address("127.0.0.1")],
            filter_dns_fn=lambda ips, *_a, **_kw: (ips, None),
            dial_fn=lambda _ip, _p, _t: (_ for _ in ()).throw(AssertionError("must not dial")),
            on_egress_refusal=lambda h, r: refs.append((h, r)),
        )
        cf2, sf2 = socket.socketpair()
        cf2.sendall(ch_ok)
        b_fail2.handle_connection(sf2, "api.anthropic.com")
        cf2.close()
        self.assertIn("disallowed_egress_ip_range", refs[-1][1])
        # Bypassing validate_egress_target still checks validate_client_hello_for_anthropic
        with patch.object(t2c_egress_bridge, "validate_client_hello_for_anthropic", side_effect=t2c_launch.T2cRefusal("sni_host_mismatch")):
            b_fail3 = t2c_egress_bridge.ClaudeEgressBridge(
                host_view=_FakeHostView(),
                dns_resolver=lambda _h, _p: [ipaddress.ip_address("160.79.104.10")],
                dial_fn=lambda _ip, _p, _t: (_ for _ in ()).throw(AssertionError("must not dial")),
                on_egress_refusal=lambda h, r: refs.append((h, r)),
            )
            cf3, sf3 = socket.socketpair()
            cf3.sendall(ch_ok)
            b_fail3.handle_connection(sf3, "api.anthropic.com")
            cf3.close()
            self.assertIn("sni_host_mismatch", refs[-1][1])
        # Bytes that are no ClientHello are refused and reported before any name lookup or connection
        b_fail4 = t2c_egress_bridge.ClaudeEgressBridge(
            host_view=_FakeHostView(),
            dns_resolver=lambda _h, _p: (_ for _ in ()).throw(AssertionError("must not resolve")),
            dial_fn=lambda _ip, _p, _t: (_ for _ in ()).throw(AssertionError("must not dial")),
            on_egress_refusal=lambda h, r: refs.append((h, r)),
        )
        cf4, sf4 = socket.socketpair()
        cf4.sendall(b"GET / HTTP/1.1\r\n\r\n")
        reported = len(refs)
        b_fail4.handle_connection(sf4, "api.anthropic.com")
        cf4.close()
        self.assertEqual([h for h, _ in refs[reported:]], ["api.anthropic.com"])
        b_fail.close(); b_fail2.close(); b_fail3.close(); b_fail4.close()

    def test_egress_bridge_control_spec_holder_and_unit_edge_branches(self):
        """Complete unit & branch coverage for t2c_egress_bridge, t2c_namespace CA mounts, and t2c_holder egress/DNS errors."""
        # extract_client_hello_handshake edge cases
        hs = _make_client_hello_handshake("api.anthropic.com")
        recs = _wrap_tls_records(hs, chunk_size=16)
        self.assertEqual(t2c_egress_bridge.extract_client_hello_handshake(recs), hs)
        for bad in (b"123", b"\x16\x03\x01\x00\x05abc", b"\x17\x03\x01\x00\x01a", b"\x16\x03\x01\x00\x00", recs + b"\x16\x03"):
            with self.assertRaises(ValueError):
                t2c_egress_bridge.extract_client_hello_handshake(bad)
        with self.assertRaises(ValueError):
            t2c_egress_bridge._parse_json_line(b"[]\n")

        # load_verified_launch_spec edge cases
        with tempfile.TemporaryDirectory(prefix="oc-t2c-") as td:
            base = Path(td)
            base.chmod(0o700)
            with self.assertRaises(t2c_egress_bridge.EgressBridgeError):
                t2c_egress_bridge.load_verified_launch_spec(Path("relative.json"), "0" * 64, allowed_root=base)
            with self.assertRaises(t2c_egress_bridge.EgressBridgeError):
                t2c_egress_bridge.load_verified_launch_spec(
                    base / "missing" / t2c_egress_bridge.LAUNCH_SPEC_NAME, "0" * 64, allowed_root=base,
                )
            spec_dir = base / "ok"
            spec_dir.mkdir(mode=0o700)
            spec_p = spec_dir / t2c_egress_bridge.LAUNCH_SPEC_NAME
            digest = t2c_egress_bridge._write_private_spec(spec_p, {"bwrap_argv": ["/usr/bin/bwrap"], "control_sock": "/x", "control_nonce": "0" * 64})
            self.assertEqual(t2c_egress_bridge.load_verified_launch_spec(spec_p, digest, allowed_root=base)["control_sock"], "/x")
            with self.assertRaises(t2c_egress_bridge.EgressBridgeError):
                t2c_egress_bridge.load_verified_launch_spec(spec_p, "f" * 64, allowed_root=base)
            spec_p.chmod(0o644)
            with self.assertRaises(t2c_egress_bridge.EgressBridgeError):
                t2c_egress_bridge.load_verified_launch_spec(spec_p, digest, allowed_root=base)
            bad_j_dir = base / "bad-j"
            bad_j_dir.mkdir(mode=0o700)
            bad_j = bad_j_dir / t2c_egress_bridge.LAUNCH_SPEC_NAME
            bad_j.write_bytes(b"{bad")
            bad_j.chmod(0o600)
            with self.assertRaises(t2c_egress_bridge.EgressBridgeError):
                t2c_egress_bridge.load_verified_launch_spec(bad_j, hashlib.sha256(b"{bad").hexdigest(), allowed_root=base)
            bad_s_dir = base / "bad-s"
            bad_s_dir.mkdir(mode=0o700)
            bad_s = bad_s_dir / t2c_egress_bridge.LAUNCH_SPEC_NAME
            bad_s.write_bytes(b'{"a":1}')
            bad_s.chmod(0o600)
            with self.assertRaises(t2c_egress_bridge.EgressBridgeError):
                t2c_egress_bridge.load_verified_launch_spec(bad_s, hashlib.sha256(b'{"a":1}').hexdigest(), allowed_root=base)
            big_s_dir = base / "big-s"
            big_s_dir.mkdir(mode=0o700)
            big_s = big_s_dir / t2c_egress_bridge.LAUNCH_SPEC_NAME
            big_s.write_bytes(b"a" * (t2c_egress_bridge.SPEC_MAX_BYTES + 1))
            big_s.chmod(0o600)
            with self.assertRaises(t2c_egress_bridge.EgressBridgeError):
                t2c_egress_bridge.load_verified_launch_spec(big_s, "0" * 64, allowed_root=base)
            # Trigger total > SPEC_MAX_BYTES during read loop via patched fstat
            small_s_dir = base / "small-s"
            small_s_dir.mkdir(mode=0o700)
            small_s = small_s_dir / t2c_egress_bridge.LAUNCH_SPEC_NAME
            small_s.write_bytes(b"a" * 100)
            small_s.chmod(0o600)
            with patch.object(t2c_egress_bridge, "SPEC_MAX_BYTES", 10), patch.object(
                os, "fstat", return_value=type("ST", (), {"st_mode": 0o100600, "st_uid": os.getuid(), "st_nlink": 1, "st_size": 5})()
            ):
                with self.assertRaises(t2c_egress_bridge.EgressBridgeError):
                    t2c_egress_bridge.load_verified_launch_spec(small_s, "0" * 64, allowed_root=base)

            # Control server + client full lifecycle: queued commands, turn_begin/end, egress_refused, revoke, EOF, bad auth, symlink
            sym_ctl = base / "sym.sock"
            sym_ctl.symlink_to(base / "nowhere")
            with self.assertRaises(t2c_egress_bridge.EgressBridgeError):
                t2c_egress_bridge.BrokerControlServer(sym_ctl, secrets.token_hex(32)).start()

            nonce = secrets.token_hex(32)
            ctl_p = base / "ctl.sock"
            srv = t2c_egress_bridge.BrokerControlServer(ctl_p, nonce)
            srv.notify_turn_state(True)  # queued before client connects!
            srv.start()
            turns: list[bool] = []
            revoked = threading.Event()
            cli = t2c_egress_bridge.StarterControlClient(
                ctl_p, nonce, on_turn_state=turns.append, on_revoke=revoked.set,
            )
            cli.connect()
            srv.notify_turn_state(False)
            cli.report_egress_refusal("claude.ai", "sni_mismatch")
            deadline = time.monotonic() + 2.0
            while (len(turns) < 2 or srv.consume_egress_refusal() is None) and time.monotonic() < deadline:
                time.sleep(0.01)
            self.assertEqual(turns, [True, False])
            srv.send_revoke()
            self.assertTrue(revoked.wait(timeout=2.0))
            cli.close()
            srv.close()

            # Broker closing control.sock (EOF) triggers immediate starter on_revoke!
            ctl_eof = base / "ctl-eof.sock"
            srv2 = t2c_egress_bridge.BrokerControlServer(ctl_eof, nonce)
            srv2.start()
            rev_eof = threading.Event()
            cli2 = t2c_egress_bridge.StarterControlClient(ctl_eof, nonce, on_turn_state=lambda _b: None, on_revoke=rev_eof.set)
            cli2.connect()
            srv2.close()
            self.assertTrue(rev_eof.wait(timeout=2.0))
            cli2.close()

            # Peer UID mismatch + bad nonce auth rejection
            s_u1, s_u2 = socket.socketpair()
            try:
                with self.assertRaises(PermissionError):
                    t2c_egress_bridge._verify_peer_uid(s_u1, os.getuid() + 99999)
            finally:
                s_u1.close(); s_u2.close()
            ctl_bad = base / "ctl-bad.sock"
            srv3 = t2c_egress_bridge.BrokerControlServer(ctl_bad, nonce)
            srv3.start()
            cli_bad = t2c_egress_bridge.StarterControlClient(ctl_bad, secrets.token_hex(32), on_turn_state=lambda _b: None, on_revoke=lambda: None)
            with self.assertRaises((OSError, t2c_egress_bridge.EgressBridgeError, ValueError)):
                cli_bad.connect()
            srv3.close()

            # _read_bwrap_info_fd error branches + _inject_bwrap_control_fds + _split_systemd_and_bwrap
            with self.assertRaises(t2c_egress_bridge.EgressBridgeError):
                t2c_egress_bridge._inject_bwrap_control_fds(["/bin/false"], info_w=3, block_r=4)
            with self.assertRaises(t2c_egress_bridge.EgressBridgeError):
                t2c_egress_bridge._split_systemd_and_bwrap(["/usr/bin/systemd-run"])
            r_to, w_to = os.pipe()
            try:
                with self.assertRaises(t2c_egress_bridge.EgressBridgeError):
                    t2c_egress_bridge._read_bwrap_info_fd(r_to, timeout_s=0.02)
            finally:
                os.close(r_to); os.close(w_to)
            for payload in (b"{bad", b'{"child-pid": 1}', b"x" * (t2c_egress_bridge.INFO_FD_MAX_BYTES + 10)):
                ri, wi = os.pipe()
                os.write(wi, payload)
                os.close(wi)
                try:
                    with self.assertRaises(t2c_egress_bridge.EgressBridgeError):
                        t2c_egress_bridge._read_bwrap_info_fd(ri, timeout_s=1.0)
                finally:
                    os.close(ri)

            # _drain_nonblocking_send/recv + _should_idle_close + bridge DNS/host_view/send/accept error paths
            class _BlkSock:
                def send(self, _b): raise BlockingIOError
                def recv(self, _n): raise BlockingIOError
            class _ErrSock:
                def send(self, _b): raise OSError
                def recv(self, _n): raise OSError
            self.assertEqual(t2c_egress_bridge._drain_nonblocking_send(_BlkSock(), bytearray(b"a")), (True, 0))
            self.assertEqual(t2c_egress_bridge._drain_nonblocking_send(_ErrSock(), bytearray(b"a")), (False, 0))
            self.assertEqual(t2c_egress_bridge._drain_nonblocking_recv(_BlkSock(), bytearray()), (True, 0))
            self.assertEqual(t2c_egress_bridge._drain_nonblocking_recv(_ErrSock(), bytearray()), (False, 0))

            b_err = t2c_egress_bridge.ClaudeEgressBridge(
                host_view=_FakeHostView(fail_snapshot=True),
                dns_resolver=lambda _h, _p: (_ for _ in ()).throw(OSError("dns")),
            )
            self.assertEqual(b_err._resolve_and_filter_ips("api.anthropic.com"), ([], "dns_resolve_failed"))
            b_err._dns_resolver = lambda _h, _p: [ipaddress.ip_address("160.79.104.10")]
            self.assertEqual(b_err._resolve_and_filter_ips("api.anthropic.com"), ([], "host_view_unavailable"))
            # _should_idle_close silence branch + end_turn zero floor
            b_err.end_turn()
            st = t2c_egress_bridge._SpliceState(to_upstream=bytearray(), to_client=bytearray(), started_at=0.0, last_activity_at=0.0)
            self.assertFalse(b_err._should_idle_close(st, now=1.0))
            self.assertTrue(b_err._should_idle_close(st, now=t2c_egress_bridge.DEFAULT_IDLE_AGE_LIMIT_S + 1.0))
            b_err._idle_age_limit_s = 1e9
            self.assertTrue(b_err._should_idle_close(st, now=t2c_egress_bridge.DEFAULT_IDLE_SILENCE_TIMEOUT_S + 1.0))
            # Stopped bridge exits handle_connection immediately
            b_err.revoke_all()
            cs, ss = socket.socketpair()
            b_err.handle_connection(ss, "api.anthropic.com")
            cs.close()
            b_err.close()

            # _stage_public_ca_mounts fails closed when no system CA exists under trusted dirs
            with self.assertRaises(t2c_launch.T2cRefusal) as ctx_no_ca:
                t2c_namespace._stage_public_ca_mounts(
                    (Path("/etc/ssl/certs/nonexistent-ca-bundle-xyz.crt"),),
                    run_host_root=base / "no-run-host",
                )
            self.assertEqual(ctx_no_ca.exception.code, "missing_public_ca_bundle")

            # t2c_holder unknown service DNS error + egress refusal error + on_turn_state callback
            t_events: list[bool] = []
            cfg_h = t2c_holder.HolderConfig(
                holder_session_id="11111111-1111-4111-8111-111111111111",
                session_alias="22222222-2222-4222-8222-222222222222",
                initial_opaque_model="oc-claude-0000000000000001",
                initial_real_model="claude-sonnet-4-6",
                allowed_opaque_models={"oc-claude-0000000000000001": "claude-sonnet-4-6"},
                projected_models=(), pinned_claude_version="2.1.257", derived_cwd="/sandbox",
                tools_enabled=False, exit_after_normal_result=False,
            )
            h_dns = t2c_holder.ClaudeT2cHolder(
                cfg_h, on_turn_state=t_events.append, consume_egress_refusal=lambda: None,
            )
            h_dns._stderr.append(b"Error: getaddrinfo ENOTFOUND unknown.invalid\n")
            io_d = t2c_holder._LoopIO(-1, -1, -1, -1, -1, 0.0, 0.0)
            h_dns._mark_child_exited(io_d, 1.0)
            self.assertIn(t2c_holder.UNKNOWN_SERVICE_ERROR_MESSAGE.encode("ascii"), bytes(io_d.to_sandbox))
            self.assertEqual(
                t2c_holder.classify_claude_error_message({"result": "getaddrinfo EAI_AGAIN foo"}),
                t2c_holder._ERR_MSG_OTHER,
            )
            h_ref = t2c_holder.ClaudeT2cHolder(
                cfg_h, consume_egress_refusal=lambda: ("claude.ai", "sni_mismatch"),
            )
            io_r = t2c_holder._LoopIO(-1, -1, -1, -1, -1, 0.0, 0.0)
            h_ref._mark_child_exited(io_r, 1.0)
            self.assertIn(b"claude_egress_refused", bytes(io_r.to_sandbox))
            self.assertIn(b"claude.ai", bytes(io_r.to_sandbox))

            # main() CLI usage & error exit codes
            err_io = io.StringIO()
            with patch.object(sys, "stderr", err_io):
                self.assertEqual(t2c_egress_bridge.main([]), 2)
                self.assertEqual(t2c_egress_bridge.main([str(base / "nope"), "0" * 64]), 126)

    def test_real_systemd_run_user_bridged_unit_smoke_and_stop(self) -> None:
        """Real-host systemd-run --user + bwrap + NS_GET_USERNS starter proof + clean kill_fn stop."""
        xdg = os.environ.get("XDG_RUNTIME_DIR", "")
        if not Path("/usr/bin/systemd-run").exists() or not Path("/usr/bin/bwrap").exists() or not (xdg and (Path(xdg) / "bus").exists()):
            self.skipTest("systemd-run --user bus or bwrap unavailable")
        with tempfile.TemporaryDirectory(prefix="oc-t2c-", dir=t2c_egress_bridge.DEFAULT_LAUNCH_SPEC_ROOT) as td:
            base = Path(td)
            base.chmod(0o700)
            install_root = base / "bin"
            install_root.mkdir(mode=0o700)
            claude_bin = install_root / "claude"
            claude_bin.write_text(
                "#!/usr/bin/python3\n"
                "import os, signal, sys, time\n"
                "signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))\n"
                "cfg = os.environ['CLAUDE_CONFIG_DIR']\n"
                "os.mkdir(os.path.join(cfg, 'backups'))\n"
                "open(os.path.join(cfg, 'backups', '.claude.json.backup.1'), 'w').write('{}')\n"
                "open(os.path.join(cfg, '.claude.json'), 'w').write('{}')\n"
                "open(os.path.join(cfg, '.oauth_refresh.lock'), 'w').write('1')\n"
                "sys.stdout.write('READY\\n')\n"
                "sys.stdout.flush()\n"
                "time.sleep(30)\n",
                encoding="utf-8",
            )
            claude_bin.chmod(0o500)
            install_root.chmod(0o500)
            tree_sha = t2c_pin.compute_tree_digest(install_root)
            cfg_dir = base / "cfg"
            cfg_dir.mkdir(mode=0o700)
            ns_root = base / "ns"
            ns_env = t2c_launch.build_holder_env(
                pinned_bin_dir=t2c_namespace._BIN_MOUNT,
                claude_config_dir=t2c_namespace._CFG_MOUNT,
                home_dir=f"{t2c_namespace._SCRATCH_MOUNT}/home",
                tmp_dir="/tmp",
                runtime_dir=f"{t2c_namespace._SCRATCH_MOUNT}/runtime",
                max_output_tokens=4096,
                model_max_output=4096,
            )
            launch_in = t2c_launch.LaunchInputs(
                opaque_model_id="oc-claude-0000000000000001",
                real_model_slug="claude-sonnet-4-6",
                effort=None,
                max_output_tokens=4096,
                session_alias=None,
                derived_cwd="/sandbox",
                include_partial_messages=False,
                no_session_persistence_requested=True,
                ignored_env_names=(),
            )
            valid_holder_argv = t2c_launch.build_holder_argv(
                launch_in,
                executable_path=f"{t2c_namespace._BIN_MOUNT}/claude",
                holder_session_id="11111111-1111-4111-8111-111111111111",
            )
            import pwd as _pwd
            proc, plan, ctl, kill_fn = t2c_egress_bridge.start_bridged_unit_process(
                ns_root=ns_root,
                pinned_tree_root=install_root,
                pinned_tree_sha256=tree_sha,
                entrypoint_relpath="claude",
                claude_config_dir=cfg_dir,
                derived_workspace_path="/sandbox",
                holder_argv=valid_holder_argv,
                holder_env=ns_env,
                passwd_home=_pwd.getpwuid(os.getuid()).pw_dir,
                runtime_max_sec=30,
                allow_closed_live_route_for_testing=True,
            )
            self.assertIn("--property=UMask=0077", plan.argv)
            try:
                assert proc.stdout is not None
                line = proc.stdout.readline()
                self.assertEqual(line.strip(), b"READY", f"stderr={proc.stderr.read() if proc.stderr else b''!r}")
                self.assertTrue(ctl._connected.wait(timeout=2.0))
                ctl.notify_turn_state(True)
                ctl.notify_turn_state(False)
            finally:
                try:
                    kill_fn()
                finally:
                    try:
                        proc.wait(timeout=5.0)
                    except subprocess.TimeoutExpired:
                        proc.kill()
                        proc.wait(timeout=2.0)
                    for s in (proc.stdin, proc.stdout, proc.stderr):
                        if s is not None:
                            s.close()
                    install_root.chmod(0o700)
                    claude_bin.chmod(0o700)
            import stat as _stat
            self.assertEqual(_stat.S_IMODE((cfg_dir / "backups").lstat().st_mode), 0o700)
            self.assertEqual(_stat.S_IMODE((cfg_dir / "backups" / ".claude.json.backup.1").lstat().st_mode), 0o600)
            self.assertEqual(_stat.S_IMODE((cfg_dir / ".claude.json").lstat().st_mode), 0o600)
            self.assertEqual(_stat.S_IMODE((cfg_dir / ".oauth_refresh.lock").lstat().st_mode), 0o600)
            real_scan = t2c_namespace.scan_post_run_state(
                workspace_dir=plan.workspace_dir, scratch_dir=plan.scratch_dir, config_dir=cfg_dir,
            )
            self.assertEqual(real_scan.anomalies, ())

    def test_egress_bridge_complete_branch_and_error_coverage(self) -> None:
        """Exhaustive error-path & edge-branch coverage for t2c_egress_bridge, holder on_turn_state, namespace CA, and broker close_control."""
        import runpy
        from types import SimpleNamespace
        from oc_claude import t2c_session_adapter

        with tempfile.TemporaryDirectory(prefix="oc-t2c-") as td:
            base = Path(td)
            base.chmod(0o700)

            # 1. Fixed systemd_user_bus_env under empty & hostile os.environ (ignores caller env)
            import pwd as _pwd
            import re as _re
            real_uid = os.getuid()
            real_pw_home = _pwd.getpwuid(real_uid).pw_dir
            self.assertEqual(t2c_namespace._USER_RUNTIME_BASE, Path("/run/user"))
            rt_base = base / "rt-user"
            rt_base.mkdir(mode=0o700)
            rt_uid_dir = rt_base / str(real_uid)
            rt_uid_dir.mkdir(mode=0o700)
            expected_bus = {
                "PATH": "/usr/bin:/bin",
                "HOME": real_pw_home,
                "LANG": "C.UTF-8",
                "XDG_RUNTIME_DIR": str(rt_uid_dir),
                "DBUS_SESSION_BUS_ADDRESS": f"unix:path={rt_uid_dir}/bus",
            }
            for env_in in (
                {},
                {
                    "HOME": "/tmp/evil-home",
                    "XDG_RUNTIME_DIR": "/tmp/evil-xdg",
                    "DBUS_SESSION_BUS_ADDRESS": "unix:path=/tmp/evil/bus",
                },
            ):
                with patch.dict(os.environ, env_in, clear=True):
                    self.assertEqual(t2c_egress_bridge.systemd_user_bus_env(runtime_base=rt_base), expected_bus)

            # Real oc-sandbox `env -i` line: start_bridged_unit_process and kill_fn both pass fixed bus env (hermetic rt_base)
            repo_root = Path(__file__).resolve().parent.parent
            launcher_text = (repo_root / "oc-sandbox").read_text(encoding="utf-8")
            self.assertIsNotNone(
                _re.search(r'exec /usr/bin/env -i HOME="\$HOME" TERM="\$\{TERM:-xterm-256color\}" PATH=/usr/bin:/bin', launcher_text)
            )
            env_i_bin = base / "envi-bin"
            env_i_bin.mkdir(mode=0o700)
            (env_i_bin / "claude").write_text("#!/bin/sh\nexit 0\n", encoding="ascii")
            (env_i_bin / "claude").chmod(0o500)
            env_i_cfg = base / "envi-cfg"
            env_i_cfg.mkdir(mode=0o700)
            env_i_res = subprocess.run(
                [
                    "/usr/bin/env", "-i",
                    f"HOME={real_pw_home}", "TERM=xterm-256color", "PATH=/usr/bin:/bin",
                    sys.executable, "-IB", "-c",
                    "\n".join((
                        "import json, pathlib, subprocess, sys",
                        "from unittest.mock import patch",
                        "sys.path.insert(0, sys.argv[1])",
                        "from oc_claude import t2c_egress_bridge, t2c_namespace, t2c_pin",
                        "assert t2c_namespace._USER_RUNTIME_BASE == pathlib.Path('/run/user')",
                        "inst = pathlib.Path(sys.argv[2]); cfg = pathlib.Path(sys.argv[3]); ns = pathlib.Path(sys.argv[4])",
                        "rt_base = pathlib.Path(sys.argv[6])",
                        "sha = t2c_pin.compute_tree_digest(inst)",
                        "seen = []",
                        "def _popen(argv, **kw):",
                        "    seen.append(('start', kw.get('env')))",
                        "    return object()",
                        "states = iter([b'active\\n', b'inactive\\n'])",
                        "def _run(argv, **kw):",
                        "    seen.append((argv[2], kw.get('env')))",
                        "    return subprocess.CompletedProcess(argv, 0, stdout=(next(states) if 'show' in argv else b''), stderr=b'')",
                        "with patch.object(t2c_namespace, '_USER_RUNTIME_BASE', rt_base), \\",
                        "     patch.object(t2c_namespace, '_verify_early_bwrap_binary', return_value=None), \\",
                        "     patch.object(t2c_egress_bridge, 'make_unit_stopper', side_effect=lambda u: t2c_namespace.make_unit_stopper(u, run_fn=_run)):",
                        "    _p, _pl, _ctl, kill_fn = t2c_egress_bridge.start_bridged_unit_process(",
                        "        ns_root=ns, pinned_tree_root=inst, pinned_tree_sha256=sha,",
                        "        entrypoint_relpath='claude', claude_config_dir=cfg,",
                        "        derived_workspace_path='/sandbox', holder_argv=('/run/oc-claude-bin/claude',),",
                        "        holder_env={'PATH': '/run/oc-claude-bin'}, passwd_home=sys.argv[5],",
                        "        popen_fn=_popen, allow_closed_live_route_for_testing=True,",
                        "    )",
                        "    kill_fn()",
                        "print(json.dumps(seen))",
                    )),
                    str(repo_root), str(env_i_bin), str(env_i_cfg), str(base / "envi-ns"), real_pw_home, str(rt_base),
                ],
                capture_output=True, text=True, timeout=10.0, check=True,
            )
            env_i_seen = json.loads(env_i_res.stdout)
            self.assertEqual([op for op, _ in env_i_seen], ["start", "stop", "show", "kill", "show"])
            for _op, env_arg in env_i_seen:
                self.assertEqual(env_arg, expected_bus)

            # 2. _stage_public_ca_mounts fails closed on non-root/untrusted path
            non_root_ca = base / "nonroot-ca.crt"
            non_root_ca.write_text("dummy", encoding="utf-8")
            with self.assertRaises(t2c_launch.T2cRefusal) as ctx_nr_ca:
                t2c_namespace._stage_public_ca_mounts((non_root_ca,), run_host_root=base / "no-run-host")
            self.assertEqual(ctx_nr_ca.exception.code, "untrusted_public_ca_bundle")

            # 3. t2c_holder._set_turn_claim_open triggers on_turn_state callback (line 486)
            t_events: list[bool] = []
            cfg_h = t2c_holder.HolderConfig(
                holder_session_id="11111111-1111-4111-8111-111111111111",
                session_alias="22222222-2222-4222-8222-222222222222",
                initial_opaque_model="oc-claude-0000000000000001",
                initial_real_model="claude-sonnet-4-6",
                allowed_opaque_models={"oc-claude-0000000000000001": "claude-sonnet-4-6"},
                projected_models=(), pinned_claude_version="2.1.257", derived_cwd="/sandbox",
                tools_enabled=False, exit_after_normal_result=False,
            )
            h_cb = t2c_holder.ClaudeT2cHolder(cfg_h, on_turn_state=t_events.append)
            h_cb._set_turn_claim_open(True)
            h_cb._set_turn_claim_open(True)  # idempotent
            h_cb._set_turn_claim_open(False)
            self.assertEqual(t_events, [True, False])

            # 4. Broker _run_holder_session calls spawned.close_control() (t2c_session_adapter lines 865-867)
            close_called: list[int] = []
            launch_br = t2c_launch.LaunchInputs(
                opaque_model_id="oc-claude-0000000000000001",
                real_model_slug="claude-sonnet-4-6",
                effort=None,
                max_output_tokens=4096,
                session_alias=None,
                derived_cwd="/sandbox",
                include_partial_messages=False,
                no_session_persistence_requested=True,
                ignored_env_names=(),
            )
            br_bin = base / "br-bin"
            br_bin.mkdir(mode=0o700)
            br_ep = br_bin / "claude"
            br_ep.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            br_ep.chmod(0o500)
            br_cfg = base / "br-cfg"
            br_cfg.mkdir(mode=0o700)

            class _FakeHolder:
                def __init__(self, *a, **kw):
                    self.active_real_model = "claude-sonnet-4-6"
                def run_subprocess_session(self, *a, **kw):
                    return t2c_holder.HolderOutcome(exit_reason="child_exited")

            from oc_claude.t2c_accounting import DurableRollingLedger
            from oc_providers.ordinary_holds import OrdinaryHoldStore

            work_root = base / "br-work"
            locks_dir = base / "br-locks"
            hold_root = base / "br-holds"
            for directory in (work_root, locks_dir, hold_root):
                directory.mkdir(mode=0o700)
            pin = t2c_pin.ClaudeBinaryPin(
                sdk_version=t2c_pin.PINNED_SDK_VERSION,
                claude_version=t2c_launch.CLAUDE_WIRE_COUNT_VERSION,
                tree_sha256=t2c_pin.compute_tree_digest(br_bin),
                entrypoint_relpath="claude",
            )

            def spawn_holder(**_kwargs):
                return t2c_session_adapter.SpawnedClaudeProcess(
                    proc=SimpleNamespace(poll=lambda: 0, stdin=None, stdout=None, stderr=None),
                    kill_fn=lambda: None,
                    close_control=lambda: close_called.append(1),
                )

            broker = t2c_session_adapter.ClaudeT2cBroker(
                snapshot=t2c_session_adapter.ClaudeProfileSnapshot(
                    label="personal", account_hold_key="a" * 64, install_root=br_bin, binary_pin=pin,
                    observed_claude_version=pin.claude_version, models=(launch_br.real_model_slug,), config_dir=br_cfg,
                ),
                socket_path=base / "br.sock", relay_proof=b"p" * 32, worker_token="fixture",
                allowed_opaque_models={launch_br.opaque_model_id: launch_br.real_model_slug}, projected_models=(),
                hold_store=OrdinaryHoldStore(hold_root, "claude"), rolling_ledger=DurableRollingLedger(base / "br-ledger"),
                request_budget=None, tools_enabled=False,
                options=t2c_session_adapter.ClaudeBrokerOptions(
                    work_root=work_root, locks_dir=locks_dir, host_home=base,
                    runner_factory=spawn_holder, close_join_timeout_s=0.5,
                ),
            )
            c_sock, s_sock = socket.socketpair()
            with (
                c_sock, s_sock,
                patch.object(broker, "_check_billing_attestation", return_value=(None, float("inf"))),
                patch.object(t2c_session_adapter, "ClaudeT2cHolder", _FakeHolder),
            ):
                s_sock.shutdown(socket.SHUT_WR)
                broker._run_holder_session(c_sock, br_ep, launch_br, launch_br.opaque_model_id, launch_br.real_model_slug)
            self.assertEqual(close_called, [1])

            # 5. ClaudeEgressBridge: owns_host_view close, on_egress_refusal=None, accept OSError/slot-exhausted,
            # upstream sendall OSError, select OSError, _step_splice_io send failure on both sides
            class _FakeHV:
                def __init__(self):
                    self.closed = False
                def close(self):
                    self.closed = True

            with patch.object(t2c_egress_bridge, "LinuxNetlinkHostView", _FakeHV):
                b_own = t2c_egress_bridge.ClaudeEgressBridge()
                b_own._record_refusal("api.anthropic.com", "none_cb")
                b_own.close()
                self.assertTrue(b_own._host_view.closed)

            # _accept_loop: slot exhausted + OSError exit
            b_acc = t2c_egress_bridge.ClaudeEgressBridge(host_view=_FakeHostView())
            for _ in range(t2c_egress_bridge.MAX_CONCURRENT_CONNS):
                b_acc._slots.acquire(blocking=False)
            c_drop, s_drop = socket.socketpair()

            class _FakeListener:
                def __init__(self):
                    self.calls = 0
                def accept(self):
                    self.calls += 1
                    if self.calls == 1:
                        return s_drop, None
                    raise OSError("closed")

            b_acc._accept_loop("api.anthropic.com", _FakeListener())
            c_drop.close()
            for _ in range(t2c_egress_bridge.MAX_CONCURRENT_CONNS):
                b_acc._slots.release()
            b_acc.close()

            # upstream.sendall OSError -> upstream_send_failed
            refs: list[tuple[str, str]] = []
            def _broken_dial(_ip, _port, _to):
                s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                s.close()
                return s
            b_send = t2c_egress_bridge.ClaudeEgressBridge(
                host_view=_FakeHostView(),
                dns_resolver=lambda h, p: [ipaddress.ip_address("93.184.216.34")],
                dial_fn=_broken_dial,
                on_egress_refusal=lambda h, r: refs.append((h, r)),
            )
            c_ch, s_ch = socket.socketpair()
            c_ch.sendall(_wrap_tls_records(_make_client_hello_handshake("api.anthropic.com")))
            b_send.handle_connection(s_ch, "api.anthropic.com")
            c_ch.close()
            b_send.close()
            self.assertEqual(refs, [("api.anthropic.com", "upstream_send_failed")])

            # _splice_bidirectional select raising OSError & _step_splice_io send errors
            b_sp = t2c_egress_bridge.ClaudeEgressBridge(host_view=_FakeHostView())
            ca, cb = socket.socketpair()
            ua, ub = socket.socketpair()
            with patch.object(t2c_egress_bridge.select, "select", side_effect=OSError("bad fd")):
                b_sp._splice_bidirectional(ca, ua, initial_bytes=1)
            ca.close(); cb.close(); ua.close(); ub.close()
            dead_u = socket.socket(socket.AF_INET, socket.SOCK_STREAM); dead_u.close()
            dead_c = socket.socket(socket.AF_INET, socket.SOCK_STREAM); dead_c.close()
            st_u = t2c_egress_bridge._SpliceState(to_upstream=bytearray(b"x"), to_client=bytearray())
            b_sp._step_splice_io(dead_c, dead_u, st_u, [], [dead_u])
            self.assertFalse(st_u.u_open)
            st_c = t2c_egress_bridge._SpliceState(to_upstream=bytearray(), to_client=bytearray(b"y"))
            b_sp._step_splice_io(dead_c, dead_u, st_c, [], [dead_c])
            self.assertFalse(st_c.c_open)
            b_sp.close()

            # 6. BrokerControlServer error branches: close before start, accept OSError, EOF before auth,
            # invalid JSON on auth, unknown event type, bad frame in _read_events
            nonce = secrets.token_hex(32)
            srv_unstarted = t2c_egress_bridge.BrokerControlServer(base / "never.sock", nonce)
            srv_unstarted.close()

            # accept OSError
            srv_ae = t2c_egress_bridge.BrokerControlServer(base / "ae.sock", nonce)
            class _ErrSrv:
                def accept(self):
                    raise OSError("boom")
            srv_ae._serve_single(_ErrSrv())

            # EOF before auth
            sp_eof = base / "eof.sock"
            srv_eof = t2c_egress_bridge.BrokerControlServer(sp_eof, nonce)
            srv_eof.start()
            s_tmp = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            s_tmp.connect(str(sp_eof))
            s_tmp.close()
            srv_eof._thread.join(timeout=2.0)
            srv_eof.close()

            # Invalid JSON on auth
            sp_badj = base / "badj.sock"
            srv_badj = t2c_egress_bridge.BrokerControlServer(sp_badj, nonce)
            srv_badj.start()
            s_tmp = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            s_tmp.connect(str(sp_badj))
            s_tmp.sendall(b"not-json\n")
            s_tmp.close()
            srv_badj._thread.join(timeout=2.0)
            srv_badj.close()

            # _read_events: unknown event type + OSError/ValueError + stop exit
            sp_ev = base / "ev.sock"
            srv_ev = t2c_egress_bridge.BrokerControlServer(sp_ev, nonce)
            c_ev, s_ev = socket.socketpair()
            c_ev.sendall(b'{"type":"unknown_evt"}\n')
            c_ev.sendall(b"x" * 100_000)  # triggers ValueError in read_control_line (line too long)
            c_ev.close()
            srv_ev._read_events(s_ev, bytearray())
            s_ev.close()
            srv_ev._stop.set()
            c_ev2, s_ev2 = socket.socketpair()
            srv_ev._read_events(s_ev2, bytearray())
            c_ev2.close(); s_ev2.close()

            # 7. StarterControlClient error branches: close before connect, report_egress_refusal when closed,
            # wrong auth_ok nonce, _read_loop unknown frame + bad JSON + OSError + stop exit
            rev_hits: list[int] = []
            cli_u = t2c_egress_bridge.StarterControlClient(
                base / "none.sock", nonce, on_turn_state=lambda _: None, on_revoke=lambda: rev_hits.append(1),
            )
            cli_u.report_egress_refusal("api.anthropic.com", "closed")
            cli_u.close()

            sp_badn = base / "badn.sock"
            srv_raw = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            srv_raw.bind(str(sp_badn))
            srv_raw.listen(1)
            def _wrong_nonce_srv():
                conn, _ = srv_raw.accept()
                with conn:
                    conn.recv(4096)
                    conn.sendall(b'{"type":"auth_ok","nonce":"' + b"0" * 64 + b'"}\n')
            t_wn = threading.Thread(target=_wrong_nonce_srv, daemon=True)
            t_wn.start()
            cli_bn = t2c_egress_bridge.StarterControlClient(
                sp_badn, nonce, on_turn_state=lambda _: None, on_revoke=lambda: None,
            )
            with self.assertRaisesRegex(t2c_egress_bridge.EgressBridgeError, "control_auth_failed"):
                cli_bn.connect()
            t_wn.join(timeout=2.0)
            srv_raw.close()

            # _read_loop: unknown type + invalid JSON triggers revoke; read_control_line OSError triggers revoke; stop exits cleanly
            for payload in (b'{"type":"noop"}\nnot-json\n', None):
                rev_hits.clear()
                cli_rl = t2c_egress_bridge.StarterControlClient(
                    base / "none.sock", nonce, on_turn_state=lambda _: None, on_revoke=lambda: rev_hits.append(1),
                )
                c1, c2 = socket.socketpair()
                if payload is not None:
                    c1.sendall(payload)
                    c1.close()
                    cli_rl._read_loop(c2, bytearray())
                    c2.close()
                else:
                    c2.close()
                    cli_rl._read_loop(c2, bytearray())
                    c1.close()
                self.assertEqual(rev_hits, [1])
            cli_st = t2c_egress_bridge.StarterControlClient(
                base / "none.sock", nonce, on_turn_state=lambda _: None, on_revoke=lambda: rev_hits.append(9),
            )
            cli_st._stop.set()
            c1, c2 = socket.socketpair()
            cli_st._read_loop(c2, bytearray())
            c1.close(); c2.close()
            # _read_loop OSError when _stop is set mid-read does NOT call on_revoke
            rev_hits.clear()
            cli_st2 = t2c_egress_bridge.StarterControlClient(
                base / "none.sock", nonce, on_turn_state=lambda _: None, on_revoke=lambda: rev_hits.append(9),
            )
            def _stop_and_err(*_a, **_kw):
                cli_st2._stop.set()
                raise OSError("closed during read")
            with patch.object(t2c_egress_bridge, "read_control_line", side_effect=_stop_and_err):
                c1, c2 = socket.socketpair()
                cli_st2._read_loop(c2, bytearray())
                c1.close(); c2.close()
            self.assertEqual(rev_hits, [])

            # 8. _read_bwrap_info_fd zero timeout (line 716)
            r0, w0 = os.pipe()
            try:
                with self.assertRaisesRegex(t2c_egress_bridge.EgressBridgeError, "bwrap_info_fd_timeout"):
                    t2c_egress_bridge._read_bwrap_info_fd(r0, timeout_s=0.0)
            finally:
                os.close(r0); os.close(w0)

            # 9. _bind_listeners_in_child_netns Popen error & recv error; _wait_helper_proc_bounded timeout/nonzero;
            # _recv_helper_listener_fds OSError, non-SCM_RIGHTS ancdata, and partial FDs closed
            r_net, w_net = os.pipe()
            try:
                with patch.object(t2c_egress_bridge.subprocess, "Popen", side_effect=OSError("no exec")):
                    with self.assertRaises(OSError):
                        t2c_egress_bridge._bind_listeners_in_child_netns(r_net)
                fake_hp = SimpleNamespace(kill=lambda: None, wait=lambda timeout=None: 0)
                with (
                    patch.object(t2c_egress_bridge.subprocess, "Popen", return_value=fake_hp),
                    patch.object(t2c_egress_bridge, "_recv_helper_listener_fds", side_effect=t2c_egress_bridge.EgressBridgeError("fail")),
                ):
                    with self.assertRaisesRegex(t2c_egress_bridge.EgressBridgeError, "fail"):
                        t2c_egress_bridge._bind_listeners_in_child_netns(r_net)
            finally:
                os.close(r_net); os.close(w_net)

            class _SlowProc:
                def __init__(self):
                    self.killed = False
                def wait(self, timeout=None):
                    if not self.killed:
                        raise subprocess.TimeoutExpired("h", timeout or 1)
                    return -9
                def kill(self):
                    self.killed = True
            with self.assertRaisesRegex(t2c_egress_bridge.EgressBridgeError, "netns_helper_timeout"):
                t2c_egress_bridge._wait_helper_proc_bounded(_SlowProc(), timeout_s=0.01)
            with self.assertRaisesRegex(t2c_egress_bridge.EgressBridgeError, "netns_helper_nonzero_exit"):
                t2c_egress_bridge._wait_helper_proc_bounded(SimpleNamespace(wait=lambda timeout=None: 3), timeout_s=1.0)

            class _FakeSockErr:
                def settimeout(self, _t):
                    pass
                def recvmsg(self, *a):
                    raise OSError("recv boom")
            with self.assertRaisesRegex(t2c_egress_bridge.EgressBridgeError, "netns_helper_recv_failed"):
                t2c_egress_bridge._recv_helper_listener_fds(_FakeSockErr(), expected_count=2, timeout_s=1.0)

            pr_fd, pw_fd = os.pipe()
            os.close(pw_fd)
            import array as _arr
            class _FakeSockPartial:
                def settimeout(self, _t):
                    pass
                def recvmsg(self, *a):
                    return b"NO", [(socket.SOL_SOCKET, 999999, b""), (socket.SOL_SOCKET, socket.SCM_RIGHTS, _arr.array("i", [pr_fd]).tobytes())], 0, None
            with self.assertRaisesRegex(t2c_egress_bridge.EgressBridgeError, "netns_helper_bind_failed"):
                t2c_egress_bridge._recv_helper_listener_fds(_FakeSockPartial(), expected_count=2, timeout_s=1.0)

            # 10. _open_verified_child_netns all 5 error paths
            live_p = SimpleNamespace(poll=lambda: None)
            exited_p = SimpleNamespace(poll=lambda: 1)
            with self.assertRaisesRegex(t2c_egress_bridge.EgressBridgeError, "bwrap_child_proc_missing"):
                t2c_egress_bridge._open_verified_child_netns(999999999, live_p)
            with patch.object(t2c_egress_bridge.os, "stat", return_value=SimpleNamespace(st_uid=os.getuid() + 1)):
                with self.assertRaisesRegex(t2c_egress_bridge.EgressBridgeError, "bwrap_child_uid_mismatch"):
                    t2c_egress_bridge._open_verified_child_netns(os.getpid(), live_p)
            with patch.object(t2c_egress_bridge.os, "open", side_effect=OSError("eperm")):
                with self.assertRaisesRegex(t2c_egress_bridge.EgressBridgeError, "bwrap_netns_open_failed"):
                    t2c_egress_bridge._open_verified_child_netns(os.getpid(), live_p)
            with self.assertRaisesRegex(t2c_egress_bridge.EgressBridgeError, "bwrap_netns_not_isolated"):
                t2c_egress_bridge._open_verified_child_netns(os.getpid(), live_p)
            real_stat = os.stat
            def _diff_ino_stat(path, *a, **kw):
                st = real_stat(path, *a, **kw)
                if path == "/proc/self/ns/net":
                    return SimpleNamespace(st_ino=st.st_ino + 1)
                return st
            with patch.object(t2c_egress_bridge.os, "stat", side_effect=_diff_ino_stat):
                with self.assertRaisesRegex(t2c_egress_bridge.EgressBridgeError, "bwrap_exited_before_bind"):
                    t2c_egress_bridge._open_verified_child_netns(os.getpid(), exited_p)

            # 11. run_starter_session: Popen failure, bwrap_exited_after_bind, control.connect failure (cleans up listeners),
            # and _on_revoke triggered via control.sock (using a real prepare_t2c_namespace bwrap_argv!)
            st_ns = base / "st-ns"
            st_cfg = base / "st-cfg"
            st_tree = base / "st-tree"
            st_ns.mkdir(mode=0o700)
            st_cfg.mkdir(mode=0o700)
            st_tree.mkdir(mode=0o755)
            st_exe = st_tree / "claude"
            st_exe.write_text("#!/bin/sh\necho ok\n", encoding="ascii")
            st_exe.chmod(0o755)
            with patch.object(t2c_namespace, "_verify_early_bwrap_binary", return_value=None):
                st_plan = t2c_namespace.prepare_t2c_namespace(
                    st_ns,
                    pinned_tree_root=st_tree,
                    pinned_tree_sha256=t2c_pin.compute_tree_digest(st_tree),
                    entrypoint_relpath="claude",
                    claude_config_dir=st_cfg,
                    derived_workspace_path="/sandbox",
                    holder_argv=("/run/oc-claude-bin/claude",),
                    holder_env={"PATH": "/run/oc-claude-bin:/usr/bin:/bin"},
                    passwd_home="/home/synthetic-holder",
                    egress_bridge_required=True,
                )
            _, valid_st_bwrap = t2c_egress_bridge._split_systemd_and_bwrap(st_plan.argv)
            with (
                patch.object(t2c_egress_bridge, "verify_trusted_bwrap_binary", return_value=None),
                patch.object(t2c_egress_bridge.subprocess, "Popen", side_effect=OSError("no bwrap")),
            ):
                with self.assertRaises(OSError):
                    t2c_egress_bridge.run_starter_session(
                        bwrap_argv=valid_st_bwrap,
                        control_sock=base / "c.sock",
                        control_nonce=nonce,
                    )
            with (
                patch.object(t2c_egress_bridge, "verify_trusted_bwrap_binary", return_value=None),
                patch.object(t2c_egress_bridge.subprocess, "Popen", return_value=SimpleNamespace(poll=lambda: 1, kill=lambda: None, wait=lambda timeout=None: 1)),
                patch.object(t2c_egress_bridge, "_read_bwrap_info_fd", side_effect=t2c_egress_bridge.EgressBridgeError("bwrap_info_fd_timeout")),
            ):
                with self.assertRaisesRegex(t2c_egress_bridge.EgressBridgeError, "bwrap_info_fd_timeout"):
                    t2c_egress_bridge.run_starter_session(
                        bwrap_argv=valid_st_bwrap,
                        control_sock=base / "c.sock",
                        control_nonce=nonce,
                    )
            fake_bw_dead = SimpleNamespace(poll=lambda: 1, kill=lambda: None, wait=lambda timeout=None: 1)
            nr, nw = os.pipe()
            os.close(nw)
            with (
                patch.object(t2c_egress_bridge, "verify_trusted_bwrap_binary", return_value=None),
                patch.object(t2c_egress_bridge.subprocess, "Popen", return_value=fake_bw_dead),
                patch.object(t2c_egress_bridge, "_read_bwrap_info_fd", return_value=123),
                patch.object(t2c_egress_bridge, "_open_verified_child_netns", return_value=nr),
            ):
                with self.assertRaisesRegex(t2c_egress_bridge.EgressBridgeError, "bwrap_exited_after_bind"):
                    t2c_egress_bridge.run_starter_session(
                        bwrap_argv=valid_st_bwrap,
                        control_sock=base / "c.sock",
                        control_nonce=nonce,
                        bind_fn=lambda _fd: [],
                    )
            ls_a, ls_b = socket.socketpair()
            nr2, nw2 = os.pipe()
            os.close(nw2)
            fake_bw_alive = SimpleNamespace(poll=lambda: None, kill=lambda: None, wait=lambda timeout=None: 0)
            with (
                patch.object(t2c_egress_bridge, "verify_trusted_bwrap_binary", return_value=None),
                patch.object(t2c_egress_bridge.subprocess, "Popen", return_value=fake_bw_alive),
                patch.object(t2c_egress_bridge, "_read_bwrap_info_fd", return_value=123),
                patch.object(t2c_egress_bridge, "_open_verified_child_netns", return_value=nr2),
            ):
                with self.assertRaises(OSError):
                    t2c_egress_bridge.run_starter_session(
                        bwrap_argv=valid_st_bwrap,
                        control_sock=base / "missing-ctl.sock",
                        control_nonce=nonce,
                        bind_fn=lambda _fd: [("api.anthropic.com", ls_a)],
                    )
            ls_b.close()

            # _on_revoke inside run_starter_session
            sp_rev = base / "rev.sock"
            srv_rev = t2c_egress_bridge.BrokerControlServer(sp_rev, nonce)
            srv_rev.start()
            rev_killed = threading.Event()
            class _RevBwrap:
                def poll(self):
                    return None
                def kill(self):
                    rev_killed.set()
                def wait(self, timeout=None):
                    rev_killed.wait(timeout=2.0)
                    return -9
            nr3, nw3 = os.pipe()
            os.close(nw3)
            def _send_rev_soon():
                srv_rev._connected.wait(timeout=2.0)
                srv_rev.send_revoke()
            held_fds: list[int] = []
            def _rev_popen(argv, **kw):
                for fd in kw.get("pass_fds", ()):
                    held_fds.append(os.dup(fd))
                return _RevBwrap()
            t_sr = threading.Thread(target=_send_rev_soon, daemon=True)
            t_sr.start()
            try:
                with (
                    patch.object(t2c_egress_bridge, "verify_trusted_bwrap_binary", return_value=None),
                    patch.object(t2c_egress_bridge.subprocess, "Popen", side_effect=_rev_popen),
                    patch.object(t2c_egress_bridge, "_read_bwrap_info_fd", return_value=123),
                    patch.object(t2c_egress_bridge, "_open_verified_child_netns", return_value=nr3),
                ):
                    rc_rev = t2c_egress_bridge.run_starter_session(
                        bwrap_argv=valid_st_bwrap,
                        control_sock=sp_rev,
                        control_nonce=nonce,
                        bridge_factory=lambda **kw: t2c_egress_bridge.ClaudeEgressBridge(host_view=_FakeHostView(), **kw),
                        bind_fn=lambda _fd: [],
                    )
            finally:
                for fd in held_fds:
                    os.close(fd)
                t_sr.join(timeout=2.0)
                srv_rev.close()
            self.assertEqual(rc_rev, -9)
            self.assertTrue(rev_killed.is_set())

            # _on_snapshot_egress (both False and True) inside run_starter_session
            sp_sn = base / "snap.sock"
            srv_sn = t2c_egress_bridge.BrokerControlServer(sp_sn, nonce)
            srv_sn.start()
            sn_killed = threading.Event()
            sn_results: list[object] = []

            class _SnapBwrap:
                def poll(self):
                    return None
                def kill(self):
                    sn_killed.set()
                def wait(self, timeout=None):
                    sn_killed.wait(timeout=2.0)
                    return -9

            nr_sn, nw_sn = os.pipe()
            os.close(nw_sn)
            sn_fds: list[int] = []

            def _sn_popen(argv, **kw):
                for fd in kw.get("pass_fds", ()):
                    sn_fds.append(os.dup(fd))
                return _SnapBwrap()

            def _query_sn_soon():
                srv_sn._connected.wait(timeout=2.0)
                sn_results.append(srv_sn.query_egress_snapshot(False, timeout_s=1.0))
                sn_results.append(srv_sn.begin_tool_wait_dispatch())
                sn_results.append(srv_sn.query_dispatch_egress(begin=True))
                sn_results.append(srv_sn.query_dispatch_egress(begin=False))
                sn_results.append(srv_sn.revoke_for_holder())
                sn_results.append(srv_sn.revoke_for_holder())

            t_sn = threading.Thread(target=_query_sn_soon, daemon=True)
            t_sn.start()
            try:
                with (
                    patch.object(t2c_egress_bridge, "verify_trusted_bwrap_binary", return_value=None),
                    patch.object(t2c_egress_bridge.subprocess, "Popen", side_effect=_sn_popen),
                    patch.object(t2c_egress_bridge, "_read_bwrap_info_fd", return_value=123),
                    patch.object(t2c_egress_bridge, "_open_verified_child_netns", return_value=nr_sn),
                ):
                    rc_sn = t2c_egress_bridge.run_starter_session(
                        bwrap_argv=valid_st_bwrap,
                        control_sock=sp_sn,
                        control_nonce=nonce,
                        bridge_factory=lambda **kw: t2c_egress_bridge.ClaudeEgressBridge(host_view=_FakeHostView(), **kw),
                        bind_fn=lambda _fd: [],
                    )
            finally:
                for fd in sn_fds:
                    os.close(fd)
                t_sn.join(timeout=2.0)
                srv_sn.close()
            self.assertEqual(rc_sn, -9)
            self.assertTrue(sn_killed.is_set())
            self.assertEqual(len(sn_results), 6)
            before, tool_mark, opening, progress, frozen, reaper_snapshot = sn_results
            self.assertIsNotNone(before)
            self.assertIsNotNone(tool_mark)
            self.assertIsNotNone(frozen)
            self.assertIs(reaper_snapshot, frozen)
            self.assertEqual(tool_mark.tool_wait_dispatch_seq, 1)
            self.assertEqual((opening.dispatch_fresh_bytes, opening.dispatch_reused_bytes), (0, 0))
            self.assertEqual((progress.dispatch_fresh_bytes, progress.dispatch_reused_bytes), (0, 0))
            self.assertEqual(frozen.tool_wait_dispatch_seq, tool_mark.tool_wait_dispatch_seq)
            self.assertTrue(before.matches_unchanged_idle(frozen))

            # 12. start_bridged_unit_process success + _kill() AND Popen failure closes control_srv
            install_r = base / "ib"
            install_r.mkdir(mode=0o700)
            (install_r / "claude").write_text("#!/bin/sh\n", encoding="utf-8")
            (install_r / "claude").chmod(0o500)
            install_r.chmod(0o500)
            cfg_r = base / "ic"
            cfg_r.mkdir(mode=0o700)
            valid_holder_argv_r = t2c_launch.build_holder_argv(
                launch_br,
                executable_path=f"{t2c_namespace._BIN_MOUNT}/claude",
                holder_session_id="11111111-1111-4111-8111-111111111111",
            )
            env_r = t2c_launch.build_holder_env(
                pinned_bin_dir=t2c_namespace._BIN_MOUNT, claude_config_dir=t2c_namespace._CFG_MOUNT,
                home_dir=f"{t2c_namespace._SCRATCH_MOUNT}/home", tmp_dir="/tmp", runtime_dir=f"{t2c_namespace._SCRATCH_MOUNT}/runtime",
                max_output_tokens=4096, model_max_output=4096,
            )
            stopped_units: list[str] = []
            with (
                patch.object(t2c_namespace, "_USER_RUNTIME_BASE", rt_base),
                patch.object(t2c_namespace, "_verify_early_bwrap_binary", return_value=None),
            ):
                with patch.object(t2c_egress_bridge, "make_unit_stopper", side_effect=lambda u: lambda: stopped_units.append(u)):
                    p_ok, pl_ok, ctl_ok, k_ok = t2c_egress_bridge.start_bridged_unit_process(
                        ns_root=base / "ins-ok",
                        pinned_tree_root=install_r,
                        pinned_tree_sha256=t2c_pin.compute_tree_digest(install_r),
                        entrypoint_relpath="claude",
                        claude_config_dir=cfg_r,
                        derived_workspace_path="/sandbox",
                        holder_argv=valid_holder_argv_r,
                        holder_env=env_r,
                        passwd_home="/home/tester",
                        popen_fn=lambda *a, **kw: SimpleNamespace(poll=lambda: 0),
                        allow_closed_live_route_for_testing=True,
                    )
                    k_ok()
                    self.assertEqual(stopped_units, [pl_ok.unit])
                with self.assertRaises(OSError):
                    t2c_egress_bridge.start_bridged_unit_process(
                        ns_root=base / "ins",
                        pinned_tree_root=install_r,
                        pinned_tree_sha256=t2c_pin.compute_tree_digest(install_r),
                        entrypoint_relpath="claude",
                        claude_config_dir=cfg_r,
                        derived_workspace_path="/sandbox",
                        holder_argv=valid_holder_argv_r,
                        holder_env=env_r,
                        passwd_home="/home/tester",
                        popen_fn=lambda *a, **kw: (_ for _ in ()).throw(OSError("spawn fail")),
                        allow_closed_live_route_for_testing=True,
                    )
            install_r.chmod(0o700)
            (install_r / "claude").chmod(0o700)

            # 13. main() success path + __main__ / __package__ == "" path via runpy
            spec_ok_dir = base / "ok-spec"
            spec_ok_dir.mkdir(mode=0o700)
            spec_ok = spec_ok_dir / t2c_egress_bridge.LAUNCH_SPEC_NAME
            sha_ok = t2c_egress_bridge._write_private_spec(
                spec_ok, {"bwrap_argv": list(valid_st_bwrap), "control_sock": str(base / "x"), "control_nonce": nonce},
            )
            with (
                patch.object(t2c_egress_bridge, "verify_trusted_bwrap_binary", return_value=None),
                patch.object(t2c_egress_bridge, "run_starter_session", return_value=0),
            ):
                self.assertEqual(t2c_egress_bridge.main([str(spec_ok), sha_ok], allowed_root=base), 0)
            with patch.object(sys, "argv", ["t2c_egress_bridge.py"]), patch.object(sys, "stderr", io.StringIO()):
                with self.assertRaises(SystemExit) as cm_ex:
                    runpy.run_path(str(Path(t2c_egress_bridge.__file__)), run_name="__main__")
                self.assertEqual(cm_ex.exception.code, 2)

            # 14. Queued turn_begin strictly precedes concurrent turn_end under _send_lock
            for i in range(25):
                sp_ord = base / f"ord-{i}.sock"
                srv_ord = t2c_egress_bridge.BrokerControlServer(sp_ord, nonce)
                srv_ord.start()
                srv_ord.notify_turn_state(True)
                ev_ord: list[bool] = []
                def _send_end(s=srv_ord):
                    s._connected.wait(timeout=2.0)
                    s.notify_turn_state(False)
                t_end = threading.Thread(target=_send_end, daemon=True)
                t_end.start()
                cli_ord = t2c_egress_bridge.StarterControlClient(
                    sp_ord, nonce, on_turn_state=ev_ord.append, on_revoke=lambda: None,
                )
                cli_ord.connect()
                t_end.join(timeout=2.0)
                dl_ord = time.monotonic() + 2.0
                while len(ev_ord) < 2 and time.monotonic() < dl_ord:
                    time.sleep(0.002)
                cli_ord.close()
                srv_ord.close()
                self.assertEqual(ev_ord, [True, False])

            # 15. _conn_threads prunes finished workers & close() joins active worker
            b_prune = t2c_egress_bridge.ClaudeEgressBridge(host_view=_FakeHostView())
            lst_p = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            lst_p.bind(("127.0.0.1", 0))
            lst_p.listen(4)
            port_p = lst_p.getsockname()[1]
            b_prune.start_listeners([("api.anthropic.com", lst_p)])
            try:
                for _ in range(3):
                    with socket.create_connection(("127.0.0.1", port_p), timeout=2.0) as sc:
                        sc.sendall(b"not-tls")
                dl_p = time.monotonic() + 2.0
                while len(b_prune._conn_threads) > 0 and time.monotonic() < dl_p:
                    time.sleep(0.01)
                self.assertEqual(len(b_prune._conn_threads), 0)
                # Slowloris client open during revoke_all()/close() -> interrupted in < 1s & joined cleanly
                slow_c = socket.create_connection(("127.0.0.1", port_p), timeout=2.0)
                try:
                    dl_w = time.monotonic() + 2.0
                    while len(b_prune._conn_threads) == 0 and time.monotonic() < dl_w:
                        time.sleep(0.005)
                    t0 = time.monotonic()
                    b_prune.close()
                    self.assertLess(time.monotonic() - t0, 1.0)
                finally:
                    slow_c.close()
            finally:
                b_prune.close()

            # 16. BrokerControlServer.start() never mutates umask & rejects untrusted/missing parent dir
            with self.assertRaisesRegex(t2c_egress_bridge.EgressBridgeError, "control_sock_parent_untrusted"):
                t2c_egress_bridge.BrokerControlServer(base / "no-parent" / "c.sock", nonce).start()
            bad_p = base / "bad-parent"
            bad_p.mkdir(mode=0o700)
            os.chmod(bad_p, 0o755)
            try:
                with self.assertRaisesRegex(t2c_egress_bridge.EgressBridgeError, "control_sock_parent_untrusted"):
                    t2c_egress_bridge.BrokerControlServer(bad_p / "c.sock", nonce).start()
            finally:
                os.chmod(bad_p, 0o700)
            ok_p = base / "ok-parent"
            ok_p.mkdir(mode=0o700)
            old_u = os.umask(0o022)
            try:
                srv_u = t2c_egress_bridge.BrokerControlServer(ok_p / "c.sock", nonce)
                srv_u.start()
                cur_u = os.umask(0o022)
                srv_u.close()
                self.assertEqual(cur_u, 0o022)
            finally:
                os.umask(old_u)

            # 17. Continuous non-turn traffic still hits idle byte cap mid-stream!
            b_cont = t2c_egress_bridge.ClaudeEgressBridge(
                host_view=_FakeHostView(), idle_byte_limit=200, idle_age_limit_s=60.0, idle_silence_timeout_s=60.0,
            )
            cc1, cc2 = socket.socketpair()
            uu1, uu2 = socket.socketpair()
            t_sp = threading.Thread(target=b_cont._splice_bidirectional, args=(cc2, uu1), kwargs={"initial_bytes": 0}, daemon=True)
            t_sp.start()
            cc1.sendall(b"A" * 500)
            t_sp.join(timeout=2.0)
            self.assertFalse(t_sp.is_alive())
            cc1.close(); cc2.close(); uu1.close(); uu2.close()
            b_cont.close()

            # 18. revoke_all() during DNS / before dial / right after connect dials/sends 0 upstream bytes!
            dials: list[int] = []
            def _revoking_dns(_h, _p):
                b_rdns.revoke_all()
                return [ipaddress.ip_address("93.184.216.34")]
            b_rdns = t2c_egress_bridge.ClaudeEgressBridge(
                host_view=_FakeHostView(),
                dns_resolver=_revoking_dns,
                dial_fn=lambda ip, port, to: dials.append(1) or None,
            )
            rc1, rc2 = socket.socketpair()
            rc1.sendall(_wrap_tls_records(_make_client_hello_handshake("api.anthropic.com")))
            b_rdns.handle_connection(rc2, "api.anthropic.com")
            rc1.close()
            b_rdns.close()
            self.assertEqual(dials, [])

            # Revoke inside _connect_first_verified_ip loop
            b_rc2 = t2c_egress_bridge.ClaudeEgressBridge(host_view=_FakeHostView())
            b_rc2.revoke_all()
            self.assertEqual(
                b_rc2._connect_first_verified_ip("api.anthropic.com", [ipaddress.ip_address("93.184.216.34")], b""),
                (None, None, "revoked"),
            )
            b_rc2.close()

            # Revoke racing right after dial (before upstream.sendall) sends 0 bytes upstream
            u_rx_a, u_rx_b = socket.socketpair()
            def _revoking_dial(_ip, _port, _to):
                b_rdial.revoke_all()
                return u_rx_a
            b_rdial = t2c_egress_bridge.ClaudeEgressBridge(
                host_view=_FakeHostView(),
                dns_resolver=lambda h, p: [ipaddress.ip_address("93.184.216.34")],
                dial_fn=_revoking_dial,
            )
            rc3, rc4 = socket.socketpair()
            rc3.sendall(_wrap_tls_records(_make_client_hello_handshake("api.anthropic.com")))
            b_rdial.handle_connection(rc4, "api.anthropic.com")
            rc3.close()
            u_rx_b.settimeout(0.2)
            self.assertEqual(u_rx_b.recv(64), b"")
            u_rx_b.close()
            b_rdial.close()

            # Revoke returning None from dial_fn suppresses refusal recording (branch 434->436) & close() joins live worker (line 323)
            refs_rev: list[tuple[str, str]] = []
            def _revoking_none_dial(_ip, _port, _to):
                b_rnone.revoke_all()
                return None
            b_rnone = t2c_egress_bridge.ClaudeEgressBridge(
                host_view=_FakeHostView(),
                dns_resolver=lambda h, p: [ipaddress.ip_address("93.184.216.34")],
                dial_fn=_revoking_none_dial,
                on_egress_refusal=lambda h, r: refs_rev.append((h, r)),
            )
            rc5, rc6 = socket.socketpair()
            rc5.sendall(_wrap_tls_records(_make_client_hello_handshake("api.anthropic.com")))
            b_rnone.handle_connection(rc6, "api.anthropic.com")
            rc5.close()
            self.assertEqual(refs_rev, [])
            done_ev = threading.Event()
            t_join = threading.Thread(target=lambda: done_ev.wait(timeout=0.05), daemon=True)
            t_join.start()
            b_rnone._conn_threads.add(t_join)
            b_rnone.close()
            self.assertFalse(t_join.is_alive())


    def test_in_process_egress_bridge_full_coverage_without_bwrap(self):
        import array, contextlib
        from oc_claude import t2c_egress_bridge as eb

        # 1. [459->461]: _build_splice_poll_lists when client side closed or buffer at high-water
        s1, s2 = socket.socketpair()
        try:
            st = eb._SpliceState(to_upstream=bytearray(), to_client=bytearray(), c_open=False, u_open=True)
            rlist, wlist = eb.ClaudeEgressBridge._build_splice_poll_lists(s1, s2, st)
            self.assertEqual(rlist, [s2])
            self.assertEqual(wlist, [])
        finally:
            s1.close()
            s2.close()

        # 2. Line 616: BrokerControlServer._read_events TimeoutError -> continue then EOF
        srv = eb.BrokerControlServer(Path("/dev/null"), "a" * 64)
        s1, s2 = socket.socketpair()
        calls = [0]
        def _fake_read_ctrl_srv(_conn, _buf, *, timeout_s):
            calls[0] += 1
            if calls[0] == 1:
                raise TimeoutError
            return None
        try:
            with patch.object(eb, "read_control_line", side_effect=_fake_read_ctrl_srv):
                srv._read_events(s1, bytearray())
            self.assertEqual(calls[0], 2)
        finally:
            s1.close()
            s2.close()

        # 3. Line 710: BridgeControlClient._read_loop TimeoutError -> continue then EOF
        revoked = [False]
        cli = eb.StarterControlClient(
            Path("/dev/null"), "a" * 64,
            on_turn_state=lambda _v: None,
            on_revoke=lambda: revoked.__setitem__(0, True),
        )
        s1, s2 = socket.socketpair()
        cli_calls = [0]
        def _fake_read_ctrl_cli(_conn, _buf, *, timeout_s):
            cli_calls[0] += 1
            if cli_calls[0] == 1:
                raise TimeoutError
            return None
        try:
            with patch.object(eb, "read_control_line", side_effect=_fake_read_ctrl_cli):
                cli._read_loop(s1, bytearray())
            self.assertEqual(cli_calls[0], 2)
            self.assertTrue(revoked[0])
        finally:
            s1.close()
            s2.close()

        # 4. Line 772: _read_bwrap_child_pid valid child-pid
        rfd, wfd = os.pipe()
        try:
            os.write(wfd, b'{"child-pid": 4242}')
            os.close(wfd)
            wfd = -1
            self.assertEqual(eb._read_bwrap_info_fd(rfd, timeout_s=1.0), 4242)
        finally:
            os.close(rfd)
            if wfd >= 0:
                os.close(wfd)

        # 5. Lines 828, 837, 849->exit, 875: _bind_listeners_in_child_netns + _recv_helper_listener_fds + _wait_helper_proc_bounded
        sp_parent, sp_child = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
        l1 = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        l2 = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            fd_arr = array.array("i", [l1.fileno(), l2.fileno()])
            sp_child.sendmsg([b"OK"], [(socket.SOL_SOCKET, socket.SCM_RIGHTS, fd_arr)])
            class _OkProc:
                def wait(self, timeout=None):
                    return 0
                def kill(self):
                    pass
            with patch.object(socket, "socketpair", return_value=(sp_parent, sp_child)),                  patch.object(subprocess, "Popen", return_value=_OkProc()):
                bound = eb._bind_listeners_in_child_netns(
                    99,
                    bindings=(("api.anthropic.com", "127.0.0.1", 443), ("platform.claude.com", "127.0.0.2", 443)),
                    helper_timeout_s=2.0,
                )
            self.assertEqual([h for h, _s in bound], ["api.anthropic.com", "platform.claude.com"])
            for _h, sock in bound:
                sock.close()
        finally:
            l1.close()
            l2.close()
            with contextlib.suppress(OSError):
                sp_parent.close()
            with contextlib.suppress(OSError):
                sp_child.close()

        # 6. Line 913: _open_verified_child_netns happy path
        nr, nw = os.pipe()
        try:
            uid = os.getuid()
            fake_proc_st = os.stat_result((0o40555, 1, 1, 2, uid, 0, 0, 0, 0, 0))
            fake_self_ns = os.stat_result((0o100444, 111, 1, 1, uid, 0, 0, 0, 0, 0))
            fake_child_ns = os.stat_result((0o100444, 222, 1, 1, uid, 0, 0, 0, 0, 0))
            class _AliveProc:
                def poll(self):
                    return None
            def _fake_stat(path, *a, **k):
                if path == "/proc/self/ns/net":
                    return fake_self_ns
                return fake_proc_st
            with patch.object(os, "stat", side_effect=_fake_stat),                  patch.object(os, "open", return_value=nr),                  patch.object(os, "fstat", return_value=fake_child_ns):
                got_fd = eb._open_verified_child_netns(12345, _AliveProc())
            self.assertEqual(got_fd, nr)
        finally:
            os.close(nr)
            os.close(nw)

    def test_half_close_waits_for_the_buffer_and_closes_only_the_write_side(self):
        half_close = t2c_egress_bridge._maybe_half_close
        ours, theirs = socket.socketpair()
        with ours, theirs:
            for sock in (ours, theirs):
                sock.settimeout(5.0)
            self.assertFalse(half_close(ours, peer_open=True, out_buf=bytearray(), already_shut=False))
            self.assertFalse(half_close(ours, peer_open=False, out_buf=bytearray(b"rest"), already_shut=False))
            ours.sendall(b"rest")
            self.assertEqual(theirs.recv(16), b"rest")
            self.assertTrue(half_close(ours, peer_open=False, out_buf=bytearray(), already_shut=False))
            self.assertEqual(theirs.recv(16), b"")
            theirs.sendall(b"answer")
            self.assertEqual(ours.recv(16), b"answer")
        # Both sockets are closed now: a second shutdown would fail, and an error must not escape.
        self.assertTrue(half_close(ours, peer_open=False, out_buf=bytearray(), already_shut=True))
        self.assertTrue(half_close(ours, peer_open=False, out_buf=bytearray(), already_shut=False))

    def test_deterministic_accept_timeout_stop_after_hello_and_idle_splice_close(self):
        """Deterministically cover _accept_loop TimeoutError, stop after ClientHello, and idle splice close."""
        import contextlib

        class _DummyHostView:
            def close(self) -> None:
                pass

        # 1. _accept_loop catches TimeoutError and continues, then breaks on OSError
        bridge_acc = t2c_egress_bridge.ClaudeEgressBridge(host_view=_DummyHostView())
        accept_calls = [0]

        class _TimeoutThenStopListener:
            def accept(self):
                accept_calls[0] += 1
                if accept_calls[0] == 1:
                    raise TimeoutError("poll timeout")
                raise OSError("closed")

        bridge_acc._accept_loop("api.anthropic.com", _TimeoutThenStopListener())
        self.assertEqual(accept_calls[0], 2)

        # 2. handle_connection stops immediately when _stop is set during read_and_validate_client_hello
        bridge_stop = t2c_egress_bridge.ClaudeEgressBridge(host_view=_DummyHostView())
        c1, c2 = socket.socketpair()

        def _stop_during_hello(_sock, **_kw):
            bridge_stop._stop.set()
            return b"\x16\x03\x01\x00\x00", None

        try:
            with patch.object(
                t2c_egress_bridge, "read_and_validate_client_hello", side_effect=_stop_during_hello
            ), patch.object(
                bridge_stop, "_resolve_and_filter_ips", side_effect=AssertionError("must stop before DNS")
            ):
                bridge_stop.handle_connection(c1, "api.anthropic.com")
            self.assertTrue(bridge_stop._stop.is_set())
        finally:
            with contextlib.suppress(OSError):
                c1.close()
            with contextlib.suppress(OSError):
                c2.close()

        # 3. _splice_bidirectional continues on empty select poll, then breaks once idle clock expires
        ticks = iter([0.0, 0.5, 9999.0])
        bridge_idle = t2c_egress_bridge.ClaudeEgressBridge(
            host_view=_DummyHostView(),
            idle_age_limit_s=60.0,
            idle_silence_timeout_s=10.0,
            clock=lambda: next(ticks),
        )
        s_cli_a, s_cli_b = socket.socketpair()
        s_up_a, s_up_b = socket.socketpair()
        select_calls = [0]

        def _idle_select(_r, _w, _x, _timeout):
            select_calls[0] += 1
            return [], [], []

        try:
            with patch.object(t2c_egress_bridge.select, "select", side_effect=_idle_select):
                bridge_idle._splice_bidirectional(s_cli_a, s_up_a, initial_bytes=0)
            self.assertEqual(select_calls[0], 2)
        finally:
            for s in (s_cli_a, s_cli_b, s_up_a, s_up_b):
                with contextlib.suppress(OSError):
                    s.close()

    def test_r2_real_host_bwrap_trust_devbox_vs_host_and_main_enforcement(self) -> None:
        """Authoritative real-host bwrap check in main() & run_starter_session() refuses untrusted host bwrap even after devbox early check passes."""
        import stat as stat_mod
        from types import SimpleNamespace

        with tempfile.TemporaryDirectory(prefix="oc-r2-bw-") as td:
            base = Path(td)
            base.chmod(0o700)
            ns_root = base / "ns"
            cfg = base / "cfg"
            tree = base / "tree"
            ns_root.mkdir(mode=0o700)
            cfg.mkdir(mode=0o700)
            tree.mkdir(mode=0o755)
            exe = tree / "claude"
            exe.write_text("#!/bin/sh\necho ok\n", encoding="ascii")
            exe.chmod(0o755)
            tree_sha = t2c_pin.compute_tree_digest(tree)
            parsed = t2c_launch.validate_launch_inputs(
                ["/shim", "--no-session-persistence"], "/sandbox",
                {**t2c_launch.EXPECTED_SDK_ENV_CONSTANTS, "CLAUDE_CONFIG_DIR": t2c_launch.SANDBOX_EMPTY_CLAUDE_CONFIG_DIR},
                expected_derived_cwd="/sandbox", allowed_opaque_models={},
            )
            h_argv = t2c_launch.build_holder_argv(
                parsed, executable_path="/run/oc-claude-bin/claude",
                holder_session_id="11111111-1111-4111-8111-111111111111",
            )
            h_env = t2c_launch.build_holder_env(
                pinned_bin_dir="/run/oc-claude-bin", claude_config_dir="/run/oc-claude-cfg",
                home_dir="/run/oc-holder-scratch/home", tmp_dir="/run/oc-holder-scratch/tmp",
                runtime_dir="/run/oc-holder-scratch/runtime",
            )

            # 1. Start "from devbox": devbox early checks pass, spec is built cleanly,
            #    then on real host /usr/bin/bwrap is bad (0o777, UID 65534, or writable parent) -> main() MUST refuse!
            with (
                patch.object(t2c_namespace, "_is_in_host_container", return_value=True),
                patch.object(t2c_namespace, "verify_trusted_bwrap_binary", return_value=None),
                patch.object(t2c_namespace, "_verify_early_python_binary", return_value="/usr/bin/python3.15"),
                patch.object(
                    t2c_namespace, "_verify_early_public_ca_bundle",
                    return_value="/etc/ssl/certs/ca-certificates.crt",
                ),
                patch.object(
                    t2c_namespace, "_bwrap_readonly_root_mounts",
                    return_value=("--ro-bind", "/usr", "/usr", "--symlink", "usr/bin", "/bin", "--symlink", "usr/lib64", "/lib64"),
                ),
            ):
                plan = t2c_namespace.prepare_t2c_namespace(
                    ns_root,
                    pinned_tree_root=tree,
                    pinned_tree_sha256=tree_sha,
                    entrypoint_relpath="claude",
                    claude_config_dir=cfg,
                    derived_workspace_path="/sandbox",
                    holder_argv=h_argv,
                    holder_env=h_env,
                    passwd_home="/home/tester",
                    egress_bridge_required=True,
                )
            _uargv, spec_path, spec_sha, ctl_sock, ctl_nonce = t2c_egress_bridge.build_bridged_unit_launch(ns_root, plan=plan)

            spec_ino = spec_path.stat().st_ino
            real_fstat = os.fstat
            good_dir = SimpleNamespace(st_mode=stat_mod.S_IFDIR | 0o755, st_uid=0)
            bad_host_cases = (
                [good_dir, good_dir, good_dir, SimpleNamespace(st_mode=stat_mod.S_IFREG | 0o777, st_uid=0)],
                [good_dir, good_dir, good_dir, SimpleNamespace(st_mode=stat_mod.S_IFREG | 0o755, st_uid=65534)],
                [good_dir, good_dir, SimpleNamespace(st_mode=stat_mod.S_IFDIR | 0o775, st_uid=0)],
            )
            for fstat_seq in bad_host_cases:
                it = iter(fstat_seq)

                def _selective_fstat(fd, _it=it):
                    real_st = real_fstat(fd)
                    if real_st.st_ino == spec_ino:
                        return real_st
                    return next(_it)

                err_buf = io.StringIO()
                with (
                    patch.object(t2c_namespace.os, "fstat", side_effect=_selective_fstat),
                    patch.object(t2c_egress_bridge, "run_starter_session", return_value=0) as mock_run,
                    patch.object(sys, "stderr", err_buf),
                ):
                    rc = t2c_egress_bridge.main([str(spec_path), spec_sha], allowed_root=base)
                self.assertEqual(rc, 126)
                self.assertIn("untrusted_bwrap_binary", err_buf.getvalue())
                mock_run.assert_not_called()

            # 2. Tampered bwrap_argv[0] in signed spec is refused in main() BEFORE run_starter_session
            for bad_argv in (["/tmp/evil-bwrap", "--unshare-all"], [], "not-a-list"):
                bad_dir = base / f"bad-{secrets.token_hex(4)}"
                bad_dir.mkdir(mode=0o700)
                bad_spec = bad_dir / t2c_egress_bridge.LAUNCH_SPEC_NAME
                bad_sha = t2c_egress_bridge._write_private_spec(
                    bad_spec, {"bwrap_argv": bad_argv, "control_sock": str(ctl_sock), "control_nonce": ctl_nonce},
                )
                err_buf2 = io.StringIO()
                with (
                    patch.object(t2c_egress_bridge, "run_starter_session", return_value=0) as mock_run2,
                    patch.object(sys, "stderr", err_buf2),
                ):
                    rc2 = t2c_egress_bridge.main([str(bad_spec), bad_sha], allowed_root=base)
                self.assertEqual(rc2, 126)
                self.assertIn("invalid_bwrap_argv", err_buf2.getvalue())
                mock_run2.assert_not_called()

            # 3. Direct run_starter_session() also enforces UID-0-only host bwrap BEFORE Popen
            _, valid_bw = t2c_egress_bridge._split_systemd_and_bwrap(plan.argv)
            with (
                patch.object(
                    t2c_namespace.os, "fstat",
                    side_effect=[good_dir, good_dir, good_dir, SimpleNamespace(st_mode=stat_mod.S_IFREG | 0o755, st_uid=65534)],
                ),
                patch.object(t2c_egress_bridge.subprocess, "Popen") as mock_popen,
            ):
                with self.assertRaises(t2c_launch.T2cRefusal) as ctx_rs:
                    t2c_egress_bridge.run_starter_session(
                        bwrap_argv=valid_bw,
                        control_sock=ctl_sock,
                        control_nonce=ctl_nonce,
                    )
            self.assertEqual(ctx_rs.exception.code, "untrusted_bwrap_binary")
            mock_popen.assert_not_called()

    def test_verify_early_bwrap_binary_both_container_and_host_branches(self) -> None:
        """Exercise both container (/run/host) and direct-host branches of _verify_early_bwrap_binary without relying on host environment."""
        with tempfile.TemporaryDirectory(prefix="oc-r3-early-") as td:
            base = Path(td)
            fake_run_host = base / "run-host"
            fake_run_host.mkdir(mode=0o755)
            missing_run_host = base / "no-run-host"

            with patch.object(t2c_namespace, "verify_trusted_bwrap_binary") as mock_verify:
                t2c_namespace._verify_early_bwrap_binary(run_host_root=fake_run_host)
            mock_verify.assert_called_once_with(
                t2c_namespace.HOST_BWRAP_PATH,
                root_dir=fake_run_host,
                allow_nobody_uid=True,
            )

            with patch.object(t2c_namespace, "verify_trusted_bwrap_binary") as mock_verify:
                t2c_namespace._verify_early_bwrap_binary(run_host_root=missing_run_host)
            mock_verify.assert_called_once_with(
                t2c_namespace.HOST_BWRAP_PATH,
                root_dir="/",
                allow_nobody_uid=False,
            )

    def test_pkg2_point9_seccomp_bpf_sealed_memfd_real_bwrap_and_point10_platform_idle(self):
        import ctypes
        import fcntl
        import shutil
        from oc_claude import t2c_launch

        # 1. cBPF compilation for x86_64, aarch64, and unsupported arch refusal
        bpf_x86 = t2c_namespace.build_t2c_holder_seccomp_bpf(machine="x86_64")
        bpf_arm = t2c_namespace.build_t2c_holder_seccomp_bpf(machine="aarch64")
        self.assertEqual(len(bpf_x86) % 8, 0)
        self.assertEqual(len(bpf_arm) % 8, 0)
        self.assertGreater(len(bpf_x86), 80)
        self.assertGreater(len(bpf_arm), 80)
        with self.assertRaises(t2c_launch.T2cRefusal) as arch_err:
            t2c_namespace.build_t2c_holder_seccomp_bpf(machine="riscv64")
        self.assertEqual(arch_err.exception.code, "unsupported_seccomp_arch")

        # 2. Sealed memfd creation, offset 0, F_GET_SEALS=0x0F, and OSError fail-closed cleanup
        mfd = t2c_namespace.create_sealed_seccomp_memfd(bpf_x86)
        try:
            self.assertEqual(os.lseek(mfd, 0, os.SEEK_CUR), 0)
            self.assertEqual(fcntl.fcntl(mfd, 1034) & 0x0F, 0x0F)
            self.assertEqual(os.read(mfd, len(bpf_x86) + 8), bpf_x86)
        finally:
            os.close(mfd)
        with patch.object(t2c_namespace.os, "memfd_create", side_effect=OSError("no memfd")):
            with self.assertRaises(t2c_launch.T2cRefusal) as mfd_err:
                t2c_namespace.create_sealed_seccomp_memfd(bpf_x86)
        self.assertEqual(mfd_err.exception.code, "seccomp_memfd_failed")
        with patch.object(t2c_namespace.os, "write", side_effect=OSError("write err")):
            with self.assertRaises(t2c_launch.T2cRefusal) as mfd_err2:
                t2c_namespace.create_sealed_seccomp_memfd(bpf_x86)
        self.assertEqual(mfd_err2.exception.code, "seccomp_memfd_failed")

        # 3. _bwrap_readonly_root_mounts covers symlink lib, real dir lib, missing lib64, and ld.so.cache (with custody)
        import stat as _st_pkg2
        from types import SimpleNamespace as _NS_pkg2

        with tempfile.TemporaryDirectory(prefix="oc-pkg2-sys-") as td:
            sr = Path(td)
            (sr / "lib").mkdir(mode=0o755)
            (sr / "lib64").symlink_to("usr/lib64")
            (sr / "etc").mkdir(mode=0o755)
            (sr / "etc" / "ld.so.cache").write_bytes(b"cache")
            (sr / "etc" / "ld.so.cache").chmod(0o644)
            sr_anc = {(os.stat(a).st_dev, os.stat(a).st_ino) for a in (sr.resolve(), *sr.resolve().parents)}
            r_fstat, r_lstat = os.fstat, os.lstat

            def _sr_map(st):
                if (st.st_dev, st.st_ino) in sr_anc:
                    return _NS_pkg2(st_mode=_st_pkg2.S_IFDIR | 0o755, st_uid=0, st_dev=st.st_dev, st_ino=st.st_ino)
                return _NS_pkg2(st_mode=st.st_mode, st_uid=0, st_dev=st.st_dev, st_ino=st.st_ino)

            with (
                patch.object(t2c_namespace.os, "fstat", side_effect=lambda fd: _sr_map(r_fstat(fd))),
                patch.object(t2c_namespace.os, "lstat", side_effect=lambda p, dir_fd=None: _sr_map(r_lstat(p) if dir_fd is None else r_lstat(p, dir_fd=dir_fd))),
            ):
                m_full = t2c_namespace._bwrap_readonly_root_mounts(sys_root=sr, include_ld_cache=True)
                self.assertIn("--ro-bind", m_full)
                self.assertIn("/lib", m_full)
                self.assertIn("usr/lib64", m_full)
                self.assertIn("/etc/ld.so.cache", m_full)
                (sr / "etc" / "ld.so.cache").unlink()
                (sr / "lib").rmdir()
                m_min = t2c_namespace._bwrap_readonly_root_mounts(sys_root=sr, include_ld_cache=True)
                self.assertNotIn("/etc/ld.so.cache", m_min)
                self.assertNotIn("/lib", m_min)
                (sr / "lib").write_text("file", encoding="ascii")
                with self.assertRaises(t2c_launch.T2cRefusal):
                    t2c_namespace._bwrap_readonly_root_mounts(sys_root=sr, include_ld_cache=True)

        # 4. Real-entry run_starter_session passes --seccomp <sealed_memfd> in argv and pass_fds
        captured: dict[str, object] = {}

        def _cap_popen(argv, **kw):
            captured["argv"] = list(argv)
            captured["pass_fds"] = tuple(kw.get("pass_fds", ()))
            idx = argv.index("--seccomp")
            sfd = int(argv[idx + 1])
            captured["seccomp_fd"] = sfd
            captured["offset"] = os.lseek(sfd, 0, os.SEEK_CUR)
            captured["seals"] = fcntl.fcntl(sfd, 1034)
            captured["bytes"] = os.read(sfd, 65536)
            raise RuntimeError("stop-after-capture")

        with tempfile.TemporaryDirectory(prefix="oc-pkg2-sec-") as sec_td:
            sec_base = Path(sec_td)
            sec_base.chmod(0o700)
            sec_ns, sec_cfg, sec_tree = sec_base / "ns", sec_base / "cfg", sec_base / "tree"
            sec_ns.mkdir(mode=0o700)
            sec_cfg.mkdir(mode=0o700)
            sec_tree.mkdir(mode=0o755)
            sec_exe = sec_tree / "claude"
            sec_exe.write_text("#!/bin/sh\necho ok\n", encoding="ascii")
            sec_exe.chmod(0o755)
            with patch.object(t2c_namespace, "_verify_early_bwrap_binary", return_value=None):
                sec_plan = t2c_namespace.prepare_t2c_namespace(
                    sec_ns,
                    pinned_tree_root=sec_tree,
                    pinned_tree_sha256=t2c_pin.compute_tree_digest(sec_tree),
                    entrypoint_relpath="claude",
                    claude_config_dir=sec_cfg,
                    derived_workspace_path="/sandbox",
                    holder_argv=("/run/oc-claude-bin/claude",),
                    holder_env={"PATH": "/run/oc-claude-bin:/usr/bin:/bin"},
                    passwd_home="/home/synthetic-holder",
                    egress_bridge_required=True,
                )
            _, sec_bwrap = t2c_egress_bridge._split_systemd_and_bwrap(sec_plan.argv)
            with (
                patch.object(t2c_egress_bridge, "verify_trusted_bwrap_binary", return_value=None),
                patch.object(t2c_egress_bridge.subprocess, "Popen", side_effect=_cap_popen),
            ):
                with self.assertRaisesRegex(RuntimeError, "stop-after-capture"):
                    t2c_egress_bridge.run_starter_session(
                        bwrap_argv=sec_bwrap,
                        control_sock=sec_base / "unused-ctl.sock",
                        control_nonce="a" * 64,
                    )
        self.assertIn("--seccomp", captured["argv"])
        self.assertIn(captured["seccomp_fd"], captured["pass_fds"])
        self.assertEqual(captured["offset"], 0)
        self.assertEqual(int(captured["seals"]) & 0x0F, 0x0F)
        self.assertEqual(captured["bytes"], t2c_namespace.build_t2c_holder_seccomp_bpf())

        # 5. Real bwrap probe verifying Seccomp: 2 and denied/allowed syscalls inside holder confinement
        bwrap_bin = shutil.which("bwrap") or ("/usr/bin/bwrap" if os.path.exists("/usr/bin/bwrap") else None)
        if bwrap_bin is not None:
            probe_code = (
                "import ctypes, errno, json, os, socket\n"
                "libc = ctypes.CDLL(None, use_errno=True)\n"
                "status = open('/proc/self/status').read()\n"
                "seccomp = [l.split(':', 1)[1].strip() for l in status.splitlines() if l.startswith('Seccomp:')][0]\n"
                "libc.unshare.restype = ctypes.c_int\n"
                "ctypes.set_errno(0)\n"
                "rc_unshare = libc.unshare(0x10000000)\n"
                "err_unshare = ctypes.get_errno()\n"
                "nr_keyctl = 250 if os.uname().machine == 'x86_64' else 219\n"
                "ctypes.set_errno(0)\n"
                "rc_keyctl = libc.syscall(nr_keyctl, 0, 0, 0, 0, 0)\n"
                "err_keyctl = ctypes.get_errno()\n"
                "try:\n"
                "    socket.socketpair(socket.AF_INET, socket.SOCK_STREAM)\n"
                "    sp_inet_err = 0\n"
                "except OSError as exc:\n"
                "    sp_inet_err = exc.errno\n"
                "a, b = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)\n"
                "a.close(); b.close()\n"
                "s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)\n"
                "s.close()\n"
                "print(json.dumps({'seccomp': seccomp, 'err_unshare': err_unshare, 'err_keyctl': err_keyctl, 'sp_inet_err': sp_inet_err}))\n"
            )
            sfd = t2c_namespace.create_sealed_seccomp_memfd(t2c_namespace.build_t2c_holder_seccomp_bpf())
            try:
                res = subprocess.run(
                    [
                        bwrap_bin,
                        "--unshare-all", "--unshare-user", "--disable-userns",
                        "--cap-drop", "ALL", "--new-session", "--die-with-parent", "--clearenv",
                        *t2c_namespace._bwrap_readonly_root_mounts(include_ld_cache=True),
                        "--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp",
                        "--seccomp", str(sfd),
                        "--", "/usr/bin/python3", "-IBS", "-c", probe_code,
                    ],
                    pass_fds=(sfd,), stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=10.0, check=False,
                )
            finally:
                os.close(sfd)
            if res.returncode == 0:
                import errno
                out = json.loads(res.stdout)
                self.assertEqual(out["seccomp"], "2")
                self.assertEqual(out["err_unshare"], errno.EPERM)
                self.assertEqual(out["err_keyctl"], errno.ENOSYS)
                self.assertEqual(out["sp_inet_err"], errno.EAFNOSUPPORT)

        # 6. Point 10 + P3-2: platform.claude.com closes after platform_idle_timeout_s EVEN WHEN is_turn_active() is True
        bridge_plat = t2c_egress_bridge.ClaudeEgressBridge(
            host_view=_FakeHostView(),
            idle_silence_timeout_s=1860.0,
            platform_idle_timeout_s=15.0,
        )
        bridge_plat.begin_turn()
        self.assertTrue(bridge_plat.is_turn_active())
        st_idle = t2c_egress_bridge._SpliceState(
            to_upstream=bytearray(), to_client=bytearray(), total_bytes=100, started_at=0.0, last_activity_at=10.0,
        )
        self.assertFalse(bridge_plat._should_idle_close(st_idle, 24.0, expected_host="platform.claude.com"))
        self.assertTrue(bridge_plat._should_idle_close(st_idle, 25.0, expected_host="platform.claude.com"))
        self.assertFalse(bridge_plat._should_idle_close(st_idle, 100.0, expected_host="api.anthropic.com"))

        # Cover fail-closed symlink /etc/ld.so.cache refusal in _bwrap_readonly_root_mounts (P2-2).
        with tempfile.TemporaryDirectory(prefix="oc-pkg2-ldc-") as ldc_td:
            fake_sys = Path(ldc_td)
            (fake_sys / "etc").mkdir(mode=0o700)
            (fake_sys / "etc" / "ld.so.cache").symlink_to(fake_sys / "nowhere")
            with self.assertRaises(t2c_launch.T2cRefusal):
                t2c_namespace._bwrap_readonly_root_mounts(sys_root=fake_sys, include_ld_cache=True)

    def test_ca_and_python3_host_custody_devbox_vs_host_and_cross_distro(self) -> None:
        """Real-host CA + python3 custody refuses host-bad even when devbox-good, and handles cross-distro CA paths."""
        import stat as stat_mod
        from types import SimpleNamespace

        with tempfile.TemporaryDirectory(prefix="oc-ca-eb-") as td:
            base = Path(td)
            base.chmod(0o700)
            ns_root = base / "ns"
            cfg = base / "cfg"
            tree = base / "tree"
            ns_root.mkdir(mode=0o700)
            cfg.mkdir(mode=0o700)
            tree.mkdir(mode=0o755)
            exe = tree / "claude"
            exe.write_text("#!/bin/sh\necho ok\n", encoding="ascii")
            exe.chmod(0o755)
            tree_sha = t2c_pin.compute_tree_digest(tree)
            parsed = t2c_launch.validate_launch_inputs(
                ["/shim", "--no-session-persistence"], "/sandbox",
                {**t2c_launch.EXPECTED_SDK_ENV_CONSTANTS, "CLAUDE_CONFIG_DIR": t2c_launch.SANDBOX_EMPTY_CLAUDE_CONFIG_DIR},
                expected_derived_cwd="/sandbox", allowed_opaque_models={},
            )
            h_argv = t2c_launch.build_holder_argv(
                parsed, executable_path="/run/oc-claude-bin/claude",
                holder_session_id="11111111-1111-4111-8111-111111111111",
            )
            h_env = t2c_launch.build_holder_env(
                pinned_bin_dir="/run/oc-claude-bin", claude_config_dir="/run/oc-claude-cfg",
                home_dir="/run/oc-holder-scratch/home", tmp_dir="/run/oc-holder-scratch/tmp",
                runtime_dir="/run/oc-holder-scratch/runtime",
            )

            # 1. Devbox early checks pass (simulated Debian devbox path /etc/ssl/certs/ca-certificates.crt)
            with (
                patch.object(t2c_namespace, "_is_in_host_container", return_value=True),
                patch.object(t2c_namespace, "verify_trusted_bwrap_binary", return_value=None),
                patch.object(t2c_namespace, "_verify_early_python_binary", return_value="/usr/bin/python3.15"),
                patch.object(
                    t2c_namespace, "_verify_early_public_ca_bundle",
                    return_value="/etc/ssl/certs/ca-certificates.crt",
                ),
                patch.object(
                    t2c_namespace, "_bwrap_readonly_root_mounts",
                    return_value=("--ro-bind", "/usr", "/usr", "--symlink", "usr/bin", "/bin", "--ro-bind", "/lib", "/lib"),
                ),
            ):
                plan = t2c_namespace.prepare_t2c_namespace(
                    ns_root,
                    pinned_tree_root=tree,
                    pinned_tree_sha256=tree_sha,
                    entrypoint_relpath="claude",
                    claude_config_dir=cfg,
                    derived_workspace_path="/sandbox",
                    holder_argv=h_argv,
                    holder_env=h_env,
                    passwd_home="/home/tester",
                    egress_bridge_required=True,
                )
            _uargv, spec_path, spec_sha, ctl_sock, ctl_nonce = t2c_egress_bridge.build_bridged_unit_launch(ns_root, plan=plan)

            # 2. Devbox good -> real host CA bad (UID 65534, UID 1000, writable leaf, writable parent, missing)
            #    MUST be refused in main() (exit 126, run_starter_session NOT called) AND in run_starter_session()!
            bad_ca_errors = (
                t2c_launch.T2cRefusal("untrusted_public_ca_bundle", direction="host", message_type="namespace", field="public_ca_bundle"),
                t2c_launch.T2cRefusal("missing_public_ca_bundle", direction="host", message_type="namespace", field="public_ca_bundle"),
            )
            for ca_err in bad_ca_errors:
                err_buf = io.StringIO()
                with (
                    patch.object(t2c_egress_bridge, "verify_trusted_bwrap_binary", return_value=None),
                    patch.object(t2c_egress_bridge, "resolve_trusted_public_ca_bundle", side_effect=ca_err),
                    patch.object(t2c_egress_bridge, "run_starter_session", return_value=0) as mock_run,
                    patch.object(sys, "stderr", err_buf),
                ):
                    rc = t2c_egress_bridge.main([str(spec_path), spec_sha], allowed_root=base)
                self.assertEqual(rc, 126)
                self.assertIn(ca_err.code, err_buf.getvalue())
                mock_run.assert_not_called()

                with (
                    patch.object(t2c_egress_bridge, "verify_trusted_bwrap_binary", return_value=None),
                    patch.object(t2c_egress_bridge, "resolve_trusted_public_ca_bundle", side_effect=ca_err),
                    patch.object(t2c_egress_bridge.subprocess, "Popen") as mock_popen,
                ):
                    with self.assertRaises(t2c_launch.T2cRefusal) as ctx_ca:
                        t2c_egress_bridge.run_starter_session(
                            bwrap_argv=t2c_egress_bridge._split_systemd_and_bwrap(plan.argv)[1],
                            control_sock=ctl_sock,
                            control_nonce=ctl_nonce,
                        )
                self.assertEqual(ctx_ca.exception.code, ca_err.code)
                mock_popen.assert_not_called()

            # 3. End-to-end real-fstat bad-host CA check (no mock of resolve_trusted_public_ca_bundle!):
            #    bwrap passes real host check, then host CA leaf is UID 65534 -> main() MUST exit 126!
            spec_ino = spec_path.stat().st_ino
            real_fstat = os.fstat
            real_ca_ino = os.stat(t2c_namespace.resolve_trusted_public_ca_bundle()).st_ino

            def _bad_host_ca_fstat(fd):
                st = real_fstat(fd)
                if st.st_ino == real_ca_ino and st.st_ino != spec_ino:
                    return SimpleNamespace(st_mode=stat_mod.S_IFREG | 0o444, st_uid=65534)
                return st

            err_ca_real = io.StringIO()
            with (
                patch.object(t2c_egress_bridge, "verify_trusted_bwrap_binary", return_value=None),
                patch.object(t2c_namespace.os, "fstat", side_effect=_bad_host_ca_fstat),
                patch.object(t2c_egress_bridge, "run_starter_session", return_value=0) as mock_run_real,
                patch.object(sys, "stderr", err_ca_real),
            ):
                rc_real_ca = t2c_egress_bridge.main([str(spec_path), spec_sha], allowed_root=base)
            self.assertEqual(rc_real_ca, 126)
            self.assertIn("untrusted_public_ca_bundle", err_ca_real.getvalue())
            mock_run_real.assert_not_called()

            # 4. Devbox good -> real host /usr/bin/python3 bad (real fstat returns UID 65534 on python3 target)
            real_py_ino = os.stat(t2c_namespace.verify_trusted_python_binary()).st_ino

            def _bad_host_py_fstat(fd):
                st = real_fstat(fd)
                if st.st_ino == real_py_ino and st.st_ino != spec_ino:
                    return SimpleNamespace(st_mode=stat_mod.S_IFREG | 0o755, st_uid=65534)
                return st

            err_py_real = io.StringIO()
            with (
                patch.object(t2c_egress_bridge, "verify_trusted_bwrap_binary", return_value=None),
                patch.object(t2c_namespace.os, "fstat", side_effect=_bad_host_py_fstat),
                patch.object(t2c_egress_bridge, "run_starter_session", return_value=0) as mock_run_py,
                patch.object(sys, "stderr", err_py_real),
            ):
                rc_real_py = t2c_egress_bridge.main([str(spec_path), spec_sha], allowed_root=base)
            self.assertEqual(rc_real_py, 126)
            self.assertIn("untrusted_python_binary", err_py_real.getvalue())
            mock_run_py.assert_not_called()

            # 5. Cross-distro CA rewriting (Point 2):
            #    (a) Debian devbox spec (/etc/ssl/certs/ca-certificates.crt) on Fedora host -> rewritten to Fedora path
            #    (b) Fedora devbox spec (/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem) on Debian host -> rewritten to Debian path
            _, raw_bwrap = t2c_egress_bridge._split_systemd_and_bwrap(plan.argv)
            with (
                patch.object(t2c_egress_bridge, "verify_trusted_bwrap_binary", return_value=None),
                patch.object(
                    t2c_egress_bridge, "resolve_trusted_public_ca_bundle",
                    return_value="/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem",
                ),
            ):
                fed_bwrap = t2c_egress_bridge._verify_host_bwrap_before_start(raw_bwrap)
            self.assertIn("/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem", fed_bwrap)
            self.assertEqual(
                fed_bwrap[fed_bwrap.index("/etc") + 1 : fed_bwrap.index("/etc") + 7],
                (
                    "--ro-bind", "/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem", "/etc/ssl/certs/ca-certificates.crt",
                    "--ro-bind", "/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem", "/etc/pki/tls/certs/ca-bundle.crt",
                ),
            )
            with (
                patch.object(t2c_egress_bridge, "verify_trusted_bwrap_binary", return_value=None),
                patch.object(
                    t2c_egress_bridge, "resolve_trusted_public_ca_bundle",
                    return_value="/etc/ssl/certs/ca-certificates.crt",
                ),
            ):
                deb_bwrap = t2c_egress_bridge._verify_host_bwrap_before_start(fed_bwrap)
            self.assertNotIn("/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem", deb_bwrap)
            self.assertEqual(
                deb_bwrap[deb_bwrap.index("/etc") + 1 : deb_bwrap.index("/etc") + 7],
                (
                    "--ro-bind", "/etc/ssl/certs/ca-certificates.crt", "/etc/ssl/certs/ca-certificates.crt",
                    "--ro-bind", "/etc/ssl/certs/ca-certificates.crt", "/etc/pki/tls/certs/ca-bundle.crt",
                ),
            )

            # 6. Drift-proof multi-variant builder-to-host allowlist round-trip (Point 5):
            #    Every variant prepare_t2c_namespace produces MUST pass _verify_host_bwrap_before_start!
            variant_mounts = (
                ("--ro-bind", "/usr", "/usr", "--symlink", "usr/bin", "/bin", "--symlink", "usr/lib", "/lib", "--symlink", "usr/lib64", "/lib64"),
                ("--ro-bind", "/usr", "/usr", "--symlink", "usr/bin", "/bin", "--ro-bind", "/lib", "/lib", "--ro-bind", "/lib64", "/lib64"),
                ("--ro-bind", "/usr", "/usr", "--symlink", "usr/bin", "/bin", "--ro-bind", "/lib", "/lib"),
            )
            variant_envs = (h_env, {}, {"PATH": "/run/oc-claude-bin:/usr/bin:/bin", "LANG": "C.UTF-8"})
            variant_cwds = ("/sandbox", "/sandbox/sub/app")
            for v_idx, (v_ro, v_env, v_cwd) in enumerate(zip(variant_mounts, variant_envs, variant_cwds + ("/sandbox/p3",))):
                v_ns = base / f"v-ns-{v_idx}"
                v_ns.mkdir(mode=0o700)
                with (
                    patch.object(t2c_namespace, "_verify_early_bwrap_binary", return_value=None),
                    patch.object(t2c_namespace, "_bwrap_readonly_root_mounts", return_value=v_ro),
                ):
                    v_plan = t2c_namespace.prepare_t2c_namespace(
                        v_ns,
                        pinned_tree_root=tree,
                        pinned_tree_sha256=tree_sha,
                        entrypoint_relpath="claude",
                        claude_config_dir=cfg,
                        derived_workspace_path=v_cwd,
                        holder_argv=h_argv,
                        holder_env=v_env,
                        passwd_home="/home/tester",
                        egress_bridge_required=True,
                    )
                _, v_bwrap = t2c_egress_bridge._split_systemd_and_bwrap(v_plan.argv)
                with patch.object(t2c_egress_bridge, "verify_trusted_bwrap_binary", return_value=None):
                    verified_v = t2c_egress_bridge._verify_host_bwrap_before_start(v_bwrap)
                    self.assertEqual(verified_v[0], t2c_launch.HOST_BWRAP_PATH)
                    # Idempotent re-verification succeeds too
                    self.assertEqual(t2c_egress_bridge._verify_host_bwrap_before_start(verified_v), verified_v)

            # 7. Closed allowlist adversarial regressions (P1-1: //etc bypass, /etc/ssl/* & /etc/pki/* subpaths,
            #    --args FD smuggling, --overlay*, --file/--*-data/--tmpfs/--dev-bind, --setenv CA overrides,
            #    duplicate/missing singletons, tampered mounts, and tampered trampoline tail)
            with self.assertRaisesRegex(t2c_egress_bridge.EgressBridgeError, "invalid_bwrap_argv"):
                t2c_egress_bridge._verify_host_bwrap_before_start(["/usr/bin/bwrap", 123])

            def _insert_before_sep(argv_seq: Sequence[str], extra: Sequence[str]) -> list[str]:
                sep_i = argv_seq.index("--", 1)
                return [*argv_seq[:sep_i], *extra, *argv_seq[sep_i:]]

            def _replace_tok(argv_seq: Sequence[str], old: str, new: str) -> list[str]:
                out_l = list(argv_seq)
                out_l[out_l.index(old)] = new
                return out_l

            def _drop_slice(argv_seq: Sequence[str], tok: str, n: int) -> list[str]:
                idx = argv_seq.index(tok)
                return [*argv_seq[:idx], *argv_seq[idx + n :]]

            etc_idx = raw_bwrap.index("/etc")
            sep_idx = raw_bwrap.index("--", 1)
            bad_allowlist_cases = (
                # Missing '--' separator
                list(raw_bwrap[:sep_idx]),
                # POSIX '//' double-slash bypass attempts (NEVER repaired, always refused!)
                _insert_before_sep(raw_bwrap, ("--ro-bind", "/etc/hosts", "//etc/ssl/certs/ca-certificates.crt")),
                _insert_before_sep(raw_bwrap, ("--ro-bind", "/etc/hosts", "//etc")),
                _insert_before_sep(raw_bwrap, ("--bind", "/etc/hosts", "//etc/ssl/certs")),
                _replace_tok(raw_bwrap, "/etc", "//etc"),
                _replace_tok(raw_bwrap, "/usr", "//usr"),
                # Unguarded OpenSSL / system CA subpaths
                _insert_before_sep(raw_bwrap, ("--ro-bind", "/etc/hosts", "/etc/ssl/cert.pem")),
                _insert_before_sep(raw_bwrap, ("--ro-bind", "/etc/hosts", "/etc/pki/tls/cert.pem")),
                _insert_before_sep(raw_bwrap, ("--ro-bind", "/etc/hosts", "/etc/ssl/certs/deadbeef.0")),
                _insert_before_sep(raw_bwrap, ("--ro-bind", "/etc/hosts", "/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem")),
                # Forbidden bwrap flags (--args, --overlay*, --file, --bind-data, --ro-bind-data, --tmpfs, --dev-bind, --seccomp)
                _insert_before_sep(raw_bwrap, ("--args", "0")),
                _insert_before_sep(raw_bwrap, ("--overlay", "/tmp/l", "/tmp/u", "/tmp/w", "/etc")),
                _insert_before_sep(raw_bwrap, ("--ro-overlay", "/tmp/l", "/etc")),
                _insert_before_sep(raw_bwrap, ("--tmp-overlay", "/etc")),
                _insert_before_sep(raw_bwrap, ("--file", "3", "/etc/ssl/certs/ca-certificates.crt")),
                _insert_before_sep(raw_bwrap, ("--ro-bind-data", "3", "/etc/ssl/certs/ca-certificates.crt")),
                _insert_before_sep(raw_bwrap, ("--bind-data", "3", "/etc/ssl/certs/ca-certificates.crt")),
                _insert_before_sep(raw_bwrap, ("--tmpfs", "/etc/ssl")),
                _insert_before_sep(raw_bwrap, ("--dev-bind", "/dev", "/dev")),
                _insert_before_sep(raw_bwrap, ("--seccomp", "3")),
                # Duplicate & missing singletons / required 1-arg flags / wrong values / truncation
                _insert_before_sep(raw_bwrap, ("--unshare-all",)),
                _drop_slice(raw_bwrap, "--clearenv", 1),
                _drop_slice(raw_bwrap, "--cap-drop", 2),
                _insert_before_sep(raw_bwrap, ("--cap-drop", "ALL")),
                _replace_tok(raw_bwrap, "ALL", "NET_RAW"),
                _insert_before_sep(raw_bwrap, ("--chdir",)),
                _replace_tok(raw_bwrap, "/sandbox", "//sandbox"),
                [*raw_bwrap[: raw_bwrap.index("--chdir") + 1], "//sandbox", *raw_bwrap[raw_bwrap.index("--chdir") + 2 :]],
                # Truncated 2-arg flags & bad --ro-bind / --bind / --symlink
                _insert_before_sep(raw_bwrap, ("--ro-bind", "/etc/hosts")),
                _insert_before_sep(raw_bwrap, ("--ro-bind", "/etc/hosts", "/etc/ssl/certs/ca-certificates.crt")),
                _insert_before_sep(raw_bwrap, ("--ro-bind", str(raw_bwrap[etc_idx - 1]), "/etc")),
                _replace_tok(raw_bwrap, "/usr", "/tmp"),  # src != dst for /usr
                _insert_before_sep(raw_bwrap, ("--bind", "/etc/hosts", "/etc")),
                _insert_before_sep(raw_bwrap, ("--bind", "/etc/hosts", "/tmp")),  # duplicate writable /tmp
                _insert_before_sep(raw_bwrap, ("--symlink", "/tmp/evil", "/etc/ssl/certs/ca-certificates.crt")),
                _insert_before_sep(raw_bwrap, ("--symlink", "usr/bin", "/bin")),  # duplicate /bin symlink
                # Mismatched dynamic RO empty-dir source / chdir not matching dynamic mount
                [*raw_bwrap[: raw_bwrap.index("/sandbox") - 1], "/etc/hosts", *raw_bwrap[raw_bwrap.index("/sandbox") :]],
                [*raw_bwrap[: raw_bwrap.index("--chdir") + 1], "/other-workspace", *raw_bwrap[raw_bwrap.index("--chdir") + 2 :]],
                # Tampered trampoline tail after '--'
                [*raw_bwrap[: sep_idx + 1], "/bin/sh", "-c", "id"],
                [*raw_bwrap[: sep_idx + 5], *raw_bwrap[sep_idx + 6 :]],  # dropped --require-egress-bridge
                [*raw_bwrap, "bad\x00arg"],
            )
            for bad_case in bad_allowlist_cases:
                with self.assertRaises((t2c_egress_bridge.EgressBridgeError, t2c_launch.T2cRefusal)):
                    t2c_egress_bridge._rewrite_bwrap_argv_with_host_ca(bad_case, "/etc/ssl/certs/ca-certificates.crt")

            # Forbidden --setenv CA/proxy/loader overrides MUST be refused on the real host
            for env_k, env_v in (
                ("SSL_CERT_FILE", "/tmp/mitm.pem"),
                ("SSL_CERT_DIR", "/tmp/mitm"),
                ("NODE_EXTRA_CA_CERTS", "/tmp/mitm.pem"),
                ("NODE_TLS_REJECT_UNAUTHORIZED", "0"),
                ("LD_PRELOAD", "/tmp/evil.so"),
            ):
                bad_env_argv = _insert_before_sep(raw_bwrap, ("--setenv", env_k, env_v))
                with (
                    patch.object(t2c_egress_bridge, "verify_trusted_bwrap_binary", return_value=None),
                    self.assertRaises(t2c_launch.T2cRefusal) as ctx_env,
                ):
                    t2c_egress_bridge._verify_host_bwrap_before_start(bad_env_argv)
                self.assertEqual(ctx_env.exception.code, "forbidden_holder_env")

            # Dynamic passwd_home in position 0 vs position 1 (covers both ternary arms)
            swapped = list(raw_bwrap)
            i_sb = swapped.index("/sandbox")
            i_hm = swapped.index("/home/tester")
            swapped[i_sb], swapped[i_hm] = swapped[i_hm], swapped[i_sb]
            swapped_res = t2c_egress_bridge._rewrite_bwrap_argv_with_host_ca(swapped, "/etc/ssl/certs/ca-certificates.crt")
            self.assertEqual(swapped_res[0], t2c_launch.HOST_BWRAP_PATH)


        # P3-2: Verify Linux 5.2+ mount API + kcmp/pidfd_getfd/memfd_secret/process_mrelease are in seccomp eperm tables
        for arch_name, kcmp_nr in (("x86_64", 312), ("aarch64", 272)):
            eperm = t2c_namespace._SECCOMP_ARCH_TABLES[arch_name]["eperm"]
            for nr in (kcmp_nr, 428, 429, 430, 431, 432, 433, 438, 442, 447, 448):
                self.assertIn(nr, eperm)

        # P3-4: t2c_egress_bridge.main() catches T2cRefusal cleanly and exits 126
        with patch.object(
            t2c_egress_bridge, "load_verified_launch_spec",
            side_effect=t2c_launch.T2cRefusal("untrusted_bwrap_binary", direction="host", message_type="namespace"),
        ):
            self.assertEqual(t2c_egress_bridge.main(["/tmp/spec.json", "0" * 64]), 126)

    def test_launch_spec_path_confinement_and_bridged_launch_roundtrip(self) -> None:
        """Launch spec must stay under allowed_root, reject symlink/dotdot/wrong-name, and accept real launch argv."""
        # 1. Real launch path round-trip: build_bridged_unit_launch -> main(unit_argv[-2:]) with default root
        with tempfile.TemporaryDirectory(
            prefix="oc-chat-",
            dir=str(t2c_egress_bridge.DEFAULT_LAUNCH_SPEC_ROOT),
        ) as real_td:
            real_base = Path(real_td)
            real_base.chmod(0o700)
            inst = real_base / "bin"
            cfg = real_base / "cfg"
            ns_root = real_base / "ns"
            for d in (inst, cfg, ns_root):
                d.mkdir(mode=0o700)
            exe = inst / "claude"
            exe.write_text("#!/bin/sh\necho ok\n", encoding="ascii")
            exe.chmod(0o700)
            parsed = t2c_launch.validate_launch_inputs(
                ["/shim", "--no-session-persistence"],
                "/sandbox",
                {
                    **t2c_launch.EXPECTED_SDK_ENV_CONSTANTS,
                    "CLAUDE_CONFIG_DIR": t2c_launch.SANDBOX_EMPTY_CLAUDE_CONFIG_DIR,
                },
                expected_derived_cwd="/sandbox",
                allowed_opaque_models={},
            )
            h_argv = t2c_launch.build_holder_argv(
                parsed,
                executable_path="/run/oc-claude-bin/claude",
                holder_session_id="11111111-1111-4111-8111-111111111111",
            )
            h_env = t2c_launch.build_holder_env(
                pinned_bin_dir="/run/oc-claude-bin",
                claude_config_dir="/run/oc-claude-cfg",
                home_dir="/run/oc-holder-scratch/home",
                tmp_dir="/run/oc-holder-scratch/tmp",
                runtime_dir="/run/oc-holder-scratch/runtime",
            )
            with patch.object(t2c_namespace, "_verify_early_bwrap_binary", return_value=None):
                plan = t2c_namespace.prepare_t2c_namespace(
                    ns_root,
                    pinned_tree_root=inst,
                    pinned_tree_sha256=t2c_pin.compute_tree_digest(inst),
                    entrypoint_relpath="claude",
                    claude_config_dir=cfg,
                    derived_workspace_path="/sandbox",
                    holder_argv=h_argv,
                    holder_env=h_env,
                    passwd_home="/home/tester",
                    egress_bridge_required=True,
                )
            unit_argv, spec_path, spec_sha, ctl_sock, ctl_nonce = t2c_egress_bridge.build_bridged_unit_launch(
                ns_root, plan=plan,
            )
            _, real_bwrap_argv = t2c_egress_bridge._split_systemd_and_bwrap(plan.argv)
            self.assertEqual(unit_argv[-2:], (str(spec_path), spec_sha))
            with (
                patch.dict(os.environ, {"TMPDIR": str(real_base / "ignored-env-root")}),
                patch.object(t2c_egress_bridge, "verify_trusted_bwrap_binary", return_value=None),
                patch.object(t2c_egress_bridge, "run_starter_session", return_value=0) as mock_real_run,
            ):
                self.assertEqual(t2c_egress_bridge.main(list(unit_argv[-2:])), 0)
            mock_real_run.assert_called_once()
            _, kw = mock_real_run.call_args
            self.assertEqual(kw["control_sock"], ctl_sock)
            self.assertEqual(kw["control_nonce"], ctl_nonce)

            # 2. Path confinement checks with a dedicated test allowed_root
            allowed = real_base / "allowed"
            outside = real_base / "outside"
            sibling = real_base / "allowed-evil"
            for d in (allowed, outside, sibling):
                d.mkdir(mode=0o700)

            payload = {
                "bwrap_argv": list(real_bwrap_argv),
                "control_sock": str(allowed / t2c_egress_bridge.CONTROL_SOCK_NAME),
                "control_nonce": secrets.token_hex(32),
            }
            sub = allowed / "ns"
            sub.mkdir(mode=0o700)
            valid_spec = sub / t2c_egress_bridge.LAUNCH_SPEC_NAME
            valid_sha = t2c_egress_bridge._write_private_spec(valid_spec, payload)

            # Spec outside allowed_root (separate dir, sibling prefix collision, and parent symlink escape)
            outside_spec = outside / t2c_egress_bridge.LAUNCH_SPEC_NAME
            outside_sha = t2c_egress_bridge._write_private_spec(outside_spec, payload)
            sibling_spec = sibling / t2c_egress_bridge.LAUNCH_SPEC_NAME
            sibling_sha = t2c_egress_bridge._write_private_spec(sibling_spec, payload)
            escape_link = allowed / "escape"
            escape_link.symlink_to(outside)
            escape_spec = escape_link / t2c_egress_bridge.LAUNCH_SPEC_NAME

            for bad_path, bad_sha in (
                (outside_spec, outside_sha),
                (sibling_spec, sibling_sha),
                (escape_spec, outside_sha),
            ):
                with self.assertRaisesRegex(t2c_egress_bridge.EgressBridgeError, "launch_spec_outside_root"):
                    t2c_egress_bridge.load_verified_launch_spec(bad_path, bad_sha, allowed_root=allowed)
                err = io.StringIO()
                with patch.object(sys, "stderr", err):
                    self.assertEqual(t2c_egress_bridge.main([str(bad_path), bad_sha], allowed_root=allowed), 126)
                self.assertIn("launch_spec_outside_root", err.getvalue())

            # Symlink spec leaf inside allowed_root, ".." path segment, and wrong filename
            sym_dir = allowed / "sym"
            sym_dir.mkdir(mode=0o700)
            sym_spec = sym_dir / t2c_egress_bridge.LAUNCH_SPEC_NAME
            sym_spec.symlink_to(valid_spec)
            dotdot_spec = Path(f"{allowed}/ns/../ns/{t2c_egress_bridge.LAUNCH_SPEC_NAME}")
            wrong_name_spec = sub / "other-spec.json"
            wrong_name_sha = t2c_egress_bridge._write_private_spec(wrong_name_spec, payload)

            for bad_path, bad_sha in (
                (sym_spec, valid_sha),
                (dotdot_spec, valid_sha),
                (wrong_name_spec, wrong_name_sha),
            ):
                with self.assertRaisesRegex(t2c_egress_bridge.EgressBridgeError, "launch_spec_path_invalid"):
                    t2c_egress_bridge.load_verified_launch_spec(bad_path, bad_sha, allowed_root=allowed)
                err = io.StringIO()
                with patch.object(sys, "stderr", err):
                    self.assertEqual(t2c_egress_bridge.main([str(bad_path), bad_sha], allowed_root=allowed), 126)
                self.assertIn("launch_spec_path_invalid", err.getvalue())

            # Custom allowed_root succeeds in main()
            with (
                patch.object(t2c_egress_bridge, "verify_trusted_bwrap_binary", return_value=None),
                patch.object(t2c_egress_bridge, "run_starter_session", return_value=0) as mock_run,
            ):
                self.assertEqual(t2c_egress_bridge.main([str(valid_spec), valid_sha], allowed_root=allowed), 0)
            mock_run.assert_called_once()

    def test_failed_first_write_invalidates_the_frozen_dispatch_snapshot(self) -> None:
        from ipaddress import ip_address
        from oc_claude import t2c_egress_bridge as bridge_module

        refused = []
        bridge = bridge_module.ClaudeEgressBridge(
            host_view=_FakeHostView(), on_egress_refusal=lambda host, reason: refused.append((host, reason)),
        )
        bridge.snapshot_dispatch_egress(begin=True)
        client, upstream = socket.socketpair()
        try:
            client.close()
            bridge._forward_and_splice(
                client, upstream, expected_host="api.anthropic.com", pinned_ip=ip_address("192.0.2.1"),
                raw_records=b"x" * 3_073, handshake_released=[False],
            )
            snap = bridge.revoke_and_snapshot()
            self.assertTrue(snap.workers_drained)
            self.assertIsNone(snap.dispatch_fresh_bytes)
            self.assertIsNone(snap.dispatch_reused_bytes)
            self.assertEqual(snap.message_connections, 1)
            self.assertEqual(refused, [("api.anthropic.com", "upstream_send_failed")])
        finally:
            upstream.close()
            bridge.close()

    def test_real_splice_updates_the_dispatch_maximum_through_close(self) -> None:
        from ipaddress import ip_address
        from oc_claude import t2c_egress_bridge as bridge_module

        bridge = bridge_module.ClaudeEgressBridge(host_view=_FakeHostView())
        bridge.snapshot_dispatch_egress(begin=True)
        client, app = socket.socketpair()
        upstream, provider = socket.socketpair()
        worker = threading.Thread(target=bridge._forward_and_splice, args=(client, upstream), kwargs={
            "expected_host": "api.anthropic.com", "pinned_ip": ip_address("192.0.2.1"),
            "raw_records": b"hello", "handshake_released": [True],
        })
        try:
            provider.settimeout(2.0)
            worker.start()
            self.assertEqual(provider.recv(5, socket.MSG_WAITALL), b"hello")
            payload = b"native bytes" * 260
            app.sendall(payload)
            self.assertEqual(provider.recv(len(payload), socket.MSG_WAITALL), payload)
            app.shutdown(socket.SHUT_WR)
            provider.shutdown(socket.SHUT_WR)
            worker.join(timeout=2.0)
            self.assertFalse(worker.is_alive())
            snap = bridge.snapshot_dispatch_egress(begin=False)
            self.assertEqual(snap.dispatch_fresh_bytes, len(payload) + 5)
            self.assertEqual(snap.dispatch_reused_bytes, 0)
            self.assertEqual(snap.message_connections, 1)
        finally:
            bridge.close()
            for sock in (client, app, upstream, provider):
                sock.close()
            worker.join(timeout=2.0)

    def test_message_wire_counter_keeps_closed_connections_and_restarts_silence_on_provider_bytes(self):
        from oc_claude import t2c_egress_bridge as eb

        now = [0.0]
        bridge = eb.ClaudeEgressBridge(host_view=_FakeHostView(), clock=lambda: now[0])
        bridge.begin_turn()
        client, app = socket.socketpair()
        upstream, provider = socket.socketpair()
        state = eb._SpliceState(bytearray(), bytearray(), sent_c2u=3_073)
        with client, app, upstream, provider:
            upstream.setblocking(False)
            splice = bridge._register_active_splice(state, None, expected_host="api.anthropic.com")
            bridge._register_active_splice(
                eb._SpliceState(bytearray(), bytearray(), sent_c2u=7_000), None, expected_host="platform.claude.com",
            )
            bridge._register_active_splice(
                eb._SpliceState(bytearray(), bytearray(), sent_c2u=2_319), None, expected_host="api.anthropic.com",
            )
            self.assertEqual(bridge.snapshot_egress_activity().message_connections, 1)
            now[0] = 169.0
            provider.sendall(b"provider ping")
            bridge._apply_splice_step(client, upstream, state, [upstream], [], now=now[0], expected_host="api.anthropic.com")
            now[0] = 338.9
            self.assertFalse(bridge.snapshot_egress_activity().message_connection_stalled)
            now[0] = 339.0
            self.assertTrue(bridge.snapshot_egress_activity().message_connection_stalled)
            app.shutdown(socket.SHUT_WR)
            bridge._apply_splice_step(client, upstream, state, [client], [], now=now[0], expected_host="api.anthropic.com")
            self.assertFalse(bridge.snapshot_egress_activity().message_connection_stalled)
            bridge._active_splices.pop(splice)
            frozen = bridge.revoke_and_snapshot()
        self.assertEqual(frozen.message_connections, 1)
        self.assertEqual(eb.EgressActivitySnapshot.from_dict(frozen.to_dict()), frozen)
        bridge.close()

    def test_dispatch_traffic_preserves_the_largest_closed_connection_and_tool_baseline(self) -> None:
        from oc_claude import t2c_egress_bridge as bridge_module

        bridge = bridge_module.ClaudeEgressBridge(host_view=_FakeHostView())
        with socket.socket() as previous_socket, socket.socket() as new_socket, socket.socket() as other_socket:
            previous = bridge_module._DispatchConnection(sent=100, waiting=20)
            bridge._dispatch_connections[previous_socket] = previous
            tool_snapshot = bridge.snapshot_egress_activity(mark_baseline=True)
            beginning = bridge.snapshot_dispatch_egress(begin=True)
            self.assertEqual((beginning.dispatch_fresh_bytes, beginning.dispatch_reused_bytes), (0, 20))
            previous.sent += 20
            previous.waiting = 0
            bridge._retain_dispatch_progress_locked(previous)
            for sock, sent in ((new_socket, 500), (other_socket, 350)):
                connection = bridge_module._DispatchConnection(sent=sent)
                bridge._dispatch_connections[sock] = connection
                bridge._retain_dispatch_progress_locked(connection)
                bridge._dispatch_connections.pop(sock)
            latest = bridge.snapshot_dispatch_egress(begin=False)
            self.assertEqual((latest.dispatch_fresh_bytes, latest.dispatch_reused_bytes), (500, 20))
            self.assertEqual(latest.baseline_seq, tool_snapshot.baseline_seq)
            self.assertEqual(bridge_module.EgressActivitySnapshot.from_dict(latest.to_dict()), latest)
            bridge._dispatch_unknown_write = True
            self.assertIsNone(bridge.snapshot_dispatch_egress(begin=False).dispatch_fresh_bytes)
            replacement = bridge.snapshot_dispatch_egress(begin=True)
            self.assertEqual((replacement.dispatch_fresh_bytes, replacement.dispatch_reused_bytes), (0, 0))

    def test_egress_activity_snapshot_and_control_rpc(self) -> None:
        """Host-proven EgressActivitySnapshot, pending_to_client, deterministic worker.join, and send-before-kill RPC."""
        from oc_claude import t2c_egress_bridge

        # 0. Bridge drain budget MUST be strictly smaller than broker RPC wait timeout
        self.assertLess(t2c_egress_bridge._REVOKE_JOIN_TIMEOUT_S, t2c_egress_bridge._SNAPSHOT_TIMEOUT_S)

        # 1. Strict schema validation & pending_to_client idleness check on EgressActivitySnapshot
        valid_snap = t2c_egress_bridge.EgressActivitySnapshot(
            conns_started_seq=1, c2u_bytes=120, u2c_bytes=400,
            active_handshakes=0, pending_to_upstream=0, pending_to_client=0,
            awaiting_reply_conns=0, workers_drained=True,
        )
        self.assertTrue(valid_snap.is_idle())
        self.assertFalse(
            t2c_egress_bridge.EgressActivitySnapshot(
                conns_started_seq=1, c2u_bytes=120, u2c_bytes=400,
                active_handshakes=0, pending_to_upstream=0, pending_to_client=5,
                awaiting_reply_conns=0, workers_drained=True,
            ).is_idle()
        )
        self.assertEqual(t2c_egress_bridge.EgressActivitySnapshot.from_dict(valid_snap.to_dict()), valid_snap)
        for bad in (
            "not-a-dict",
            {},
            {**valid_snap.to_dict(), "extra": 1},
            {k: v for k, v in valid_snap.to_dict().items() if k != "pending_to_client"},
            {**valid_snap.to_dict(), "c2u_bytes": -1},
            {**valid_snap.to_dict(), "pending_to_client": -1},
            {**valid_snap.to_dict(), "c2u_bytes": True},
            {**valid_snap.to_dict(), "workers_drained": 1},
        ):
            self.assertIsNone(t2c_egress_bridge.EgressActivitySnapshot.from_dict(bad), repr(bad))

        # 2. Live bridge splice tracking: handshake -> reply (idle) -> keep-alive byte (dirty) -> revoke_and_snapshot
        ch_bytes = _wrap_tls_records(_make_client_hello_handshake("api.anthropic.com"))
        upstream_srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        upstream_srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        upstream_srv.bind(("127.0.0.1", 0))
        upstream_srv.listen(4)
        u_port = upstream_srv.getsockname()[1]

        listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind(("127.0.0.1", 0))
        listener.listen(4)
        l_port = listener.getsockname()[1]

        class _AllowHostView:
            def capture_snapshot(self):
                return object()
            def close(self):
                pass

        bridge = t2c_egress_bridge.ClaudeEgressBridge(
            host_view=_AllowHostView(),  # type: ignore[arg-type]
            dns_resolver=lambda _h, _p: ["127.0.0.1"],  # type: ignore[arg-type]
            filter_dns_fn=lambda ips, *_a, **_k: (ips, None),
            authorize_fn=lambda h, ip, _p: (h, ip),
            dial_fn=lambda _ip, _p, _t: socket.create_connection(("127.0.0.1", u_port), timeout=2.0),
        )
        bridge.start_listeners([("api.anthropic.com", listener)])
        cli: socket.socket | None = None
        up_peer: socket.socket | None = None
        try:
            snap0 = bridge.snapshot_egress_activity()
            self.assertTrue(snap0.is_idle())
            self.assertEqual(snap0.conns_started_seq, 0)

            cli = socket.create_connection(("127.0.0.1", l_port), timeout=2.0)
            cli.sendall(ch_bytes)
            up_peer, _ = upstream_srv.accept()
            up_peer.settimeout(2.0)
            got_ch = up_peer.recv(4096)
            self.assertEqual(got_ch, ch_bytes)
            # Before upstream replies, handshake or awaiting_reply_conns keeps is_idle() == False!
            snap_in_flight = bridge.snapshot_egress_activity()
            self.assertFalse(snap_in_flight.is_idle())
            self.assertEqual(snap_in_flight.active_handshakes + snap_in_flight.awaiting_reply_conns, 1)
            self.assertEqual(snap_in_flight.conns_started_seq, 1)

            # Upstream replies -> awaiting_reply clears -> idle!
            up_peer.sendall(b"SERVER_HELLO_AND_SSE_DONE")
            self.assertEqual(cli.recv(4096), b"SERVER_HELLO_AND_SSE_DONE")
            deadline = time.monotonic() + 2.0
            snap_idle = bridge.snapshot_egress_activity()
            while not snap_idle.is_idle() and time.monotonic() < deadline:
                time.sleep(0.01)
                snap_idle = bridge.snapshot_egress_activity()
            self.assertTrue(snap_idle.is_idle(), snap_idle)
            self.assertGreater(snap_idle.u2c_bytes, 0)

            with tempfile.TemporaryDirectory(prefix="oc-eb-tool-mark-") as td:
                control_path = Path(td) / "control.sock"
                nonce = "cd" * 32
                broker = t2c_egress_bridge.BrokerControlServer(control_path, nonce)
                starter = t2c_egress_bridge.StarterControlClient(
                    control_path, nonce, on_turn_state=lambda _active: None, on_revoke=lambda: None,
                    on_tool_wait_dispatch=lambda _revoke: bridge.begin_tool_wait_dispatch().to_dict(),
                )
                broker.start()
                try:
                    starter.connect()
                    mark = broker.begin_tool_wait_dispatch()
                    self.assertIsNotNone(mark)
                    self.assertEqual(mark.tool_wait_dispatch_seq, 1)
                    self.assertEqual((mark.tool_wait_fresh_bytes, mark.tool_wait_reused_bytes), (0, 0))
                finally:
                    starter.close()
                    broker.close()

            # Sending 1 byte on the existing keep-alive socket MUST dirty c2u_bytes & awaiting_reply!
            cli.sendall(b"X")
            self.assertEqual(up_peer.recv(16), b"X")
            snap_after_ka = bridge.snapshot_egress_activity()
            self.assertGreater(snap_after_ka.c2u_bytes, snap_idle.c2u_bytes)
            self.assertEqual(snap_after_ka.awaiting_reply_conns, 1)
            self.assertEqual(snap_after_ka.tool_wait_dispatch_seq, 1)
            self.assertEqual((snap_after_ka.tool_wait_fresh_bytes, snap_after_ka.tool_wait_reused_bytes), (0, 1))
            self.assertFalse(snap_idle.matches_unchanged_idle(snap_after_ka))

            # Reply again so socket is idle, then revoke_and_snapshot while splice worker is still active!
            up_peer.sendall(b"Y")
            self.assertEqual(cli.recv(16), b"Y")
            snap_idle2 = bridge.snapshot_egress_activity()
            deadline2 = time.monotonic() + 2.0
            while not snap_idle2.is_idle() and time.monotonic() < deadline2:
                time.sleep(0.01)
                snap_idle2 = bridge.snapshot_egress_activity()
            with bridge._conn_threads_lock:
                self.assertEqual(len(bridge._conn_threads), 1)
            frozen = bridge.revoke_and_snapshot()
            self.assertTrue(frozen.workers_drained)
            self.assertEqual(frozen.tool_wait_reused_bytes, 1)
            self.assertTrue(snap_idle2.matches_unchanged_idle(frozen))
        finally:
            for s in (cli, up_peer, upstream_srv):
                if s is not None:
                    s.close()
            bridge.close()

        # 3. BrokerControlServer <-> StarterControlClient snapshot & revoke_and_snapshot RPC + fail-closed cases
        with tempfile.TemporaryDirectory(prefix="oc-eb-snap-") as td:
            sock_p = Path(td) / "control.sock"
            os.chmod(td, 0o700)
            nonce = "ab" * 32
            srv = t2c_egress_bridge.BrokerControlServer(sock_p, nonce)
            # Unconnected server returns None (fail-closed)
            self.assertIsNone(srv.query_egress_snapshot(False, timeout_s=0.1))
            srv.start()
            revoked_calls: list[bool] = []
            cli_ctl = t2c_egress_bridge.StarterControlClient(
                sock_p, nonce,
                on_turn_state=lambda _a: None,
                on_revoke=lambda: revoked_calls.append(True),
                on_snapshot_egress=lambda rev: t2c_egress_bridge.EgressActivitySnapshot(
                    conns_started_seq=2, c2u_bytes=50, u2c_bytes=90,
                    active_handshakes=0, pending_to_upstream=0, awaiting_reply_conns=0,
                    workers_drained=rev,
                ).to_dict(),
            )
            try:
                cli_ctl.connect()
                self.assertTrue(srv._connected.wait(timeout=2.0))
                s1 = srv.query_egress_snapshot(False, timeout_s=1.0)
                self.assertIsNotNone(s1)
                assert s1 is not None
                self.assertFalse(s1.workers_drained)
                self.assertTrue(s1.is_idle())

                s2 = srv.query_egress_snapshot(True, timeout_s=1.0)
                self.assertIsNotNone(s2)
                assert s2 is not None
                self.assertTrue(s2.workers_drained)
                self.assertTrue(s1.matches_unchanged_idle(s2))

                # After revoke_and_snapshot exits starter loop, subsequent query returns None (fail-closed)
                deadline = time.monotonic() + 2.0
                while srv._conn is not None and time.monotonic() < deadline:
                    time.sleep(0.01)
                self.assertIsNone(srv.query_egress_snapshot(False, timeout_s=0.2))
            finally:
                cli_ctl.close()
                srv.close()

            # The cut waits for an admitted dispatch to finish within the drain bound.
            worker_gate = threading.Event()
            worker_in = threading.Event()
            b_det = t2c_egress_bridge.ClaudeEgressBridge(host_view=_AllowHostView())  # type: ignore[arg-type]

            sending = unittest.mock.Mock()

            def _blocked_worker() -> None:
                with b_det._dispatch_drained:
                    b_det._dispatch_connections[sending] = t2c_egress_bridge._DispatchConnection(sent=1)
                    worker_in.set()
                worker_gate.wait(timeout=5.0)
                with b_det._dispatch_drained:
                    b_det._dispatch_connections.pop(sending)
                    b_det._dispatch_drained.notify_all()

            w_thread = threading.Thread(target=_blocked_worker, daemon=True)
            w_thread.start()
            self.assertTrue(worker_in.wait(timeout=2.0))
            orig_revoke = b_det.revoke_all

            def _revoke_then_unblock() -> None:
                orig_revoke()
                worker_gate.set()

            with patch.object(b_det, "revoke_all", side_effect=_revoke_then_unblock):
                det_snap = b_det.revoke_and_snapshot(join_timeout_s=1.5)
            self.assertTrue(det_snap.workers_drained)
            w_thread.join(timeout=2.0)
            b_det.close()

            # An admitted dispatch still outstanding at the deadline leaves the count uncertain.
            stuck_gate = threading.Event()
            stuck_in = threading.Event()
            b_stuck = t2c_egress_bridge.ClaudeEgressBridge(host_view=_AllowHostView())  # type: ignore[arg-type]

            def _stuck_worker() -> None:
                with b_stuck._dispatch_drained:
                    b_stuck._dispatch_connections[sending] = t2c_egress_bridge._DispatchConnection(sent=1)
                    stuck_in.set()
                stuck_gate.wait(timeout=5.0)
                with b_stuck._dispatch_drained:
                    b_stuck._dispatch_connections.pop(sending)
                    b_stuck._dispatch_drained.notify_all()

            s_thread = threading.Thread(target=_stuck_worker, daemon=True)
            s_thread.start()
            self.assertTrue(stuck_in.wait(timeout=2.0))
            try:
                stuck_snap = b_stuck.revoke_and_snapshot(join_timeout_s=0.01)
                self.assertFalse(stuck_snap.workers_drained)
            finally:
                stuck_gate.set()
                s_thread.join(timeout=2.0)
                b_stuck.close()

            # Regression: run_starter_session MUST send egress_snapshot reply BEFORE bwrap_proc.kill()
            # so bwrap_proc.wait() -> finally: control.close() cannot race and drop the snapshot reply!
            sock_p3 = Path(td) / "control3.sock"
            srv3 = t2c_egress_bridge.BrokerControlServer(sock_p3, nonce)
            srv3.start()
            events_order: list[str] = []
            bwrap_killed = threading.Event()

            class _FakeBwrapProc:
                pid = 424242
                def __init__(self, _argv, **kw):
                    self._held_block_r = os.dup(kw["pass_fds"][1])
                def poll(self):
                    return 0 if bwrap_killed.is_set() else None
                def kill(self):
                    events_order.append("bwrap_kill")
                    bwrap_killed.set()
                def wait(self, timeout=None):
                    bwrap_killed.wait(timeout=5.0)
                    os.close(self._held_block_r)
                    return -9

            class _FakeBridge:
                def start_listeners(self, _l):
                    pass
                def begin_turn(self):
                    pass
                def end_turn(self):
                    pass
                def revoke_all(self):
                    pass
                def close(self):
                    pass
                def snapshot_egress_activity(self, *, mark_baseline: bool = False):
                    del mark_baseline
                    return t2c_egress_bridge.EgressActivitySnapshot(
                        conns_started_seq=1, c2u_bytes=10, u2c_bytes=20,
                        active_handshakes=0, pending_to_upstream=0, pending_to_client=0,
                        awaiting_reply_conns=0, workers_drained=False,
                    )
                def revoke_and_snapshot(self):
                    events_order.append("revoke_and_snapshot")
                    return t2c_egress_bridge.EgressActivitySnapshot(
                        conns_started_seq=1, c2u_bytes=10, u2c_bytes=20,
                        active_handshakes=0, pending_to_upstream=0, pending_to_client=0,
                        awaiting_reply_conns=0, workers_drained=True,
                    )

            orig_send_json = t2c_egress_bridge._send_json_line

            def _tracked_send(sock_obj, payload):
                if payload.get("type") == t2c_egress_bridge._TYPE_EGRESS_SNAPSHOT:
                    events_order.append("send_egress_snapshot")
                return orig_send_json(sock_obj, payload)

            starter_err: list[BaseException] = []

            def _run_starter() -> None:
                try:
                    with (
                        patch.object(t2c_egress_bridge, "_verify_host_bwrap_before_start", return_value=["/usr/bin/bwrap"]),
                        patch.object(t2c_egress_bridge, "create_sealed_seccomp_memfd", return_value=os.open(os.devnull, os.O_RDONLY)),
                        patch.object(t2c_egress_bridge, "_inject_bwrap_control_fds", return_value=["/usr/bin/bwrap"]),
                        patch.object(t2c_egress_bridge.subprocess, "Popen", side_effect=_FakeBwrapProc),
                        patch.object(t2c_egress_bridge, "_read_bwrap_info_fd", return_value=424242),
                        patch.object(t2c_egress_bridge, "_open_verified_child_netns", return_value=os.open(os.devnull, os.O_RDONLY)),
                        patch.object(t2c_egress_bridge, "_send_json_line", side_effect=_tracked_send),
                    ):
                        t2c_egress_bridge.run_starter_session(
                            bwrap_argv=["/usr/bin/bwrap"],
                            control_sock=sock_p3,
                            control_nonce=nonce,
                            bridge_factory=lambda **_k: _FakeBridge(),  # type: ignore[return-value]
                            bind_fn=lambda _nfd: [],
                        )
                except BaseException as exc:
                    starter_err.append(exc)

            st_thread = threading.Thread(target=_run_starter, daemon=True)
            st_thread.start()
            try:
                self.assertTrue(srv3._connected.wait(timeout=3.0))
                pre_s = srv3.query_egress_snapshot(False, timeout_s=2.0)
                self.assertIsNotNone(pre_s)
                rev_s = srv3.query_egress_snapshot(True, timeout_s=2.0)
                self.assertIsNotNone(rev_s, "revoke_and_snapshot reply dropped by bwrap_proc.kill race!")
                assert rev_s is not None
                self.assertTrue(rev_s.workers_drained)
                st_thread.join(timeout=3.0)
                self.assertEqual(starter_err, [])
                self.assertEqual(events_order, ["send_egress_snapshot", "revoke_and_snapshot", "send_egress_snapshot", "bwrap_kill"])
            finally:
                bwrap_killed.set()
                srv3.close()
                st_thread.join(timeout=3.0)

            # Starter without on_snapshot_egress ignores snapshot_egress -> broker times out and returns None;
            # closing broker wakes pending snapshot waiter immediately; unknown/non-str req_id & closed client are no-ops
            sock_p2 = Path(td) / "control2.sock"
            srv2 = t2c_egress_bridge.BrokerControlServer(sock_p2, nonce)
            srv2.start()
            cli_ctl2 = t2c_egress_bridge.StarterControlClient(
                sock_p2, nonce, on_turn_state=lambda _a: None, on_revoke=lambda: None,
            )
            try:
                cli_ctl2.connect()
                self.assertTrue(srv2._connected.wait(timeout=2.0))
                self.assertIsNone(srv2.query_egress_snapshot(False, timeout_s=0.05))
                srv2._handle_control_event({"type": "egress_snapshot", "req_id": 123, "snapshot": {}})
                srv2._handle_control_event({"type": "egress_snapshot", "req_id": "unknown-id", "snapshot": {}})
                srv2._send_command({"type": "snapshot_egress", "req_id": 123})
                # Wake waiter via close()
                wake_res: list[object] = []
                wt = threading.Thread(target=lambda: wake_res.append(srv2.query_egress_snapshot(False, timeout_s=5.0)), daemon=True)
                wt.start()
                deadline_w = time.monotonic() + 2.0
                while not srv2._pending_snapshots and time.monotonic() < deadline_w:
                    time.sleep(0.005)
                srv2.close()
                wt.join(timeout=2.0)
                self.assertEqual(wake_res, [None])
                # Connected flag set but _conn is None (e.g. post-disconnect) -> fast None
                srv2._stop.clear()
                srv2._conn = None
                self.assertIsNone(srv2.query_egress_snapshot(False, timeout_s=0.1))
            finally:
                cli_ctl2.close()
                # Replying after client is stopped/closed is a clean no-op
                cli_ctl2._on_snapshot_egress = lambda _rev: valid_snap.to_dict()
                cli_ctl2._reply_egress_snapshot("late-req", revoke=False)
                srv2.close()

    def test_option_c_server_idle_close_and_hardening_conditions(self) -> None:
        """Option C: stop forwarding after server EOF and allow exact 24-byte TLS 1.3 close_notify only under all 9 invariants."""
        import contextlib
        from oc_claude import t2c_egress_bridge as eb

        def _tls_rec(rec_type: int, payload: bytes) -> bytes:
            return bytes((rec_type, 3, 3)) + struct.pack("!H", len(payload)) + payload

        tls_app_ok = _tls_rec(23, b"A" * 40)
        tls_close_notify = eb._TLS13_CLOSE_NOTIFY_HDR + b"\x99" * 19
        self.assertEqual(len(tls_close_notify), 24)

        # 0. Strict from_dict validation on Option C snapshot fields
        opt_c_snap = eb.EgressActivitySnapshot(
            conns_started_seq=1, c2u_bytes=10, u2c_bytes=44,
            active_handshakes=0, pending_to_upstream=0, pending_to_client=0,
            awaiting_reply_conns=0, c2u_discarded_bytes=24, baseline_seq=2,
            server_close_notify_exempt_u2c=24, workers_drained=True,
        )
        self.assertEqual(eb.EgressActivitySnapshot.from_dict(opt_c_snap.to_dict()), opt_c_snap)
        for bad_k in ("c2u_discarded_bytes", "baseline_seq", "server_close_notify_exempt_u2c"):
            self.assertIsNone(eb.EgressActivitySnapshot.from_dict({k: v for k, v in opt_c_snap.to_dict().items() if k != bad_k}))
            self.assertIsNone(eb.EgressActivitySnapshot.from_dict({**opt_c_snap.to_dict(), bad_k: -1}))
            self.assertIsNone(eb.EgressActivitySnapshot.from_dict({**opt_c_snap.to_dict(), bad_k: True}))

        # 1. _TlsRecordBoundaryTracker: valid boundaries, split headers, and malformed framing rejection
        tr = eb._TlsRecordBoundaryTracker()
        tr.feed(tls_app_ok[:3])
        self.assertFalse(tr.on_boundary)
        tr.feed(tls_app_ok[3:20])
        self.assertFalse(tr.on_boundary)
        tr.feed(tls_app_ok[20:])
        self.assertTrue(tr.on_boundary)
        self.assertEqual(tr.last_end_offset, len(tls_app_ok))
        tr.feed(tls_close_notify)
        self.assertTrue(tr.on_boundary)
        self.assertEqual(tr.last_hdr, eb._TLS13_CLOSE_NOTIFY_HDR)
        self.assertEqual(tr.last_end_offset, len(tls_app_ok) + 24)

        for bad_hdr in (
            b"\x99\x03\x03\x00\x05hello",  # invalid record type
            b"\x17\x04\x03\x00\x05hello",  # invalid major version
            b"\x17\x03\x04\x00\x05hello",  # invalid minor version
            b"\x17\x03\x03\x00\x00",       # zero length
            b"\x17\x03\x03\x41\x01x",      # length > 16640
        ):
            tr_bad = eb._TlsRecordBoundaryTracker()
            tr_bad.feed(bad_hdr)
            self.assertFalse(tr_bad.framing_ok, bad_hdr)
            self.assertFalse(tr_bad.on_boundary, bad_hdr)

        # 2. _build_splice_poll_lists stops polling client read and upstream write once u_open is False
        s_c, s_u = socket.socketpair()
        try:
            st_eof = eb._SpliceState(to_upstream=bytearray(b"abc"), to_client=bytearray(b"z"), c_open=True, u_open=False)
            rlist, wlist = eb.ClaudeEgressBridge._build_splice_poll_lists(s_c, s_u, st_eof)
            self.assertEqual(rlist, [])
            self.assertEqual(wlist, [s_c])
            self.assertTrue(eb.ClaudeEgressBridge._splice_active(st_eof))
            st_eof.to_client.clear()
            self.assertFalse(eb.ClaudeEgressBridge._splice_active(st_eof))
        finally:
            s_c.close()
            s_u.close()

        # 3. Simultaneous server EOF + client write in the same _step_splice_io step:
        #    upstream is read first -> u_open=False -> client bytes discarded, zero bytes sent to upstream!
        c_end, c_peer = socket.socketpair()
        u_end, u_peer = socket.socketpair()
        try:
            c_end.setblocking(False)
            u_end.setblocking(False)
            u_peer.shutdown(socket.SHUT_WR)  # server EOF ready on u_end
            c_peer.sendall(b"POST /v1/messages HTTP/1.1\r\n\r\n")  # client write ready on c_end
            st_race = eb._SpliceState(to_upstream=bytearray(), to_client=bytearray(), awaiting_reply=False)
            moved, n_c, n_u, n_disc, u_chunks = eb.ClaudeEgressBridge._step_splice_io(
                c_end, u_end, st_race, [c_end, u_end], [u_end],
            )
            self.assertEqual(n_u, 0)
            self.assertEqual(u_chunks, [])
            self.assertEqual(n_c, 0)
            self.assertGreater(n_disc, 0)
            self.assertEqual(moved, 0)
            self.assertFalse(st_race.u_open)
            self.assertTrue(st_race.u_eof_clean)
            self.assertEqual(bytes(st_race.to_upstream), b"")
            u_peer.settimeout(0.2)
            self.assertEqual(u_peer.recv(4096), b"")
        finally:
            for s in (c_end, c_peer, u_end, u_peer):
                s.close()

        # 3b. Bounded high-water drain loop stop + post_baseline_u2c overflow idempotency
        hw_u_end, hw_u_peer = socket.socketpair()
        try:
            hw_u_end.setblocking(False)
            hw_u_peer.sendall(b"ABCD")
            st_hw = eb._SpliceState(
                to_upstream=bytearray(),
                to_client=bytearray(b"x" * (eb._SPLICE_BUF_HIGH_WATER - 4)),
                baseline_seq=1,
            )
            n_hw, ch_hw = eb.ClaudeEgressBridge._read_upstream_and_probe_eof(hw_u_end, st_hw, [hw_u_end])
            self.assertEqual(n_hw, 4)
            self.assertEqual(ch_hw, [b"ABCD"])
            self.assertTrue(st_hw.u_open)
            st_hw.record_post_baseline_u2c(b"1" * 25)
            self.assertTrue(st_hw.post_baseline_u2c_overflow)
            st_hw.record_post_baseline_u2c(b"more")
            self.assertEqual(bytes(st_hw.post_baseline_u2c), b"")
        finally:
            hw_u_end.close()
            hw_u_peer.close()

        # Helper to run live bridge splice scenarios against a controlled upstream TCP peer
        ch_bytes = _wrap_tls_records(_make_client_hello_handshake("api.anthropic.com"))

        class _AllowHostView:
            def capture_snapshot(self):
                return object()
            def close(self):
                pass

        def _make_bridge():
            up_srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            up_srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            up_srv.bind(("127.0.0.1", 0))
            up_srv.listen(4)
            up_port = up_srv.getsockname()[1]

            lst = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            lst.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            lst.bind(("127.0.0.1", 0))
            lst.listen(4)
            lst_port = lst.getsockname()[1]

            br = eb.ClaudeEgressBridge(
                host_view=_AllowHostView(),  # type: ignore[arg-type]
                dns_resolver=lambda _h, _p: ["127.0.0.1"],  # type: ignore[arg-type]
                filter_dns_fn=lambda ips, *_a, **_k: (ips, None),
                authorize_fn=lambda h, ip, _p: (h, ip),
                dial_fn=lambda _ip, _p, _t: socket.create_connection(("127.0.0.1", up_port), timeout=2.0),
            )
            br.start_listeners([("api.anthropic.com", lst)])
            return br, up_srv, lst_port

        def _wait_idle_baseline(br: eb.ClaudeEgressBridge) -> eb.EgressActivitySnapshot:
            dl = time.monotonic() + 2.0
            snap = br.snapshot_egress_activity()
            while not snap.is_idle() and time.monotonic() < dl:
                time.sleep(0.01)
                snap = br.snapshot_egress_activity()
            return br.snapshot_egress_activity(mark_baseline=True)

        # 4. Positive: Server FIN-only close (3/3) AND Server 24-byte TLS close_notify + immediate FIN (3/3) -> SETTLE!
        for mode in ("fin_only", "close_notify_fin"):
            for trial in range(3):
                with self.subTest(option_c_positive=mode, trial=trial):
                    br, up_srv, lst_port = _make_bridge()
                    cli = up_peer = None
                    try:
                        cli = socket.create_connection(("127.0.0.1", lst_port), timeout=2.0)
                        cli.settimeout(2.0)
                        cli.sendall(ch_bytes)
                        up_peer, _ = up_srv.accept()
                        up_peer.settimeout(2.0)
                        self.assertEqual(up_peer.recv(4096), ch_bytes)
                        up_peer.sendall(tls_app_ok)
                        self.assertEqual(cli.recv(4096), tls_app_ok)
                        entry = _wait_idle_baseline(br)
                        self.assertTrue(entry.is_idle())
                        self.assertEqual(entry.baseline_seq, 1)

                        if mode == "close_notify_fin":
                            up_peer.sendall(tls_close_notify)
                        up_peer.shutdown(socket.SHUT_WR)
                        got_after = b""
                        while True:
                            chunk = cli.recv(4096)
                            if not chunk:
                                break
                            got_after += chunk
                        self.assertEqual(got_after, tls_close_notify if mode == "close_notify_fin" else b"")
                        # Hostile client writing full request after server EOF: zero bytes may reach server!
                        with contextlib.suppress(OSError):
                            cli.sendall(b"POST /v1/messages HTTP/1.1\r\nHost: api.anthropic.com\r\n\r\n")
                        self.assertEqual(up_peer.recv(4096), b"")

                        final = br.revoke_and_snapshot()
                        self.assertEqual(final.c2u_bytes, entry.c2u_bytes)
                        self.assertEqual(final.baseline_seq, entry.baseline_seq)
                        self.assertTrue(entry.matches_unchanged_idle(final), (entry, final))
                        expected_exempt = 24 if mode == "close_notify_fin" else 0
                        self.assertEqual(final.u2c_bytes - entry.u2c_bytes, expected_exempt)
                        self.assertEqual(final.server_close_notify_exempt_u2c, expected_exempt)
                    finally:
                        for s in (cli, up_peer, up_srv):
                            if s is not None:
                                s.close()
                        br.close()

        # 5. Negative: Server sends 24-byte close_notify, FIN delayed 200 ms -> client 24 bytes reach upstream -> MUST HOLD!
        br, up_srv, lst_port = _make_bridge()
        cli = up_peer = None
        try:
            cli = socket.create_connection(("127.0.0.1", lst_port), timeout=2.0)
            cli.settimeout(2.0)
            cli.sendall(ch_bytes)
            up_peer, _ = up_srv.accept()
            up_peer.settimeout(2.0)
            self.assertEqual(up_peer.recv(4096), ch_bytes)
            up_peer.sendall(tls_app_ok)
            self.assertEqual(cli.recv(4096), tls_app_ok)
            entry = _wait_idle_baseline(br)
            up_peer.sendall(tls_close_notify)
            self.assertEqual(cli.recv(4096), tls_close_notify)
            cli.sendall(tls_close_notify)
            self.assertEqual(up_peer.recv(4096), tls_close_notify)
            time.sleep(0.2)
            up_peer.shutdown(socket.SHUT_WR)
            final = br.revoke_and_snapshot()
            self.assertEqual(final.c2u_bytes - entry.c2u_bytes, 24)
            self.assertFalse(entry.matches_unchanged_idle(final))
        finally:
            for s in (cli, up_peer, up_srv):
                if s is not None:
                    s.close()
            br.close()

        # 6. Normal reconnect: after server idle close, client opens conn 2 cleanly and gets full response!
        br, up_srv, lst_port = _make_bridge()
        cli1 = up1 = cli2 = up2 = None
        try:
            cli1 = socket.create_connection(("127.0.0.1", lst_port), timeout=2.0)
            cli1.settimeout(2.0)
            cli1.sendall(ch_bytes)
            up1, _ = up_srv.accept()
            up1.settimeout(2.0)
            self.assertEqual(up1.recv(4096), ch_bytes)
            up1.sendall(tls_app_ok)
            self.assertEqual(cli1.recv(4096), tls_app_ok)
            up1.sendall(tls_close_notify)
            up1.shutdown(socket.SHUT_WR)
            self.assertEqual(cli1.recv(4096), tls_close_notify)
            self.assertEqual(cli1.recv(4096), b"")
            cli2 = socket.create_connection(("127.0.0.1", lst_port), timeout=2.0)
            cli2.settimeout(2.0)
            cli2.sendall(ch_bytes)
            up2, _ = up_srv.accept()
            up2.settimeout(2.0)
            self.assertEqual(up2.recv(4096), ch_bytes)
            up2.sendall(tls_app_ok)
            self.assertEqual(cli2.recv(4096), tls_app_ok)
            self.assertEqual(br.snapshot_egress_activity().conns_started_seq, 2)
        finally:
            for s in (cli1, up1, cli2, up2, up_srv):
                if s is not None:
                    s.close()
            br.close()

        # 7. Hardening negative controls (ALL MUST HOLD):
        # (a) Pre-snapshot awaiting_reply crossing server close_notify + FIN
        br, up_srv, lst_port = _make_bridge()
        cli = up_peer = None
        try:
            cli = socket.create_connection(("127.0.0.1", lst_port), timeout=2.0)
            cli.settimeout(2.0)
            cli.sendall(ch_bytes)
            up_peer, _ = up_srv.accept()
            up_peer.settimeout(2.0)
            self.assertEqual(up_peer.recv(4096), ch_bytes)
            up_peer.sendall(tls_app_ok)
            self.assertEqual(cli.recv(4096), tls_app_ok)
            _wait_idle_baseline(br)
            req2 = _tls_rec(23, b"POST /v1/messages")
            cli.sendall(req2)
            self.assertEqual(up_peer.recv(4096), req2)
            entry_busy = br.snapshot_egress_activity(mark_baseline=True)
            self.assertEqual(entry_busy.awaiting_reply_conns, 1)
            up_peer.sendall(tls_close_notify)
            up_peer.shutdown(socket.SHUT_WR)
            self.assertEqual(cli.recv(4096), tls_close_notify)
            final = br.revoke_and_snapshot()
            self.assertEqual(final.server_close_notify_exempt_u2c, 0)
            self.assertFalse(entry_busy.matches_unchanged_idle(final))
        finally:
            for s in (cli, up_peer, up_srv):
                if s is not None:
                    s.close()
            br.close()

        # (b) Split larger TLS record across entry_snap whose final 24 bytes begin with 17 03 03 00 13 + FIN
        br, up_srv, lst_port = _make_bridge()
        cli = up_peer = None
        try:
            cli = socket.create_connection(("127.0.0.1", lst_port), timeout=2.0)
            cli.settimeout(2.0)
            cli.sendall(ch_bytes)
            up_peer, _ = up_srv.accept()
            up_peer.settimeout(2.0)
            self.assertEqual(up_peer.recv(4096), ch_bytes)
            big_rec = _tls_rec(23, b"P" * 40 + tls_close_notify)
            up_peer.sendall(big_rec[:-24])
            self.assertEqual(cli.recv(4096), big_rec[:-24])
            entry_mid = _wait_idle_baseline(br)
            up_peer.sendall(big_rec[-24:])
            up_peer.shutdown(socket.SHUT_WR)
            self.assertEqual(cli.recv(4096), big_rec[-24:])
            final = br.revoke_and_snapshot()
            self.assertEqual(final.server_close_notify_exempt_u2c, 0)
            self.assertFalse(entry_mid.matches_unchanged_idle(final))
        finally:
            for s in (cli, up_peer, up_srv):
                if s is not None:
                    s.close()
            br.close()

        # (c) Bridge-initiated close (revoke) after 24-byte close_notify with NO server EOF
        # (d) Wrong 5-byte header (24 bytes) + FIN
        # (e) 25 bytes / two 24-byte records + FIN
        for neg_label, send_bytes, send_fin in (
            ("no_server_eof_revoke", tls_close_notify, False),
            ("wrong_header_24b_fin", _tls_rec(22, b"X" * 19), True),
            ("25_bytes_overflow_fin", tls_close_notify + b"Z", True),
            ("two_24b_records_fin", tls_close_notify + tls_close_notify, True),
        ):
            with self.subTest(option_c_neg=neg_label):
                br, up_srv, lst_port = _make_bridge()
                cli = up_peer = None
                try:
                    cli = socket.create_connection(("127.0.0.1", lst_port), timeout=2.0)
                    cli.settimeout(2.0)
                    cli.sendall(ch_bytes)
                    up_peer, _ = up_srv.accept()
                    up_peer.settimeout(2.0)
                    self.assertEqual(up_peer.recv(4096), ch_bytes)
                    up_peer.sendall(tls_app_ok)
                    self.assertEqual(cli.recv(4096), tls_app_ok)
                    entry = _wait_idle_baseline(br)
                    up_peer.sendall(send_bytes)
                    if send_fin:
                        up_peer.shutdown(socket.SHUT_WR)
                    got = b""
                    while len(got) < len(send_bytes):
                        ch = cli.recv(4096)
                        if not ch:
                            break
                        got += ch
                    if send_fin:
                        self.assertEqual(cli.recv(4096), b"")
                    final = br.revoke_and_snapshot()
                    self.assertEqual(final.server_close_notify_exempt_u2c, 0)
                    self.assertFalse(entry.matches_unchanged_idle(final))
                finally:
                    for s in (cli, up_peer, up_srv):
                        if s is not None:
                            s.close()
                    br.close()

        # (f) 24-byte close_notify + FIN on closing splice PLUS 1 byte on ANOTHER open splice -> MUST HOLD!
        br, up_srv, lst_port = _make_bridge()
        c1 = u1 = c2 = u2 = None
        try:
            c1 = socket.create_connection(("127.0.0.1", lst_port), timeout=2.0)
            c1.settimeout(2.0)
            c1.sendall(ch_bytes)
            u1, _ = up_srv.accept()
            u1.settimeout(2.0)
            self.assertEqual(u1.recv(4096), ch_bytes)
            u1.sendall(tls_app_ok)
            self.assertEqual(c1.recv(4096), tls_app_ok)

            c2 = socket.create_connection(("127.0.0.1", lst_port), timeout=2.0)
            c2.settimeout(2.0)
            c2.sendall(ch_bytes)
            u2, _ = up_srv.accept()
            u2.settimeout(2.0)
            self.assertEqual(u2.recv(4096), ch_bytes)
            u2.sendall(tls_app_ok)
            self.assertEqual(c2.recv(4096), tls_app_ok)

            entry = _wait_idle_baseline(br)
            # Conn 1 closes cleanly with 24-byte close_notify + FIN (exempt = 24)
            u1.sendall(tls_close_notify)
            u1.shutdown(socket.SHUT_WR)
            self.assertEqual(c1.recv(4096), tls_close_notify)
            self.assertEqual(c1.recv(4096), b"")
            # Conn 2 receives 1 extra byte while open -> total d_u2c = 25 != exempt 24 -> MUST HOLD!
            u2.sendall(b"!")
            self.assertEqual(c2.recv(16), b"!")
            final = br.revoke_and_snapshot()
            self.assertEqual(final.server_close_notify_exempt_u2c, 24)
            self.assertEqual(final.u2c_bytes - entry.u2c_bytes, 25)
            self.assertFalse(entry.matches_unchanged_idle(final))
        finally:
            for s in (c1, u1, c2, u2, up_srv):
                if s is not None:
                    s.close()
            br.close()

        # (g) baseline_seq mismatch -> MUST HOLD!
        b_s1 = eb.EgressActivitySnapshot(
            conns_started_seq=1, c2u_bytes=100, u2c_bytes=200,
            active_handshakes=0, pending_to_upstream=0, pending_to_client=0,
            awaiting_reply_conns=0, baseline_seq=1, server_close_notify_exempt_u2c=0, workers_drained=False,
        )
        b_s2 = eb.EgressActivitySnapshot(
            conns_started_seq=1, c2u_bytes=100, u2c_bytes=224,
            active_handshakes=0, pending_to_upstream=0, pending_to_client=0,
            awaiting_reply_conns=0, baseline_seq=2, server_close_notify_exempt_u2c=24, workers_drained=True,
        )
        self.assertFalse(b_s1.matches_unchanged_idle(b_s2))


    def test_bridge_authorizes_each_filtered_address_before_dial(self):
        hostname = "api.anthropic.com"
        allowed_ip = ipaddress.ip_address("160.79.104.10")
        loopback_ip = ipaddress.ip_address("127.0.0.1")
        allowed_hello = _make_client_hello_handshake(hostname)
        wrong_hello = _make_client_hello_handshake("platform.claude.com")
        dialed = []

        def record_dial(ip, _port, _timeout):
            dialed.append(ip)
            return None

        bridge = t2c_egress_bridge.ClaudeEgressBridge(host_view=_FakeHostView(), dial_fn=record_dial)
        self.addCleanup(bridge.close)

        # Exercise the second address and name checks with already-filtered candidates.
        address_result = bridge._connect_first_verified_ip(hostname, [loopback_ip], allowed_hello)
        self.assertEqual(address_result, (None, None, "claude_egress_disallowed_egress_ip_range"))
        name_result = bridge._connect_first_verified_ip(hostname, [allowed_ip], wrong_hello)
        self.assertEqual(name_result, (None, None, "claude_egress_sni_host_mismatch"))
        self.assertEqual(dialed, [])

        bridge._connect_first_verified_ip(hostname, [allowed_ip], allowed_hello)
        self.assertEqual(dialed, [allowed_ip])


    def test_bridge_refuses_non_tls_before_handshake_extraction(self):
        hostname = "api.anthropic.com"
        refused = []
        bridge = t2c_egress_bridge.ClaudeEgressBridge(
            host_view=_FakeHostView(), dns_resolver=lambda *_: [],
            dial_fn=lambda *_: None, on_egress_refusal=lambda host, reason: refused.append((host, reason)),
        )
        self.addCleanup(bridge.close)
        peer, client = socket.socketpair()
        with (
            peer, client,
            patch.object(t2c_egress_bridge, "extract_client_hello_handshake", return_value=b"") as extract,
        ):
            peer.sendall(b"ordinary non-TLS traffic")
            peer.shutdown(socket.SHUT_WR)
            bridge.handle_connection(client, hostname)
        self.assertEqual(extract.call_count, 0)
        self.assertEqual([host for host, _reason in refused], [hostname])


    def test_bridge_revoke_closes_registered_sockets(self):
        bridge = t2c_egress_bridge.ClaudeEgressBridge(host_view=_FakeHostView())
        peer, client = socket.socketpair()
        with peer, client:
            peer.settimeout(0.5)
            try:
                bridge._registry.register(client, pinned_ip=None, hostname="api.anthropic.com", port=443)
                bridge.revoke_all()
                self.assertEqual(peer.recv(1), b"")
            finally:
                bridge.close()


    def test_namespace_runner_delivers_turn_and_revoke_to_starter(self):
        from contextlib import ExitStack
        from types import SimpleNamespace
        from unittest.mock import Mock

        from oc_claude import t2c_session_adapter

        with tempfile.TemporaryDirectory(prefix="oc-bridge-") as folder, ExitStack() as cleanup:
            root = Path(folder)
            control_sock = root / "control.sock"
            nonce = "ab" * 32
            argv = ("/usr/bin/bwrap",)
            plan = SimpleNamespace(unit="closed-test.service")
            pin = SimpleNamespace(
                entrypoint_relpath="claude", tree_sha256="a" * 64,
                claude_version=t2c_session_adapter.CLAUDE_WIRE_COUNT_VERSION,
            )
            snapshot = SimpleNamespace(binary_pin=pin, install_root=root, config_dir=root)
            unit_stopped = Mock()
            with (
                patch.object(t2c_egress_bridge, "prepare_t2c_namespace", return_value=plan) as prepare,
                patch.object(t2c_egress_bridge, "build_bridged_unit_launch",
                             return_value=(["fake-unit"], root / "launch.json", "", control_sock, nonce)),
                patch.object(t2c_egress_bridge, "make_unit_stopper", return_value=unit_stopped),
                patch.object(t2c_egress_bridge, "systemd_user_bus_env", return_value={}),
                patch.object(t2c_egress_bridge.subprocess, "Popen", return_value=Mock()),
            ):
                spawned = t2c_session_adapter._default_namespace_runner(
                    snapshot=snapshot,
                    entrypoint=root / "claude",
                    holder_argv=(str(root / "claude"),),
                    holder_env={
                        "CLAUDE_CODE_MAX_OUTPUT_TOKENS": "1024",
                        t2c_session_adapter.HOLDER_CUSTOM_HEADERS_ENV: t2c_session_adapter.HOLDER_CONNECTION_CLOSE_HEADER,
                    },
                    derived_cwd="/sandbox",
                    private_root=root,
                    allow_closed_live_route_for_testing=True,
                )
            cleanup.callback(spawned.close_control)
            self.assertTrue(prepare.call_args.kwargs.get("egress_bridge_required"))
            self.assertIsNotNone(spawned.on_turn_state)

            began = threading.Event()
            ended = threading.Event()
            killed = threading.Event()
            sent = []
            bridge = t2c_egress_bridge.ClaudeEgressBridge(host_view=_FakeHostView())
            cleanup.callback(bridge.close)
            send_json_line = t2c_egress_bridge._send_json_line

            def observe_control(sock, frame):
                sent.append(frame.get("type"))
                send_json_line(sock, frame)

            def begin_turn():
                bridge.begin_turn()
                began.set()

            def end_turn():
                bridge.end_turn()
                ended.set()

            observed_bridge = SimpleNamespace(
                begin_turn=begin_turn, end_turn=end_turn, close=bridge.close,
                revoke_all=bridge.revoke_all, start_listeners=bridge.start_listeners,
                revoke_and_snapshot=bridge.revoke_and_snapshot,
            )

            def drive_turn_and_stop():
                spawned.on_turn_state(True)
                self.assertTrue(began.wait(2.0), "starter missed turn begin")
                self.assertTrue(bridge.is_turn_active())
                spawned.on_turn_state(False)
                self.assertTrue(ended.wait(2.0), "starter missed turn end")
                self.assertFalse(bridge.is_turn_active())
                spawned.kill_fn()
                self.assertEqual(sent.count("revoke"), 1)
                self.assertTrue(killed.wait(2.0), "starter did not kill the holder")
                self.assertTrue(bridge._stop.is_set(), "starter did not revoke the bridge")
                self.assertEqual(unit_stopped.call_count, 1)
                return -9

            def fake_popen(_argv, *, close_fds, pass_fds):
                cleanup.callback(os.close, os.dup(pass_fds[1]))
                return proc

            # The fallback cleanup can call wait(timeout=...) if setup stops before release.
            def wait(timeout=None):
                return -9 if timeout is not None else drive_turn_and_stop()

            proc = SimpleNamespace(poll=lambda: None, kill=killed.set, wait=wait)
            with (
                patch.object(t2c_egress_bridge, "_verify_host_bwrap_before_start", return_value=argv),
                patch.object(t2c_egress_bridge.subprocess, "Popen", side_effect=fake_popen),
                patch.object(t2c_egress_bridge, "_read_bwrap_info_fd", return_value=os.getpid()),
                patch.object(t2c_egress_bridge, "_open_verified_child_netns",
                             side_effect=lambda *_: os.open(os.devnull, os.O_RDONLY)),
                # Missing cut evidence must trigger the explicit revoke on this control connection.
                patch.object(t2c_egress_bridge.BrokerControlServer, "query_egress_snapshot", return_value=None),
                patch.object(t2c_egress_bridge, "_send_json_line", side_effect=observe_control),
            ):
                result = t2c_egress_bridge.run_starter_session(
                    bwrap_argv=argv, control_sock=control_sock, control_nonce=nonce,
                    bridge_factory=lambda **_: observed_bridge, bind_fn=lambda _: [],
                )
            self.assertEqual(result, -9)


    def test_starter_requires_a_distinct_network_namespace_before_binding(self):
        from unittest.mock import Mock

        proc = Mock()
        proc.poll.return_value = None
        bind = Mock(side_effect=t2c_egress_bridge.EgressBridgeError("reached listener binding"))
        argv = ("/usr/bin/bwrap",)
        with (
            patch.object(t2c_egress_bridge, "_verify_host_bwrap_before_start", return_value=argv),
            patch.object(t2c_egress_bridge.subprocess, "Popen", return_value=proc),
            patch.object(t2c_egress_bridge, "_read_bwrap_info_fd", return_value=os.getpid()),
        ):
            with self.assertRaisesRegex(t2c_egress_bridge.EgressBridgeError, "bwrap_netns_not_isolated"):
                t2c_egress_bridge.run_starter_session(
                    bwrap_argv=argv, control_sock=Path("/unused"), control_nonce="ab" * 32, bind_fn=bind,
                )
        bind.assert_not_called()
        proc.kill.assert_called_once_with()


    def test_bridge_entry_refuses_untrusted_bwrap_before_any_spawn(self):
        spec = {"bwrap_argv": ["/usr/bin/bwrap"], "control_sock": "/unused", "control_nonce": "ab" * 32}
        output = io.StringIO()
        with (
            patch.object(t2c_egress_bridge, "load_verified_launch_spec", return_value=spec),
            patch.object(t2c_egress_bridge, "verify_trusted_bwrap_binary",
                         side_effect=t2c_launch.T2cRefusal("untrusted_bwrap_binary")),
            patch.object(t2c_egress_bridge.subprocess, "Popen", side_effect=OSError("offline spawn recorder")) as spawn,
            patch.object(sys, "stderr", output),
        ):
            self.assertEqual(t2c_egress_bridge.main(["/unused", "a" * 64]), 126)
        self.assertIn("untrusted_bwrap_binary", output.getvalue())
        spawn.assert_not_called()


    def test_bridge_entry_checks_bwrap_before_handing_off_to_the_starter(self):
        spec = {"bwrap_argv": ["/usr/bin/bwrap"], "control_sock": "/unused", "control_nonce": "ab" * 32}
        with (
            patch.object(t2c_egress_bridge, "load_verified_launch_spec", return_value=spec),
            patch.object(t2c_egress_bridge, "verify_trusted_bwrap_binary",
                         side_effect=t2c_launch.T2cRefusal("untrusted_bwrap_binary")),
            patch.object(t2c_egress_bridge, "run_starter_session", return_value=76) as starter,
            patch.object(sys, "stderr", io.StringIO()),
        ):
            self.assertEqual(t2c_egress_bridge.main(["/unused", "a" * 64]), 126)
        starter.assert_not_called()

    def test_starter_checks_bwrap_before_spawning_even_when_called_directly(self):
        with (
            patch.object(t2c_egress_bridge, "verify_trusted_bwrap_binary",
                         side_effect=t2c_launch.T2cRefusal("untrusted_bwrap_binary")),
            patch.object(
                t2c_egress_bridge.subprocess, "Popen",
                side_effect=t2c_launch.T2cRefusal("offline spawn recorder"),
            ) as spawn,
        ):
            with self.assertRaisesRegex(t2c_launch.T2cRefusal, "untrusted_bwrap_binary"):
                t2c_egress_bridge.run_starter_session(
                    bwrap_argv=("/usr/bin/bwrap",), control_sock=Path("/unused"), control_nonce="ab" * 32,
                )
        spawn.assert_not_called()

    def test_starter_passes_the_sealed_filter_to_bwrap(self):
        import fcntl

        get_seals = 1034  # Linux F_GET_SEALS, missing in some Python 3.12 builds.
        seen_argv = []
        seen_filter = None

        def capture_start(argv, *, close_fds, pass_fds):
            nonlocal seen_filter
            seen_argv.extend(argv)
            if "--seccomp" in argv:
                fd = int(argv[argv.index("--seccomp") + 1])
                if fd in pass_fds and os.path.isfile(f"/proc/self/fd/{fd}"):
                    seen_filter = (fcntl.fcntl(fd, get_seals), os.read(fd, 65536))
            raise RuntimeError("offline spawn recorder")

        argv = ("/usr/bin/bwrap",)
        with (
            patch.object(t2c_egress_bridge, "_verify_host_bwrap_before_start", return_value=argv),
            patch.object(t2c_egress_bridge.subprocess, "Popen", side_effect=capture_start),
        ):
            with self.assertRaisesRegex(RuntimeError, "offline spawn recorder"):
                t2c_egress_bridge.run_starter_session(
                    bwrap_argv=argv, control_sock=Path("/unused"), control_nonce="ab" * 32,
                )
        self.assertIn("--seccomp", seen_argv)
        self.assertEqual(seen_filter, (0x0F, t2c_namespace.build_t2c_holder_seccomp_bpf()))


    def test_bridge_entry_requires_the_launch_description_digest(self):
        with tempfile.TemporaryDirectory(prefix="oc-spec-") as directory:
            root = Path(directory)
            plan = root / "plan"
            plan.mkdir(mode=0o700)
            spec_path = plan / t2c_egress_bridge.LAUNCH_SPEC_NAME
            spec = {"bwrap_argv": ["/usr/bin/bwrap"], "control_sock": "/unused", "control_nonce": "ab" * 32}
            digest = t2c_egress_bridge._write_private_spec(spec_path, spec)
            wrong_digest = ("1" if digest[0] == "0" else "0") + digest[1:]
            output = io.StringIO()
            with (
                patch.object(t2c_egress_bridge, "_verify_host_bwrap_before_start", return_value=spec["bwrap_argv"]),
                patch.object(t2c_egress_bridge, "run_starter_session", return_value=0) as launch,
                patch.object(sys, "stderr", output),
            ):
                result = t2c_egress_bridge.main([str(spec_path), wrong_digest], allowed_root=root)
            self.assertEqual(result, 126)
            self.assertIn("launch_spec_digest_mismatch", output.getvalue())
            launch.assert_not_called()


    def test_control_broker_checks_peer_uid_before_authentication(self):
        with tempfile.TemporaryDirectory(prefix="oc-ctl-") as directory:
            path = Path(directory) / "control.sock"
            nonce = "ab" * 32
            broker = t2c_egress_bridge.BrokerControlServer(path, nonce)
            broker.start()
            broker._expected_uid = os.getuid() + 1
            client = t2c_egress_bridge.StarterControlClient(
                path, nonce, on_turn_state=lambda _: None, on_revoke=lambda: None,
            )
            try:
                connected = False
                try:
                    client.connect()
                except (OSError, t2c_egress_bridge.EgressBridgeError):
                    pass
                else:
                    connected = broker._connected.wait(1.0)
                self.assertFalse(connected)
            finally:
                client.close()
                broker.close()


    def test_pre_auth_cut_prevents_a_late_starter_from_opening_egress(self):
        with tempfile.TemporaryDirectory(prefix="oc-ctl-") as directory:
            path = Path(directory) / "control.sock"
            nonce = "ab" * 32
            broker = t2c_egress_bridge.BrokerControlServer(path, nonce)
            broker.start()
            self.addCleanup(broker.close)

            cut = broker.revoke_for_holder()
            self.assertIsNotNone(cut)
            self.assertTrue(cut.workers_drained)
            self.assertEqual(cut.message_connections, 0)
            self.assertIs(broker.revoke_for_holder(), cut)

            starter = t2c_egress_bridge.StarterControlClient(
                path, nonce, on_turn_state=lambda _: None, on_revoke=lambda: None,
            )
            self.addCleanup(starter.close)
            with self.assertRaisesRegex(t2c_egress_bridge.EgressBridgeError, "control_auth_eof"):
                starter.connect()
            self.assertFalse(broker._connected.is_set())

    def test_early_cut_leaves_another_authenticated_session_running(self):
        with tempfile.TemporaryDirectory(prefix="oc-ctl-") as directory:
            root = Path(directory)
            first = t2c_egress_bridge.BrokerControlServer(root / "one.sock", "ab" * 32)
            second = t2c_egress_bridge.BrokerControlServer(root / "two.sock", "cd" * 32)
            for broker in (first, second):
                broker.start()
                self.addCleanup(broker.close)
            client = t2c_egress_bridge.StarterControlClient(
                second.sock_path, "cd" * 32, on_turn_state=lambda _: None, on_revoke=self.fail,
                on_snapshot_egress=lambda revoke: t2c_egress_bridge.EgressActivitySnapshot(
                    0, 0, 0, 0, 0, 0, workers_drained=revoke, message_connections=0,
                ).to_dict(),
            )
            client.connect()
            self.addCleanup(client.close)
            self.assertEqual(first.revoke_for_holder().message_connections, 0)
            self.assertFalse(second.query_egress_snapshot().workers_drained)
            self.assertEqual(second.revoke_for_holder().message_connections, 0)

    def test_starter_publishes_final_count_on_natural_exit(self):
        with tempfile.TemporaryDirectory(prefix="oc-ctl-") as directory:
            path = Path(directory) / "control.sock"
            nonce = "ab" * 32
            broker = t2c_egress_bridge.BrokerControlServer(path, nonce)
            broker.start()
            self.addCleanup(broker.close)
            bwrap = unittest.mock.Mock()
            bwrap.poll.return_value = None
            bwrap.wait.return_value = 0

            def spawn(_argv, **kwargs):
                self.addCleanup(os.close, os.dup(kwargs["pass_fds"][1]))
                return bwrap

            with (
                patch.object(t2c_egress_bridge, "_verify_host_bwrap_before_start", return_value=["/usr/bin/bwrap"]),
                patch.object(t2c_egress_bridge.subprocess, "Popen", side_effect=spawn),
                patch.object(t2c_egress_bridge, "_read_bwrap_info_fd", return_value=123),
                patch.object(t2c_egress_bridge, "_open_verified_child_netns",
                             side_effect=lambda *_: os.open(os.devnull, os.O_RDONLY)),
            ):
                result = t2c_egress_bridge.run_starter_session(
                    bwrap_argv=["/usr/bin/bwrap"], control_sock=path, control_nonce=nonce,
                    bridge_factory=lambda **kw: t2c_egress_bridge.ClaudeEgressBridge(host_view=_FakeHostView(), **kw),
                    bind_fn=lambda _: [],
                )
            self.assertEqual(result, 0)
            broker._thread.join(timeout=2.0)
            self.assertFalse(broker._thread.is_alive())
            cut = broker.revoke_for_holder()
            self.assertIsNotNone(cut)
            self.assertTrue(cut.workers_drained)
            self.assertEqual(cut.message_connections, 0)
            bwrap.kill.assert_not_called()

    def test_late_final_snapshot_is_read_once_before_cut_returns(self):
        control = t2c_egress_bridge.BrokerControlServer(Path("/unused"), "ab" * 32)
        control._connected.set()
        release = threading.Event()
        snapshot = t2c_egress_bridge.EgressActivitySnapshot(3, 11_000, 0, 0, 0, 0, workers_drained=True, message_connections=3)

        def read_buffered_final():
            if release.wait(timeout=1.0):
                control._handle_control_event({"type": "egress_snapshot", "final": True, "snapshot": snapshot.to_dict()})

        reader = threading.Thread(target=read_buffered_final, daemon=True)
        control._thread = reader
        reader.start()
        join = reader.join

        def finish_reading(timeout):
            release.set()
            join(timeout)

        try:
            with (
                patch.object(reader, "join", side_effect=finish_reading) as grace,
                patch.object(control, "query_egress_snapshot", return_value=None) as query,
                patch.object(control, "send_revoke") as revoke,
            ):
                self.assertEqual(control.revoke_for_holder(), snapshot)
                self.assertEqual(control.revoke_for_holder(), snapshot)
            query.assert_called_once_with(revoke=True)
            grace.assert_called_once_with(timeout=t2c_egress_bridge._FINAL_SNAPSHOT_GRACE_S)
            revoke.assert_not_called()
        finally:
            release.set()
            join(1.0)

    def test_late_final_snapshot_grace_uses_the_existing_rpc_deadline(self):
        control = t2c_egress_bridge.BrokerControlServer(Path("/unused"), "ab" * 32)
        control._connected.set()
        control._thread = reader = unittest.mock.Mock()
        with (
            patch.object(t2c_egress_bridge.time, "monotonic", side_effect=[0.0, t2c_egress_bridge._SNAPSHOT_TIMEOUT_S]),
            patch.object(control, "query_egress_snapshot", return_value=None),
            patch.object(control, "send_revoke") as revoke,
        ):
            self.assertIsNone(control.revoke_for_holder())
        reader.join.assert_not_called()
        revoke.assert_called_once_with()

    def test_final_egress_is_not_written_if_control_closes_during_capture(self):
        client_sock, peer = socket.socketpair()
        starter = None

        def capture(revoke):
            self.assertTrue(revoke)
            starter.close()
            return t2c_egress_bridge.EgressActivitySnapshot(0, 0, 0, 0, 0, 0, workers_drained=True).to_dict()

        with client_sock, peer:
            starter = t2c_egress_bridge.StarterControlClient(
                Path("/unused"), "ab" * 32, on_turn_state=lambda _: None, on_revoke=self.fail,
                on_snapshot_egress=capture,
            )
            starter._sock = client_sock
            with patch.object(t2c_egress_bridge, "_send_json_line") as send:
                starter.publish_final_egress()
            send.assert_not_called()
            self.assertEqual(peer.recv(1), b"")

    def test_starter_closes_bound_listeners_if_bridge_creation_fails(self):
        argv = ["/usr/bin/bwrap"]
        bwrap = unittest.mock.Mock()
        bwrap.poll.return_value = None
        listener = unittest.mock.Mock()
        failure = t2c_egress_bridge.EgressBridgeError("injected bridge creation failure")
        with (
            patch.object(t2c_egress_bridge, "_verify_host_bwrap_before_start", return_value=argv),
            patch.object(t2c_egress_bridge.subprocess, "Popen", return_value=bwrap),
            patch.object(t2c_egress_bridge, "_read_bwrap_info_fd", return_value=123),
            patch.object(t2c_egress_bridge, "_open_verified_child_netns",
                         side_effect=lambda *_: os.open(os.devnull, os.O_RDONLY)),
            self.assertRaisesRegex(t2c_egress_bridge.EgressBridgeError, "injected bridge creation failure"),
        ):
            t2c_egress_bridge.run_starter_session(
                bwrap_argv=argv, control_sock=Path("/unused"), control_nonce="ab" * 32,
                bridge_factory=unittest.mock.Mock(side_effect=failure), bind_fn=lambda _: [("api.anthropic.com", listener)],
            )
        listener.close.assert_called_once_with()
        bwrap.kill.assert_called_once_with()
        bwrap.wait.assert_called_once_with(timeout=5.0)

    def test_control_starter_checks_peer_uid_before_authentication(self):
        with tempfile.TemporaryDirectory(prefix="oc-ctl-") as directory:
            path = Path(directory) / "control.sock"
            nonce = "ab" * 32
            broker = t2c_egress_bridge.BrokerControlServer(path, nonce)
            broker.start()
            client = t2c_egress_bridge.StarterControlClient(
                path, nonce, on_turn_state=lambda _: None, on_revoke=lambda: None, expected_uid=os.getuid() + 1,
            )
            try:
                with self.assertRaisesRegex(PermissionError, "unexpected peer uid"):
                    client.connect()
                self.assertFalse(broker._connected.is_set())
            finally:
                client.close()
                broker.close()


if __name__ == "__main__":
    unittest.main()
