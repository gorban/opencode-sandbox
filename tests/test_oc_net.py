"""Comprehensive unit tests for tools/oc_net.py (100% statement and branch coverage)."""

from __future__ import annotations

import contextlib
import io
import json
import os
from pathlib import Path
import runpy
import shlex
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

from tools import host_tools
from tools import oc_net


def _cp(stdout: bytes = b"", stderr: bytes = b"", returncode: int = 0) -> subprocess.CompletedProcess[bytes]:
    return subprocess.CompletedProcess(args=["stub"], returncode=returncode, stdout=stdout, stderr=stderr)


def _write_proc_entry(
    proc_root: Path,
    pid: int,
    *,
    euid: int,
    starttime: int = 12345,
    argv: list[str] | None = None,
    exe_target: Path | None = None,
    ns_net_target: Path | None = None,
) -> Path:
    pdir = proc_root / str(pid)
    pdir.mkdir(parents=True, exist_ok=True)
    (pdir / "status").write_text(f"Name:\tpasta\nUid:\t{euid}\t{euid}\t{euid}\t{euid}\n", encoding="ascii")
    fields = ["S"] + ["0"] * 18 + [str(starttime)]
    (pdir / "stat").write_text(f"{pid} (proc name) {' '.join(fields)}\n", encoding="ascii")
    if argv is not None:
        (pdir / "cmdline").write_bytes(b"\x00".join(a.encode("utf-8") for a in argv) + b"\x00")
    if exe_target is not None:
        os.symlink(str(exe_target), pdir / "exe")
    if ns_net_target is not None:
        ns_dir = pdir / "ns"
        ns_dir.mkdir(exist_ok=True)
        os.symlink(str(ns_net_target), ns_dir / "net")
    return pdir


def _setup_fake_netns(tmp: Path, uid: int) -> tuple[Path, Path, Path]:
    run_user = tmp / "run_user"
    rt_dir = run_user / str(uid)
    netns_dir = rt_dir / "netns"
    netns_dir.mkdir(parents=True, mode=0o755)
    os.chmod(rt_dir, 0o700)
    os.chmod(netns_dir, 0o755)
    key = netns_dir / "netns-abc123"
    key.write_bytes(b"ns")
    os.chmod(key, 0o600)
    return run_user, rt_dir, key


class ValidationAndRenderingTests(unittest.TestCase):
    def test_instance_and_pod_validation(self) -> None:
        self.assertTrue(oc_net.is_valid_named_instance("a"))
        self.assertTrue(oc_net.is_valid_named_instance("feat-a"))
        self.assertTrue(oc_net.is_valid_named_instance("a" * 24))
        for bad in ("default", "agent", "chromium", "chrome", "postgres", "pg",
                    "dind", "home", "openai-relay", "openai-home", "relay",
                    "relay-1", "relay-99", "a" * 25, "Feat", "-a", "a-", "a_b", ""):
            self.assertFalse(oc_net.is_valid_named_instance(bad), bad)
        self.assertFalse(oc_net.is_valid_named_instance(123))  # type: ignore[arg-type]

        oc_net.validate_pod_and_instance("oc", "default")
        oc_net.validate_pod_and_instance("oc-feat-a", "feat-a")
        with self.assertRaises(oc_net.NetValidationError):
            oc_net.validate_pod_and_instance("oc-default", "default")
        with self.assertRaises(oc_net.NetValidationError):
            oc_net.validate_pod_and_instance("oc-relay-1", "relay-1")
        with self.assertRaises(oc_net.NetValidationError):
            oc_net.validate_pod_and_instance("oc-other", "feat-a")

        self.assertEqual(oc_net.validate_pod_name("oc"), "default")
        self.assertEqual(oc_net.validate_pod_name("oc-feat-a"), "feat-a")
        for bad_pod in ("oc-default", "oc-relay", "other"):
            with self.assertRaises(oc_net.NetValidationError):
                oc_net.validate_pod_name(bad_pod)

        self.assertEqual(oc_net.validate_instance_hostname("default"), "oc-sandbox.internal")
        self.assertEqual(oc_net.validate_instance_hostname("feat-a"), "feat-a.oc-sandbox.internal")
        with self.assertRaises(oc_net.NetValidationError):
            oc_net.validate_instance_hostname("relay-1")

    def test_addr_and_ports_and_rendering(self) -> None:
        self.assertIsNone(oc_net.RELAY_NAME_RE.match("relay-\u0661"))
        self.assertEqual(oc_net.parse_loopback_addr("127.0.1.2"), 2)
        self.assertEqual(oc_net.parse_loopback_addr("127.0.1.254"), 254)
        for bad in (
            123, "127.0.1.0", "127.0.1.1", "127.0.1.255",
            "127.0.1.02", "127.0.0.2", "127.0.1.\u0661\u0660", "127.0.1.1\u0660",
        ):
            with self.assertRaises(oc_net.NetValidationError):
                oc_net.parse_loopback_addr(bad)

        self.assertEqual(oc_net.parse_host_excluded_ports(None), (1716, 3389, 5355))
        self.assertEqual(oc_net.parse_host_excluded_ports(""), ())
        self.assertEqual(oc_net.parse_host_excluded_ports("none"), ())
        self.assertEqual(oc_net.parse_host_excluded_ports(" 9000, 8080 "), (8080, 9000))
        for bad_raw in ("080", "abc", "80,,90", "0", "70000"):
            with self.assertRaises(oc_net.NetValidationError):
                oc_net.parse_host_excluded_ports(bad_raw)

        with self.assertRaises(oc_net.NetValidationError):
            oc_net.parse_port_int(True)
        with self.assertRaises(oc_net.NetValidationError):
            oc_net.parse_port_int(0)

        excl = oc_net.build_excluded_ports()
        self.assertTrue(oc_net.MANDATORY_EXCLUDED_PORTS.issubset(excl))
        self.assertTrue(oc_net.DEFAULT_HOST_SERVICE_EXCLUDED_PORTS.issubset(excl))
        self.assertEqual(oc_net.coalesce_port_ranges([]), [])
        self.assertEqual(
            oc_net.coalesce_port_ranges(excl),
            ["1716", "3389", "5355", "5432", "8401-8416", "9222"],
        )
        self.assertEqual(
            oc_net.pasta_spec("127.0.1.2", excl),
            "127.0.1.2/~1716,~3389,~5355,~5432,~8401-8416,~9222,auto",
        )
        rules = oc_net.render_nft_rules("127.0.1.2", excl)
        self.assertIn("ip daddr 127.0.1.2 tcp dport != { 1716, 3389, 5355, 5432, 8401-8416, 9222 } redirect", rules)
        self.assertIn("ip daddr 127.0.1.0/24 ip daddr != 127.0.1.2 reject", rules)
        with self.assertRaises(oc_net.NetValidationError):
            oc_net.pasta_spec("127.0.1.2", (5432, 9222))
        with self.assertRaises(oc_net.NetValidationError):
            oc_net.render_nft_rules("127.0.1.2", (5432, 9222))

        self.assertEqual(oc_net.parse_expected_ports(["18080:3000", " 18081:4000 "]), ((18080, 3000), (18081, 4000)))
        for bad_map in ("", "18080", "a:3000", "18080:0", "08080:3000", "9222:9222", "8401:8401", "18080:8416"):
            with self.assertRaises(oc_net.NetValidationError):
                oc_net.parse_expected_ports([bad_map])
        self.assertEqual(oc_net.parse_ports_csv(""), ())
        self.assertEqual(oc_net.parse_ports_csv("18080:3000,18081:4000"), ((18080, 3000), (18081, 4000)))
        for bad_csv in ("none", ",", "18080:3000,", ",18080:3000", "18080:3000,,18081:4000", "9222:9222"):
            with self.assertRaises(oc_net.NetValidationError):
                oc_net.parse_ports_csv(bad_csv)

    def test_atomic_write_and_clean_env(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            target = Path(td) / "file.txt"
            oc_net.atomic_write_private(target, b"hello", mode=0o600)
            self.assertEqual(target.read_bytes(), b"hello")
            with mock.patch("tools.oc_net.os.replace", side_effect=OSError("boom")):
                with self.assertRaises(OSError):
                    oc_net.atomic_write_private(target, b"bad")
            self.assertEqual(list(Path(td).iterdir()), [target])
        env = oc_net._clean_host_env({"HOME": "/home/x", "XDG_RUNTIME_DIR": "/run\nbad", "OTHER": "1"})
        self.assertEqual(env, {"PATH": "/usr/bin:/bin", "HOME": "/home/x"})


class PodQueryAndProcTests(unittest.TestCase):
    def test_query_sandbox_pods_paths(self) -> None:
        self.assertEqual(oc_net.query_sandbox_pods({}, runner=lambda *a, **k: _cp(b"  ")), {})
        payload = json.dumps([
            {"Name": "unrelated", "Status": "Running", "Labels": {}},
            {"Name": "oc", "Status": "Running", "Labels": {"oc.sandbox": "1", "oc.instance": "default", "oc.addr": "127.0.1.2", "oc.podcfg": "v2|addr=127.0.1.2", "extra": 5}},
            {"Name": "oc-old", "Status": "Exited", "Labels": {"oc.sandbox": "1", "oc.instance": "old", "oc.podcfg": "v1|"}},
        ]).encode("utf-8")
        pods = oc_net.query_sandbox_pods({}, runner=lambda *a, **k: _cp(payload))
        self.assertEqual(set(pods), {"oc", "oc-old"})
        self.assertEqual(pods["oc"].addr, "127.0.1.2")
        self.assertIsNone(pods["oc-old"].addr)

        with self.assertRaises(oc_net.NetConflictError):
            oc_net.query_sandbox_pods({}, runner=mock.Mock(side_effect=OSError("no podman")))
        with self.assertRaises(oc_net.NetConflictError):
            oc_net.query_sandbox_pods({}, runner=lambda *a, **k: _cp(b"", b"err", 1))
        with self.assertRaises(oc_net.NetConflictError):
            oc_net.query_sandbox_pods({}, runner=lambda *a, **k: _cp(b"x" * (oc_net.PODMAN_STDOUT_LIMIT + 1)))
        with self.assertRaises(oc_net.NetConflictError):
            oc_net.query_sandbox_pods({}, runner=lambda *a, **k: _cp(b"\xff"))
        with self.assertRaises(oc_net.NetConflictError):
            oc_net.query_sandbox_pods({}, runner=lambda *a, **k: _cp(b"{bad"))
        with self.assertRaises(oc_net.NetConflictError):
            oc_net.query_sandbox_pods({}, runner=lambda *a, **k: _cp(b"{}"))

        bad_lists = [
            ["not-a-dict"],
            [{"Name": "oc", "Status": "Running", "Labels": []}],
            [{"Name": 1, "Status": "Running", "Labels": {"oc.sandbox": "1"}}],
            [{"Name": "oc-bad", "Status": "Running", "Labels": {"oc.sandbox": "1", "oc.instance": "default"}}],
            [{"Name": "oc", "Status": "Running", "Labels": {"oc.sandbox": "1", "oc.instance": "default", "oc.podcfg": "v2|"}}],
            [{"Name": "oc", "Status": "Running", "Labels": {"oc.sandbox": "1", "oc.instance": "default", "oc.addr": "127.0.1.1"}}],
            [
                {"Name": "oc", "Status": "Running", "Labels": {"oc.sandbox": "1", "oc.instance": "default", "oc.addr": "127.0.1.2"}},
                {"Name": "oc", "Status": "Running", "Labels": {"oc.sandbox": "1", "oc.instance": "default", "oc.addr": "127.0.1.3"}},
            ],
            [
                {"Name": "oc", "Status": "Running", "Labels": {"oc.sandbox": "1", "oc.instance": "default", "oc.addr": "127.0.1.2"}},
                {"Name": "oc-a", "Status": "Running", "Labels": {"oc.sandbox": "1", "oc.instance": "a", "oc.addr": "127.0.1.2"}},
            ],
        ]
        for bad_list in bad_lists:
            raw = json.dumps(bad_list).encode("utf-8")
            with self.assertRaises(oc_net.NetConflictError):
                oc_net.query_sandbox_pods({}, runner=lambda *a, raw=raw, **k: _cp(raw))

    def test_proc_readers_and_verify_lock_holder(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            uid = os.geteuid()
            _write_proc_entry(root, 42, euid=uid, starttime=777)
            self.assertEqual(oc_net.read_proc_euid(root / "42" / "status"), uid)
            self.assertEqual(oc_net.read_proc_starttime(root / "42" / "stat"), 777)
            self.assertTrue(oc_net.is_process_alive(42, 777, uid, proc_root=root))
            self.assertFalse(oc_net.is_process_alive(1, 777, uid, proc_root=root))
            self.assertFalse(oc_net.is_process_alive(42, 778, uid, proc_root=root))
            self.assertFalse(oc_net.is_process_alive(42, 777, uid + 1, proc_root=root))
            self.assertFalse(oc_net.is_process_alive(999, 777, uid, proc_root=root))

            bad_status = root / "bad_status"
            bad_status.write_text("Name:\tx\n", encoding="ascii")
            with self.assertRaises(oc_net.NetVerifyError):
                oc_net.read_proc_euid(bad_status)
            bad_status.write_text("Uid:\tbad\n", encoding="ascii")
            with self.assertRaises(oc_net.NetVerifyError):
                oc_net.read_proc_euid(bad_status)
            with self.assertRaises(oc_net.NetVerifyError):
                oc_net.read_proc_euid(root / "missing")

            bad_stat = root / "bad_stat"
            bad_stat.write_text("no-paren", encoding="ascii")
            with self.assertRaises(oc_net.NetVerifyError):
                oc_net.read_proc_starttime(bad_stat)
            bad_stat.write_text("1 (x) S 0 0\n", encoding="ascii")
            with self.assertRaises(oc_net.NetVerifyError):
                oc_net.read_proc_starttime(bad_stat)
            with self.assertRaises(oc_net.NetVerifyError):
                oc_net.read_proc_starttime(root / "missing_stat")

            lock_path = root / "addr.lock"
            lock_path.write_bytes(b"")
            os.chmod(lock_path, 0o600)
            st = os.lstat(lock_path)
            pdir = root / "42"
            (pdir / "fd").mkdir()
            (pdir / "fdinfo").mkdir()
            other = root / "other"
            other.write_bytes(b"")
            os.symlink(str(other), pdir / "fd" / "3")
            os.symlink(str(root / "gone"), pdir / "fd" / "4")
            (pdir / "fd" / "nonnum").write_text("", encoding="ascii")
            os.symlink(str(lock_path), pdir / "fd" / "5")
            (pdir / "fdinfo" / "5").write_text(
                f"pos:\t0\nlock:\t1: FLOCK ADVISORY WRITE 42 00:00:{st.st_ino} 0 EOF\n",
                encoding="ascii",
            )
            oc_net.verify_lock_holder(lock_path, 42, proc_root=root, euid=uid)

            (pdir / "fdinfo" / "5").write_text("pos:\t0\n", encoding="ascii")
            with self.assertRaises(oc_net.NetConflictError):
                oc_net.verify_lock_holder(lock_path, 42, proc_root=root, euid=uid)
            with self.assertRaises(oc_net.NetConflictError):
                oc_net.verify_lock_holder(lock_path, 1, proc_root=root, euid=uid)
            with self.assertRaises(oc_net.NetConflictError):
                oc_net.verify_lock_holder(root / "absent.lock", 42, proc_root=root, euid=uid)
            with self.assertRaises(oc_net.NetConflictError):
                oc_net.verify_lock_holder(lock_path, 42, proc_root=root, euid=uid + 1)

            os.chmod(lock_path, 0o644)
            with self.assertRaises(oc_net.NetConflictError):
                oc_net.verify_lock_holder(lock_path, 42, proc_root=root, euid=uid)
            os.chmod(lock_path, 0o600)

            _write_proc_entry(root, 43, euid=uid + 1)
            with self.assertRaises(oc_net.NetConflictError):
                oc_net.verify_lock_holder(lock_path, 43, proc_root=root, euid=uid)

            _write_proc_entry(root, 44, euid=uid)
            with self.assertRaises(oc_net.NetConflictError):
                oc_net.verify_lock_holder(lock_path, 44, proc_root=root, euid=uid)


class AddrLifecycleTests(unittest.TestCase):
    def _env(self, home: Path) -> tuple[Path, Path, dict[str, str]]:
        sb = home / "opencode-sandbox"
        sb.mkdir(parents=True, exist_ok=True)
        net_dir = home / ".local" / "share" / "oc-sandbox" / "net"
        return sb, net_dir, {"HOME": str(home)}

    def test_corrupt_addrs_json_refused_intact(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            home = Path(td)
            _, net_dir, _ = self._env(home)
            net_dir.mkdir(parents=True, mode=0o700)
            os.chmod(net_dir, 0o700)
            rec = net_dir / oc_net.ADDR_RECORD_FILE
            bad_payloads = [
                b"{bad json",
                b'{"version": 2, "entries": {}}',
                b'{"version": 1, "entries": {}, "extra": 1}',
                b'{"version": 1, "entries": {"oc": "bad"}}',
                b'{"version": 1, "entries": {"oc": {"addr": "127.0.1.2", "state": "bound", "x": 1}}}',
                b'{"version": 1, "entries": {"oc": {"addr": "127.0.1.2", "state": "bogus"}}}',
                b'{"version": 1, "entries": {"oc": {"addr": "127.0.1.2", "state": "reserved", "owner_pid": 1, "owner_starttime": 0}}}',
                b'{"version": 1, "entries": {"oc": {"addr": "127.0.1.2", "state": "bound"}, "oc-a": {"addr": "127.0.1.2", "state": "bound"}}}',
            ]
            for raw in bad_payloads:
                rec.write_bytes(raw)
                os.chmod(rec, 0o600)
                with self.assertRaises(oc_net.NetError):
                    oc_net.load_addr_records(net_dir)
                self.assertEqual(rec.read_bytes(), raw)

    def test_allocate_commit_abort_release_and_capacity(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            home = Path(td)
            sb, net_dir, env = self._env(home)
            proc_root = home / "proc"
            uid = os.geteuid()
            _write_proc_entry(proc_root, 100, euid=uid, starttime=1000)
            _write_proc_entry(proc_root, 200, euid=uid, starttime=2000)

            pods: dict[str, oc_net.PodRecord] = {
                "oc-stopped": oc_net.PodRecord("oc-stopped", "stopped", "127.0.1.2", "v2|", "Exited"),
                "oc-legacy": oc_net.PodRecord("oc-legacy", "legacy", None, "v1|", "Running"),
            }
            ctx = oc_net.AllocContext(net_dir, "oc-a", "a", sb, env, 100, 1000, proc_root=proc_root)
            addr_a = oc_net.allocate_addr(ctx, pod_query=lambda *a, **k: pods)
            self.assertEqual(addr_a, "127.0.1.3")
            # Same owner reusing its own live reservation succeeds.
            self.assertEqual(oc_net.allocate_addr(ctx, pod_query=lambda *a, **k: pods), "127.0.1.3")
            # Different live owner for same pod fails closed!
            ctx_other = oc_net.AllocContext(net_dir, "oc-a", "a", sb, env, 200, 2000, proc_root=proc_root)
            with self.assertRaises(oc_net.NetConflictError):
                oc_net.allocate_addr(ctx_other, pod_query=lambda *a, **k: pods)
            # Invalid owner identity fails.
            with self.assertRaises(oc_net.NetValidationError):
                oc_net.allocate_addr(
                    oc_net.AllocContext(net_dir, "oc-a", "a", sb, env, 1, 0, proc_root=proc_root),
                    pod_query=lambda *a, **k: pods,
                )

            # Another pod allocates .4 while oc-a's live reservation on .3 is preserved.
            ctx_b = oc_net.AllocContext(net_dir, "oc-b", "b", sb, env, 200, 2000, proc_root=proc_root)
            self.assertEqual(oc_net.allocate_addr(ctx_b, pod_query=lambda *a, **k: pods), "127.0.1.4")

            # Live reservation conflicting with existing pod fails closed.
            pods_conflict = dict(pods)
            pods_conflict["oc-c"] = oc_net.PodRecord("oc-c", "c", "127.0.1.3", "v2|", "Running")
            with self.assertRaises(oc_net.NetConflictError):
                oc_net.allocate_addr(ctx_b, pod_query=lambda *a, **k: pods_conflict)

            # Commit with wrong owner or unreserved addr fails; commit with owner succeeds.
            with self.assertRaises(oc_net.NetConflictError):
                oc_net.commit_addr_bound(ctx_other, "127.0.1.3")
            with self.assertRaises(oc_net.NetConflictError):
                oc_net.commit_addr_bound(ctx, "127.0.1.9")
            oc_net.commit_addr_bound(ctx, "127.0.1.3")
            # Re-committing already bound succeeds idempotently.
            oc_net.commit_addr_bound(ctx, "127.0.1.3")
            # Re-allocating an existing bound pod reuses its address.
            pods_with_a = dict(pods)
            pods_with_a["oc-a"] = oc_net.PodRecord("oc-a", "a", "127.0.1.3", "v2|", "Running")
            self.assertEqual(oc_net.allocate_addr(ctx, pod_query=lambda *a, **k: pods_with_a), "127.0.1.3")

            # Dead reservation & orphaned bound entry get reclaimed.
            oc_net.save_addr_records(net_dir, {
                "oc-dead": {"addr": "127.0.1.5", "state": "reserved", "owner_pid": 999999, "owner_starttime": 1},
                "oc-orphan": {"addr": "127.0.1.6", "state": "bound"},
            })
            self.assertEqual(oc_net.allocate_addr(ctx, pod_query=lambda *a, **k: pods), "127.0.1.3")

            # Abort reservation: fails if pod exists, no-op if mismatched owner, clears own reservation.
            with self.assertRaises(oc_net.NetConflictError):
                oc_net.abort_addr_reservation(ctx, pod_query=lambda *a, **k: pods_with_a)
            oc_net.abort_addr_reservation(ctx_other, pod_query=lambda *a, **k: {})
            self.assertIn("oc-a", oc_net.load_addr_records(net_dir))
            oc_net.abort_addr_reservation(ctx, pod_query=lambda *a, **k: {})
            self.assertNotIn("oc-a", oc_net.load_addr_records(net_dir))

            # Release addr: absent dir no-op, refuses while pod exists, removes entry & pasta conf.
            oc_net.release_addr(home / "no-such-net", "oc-a", sb, env, pod_query=lambda *a, **k: {})
            conf = oc_net.write_pasta_override(net_dir, "oc-a", "127.0.1.3", oc_net.build_excluded_ports(), sb, env)
            self.assertTrue(conf.exists())
            oc_net.allocate_addr(ctx, pod_query=lambda *a, **k: {})
            with self.assertRaises(oc_net.NetConflictError):
                oc_net.release_addr(net_dir, "oc-a", sb, env, pod_query=lambda *a, **k: pods_with_a)
            oc_net.release_addr(net_dir, "oc-a", sb, env, pod_query=lambda *a, **k: {})
            self.assertFalse(conf.exists())
            # Release again when absent is a clean no-op.
            oc_net.release_addr(net_dir, "oc-a", sb, env, pod_query=lambda *a, **k: {})
            # Refuses unlinking symlink pasta conf.
            os.symlink("/etc/hosts", conf)
            with self.assertRaises(oc_net.NetConflictError):
                oc_net.release_addr(net_dir, "oc-a", sb, env, pod_query=lambda *a, **k: {})
            conf.unlink()

            # Capacity exhaustion across all 253 slots.
            full_pods = {
                f"oc-p{i}": oc_net.PodRecord(f"oc-p{i}", f"p{i}", f"127.0.1.{i}", "v2|", "Running")
                for i in range(oc_net.ADDR_MIN_HOST, oc_net.ADDR_MAX_HOST + 1)
            }
            with self.assertRaises(oc_net.NetCapacityError):
                oc_net.allocate_addr(ctx, pod_query=lambda *a, **k: full_pods)

    def test_lock_holder_and_hold_addr_lock(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            home = Path(td)
            sb, net_dir, env = self._env(home)
            proc_root = home / "proc"
            uid = os.geteuid()
            net_dir.mkdir(parents=True, mode=0o700)
            os.chmod(net_dir, 0o700)
            lock_path = net_dir / oc_net.ADDR_LOCK_FILE
            lock_path.write_bytes(b"")
            os.chmod(lock_path, 0o600)
            st = os.lstat(lock_path)
            pdir = _write_proc_entry(proc_root, 55, euid=uid, starttime=555)
            (pdir / "fd").mkdir()
            (pdir / "fdinfo").mkdir()
            os.symlink(str(lock_path), pdir / "fd" / "3")
            (pdir / "fdinfo" / "3").write_text(
                f"lock:\t1: FLOCK ADVISORY WRITE 55 00:00:{st.st_ino} 0 EOF\n",
                encoding="ascii",
            )
            ctx = oc_net.AllocContext(
                net_dir, "oc-a", "a", sb, env, 55, 555, lock_holder_pid=55, proc_root=proc_root
            )
            addr = oc_net.allocate_addr(ctx, pod_query=lambda *a, **k: {})
            oc_net.commit_addr_bound(ctx, addr)
            oc_net.abort_addr_reservation(ctx, pod_query=lambda *a, **k: {})

            # Test hold_addr_lock exiting on EOF (after a non-EOF byte) and on parent_pid mismatch.
            r_fd, w_fd = os.pipe()
            os.write(w_fd, b"x")
            os.close(w_fd)
            with os.fdopen(r_fd, "rb") as stream, mock.patch("sys.stdout", new_callable=io.StringIO) as out:
                rc = oc_net.hold_addr_lock(net_dir, sb, env, stdin_stream=stream)
                self.assertEqual(rc, 0)
                self.assertTrue(out.getvalue().startswith(f"LOCKED {os.getpid()} "))

            r_fd2, w_fd2 = os.pipe()
            try:
                with os.fdopen(r_fd2, "rb") as stream2, mock.patch("sys.stdout", new_callable=io.StringIO):
                    rc2 = oc_net.hold_addr_lock(
                        net_dir, sb, env, parent_pid=os.getppid() + 1, stdin_stream=stream2
                    )
                    self.assertEqual(rc2, 0)
            finally:
                os.close(w_fd2)


class PastaAndNetfilterTests(unittest.TestCase):
    def test_parse_pasta_forwarding_flags(self) -> None:
        flags = oc_net.parse_pasta_forwarding_flags([
            "/usr/bin/pasta", "--config-net", "--quiet", "--host-lo-to-ns-lo",
            "--no-map-gw", "-q", "-4", "--pid", "/run/user/1000/p.pid",
            "--userns=/proc/100/ns/user", "-P/run/user/1000/p2.pid", "-I", "eth0",
            "-t", "127.0.1.2/~5432,auto", "-t127.0.0.1/18080-18080:3000-3000",
            "--tcp-ns=none", "-qTnone", "--udp-ports", "none", "-Unone",
            "--netns=/run/user/1000/netns/x",
        ])
        self.assertTrue(flags.host_lo_to_ns_lo)
        self.assertTrue(flags.no_map_gw)
        self.assertEqual(flags.tcp_ns, ("none", "none"))
        self.assertEqual(flags.udp_ports, ("none",))
        self.assertEqual(flags.udp_ns, ("none",))
        self.assertEqual(flags.netns, ("/run/user/1000/netns/x",))
        self.assertEqual(len(flags.tcp_ports), 2)

        for bad_argv in (
            ["pasta", "--", "sh"],
            ["pasta", "positional"],
            ["pasta", "-"],
            ["pasta", "--tcp-ports="],
            ["pasta", "--tcp-ports"],
            ["pasta", "-t"],
            ["pasta", "-qT"],
            ["pasta", "--netns", "/a", "--netns", "/b"],
            ["pasta", "--other=1"],
            ["pasta", "--config-net=1"],
            ["pasta", "--pid"],
            ["pasta", "--pid="],
            ["pasta", "-P"],
            ["pasta", "-qP"],
            ["pasta", "-Z"],
        ):
            with self.assertRaises(oc_net.NetVerifyError):
                oc_net.parse_pasta_forwarding_flags(bad_argv)

    def test_host_netns_and_pasta_exe_and_verify_pasta_proc(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            uid = os.geteuid()
            run_user, rt_dir, key = _setup_fake_netns(tmp, uid)
            sb_roots = (tmp / "sb",)

            self.assertEqual(
                oc_net.validate_host_netns_path(str(key), uid, sb_roots, run_user_root=run_user),
                (key, "netns-abc123"),
            )
            with self.assertRaises(oc_net.NetVerifyError):
                oc_net.validate_host_netns_path("bad\x00path", uid, sb_roots, run_user_root=run_user)
            with self.assertRaises(oc_net.NetVerifyError):
                oc_net.validate_host_netns_path("/tmp/other", uid, sb_roots, run_user_root=run_user)
            sym_key = rt_dir / "netns" / "sym"
            os.symlink(str(key), sym_key)
            with self.assertRaises(oc_net.NetVerifyError):
                oc_net.validate_host_netns_path(str(sym_key), uid, sb_roots, run_user_root=run_user)
            with mock.patch("tools.host_tools.trusted_walk", return_value=host_tools.WalkResult(rt_dir / "netns", tmp / "other", ())):
                with self.assertRaises(oc_net.NetVerifyError):
                    oc_net.validate_host_netns_path(str(key), uid, sb_roots, run_user_root=run_user)

            os.chmod(rt_dir, 0o755)
            with self.assertRaises(oc_net.NetVerifyError):
                oc_net.validate_host_netns_path(str(key), uid, sb_roots, run_user_root=run_user)
            os.chmod(rt_dir, 0o700)
            os.chmod(rt_dir / "netns", 0o775)
            with self.assertRaises(oc_net.NetVerifyError):
                oc_net.validate_host_netns_path(str(key), uid, sb_roots, run_user_root=run_user)
            os.chmod(rt_dir / "netns", 0o755)

            fake_pasta = tmp / "pasta"
            fake_pasta.write_bytes(b"elf")
            os.chmod(fake_pasta, 0o755)
            exe_link = tmp / "exe"
            os.symlink(str(fake_pasta), exe_link)
            self.assertEqual(
                oc_net.verify_trusted_pasta_exe(
                    exe_link, sb_roots, frozenset({str(fake_pasta)}), expected_owner_uid=uid
                ),
                fake_pasta,
            )
            with self.assertRaises(oc_net.NetVerifyError):
                oc_net.verify_trusted_pasta_exe(tmp / "missing_exe", sb_roots)
            with self.assertRaises(oc_net.NetVerifyError):
                oc_net.verify_trusted_pasta_exe(exe_link, sb_roots)
            with self.assertRaises(oc_net.NetVerifyError):
                oc_net.verify_trusted_pasta_exe(exe_link, (tmp,), frozenset({str(fake_pasta)}), expected_owner_uid=uid)
            with mock.patch("tools.host_tools.trusted_walk", return_value=host_tools.WalkResult(tmp, None, ("pasta",))):
                with self.assertRaises(oc_net.NetVerifyError):
                    oc_net.verify_trusted_pasta_exe(exe_link, sb_roots, frozenset({str(fake_pasta)}), expected_owner_uid=uid)
            dir_target = tmp / "dir_pasta"
            dir_target.mkdir()
            dir_link = tmp / "dir_exe"
            os.symlink(str(dir_target), dir_link)
            with self.assertRaises(oc_net.NetVerifyError):
                oc_net.verify_trusted_pasta_exe(dir_link, sb_roots, frozenset({str(dir_target)}), expected_owner_uid=uid)
            os.chmod(fake_pasta, 0o775)
            with self.assertRaises(oc_net.NetVerifyError):
                oc_net.verify_trusted_pasta_exe(exe_link, sb_roots, frozenset({str(fake_pasta)}), expected_owner_uid=uid)
            os.chmod(fake_pasta, 0o755)

            proc_root = tmp / "proc"
            excl = oc_net.build_excluded_ports()
            spec_str = oc_net.pasta_spec("127.0.1.2", excl)
            (proc_root / "self").mkdir(parents=True)
            (proc_root / "10").mkdir()  # unreadable status skipped
            _write_proc_entry(proc_root, 11, euid=uid + 1, argv=["/usr/bin/pasta"])
            _write_proc_entry(proc_root, 12, euid=uid, argv=["/usr/bin/bash"])
            _write_proc_entry(proc_root, 13, euid=uid, argv=["/usr/bin/pasta", "--netns", "/other"])
            _write_proc_entry(proc_root, 14, euid=uid)  # missing cmdline
            (proc_root / "15").mkdir()
            (proc_root / "15" / "status").write_text(f"Uid:\t{uid}\t{uid}\t{uid}\t{uid}\n", encoding="ascii")
            (proc_root / "15" / "cmdline").write_bytes(b"")  # empty cmdline

            base_spec = oc_net.PastaCheckSpec(
                sandbox_key=str(key),
                addr="127.0.1.2",
                excluded_ports=excl,
                expected_ports=((18080, 3000),),
                proc_root=proc_root,
                run_user_root=run_user,
                sb_roots=sb_roots,
                euid=uid,
                trusted_exes=frozenset({str(fake_pasta)}),
                exe_owner_uid=uid,
            )
            # Zero matches fails.
            with self.assertRaises(oc_net.NetVerifyError):
                oc_net.verify_pasta_proc(base_spec)

            good_argv = [
                str(fake_pasta), "--config-net", "--host-lo-to-ns-lo", "--no-map-gw",
                "-t", spec_str, "-t", "127.0.0.1/18080-18080:3000-3000",
                "-T", "none", "-u", "none", "-U", "none", "--netns", str(key),
            ]
            _write_proc_entry(proc_root, 20, euid=uid, starttime=2020, argv=good_argv, exe_target=fake_pasta)
            self.assertEqual(oc_net.verify_pasta_proc(base_spec), (20, 2020))

            # Missing flags / wrong -T / wrong -u / wrong -t all fail.
            for mutated in (
                [a for a in good_argv if a != "--no-map-gw"],
                [a if a != "none" else "auto" for a in good_argv],
                [*good_argv[:-4], "-u", "auto", "-U", "none", "--netns", str(key)],
                [*good_argv, "-t", "127.0.0.1/9999-9999:9999-9999"],
            ):
                (proc_root / "20" / "cmdline").write_bytes(b"\x00".join(a.encode() for a in mutated) + b"\x00")
                with self.assertRaises(oc_net.NetVerifyError):
                    oc_net.verify_pasta_proc(base_spec)

    def test_unshare_apply_and_ensure_netfilter(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            uid = os.geteuid()
            run_user, rt_dir, key = _setup_fake_netns(tmp, uid)
            key_st = os.stat(key)
            proc_root = tmp / "proc"
            (proc_root / "self").mkdir(parents=True)
            (proc_root / "self" / "uid_map").write_text(f"         0       {uid}          1\n", encoding="ascii")
            self.assertEqual(oc_net.parse_uid_map_host_uid(proc_root / "self" / "uid_map"), uid)

            with self.assertRaises(oc_net.NetVerifyError):
                oc_net.parse_uid_map_host_uid(proc_root / "missing")
            empty_map = tmp / "empty_map"
            empty_map.write_text("", encoding="ascii")
            with self.assertRaises(oc_net.NetVerifyError):
                oc_net.parse_uid_map_host_uid(empty_map)
            bad_map = tmp / "bad_map"
            bad_map.write_text("1 1000 1\n", encoding="ascii")
            with self.assertRaises(oc_net.NetVerifyError):
                oc_net.parse_uid_map_host_uid(bad_map)

            _write_proc_entry(proc_root, 500, euid=uid, starttime=5000, ns_net_target=key)
            excl = oc_net.build_excluded_ports()

            # Test _open_unshare_netns_fd error branches.
            with self.assertRaises(oc_net.NetVerifyError):
                oc_net._open_unshare_netns_fd(uid, "/tmp/wrong", key_st.st_dev, key_st.st_ino, run_user_root=run_user, expected_inner_uid=uid)
            os.chmod(rt_dir, 0o755)
            with self.assertRaises(oc_net.NetVerifyError):
                oc_net._open_unshare_netns_fd(uid, str(key), key_st.st_dev, key_st.st_ino, run_user_root=run_user, expected_inner_uid=uid)
            os.chmod(rt_dir, 0o700)
            os.chmod(rt_dir / "netns", 0o775)
            with self.assertRaises(oc_net.NetVerifyError):
                oc_net._open_unshare_netns_fd(uid, str(key), key_st.st_dev, key_st.st_ino, run_user_root=run_user, expected_inner_uid=uid)
            os.chmod(rt_dir / "netns", 0o755)
            with self.assertRaises(oc_net.NetVerifyError):
                oc_net._open_unshare_netns_fd(uid, str(key), key_st.st_dev, key_st.st_ino + 1, run_user_root=run_user, expected_inner_uid=uid)

            spec = oc_net.UnshareApplySpec(
                infra_pid=500,
                expected_infra_starttime=5000,
                expected_host_uid=uid,
                sandbox_key=str(key),
                expected_netns_dev=key_st.st_dev,
                expected_netns_ino=key_st.st_ino,
                addr="127.0.1.2",
                excluded_ports=excl,
                proc_root=proc_root,
                run_user_root=run_user,
                inner_uid=uid,
            )

            # Use a pipe read-end as a simulated alive pidfd (POLLIN not set while write-end open).
            def with_alive_pidfd(fn):
                r_fd, w_fd = os.pipe()
                try:
                    return fn(lambda _p, _f: r_fd)
                finally:
                    os.close(w_fd)

            canonical = b"table ip oc_d1 {\n}\n"
            with_alive_pidfd(lambda opener: oc_net.unshare_apply_and_verify(
                spec, runner=lambda *a, **k: _cp(canonical), pidfd_opener=opener, euid_getter=lambda: uid
            ))

            # Wrong inner euid & uid_map mismatch & infra euid & starttime drift.
            with self.assertRaises(oc_net.NetVerifyError):
                oc_net.unshare_apply_and_verify(spec, euid_getter=lambda: uid + 1)
            with self.assertRaises(oc_net.NetVerifyError):
                oc_net.unshare_apply_and_verify(
                    oc_net.UnshareApplySpec(**{**spec.__dict__, "expected_host_uid": uid + 1}),
                    euid_getter=lambda: uid,
                )
            with_alive_pidfd(lambda opener: self.assertRaises(
                oc_net.NetVerifyError,
                oc_net.unshare_apply_and_verify,
                oc_net.UnshareApplySpec(**{**spec.__dict__, "expected_infra_starttime": 9999}),
                pidfd_opener=opener,
                euid_getter=lambda: uid,
            ))
            (proc_root / "500" / "status").write_text(f"Uid:\t{uid+1}\t{uid+1}\t{uid+1}\t{uid+1}\n", encoding="ascii")
            with_alive_pidfd(lambda opener: self.assertRaises(
                oc_net.NetVerifyError,
                oc_net.unshare_apply_and_verify,
                spec,
                pidfd_opener=opener,
                euid_getter=lambda: uid,
            ))
            (proc_root / "500" / "status").write_text(f"Uid:\t{uid}\t{uid}\t{uid}\t{uid}\n", encoding="ascii")

            # Infra ns/net mismatch before apply.
            other_ns = tmp / "other_ns"
            other_ns.write_bytes(b"x")
            (proc_root / "500" / "ns" / "net").unlink()
            os.symlink(str(other_ns), proc_root / "500" / "ns" / "net")
            with_alive_pidfd(lambda opener: self.assertRaises(
                oc_net.NetVerifyError,
                oc_net.unshare_apply_and_verify,
                spec,
                pidfd_opener=opener,
                euid_getter=lambda: uid,
            ))
            (proc_root / "500" / "ns" / "net").unlink()
            os.symlink(str(key), proc_root / "500" / "ns" / "net")

            # Command errors, empty stdout, mismatch, dead pidfd, and post-apply ns drift.
            with_alive_pidfd(lambda opener: self.assertRaises(
                oc_net.NetVerifyError,
                oc_net.unshare_apply_and_verify,
                spec,
                runner=mock.Mock(side_effect=OSError("no nsenter")),
                pidfd_opener=opener,
                euid_getter=lambda: uid,
            ))
            with_alive_pidfd(lambda opener: self.assertRaises(
                oc_net.NetVerifyError,
                oc_net.unshare_apply_and_verify,
                spec,
                runner=lambda *a, **k: _cp(b"", b"fail", 1),
                pidfd_opener=opener,
                euid_getter=lambda: uid,
            ))
            with_alive_pidfd(lambda opener: self.assertRaises(
                oc_net.NetVerifyError,
                oc_net.unshare_apply_and_verify,
                spec,
                runner=lambda *a, **k: _cp(b"  "),
                pidfd_opener=opener,
                euid_getter=lambda: uid,
            ))
            replies = iter([_cp(b""), _cp(b"got"), _cp(b"want")])
            with_alive_pidfd(lambda opener: self.assertRaises(
                oc_net.NetVerifyError,
                oc_net.unshare_apply_and_verify,
                spec,
                runner=lambda *a, **k: next(replies),
                pidfd_opener=opener,
                euid_getter=lambda: uid,
            ))

            # Dead pidfd (write end closed -> POLLIN/POLLHUP set).
            r_dead, w_dead = os.pipe()
            os.close(w_dead)
            with self.assertRaises(oc_net.NetVerifyError):
                oc_net.unshare_apply_and_verify(
                    spec, runner=lambda *a, **k: _cp(canonical), pidfd_opener=lambda _p, _f: r_dead, euid_getter=lambda: uid
                )

            # Post-apply ns/net drift detected.
            call_count = 0
            def drifting_runner(*a, **k):
                nonlocal call_count
                call_count += 1
                if call_count == 3:
                    (proc_root / "500" / "ns" / "net").unlink()
                    os.symlink(str(other_ns), proc_root / "500" / "ns" / "net")
                return _cp(canonical)
            with_alive_pidfd(lambda opener: self.assertRaises(
                oc_net.NetVerifyError,
                oc_net.unshare_apply_and_verify,
                spec,
                runner=drifting_runner,
                pidfd_opener=opener,
                euid_getter=lambda: uid,
            ))
            (proc_root / "500" / "ns" / "net").unlink()
            os.symlink(str(key), proc_root / "500" / "ns" / "net")

            # Now test ensure_netfilter Phase 1 -> 2 -> 3 end-to-end.
            fake_pasta = tmp / "pasta"
            fake_pasta.write_bytes(b"elf")
            os.chmod(fake_pasta, 0o755)
            good_argv = [
                str(fake_pasta), "--host-lo-to-ns-lo", "--no-map-gw",
                "-t", oc_net.pasta_spec("127.0.1.2", excl),
                "-T", "none", "-u", "none", "-U", "none", "--netns", str(key),
            ]
            _write_proc_entry(proc_root, 501, euid=uid, starttime=5010, argv=good_argv, exe_target=fake_pasta)
            nf_spec = oc_net.NetfilterSpec(
                infra_pid=500,
                sandbox_key=str(key),
                addr="127.0.1.2",
                excluded_ports=excl,
                sb_roots=(tmp / "sb",),
                proc_root=proc_root,
                run_user_root=run_user,
                euid=uid,
                trusted_exes=frozenset({str(fake_pasta)}),
                exe_owner_uid=uid,
            )
            oc_net.ensure_netfilter(nf_spec, {"HOME": str(tmp)}, runner=lambda *a, **k: _cp())
            with self.assertRaises(oc_net.NetVerifyError):
                oc_net.ensure_netfilter(nf_spec, {}, runner=lambda *a, **k: _cp(b"", b"bad", 1))

            # Phase 3 drift when pasta starttime changes during Phase 2.
            def phase2_drifts_pasta(*a, **k):
                _write_proc_entry(proc_root, 501, euid=uid, starttime=9999, argv=good_argv)
                return _cp()
            with self.assertRaises(oc_net.NetVerifyError):
                oc_net.ensure_netfilter(nf_spec, {}, runner=phase2_drifts_pasta)

            # _check_infra_netns foreign euid.
            with self.assertRaises(oc_net.NetVerifyError):
                oc_net._check_infra_netns(proc_root, 500, uid + 1)


class CliDispatchTests(unittest.TestCase):
    def test_all_subcommands_and_main_entry(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            home = Path(td)
            sb = home / "opencode-sandbox"
            sb.mkdir()
            net_dir = home / "net"
            env = {"HOME": str(home), "OC_HOST_EXCLUDED_PORTS": "none"}

            self.assertEqual(oc_net.main([], env), 2)
            self.assertEqual(oc_net.main(["bogus"], env), 1)

            with mock.patch("sys.stdout", new_callable=io.StringIO) as out:
                self.assertEqual(oc_net.main(["excluded-ports"], env), 0)
                self.assertIn("5432", out.getvalue())
            self.assertEqual(oc_net.main(["excluded-ports", "extra"], env), 1)

            with mock.patch("sys.stdout", new_callable=io.StringIO) as out:
                self.assertEqual(oc_net.main(["hostname", "feat-a"], env), 0)
                self.assertEqual(out.getvalue().strip(), "feat-a.oc-sandbox.internal")
            self.assertEqual(oc_net.main(["hostname"], env), 1)

            with mock.patch("tools.oc_net.hold_addr_lock", return_value=0) as m_hold:
                self.assertEqual(oc_net.main(["hold-lock", str(net_dir), str(sb), "10"], env), 0)
                m_hold.assert_called_once()
            self.assertEqual(oc_net.main(["hold-lock", str(net_dir)], env), 1)

            with mock.patch("tools.oc_net.allocate_addr", return_value="127.0.1.2"):
                self.assertEqual(
                    oc_net.main(["allocate-addr", str(net_dir), "oc", "default", str(sb), "100", "1", "-"], env),
                    0,
                )
            self.assertEqual(oc_net.main(["allocate-addr"], env), 1)

            with mock.patch("tools.oc_net.commit_addr_bound"):
                self.assertEqual(
                    oc_net.main(["commit-addr", str(net_dir), "oc", "default", str(sb), "127.0.1.2", "100", "1", "55"], env),
                    0,
                )
            self.assertEqual(oc_net.main(["commit-addr"], env), 1)

            with mock.patch("tools.oc_net.abort_addr_reservation"):
                self.assertEqual(
                    oc_net.main(["abort-addr", str(net_dir), "oc", "default", str(sb), "100", "1", "-"], env),
                    0,
                )
            self.assertEqual(oc_net.main(["abort-addr"], env), 1)

            with mock.patch("tools.oc_net.release_addr"):
                self.assertEqual(oc_net.main(["release-addr", str(net_dir), "oc", str(sb)], env), 0)
            self.assertEqual(oc_net.main(["release-addr"], env), 1)

            valid_excl_csv = ",".join(str(p) for p in sorted(oc_net.MANDATORY_EXCLUDED_PORTS))
            with mock.patch("sys.stdout", new_callable=io.StringIO):
                self.assertEqual(
                    oc_net.main(["write-pasta", str(net_dir), "oc", "127.0.1.2", valid_excl_csv, str(sb)], env),
                    0,
                )
            self.assertEqual(
                oc_net.main(["write-pasta", str(net_dir), "oc", "127.0.1.2", "none", str(sb)], env),
                1,
            )
            self.assertEqual(oc_net.main(["write-pasta"], env), 1)

            with mock.patch("tools.oc_net.ensure_netfilter"):
                self.assertEqual(
                    oc_net.main(["ensure-netfilter", "500", "/run/user/1000/netns/x", "127.0.1.2", valid_excl_csv, "18080:3000", str(sb)], env),
                    0,
                )
            self.assertEqual(
                oc_net.main(["ensure-netfilter", "500", "/run/user/1000/netns/x", "127.0.1.2", "none", "18080:3000", str(sb)], env),
                1,
            )
            self.assertEqual(oc_net.main(["ensure-netfilter"], env), 1)

            with mock.patch("tools.oc_net.unshare_apply_and_verify"):
                self.assertEqual(
                    oc_net.main(["unshare-apply", "500", "1", "1000", "/run/user/1000/netns/x", "1", "2", "127.0.1.2", valid_excl_csv], env),
                    0,
                )
            self.assertEqual(
                oc_net.main(["unshare-apply", "500", "1", "1000", "/run/user/1000/netns/x", "1", "2", "127.0.1.2", "none"], env),
                1,
            )
            self.assertEqual(oc_net.main(["unshare-apply"], env), 1)

            # Cover __main__ and the _REPO_ROOT sys.path guard.
            repo_root = str(Path(oc_net.__file__).resolve().parents[1])
            saved_path = list(sys.path)
            saved_argv = list(sys.argv)
            try:
                sys.path[:] = [p for p in sys.path if p != repo_root]
                sys.argv[:] = [oc_net.__file__]
                with self.assertRaises(SystemExit) as cm:
                    runpy.run_path(oc_net.__file__, run_name="__main__")
                self.assertEqual(cm.exception.code, 2)
            finally:
                sys.path[:] = saved_path
                sys.argv[:] = saved_argv


class TestGate2ReviewRegressions(unittest.TestCase):
    def test_pasta_getopt_long_and_value_flag_differentials(self) -> None:
        # Abbreviated GNU getopt_long flags and disallowed host/guest remap flags
        # must fail closed.
        for bad_argv in (
            ["pasta", "--tcp-p", "127.0.1.2/~5432,auto"],
            ["pasta", "--tcp-n=auto"],
            ["pasta", "--udp-p", "auto"],
            ["pasta", "--udp-n=auto"],
            ["pasta", "--map-host-loopback", "10.0.0.1"],
            ["pasta", "--map-host-loopback=10.0.0.2"],
            ["pasta", "--map-guest-addr"],
            ["pasta", "--map-guest-addr="],
            ["pasta", "--no-tcp"],
            ["pasta", "--no-splice"],
            ["pasta", "--netns-only"],
        ):
            with self.assertRaises(oc_net.NetVerifyError, msg=f"expected reject for {bad_argv!r}"):
                oc_net.parse_pasta_forwarding_flags(bad_argv)

        # Value-taking flags (-P / --pid) consume the next token as their argument
        # just like getopt_long, so `-P --no-map-gw` must NOT spoof no_map_gw=True!
        for spoofed in (
            ["pasta", "-P", "--no-map-gw", "--host-lo-to-ns-lo"],
            ["pasta", "--pid", "--no-map-gw", "--host-lo-to-ns-lo"],
        ):
            spoof_flags = oc_net.parse_pasta_forwarding_flags(spoofed)
            self.assertFalse(spoof_flags.no_map_gw)
            self.assertTrue(spoof_flags.host_lo_to_ns_lo)

        flags = oc_net.parse_pasta_forwarding_flags([
            "/usr/bin/pasta", "--config-net", "-q4", "-P", "/run/user/1000/p.pid",
            "--dns-forward", "169.254.1.1", "--map-guest-addr", "169.254.1.2",
            "--no-map-gw", "--host-lo-to-ns-lo", "--netns", "/run/user/1000/netns/x",
            "-t", "127.0.1.2/~5432,auto", "-T", "none", "-u", "none", "-U", "none",
        ])
        self.assertTrue(flags.no_map_gw)
        self.assertTrue(flags.host_lo_to_ns_lo)

    def test_resolved_excluded_ports_fail_closed_and_ascii_digits(self) -> None:
        valid_csv = ",".join(str(p) for p in sorted(oc_net.MANDATORY_EXCLUDED_PORTS))
        self.assertEqual(
            oc_net.parse_resolved_excluded_ports(valid_csv),
            tuple(sorted(oc_net.MANDATORY_EXCLUDED_PORTS)),
        )
        for bad in (
            "",
            "none",
            "5432,9222",  # missing 8401..8416
            valid_csv + ",5432",  # duplicate
            valid_csv + ",01716",  # leading zero
            valid_csv + ",\u0665\u0664\u0663\u0662",  # Arabic-Indic digits
            valid_csv + ",",  # empty trailing element
            valid_csv + ",70000",  # out of range
        ):
            with self.assertRaises(oc_net.NetValidationError, msg=f"expected reject for {bad!r}"):
                oc_net.parse_resolved_excluded_ports(bad)

        # Unicode digits must also be rejected in expected ports and host excluded ports.
        with self.assertRaises(oc_net.NetValidationError):
            oc_net.parse_expected_ports(["\u0661\u0668\u0660\u0668\u0660:3000"])
        with self.assertRaises(oc_net.NetValidationError):
            oc_net.parse_host_excluded_ports("\u0661\u0667\u0661\u0666")
        with self.assertRaises(oc_net.NetValidationError):
            oc_net.parse_host_excluded_ports("01716")

    def test_verify_lock_holder_checks_starttime(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            uid = os.geteuid()
            lock_path = tmp / "addr.lock"
            lock_path.write_text("", encoding="utf-8")
            os.chmod(lock_path, 0o600)
            proc = tmp / "proc"
            pdir = _write_proc_entry(proc, 200, euid=uid, starttime=555)
            fd_dir = pdir / "fd"
            fd_dir.mkdir(parents=True)
            os.symlink(str(lock_path), fd_dir / "3")
            fdinfo_dir = pdir / "fdinfo"
            fdinfo_dir.mkdir(parents=True)
            st = lock_path.stat()
            (fdinfo_dir / "3").write_text(
                f"pos:\t0\nlock:\t1: FLOCK  ADVISORY  WRITE 200 {os.major(st.st_dev):02x}:{os.minor(st.st_dev):02x}:{st.st_ino} 0 EOF\n",
                encoding="ascii",
            )
            oc_net.verify_lock_holder(lock_path, 200, expected_starttime=555, proc_root=proc)
            with self.assertRaises(oc_net.NetConflictError):
                oc_net.verify_lock_holder(lock_path, 200, expected_starttime=999, proc_root=proc)
            # Missing stat file with expected_starttime raises NetVerifyError.
            (pdir / "stat").unlink()
            with self.assertRaises(oc_net.NetVerifyError):
                oc_net.verify_lock_holder(lock_path, 200, expected_starttime=555, proc_root=proc)
            # Missing lock_path fails cleanly.
            with self.assertRaises(oc_net.NetConflictError):
                oc_net.verify_lock_holder(tmp / "missing.lock", 200, proc_root=proc)

    def test_verify_pasta_proc_ignores_unrelated_host_pasta(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            uid = os.geteuid()
            run_user, _rt_dir, key = _setup_fake_netns(tmp, uid)
            fake_pasta = tmp / "pasta"
            fake_pasta.write_bytes(b"elf")
            os.chmod(fake_pasta, 0o755)
            excl = oc_net.build_excluded_ports(oc_net.parse_host_excluded_ports(None))
            proc = tmp / "proc"
            proc.mkdir()

            # Unrelated host pasta 1: uses `-- /bin/sh` (would fail strict parser if not pre-filtered).
            _write_proc_entry(
                proc, 300, euid=uid, starttime=100, exe_target=fake_pasta,
                argv=[str(fake_pasta), "--config-net", "--", "/bin/sh"],
            )
            # Unrelated host pasta 2: different netns with disallowed flag.
            _write_proc_entry(
                proc, 301, euid=uid, starttime=101, exe_target=fake_pasta,
                argv=[str(fake_pasta), "--netns", "/run/user/1000/netns/other", "--map-host-loopback", "10.0.0.1"],
            )
            # Unrelated host pasta 3: mentions key basename in -P pidfile but targets a different --netns.
            _write_proc_entry(
                proc, 303, euid=uid, starttime=103, exe_target=fake_pasta,
                argv=[
                    str(fake_pasta), "-P", f"/run/user/{uid}/{key.name}.pid",
                    "--netns", f"/run/user/{uid}/netns/other",
                ],
            )
            # Target pod pasta.
            _write_proc_entry(
                proc, 302, euid=uid, starttime=102, exe_target=fake_pasta,
                argv=[
                    str(fake_pasta), "--config-net", "--quiet", "--host-lo-to-ns-lo", "--no-map-gw",
                    "--netns", str(key),
                    "-t", oc_net.pasta_spec("127.0.1.2", excl),
                    "-T", "none", "-u", "none", "-U", "none",
                ],
            )
            spec = oc_net.PastaCheckSpec(
                sandbox_key=str(key),
                addr="127.0.1.2",
                excluded_ports=excl,
                expected_ports=(),
                sb_roots=(tmp / "sb",),
                proc_root=proc,
                run_user_root=run_user,
                euid=uid,
                trusted_exes=frozenset({str(fake_pasta)}),
                exe_owner_uid=uid,
            )
            self.assertEqual(oc_net.verify_pasta_proc(spec), (302, 102))

    def test_wrapped_oserror_in_netfilter_and_unshare_helpers(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            uid = os.geteuid()
            run_user = tmp / "run_user"
            rt_dir = run_user / str(uid)
            key_path = rt_dir / "netns" / "netns-k"

            # _open_unshare_netns_fd wraps OSError at each open step:
            # 1) missing runtime_dir
            with self.assertRaises(oc_net.NetVerifyError):
                oc_net._open_unshare_netns_fd(
                    uid, str(key_path), 1, 2, run_user_root=run_user, expected_inner_uid=uid
                )
            # 2) runtime_dir exists (0700), missing netns dir
            rt_dir.mkdir(parents=True)
            os.chmod(rt_dir, 0o700)
            with self.assertRaises(oc_net.NetVerifyError):
                oc_net._open_unshare_netns_fd(
                    uid, str(key_path), 1, 2, run_user_root=run_user, expected_inner_uid=uid
                )
            # 3) netns dir exists (0755), missing key file
            (rt_dir / "netns").mkdir()
            os.chmod(rt_dir / "netns", 0o755)
            with self.assertRaises(oc_net.NetVerifyError):
                oc_net._open_unshare_netns_fd(
                    uid, str(key_path), 1, 2, run_user_root=run_user, expected_inner_uid=uid
                )

            # _stat_netns_checked wraps OSError.
            with self.assertRaises(oc_net.NetVerifyError):
                oc_net._stat_netns_checked(tmp / "nonexistent")

            # unshare_apply_and_verify wraps OSError from pidfd_opener.
            proc = tmp / "proc"
            (proc / "self").mkdir(parents=True)
            (proc / "self" / "uid_map").write_text(f"0 {uid} 1\n", encoding="ascii")
            spec = oc_net.UnshareApplySpec(
                infra_pid=100,
                expected_infra_starttime=55,
                expected_host_uid=uid,
                sandbox_key=str(key_path),
                expected_netns_dev=1,
                expected_netns_ino=2,
                addr="127.0.1.2",
                excluded_ports=oc_net.MANDATORY_EXCLUDED_PORTS,
                proc_root=proc,
                run_user_root=run_user,
                inner_uid=0,
            )
            with self.assertRaises(oc_net.NetVerifyError):
                oc_net.unshare_apply_and_verify(
                    spec,
                    pidfd_opener=mock.Mock(side_effect=OSError("esrch")),
                    euid_getter=lambda: 0,
                )

            # ensure_netfilter wraps OSError from os.stat(key_path).
            nf_spec = oc_net.NetfilterSpec(
                infra_pid=500,
                sandbox_key=str(key_path),
                addr="127.0.1.2",
                excluded_ports=oc_net.MANDATORY_EXCLUDED_PORTS,
                expected_ports=(),
                sb_roots=(tmp / "sb",),
            )
            with mock.patch("tools.oc_net.validate_host_netns_path", return_value=(key_path, "netns-k")):
                with self.assertRaises(oc_net.NetVerifyError):
                    oc_net.ensure_netfilter(nf_spec, {})

            # ensure_netfilter wraps SubprocessError from unshare runner.
            key_path.write_bytes(b"")
            with mock.patch("tools.oc_net.validate_host_netns_path", return_value=(key_path, "netns-k")), \
                 mock.patch("tools.oc_net._check_infra_netns", return_value=(77, 1, 2)), \
                 mock.patch("tools.oc_net.verify_pasta_proc", return_value=(300, 100)):
                with self.assertRaises(oc_net.NetVerifyError):
                    oc_net.ensure_netfilter(
                        nf_spec,
                        {},
                        runner=mock.Mock(side_effect=subprocess.TimeoutExpired("podman", 20)),
                    )

            # _candidate_references_netns is option-aware: skips value operands of known options,
            # stops at `--` in option position only when no unknown option preceded it, and fails closed
            # when `--` is consumed as a value operand or follows an unknown/disallowed option.
            self.assertTrue(oc_net._candidate_references_netns(["pasta", "--netns=/a/netns-123"], "/a/netns-123"))
            self.assertTrue(oc_net._candidate_references_netns(["pasta", "--netns", "/a/netns-123"], "/a/netns-123"))
            self.assertTrue(oc_net._candidate_references_netns(["pasta", "--hostname", "--", "--netns", "/a/netns-123"], "/a/netns-123"))
            self.assertTrue(oc_net._candidate_references_netns(["pasta", "-P", "--", "--netns=/a/netns-123"], "/a/netns-123"))
            self.assertTrue(oc_net._candidate_references_netns(["pasta", "-dP", "--", "--netns=/a/netns-123"], "/a/netns-123"))
            self.assertTrue(oc_net._candidate_references_netns(["pasta", "-p", "--", "--netns", "/a/netns-123"], "/a/netns-123"))
            self.assertTrue(oc_net._candidate_references_netns(["pasta", "--pcap", "--", "--netns=/a/netns-123"], "/a/netns-123"))

            self.assertFalse(oc_net._candidate_references_netns(["pasta", "--netns"], "/a/netns-123"))
            self.assertFalse(oc_net._candidate_references_netns(["pasta", "--config-net", "--", "--netns", "/a/netns-123"], "/a/netns-123"))
            self.assertFalse(oc_net._candidate_references_netns(["pasta", "-d", "--", "--netns", "/a/netns-123"], "/a/netns-123"))
            self.assertFalse(oc_net._candidate_references_netns(["pasta", "-dP/tmp/p.pid", "--", "--netns", "/a/netns-123"], "/a/netns-123"))
            self.assertFalse(oc_net._candidate_references_netns(["pasta", "--userns=/proc/1/ns/user", "--", "--netns", "/a/netns-123"], "/a/netns-123"))
            self.assertFalse(oc_net._candidate_references_netns(["pasta", "positional", "--", "--netns", "/a/netns-123"], "/a/netns-123"))
            self.assertFalse(oc_net._candidate_references_netns(["pasta", "--", "/bin/sh"], "/a/netns-123"))
            self.assertFalse(oc_net._candidate_references_netns(["pasta", "--netns", "/a/other"], "/a/netns-123"))
            self.assertFalse(oc_net._candidate_references_netns(["pasta", "-P", "/tmp/netns-123.pid"], "/a/netns-123"))
            self.assertFalse(oc_net._candidate_references_netns(["pasta", "--hostname", "netns-123"], "/a/netns-123"))
            self.assertFalse(oc_net._candidate_references_netns(["pasta", "--pid", "--netns=/a/netns-123", "--netns", "/a/other"], "/a/netns-123"))
            self.assertFalse(oc_net._candidate_references_netns(["pasta", "-P", "--netns=/a/netns-123"], "/a/netns-123"))
            self.assertFalse(oc_net._candidate_references_netns(["pasta", "--netns", "--netns", "/a/netns-123"], "/a/netns-123"))


class TestGate2R3Regressions(unittest.TestCase):
    def test_unrelated_pasta_non_netns_arg_cannot_break_verification(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            uid = os.geteuid()
            run_user, _rt_dir, key = _setup_fake_netns(tmp, uid)
            fake_pasta = tmp / "pasta"
            fake_pasta.write_bytes(b"elf")
            os.chmod(fake_pasta, 0o755)
            excl = oc_net.build_excluded_ports(oc_net.parse_host_excluded_ports(None))
            proc = tmp / "proc"
            proc.mkdir()

            # Unrelated pasta 1: mentions target key basename in -P with a disallowed flag.
            _write_proc_entry(
                proc, 400, euid=uid, starttime=200, exe_target=fake_pasta,
                argv=[str(fake_pasta), "-P", f"/tmp/{key.name}.pid", "--map-host-loopback", "10.0.0.1"],
            )
            # Unrelated pasta 2: mentions exact target key path after real `--` terminator.
            _write_proc_entry(
                proc, 401, euid=uid, starttime=201, exe_target=fake_pasta,
                argv=[str(fake_pasta), "--config-net", "--", "--netns", str(key)],
            )
            # Unrelated pasta 3: passes `--netns=<key>` as value of `--pid` PLUS a disallowed flag,
            # targeting a different `--netns`. Must be skipped BEFORE strict parsing!
            _write_proc_entry(
                proc, 402, euid=uid, starttime=202, exe_target=fake_pasta,
                argv=[
                    str(fake_pasta), "--pid", f"--netns={key}",
                    "--map-host-loopback", "10.0.0.1",
                    "--netns", f"/run/user/{uid}/netns/other",
                ],
            )
            # Unrelated pasta 4: passes `--netns` as the value of `--netns`, leaving `<key>` positional.
            _write_proc_entry(
                proc, 404, euid=uid, starttime=204, exe_target=fake_pasta,
                argv=[str(fake_pasta), "--netns", "--netns", str(key), "--map-host-loopback", "10.0.0.1"],
            )
            # Target pod pasta.
            _write_proc_entry(
                proc, 403, euid=uid, starttime=203, exe_target=fake_pasta,
                argv=[
                    str(fake_pasta), "--config-net", "--quiet", "--host-lo-to-ns-lo", "--no-map-gw",
                    f"--netns={key}",
                    "-t", oc_net.pasta_spec("127.0.1.2", excl),
                    "-T", "none", "-u", "none", "-U", "none",
                ],
            )
            spec = oc_net.PastaCheckSpec(
                sandbox_key=str(key),
                addr="127.0.1.2",
                excluded_ports=excl,
                expected_ports=(),
                sb_roots=(tmp / "sb",),
                proc_root=proc,
                run_user_root=run_user,
                euid=uid,
                trusted_exes=frozenset({str(fake_pasta)}),
                exe_owner_uid=uid,
            )
            self.assertEqual(oc_net.verify_pasta_proc(spec), (403, 203))

    def test_dashdash_as_option_value_cannot_bypass_pasta_verification(self) -> None:
        # A rogue same-UID pasta passing `--` as a value operand (or after a pruned/disallowed
        # option) before `--netns <key>` MUST be selected as a candidate and rejected by verify_pasta_proc.
        for rogue_argv_fn in (
            lambda fp, key, excl: [
                str(fp), "--config-net", "--hostname", "--", "--netns", str(key),
                "--host-lo-to-ns-lo", "--no-map-gw", "-t", oc_net.pasta_spec("127.0.1.2", excl),
                "-T", "none", "-u", "none", "-U", "none",
            ],
            lambda fp, key, excl: [
                str(fp), "--config-net", "-dP", "--", f"--netns={key}",
                "--host-lo-to-ns-lo", "--no-map-gw", "-t", oc_net.pasta_spec("127.0.1.2", excl),
                "-T", "none", "-u", "none", "-U", "none",
            ],
            lambda fp, key, excl: [
                str(fp), "--config-net", "-p", "--", "--netns", str(key),
                "--host-lo-to-ns-lo", "--no-map-gw", "-t", oc_net.pasta_spec("127.0.1.2", excl),
                "-T", "none", "-u", "none", "-U", "none",
            ],
        ):
            with tempfile.TemporaryDirectory() as td:
                tmp = Path(td)
                uid = os.geteuid()
                run_user, _rt_dir, key = _setup_fake_netns(tmp, uid)
                fake_pasta = tmp / "pasta"
                fake_pasta.write_bytes(b"elf")
                os.chmod(fake_pasta, 0o755)
                excl = oc_net.build_excluded_ports(oc_net.parse_host_excluded_ports(None))
                proc = tmp / "proc"
                proc.mkdir()
                # Legitimate target pasta
                _write_proc_entry(
                    proc, 500, euid=uid, starttime=300, exe_target=fake_pasta,
                    argv=[
                        str(fake_pasta), "--config-net", "--quiet", "--host-lo-to-ns-lo", "--no-map-gw",
                        "--netns", str(key),
                        "-t", oc_net.pasta_spec("127.0.1.2", excl),
                        "-T", "none", "-u", "none", "-U", "none",
                    ],
                )
                # Rogue second pasta attempting `--` value-operand bypass
                _write_proc_entry(
                    proc, 501, euid=uid, starttime=301, exe_target=fake_pasta,
                    argv=rogue_argv_fn(fake_pasta, key, excl),
                )
                spec = oc_net.PastaCheckSpec(
                    sandbox_key=str(key),
                    addr="127.0.1.2",
                    excluded_ports=excl,
                    expected_ports=(),
                    sb_roots=(tmp / "sb",),
                    proc_root=proc,
                    run_user_root=run_user,
                    euid=uid,
                    trusted_exes=frozenset({str(fake_pasta)}),
                    exe_owner_uid=uid,
                )
                with self.assertRaises(oc_net.NetVerifyError):
                    oc_net.verify_pasta_proc(spec)

    def test_pruned_dynamic_control_and_capture_pasta_flags_rejected(self) -> None:
        for bad_argv in (
            ["pasta", "-c", "/tmp/pesto.sock"],
            ["pasta", "--conf-path=/tmp/pesto.sock"],
            ["pasta", "-F", "3"],
            ["pasta", "--fd=3"],
            ["pasta", "-p", "/tmp/cap.pcap"],
            ["pasta", "--pcap", "/tmp/cap.pcap"],
            ["pasta", "--runas", "nobody"],
            ["pasta", "--freebind"],
        ):
            with self.assertRaises(oc_net.NetVerifyError, msg=f"expected reject for {bad_argv!r}"):
                oc_net.parse_pasta_forwarding_flags(bad_argv)

    def test_netns_and_exe_stat_oserror_wrapped_in_net_verify_error(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            uid = os.geteuid()
            run_user, _rt_dir, key = _setup_fake_netns(tmp, uid)
            with mock.patch("tools.oc_net.os.lstat", side_effect=OSError("race")):
                with self.assertRaises(oc_net.NetVerifyError):
                    oc_net.validate_host_netns_path(str(key), uid, (tmp / "sb",), run_user_root=run_user)

            fake_pasta = tmp / "pasta"
            fake_pasta.write_bytes(b"elf")
            os.chmod(fake_pasta, 0o755)
            exe_link = tmp / "exe"
            os.symlink(str(fake_pasta), exe_link)
            with mock.patch("tools.oc_net.os.stat", side_effect=OSError("race")):
                with self.assertRaises(oc_net.NetVerifyError):
                    oc_net.verify_trusted_pasta_exe(
                        exe_link, (tmp / "sb",), frozenset({str(fake_pasta)}), expected_owner_uid=uid
                    )


class ToolsPycacheGuardTests(unittest.TestCase):
    def _run_check(self, tools_dir: Path) -> tuple[int | None, str, str]:
        out = io.StringIO()
        err = io.StringIO()
        code: int | None = None
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            try:
                oc_net._check_tools_pycache(tools_dir)
            except SystemExit as exc:
                code = exc.code if isinstance(exc.code, int) else 1
        return code, out.getvalue(), err.getvalue()

    def test_missing_pycache_returns_cleanly(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            code, out, err = self._run_check(Path(td))
            self.assertIsNone(code)
            self.assertEqual(out, "")
            self.assertEqual(err, "")

    def test_real_pycache_directory_refuses_with_quoted_rm_command(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tools_dir = Path(td) / "dir with spaces"
            cache_dir = tools_dir / "__pycache__"
            cache_dir.mkdir(parents=True)
            code, out, err = self._run_check(tools_dir)
            self.assertEqual(code, 1)
            self.assertEqual(out, "")
            lines = err.splitlines()
            self.assertEqual(len(lines), 3, err)
            self.assertEqual(
                lines[0],
                f"oc-sandbox: refusing to start because an unverified Python bytecode cache exists: {cache_dir}",
            )
            self.assertIn("not verified against source", lines[1])
            self.assertEqual(
                lines[2],
                f"oc-sandbox: remove only that cache directory and retry: rm -r -- {shlex.quote(str(cache_dir))}",
            )
            self.assertTrue(cache_dir.is_dir())

    def test_symlink_and_regular_file_pycache_refuse_without_rm(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            target = root / "real_target"
            target.mkdir()

            sym_tools = root / "sym_tools"
            sym_tools.mkdir()
            sym_cache = sym_tools / "__pycache__"
            os.symlink(str(target), sym_cache)
            code, out, err = self._run_check(sym_tools)
            self.assertEqual(code, 1)
            self.assertEqual(out, "")
            self.assertIn("unsafe cache path in tools", err)
            self.assertNotIn("rm -r", err)
            self.assertTrue(sym_cache.is_symlink())
            self.assertTrue(target.is_dir())

            file_tools = root / "file_tools"
            file_tools.mkdir()
            file_cache = file_tools / "__pycache__"
            file_cache.write_text("not a dir", encoding="utf-8")
            code, out, err = self._run_check(file_tools)
            self.assertEqual(code, 1)
            self.assertEqual(out, "")
            self.assertIn("unsafe cache path in tools", err)
            self.assertNotIn("rm -r", err)
            self.assertTrue(file_cache.is_file())

    def test_unsafe_pycache_paths_refuse_with_generic_fallback(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            real_cache = root / "__pycache__"
            real_cache.mkdir()
            (root / "sub").mkdir()

            rel_tools = Path(os.path.relpath(str(root), os.getcwd()))
            dotdot_tools = root / "sub" / ".."
            candidates = [rel_tools, dotdot_tools]
            for label, bad_ch in (("c0", "\x07"), ("del", "\x7f"), ("c1", "\x9b")):
                bad_tools = root / f"bad_{label}_{bad_ch}_tools"
                (bad_tools / "__pycache__").mkdir(parents=True)
                candidates.append(bad_tools)

            for tools_dir in candidates:
                code, out, err = self._run_check(tools_dir)
                self.assertEqual(code, 1, repr(tools_dir))
                self.assertEqual(out, "", repr(tools_dir))
                self.assertIn("unverified Python bytecode cache", err, repr(tools_dir))
                self.assertNotIn("rm -r", err, repr(tools_dir))

    def test_ensure_netfilter_real_child_leaves_no_tools_pycache(self) -> None:
        """Executing the real child command built by ensure_netfilter() must not create tools/__pycache__."""
        repo_tools = Path(oc_net.__file__).resolve().parent
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            scratch_root = tmp / "checkout"
            scratch_tools = scratch_root / "tools"
            scratch_tools.mkdir(parents=True, mode=0o700)
            for name in ("__init__.py", "oc_net.py", "host_tools.py"):
                src = repo_tools / name
                if src.exists():
                    shutil.copy2(src, scratch_tools / name)

            uid = os.getuid()
            run_user = tmp / "run"
            netns_dir = run_user / str(uid) / "netns"
            netns_dir.mkdir(parents=True)
            os.chmod(run_user / str(uid), 0o700)
            os.chmod(netns_dir, 0o700)
            key = netns_dir / "netns-real-child"
            key.write_text("", encoding="ascii")
            proc_root = tmp / "proc"
            _write_proc_entry(proc_root, 500, euid=uid, starttime=5000, ns_net_target=key)
            fake_pasta = tmp / "pasta"
            fake_pasta.write_bytes(b"elf")
            os.chmod(fake_pasta, 0o755)
            excl = tuple(sorted(oc_net.MANDATORY_EXCLUDED_PORTS))
            good_argv = [
                str(fake_pasta), "--host-lo-to-ns-lo", "--no-map-gw",
                "-t", oc_net.pasta_spec("127.0.1.2", excl),
                "-T", "none", "-u", "none", "-U", "none", "--netns", str(key),
            ]
            _write_proc_entry(proc_root, 501, euid=uid, starttime=5010, argv=good_argv, exe_target=fake_pasta)
            nf_spec = oc_net.NetfilterSpec(
                infra_pid=500,
                sandbox_key=str(key),
                addr="127.0.1.2",
                excluded_ports=excl,
                sb_roots=(tmp / "sb",),
                proc_root=proc_root,
                run_user_root=run_user,
                euid=uid,
                trusted_exes=frozenset({str(fake_pasta)}),
                exe_owner_uid=uid,
            )

            seen_argvs: list[list[str]] = []

            def run_real_child(argv: list[str], **kwargs: object) -> subprocess.CompletedProcess[bytes]:
                del kwargs
                seen_argvs.append(list(argv))
                self.assertEqual(argv[:3], ["/usr/bin/podman", "unshare", oc_net.PYTHON_BIN])
                # Execute the real child invocation produced by ensure_netfilter() on the scratch copy.
                # Importing tools.host_tools runs before the euid==0 guard inside unshare-apply.
                child_res = subprocess.run(
                    [sys.executable, *argv[3:]],
                    stdin=subprocess.DEVNULL,
                    capture_output=True,
                    timeout=10,
                    check=False,
                )
                self.assertEqual(child_res.returncode, 1)
                self.assertIn(b"inner euid 0", child_res.stderr)
                return _cp()

            oc_net.ensure_netfilter(
                nf_spec,
                {"HOME": str(tmp)},
                podman_bin="/usr/bin/podman",
                script_path=scratch_tools / "oc_net.py",
                runner=run_real_child,
            )
            self.assertEqual(len(seen_argvs), 1)
            self.assertFalse(
                (scratch_tools / "__pycache__").exists(),
                f"real ensure_netfilter child created tools/__pycache__ (argv={seen_argvs[0]!r})",
            )

            # A subsequent launch against the same scratch checkout must succeed cleanly.
            second = subprocess.run(
                [sys.executable, "-IB", str(scratch_tools / "oc_net.py"), "hostname", "dev"],
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=10,
                check=False,
            )
            self.assertEqual(second.returncode, 0, second.stderr)
            self.assertEqual(second.stdout.strip(), "dev.oc-sandbox.internal")
            self.assertFalse((scratch_tools / "__pycache__").exists())
            self.assertEqual(seen_argvs[0][3], "-IB")


if __name__ == "__main__":
    unittest.main()
