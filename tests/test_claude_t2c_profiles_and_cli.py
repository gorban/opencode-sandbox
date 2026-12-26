"""Offline tests for Claude T2c workstation profiles, key transitions, CLI entry, and oc-sandbox dispatcher.

Strictly offline: fake `claude` installs and scratch `HOME` with stubbed `podman` only.
Zero live Claude logins, zero real credentials, zero host probes while the live route is closed.
"""

from __future__ import annotations

import contextlib
import fcntl
import io
import json
import os
from pathlib import Path
import secrets
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

from oc_claude import cli_entry, t2c_accounting, t2c_egress, t2c_holder, t2c_launch, t2c_namespace, t2c_pin, t2c_profiles, t2c_protocol, t2c_session_adapter
from oc_claude.t2c_launch import T2cRefusal
from oc_providers.contracts import ProviderInstanceSpec, ReadinessState
from oc_providers.launch_limits import LaunchBudgetCoordinator
from oc_providers.ordinary_holds import OrdinaryHoldRecord, OrdinaryHoldStore, derive_keyed_account_key


REPO_ROOT = Path(__file__).resolve().parents[1]


def _make_fake_install(root: Path, name: str = "src-install") -> Path:
    inst = root / name
    inst.mkdir(mode=0o700, exist_ok=True)
    exe = inst / "claude"
    exe.write_text("#!/bin/sh\nexit 0\n", encoding="ascii")
    exe.chmod(0o700)
    (inst / "data.txt").write_text("v2.1.257\n", encoding="ascii")
    (inst / "data.txt").chmod(0o600)
    sub = inst / "sub"
    sub.mkdir(mode=0o700, exist_ok=True)
    (sub / "rel.lnk").symlink_to("../data.txt")
    return inst


def _latch_hold(store: OrdinaryHoldStore, account_key: str, reason: str = "overage_hold") -> None:
    op_id = secrets.token_hex(16)
    carried = reason if reason in ("overage_hold", "telemetry_missing_hold") else "ambiguous_send_hold"
    outcome = carried if carried in ("overage_hold", "telemetry_missing_hold") else "uncertain_charged"
    rec = OrdinaryHoldRecord(
        provider="claude", account_key=account_key, reason=carried,
        created_at_unix=int(time.time()), launch_id=secrets.token_hex(16), slot_live_id=secrets.token_hex(16),
        operation_id=op_id, model="claude-sonnet-4-6",
        worst_case_input=200_000, worst_case_output=32_768, worst_case_units=232_768,
        observed_input=None, observed_output=None, consecutive_missing_usage=0,
    )
    store.settle_pending_send(
        account_key, operation_id=op_id, settlement_outcome=outcome,
        hold_on_ambiguity=True, hold_record=rec,
    )


class TestClaudeT2cProfilesAndCli(unittest.TestCase):
    def test_connect_copy_custody_shared_vs_canonical_and_gate2_check2_transitions(self):
        """3-state journal, bounded immutable bin copy, providers.toml untouched, different-account refusal,
        and Gate 2 Check #2 bidirectional shared_unverified <-> canonical_uuid hold & 5h/7d preservation."""
        with (
            tempfile.TemporaryDirectory(prefix="oc-t2c-") as td,
            patch.object(t2c_profiles, "_default_billing_tty_prompt_fn", return_value="y"),
        ):
            base = Path(td)
            base.chmod(0o700)
            home = base / "home"
            cfg = home / ".config" / "oc-sandbox"
            sbox = home / "opencode-sandbox"
            state = home / ".local" / "state" / "oc-sandbox" / "claude"
            for d in (home, cfg, sbox):
                d.mkdir(parents=True, mode=0o700)
            providers_toml = cfg / "providers.toml"
            providers_toml.write_text("# operator file\n", encoding="ascii")
            providers_before = providers_toml.read_bytes()
            inst = _make_fake_install(base)

            mgr = t2c_profiles.ClaudeProfileManager(
                home_dir=home, config_root=cfg, sandbox_root=sbox, state_root=state,
                allow_closed_live_route_for_testing=True,
            )

            # 1. Closed live route -> connect fails closed with 0 spawns and 0 writes
            called = [0]
            def _auth_shared(_bin, _cfg):
                called[0] += 1
                return t2c_profiles.AuthStatusResult(claude_version="2.1.257", entrypoint_relpath="claude", canonical_account_id=None)

            closed_mgr = t2c_profiles.ClaudeProfileManager(
                home_dir=home, config_root=cfg, sandbox_root=sbox, state_root=state,
            )
            with self.assertRaises(t2c_profiles.ClaudeProfileError) as e_closed:
                closed_mgr.connect("work", install_root=inst, auth_runner=_auth_shared)
            self.assertEqual(e_closed.exception.code, "claude_live_route_closed")
            self.assertEqual(called[0], 0)
            self.assertFalse(mgr.profiles_root.exists())

            # 2. Connect in shared_unverified mode -> RO immutable bin copy, providers.toml untouched!
            out_buf = io.StringIO()
            rec_shared = mgr.connect("work", install_root=inst, auth_runner=_auth_shared, stream=out_buf)
            self.assertEqual(rec_shared.identity_mode, t2c_profiles.IDENTITY_MODE_SHARED)
            self.assertEqual(providers_toml.read_bytes(), providers_before)
            self.assertEqual(rec_shared.install_root.lstat().st_mode & 0o777, 0o500)
            self.assertEqual((rec_shared.install_root / "claude").lstat().st_mode & 0o777, 0o500)
            self.assertEqual((rec_shared.install_root / "data.txt").lstat().st_mode & 0o777, 0o400)

            # Second unverified label shares the exact same shared fallback account_hold_key!
            rec_personal = mgr.connect("personal", install_root=inst, auth_runner=_auth_shared, stream=io.StringIO())
            self.assertEqual(rec_personal.account_hold_key, rec_shared.account_hold_key)

            # 3. Gate 2 Check #2 — Direction A: shared_unverified -> canonical_uuid preserves BOTH hold AND 5h/7d usage!
            store = mgr._make_hold_store()
            shared_key = rec_shared.account_hold_key
            _latch_hold(store, shared_key, reason="overage_hold")
            led_shared = t2c_accounting.DurableRollingLedger(mgr.rolling_root / shared_key)
            led_shared.record_tokens(123_456)
            self.assertEqual(led_shared.check_headroom(0), (123_456, 123_456))

            # Disconnect 'work' (holds & rolling preserved!) then reconnect 'work' with canonical UUID
            self.assertEqual(mgr.disconnect("work", stream=io.StringIO()), 0)
            self.assertTrue(store.inspect_account(shared_key).held)

            def _auth_canon_a(_bin, _cfg):
                return t2c_profiles.AuthStatusResult(claude_version="2.1.257", entrypoint_relpath="claude", canonical_account_id="acct-uuid-AAA")

            rec_canon = mgr.connect("work", install_root=inst, auth_runner=_auth_canon_a, stream=io.StringIO())
            self.assertEqual(rec_canon.identity_mode, t2c_profiles.IDENTITY_MODE_CANONICAL)
            self.assertNotEqual(rec_canon.account_hold_key, shared_key)
            # BOTH active hold AND 5h/7d rolling usage carried over to canonical_key!
            self.assertTrue(store.inspect_account(rec_canon.account_hold_key).held)
            self.assertEqual(store.inspect_account(rec_canon.account_hold_key).reason, "overage_hold")
            led_canon = t2c_accounting.DurableRollingLedger(mgr.rolling_root / rec_canon.account_hold_key)
            self.assertEqual(led_canon.check_headroom(0), (123_456, 123_456))

            # 4. Different canonical account reconnect on already-registered label MUST be refused!
            def _auth_canon_b(_bin, _cfg):
                return t2c_profiles.AuthStatusResult(claude_version="2.1.257", entrypoint_relpath="claude", canonical_account_id="acct-uuid-BBB")

            with self.assertRaises(t2c_profiles.ClaudeProfileError) as e_diff:
                mgr.connect("work", install_root=inst, auth_runner=_auth_canon_b, stream=io.StringIO())
            self.assertEqual(e_diff.exception.code, "different_account_reconnect_refused")

            # 5. Gate 2 Check #2 — Direction B: canonical_uuid -> shared_unverified preserves BOTH hold AND 5h/7d usage!
            # Add extra usage + hold on a fresh canonical label 'ops', then transition canonical -> shared_unverified!
            def _auth_canon_c(_bin, _cfg):
                return t2c_profiles.AuthStatusResult(claude_version="2.1.257", entrypoint_relpath="claude", canonical_account_id="acct-uuid-CCC")

            # Clear prior holds on shared_key and rec_canon first so ONLY ops_key holds ambiguous_send_hold!
            plan_sh = store.prepare_recovery(shared_key, affected_labels=("personal",))
            store.execute_recovery(plan_sh)
            plan_w = store.prepare_recovery(rec_canon.account_hold_key, affected_labels=("work",))
            store.execute_recovery(plan_w)
            self.assertFalse(store.inspect_account(shared_key).held)

            rec_ops = mgr.connect("ops", install_root=inst, auth_runner=_auth_canon_c, stream=io.StringIO())
            ops_key = rec_ops.account_hold_key
            _latch_hold(store, ops_key, reason="ambiguous_send_hold")
            led_ops = t2c_accounting.DurableRollingLedger(mgr.rolling_root / ops_key)
            led_ops.record_tokens(50_000)

            # Reconnect 'ops' in-place without canonical UUID (canonical_uuid -> shared_unverified)!
            rec_ops_shared = mgr.connect("ops", install_root=inst, auth_runner=_auth_shared, stream=io.StringIO())
            self.assertEqual(rec_ops_shared.identity_mode, t2c_profiles.IDENTITY_MODE_SHARED)
            self.assertEqual(rec_ops_shared.account_hold_key, shared_key)
            self.assertTrue(store.inspect_account(shared_key).held)
            self.assertEqual(store.inspect_account(shared_key).reason, "ambiguous_send_hold")
            # Shared ledger now includes BOTH the prior 123_456 AND ops's 50_000 = 173_456!
            self.assertEqual(led_shared.check_headroom(0), (173_456, 173_456))

            # 6. Bounded copy refusals: escaping symlink, absolute symlink, FIFO, sandbox path, file count cap
            bad_esc = base / "bad_esc"
            bad_esc.mkdir(mode=0o700)
            (bad_esc / "escape").symlink_to("../../etc/passwd")
            with self.assertRaises(t2c_profiles.ClaudeProfileError) as e_esc:
                mgr.connect("bad1", install_root=bad_esc, auth_runner=_auth_shared)
            self.assertEqual(e_esc.exception.code, "install_symlink_escape")

            bad_abs = base / "bad_abs"
            bad_abs.mkdir(mode=0o700)
            (bad_abs / "abs").symlink_to("/etc/passwd")
            with self.assertRaises(t2c_profiles.ClaudeProfileError) as e_abs:
                mgr.connect("bad2", install_root=bad_abs, auth_runner=_auth_shared)
            self.assertEqual(e_abs.exception.code, "install_symlink_escape")

            bad_fifo = base / "bad_fifo"
            bad_fifo.mkdir(mode=0o700)
            os.mkfifo(bad_fifo / "pipe")
            with self.assertRaises(t2c_profiles.ClaudeProfileError) as e_fifo:
                mgr.connect("bad3", install_root=bad_fifo, auth_runner=_auth_shared)
            self.assertEqual(e_fifo.exception.code, "install_special_file")

            sbox_inst = sbox / "evil-inst"
            sbox_inst.mkdir(mode=0o700)
            with self.assertRaises(t2c_profiles.ClaudeProfileError) as e_sb:
                mgr.connect("bad4", install_root=sbox_inst, auth_runner=_auth_shared)
            self.assertEqual(e_sb.exception.code, "path_inside_sandbox")

            with patch.object(t2c_profiles, "_MAX_TREE_FILES", 1):
                with self.assertRaises(t2c_profiles.ClaudeProfileError) as e_cap:
                    mgr.connect("bad5", install_root=inst, auth_runner=_auth_shared)
                self.assertEqual(e_cap.exception.code, "install_tree_too_many_files")

    def test_status_recover_hold_toctou_damaged_disconnect_and_adapter_fault_isolation(self):
        """Closed-route status/recover-hold/disconnect, TOCTOU digest check, refresh.lock & live-slot refusals,
        damaged profile disconnect, and per-label NEEDS_VERIFY fault isolation in ClaudeT2cSessionAdapter."""
        with (
            tempfile.TemporaryDirectory(prefix="oc-t2c-") as td,
            patch.object(t2c_profiles, "_default_billing_tty_prompt_fn", return_value="y"),
        ):
            base = Path(td)
            base.chmod(0o700)
            home = base / "home"
            cfg = home / ".config" / "oc-sandbox"
            sbox = home / "opencode-sandbox"
            state = home / ".local" / "state" / "oc-sandbox" / "claude"
            for d in (home, cfg, sbox):
                d.mkdir(parents=True, mode=0o700)
            inst = _make_fake_install(base)
            mgr = t2c_profiles.ClaudeProfileManager(
                home_dir=home, config_root=cfg, sandbox_root=sbox, state_root=state,
                allow_closed_live_route_for_testing=True,
            )
            auth_sh = lambda _b, _c: t2c_profiles.AuthStatusResult(claude_version="2.1.257", entrypoint_relpath="claude")
            rec_a = mgr.connect("alpha", install_root=inst, auth_runner=auth_sh, stream=io.StringIO())
            rec_b = mgr.connect("beta", install_root=inst, auth_runner=auth_sh, stream=io.StringIO())

            # status discloses shared-fallback-key without any Stage 0 line and returns 0 when clean
            st_buf = io.StringIO()
            self.assertEqual(mgr.status(stream=st_buf), 0)
            self.assertIn("shared-fallback-key", st_buf.getvalue())
            self.assertNotIn("Stage 0", st_buf.getvalue())
            closed_st = io.StringIO()
            closed_mgr = t2c_profiles.ClaudeProfileManager(
                home_dir=home, config_root=cfg, sandbox_root=sbox, state_root=state,
            )
            self.assertEqual(closed_mgr.status(stream=closed_st), 0)
            self.assertIn("Claude is not available yet", closed_st.getvalue())
            self.assertNotIn("Stage 0", closed_st.getvalue())

            # recover-hold with NO active hold -> 0 prompt, exit 0!
            prompted = [0]
            rh_buf = io.StringIO()
            self.assertEqual(mgr.recover_hold("alpha", confirm_fn=lambda _p: (prompted.__setitem__(0, 1), True)[1], stream=rh_buf), 0)
            self.assertEqual(prompted[0], 0)

            # Latch hold on shared account -> recover-hold refuses while live slot active!
            store = mgr._make_hold_store()
            _latch_hold(store, rec_a.account_hold_key, reason="overage_hold")
            live = store.acquire_live_slot(rec_a.account_hold_key)
            try:
                with self.assertRaises(t2c_profiles.ClaudeProfileError) as e_live:
                    mgr.recover_hold("alpha", confirm_fn=lambda _p: True, stream=io.StringIO())
                self.assertEqual(e_live.exception.code, "live_slot_active")
                with self.assertRaises(t2c_profiles.ClaudeProfileError) as e_disc_live:
                    mgr.disconnect("alpha", stream=io.StringIO())
                self.assertEqual(e_disc_live.exception.code, "live_slot_active")
            finally:
                store.release_live_slot_clean(live)

            # Declining recovery leaves hold intact
            seen_prompts: list[str] = []
            self.assertEqual(mgr.recover_hold("alpha", confirm_fn=lambda p: (seen_prompts.append(p), False)[1], stream=io.StringIO()), 1)
            self.assertIn("alpha, beta", seen_prompts[0])
            self.assertTrue(store.inspect_account(rec_a.account_hold_key).held)

            # TOCTOU: mutating hold between prepare_recovery and execute_recovery fails closed!
            def _tamper_during_prompt(_p: str) -> bool:
                hold_file = mgr.holds_root / "ordinary-holds" / rec_a.account_hold_key / "ordinary-hold.json"
                data = json.loads(hold_file.read_text(encoding="utf-8"))
                data["operation_id"] = secrets.token_hex(16)
                hold_file.write_text(json.dumps(data), encoding="utf-8")
                return True

            with self.assertRaises(t2c_profiles.ClaudeProfileError) as e_toctou:
                mgr.recover_hold("alpha", confirm_fn=_tamper_during_prompt, stream=io.StringIO())
            self.assertEqual(e_toctou.exception.code, "recovery_failed")

            # Clean approval clears hold + reconciles orphan rolling ledger reservations
            led = t2c_accounting.DurableRollingLedger(mgr.rolling_root / rec_a.account_hold_key)
            led.reserve("orphan-1", 5000)
            self.assertTrue(led.has_reservations())
            self.assertEqual(mgr.recover_hold("alpha", confirm_fn=lambda _p: True, stream=io.StringIO()), 0)
            self.assertFalse(store.inspect_account(rec_a.account_hold_key).held)
            self.assertFalse(led.has_reservations())

            # Host-only profile lock held -> disconnect refuses!
            mgr.locks_root.mkdir(parents=True, mode=0o700, exist_ok=True)
            rlock = mgr.locks_root / t2c_namespace.profile_refresh_lock_filename("alpha")
            rfd = os.open(rlock, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
            fcntl.flock(rfd, fcntl.LOCK_EX)
            try:
                with self.assertRaises(t2c_profiles.ClaudeProfileError) as e_ref:
                    mgr.disconnect("alpha", stream=io.StringIO())
                self.assertEqual(e_ref.exception.code, "refresh_lock_busy")
            finally:
                fcntl.flock(rfd, fcntl.LOCK_UN)
                os.close(rfd)

            # Corrupt 'beta/profile.json' -> status reports DAMAGED (rc=1) while 'alpha' stays healthy!
            (mgr.profiles_root / "beta" / "profile.json").write_text("{corrupt", encoding="ascii")
            st_dmg = io.StringIO()
            self.assertEqual(mgr.status(stream=st_dmg), 1)
            self.assertIn("DAMAGED", st_dmg.getvalue())
            self.assertIn("- alpha: ready", st_dmg.getvalue())

            # ClaudeT2cSessionAdapter default loader isolates damaged 'beta' -> NEEDS_VERIFY while 'alpha' stays READY!
            ad = t2c_session_adapter.ClaudeT2cSessionAdapter(
                home_dir=home, config_root=cfg, sandbox_root=sbox, state_root=state,
                mounted_homes=(sbox,),
                allow_closed_live_route_for_testing=True,
                version_probe_fn=lambda r, p: (p.claude_version, t2c_pin.compute_tree_digest(r)),
            )
            self.assertEqual(
                ad.preflight_instance(ProviderInstanceSpec(kind="claude", label="alpha", enabled=True, auth_mode="subscription")).readiness,
                ReadinessState.READY,
            )
            pf_beta = ad.preflight_instance(ProviderInstanceSpec(kind="claude", label="beta", enabled=True, auth_mode="subscription"))
            self.assertEqual(pf_beta.readiness, ReadinessState.NEEDS_VERIFY)
            self.assertIn("damaged", pf_beta.route_policy)
            self.assertIn("oc-sandbox claude disconnect beta", pf_beta.route_policy)

            # Damaged 'beta' disconnect refuses while ANY Claude live slot is active, then succeeds once released!
            live2 = store.acquire_live_slot(rec_a.account_hold_key)
            try:
                with self.assertRaises(t2c_profiles.ClaudeProfileError) as e_dmg_live:
                    mgr.disconnect("beta", stream=io.StringIO())
                self.assertEqual(e_dmg_live.exception.code, "live_slot_active")
            finally:
                store.release_live_slot_clean(live2)
            disc_buf = io.StringIO()
            self.assertEqual(mgr.disconnect("beta", stream=disc_buf), 0)
            self.assertIn("Anthropic account settings", disc_buf.getvalue())
            self.assertFalse((mgr.profiles_root / "beta").exists())

            # Clean disconnect of 'alpha' works too
            self.assertEqual(mgr.disconnect("alpha", stream=io.StringIO()), 0)
            self.assertFalse((mgr.profiles_root / "alpha").exists())

    def test_cli_entry_package_verification_and_stubbed_oc_sandbox_dispatcher(self):
        """cli_entry package integrity checks (including allowlisted non-.py files) and stubbed ./oc-sandbox CLI checks."""
        # Package verifier accepts real checkout (with native_namespace.c and rule4_vectors.json)
        with tempfile.TemporaryDirectory(prefix="oc-t2c-") as td:
            base = Path(td)
            base.chmod(0o700)
            pkg = base / "oc_claude"
            pkg.mkdir(mode=0o700)
            (pkg / "__init__.py").write_text("", encoding="ascii")
            (pkg / "native_namespace.c").write_text("/* ok */\n", encoding="ascii")
            cli_entry.verify_package(pkg, package_name="oc_claude")
            # Reject unexpected non-.py file
            (pkg / "rogue.txt").write_text("bad", encoding="ascii")
            with self.assertRaises(ValueError):
                cli_entry.verify_package(pkg, package_name="oc_claude")
            (pkg / "rogue.txt").unlink()
            # Reject __pycache__
            (pkg / "__pycache__").mkdir(mode=0o700)
            with self.assertRaises(ValueError):
                cli_entry.verify_package(pkg, package_name="oc_claude")
            (pkg / "__pycache__").rmdir()
            # Reject group-writable file
            (pkg / "__init__.py").chmod(0o660)
            with self.assertRaises(ValueError):
                cli_entry.verify_package(pkg, package_name="oc_claude")
            (pkg / "__init__.py").chmod(0o600)
            # Reject hardlink (nlink != 1)
            os.link(pkg / "__init__.py", base / "hardlink.py")
            with self.assertRaises(ValueError):
                cli_entry.verify_package(pkg, package_name="oc_claude")
            (base / "hardlink.py").unlink()

            # cli_entry.run dispatch branches with injected manager_factory (isolated check mocked when running under unittest)
            home = base / "h"
            cfg = home / ".config" / "oc-sandbox"
            sbox = home / "opencode-sandbox"
            state = home / ".local" / "state" / "oc-sandbox" / "claude"
            for d in (home, cfg, sbox):
                d.mkdir(parents=True, mode=0o700)
            mgr = t2c_profiles.ClaudeProfileManager(home_dir=home, config_root=cfg, sandbox_root=sbox, state_root=state)
            with patch.object(cli_entry, "load_cli", return_value=t2c_profiles):
                out = io.StringIO()
                err = io.StringIO()
                self.assertEqual(cli_entry.run(["local", "status"], stdout=out, stderr=err, manager_factory=lambda: mgr), 0)
                self.assertIn("Claude is not available yet", out.getvalue())
                self.assertNotIn("Stage 0", out.getvalue())
                self.assertEqual(cli_entry.run(["badmode", "status"], stdout=out, stderr=err, manager_factory=lambda: mgr), 2)
                self.assertEqual(cli_entry.run(["local", "bogus"], stdout=out, stderr=err, manager_factory=lambda: mgr), 2)
                self.assertEqual(
                    cli_entry.run(["local", "connect", "work", "--install-root", str(base)], stdout=out, stderr=err, manager_factory=lambda: mgr),
                    1,
                )
                self.assertIn("Claude is not available yet: sign-in and required protections are still missing.", err.getvalue())
                self.assertEqual(cli_entry.run(["local", "disconnect", "missing"], stdout=out, stderr=err, manager_factory=lambda: mgr), 1)
                self.assertEqual(cli_entry.run(["local", "recover-hold", "missing"], stdout=out, stderr=err, manager_factory=lambda: mgr), 1)
            with patch.object(cli_entry, "load_cli", side_effect=ValueError("bad")):
                err2 = io.StringIO()
                self.assertEqual(cli_entry.run(["local", "status"], stderr=err2), 1)

            # Stubbed real ./oc-sandbox bash CLI checks (scratch HOME + stub podman recording every call!)
            stub_bin = base / "stub-bin"
            stub_bin.mkdir(mode=0o700)
            podman_log = base / "podman.log"
            podman_stub = stub_bin / "podman"
            podman_stub.write_text(f"#!/bin/sh\necho \"$@\" >> {podman_log}\nexit 99\n", encoding="ascii")
            podman_stub.chmod(0o700)
            env_cli = {
                "HOME": str(home),
                "PATH": f"{stub_bin}:/usr/bin:/bin",
                "LC_ALL": "C",
            }
            # 1. `oc-sandbox claude status` works offline while live route is closed and creates 0 podman calls!
            r_st = subprocess.run(
                [str(REPO_ROOT / "oc-sandbox"), "claude", "status"],
                env=env_cli, capture_output=True, text=True, timeout=10.0,
            )
            self.assertEqual(r_st.returncode, 0, r_st.stderr)
            self.assertIn("Claude is not available yet: sign-in and required protections are still missing.", r_st.stdout)
            self.assertNotIn("Stage 0", r_st.stdout)
            self.assertFalse(podman_log.exists())

            # 2. `oc-sandbox claude connect work --install-root /tmp/x` fails closed while live route is closed (0 podman calls)
            r_cn = subprocess.run(
                [str(REPO_ROOT / "oc-sandbox"), "claude", "connect", "work", "--install-root", str(base)],
                env=env_cli, capture_output=True, text=True, timeout=10.0,
            )
            self.assertNotEqual(r_cn.returncode, 0)
            self.assertIn("Claude is not available yet: sign-in and required protections are still missing.", r_cn.stderr)
            self.assertFalse(podman_log.exists())

            # 3. Invalid label & misplaced --install-root rejected by bash dispatcher
            r_lbl = subprocess.run(
                [str(REPO_ROOT / "oc-sandbox"), "claude", "disconnect", "Bad_Label"],
                env=env_cli, capture_output=True, text=True, timeout=10.0,
            )
            self.assertNotEqual(r_lbl.returncode, 0)
            r_flag = subprocess.run(
                [str(REPO_ROOT / "oc-sandbox"), "claude", "status", "--install-root", str(base)],
                env=env_cli, capture_output=True, text=True, timeout=10.0,
            )
            self.assertNotEqual(r_flag.returncode, 0)

            # 4. `oc-sandbox --provider claude` & `--provider claude/work` (local & --remote) fail closed on LIVE_ROUTE_OPEN
            #    offline before any DNS, SSH, key store, or Podman call!
            unavail = "Claude is not available yet: sign-in and required protections are still missing."
            for extra_args in ((), ("--remote",)):
                for prov in ("claude", "claude/work"):
                    r_p = subprocess.run(
                        [str(REPO_ROOT / "oc-sandbox"), *extra_args, "--provider", prov],
                        env=env_cli, capture_output=True, text=True, timeout=10.0,
                    )
                    self.assertNotEqual(r_p.returncode, 0)
                    self.assertIn(unavail, r_p.stderr)
                    self.assertNotIn("claude connect", r_p.stderr.lower())
                    self.assertFalse(podman_log.exists())

            # 4b. Broken live-route check reports a distinct fixed failure sentence (never mislabeled)
            broken_dir = base / "broken-live-route-script"
            broken_dir.mkdir(mode=0o700)
            broken_oc = broken_dir / "oc-sandbox"
            shutil.copy2(REPO_ROOT / "oc-sandbox", broken_oc)
            broken_oc.chmod(0o755)
            (broken_dir / "oc_claude").mkdir(mode=0o700)
            (broken_dir / "oc_claude" / "__init__.py").write_text("", encoding="ascii")
            (broken_dir / "oc_claude" / "live_route.py").write_text("raise RuntimeError('broken')\n", encoding="ascii")
            r_broken = subprocess.run(
                [str(broken_oc), "--remote", "--provider", "claude/work"],
                env=env_cli, capture_output=True, text=True, timeout=10.0,
            )
            self.assertNotEqual(r_broken.returncode, 0)
            self.assertIn("availability check failed", r_broken.stderr)
            self.assertNotIn("Claude is not available yet", r_broken.stderr)
            self.assertNotIn("RuntimeError", r_broken.stderr)
            self.assertFalse(podman_log.exists())

            # 4c. ClaudeT2cSessionAdapter placement validation, for_remote_placement(), and build_claude_routes_payload()
            with self.assertRaises(ValueError):
                t2c_session_adapter.ClaudeT2cSessionAdapter(placement="bogus")
            # Default production adapter stays closed for BOTH local and remote
            ad_closed = t2c_session_adapter.ClaudeT2cSessionAdapter(config_root=cfg, sandbox_root=sbox, home_dir=home)
            ad_closed_rem = ad_closed.for_remote_placement()
            self.assertFalse(ad_closed.is_qualified("subscription", "sandbox"))
            self.assertFalse(ad_closed.is_qualified("subscription", "remote"))
            self.assertFalse(ad_closed_rem.is_qualified("subscription", "sandbox"))
            # Offline test opt-in qualifies subscription + sandbox/remote without any config file
            ad_local = t2c_session_adapter.ClaudeT2cSessionAdapter(
                config_root=cfg, sandbox_root=sbox, home_dir=home, allow_closed_live_route_for_testing=True,
            )
            ad_rem = ad_local.for_remote_placement()
            self.assertFalse(ad_local.is_qualified("subscription", "bogus"))
            self.assertFalse(ad_local.is_qualified("api_key", "sandbox"))
            self.assertTrue(ad_local.is_qualified("subscription", "sandbox"))
            self.assertTrue(ad_local.is_qualified("subscription", "remote"))
            self.assertTrue(ad_rem.is_qualified("subscription", "sandbox"))
            self.assertTrue(ad_rem.is_qualified("subscription", "remote"))
            empty_plan = type("Plan", (), {"admitted": (), "initial_provider_id": ""})()
            self.assertIsNone(
                t2c_session_adapter.build_claude_routes_payload(plan=empty_plan, slot_ports={}, slot_tokens={})
            )
            empty_mounts_dir = base / "empty-mounts"
            empty_mounts_dir.mkdir(mode=0o700)
            m_empty = t2c_session_adapter.prepare_claude_agent_mounts(
                empty_mounts_dir, plan=empty_plan, slot_ports={}, slot_tokens={},
            )
            self.assertEqual(json.loads(m_empty.routes_path.read_text(encoding="ascii")), {"default_route": None, "models": {}})
            # Non-/sandbox derived_cwd fails closed in _scan_mounted_homes
            ad_bad_cwd = t2c_session_adapter.ClaudeT2cSessionAdapter(
                config_root=cfg, sandbox_root=sbox, home_dir=home, mounted_homes=(home,),
            )
            ad_bad_cwd.configure_launch_context(derived_cwd="/etc", claude_slot_count=1)
            bad_cwd_pf = ad_bad_cwd._scan_mounted_homes(
                ProviderInstanceSpec(kind="claude", label="work", enabled=True, auth_mode="subscription")
            )
            self.assertIsNotNone(bad_cwd_pf)
            self.assertEqual(bad_cwd_pf.readiness, ReadinessState.NEEDS_VERIFY)
            self.assertIn("invalid_derived_cwd", bad_cwd_pf.route_policy)

    def test_per_session_entered_pending_does_not_revoke_on_sibling_stream_exit(self):
        """When stream A is in verdict_pending and sibling stream B exits normally, B MUST NOT revoke the route."""
        with tempfile.TemporaryDirectory(prefix="oc-t2c-") as td:
            base = Path(td)
            base.chmod(0o700)
            sbox = base / "sbox"
            holds = base / "holds"
            inst = base / f"inst-{secrets.token_hex(8)}"
            cfg_d = base / "cfg-plain"
            for d in (sbox, holds, inst, cfg_d):
                d.mkdir(mode=0o700)
            ex = inst / "claude"
            ex.write_text("#!/bin/sh\nexit 0\n", encoding="ascii")
            ex.chmod(0o700)
            store = OrdinaryHoldStore(holds, "claude", require_scope_key=True, sandbox_root=sbox)
            skey = store.load_or_create_scope_key()
            ak = derive_keyed_account_key("claude", skey, b"c6-p3-acct")
            snap = t2c_session_adapter.ClaudeProfileSnapshot(
                label="work", account_hold_key=ak, install_root=inst,
                binary_pin=t2c_pin.ClaudeBinaryPin(t2c_launch.PINNED_SDK_VERSION, "2.1.257", t2c_pin.compute_tree_digest(inst), "claude"),
                observed_claude_version="2.1.257", models=("claude-sonnet-4-6",), config_dir=cfg_d,
            )
            t2c_profiles.write_billing_attestation(
                base,
                t2c_profiles.prompt_billing_attestation(
                    label="work", account_hold_key=ak, prompt_fn=lambda _p: "y", ttl_days=30,
                ),
                sandbox_root=sbox,
            )
            revoked = [0]
            brk = t2c_session_adapter.ClaudeT2cBroker(
                snapshot=snap, socket_path=base / "p3.sock", relay_proof=b"p" * 32,
                worker_token="tok-p3", allowed_opaque_models={"oc-claude-0000000000000001": "claude-sonnet-4-6"},
                projected_models=(), hold_store=store, rolling_ledger=t2c_accounting.DurableRollingLedger(base / "led"),
                request_budget=LaunchBudgetCoordinator().budget_for("claude--work", "claude/work"),
                tools_enabled=False,
                options=t2c_session_adapter.ClaudeBrokerOptions(
                    on_revoke=lambda: revoked.__setitem__(0, revoked[0] + 1),
                    runner_factory=lambda **_kw: t2c_session_adapter.SpawnedClaudeProcess(
                        proc=type("P", (), {"poll": lambda self: 0})(), kill_fn=lambda: None, namespace_plan=None,
                    ),
                    sandbox_root=sbox,
                    locks_dir=base / "locks",
                ),
            )
            brk._locks_dir.mkdir(parents=True, mode=0o700, exist_ok=True)
            launch_obj = t2c_launch.validate_launch_inputs(
                ["shim", "--model=oc-claude-0000000000000001"],
                "/sandbox",
                {**t2c_launch.EXPECTED_SDK_ENV_CONSTANTS, "CLAUDE_CONFIG_DIR": t2c_launch.SANDBOX_EMPTY_CLAUDE_CONFIG_DIR},
                expected_derived_cwd="/sandbox",
                allowed_opaque_models={"oc-claude-0000000000000001": "claude-sonnet-4-6"},
            )
            # Simulate stream A having set broker._admissions_closed; sibling stream B exits normally (entered_pending=False)
            brk.close_new_admissions()
            s_a, s_b = socket.socketpair()
            s_a.settimeout(5.0)
            s_b.settimeout(5.0)
            try:
                with patch.object(
                    t2c_holder.ClaudeT2cHolder, "run_subprocess_session",
                    return_value=t2c_holder.HolderOutcome(exit_reason="eof", route_retired=False),
                ):
                    brk._run_holder_session(s_a, ex, launch_obj, "oc-claude-0000000000000001", "claude-sonnet-4-6")
                # Sibling stream B exiting MUST NOT revoke the broker while stream A waits!
                self.assertEqual(revoked[0], 0)
                self.assertFalse(brk._revoked.is_set())
            finally:
                s_a.close(); s_b.close(); brk.close()


    def test_profiles_cli_and_ledger_merge_complete_branch_coverage(self) -> None:
        """Exhaustive error-path & edge-branch coverage for t2c_profiles, cli_entry, and t2c_accounting.merge_from."""
        import runpy
        import stat
        from types import SimpleNamespace
        from oc_claude import t2c_accounting
        from oc_claude.t2c_launch import T2cRefusal
        from oc_providers.ordinary_holds import OrdinaryHoldLockBusyError, OrdinaryHoldStore

        with (
            tempfile.TemporaryDirectory(prefix="oc-t2c-") as td,
            patch.object(t2c_profiles, "_default_billing_tty_prompt_fn", return_value="y"),
        ):
            base = Path(td)
            base.chmod(0o700)
            home = base / "home"
            cfg = home / ".config" / "oc-sandbox"
            sbox = home / "opencode-sandbox"
            state = home / ".local" / "state" / "oc-sandbox" / "claude"
            for d in (home, cfg, sbox):
                d.mkdir(parents=True, mode=0o700)
            mgr = t2c_profiles.ClaudeProfileManager(
                home_dir=home, config_root=cfg, sandbox_root=sbox, state_root=state,
                allow_closed_live_route_for_testing=True,
            )
            uid = os.getuid()

            # 1. _normalize_var_home & _default_home
            self.assertEqual(t2c_profiles._normalize_var_home(Path("/var/home")), Path("/home"))
            self.assertEqual(t2c_profiles._normalize_var_home(Path("/var/home/alice/x")), Path("/home/alice/x"))
            self.assertTrue(t2c_profiles._default_home().is_absolute())
            self.assertIsInstance(t2c_profiles.ClaudeProfileManager(), t2c_profiles.ClaudeProfileManager)

            # 2. _verify_trusted_ancestor_walk edge cases: relative, lstat OSError, /home->/var/home, symlink, wrong owner, writable dir
            with self.assertRaisesRegex(t2c_profiles.ClaudeProfileError, "absolute"):
                t2c_profiles._verify_trusted_ancestor_walk(Path("rel/path"), sandbox_root=sbox, uid=uid)
            sym_d = base / "symd"
            sym_d.symlink_to(home)
            with self.assertRaisesRegex(t2c_profiles.ClaudeProfileError, "symlink"):
                t2c_profiles._verify_trusted_ancestor_walk(sym_d / "sub", sandbox_root=sbox, uid=uid)
            wr_d = base / "worldw"
            wr_d.mkdir(mode=0o700)
            os.chmod(wr_d, 0o777)
            try:
                with self.assertRaisesRegex(t2c_profiles.ClaudeProfileError, "writable"):
                    t2c_profiles._verify_trusted_ancestor_walk(wr_d / "sub", sandbox_root=sbox, uid=uid)
            finally:
                os.chmod(wr_d, 0o700)
            with patch.object(Path, "lstat", side_effect=PermissionError("no")):
                with self.assertRaisesRegex(t2c_profiles.ClaudeProfileError, "inspect"):
                    t2c_profiles._verify_trusted_ancestor_walk(base / "x", sandbox_root=sbox, uid=uid)
            with patch.object(Path, "lstat", return_value=SimpleNamespace(st_mode=stat.S_IFDIR | 0o700, st_uid=uid + 1)):
                with self.assertRaisesRegex(t2c_profiles.ClaudeProfileError, "owned"):
                    t2c_profiles._verify_trusted_ancestor_walk(base / "x", sandbox_root=sbox, uid=uid)
            # /home -> /var/home symlink allowed
            real_lstat = Path.lstat
            def _home_lnk_lstat(p):
                if str(p) == "/home":
                    return SimpleNamespace(st_mode=stat.S_IFLNK | 0o777, st_uid=0)
                return real_lstat(p)
            with (
                patch.object(Path, "lstat", _home_lnk_lstat),
                patch.object(Path, "resolve", lambda p, *a, **kw: Path("/var/home") if str(p) == "/home" else p),
            ):
                t2c_profiles._verify_trusted_ancestor_walk(Path("/home/nonexistent-c6-test-dir"), sandbox_root=sbox, uid=uid)

            # _ensure_private_dir creates intermediate dirs 0o700 even under permissive umask & rejects non-dir/wrong-owner
            f_not_dir = base / "file_as_dir"
            f_not_dir.write_text("x", encoding="utf-8")
            with self.assertRaisesRegex(t2c_profiles.ClaudeProfileError, "trusted directory"):
                t2c_profiles._ensure_private_dir(f_not_dir, sandbox_root=sbox, uid=uid)
            d_other = base / "other_owner_dir"
            d_other.mkdir(mode=0o700)
            with patch.object(t2c_profiles.os, "fstat", return_value=SimpleNamespace(st_mode=stat.S_IFDIR | 0o700, st_uid=uid + 1)):
                with self.assertRaisesRegex(t2c_profiles.ClaudeProfileError, "not owned"):
                    t2c_profiles._ensure_private_dir(d_other, sandbox_root=sbox, uid=uid)
            old_um = os.umask(0o022)
            try:
                nested = t2c_profiles._ensure_private_dir(base / "deep_a" / "deep_b", sandbox_root=sbox, uid=uid)
            finally:
                os.umask(old_um)
            self.assertEqual(stat.S_IMODE((base / "deep_a").lstat().st_mode), 0o700)
            self.assertEqual(stat.S_IMODE(nested.lstat().st_mode), 0o700)

            # _read_bounded_file: oversize via st_size & streaming total > max_bytes
            big_f = base / "big.json"
            big_f.write_bytes(b"a" * 32)
            with self.assertRaisesRegex(t2c_profiles.ClaudeProfileError, "untrusted"):
                t2c_profiles._read_bounded_file(big_f, max_bytes=8, uid=uid)
            with patch.object(t2c_profiles.os, "fstat", return_value=SimpleNamespace(st_mode=stat.S_IFREG | 0o600, st_uid=uid, st_size=4)):
                with self.assertRaisesRegex(t2c_profiles.ClaudeProfileError, "size cap"):
                    t2c_profiles._read_bounded_file(big_f, max_bytes=8, uid=uid)

            # _registration_lock untrusted uid
            p_tmp = base / "plock"
            p_tmp.mkdir(mode=0o700)
            with patch.object(t2c_profiles.os, "fstat", return_value=SimpleNamespace(st_mode=stat.S_IFREG | 0o600, st_uid=uid + 1)):
                with self.assertRaisesRegex(t2c_profiles.ClaudeProfileError, "untrusted"):
                    with t2c_profiles._registration_lock(p_tmp, uid=uid):
                        pass

            # _copy_reg_file_bounded size cap (fstat + streaming) & copy_install_root_immutable non-dir
            with self.assertRaisesRegex(t2c_profiles.ClaudeProfileError, "directory"):
                t2c_profiles.copy_install_root_immutable(big_f, base / "dest_nd", sandbox_root=sbox, uid=uid)
            src_c = base / "srcc"; dst_c = base / "dstc"
            src_c.mkdir(mode=0o700); dst_c.mkdir(mode=0o700)
            (src_c / "f").write_bytes(b"abcdef")
            sfd = os.open(src_c, t2c_profiles._OPEN_DIR)
            dfd = os.open(dst_c, t2c_profiles._OPEN_DIR)
            try:
                with patch.object(t2c_profiles.os, "fstat", return_value=SimpleNamespace(st_mode=stat.S_IFIFO | 0o600, st_size=0)):
                    with self.assertRaisesRegex(t2c_profiles.ClaudeProfileError, "not a regular file"):
                        t2c_profiles._copy_reg_file_bounded(sfd, dfd, "f", mode=0o600, tree_bytes=[0])
                with patch.object(t2c_profiles, "_MAX_FILE_BYTES", 2):
                    with self.assertRaisesRegex(t2c_profiles.ClaudeProfileError, "1 GiB"):
                        t2c_profiles._copy_reg_file_bounded(sfd, dfd, "f", mode=0o600, tree_bytes=[0])
                with patch.object(t2c_profiles, "_MAX_TREE_BYTES", 2):
                    with self.assertRaisesRegex(t2c_profiles.ClaudeProfileError, "1 GiB"):
                        t2c_profiles._copy_reg_file_bounded(sfd, dfd, "f", mode=0o600, tree_bytes=[0])
                with (
                    patch.object(t2c_profiles, "_MAX_FILE_BYTES", 2),
                    patch.object(t2c_profiles.os, "fstat", return_value=SimpleNamespace(st_mode=stat.S_IFREG | 0o600, st_size=1)),
                ):
                    with self.assertRaisesRegex(t2c_profiles.ClaudeProfileError, "1 GiB"):
                        t2c_profiles._copy_reg_file_bounded(sfd, dfd, "f", mode=0o600, tree_bytes=[0])
                (dst_c / "f").unlink()
                with (
                    patch.object(t2c_profiles, "_MAX_TREE_BYTES", 2),
                    patch.object(t2c_profiles.os, "fstat", return_value=SimpleNamespace(st_mode=stat.S_IFREG | 0o600, st_size=1)),
                ):
                    with self.assertRaisesRegex(t2c_profiles.ClaudeProfileError, "1 GiB"):
                        t2c_profiles._copy_reg_file_bounded(sfd, dfd, "f", mode=0o600, tree_bytes=[0])
            finally:
                os.close(sfd); os.close(dfd)

            # _load_history fails closed on corrupt JSON, non-dict, invalid entry, or symlink/unreadable
            hdir = base / "hdir"; hdir.mkdir(mode=0o700)
            (hdir / t2c_profiles._HISTORY_FILE).write_text("{bad", encoding="utf-8")
            with self.assertRaisesRegex(t2c_profiles.ClaudeProfileError, "damaged"):
                t2c_profiles._load_history(hdir, uid=uid)
            (hdir / t2c_profiles._HISTORY_FILE).write_text("[1,2]", encoding="utf-8")
            with self.assertRaisesRegex(t2c_profiles.ClaudeProfileError, "JSON object"):
                t2c_profiles._load_history(hdir, uid=uid)
            (hdir / t2c_profiles._HISTORY_FILE).write_text(json.dumps({"bad!": {}}), encoding="utf-8")
            with self.assertRaisesRegex(t2c_profiles.ClaudeProfileError, "invalid entry"):
                t2c_profiles._load_history(hdir, uid=uid)
            (hdir / t2c_profiles._HISTORY_FILE).unlink()
            (hdir / t2c_profiles._HISTORY_FILE).symlink_to(base / "nonexistent")
            with self.assertRaisesRegex(t2c_profiles.ClaudeProfileError, "unreadable"):
                t2c_profiles._load_history(hdir, uid=uid)

            # _carry_over_hold_and_rolling edge cases: same key, unheld source + no rolling dir, dest already held
            hs = mgr._make_hold_store()
            hs.load_or_create_scope_key()
            k1 = "1" * 64
            k2 = "2" * 64
            t2c_profiles._carry_over_hold_and_rolling(hold_store=hs, rolling_root=mgr.rolling_root, source_key=k1, dest_key=k1)
            t2c_profiles._carry_over_hold_and_rolling(hold_store=hs, rolling_root=mgr.rolling_root, source_key=k1, dest_key=k2)
            for kk in (k1, k2):
                op = secrets.token_hex(16)
                hs.settle_pending_send(
                    kk, operation_id=op, settlement_outcome="overage_hold", hold_on_ambiguity=True,
                    hold_record=OrdinaryHoldRecord(
                        provider="claude", account_key=kk, reason="overage_hold", created_at_unix=int(time.time()),
                        launch_id=secrets.token_hex(16), slot_live_id=secrets.token_hex(16), operation_id=op,
                        model="claude-sonnet-4-6", worst_case_input=100, worst_case_output=100, worst_case_units=200,
                        observed_input=None, observed_output=None, consecutive_missing_usage=0,
                    ),
                )
            t2c_profiles._carry_over_hold_and_rolling(hold_store=hs, rolling_root=mgr.rolling_root, source_key=k1, dest_key=k2)

            # _has_any_live_claude_slot missing dir & stale lock; _has_live_slot_for_account stale lock
            self.assertFalse(t2c_profiles._has_any_live_claude_slot(base / "no-holds"))
            stale_dir = mgr.holds_root / "ordinary-holds" / k1
            stale_dir.mkdir(parents=True, exist_ok=True)
            stale_lock = stale_dir / f"live-{secrets.token_hex(16)}.lock"
            stale_lock.write_text("", encoding="utf-8")
            stale_lock.chmod(0o600)
            self.assertFalse(t2c_profiles._has_any_live_claude_slot(mgr.holds_root))
            self.assertFalse(t2c_profiles._has_live_slot_for_account(mgr.holds_root, k1))

            # _parse_profile_record non-dict & schema invalid; _scan_profile_records bad entry
            p_scan = base / "pscan"; p_scan.mkdir(mode=0o700)
            (p_scan / "not-a-dir").write_text("x", encoding="utf-8")
            (p_scan / "nondict").mkdir(mode=0o700)
            (p_scan / "nondict" / "profile.json").write_text("[]", encoding="utf-8")
            (p_scan / "badschema").mkdir(mode=0o700)
            (p_scan / "badschema" / "profile.json").write_text('{"state":"ready"}', encoding="utf-8")
            scanned = {r.label: r for r in t2c_profiles._scan_profile_records(p_scan, uid=uid)}
            self.assertEqual(scanned["not-a-dir"].state, "damaged")
            self.assertEqual(scanned["nondict"].state, "damaged")
            self.assertEqual(scanned["badschema"].state, "damaged")

            # _default_attended_prompt: no tty, background tty, yes, no
            with patch.object(t2c_profiles.os, "open", side_effect=OSError("no tty")):
                with self.assertRaisesRegex(t2c_profiles.ClaudeProfileError, "controlling terminal"):
                    t2c_profiles._default_attended_prompt("ok? ")
            pr_t, pw_t = os.pipe()
            with (
                patch.object(t2c_profiles.os, "open", return_value=pr_t),
                patch.object(t2c_profiles.os, "tcgetpgrp", return_value=os.getpgrp() + 999),
            ):
                with self.assertRaisesRegex(t2c_profiles.ClaudeProfileError, "foreground"):
                    t2c_profiles._default_attended_prompt("ok? ")
            os.close(pw_t)
            for answer, expected in ((b"y\n", True), (b"no\n", False), (b"123456789", False)):
                pr_a, pw_a = os.pipe()
                os.write(pw_a, answer)
                os.close(pw_a)
                with (
                    patch.object(t2c_profiles.os, "open", return_value=pr_a),
                    patch.object(t2c_profiles.os, "tcgetpgrp", return_value=os.getpgrp()),
                    patch.object(t2c_profiles.termios, "tcflush", return_value=None),
                    patch.object(t2c_profiles.os, "write", return_value=1),
                ):
                    self.assertIs(t2c_profiles._default_attended_prompt("ok? "), expected)

            # connect/status/recover_hold/disconnect error branches
            inst = _make_fake_install(base)
            with self.assertRaisesRegex(t2c_profiles.ClaudeProfileError, "Invalid"):
                mgr.connect("bad!label", install_root=inst, auth_runner=lambda b, c: t2c_profiles.AuthStatusResult("2.1.257", "claude"))
            with self.assertRaisesRegex(t2c_profiles.ClaudeProfileError, "Invalid"):
                mgr.recover_hold("bad!label")
            with self.assertRaisesRegex(t2c_profiles.ClaudeProfileError, "Invalid"):
                mgr.disconnect("bad!label")
            with patch.object(t2c_profiles, "verify_pinned_installation", side_effect=T2cRefusal("bad_pin")):
                with self.assertRaisesRegex(t2c_profiles.ClaudeProfileError, "bad_pin"):
                    mgr.connect("pinerr", install_root=inst, auth_runner=lambda b, c: t2c_profiles.AuthStatusResult("2.1.257", "claude"))
            with self.assertRaisesRegex(t2c_profiles.ClaudeProfileError, "approved"):
                mgr.connect("nomod", install_root=inst, auth_runner=lambda b, c: t2c_profiles.AuthStatusResult("2.1.257", "claude", models=("claude-bad",)))

            rec_w = mgr.connect(
                "work", install_root=inst,
                auth_runner=lambda b, c: t2c_profiles.AuthStatusResult("2.1.257", "claude", canonical_account_id="acct-same"),
                stream=io.StringIO(),
            )
            # Reconnect keeping same canonical account (covers 693->692)
            mgr.connect(
                "work", install_root=inst,
                auth_runner=lambda b, c: t2c_profiles.AuthStatusResult("2.1.257", "claude", canonical_account_id="acct-same"),
                stream=io.StringIO(),
            )
            # Reconnect blocked when live slot active
            with patch.object(t2c_profiles, "_has_live_slot_for_account", return_value=True):
                with self.assertRaisesRegex(t2c_profiles.ClaudeProfileError, "live Claude slot"):
                    mgr.connect("work", install_root=inst, auth_runner=lambda b, c: t2c_profiles.AuthStatusResult("2.1.257", "claude"))
            # Disconnect missing label when profiles_root exists (line 834)
            with self.assertRaisesRegex(t2c_profiles.ClaudeProfileError, "not registered"):
                mgr.disconnect("nonexistent")

            # status() with held account, lock-busy, and missing holds_root
            op_w = secrets.token_hex(16)
            hs.settle_pending_send(
                rec_w.account_hold_key, operation_id=op_w, settlement_outcome="overage_hold", hold_on_ambiguity=True,
                hold_record=OrdinaryHoldRecord(
                    provider="claude", account_key=rec_w.account_hold_key, reason="overage_hold",
                    created_at_unix=int(time.time()), launch_id=secrets.token_hex(16), slot_live_id=secrets.token_hex(16),
                    operation_id=op_w, model="claude-sonnet-4-6", worst_case_input=100, worst_case_output=100,
                    worst_case_units=200, observed_input=None, observed_output=None, consecutive_missing_usage=0,
                ),
            )
            st_held = io.StringIO()
            self.assertEqual(mgr.status(stream=st_held), 0)
            self.assertIn("[HELD: overage_hold]", st_held.getvalue())
            with patch.object(OrdinaryHoldStore, "inspect_account", side_effect=OrdinaryHoldLockBusyError("busy")):
                st_busy = io.StringIO()
                self.assertEqual(mgr.status(stream=st_busy), 0)
                self.assertIn("[hold-lock-busy]", st_busy.getvalue())
            # recover_hold on held account WITHOUT rolling ledger dir (branch 815->819)
            self.assertEqual(mgr.recover_hold("work", confirm_fn=lambda _: True, stream=io.StringIO()), 0)
            # recover_hold on orphan reservations ONLY without hold file (branch 813->815)
            rl = t2c_accounting.DurableRollingLedger(mgr.rolling_root / rec_w.account_hold_key)
            rl.reserve("claim-orphan", 1000)
            self.assertEqual(mgr.recover_hold("work", confirm_fn=lambda _: True, stream=io.StringIO()), 0)
            # status() when holds_root does not exist (branch 761->769)
            mgr_nh = t2c_profiles.ClaudeProfileManager(home_dir=home, config_root=cfg, sandbox_root=sbox, state_root=base / "nh-state")
            (base / "nh-state" / "profiles").mkdir(parents=True, mode=0o700)
            os.rename(mgr.profiles_root / "work", base / "nh-state" / "profiles" / "work")
            self.assertEqual(mgr_nh.status(stream=io.StringIO()), 0)

            # 3. DurableRollingLedger.merge_from edge branches (same dir, empty source, expired entry, reservation)
            l_a = t2c_accounting.DurableRollingLedger(base / "la")
            l_b = t2c_accounting.DurableRollingLedger(base / "lb")
            l_a.merge_from(l_a)
            l_a.merge_from(l_b)
            l_b.record_tokens(500)
            l_b.reserve("res-1", 1200)
            # Inject an expired entry & empty origin directly into export_origins_state to exercise filtering
            with patch.object(
                l_b, "export_origins_state",
                return_value=({"lb": [[0, 99], [int(time.time()), 500]], "empty": []}, {"res-1": [int(time.time()), 1200]}),
            ):
                u5, u7 = l_a.merge_from(l_b)
                self.assertEqual(u5, 1700)
                self.assertEqual(u7, 1700)
                # Merging again skips already-present claim_id and stays idempotent
                self.assertEqual(l_a.merge_from(l_b), (1700, 1700))
            # Post-merge record_tokens & clear_reservations update rolling-origins.json cleanly
            l_a.record_tokens(200)
            l_a.clear_reservations()
            self.assertEqual(l_a.check_headroom(0), (1900, 1900))
            # Corrupt/untrusted rolling-origins.json fails closed on every validation branch
            orig_f = (base / "la") / t2c_accounting._ORIGINS_FILENAME
            for bad_body in (b"{bad", b"[]", b'{"": []}', b'{"a": "not-list"}', b'{"a": [[1]]}'):
                orig_f.write_bytes(bad_body)
                with self.assertRaises(T2cRefusal):
                    l_a.export_origins_state()
            # Expired & valid entries in rolling-origins.json are pruned cleanly
            now_o = int(time.time())
            orig_f.write_text(json.dumps({"a": [[0, 10]], "b": [[now_o, 50]]}), encoding="ascii")
            exp_o, _ = l_a.export_origins_state()
            self.assertEqual(list(exp_o), ["b"])
            # Symlink & wrong-owner rolling-origins.json rejected as untrusted_rolling_ledger
            orig_f.unlink()
            orig_f.symlink_to(base / "nowhere")
            with self.assertRaisesRegex(T2cRefusal, "untrusted_rolling_ledger"):
                l_a.export_origins_state()
            orig_f.unlink()
            orig_f.write_text("{}", encoding="ascii")
            with patch.object(t2c_accounting.os, "fstat", return_value=SimpleNamespace(st_mode=stat.S_IFREG | 0o600, st_uid=uid + 1, st_size=2)):
                with self.assertRaisesRegex(T2cRefusal, "untrusted_rolling_ledger"):
                    l_a.export_origins_state()

            # 4. oc_claude/cli_entry.py complete coverage: recursive verify_package, _repo_root, _verified_spec,
            # _load_package, load_cli, _default_closed_auth_runner, connect returning 0, main(), and __main__
            pkg_root = base / "pkgroot"
            pkg_dir = pkg_root / "scratch_c6_pkg"
            (pkg_dir / "sub").mkdir(parents=True, mode=0o700)
            (pkg_dir / "__init__.py").write_text("VALUE = 7\n", encoding="utf-8")
            (pkg_dir / "sub" / "mod.py").write_text("X = 1\n", encoding="utf-8")
            cli_entry.verify_package(pkg_dir, package_name="scratch_c6_pkg")
            self.assertEqual(cli_entry._repo_root(), Path(cli_entry.__file__).parent.parent)
            with patch.object(cli_entry, "_repo_root", return_value=pkg_root):
                loaded_mod = cli_entry._load_package("scratch_c6_pkg")
                self.assertEqual(loaded_mod.VALUE, 7)
                sys.modules.pop("scratch_c6_pkg", None)
                with patch.object(cli_entry.importlib.util, "spec_from_file_location", return_value=None):
                    with self.assertRaisesRegex(ValueError, "unavailable"):
                        cli_entry._verified_spec("scratch_c6_pkg")
            with patch.object(cli_entry.sys, "flags", SimpleNamespace(isolated=0, dont_write_bytecode=1)):
                with self.assertRaisesRegex(ValueError, "isolated"):
                    cli_entry.load_cli()
            with (
                patch.object(cli_entry.sys, "flags", SimpleNamespace(isolated=1, dont_write_bytecode=1)),
                patch.object(cli_entry, "_load_package") as mock_lp,
            ):
                mod_tp = cli_entry.load_cli()
                self.assertIs(mod_tp, t2c_profiles)
                self.assertEqual(mock_lp.call_count, 3)
            with self.assertRaisesRegex(t2c_profiles.ClaudeProfileError, "Claude is not available yet"):
                cli_entry._default_closed_auth_runner(base, base)
            ok_mgr = SimpleNamespace(connect=lambda *a, **kw: None)
            with patch.object(cli_entry, "load_cli", return_value=t2c_profiles):
                self.assertEqual(
                    cli_entry.run(
                        ["local", "connect", "w", "--install-root", "/tmp"],
                        manager_factory=lambda: ok_mgr,
                        auth_runner=lambda b, c: None,
                        allow_closed_live_route_for_testing=True,
                    ),
                    0,
                )
            with (
                patch.object(cli_entry, "load_cli", side_effect=ValueError("bad")),
                patch.object(sys, "argv", ["cli_entry.py", "local", "status"]),
                patch.object(sys, "stderr", io.StringIO()),
            ):
                self.assertEqual(cli_entry.main(), 1)
            with (
                patch.object(sys, "argv", ["cli_entry.py"]),
                patch.object(sys, "stderr", io.StringIO()),
            ):
                with self.assertRaises(SystemExit) as cm_cli:
                    runpy.run_path(str(Path(cli_entry.__file__)), run_name="__main__")
                self.assertIn(cm_cli.exception.code, (1, 2))

    def test_c6_r2_review_regressions_reconnect_traversal_locks_history_and_isolation(self) -> None:
        """Regression tests for reconnect staging, traversal/lock checks, history, carry-over, and fault isolation."""
        from oc_providers.ordinary_holds import OrdinaryHoldError

        with (
            tempfile.TemporaryDirectory(prefix="oc-t2c-") as td,
            patch.object(t2c_profiles, "_default_billing_tty_prompt_fn", return_value="y"),
        ):
            base = Path(td)
            base.chmod(0o700)
            home = base / "home"
            cfg = home / ".config" / "oc-sandbox"
            sbox = home / "opencode-sandbox"
            state = home / ".local" / "state" / "oc-sandbox" / "claude"
            for d in (home, cfg, sbox):
                d.mkdir(parents=True, mode=0o700)
            inst = _make_fake_install(base)
            mgr = t2c_profiles.ClaudeProfileManager(
                home_dir=home, config_root=cfg, sandbox_root=sbox, state_root=state,
                allow_closed_live_route_for_testing=True,
            )
            uid = os.getuid()

            u1 = "11111111-1111-4111-8111-111111111111"
            u2 = "22222222-2222-4222-8222-222222222222"

            def _auth(acc: str | None):
                def _run(_b: Path, c: Path):
                    (c / "creds").write_text(f"fake-{acc}", encoding="utf-8")
                    return t2c_profiles.AuthStatusResult("2.1.257", "claude", acc)
                return _run

            # 1. Cancelled reconnect & double different-account refusal
            # preserve working `ready` profile and leave exactly 1 credential folder!
            r0 = mgr.connect("work", install_root=inst, auth_runner=_auth(u1), stream=io.StringIO())
            with self.assertRaisesRegex(t2c_profiles.ClaudeProfileError, "cancelled"):
                mgr.connect(
                    "work", install_root=inst,
                    auth_runner=lambda _b, _c: (_ for _ in ()).throw(t2c_profiles.ClaudeProfileError("login_cancelled", "cancelled")),
                    stream=io.StringIO(),
                )
            r_after_cancel = mgr.load_records()[0]
            self.assertEqual(r_after_cancel.state, "ready")
            self.assertEqual(r_after_cancel.config_dir, r0.config_dir)
            self.assertTrue(r_after_cancel.config_dir.is_dir())
            self.assertEqual(len(list((mgr.profiles_root / "work").glob("cfg-*"))), 1)
            # Refused other account TWICE in a row must fail BOTH times and keep u1 intact
            for _ in range(2):
                with self.assertRaisesRegex(t2c_profiles.ClaudeProfileError, "already bound"):
                    mgr.connect("work", install_root=inst, auth_runner=_auth(u2), stream=io.StringIO())
            self.assertEqual(mgr.load_records()[0].state, "ready")
            self.assertEqual(
                [p.read_text(encoding="utf-8") for p in (mgr.profiles_root / "work").glob("cfg-*/creds")],
                [f"fake-{u1}"],
            )
            # Simulated crash leaving enrolling.json + orphan cfg-/bin- gets swept on next connect
            wdir = mgr.profiles_root / "work"
            (wdir / "enrolling.json").write_text("{}", encoding="utf-8")
            (wdir / "cfg-deadbeef00000001").mkdir(mode=0o700)
            (wdir / "bin-deadbeef00000001").mkdir(mode=0o700)
            mgr.connect("work", install_root=inst, auth_runner=_auth(u1), stream=io.StringIO())
            self.assertFalse((wdir / "enrolling.json").exists())
            self.assertEqual(len(list(wdir.glob("cfg-*"))), 1)
            self.assertEqual(len(list(wdir.glob("bin-*"))), 1)
            # Damaged profile.json STILL enforces different-account refusal via prev_hist canonical identity
            (wdir / "profile.json").write_text("{corrupt", encoding="utf-8")
            with self.assertRaisesRegex(t2c_profiles.ClaudeProfileError, "already bound"):
                mgr.connect("work", install_root=inst, auth_runner=_auth(u2), stream=io.StringIO())
            mgr.disconnect("work", stream=io.StringIO())

            # 2. Verified U1 -> disconnect -> verified U2 does NOT carry over U1's hold or usage
            r_u1 = mgr.connect("work", install_root=inst, auth_runner=_auth(u1), stream=io.StringIO())
            _latch_hold(mgr._make_hold_store(), r_u1.account_hold_key, "overage_hold")
            t2c_accounting.DurableRollingLedger(mgr.rolling_root / r_u1.account_hold_key).record_tokens(1000)
            mgr.disconnect("work", stream=io.StringIO())
            r_u2 = mgr.connect("work", install_root=inst, auth_runner=_auth(u2), stream=io.StringIO())
            self.assertFalse(mgr._make_hold_store().inspect_account(r_u2.account_hold_key).held)
            self.assertEqual(t2c_accounting.DurableRollingLedger(mgr.rolling_root / r_u2.account_hold_key).check_headroom(0), (0, 0))
            mgr.disconnect("work", stream=io.StringIO())

            # 3. Damaged account-history.json fails closed on connect
            r_sh = mgr.connect("work", install_root=inst, auth_runner=_auth(None), stream=io.StringIO())
            _latch_hold(mgr._make_hold_store(), r_sh.account_hold_key, "overage_hold")
            mgr.disconnect("work", stream=io.StringIO())
            (state / "account-history.json").write_text("{broken", encoding="utf-8")
            with self.assertRaisesRegex(t2c_profiles.ClaudeProfileError, "damaged"):
                mgr.connect("work", install_root=inst, auth_runner=_auth(u1), stream=io.StringIO())
            self.assertFalse((mgr.profiles_root / "work").exists())

            # 4. `..` / `.` traversal & post-resolve sandbox escape refused + oc-sandbox rejects `..`
            evil = sbox / "evil-install"
            evil.mkdir(mode=0o700)
            (evil / "claude").write_text("#!/bin/sh\n", encoding="ascii")
            safe_sib = home / "safe-dir"
            safe_sib.mkdir(mode=0o700)
            with self.assertRaisesRegex(t2c_profiles.ClaudeProfileError, "Refusing '.' or '..'"):
                t2c_profiles.copy_install_root_immutable(
                    safe_sib / ".." / "opencode-sandbox" / "evil-install",
                    base / "out-trav", sandbox_root=sbox, uid=uid,
                )
            with patch.object(t2c_profiles, "_verify_trusted_ancestor_walk", return_value=evil):
                with self.assertRaisesRegex(t2c_profiles.ClaudeProfileError, "resolving inside"):
                    t2c_profiles.copy_install_root_immutable(evil, base / "out-res", sandbox_root=sbox, uid=uid)
            r_dot = subprocess.run(
                [str(REPO_ROOT / "oc-sandbox"), "claude", "connect", "work", "--install-root", str(safe_sib / ".." / "opencode-sandbox")],
                env={"HOME": str(home), "PATH": "/usr/bin:/bin", "LC_ALL": "C"},
                capture_output=True, text=True, timeout=10.0,
            )
            self.assertNotEqual(r_dot.returncode, 0)

            # 5. Symlinked/untrusted host-only profile lock and holds dirs fail closed
            mgr_l = t2c_profiles.ClaudeProfileManager(
                home_dir=base, config_root=base / "cfg-l", sandbox_root=base / "sb-l", state_root=base / "st-l",
            )
            mgr_l.locks_root.mkdir(parents=True, mode=0o700)
            (base / "st-l").chmod(0o700)
            lock_l = mgr_l.locks_root / t2c_namespace.profile_refresh_lock_filename("alpha")
            lock_l.symlink_to(base / "target")
            with self.assertRaises(t2c_profiles.ClaudeProfileError) as e_sym:
                with mgr_l._hold_profile_lock("alpha", action="disconnect", uid=os.getuid()):
                    pass
            self.assertEqual(e_sym.exception.code, "untrusted_refresh_lock")
            lock_l.unlink()
            lock_l.write_text("", encoding="ascii")
            lock_l.chmod(0o644)
            with self.assertRaisesRegex(t2c_profiles.ClaudeProfileError, "ownership/mode"):
                with mgr_l._hold_profile_lock("alpha", action="disconnect", uid=os.getuid()):
                    pass

            holds_sym = base / "holds-sym"
            holds_sym.mkdir(mode=0o700)
            (holds_sym / "ordinary-holds").symlink_to(base / "nowhere")
            with self.assertRaisesRegex(t2c_profiles.ClaudeProfileError, "untrusted"):
                t2c_profiles._has_any_live_claude_slot(holds_sym)
            with self.assertRaisesRegex(t2c_profiles.ClaudeProfileError, "untrusted"):
                t2c_profiles._has_live_slot_for_account(holds_sym, "0" * 64)

            holds_acct_sym = base / "holds-acct-sym"
            (holds_acct_sym / "ordinary-holds").mkdir(parents=True, mode=0o700)
            (holds_acct_sym / "ordinary-holds" / "account-scope.key").write_bytes(b"k" * 32)
            (holds_acct_sym / "ordinary-holds" / ("a" * 64)).symlink_to(base / "nowhere")
            with self.assertRaisesRegex(t2c_profiles.ClaudeProfileError, "symlink"):
                t2c_profiles._has_any_live_claude_slot(holds_acct_sym)
            with self.assertRaisesRegex(t2c_profiles.ClaudeProfileError, "untrusted"):
                t2c_profiles._has_live_slot_for_account(holds_acct_sym, "a" * 64)

            # 6. Untrusted/symlinked Claude state dir returns NEEDS_VERIFY (never crashes preflight)
            sym_state = base / "sym-state"
            sym_state.symlink_to(state)
            adapter_sym = t2c_session_adapter.ClaudeT2cSessionAdapter(
                home_dir=home, config_root=cfg, sandbox_root=sbox, state_root=sym_state,
                allow_closed_live_route_for_testing=True,
            )
            spec_w = ProviderInstanceSpec(kind="claude", label="work", enabled=True, auth_mode="subscription")
            pf = adapter_sym.preflight_instance(spec_w)
            self.assertEqual(pf.readiness, ReadinessState.NEEDS_VERIFY)
            self.assertIn("unavailable", pf.route_policy)

            # 7. cli_entry.run catches OrdinaryHoldError and T2cRefusal cleanly (exit 1, no traceback)
            for exc in (OrdinaryHoldError("hold lock busy"), t2c_launch.T2cRefusal("bad_ref")):
                err_buf = io.StringIO()
                bad_mgr = type("M", (), {"status": staticmethod(lambda **_kw: (_ for _ in ()).throw(exc))})()
                with patch.object(cli_entry, "load_cli", return_value=t2c_profiles):
                    rc = cli_entry.run(["local", "status"], stderr=err_buf, manager_factory=lambda: bad_mgr)
                self.assertEqual(rc, 1)
                self.assertIn("oc-sandbox claude:", err_buf.getvalue())

            # 8. DurableRollingLedger.merge_from is idempotent across repeated round trips
            l1 = t2c_accounting.DurableRollingLedger(base / "dedup1")
            l2 = t2c_accounting.DurableRollingLedger(base / "dedup2")
            l1.record_tokens(400)
            l1.record_tokens(400)
            for _ in range(3):
                l2.merge_from(l1)
                l1.merge_from(l2)
            self.assertEqual(l1.check_headroom(0), (800, 800))
            self.assertEqual(l2.check_headroom(0), (800, 800))

            # 9. Cross-label shared_unverified -> canonical_uuid AND canonical_uuid -> shared_unverified carry-over
            state_xl = base / "state-xl"
            mgr_xl = t2c_profiles.ClaudeProfileManager(
                home_dir=home, config_root=cfg, sandbox_root=sbox, state_root=state_xl,
                allow_closed_live_route_for_testing=True,
            )
            r_xsh = mgr_xl.connect("sh-one", install_root=inst, auth_runner=_auth(None), stream=io.StringIO())
            _latch_hold(mgr_xl._make_hold_store(), r_xsh.account_hold_key, "overage_hold")
            t2c_accounting.DurableRollingLedger(mgr_xl.rolling_root / r_xsh.account_hold_key).record_tokens(50_000)
            r_xver = mgr_xl.connect("ver-two", install_root=inst, auth_runner=_auth(u1), stream=io.StringIO())
            self.assertTrue(mgr_xl._make_hold_store().inspect_account(r_xver.account_hold_key).held)
            self.assertEqual(t2c_accounting.DurableRollingLedger(mgr_xl.rolling_root / r_xver.account_hold_key).check_headroom(0), (50_000, 50_000))
            # Reverse cross-label direction: canonical_uuid ("ver-only") held -> new shared label ("sh-two") inherits it!
            state_rev = base / "state-rev"
            mgr_rev = t2c_profiles.ClaudeProfileManager(
                home_dir=home, config_root=cfg, sandbox_root=sbox, state_root=state_rev,
                allow_closed_live_route_for_testing=True,
            )
            r_rv = mgr_rev.connect("ver-only", install_root=inst, auth_runner=_auth(u1), stream=io.StringIO())
            _latch_hold(mgr_rev._make_hold_store(), r_rv.account_hold_key, "overage_hold")
            t2c_accounting.DurableRollingLedger(mgr_rev.rolling_root / r_rv.account_hold_key).record_tokens(75_000)
            r_rsh = mgr_rev.connect("sh-two", install_root=inst, auth_runner=_auth(None), stream=io.StringIO())
            self.assertTrue(mgr_rev._make_hold_store().inspect_account(r_rsh.account_hold_key).held)
            self.assertEqual(t2c_accounting.DurableRollingLedger(mgr_rev.rolling_root / r_rsh.account_hold_key).check_headroom(0), (75_000, 75_000))
            # Existing damaged profile with shared prev_hist (covers branch 691->693)
            (mgr_rev.profiles_root / "sh-two" / "profile.json").write_text("{corrupt", encoding="utf-8")
            mgr_rev.connect("sh-two", install_root=inst, auth_runner=_auth(u2), stream=io.StringIO())

            # 10. Missing holds dir, tampered live lock, Phase-1 prepare_recovery error, and status exit 1 on corrupt hold
            # recover_hold Phase 1 OrdinaryHoldError wrapped, and status() exits 1 on corrupt hold!
            self.assertFalse(t2c_profiles._has_live_slot_for_account(base / "no-holds-at-all", "0" * 64))
            tamper_dir = mgr_rev.holds_root / "ordinary-holds" / r_rv.account_hold_key
            bad_live = tamper_dir / f"live-{secrets.token_hex(16)}.lock"
            bad_live.write_text("", encoding="ascii")
            bad_live.chmod(0o644)  # wrong perms -> OrdinaryHoldError -> ClaudeProfileError
            with self.assertRaisesRegex(t2c_profiles.ClaudeProfileError, "permission"):
                t2c_profiles._has_live_slot_for_account(mgr_rev.holds_root, r_rv.account_hold_key)
            bad_live.unlink()
            with patch.object(OrdinaryHoldStore, "prepare_recovery", side_effect=OrdinaryHoldError("hold_lock_busy", "busy")):
                with self.assertRaisesRegex(t2c_profiles.ClaudeProfileError, "busy"):
                    mgr_rev.recover_hold("ver-only", confirm_fn=lambda _: True, stream=io.StringIO())
            # Corrupt hold file -> status() prints [HELD: ordinary_hold_corrupt] and exits 1!
            for hf in tamper_dir.iterdir():
                if hf.name.endswith(".json"):
                    hf.write_text("{corrupt", encoding="ascii")
            st_cor = io.StringIO()
            self.assertEqual(mgr_rev.status(stream=st_cor), 1)
            self.assertIn("corrupt", st_cor.getvalue())

            # 11. _copy_tree_recursive depth cap
            deep_src = base / "deep-src"
            cur_d = deep_src
            for i in range(t2c_profiles._MAX_TREE_DEPTH + 2):
                cur_d = cur_d / f"d{i}"
            cur_d.mkdir(parents=True, mode=0o700)
            with self.assertRaisesRegex(t2c_profiles.ClaudeProfileError, "depth"):
                t2c_profiles.copy_install_root_immutable(deep_src, base / "deep-dst", sandbox_root=sbox, uid=uid)

            # 12. Commit-point ordering, post-commit cleanup resilience, damaged-profile live-slot/refresh guard, and merge trade-off:
            # (a) History write ENOSPC before commit keeps working reconnect intact; profile commit failure restores history;
            # (b) Post-commit sweep OSError (warning, succeeds) & KeyboardInterrupt never roll back committed folders (first & reconnect);
            # (c) Damaged profile with active live slot OR busy refresh.lock refuses connect before sweeping credentials;
            # (d) Per-bucket max() trade-off documented & tested on same-minute distinct ledger usage.
            state_c3 = base / "state-c3"
            mgr_c3 = t2c_profiles.ClaudeProfileManager(
                home_dir=home, config_root=cfg, sandbox_root=sbox, state_root=state_c3,
                allow_closed_live_route_for_testing=True,
            )
            # First connect with post-commit sweep OSError -> warning printed, profile ready & folders exist
            warn_out = io.StringIO()
            with patch.object(t2c_profiles.ClaudeProfileManager, "_sweep_orphan_entries", side_effect=OSError("cleanup fail")):
                r_first = mgr_c3.connect("first", install_root=inst, auth_runner=_auth(u1), stream=warn_out)
            self.assertIn("Warning: deferred cleanup", warn_out.getvalue())
            self.assertTrue(r_first.config_dir.is_dir() and r_first.install_root.is_dir())
            # First connect with post-commit sweep KeyboardInterrupt -> committed profile & folders remain intact
            with patch.object(t2c_profiles.ClaudeProfileManager, "_sweep_orphan_entries", side_effect=KeyboardInterrupt("ctrl-c")):
                with self.assertRaises(KeyboardInterrupt):
                    mgr_c3.connect("first-ki", install_root=inst, auth_runner=_auth(u1), stream=io.StringIO())
            r_fki = next(r for r in mgr_c3.load_records() if r.label == "first-ki")
            self.assertEqual(r_fki.state, "ready")
            self.assertTrue(r_fki.config_dir.is_dir() and r_fki.install_root.is_dir())
            # Reconnect with _save_history ENOSPC -> rolls back candidate, preserves r_first intact
            with patch.object(t2c_profiles, "_save_history", side_effect=OSError(28, "No space left on device")):
                with self.assertRaises(OSError):
                    mgr_c3.connect("first", install_root=inst, auth_runner=_auth(u1), stream=io.StringIO())
            r_still = next(r for r in mgr_c3.load_records() if r.label == "first")
            self.assertEqual(r_still.config_dir, r_first.config_dir)
            self.assertTrue(r_still.config_dir.is_dir() and r_still.install_root.is_dir())
            # Reconnect where _atomic_write_json(profile.json) fails after _save_history -> restores orig_history
            real_awj = t2c_profiles._atomic_write_json
            def _fail_ready_write(directory, filename, payload):
                if filename == t2c_profiles._PROFILE_FILE and payload.get("state") == t2c_profiles._STATE_READY:
                    raise OSError(28, "No space left on device")
                return real_awj(directory, filename, payload)
            with patch.object(t2c_profiles, "_atomic_write_json", side_effect=_fail_ready_write):
                with self.assertRaises(OSError):
                    mgr_c3.connect("first", install_root=inst, auth_runner=_auth(None), stream=io.StringIO())
            self.assertEqual(t2c_profiles._load_history(state_c3, uid=uid)["first"]["identity_mode"], t2c_profiles.IDENTITY_MODE_CANONICAL)
            # Reconnect with post-commit sweep OSError -> warning printed, newly committed folders remain intact
            warn_rc = io.StringIO()
            sweep_err_calls = [0]
            real_sweep = t2c_profiles.ClaudeProfileManager._sweep_orphan_entries
            def _err_on_second_sweep(label_dir, *, keep_cfg, keep_bin):
                sweep_err_calls[0] += 1
                if sweep_err_calls[0] == 2:
                    raise OSError("post-commit cleanup failed")
                return real_sweep(label_dir, keep_cfg=keep_cfg, keep_bin=keep_bin)
            with patch.object(t2c_profiles.ClaudeProfileManager, "_sweep_orphan_entries", side_effect=_err_on_second_sweep):
                r_re_err = mgr_c3.connect("first", install_root=inst, auth_runner=_auth(u1), stream=warn_rc)
            self.assertIn("Warning: deferred cleanup", warn_rc.getvalue())
            self.assertTrue(r_re_err.config_dir.is_dir() and r_re_err.install_root.is_dir())
            # Reconnect with post-commit sweep KeyboardInterrupt -> newly committed folders remain intact!
            sweep_calls = [0]
            def _ki_on_second_sweep(label_dir, *, keep_cfg, keep_bin):
                sweep_calls[0] += 1
                if sweep_calls[0] == 2:
                    raise KeyboardInterrupt("ctrl-c during sweep")
                return real_sweep(label_dir, keep_cfg=keep_cfg, keep_bin=keep_bin)
            with patch.object(t2c_profiles.ClaudeProfileManager, "_sweep_orphan_entries", side_effect=_ki_on_second_sweep):
                with self.assertRaises(KeyboardInterrupt):
                    mgr_c3.connect("first", install_root=inst, auth_runner=_auth(u1), stream=io.StringIO())
            r_ki = next(r for r in mgr_c3.load_records() if r.label == "first")
            self.assertEqual(r_ki.state, "ready")
            self.assertTrue(r_ki.config_dir.is_dir() and r_ki.install_root.is_dir())
            # Damaged profile with active live slot OR busy refresh.lock refuses connect BEFORE sweeping credentials!
            (mgr_c3.profiles_root / "first" / "profile.json").write_text("{corrupt", encoding="utf-8")
            with patch.object(t2c_profiles, "_has_any_live_claude_slot", return_value=True):
                with self.assertRaisesRegex(t2c_profiles.ClaudeProfileError, "refusing connect"):
                    mgr_c3.connect("first", install_root=inst, auth_runner=_auth(u1), stream=io.StringIO())
            self.assertTrue(r_ki.config_dir.is_dir())
            mgr_c3.locks_root.mkdir(parents=True, mode=0o700, exist_ok=True)
            rlock_p = mgr_c3.locks_root / "first.refresh.lock"
            rlock_p.write_text("", encoding="ascii")
            rlock_p.chmod(0o600)
            rfd = os.open(rlock_p, os.O_RDWR)
            try:
                fcntl.flock(rfd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                with self.assertRaisesRegex(t2c_profiles.ClaudeProfileError, "Cannot connect.*refresh"):
                    mgr_c3.connect("first", install_root=inst, auth_runner=_auth(u1), stream=io.StringIO())
                self.assertTrue(r_ki.config_dir.is_dir())
            finally:
                fcntl.flock(rfd, fcntl.LOCK_UN)
                os.close(rfd)
            # Exact per-origin G-Counter merge: concurrent same-minute usage across distinct ledgers sums without loss,
            # while repeated merges and round-trips (A -> B -> A) remain strictly idempotent!
            t_base = 1_800_000_000
            clk = [t_base]
            lm1 = t2c_accounting.DurableRollingLedger(base / "lm1", wall_clock=lambda: clk[0])
            lm2 = t2c_accounting.DurableRollingLedger(base / "lm2", wall_clock=lambda: clk[0])
            for m_idx in range(60):
                clk[0] = t_base + m_idx * 60
                lm1.record_tokens(1000)
                lm2.record_tokens(1000)
            self.assertEqual(lm1.merge_from(lm2), (120_000, 120_000))
            self.assertEqual(lm1.merge_from(lm2), (120_000, 120_000))
            self.assertEqual(lm2.merge_from(lm1), (120_000, 120_000))
            self.assertEqual(lm1.merge_from(lm2), (120_000, 120_000))

            # 14. Post-rename directory fsync failures (OSError & KeyboardInterrupt on first connect and reconnect):
            # profile.json commit is detected from disk -> never rolls back committed folders or history!
            import stat as _stat
            real_fsync = os.fsync
            for err_kind in ("oserror", "kbint"):
                for mode in ("first", "reconnect"):
                    st_f = base / f"st-fsync-{err_kind}-{mode}"
                    mgr_f = t2c_profiles.ClaudeProfileManager(
                        home_dir=home, config_root=cfg, sandbox_root=sbox, state_root=st_f,
                        allow_closed_live_route_for_testing=True,
                    )
                    if mode == "reconnect":
                        mgr_f.connect("work", install_root=inst, auth_runner=_auth(u1), stream=io.StringIO())
                    pfile = mgr_f.profiles_root / "work" / "profile.json"
                    prior_txt = pfile.read_text(encoding="utf-8") if pfile.exists() else ""
                    tripped = [False]
                    def _fault_dir_fsync(fd, _ek=err_kind, _tr=tripped, _pf=pfile, _pt=prior_txt):
                        if not _tr[0] and _stat.S_ISDIR(os.fstat(fd).st_mode):
                            if _pf.exists():
                                cur_txt = _pf.read_text(encoding="utf-8")
                                if cur_txt != _pt and '"state":"ready"' in cur_txt:
                                    _tr[0] = True
                                    if _ek == "oserror":
                                        raise OSError(5, "Input/output error")
                                    raise KeyboardInterrupt("ctrl-c after rename")
                        return real_fsync(fd)
                    out_f = io.StringIO()
                    with patch.object(t2c_profiles.os, "fsync", side_effect=_fault_dir_fsync):
                        if err_kind == "oserror":
                            rec_f = mgr_f.connect("work", install_root=inst, auth_runner=_auth(u1), stream=out_f)
                            self.assertEqual(rec_f.state, "ready")
                            self.assertIn("Warning: profile 'work' committed", out_f.getvalue())
                        else:
                            with self.assertRaises(KeyboardInterrupt):
                                mgr_f.connect("work", install_root=inst, auth_runner=_auth(u1), stream=out_f)
                    self.assertTrue(tripped[0])
                    loaded_f = mgr_f.load_records()
                    self.assertEqual(len(loaded_f), 1)
                    self.assertEqual(loaded_f[0].state, "ready")
                    self.assertTrue(loaded_f[0].config_dir.is_dir())
                    self.assertTrue(loaded_f[0].install_root.is_dir())

            # 13. _verify_trusted_ancestor_walk preserves /var/home/... prefix & _open_holds_base_fd checks mode/owner
            vh_target = Path("/var/home/nonexistent-t2c-user/state")
            self.assertEqual(
                t2c_profiles._verify_trusted_ancestor_walk(vh_target, sandbox_root=Path("/home/nonexistent-t2c-user/opencode-sandbox"), uid=uid),
                vh_target,
            )
            with self.assertRaisesRegex(t2c_profiles.ClaudeProfileError, "sandbox"):
                t2c_profiles._verify_trusted_ancestor_walk(
                    Path("/var/home/nonexistent-t2c-user/opencode-sandbox/evil"),
                    sandbox_root=Path("/home/nonexistent-t2c-user/opencode-sandbox"),
                    uid=uid,
                )
            # Group/world-readable ordinary-holds dir rejected by _open_holds_base_fd
            holds_perm = base / "holds-perm"
            (holds_perm / "ordinary-holds").mkdir(parents=True, mode=0o700)
            os.chmod(holds_perm / "ordinary-holds", 0o755)
            try:
                with self.assertRaisesRegex(t2c_profiles.ClaudeProfileError, "ownership/mode"):
                    t2c_profiles._open_holds_base_fd(holds_perm)
            finally:
                os.chmod(holds_perm / "ordinary-holds", 0o700)


            # 15. Non-ready (enrolling) profile with active live slot on another account refuses connect before sweeping;
            # symlinked cfg-* inside label_dir fails closed instead of being skipped.
            st_enr = base / "st-enr-live"
            mgr_enr = t2c_profiles.ClaudeProfileManager(
                home_dir=home, config_root=cfg, sandbox_root=sbox, state_root=st_enr,
                allow_closed_live_route_for_testing=True,
            )
            r_live = mgr_enr.connect("live-acct", install_root=inst, auth_runner=_auth(u1), stream=io.StringIO())
            # Create a stuck `enrolling` profile with placeholder shared account_hold_key
            stuck_dir = mgr_enr.profiles_root / "stuck"
            stuck_dir.mkdir(mode=0o700)
            stuck_cfg = stuck_dir / "cfg-0123456789abcdef"
            stuck_bin = stuck_dir / "bin-0123456789abcdef"
            stuck_cfg.mkdir(mode=0o700)
            stuck_bin.mkdir(mode=0o700)
            t2c_profiles._atomic_write_json(stuck_dir, "profile.json", {
                "state": "enrolling",
                "account_hold_key": "0" * 64,
                "identity_mode": t2c_profiles.IDENTITY_MODE_SHARED,
                "cfg_dir": stuck_cfg.name,
                "bin_dir": stuck_bin.name,
                "tree_sha256": "a" * 64,
                "entrypoint_relpath": "claude",
                "claude_version": "0.0.0",
                "models": list(t2c_profiles.APPROVED_CLAUDE_MODELS),
            })
            # Hold a live slot on live-acct (NOT on stuck's placeholder key) -> connect("stuck") MUST refuse before sweeping!
            live_acct_dir = mgr_enr.holds_root / "ordinary-holds" / r_live.account_hold_key
            live_acct_dir.mkdir(parents=True, mode=0o700, exist_ok=True)
            live_lock_path = live_acct_dir / f"live-{secrets.token_hex(16)}.lock"
            lfd_live = os.open(live_lock_path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
            try:
                fcntl.flock(lfd_live, fcntl.LOCK_EX | fcntl.LOCK_NB)
                with self.assertRaisesRegex(t2c_profiles.ClaudeProfileError, "refusing connect"):
                    mgr_enr.connect("stuck", install_root=inst, auth_runner=_auth(u2), stream=io.StringIO())
                self.assertTrue(stuck_cfg.is_dir())
            finally:
                fcntl.flock(lfd_live, fcntl.LOCK_UN)
                os.close(lfd_live)
            # Symlinked cfg-* inside label_dir fails closed
            sym_cfg = stuck_dir / "cfg-fedcba9876543210"
            sym_cfg.symlink_to(base / "nowhere")
            with self.assertRaisesRegex(t2c_profiles.ClaudeProfileError, "symlinked credential"):
                mgr_enr.connect("stuck", install_root=inst, auth_runner=_auth(u2), stream=io.StringIO())
            sym_cfg.unlink()


    def test_rolling_origins_rejects_oversized_file(self):
        from oc_claude.t2c_accounting import DurableRollingLedger, _MAX_LEDGER_BYTES, _ORIGINS_FILENAME
        from oc_claude.t2c_launch import T2cRefusal

        with tempfile.TemporaryDirectory(prefix="oc-t2c-orig-") as td:
            ldir = Path(td)
            ldir.chmod(0o700)
            ledger = DurableRollingLedger(ldir)
            (ldir / _ORIGINS_FILENAME).write_bytes(b"x" * (_MAX_LEDGER_BYTES + 1))
            with self.assertRaises(T2cRefusal) as ctx:
                ledger.export_origins_state()
            self.assertEqual(ctx.exception.code, "untrusted_rolling_ledger")

    def test_live_route_closed_gate_product_audit_and_regressions(self) -> None:
        """Prove LIVE_ROUTE_OPEN is False, no production code opens it, and every live Claude path refuses safely."""
        import ast
        from oc_claude import live_route, t2c_egress_bridge
        from oc_providers.catalog import plan_interactive_launch
        from oc_providers.config import LaunchDefaults, ProviderConfig
        from oc_providers.contracts import InstancePreflight, ProviderIntegrityError
        from oc_providers.registry import default_session_adapters
        from tests.test_claude_t2c_multi_provider_e2e import _AutoTerminal, _StubHttpProviderAdapter

        expected_msg = "Claude is not available yet: sign-in and required protections are still missing."
        self.assertIs(live_route.LIVE_ROUTE_OPEN, False)
        self.assertEqual(live_route.CLAUDE_UNAVAILABLE_MESSAGE, expected_msg)
        self.assertNotIn("claude connect", expected_msg.lower())
        self.assertFalse(
            any("registry.py" in item and "mounted_homes" in item for item in live_route.REQUIRED_CLOSED_GAPS_BEFORE_OPEN)
        )
        self.assertFalse(
            any("t2c_launch.py" in item and "t2c_protocol.py" in item for item in live_route.REQUIRED_CLOSED_GAPS_BEFORE_OPEN)
        )
        self.assertEqual(len(live_route.REQUIRED_CLOSED_GAPS_BEFORE_OPEN), 2)

        # 1. Product code audit: live_route.py imports nothing beyond __future__ (no env/file/CLI reading);
        #    zero product code passes allow_closed_live_route_for_testing=True (or any literal override).
        live_route_src = (REPO_ROOT / "oc_claude" / "live_route.py").read_text(encoding="utf-8")
        lr_ast = ast.parse(live_route_src, filename="oc_claude/live_route.py")
        lr_imports: set[str] = set()
        for node in ast.walk(lr_ast):
            if isinstance(node, ast.Import):
                lr_imports.update(alias.name for alias in node.names)
            elif isinstance(node, ast.ImportFrom) and node.module:
                lr_imports.add(node.module)
            elif isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
                self.assertNotIn(node.func.id, {"open", "eval", "exec", "__import__"})
        self.assertEqual(lr_imports, {"__future__"})

        product_py_files = [
            p for p in sorted(REPO_ROOT.rglob("*.py"))
            if "tests" not in p.relative_to(REPO_ROOT).parts
            and ".git" not in p.relative_to(REPO_ROOT).parts
            and "docs" not in p.relative_to(REPO_ROOT).parts
        ]
        self.assertGreater(len(product_py_files), 10)
        for py_path in product_py_files:
            rel = py_path.relative_to(REPO_ROOT).as_posix()
            tree = ast.parse(py_path.read_text(encoding="utf-8"), filename=rel)
            for node in ast.walk(tree):
                if not isinstance(node, ast.Call):
                    continue
                for kw in node.keywords:
                    if kw.arg != "allow_closed_live_route_for_testing":
                        continue
                    # Only forwarding a False-defaulted parameter inside oc_claude/ is allowed;
                    # no product call may ever pass a truthy literal or open the gate.
                    self.assertTrue(
                        rel.startswith("oc_claude/"),
                        f"unexpected production test-gate keyword in {rel}:{node.lineno}",
                    )
                    self.assertNotIsInstance(
                        kw.value,
                        ast.Constant,
                        f"production code in {rel}:{node.lineno} must never pass a literal override",
                    )
        self.assertNotIn(
            "allow_closed_live_route_for_testing",
            (REPO_ROOT / "oc-sandbox").read_text(encoding="utf-8"),
        )
        reg_claude = default_session_adapters(backend_factory=lambda: None)["claude"]
        self.assertFalse(getattr(reg_claude, "_allow_closed_live_route_for_testing", True))

        with tempfile.TemporaryDirectory(prefix="oc-t2c-gate-") as td:
            base = Path(td)
            base.chmod(0o700)
            home = base / "home"
            cfg = home / ".config" / "oc-sandbox"
            sbox = home / "opencode-sandbox"
            state = home / ".local" / "state" / "oc-sandbox" / "claude"
            for d in (home, cfg, sbox):
                d.mkdir(parents=True, mode=0o700)
            inst = _make_fake_install(base)

            # 2. `connect` while live route is closed refuses BEFORE creating state_root or account-scope.key!
            prod_mgr = t2c_profiles.ClaudeProfileManager(
                home_dir=home, config_root=cfg, sandbox_root=sbox, state_root=state,
            )
            with self.assertRaises(t2c_profiles.ClaudeProfileError) as e_conn:
                prod_mgr.connect(
                    "work",
                    install_root=inst,
                    auth_runner=lambda _b, _c: t2c_profiles.AuthStatusResult("2.1.257", "claude"),
                )
            self.assertEqual(e_conn.exception.code, "claude_live_route_closed")
            self.assertEqual(str(e_conn.exception), expected_msg)
            self.assertNotIn("claude connect", str(e_conn.exception).lower())
            self.assertFalse(state.exists(), "connect must not create state dir or account-scope.key when closed")

            # Also via cli_entry.run AND real stubbed `./oc-sandbox claude connect` while live route is closed
            err_cli = io.StringIO()
            with patch.object(cli_entry, "load_cli", return_value=t2c_profiles):
                rc_cli = cli_entry.run(
                    ["local", "connect", "work", "--install-root", str(inst)],
                    stderr=err_cli,
                    manager_factory=lambda: prod_mgr,
                )
            self.assertEqual(rc_cli, 1)
            self.assertIn(expected_msg, err_cli.getvalue())
            self.assertFalse(state.exists())

            r_sh = subprocess.run(
                [str(REPO_ROOT / "oc-sandbox"), "claude", "connect", "work", "--install-root", str(inst)],
                env={"HOME": str(home), "PATH": "/usr/bin:/bin", "LC_ALL": "C"},
                capture_output=True, text=True, timeout=10.0,
            )
            self.assertEqual(r_sh.returncode, 1)
            self.assertIn(expected_msg, r_sh.stderr)
            self.assertNotIn("claude connect", r_sh.stderr.lower())
            self.assertFalse(state.exists())

            # 3. Complete copied ready profile while live route is closed -> production adapter still refuses!
            test_mgr = t2c_profiles.ClaudeProfileManager(
                home_dir=home, config_root=cfg, sandbox_root=sbox, state_root=state,
                allow_closed_live_route_for_testing=True,
            )
            ready_rec = test_mgr.connect(
                "work",
                install_root=inst,
                auth_runner=lambda _b, _c: t2c_profiles.AuthStatusResult("2.1.257", "claude"),
                stream=io.StringIO(),
                billing_prompt_fn=lambda _p: "y",
            )
            prod_adapter = t2c_session_adapter.ClaudeT2cSessionAdapter(
                home_dir=home, config_root=cfg, sandbox_root=sbox, state_root=state,
            )
            claude_spec = ProviderInstanceSpec(kind="claude", label="work", enabled=True, auth_mode="subscription")
            self.assertFalse(prod_adapter.is_qualified("subscription", "sandbox"))
            pf = prod_adapter.preflight_instance(claude_spec)
            self.assertEqual(pf.readiness, ReadinessState.UNQUALIFIED)
            self.assertEqual(pf.route_policy, expected_msg)
            self.assertNotIn("claude connect", pf.route_policy.lower())

            # Even a forged READY preflight cannot open a slot on the production adapter!
            snap = t2c_session_adapter.ClaudeProfileSnapshot(
                label=ready_rec.label,
                account_hold_key=ready_rec.account_hold_key,
                install_root=ready_rec.install_root,
                binary_pin=ready_rec.binary_pin,
                observed_claude_version=ready_rec.observed_claude_version,
                models=ready_rec.models,
                config_dir=ready_rec.config_dir,
            )
            forged_pf = InstancePreflight(
                spec=claude_spec, readiness=ReadinessState.READY, models=ready_rec.models, handle=snap,
            )
            with self.assertRaises(ProviderIntegrityError) as e_slot:
                with prod_adapter.open_slot(
                    forged_pf, slot_index=0, slot_root=base / "slot-forged", port=8401,
                    worker_token="tok", acknowledged_exposure_digest=None,
                    on_revoke=lambda _i: None,
                    request_budget=LaunchBudgetCoordinator().budget_for("claude--work", "claude/work"),
                ):
                    pass
            self.assertEqual(e_slot.exception.code, "route_unqualified")
            self.assertEqual(str(e_slot.exception), expected_msg)

            # 4. Direct calls to _default_namespace_runner and start_bridged_unit_process are refused!
            ns_direct = base / "ns-direct"
            with patch.object(t2c_session_adapter.subprocess, "Popen") as mock_p1:
                with self.assertRaises(live_route.ClaudeLiveRouteClosedError) as e_run:
                    t2c_session_adapter._default_namespace_runner(
                        snapshot=snap,
                        entrypoint=ready_rec.install_root / "claude",
                        holder_argv=(str(ready_rec.install_root / "claude"), "--output-format", "stream-json"),
                        holder_env={"PATH": str(ready_rec.install_root), "LANG": "C.UTF-8"},
                        derived_cwd="/sandbox",
                        private_root=ns_direct,
                    )
                self.assertEqual(str(e_run.exception), expected_msg)
                mock_p1.assert_not_called()
                self.assertFalse(ns_direct.exists())

            ns_bridge = base / "ns-bridge"
            popen_calls: list[object] = []
            with self.assertRaises(t2c_egress_bridge.EgressBridgeError) as e_br:
                t2c_egress_bridge.start_bridged_unit_process(
                    ns_root=ns_bridge,
                    pinned_tree_root=ready_rec.install_root,
                    pinned_tree_sha256=ready_rec.binary_pin.tree_sha256,
                    entrypoint_relpath="claude",
                    claude_config_dir=ready_rec.config_dir,
                    derived_workspace_path="/sandbox",
                    holder_argv=("/run/oc-claude-bin/claude",),
                    holder_env={"PATH": "/run/oc-claude-bin"},
                    passwd_home=str(home),
                    popen_fn=lambda *a, **kw: popen_calls.append((a, kw)),
                )
            self.assertEqual(str(e_br.exception), expected_msg)
            self.assertEqual(popen_calls, [])
            self.assertFalse(ns_bridge.exists())

            # 5. Launch with OpenAI + Google + Claude all enabled (and copied ready profile)
            #    still succeeds cleanly with OpenAI and Google, excluding Claude!
            oa_adapter = _StubHttpProviderAdapter("openai", "main", ("gpt-5.4",))
            gg_adapter = _StubHttpProviderAdapter("google", "main", ("gemini-2.5-pro",))
            multi_cfg = ProviderConfig(
                instances=(
                    ProviderInstanceSpec(kind="openai", label="main", enabled=True, auth_mode="subscription"),
                    ProviderInstanceSpec(kind="google", label="main", enabled=True, auth_mode="subscription"),
                    claude_spec,
                ),
                provider_defaults={"openai": "main", "google": "main", "claude": "work"},
                launch=LaunchDefaults(default_provider=("openai", "main"), default_model="gpt-5.4"),
            )
            plan = plan_interactive_launch(
                instance_name="default",
                cwd="app",
                provider_filter="",
                cli_ui_mode="full",
                config=multi_cfg,
                adapters={"openai": oa_adapter, "google": gg_adapter, "claude": prod_adapter},
                terminal=_AutoTerminal(),
            )
            self.assertEqual([i.spec.scoped_id for i in plan.admitted], ["openai--main", "google--main"])
            self.assertTrue(any(ex.kind == "claude" and ex.label == "work" for ex in plan.excluded))

    def test_connect_objects_do_not_print_their_values(self) -> None:
        for cls in (t2c_profiles._ConnectStorageContext, t2c_profiles._ConnectStagingTarget):
            values = {name: f"value-of-{name}" for name in cls.__slots__}
            shown = repr(cls(**values))
            for name, value in values.items():
                with self.subTest(cls=cls.__name__, field=name):
                    self.assertNotIn(value, shown)

    def _populate_leftover_stage0(self, target: Path, kind: str) -> None:
        if target.exists() or target.is_symlink():
            target.unlink()
        if kind == "valid":
            target.write_text("authorized = true\nremote_authorized = true\n", encoding="ascii")
            target.chmod(0o600)
        elif kind == "corrupt":
            target.write_text("not = [valid toml", encoding="ascii")
            target.chmod(0o600)
        elif kind == "broken_symlink":
            os.symlink(target.parent / "does-not-exist", target)
        else:
            os.mkfifo(target)

    def _assert_in_process_paths_ignore_stage0(
        self,
        *,
        home: Path,
        cfg: Path,
        sbox: Path,
        state: Path,
        inst: Path,
        unavail: str,
    ) -> None:
        from oc_providers.catalog import LaunchRefusedError, plan_interactive_launch
        from oc_providers.config import LaunchDefaults, ProviderConfig
        from oc_providers.contracts import ProviderInstanceSpec, ReadinessState
        from oc_remote import session as remote_session
        from tests.test_claude_t2c_multi_provider_e2e import _AutoTerminal, _StubHttpProviderAdapter

        claude_spec = ProviderInstanceSpec(kind="claude", label="work", enabled=True, auth_mode="subscription")
        oa_spec = ProviderInstanceSpec(kind="openai", label="main", enabled=True, auth_mode="subscription")
        both_cfg = ProviderConfig(
            instances=(oa_spec, claude_spec),
            provider_defaults={"openai": "main", "claude": "work"},
            launch=LaunchDefaults(default_provider=("openai", "main"), default_model="gpt-5.4"),
        )
        oa_stub = _StubHttpProviderAdapter("openai", "main", ("gpt-5.4",))
        term = _AutoTerminal()

        ad_local = t2c_session_adapter.ClaudeT2cSessionAdapter(
            home_dir=home, config_root=cfg, sandbox_root=sbox, state_root=state,
        )
        ad_remote = ad_local.for_remote_placement()
        self.assertFalse(ad_local.is_qualified("subscription", "sandbox"))
        self.assertFalse(ad_local.is_qualified("subscription", "remote"))
        self.assertFalse(ad_remote.is_qualified("subscription", "sandbox"))
        self.assertFalse(ad_remote.is_qualified("subscription", "remote"))
        for ad in (ad_local, ad_remote):
            pf = ad.preflight_instance(claude_spec)
            self.assertEqual(pf.readiness, ReadinessState.UNQUALIFIED)
            self.assertEqual(pf.route_policy, unavail)

        local_plan = plan_interactive_launch(
            instance_name="default",
            cwd="app",
            provider_filter="",
            cli_ui_mode="full",
            config=both_cfg,
            adapters={"openai": oa_stub, "claude": ad_local},
            terminal=term,
        )
        self.assertEqual([i.spec.scoped_id for i in local_plan.admitted], ["openai--main"])
        with self.assertRaises(LaunchRefusedError) as e_loc_f:
            plan_interactive_launch(
                instance_name="default",
                cwd="app",
                provider_filter="claude/work",
                cli_ui_mode="full",
                config=both_cfg,
                adapters={"openai": oa_stub, "claude": ad_local},
                terminal=term,
            )
        self.assertEqual(e_loc_f.exception.code, "route_unqualified")

        rem_plan, _, _, _, rem_routes = remote_session._plan_remote_slots(
            intent=remote_session.RemoteLaunchIntent(None, "dev1", "launch"),
            instance="dev1",
            config_dir=cfg,
            adapters={"openai": oa_stub, "claude": ad_remote},
            provider_config=both_cfg,
            terminal=term,
        )
        self.assertEqual([i.spec.scoped_id for i in rem_plan.admitted], ["openai--main"])
        self.assertIsNone(rem_routes)
        with self.assertRaises(LaunchRefusedError) as e_rem_f:
            remote_session._plan_remote_slots(
                intent=remote_session.RemoteLaunchIntent(None, "dev1", "launch", provider_filter="claude/work"),
                instance="dev1",
                config_dir=cfg,
                adapters={"openai": oa_stub, "claude": ad_remote},
                provider_config=both_cfg,
                terminal=term,
            )
        self.assertEqual(e_rem_f.exception.code, "route_unqualified")

        mgr = t2c_profiles.ClaudeProfileManager(
            home_dir=home, config_root=cfg, sandbox_root=sbox, state_root=state,
        )
        st_out = io.StringIO()
        self.assertEqual(mgr.status(stream=st_out), 0)
        self.assertIn(unavail, st_out.getvalue())
        self.assertNotIn("Stage 0", st_out.getvalue())
        with self.assertRaises(t2c_profiles.ClaudeProfileError) as e_cn:
            mgr.connect(
                "work",
                install_root=inst,
                auth_runner=lambda _b, _c: t2c_profiles.AuthStatusResult("2.1.257", "claude"),
            )
        self.assertEqual(e_cn.exception.code, "claude_live_route_closed")
        with patch.object(cli_entry, "load_cli", return_value=t2c_profiles):
            cli_out = io.StringIO()
            cli_err = io.StringIO()
            self.assertEqual(cli_entry.run(["local", "status"], stdout=cli_out, stderr=cli_err, manager_factory=lambda: mgr), 0)
            self.assertIn(unavail, cli_out.getvalue())
            self.assertNotIn("Stage 0", cli_out.getvalue())
            self.assertEqual(
                cli_entry.run(["local", "connect", "work", "--install-root", str(inst)], stdout=cli_out, stderr=cli_err, manager_factory=lambda: mgr),
                1,
            )
            self.assertIn(unavail, cli_err.getvalue())

    def test_leftover_claude_stage0_file_is_never_read_and_opens_nothing(self) -> None:
        """A leftover claude-stage0.toml (valid, corrupt, symlink, or FIFO) is never read and opens nothing."""
        import builtins
        from oc_claude import live_route

        unavail = live_route.CLAUDE_UNAVAILABLE_MESSAGE
        real_os_open = os.open
        real_open = builtins.open

        def _assert_not_stage0(path_arg) -> None:
            text = os.fsdecode(path_arg) if isinstance(path_arg, (bytes, str, os.PathLike)) else ""
            if "claude-stage0.toml" in text:
                raise AssertionError(f"unexpected open of leftover file: {text}")

        def _spy_os_open(path, *args, **kwargs):
            _assert_not_stage0(path)
            return real_os_open(path, *args, **kwargs)

        def _spy_open(file, *args, **kwargs):
            _assert_not_stage0(file)
            return real_open(file, *args, **kwargs)

        with tempfile.TemporaryDirectory(prefix="oc-leftover-") as td:
            base = Path(td)
            base.chmod(0o700)
            home = base / "home"
            cfg = home / ".config" / "oc-sandbox"
            sbox = home / "opencode-sandbox"
            state = home / ".local" / "state" / "oc-sandbox" / "claude"
            for d in (home, cfg, sbox):
                d.mkdir(parents=True, mode=0o700)
            inst = _make_fake_install(base)
            leftover = cfg / "claude-stage0.toml"

            stub_bin = base / "stub-bin"
            stub_bin.mkdir(mode=0o700)
            podman_log = base / "podman.log"
            podman_stub = stub_bin / "podman"
            podman_stub.write_text(f"#!/bin/sh\necho \"$@\" >> {podman_log}\nexit 99\n", encoding="ascii")
            podman_stub.chmod(0o700)
            env_cli = {"HOME": str(home), "PATH": f"{stub_bin}:/usr/bin:/bin", "LC_ALL": "C"}

            for kind in ("valid", "corrupt", "broken_symlink", "fifo"):
                self._populate_leftover_stage0(leftover, kind)
                with (
                    patch.object(os, "open", side_effect=_spy_os_open),
                    patch.object(builtins, "open", side_effect=_spy_open),
                ):
                    self._assert_in_process_paths_ignore_stage0(
                        home=home, cfg=cfg, sbox=sbox, state=state, inst=inst, unavail=unavail,
                    )
                for cli_args in (
                    ("--provider", "claude/work"),
                    ("--remote", "--provider", "claude/work"),
                    ("claude", "connect", "work", "--install-root", str(inst)),
                ):
                    res = subprocess.run(
                        [str(REPO_ROOT / "oc-sandbox"), *cli_args],
                        env=env_cli, capture_output=True, text=True, timeout=10.0,
                    )
                    self.assertNotEqual(res.returncode, 0, (kind, cli_args))
                    self.assertIn(unavail, res.stderr, (kind, cli_args))
                res_st = subprocess.run(
                    [str(REPO_ROOT / "oc-sandbox"), "claude", "status"],
                    env=env_cli, capture_output=True, text=True, timeout=10.0,
                )
                self.assertEqual(res_st.returncode, 0, (kind, res_st.stderr))
                self.assertIn(unavail, res_st.stdout)
                self.assertNotIn("Stage 0", res_st.stdout)
                self.assertFalse(podman_log.exists())

    def _run_mock_tty_billing_prompt(self, chunks: list[bytes], *, account_key: str) -> t2c_profiles.BillingAttestation:
        idx = [0]

        def _fake_read(_fd: int, _n: int) -> bytes:
            if idx[0] >= len(chunks):
                return b""
            out = chunks[idx[0]]
            idx[0] += 1
            return out

        with (
            patch.object(t2c_profiles.os, "open", return_value=77),
            patch.object(t2c_profiles.os, "close"),
            patch.object(t2c_profiles.os, "tcgetpgrp", return_value=100),
            patch.object(t2c_profiles.os, "getpgrp", return_value=100),
            patch.object(t2c_profiles.termios, "tcflush"),
            patch.object(t2c_profiles.os, "write", return_value=1),
            patch.object(t2c_profiles.os, "read", side_effect=_fake_read),
        ):
            return t2c_profiles.prompt_billing_attestation(label="work", account_hold_key=account_key)

    def test_p14_billing_attestation_custody_cli_prompt_and_connect_rollback(self) -> None:
        """Point 14: attest-billing CLI (closed/open), TTY prompt, strict validation, dir_fd custody, and connect rollback."""
        from oc_claude import live_route

        unavail = live_route.CLAUDE_UNAVAILABLE_MESSAGE
        with tempfile.TemporaryDirectory(prefix="oc-p14-") as td:
            base = Path(td)
            base.chmod(0o700)
            home = base / "home"
            cfg = home / ".config" / "oc-sandbox"
            sbox = home / "opencode-sandbox"
            state = home / ".local" / "state" / "oc-sandbox" / "claude"
            for d in (home, cfg, sbox):
                d.mkdir(parents=True, mode=0o700)
            inst = _make_fake_install(base)
            uid = os.getuid()
            fake_ak = "a" * 64

            # 0. LIVE_ROUTE_OPEN <-> REQUIRED_CLOSED_GAPS_BEFORE_OPEN tie: open ONLY when gap list is empty!
            self.assertFalse(live_route.LIVE_ROUTE_OPEN)
            self.assertTrue(len(live_route.REQUIRED_CLOSED_GAPS_BEFORE_OPEN) > 0)
            with patch.object(live_route, "LIVE_ROUTE_OPEN", True):
                self.assertFalse(live_route.is_live_route_open())
                with patch.object(live_route, "REQUIRED_CLOSED_GAPS_BEFORE_OPEN", ()):
                    self.assertTrue(live_route.is_live_route_open())

            # 1. Real stubbed `./oc-sandbox claude attest-billing` while LIVE_ROUTE_OPEN = False -> refused offline
            stub_bin = base / "stub-bin"
            stub_bin.mkdir(mode=0o700)
            podman_log = base / "podman.log"
            (stub_bin / "podman").write_text(f"#!/bin/sh\necho \"$@\" >> {podman_log}\nexit 99\n", encoding="ascii")
            (stub_bin / "podman").chmod(0o700)
            env_cli = {"HOME": str(home), "PATH": f"{stub_bin}:/usr/bin:/bin", "LC_ALL": "C"}
            for cli_args in (
                ("claude", "attest-billing", "work"),
                ("claude", "attest-billing", "work", "--ttl-days", "15"),
            ):
                r_cl = subprocess.run([str(REPO_ROOT / "oc-sandbox"), *cli_args], env=env_cli, capture_output=True, text=True, timeout=10.0)
                self.assertEqual(r_cl.returncode, 1)
                self.assertIn(unavail, r_cl.stderr)
            for bad_args in (
                ("claude", "attest-billing", "Bad_Label"),
                ("claude", "attest-billing", "work", "--ttl-days", "0"),
                ("claude", "attest-billing", "work", "--ttl-days", "31"),
                ("claude", "attest-billing", "work", "--ttl-days", "abc"),
            ):
                r_bad = subprocess.run([str(REPO_ROOT / "oc-sandbox"), *bad_args], env=env_cli, capture_output=True, text=True, timeout=10.0)
                self.assertNotEqual(r_bad.returncode, 0)
            self.assertFalse(podman_log.exists())
            self.assertFalse(state.exists())

            # 2. Real `prompt_billing_attestation` TTY paths (zero disk writes!)
            att_tty_off = self._run_mock_tty_billing_prompt([b"y", b"\n"], account_key=fake_ak)
            self.assertFalse(att_tty_off.extra_usage_enabled)
            self.assertEqual(att_tty_off.expires_at_unix - att_tty_off.attested_at_unix, 30 * 86_400)
            phrase = [bytes([b]) for b in t2c_profiles.BILLING_OVERAGE_ACCEPTANCE_PHRASE.encode("ascii")]
            att_tty_on = self._run_mock_tty_billing_prompt([b"n", b"\n", *phrase, b"\n"], account_key=fake_ak)
            self.assertTrue(att_tty_on.extra_usage_enabled and att_tty_on.allow_extra_usage_overage)
            self.assertEqual(att_tty_on.expires_at_unix - att_tty_on.attested_at_unix, 7 * 86_400)
            with self.assertRaises(t2c_profiles.ClaudeProfileError) as e_wrong:
                self._run_mock_tty_billing_prompt([b"n", b"\n", b"N", b"O", b"\n"], account_key=fake_ak)
            self.assertEqual(e_wrong.exception.code, "billing_attestation_declined")
            with self.assertRaises(t2c_profiles.ClaudeProfileError) as e_empty:
                self._run_mock_tty_billing_prompt([b"\n"], account_key=fake_ak)
            self.assertEqual(e_empty.exception.code, "billing_attestation_declined")
            with patch.object(t2c_profiles.os, "open", side_effect=OSError("no tty")):
                with self.assertRaises(t2c_profiles.ClaudeProfileError) as e_nt:
                    t2c_profiles.prompt_billing_attestation(label="work", account_hold_key=fake_ak)
                self.assertEqual(e_nt.exception.code, "no_controlling_tty")
            with (
                patch.object(t2c_profiles.os, "open", return_value=77),
                patch.object(t2c_profiles.os, "close"),
                patch.object(t2c_profiles.os, "tcgetpgrp", return_value=101),
                patch.object(t2c_profiles.os, "getpgrp", return_value=100),
            ):
                with self.assertRaises(t2c_profiles.ClaudeProfileError) as e_fg:
                    t2c_profiles.prompt_billing_attestation(label="work", account_hold_key=fake_ak)
                self.assertEqual(e_fg.exception.code, "not_foreground_tty")
            with self.assertRaises(t2c_profiles.ClaudeProfileError) as e_bad_p:
                t2c_profiles.prompt_billing_attestation(label="Bad!", account_hold_key=fake_ak, prompt_fn=lambda _p: "y")
            self.assertEqual(e_bad_p.exception.code, "invalid_billing_record")
            with self.assertRaises(t2c_profiles.ClaudeProfileError) as e_bad_mk:
                t2c_profiles._make_billing_attestation(
                    label="Bad!", account_hold_key=fake_ak, extra_usage_enabled=False, allow_extra_usage_overage=False,
                )
            self.assertEqual(e_bad_mk.exception.code, "invalid_billing_record")

            # 3. Closed-route manager & cli_entry refuse attest-billing; bad cli args return usage (2)
            closed_mgr = t2c_profiles.ClaudeProfileManager(home_dir=home, config_root=cfg, sandbox_root=sbox, state_root=state)
            with self.assertRaises(t2c_profiles.ClaudeProfileError) as e_clm:
                closed_mgr.attest_billing("work", prompt_fn=lambda _p: "y")
            self.assertEqual(e_clm.exception.code, "claude_live_route_closed")
            with patch.object(cli_entry, "load_cli", return_value=t2c_profiles):
                err_b = io.StringIO()
                self.assertEqual(cli_entry.run(["local", "attest-billing", "work"], stderr=err_b, manager_factory=lambda: closed_mgr), 1)
                self.assertIn(unavail, err_b.getvalue())
                self.assertEqual(cli_entry.run(["local", "attest-billing", "work", "--ttl-days", "nope"], stderr=io.StringIO(), manager_factory=lambda: closed_mgr), 2)

            # 4. Open test manager: declining billing rolls back cleanly BEFORE history/profile commit; P3-7 rollback cleans up failure
            mgr = t2c_profiles.ClaudeProfileManager(
                home_dir=home, config_root=cfg, sandbox_root=sbox, state_root=state,
                allow_closed_live_route_for_testing=True,
            )
            auth_ok = lambda _b, _c: t2c_profiles.AuthStatusResult("2.1.257", "claude")
            with self.assertRaises(t2c_profiles.ClaudeProfileError) as e_bad_ttl:
                mgr.connect("work", install_root=inst, auth_runner=auth_ok, billing_prompt_fn=lambda _p: "y", billing_ttl_days=31)
            self.assertEqual(e_bad_ttl.exception.code, "invalid_ttl_days")
            with self.assertRaises(t2c_profiles.ClaudeProfileError) as e_decl:
                mgr.connect("work", install_root=inst, auth_runner=auth_ok, billing_prompt_fn=lambda _p: "")
            self.assertEqual(e_decl.exception.code, "billing_attestation_declined")
            self.assertFalse((mgr.profiles_root / "work").exists())

            real_awj = t2c_profiles._atomic_write_json
            def _fail_profile_ready(directory, filename, payload):
                if filename == t2c_profiles._PROFILE_FILE and payload.get("state") == t2c_profiles._STATE_READY:
                    raise OSError(28, "No space left on device")
                return real_awj(directory, filename, payload)

            with patch.object(t2c_profiles, "_atomic_write_json", side_effect=_fail_profile_ready):
                with self.assertRaises(OSError):
                    mgr.connect("work", install_root=inst, auth_runner=auth_ok, billing_prompt_fn=lambda _p: "y")
            # P3-7: first-time connect failure removed billing-attestation.json AND label_dir completely!
            self.assertFalse((mgr.profiles_root / "work").exists())

            rec = mgr.connect("work", install_root=inst, auth_runner=auth_ok, billing_prompt_fn=lambda _p: "y", stream=io.StringIO())
            att_path = mgr.profiles_root / "work" / t2c_profiles._BILLING_ATTESTATION_FILE
            self.assertEqual(att_path.lstat().st_mode & 0o777, 0o600)
            now_u = int(time.time())
            verified = t2c_profiles.verify_billing_attestation(
                mgr.profiles_root / "work", label="work", account_hold_key=rec.account_hold_key, sandbox_root=sbox, now_unix=now_u,
            )
            self.assertEqual(verified.mode, "attested-off")
            self.assertEqual(verified.expires_at_unix - verified.attested_at_unix, 30 * 86_400)

            # P3-7 reconnect rollback: failing profile.json write after new billing write restores prior attestation!
            prior_bytes = att_path.read_bytes()
            over_answers = iter(["n", t2c_profiles.BILLING_OVERAGE_ACCEPTANCE_PHRASE])
            with patch.object(t2c_profiles, "_atomic_write_json", side_effect=_fail_profile_ready):
                with self.assertRaises(OSError):
                    mgr.connect("work", install_root=inst, auth_runner=auth_ok, billing_prompt_fn=lambda _p: next(over_answers), billing_ttl_days=7)
            self.assertEqual(att_path.read_bytes(), prior_bytes)

            # 5. attest_billing via cli_entry & direct API: 30d default off, 7d default overage, custom ttl, error paths
            cli_over = iter(["n", t2c_profiles.BILLING_OVERAGE_ACCEPTANCE_PHRASE])
            with (
                patch.object(cli_entry, "load_cli", return_value=t2c_profiles),
                patch.object(t2c_profiles, "_default_billing_tty_prompt_fn", side_effect=lambda _p: next(cli_over)),
            ):
                out_ab = io.StringIO()
                self.assertEqual(
                    cli_entry.run(
                        ["local", "attest-billing", "work"],
                        stdout=out_ab, stderr=io.StringIO(), manager_factory=lambda: mgr,
                        allow_closed_live_route_for_testing=True,
                    ),
                    0,
                )
                self.assertIn("operator-approved-overage", out_ab.getvalue())
            att_over = t2c_profiles.verify_billing_attestation(
                mgr.profiles_root / "work", label="work", account_hold_key=rec.account_hold_key, sandbox_root=sbox,
            )
            self.assertEqual(att_over.expires_at_unix - att_over.attested_at_unix, 7 * 86_400)
            att_custom = mgr.attest_billing("work", ttl_days=14, prompt_fn=lambda _p: "y", stream=io.StringIO(), now_unix=now_u)
            self.assertEqual(att_custom.expires_at_unix - att_custom.attested_at_unix, 14 * 86_400)
            with self.assertRaises(t2c_profiles.ClaudeProfileError) as e_il:
                mgr.attest_billing("Bad!Label", prompt_fn=lambda _p: "y")
            self.assertEqual(e_il.exception.code, "invalid_label")
            with self.assertRaises(t2c_profiles.ClaudeProfileError) as e_it:
                mgr.attest_billing("work", ttl_days=True, prompt_fn=lambda _p: "y")  # type: ignore[arg-type]
            self.assertEqual(e_it.exception.code, "invalid_ttl_days")
            with self.assertRaises(t2c_profiles.ClaudeProfileError) as e_ua:
                t2c_profiles.write_billing_attestation(
                    mgr.profiles_root / "work",
                    t2c_profiles.BillingAttestation(1, "work", rec.account_hold_key, True, False, now_u, now_u + 86_400),
                    sandbox_root=sbox,
                )
            self.assertEqual(e_ua.exception.code, "billing_extra_usage_unapproved")
            with self.assertRaises(t2c_profiles.ClaudeProfileError) as e_invw:
                t2c_profiles.write_billing_attestation(
                    mgr.profiles_root / "work",
                    t2c_profiles.BillingAttestation(1, "Bad!", rec.account_hold_key, False, False, now_u, now_u + 86_400),
                    sandbox_root=sbox,
                )
            self.assertEqual(e_invw.exception.code, "invalid_billing_record")
            with self.assertRaises(t2c_profiles.ClaudeProfileError) as e_badexp:
                t2c_profiles.write_billing_attestation(
                    mgr.profiles_root / "work",
                    t2c_profiles.BillingAttestation(1, "work", rec.account_hold_key, False, False, now_u, now_u + 31 * 86_400),
                    sandbox_root=sbox,
                )
            self.assertEqual(e_badexp.exception.code, "invalid_billing_record")

            # Missing / damaged / symlinked / loose-mode profile dir fail closed in attest_billing & verify_billing_attestation
            with self.assertRaises(t2c_profiles.ClaudeProfileError):
                mgr.attest_billing("absent", prompt_fn=lambda _p: "y")
            dmg_dir = mgr.profiles_root / "dmg"
            dmg_dir.mkdir(mode=0o700)
            (dmg_dir / "profile.json").write_text("{corrupt", encoding="ascii")
            with self.assertRaises(t2c_profiles.ClaudeProfileError) as e_nr:
                mgr.attest_billing("dmg", prompt_fn=lambda _p: "y")
            self.assertEqual(e_nr.exception.code, "profile_not_ready")

            # 6. Exhaustive verify_billing_attestation fail-closed branches + atomic write failure cleanup
            pdir = mgr.profiles_root / "work"
            with self.assertRaises(T2cRefusal) as r_badnow:
                t2c_profiles.verify_billing_attestation(pdir, label="work", account_hold_key=rec.account_hold_key, sandbox_root=sbox, now_unix=True)  # type: ignore[arg-type]
            self.assertEqual(r_badnow.exception.code, "billing_attestation_invalid")
            with self.assertRaises(T2cRefusal) as r_sbox:
                t2c_profiles.verify_billing_attestation(sbox / "work", label="work", account_hold_key=rec.account_hold_key, sandbox_root=sbox)
            self.assertEqual(r_sbox.exception.code, "billing_attestation_untrusted")
            pdir.chmod(0o755)
            with self.assertRaises(T2cRefusal) as r_pmode:
                t2c_profiles.verify_billing_attestation(pdir, label="work", account_hold_key=rec.account_hold_key, sandbox_root=sbox)
            self.assertEqual(r_pmode.exception.code, "billing_attestation_untrusted")
            pdir.chmod(0o700)

            att_path.chmod(0o644)
            with self.assertRaises(T2cRefusal) as r_fmode:
                t2c_profiles.verify_billing_attestation(pdir, label="work", account_hold_key=rec.account_hold_key, sandbox_root=sbox)
            self.assertEqual(r_fmode.exception.code, "billing_attestation_untrusted")
            att_path.chmod(0o600)

            with patch.object(t2c_profiles.os, "read", return_value=b"x" * (t2c_profiles._MAX_BILLING_ATTESTATION_BYTES + 1)):
                with self.assertRaises(T2cRefusal) as r_grow:
                    t2c_profiles.verify_billing_attestation(pdir, label="work", account_hold_key=rec.account_hold_key, sandbox_root=sbox)
                self.assertEqual(r_grow.exception.code, "billing_attestation_untrusted")

            # Atomic write failure removes temp file cleanly
            with patch.object(t2c_profiles.os, "replace", side_effect=OSError("disk full")):
                with self.assertRaises(OSError):
                    t2c_profiles.write_billing_attestation(
                        pdir,
                        t2c_profiles.prompt_billing_attestation(
                            label="work", account_hold_key=rec.account_hold_key, prompt_fn=lambda _p: "y", ttl_days=10,
                        ),
                        sandbox_root=sbox,
                    )
            self.assertEqual([n for n in os.listdir(pdir) if n.endswith(".tmp")], [])

            att_path.unlink()
            with self.assertRaises(T2cRefusal) as r_miss:
                t2c_profiles.verify_billing_attestation(pdir, label="work", account_hold_key=rec.account_hold_key, sandbox_root=sbox)
            self.assertEqual(r_miss.exception.code, "billing_attestation_missing")

            os.symlink("/etc/passwd", att_path)
            with self.assertRaises(T2cRefusal) as r_sym:
                t2c_profiles.verify_billing_attestation(pdir, label="work", account_hold_key=rec.account_hold_key, sandbox_root=sbox)
            self.assertEqual(r_sym.exception.code, "billing_attestation_untrusted")
            att_path.unlink()

            base_obj = {
                "version": 1, "label": "work", "account_hold_key": rec.account_hold_key,
                "extra_usage_enabled": False, "allow_extra_usage_overage": False,
                "attested_at_unix": now_u, "expires_at_unix": now_u + 86_400,
            }
            for raw_txt, exp_code in (
                ("{broken", "billing_attestation_invalid"),
                ('{"version":1,"version":1}', "billing_attestation_invalid"),
                ("[]", "billing_attestation_invalid"),
                (json.dumps({**base_obj, "extra_key": 1}), "billing_attestation_invalid"),
                (json.dumps({**base_obj, "version": 2}), "billing_attestation_invalid"),
                (json.dumps({**base_obj, "account_hold_key": "0" * 64}), "billing_attestation_invalid"),
                (json.dumps({**base_obj, "extra_usage_enabled": False, "allow_extra_usage_overage": True}), "billing_attestation_invalid"),
                (json.dumps({**base_obj, "extra_usage_enabled": True, "allow_extra_usage_overage": False}), "billing_extra_usage_unapproved"),
                (json.dumps({**base_obj, "attested_at_unix": now_u + 301, "expires_at_unix": now_u + 86_400}), "billing_attestation_future_skew"),
                (json.dumps({**base_obj, "expires_at_unix": now_u}), "billing_attestation_invalid"),
                (json.dumps({**base_obj, "expires_at_unix": now_u + 31 * 86_400}), "billing_attestation_invalid"),
                (json.dumps({**base_obj, "attested_at_unix": now_u - 100, "expires_at_unix": now_u - 1}), "billing_attestation_expired"),
            ):
                att_path.write_text(raw_txt, encoding="utf-8")
                att_path.chmod(0o600)
                with self.assertRaises(T2cRefusal, msg=raw_txt) as r_bad:
                    t2c_profiles.verify_billing_attestation(pdir, label="work", account_hold_key=rec.account_hold_key, sandbox_root=sbox, now_unix=now_u)
                self.assertEqual(r_bad.exception.code, exp_code)

            # Negative .credentials.json zero-open check across Package 3 attestation checks
            import builtins
            cred_file = rec.config_dir / ".credentials.json"
            cred_file.write_text('{"claudeAiOauth":{"accessToken":"secret"}}', encoding="utf-8")
            cred_file.chmod(0o000)
            real_os_open = os.open
            real_open = builtins.open
            def _no_cred_os_open(path, *a, **kw):
                if isinstance(path, (str, bytes, os.PathLike)) and ".credentials.json" in os.fsdecode(path):
                    raise AssertionError("must never open .credentials.json")
                return real_os_open(path, *a, **kw)
            def _no_cred_open(file, *a, **kw):
                if isinstance(file, (str, bytes, os.PathLike)) and ".credentials.json" in os.fsdecode(file):
                    raise AssertionError("must never open .credentials.json")
                return real_open(file, *a, **kw)
            try:
                with patch.object(os, "open", side_effect=_no_cred_os_open), patch.object(builtins, "open", side_effect=_no_cred_open):
                    mgr.attest_billing("work", ttl_days=10, prompt_fn=lambda _p: "y", stream=io.StringIO(), now_unix=now_u)
                    t2c_profiles.verify_billing_attestation(pdir, label="work", account_hold_key=rec.account_hold_key, sandbox_root=sbox, now_unix=now_u, uid=uid)
            finally:
                cred_file.chmod(0o600)

            # Valid --ttl-days via cli_entry.run + _read_tty_line max_bytes bound + failed reconnect without prior attestation
            out_ttl = io.StringIO()
            with (
                patch.object(cli_entry, "load_cli", return_value=t2c_profiles),
                patch.object(t2c_profiles, "_default_billing_tty_prompt_fn", return_value="y"),
            ):
                self.assertEqual(
                    cli_entry.run(
                        ["local", "attest-billing", "work", "--ttl-days", "7"],
                        stdout=out_ttl, stderr=io.StringIO(), manager_factory=lambda: mgr,
                        allow_closed_live_route_for_testing=True,
                    ),
                    0,
                )
            self.assertIn("attested-off", out_ttl.getvalue())

            r_fd, w_fd = os.pipe()
            try:
                os.write(w_fd, b"abcdef")
                with patch.object(t2c_profiles.termios, "tcflush"), patch.object(os, "write"):
                    self.assertEqual(t2c_profiles._read_tty_line(r_fd, "p:", max_bytes=2), "ab")
            finally:
                os.close(r_fd)
                os.close(w_fd)

            # P3-1: CLI rejects 64-bit wrap, huge int (>4300 digits), 0, leading-zero, and >30 cleanly (rc=2)
            with patch.object(cli_entry, "load_cli", return_value=t2c_profiles):
                for bad_ttl in ("18446744073709551617", "9" * 5000, "0", "07", "31"):
                    self.assertEqual(
                        cli_entry.run(
                            ["local", "attest-billing", "work", "--ttl-days", bad_ttl],
                            stdout=io.StringIO(), stderr=io.StringIO(), manager_factory=lambda: mgr,
                            allow_closed_live_route_for_testing=True,
                        ),
                        2,
                        bad_ttl,
                    )

            # P2-1(a): Failed/declined reconnect MUST NOT launder rejected 0o644 or duplicate-key attestation!
            att_path.chmod(0o644)
            with self.assertRaises(t2c_profiles.ClaudeProfileError) as err_644:
                mgr.connect(
                    "work", install_root=inst, auth_runner=auth_ok,
                    billing_prompt_fn=lambda _p: "n", stream=io.StringIO(),
                )
            self.assertEqual(err_644.exception.code, "billing_attestation_declined")
            self.assertEqual(att_path.stat().st_mode & 0o777, 0o644)
            with self.assertRaises(T2cRefusal) as r_644:
                t2c_profiles.verify_billing_attestation(
                    pdir, label="work", account_hold_key=rec.account_hold_key, sandbox_root=sbox, now_unix=now_u,
                )
            self.assertEqual(r_644.exception.code, "billing_attestation_untrusted")

            dup_raw = (
                '{"version":1,"version":1,"label":"work","account_hold_key":"'
                + rec.account_hold_key
                + '","extra_usage_enabled":false,"allow_extra_usage_overage":false,'
                f'"attested_at_unix":{now_u},"expires_at_unix":{now_u + 86_400}}}'
            )
            att_path.write_text(dup_raw, encoding="utf-8")
            att_path.chmod(0o600)
            with self.assertRaises(t2c_profiles.ClaudeProfileError) as err_dup:
                mgr.connect(
                    "work", install_root=inst, auth_runner=auth_ok,
                    billing_prompt_fn=lambda _p: "n", stream=io.StringIO(),
                )
            self.assertEqual(err_dup.exception.code, "billing_attestation_declined")
            self.assertEqual(att_path.read_text(encoding="utf-8"), dup_raw)
            with self.assertRaises(T2cRefusal) as r_dup:
                t2c_profiles.verify_billing_attestation(
                    pdir, label="work", account_hold_key=rec.account_hold_key, sandbox_root=sbox, now_unix=now_u,
                )
            self.assertEqual(r_dup.exception.code, "billing_attestation_invalid")

            # P2-1(b): Failed reconnect commit AFTER write_billing_attestation MUST unlink uncommitted overage
            # when no valid prior attestation existed (absent, non-dict JSON, or restore OSError).
            real_atomic = t2c_profiles._atomic_write_json
            def _fail_ready_profile(d, fname, payload):
                if fname == t2c_profiles._PROFILE_FILE and payload.get("state") == t2c_profiles._STATE_READY:
                    raise OSError("disk full on profile commit")
                return real_atomic(d, fname, payload)

            for setup_fn in (
                lambda: att_path.unlink() if att_path.exists() else None,
                lambda: (att_path.write_text("[]", encoding="utf-8"), att_path.chmod(0o600)),
            ):
                setup_fn()
                ov_ans = iter(["n", t2c_profiles.BILLING_OVERAGE_ACCEPTANCE_PHRASE])
                with patch.object(t2c_profiles, "_atomic_write_json", side_effect=_fail_ready_profile):
                    with self.assertRaises(OSError):
                        mgr.connect(
                            "work", install_root=inst, auth_runner=auth_ok,
                            billing_prompt_fn=lambda _p: next(ov_ans), billing_ttl_days=7,
                        )
                self.assertFalse(att_path.exists())

            # Restore failure on valid prior attestation also unlinks fail-closed rather than leaving overage live
            mgr.attest_billing("work", ttl_days=10, prompt_fn=lambda _p: "y", stream=io.StringIO(), now_unix=now_u)
            real_dir_atomic = t2c_profiles._atomic_write_json_at_dir_fd
            call_n = [0]
            def _fail_second_dir_atomic(dfd, fname, payload):
                call_n[0] += 1
                if call_n[0] >= 2:
                    raise OSError("disk full on rollback restore")
                return real_dir_atomic(dfd, fname, payload)

            ov_ans2 = iter(["n", t2c_profiles.BILLING_OVERAGE_ACCEPTANCE_PHRASE])
            with (
                patch.object(t2c_profiles, "_atomic_write_json", side_effect=_fail_ready_profile),
                patch.object(t2c_profiles, "_atomic_write_json_at_dir_fd", side_effect=_fail_second_dir_atomic),
            ):
                with self.assertRaises(OSError):
                    mgr.connect(
                        "work", install_root=inst, auth_runner=auth_ok,
                        billing_prompt_fn=lambda _p: next(ov_ans2), billing_ttl_days=7,
                    )
            self.assertFalse(att_path.exists())

            with self.assertRaises(t2c_profiles.ClaudeProfileError) as err_no_prior:
                mgr.connect(
                    "work", install_root=inst, auth_runner=auth_ok,
                    billing_prompt_fn=lambda _p: "n", stream=io.StringIO(),
                )
            self.assertEqual(err_no_prior.exception.code, "billing_attestation_declined")
            self.assertFalse(att_path.exists())

    def _run_tool_turn_broker_scenario(
        self,
        *,
        base: Path,
        sbox: Path,
        pdir: Path,
        snap: t2c_session_adapter.ClaudeProfileSnapshot,
        hold_store: OrdinaryHoldStore,
        wall_now: list[float],
        mono_now: list[float],
        request_budget,
        on_tool_call: callable,
    ) -> tuple[list[dict], list[dict]]:
        from tests.test_claude_t2c_multi_provider_e2e import _fake_runner_factory

        tok = "tok-p14"
        oid = t2c_session_adapter.claude_opaque_model_id("claude--work", "claude-sonnet-4-6", tok)
        sock_path = base / f"brk-{secrets.token_hex(4)}.sock"
        proof = secrets.token_bytes(32)
        brk = t2c_session_adapter.ClaudeT2cBroker(
            snapshot=snap,
            socket_path=sock_path,
            relay_proof=proof,
            worker_token=tok,
            allowed_opaque_models={oid: "claude-sonnet-4-6"},
            projected_models=({"value": oid, "displayName": "Sonnet", "description": "Sonnet"},),
            hold_store=hold_store,
            rolling_ledger=t2c_accounting.DurableRollingLedger(base / f"led-{secrets.token_hex(4)}"),
            request_budget=request_budget,
            tools_enabled=True,
            options=t2c_session_adapter.ClaudeBrokerOptions(
                derived_cwd="/sandbox/app",
                runner_factory=_fake_runner_factory,
                work_root=base,
                host_home=base,
                profile_dir=pdir,
                sandbox_root=sbox,
                wall_clock=lambda: wall_now[0],
                monotonic_clock=lambda: mono_now[0],
                version_probe_fn=lambda r, p: (p.claude_version, t2c_pin.compute_tree_digest(r)),
            ),
        )
        brk.start()
        received: list[dict] = []
        sent_to_child: list[dict] = []
        try:
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as c:
                c.settimeout(5.0)
                c.connect(str(sock_path))
                open_payload = json.dumps({
                    "worker_token": tok,
                    "argv": ["shim", f"--model={oid}", "--allowedTools=mcp__opencode__*", "--tools="],
                    "cwd": "/sandbox/app",
                    "env": {**t2c_launch.EXPECTED_SDK_ENV_CONSTANTS, "CLAUDE_CONFIG_DIR": t2c_launch.SANDBOX_EMPTY_CLAUDE_CONFIG_DIR},
                }).encode("utf-8")
                c.sendall(t2c_session_adapter.PROOF_PREFIX + proof + struct.pack("!I", len(open_payload)) + open_payload)

                def _send_frame(obj: dict) -> None:
                    raw = t2c_protocol.encode_t2c_line(obj)
                    c.sendall(struct.pack("!I", len(raw)) + raw)
                    sent_to_child.append(obj)

                def _recv_frame() -> dict | None:
                    hdr = bytearray()
                    while len(hdr) < 4:
                        chunk = c.recv(4 - len(hdr))
                        if not chunk:
                            return None
                        hdr.extend(chunk)
                    length = struct.unpack("!I", hdr)[0]
                    body = bytearray()
                    while len(body) < length:
                        chunk = c.recv(length - len(body))
                        if not chunk:
                            return None
                        body.extend(chunk)
                    return json.loads(body.decode("utf-8"))

                _send_frame({
                    "type": "control_request", "request_id": "init1",
                    "request": {
                        "subtype": "initialize", "appendSystemPrompt": "rules", "systemPromptSnapshot": False, "skills": [],
                        "sdkMcpServers": ["opencode"],
                        "sdkMcpServerManifests": {
                            "opencode": {
                                "initializeResult": {"protocolVersion": "2025-11-25", "capabilities": {"tools": {}}, "serverInfo": {"name": "opencode", "version": "1.0.0"}},
                                "toolsListResult": {"tools": [{"name": "read", "description": "Read", "inputSchema": {"type": "object"}}]},
                            }
                        },
                        "hooks": {"PreToolUse": [{"hookCallbackIds": ["h0"]}], "PostToolUse": [{"hookCallbackIds": ["h1"]}]},
                    },
                })
                while True:
                    frame = _recv_frame()
                    if frame is None:
                        break
                    received.append(frame)
                    ftype = frame.get("type")
                    if ftype == "control_request" and frame["request"]["subtype"] == "mcp_message":
                        meth = frame["request"]["message"]["method"]
                        rid = frame["request_id"]
                        if meth == "tools/list":
                            _send_frame({
                                "type": "control_response",
                                "response": {"subtype": "success", "request_id": rid, "response": {"mcp_response": {
                                    "jsonrpc": "2.0", "id": 1,
                                    "result": {"tools": [{"name": "read", "description": "Read", "inputSchema": {"type": "object"}}]},
                                }}},
                            })
                        elif meth == "tools/call":
                            on_tool_call()
                            _send_frame({
                                "type": "control_response",
                                "response": {"subtype": "success", "request_id": rid, "response": {"mcp_response": {
                                    "jsonrpc": "2.0", "id": 2,
                                    "result": {"content": [{"type": "text", "text": "post-expiry-must-not-reach-claude"}], "isError": False},
                                }}},
                            })
                    elif ftype == "system" and frame.get("subtype") == "init":
                        _send_frame({
                            "type": "user", "uuid": "22222222-2222-4222-8222-222222222222",
                            "parent_tool_use_id": None, "client_composed": True,
                            "message": {"role": "user", "content": [{"type": "text", "text": "use tool"}]},
                        })
                    elif ftype in ("result", "holder_error"):
                        break
        finally:
            brk.close()
        return received, sent_to_child

    def test_p14_preflight_prespawn_and_mid_dispatch_wall_and_monotonic_expiry(self) -> None:
        """Point 14 + P3-7: preflight/pre-spawn refusal, wall-clock & backward-jump monotonic expiry, and budget=None."""
        from tests.test_claude_t2c_multi_provider_e2e import _make_fake_claude_install

        with tempfile.TemporaryDirectory(prefix="oc-p14-live-") as td:
            base = Path(td)
            base.chmod(0o700)
            home = base / "home"
            cfg = home / ".config" / "oc-sandbox"
            sbox = home / "opencode-sandbox"
            state = home / ".local" / "state" / "oc-sandbox" / "claude"
            pdir = state / "profiles" / "work"
            cfg_acct = pdir / "cfg-0123456789abcdef"
            for d in (home, cfg, sbox, state, state / "holds", state / "profiles", pdir, cfg_acct):
                d.mkdir(parents=True, mode=0o700, exist_ok=True)

            install_root, pin = _make_fake_claude_install(base)
            hold_store = OrdinaryHoldStore(state / "holds", "claude", require_scope_key=True, sandbox_root=sbox)
            scope_key = hold_store.load_or_create_scope_key()
            ak = derive_keyed_account_key("claude", scope_key, b"p14-acct")
            snap = t2c_session_adapter.ClaudeProfileSnapshot(
                label="work", account_hold_key=ak, install_root=install_root,
                binary_pin=pin, observed_claude_version="2.1.257",
                models=("claude-sonnet-4-6",), config_dir=cfg_acct,
            )
            ad = t2c_session_adapter.ClaudeT2cSessionAdapter(
                home_dir=home, config_root=cfg, sandbox_root=sbox, state_root=state,
                mounted_homes=(sbox,),
                profile_loader=lambda: {"work": snap},
                version_probe_fn=lambda r, p: (p.claude_version, t2c_pin.compute_tree_digest(r)),
                allow_closed_live_route_for_testing=True,
            )
            spec = ProviderInstanceSpec(kind="claude", label="work", enabled=True, auth_mode="subscription", tools="on")

            # 1. Preflight: missing -> NEEDS_VERIFY; <3d -> renew soon; paid overage -> PAID OVERAGE ENABLED
            pf_miss = ad.preflight_instance(spec)
            self.assertEqual(pf_miss.readiness, ReadinessState.NEEDS_VERIFY)
            self.assertIn("attest-billing work", pf_miss.route_policy)

            now_u = int(time.time())
            t2c_profiles.write_billing_attestation(
                pdir,
                t2c_profiles.prompt_billing_attestation(
                    label="work", account_hold_key=ak, prompt_fn=lambda _p: "y", ttl_days=2, now_unix=now_u,
                ),
                sandbox_root=sbox,
            )
            pf_soon = ad.preflight_instance(spec)
            self.assertEqual(pf_soon.readiness, ReadinessState.READY)
            self.assertIn("renew soon (<3d left)", pf_soon.route_policy)
            self.assertIsNotNone(pf_soon.handle.billing_attestation)

            ov_iter = iter(["n", t2c_profiles.BILLING_OVERAGE_ACCEPTANCE_PHRASE])
            t2c_profiles.write_billing_attestation(
                pdir,
                t2c_profiles.prompt_billing_attestation(
                    label="work", account_hold_key=ak, prompt_fn=lambda _p: next(ov_iter), ttl_days=7, now_unix=now_u,
                ),
                sandbox_root=sbox,
            )
            pf_over = ad.preflight_instance(spec)
            self.assertEqual(pf_over.readiness, ReadinessState.READY)
            self.assertIn("PAID OVERAGE ENABLED", pf_over.route_policy)

            # 2. Pre-spawn gate refuses with 0 spawns when attestation is expired
            spawns = [0]
            brk_exp = t2c_session_adapter.ClaudeT2cBroker(
                snapshot=snap, socket_path=base / "exp.sock", relay_proof=b"p" * 32,
                worker_token="tok-e", allowed_opaque_models={"oc-claude-0000000000000001": "claude-sonnet-4-6"},
                projected_models=(), hold_store=hold_store,
                rolling_ledger=t2c_accounting.DurableRollingLedger(base / "led-e"),
                request_budget=None, tools_enabled=True,
                options=t2c_session_adapter.ClaudeBrokerOptions(
                    runner_factory=lambda **_kw: spawns.__setitem__(0, spawns[0] + 1),
                    profile_dir=pdir, sandbox_root=sbox,
                    wall_clock=lambda: float(now_u + 8 * 86_400),
                ),
            )
            s1, s2 = socket.socketpair()
            s2.settimeout(5.0)
            brk_exp._handle_authenticated_stream(s1, {"worker_token": "tok-e", "argv": [], "cwd": "/sandbox", "env": {}})
            s1.close()
            raw_exp = s2.recv(4096)
            s2.close()
            self.assertIn(b"billing_attestation_expired", raw_exp)
            self.assertEqual(spawns[0], 0)

            # 3. Real-entry mid-dispatch tests:
            #    (a) wall-clock expiry mid-tool-step (with budget)
            #    (b) backward wall-clock jump + monotonic expiry (with request_budget=None -> P3-7!)
            t2c_profiles.write_billing_attestation(
                pdir,
                t2c_profiles.prompt_billing_attestation(
                    label="work", account_hold_key=ak, prompt_fn=lambda _p: "y", ttl_days=1, now_unix=now_u,
                ),
                sandbox_root=sbox,
            )
            wall_a = [float(now_u + 86_390)]  # 10s left
            mono_a = [1000.0]
            frames_a, _ = self._run_tool_turn_broker_scenario(
                base=base, sbox=sbox, pdir=pdir, snap=snap, hold_store=hold_store,
                wall_now=wall_a, mono_now=mono_a,
                request_budget=LaunchBudgetCoordinator().budget_for("claude--work", "claude/work"),
                on_tool_call=lambda: wall_a.__setitem__(0, float(now_u + 86_405)),
            )
            self.assertTrue(any(f.get("type") == "holder_error" and f.get("code") == "billing_attestation_expired" for f in frames_a), frames_a)
            self.assertFalse(any(f.get("type") == "result" for f in frames_a), frames_a)
            self.assertTrue(hold_store.inspect_account(ak).held)
            holds_b_dir = base / "holds_b"
            holds_b_dir.mkdir(mode=0o700)
            hold_store_b = OrdinaryHoldStore(holds_b_dir, "claude", require_scope_key=True, sandbox_root=sbox)
            hold_store_b.load_or_create_scope_key()

            wall_b = [float(now_u + 86_390)]  # 10s left -> deadline_monotonic = 2010.0
            mono_b = [2000.0]
            def _jump_wall_back_advance_mono() -> None:
                wall_b[0] = float(now_u + 100)  # step wall clock backward!
                mono_b[0] = 2015.0  # monotonic clock passed 2010.0!

            frames_b, _ = self._run_tool_turn_broker_scenario(
                base=base, sbox=sbox, pdir=pdir, snap=snap, hold_store=hold_store_b,
                wall_now=wall_b, mono_now=mono_b,
                request_budget=None,  # P3-7: mid-dispatch billing check MUST still run when accountant is None!
                on_tool_call=_jump_wall_back_advance_mono,
            )
            self.assertTrue(any(f.get("type") == "holder_error" and f.get("code") == "billing_attestation_expired" for f in frames_b), frames_b)
            self.assertFalse(any(f.get("type") == "result" for f in frames_b), frames_b)

            # (c) valid tool turn with request_budget=None passes mid-dispatch billing check and completes
            wall_c = [float(now_u + 100)]
            mono_c = [3000.0]
            frames_c, _ = self._run_tool_turn_broker_scenario(
                base=base, sbox=sbox, pdir=pdir, snap=snap, hold_store=hold_store_b,
                wall_now=wall_c, mono_now=mono_c,
                request_budget=None,
                on_tool_call=lambda: None,
            )
            self.assertTrue(any(f.get("type") == "result" and not f.get("is_error") for f in frames_c), frames_c)

    def test_p14_real_entry_run_admission_session_refusal_and_disclosure(self) -> None:
        """Real-entry local launch through `oc_openai.session_admission.run_admission_session()`."""
        import select
        import threading
        from contextlib import nullcontext
        from oc_claude import t2c_preflight
        from oc_openai import session_admission as admission
        from oc_openai import session_broker as broker
        from oc_openai.cli import StreamTerminal
        from oc_providers.config import LaunchDefaults, ProviderConfig
        from oc_providers.contracts import ProviderInstanceSpec
        from tests.test_claude_t2c_multi_provider_e2e import _make_fake_claude_install

        with tempfile.TemporaryDirectory(prefix="oc-p14-adm-") as tmp:
            base = Path(tmp)
            base.chmod(0o700)
            home = base / "home"
            sbox = home / "opencode-sandbox"
            cfg = home / ".config" / "oc-sandbox"
            state = home / ".local" / "state" / "oc-sandbox" / "claude"
            pdir = state / "profiles" / "work"
            cfg_acct = pdir / "cfg-0123456789abcdef"
            for d in (home, sbox / "construct", cfg, state, state / "holds", state / "profiles", pdir, cfg_acct):
                d.mkdir(parents=True, mode=0o700, exist_ok=True)
            install_root, pin = _make_fake_claude_install(base)
            hold_store = OrdinaryHoldStore(state / "holds", "claude", require_scope_key=True, sandbox_root=sbox)
            scope_key = hold_store.load_or_create_scope_key()
            ak = derive_keyed_account_key("claude", scope_key, b"p14-adm-acct")
            snap = t2c_session_adapter.ClaudeProfileSnapshot(
                label="work", account_hold_key=ak, install_root=install_root,
                binary_pin=pin, observed_claude_version="2.1.257",
                models=("claude-sonnet-4-6",), config_dir=cfg_acct,
            )
            now_u = int(time.time())
            spec = ProviderInstanceSpec("claude", "work", True, "subscription")
            prov_cfg = ProviderConfig((spec,), {}, LaunchDefaults())
            intent = {
                "instance": "default", "cwd": "construct", "provider_filter": "claude/work",
                "cli_ui_mode": "mini", "workspace_mode": "automatic", "caller_cwd": "/tmp/work",
                "lifecycle_dir": str(state), "sandbox": str(sbox),
                "worktree_repo": "", "worktree_branch": "",
            }

            def _run_once(*, confirm_val: bool = False) -> tuple[int, str, str, list[bytes]]:
                req_fd, send_fd = os.pipe()
                recv_fd, reply_fd = os.pipe()
                channel = admission.AdmissionChannel(req_fd, reply_fd, os.getppid())
                out = io.StringIO()
                err = io.StringIO()
                term = StreamTerminal(io.StringIO("y\n" if confirm_val else "n\n"), out, err)
                admitted_frames: list[bytes] = []
                adapter = t2c_session_adapter.ClaudeT2cSessionAdapter(
                    home_dir=home, config_root=cfg, sandbox_root=sbox, state_root=state,
                    mounted_homes=(sbox,),
                    profile_loader=lambda: {"work": snap},
                    version_probe_fn=lambda r, p: (p.claude_version, t2c_pin.compute_tree_digest(r)),
                    allow_closed_live_route_for_testing=True,
                )

                def _owner() -> None:
                    if select.select([recv_fd], [], [], 1.0)[0]:
                        admitted_frames.append(os.read(recv_fd, 64))
                        os.close(send_fd)

                os.write(send_fd, json.dumps(intent).encode("ascii") + b"\n")
                t = threading.Thread(target=_owner, daemon=True)
                t.start()
                try:
                    with (
                        patch.object(admission.AdmissionTerminal, "confirm", return_value=confirm_val),
                        patch.object(broker, "_qualify_session", return_value=0),
                        patch.object(admission, "load_managed_provider_config_with_digest", return_value=(prov_cfg, "d" * 64)),
                        patch.object(broker, "_resolve_adapters_and_lock_dir", return_value=({"claude": adapter}, state)),
                        patch.object(admission, "_lifecycle_guard", return_value=nullcontext()),
                        patch.object(admission, "_report_prepared_workspace"),
                        patch.object(t2c_preflight, "verify_workstation_claude_preflight"),
                        patch.object(broker, "_run_admitted_session") as run_sess,
                    ):
                        rc = admission.run_admission_session(channel, term)
                    run_sess.assert_not_called()
                finally:
                    channel.finish()
                    t.join(timeout=2.0)
                    for fd in (req_fd, send_fd, reply_fd, recv_fd):
                        try:
                            os.close(fd)
                        except OSError:
                            pass
                return rc, out.getvalue(), err.getvalue(), admitted_frames

            # 0. Combined Package 1 + Package 3: competing credentials AND missing billing attestation -> refused!
            comp_dir = sbox / "construct" / ".claude"
            comp_dir.mkdir(mode=0o700)
            (comp_dir / "settings.json").write_text('{"apiKeyHelper":"/bin/true"}', encoding="utf-8")
            rc_both, _out_both, err_both, adm_both = _run_once(confirm_val=True)
            self.assertEqual(rc_both, 1)
            self.assertEqual(adm_both, [])
            self.assertTrue(bool(err_both.strip()))
            (comp_dir / "settings.json").unlink()
            comp_dir.rmdir()

            # 1. With competing credentials gone, missing attestation STILL refuses before admission!
            rc_miss, _out_miss, err_miss, adm_miss = _run_once(confirm_val=True)
            self.assertEqual(rc_miss, 1)
            self.assertEqual(adm_miss, [])
            self.assertIn("attest-billing work", err_miss)

            # 2. Expired attestation -> refused before admission!
            t2c_profiles.write_billing_attestation(
                pdir,
                t2c_profiles.prompt_billing_attestation(
                    label="work", account_hold_key=ak, prompt_fn=lambda _p: "y", ttl_days=1, now_unix=now_u - 2 * 86_400,
                ),
                sandbox_root=sbox,
            )
            rc_exp, _out_exp, err_exp, adm_exp = _run_once()
            self.assertEqual(rc_exp, 1)
            self.assertEqual(adm_exp, [])
            self.assertIn("expired", err_exp.lower())
            self.assertIn("attest-billing work", err_exp)

            # 3. Valid attested-off (< 3 days left) -> Point 14 + Point 17 disclosures emitted!
            t2c_profiles.write_billing_attestation(
                pdir,
                t2c_profiles.prompt_billing_attestation(
                    label="work", account_hold_key=ak, prompt_fn=lambda _p: "y", ttl_days=2, now_unix=now_u,
                ),
                sandbox_root=sbox,
            )
            rc_ok, out_ok, _err_ok, adm_ok = _run_once(confirm_val=False)
            self.assertEqual(rc_ok, 1)  # cancelled at confirm prompt after disclosure
            self.assertEqual(adm_ok, [])
            self.assertIn("extra_usage=attested-off", out_ok)
            self.assertIn("expires in fewer than 3 days", out_ok)
            self.assertIn("additional Claude side-calls (title, summary, or compaction)", out_ok)
            self.assertIn("cannot read Anthropic's Extra Usage toggle directly", out_ok)

            # 4. Paid overage attestation -> prominent WARNING + Point 17 disclosure + reaches ADMITTED!
            answers = iter(["n", t2c_profiles.BILLING_OVERAGE_ACCEPTANCE_PHRASE])
            t2c_profiles.write_billing_attestation(
                pdir,
                t2c_profiles.prompt_billing_attestation(
                    label="work", account_hold_key=ak, prompt_fn=lambda _p: next(answers), now_unix=now_u,
                ),
                sandbox_root=sbox,
            )
            rc_over, out_over, _err_over, adm_over = _run_once(confirm_val=True)
            self.assertEqual(adm_over, [b"ADMITTED\n"])
            self.assertIn("extra_usage=operator-approved-overage", out_over)
            self.assertIn("WARNING: Paid Extra Usage overage is enabled", out_over)
            self.assertIn("additional Claude side-calls (title, summary, or compaction)", out_over)


    def test_real_entry_connect_1gib_per_file_and_whole_tree_sparse_caps(self) -> None:
        """Real cli_entry claude connect enforces 1 GiB per-file and 1 GiB whole-tree limits on sparse files."""
        from oc_claude import cli_entry

        one_gib = 1024 * 1024 * 1024
        with tempfile.TemporaryDirectory(prefix="oc-1gib-") as td:
            base = Path(td)
            base.chmod(0o700)
            home = base / "home"
            cfg = home / ".config" / "oc-sandbox"
            sbox = home / "opencode-sandbox"
            state = home / ".local" / "state" / "oc-sandbox" / "claude"
            for d in (home, cfg, sbox):
                d.mkdir(parents=True, mode=0o700)
            mgr = t2c_profiles.ClaudeProfileManager(
                home_dir=home, config_root=cfg, sandbox_root=sbox, state_root=state,
                allow_closed_live_route_for_testing=True,
            )

            def _fake_auth(bin_dir: Path, cfg_dir: Path) -> t2c_profiles.AuthStatusResult:
                (cfg_dir / ".credentials.json").write_text('{"access":"synthetic"}', encoding="ascii")
                (cfg_dir / ".credentials.json").chmod(0o600)
                return t2c_profiles.AuthStatusResult("2.1.257", "claude")

            with (
                patch.object(cli_entry, "load_cli", return_value=t2c_profiles),
                patch.object(t2c_profiles, "_default_billing_tty_prompt_fn", return_value="y"),
            ):
                # 1. Every limit is exactly 1 GiB. An accepted file is copied in full, so the accepted case runs
                #    with limits of 4 MiB: a file 4096 bytes below them passes the real cli_entry connect.
                small = 4 * 1024 * 1024
                limited = [(m, n) for m in (t2c_profiles, t2c_pin) for n in ("_MAX_FILE_BYTES", "_MAX_TREE_BYTES")]
                self.assertEqual([getattr(m, n) for m, n in limited], [one_gib] * 4)
                (base / "ok_src").mkdir(mode=0o700)
                inst_ok = _make_fake_install(base / "ok_src")
                near_limit = inst_ok / "payload.bin"
                with open(near_limit, "wb") as fh:
                    os.ftruncate(fh.fileno(), small - 4096)
                near_limit.chmod(0o600)
                out_ok, err_ok = io.StringIO(), io.StringIO()
                with contextlib.ExitStack() as lowered:
                    for module, name in limited:
                        lowered.enter_context(patch.object(module, name, small))
                    rc_ok = cli_entry.run(
                        ["local", "connect", "near1g", "--install-root", str(inst_ok)],
                        stdout=out_ok, stderr=err_ok,
                        manager_factory=lambda: mgr,
                        auth_runner=_fake_auth,
                        allow_closed_live_route_for_testing=True,
                    )
                self.assertEqual(rc_ok, 0, err_ok.getvalue())
                self.assertIn("Claude profile 'near1g' connected", out_ok.getvalue())
                near_limit.unlink()
                mgr.disconnect("near1g")

                # 2. Single sparse file just over 1 GiB (1 GiB + 1) fails cleanly with size & limit
                (base / "big_src").mkdir(mode=0o700)
                inst_big = _make_fake_install(base / "big_src")
                over_file = inst_big / "payload.bin"
                with open(over_file, "wb") as fh:
                    os.ftruncate(fh.fileno(), one_gib + 1)
                over_file.chmod(0o600)
                out_big, err_big = io.StringIO(), io.StringIO()
                rc_big = cli_entry.run(
                    ["local", "connect", "over1g", "--install-root", str(inst_big)],
                    stdout=out_big, stderr=err_big,
                    manager_factory=lambda: mgr,
                    auth_runner=_fake_auth,
                    allow_closed_live_route_for_testing=True,
                )
                self.assertEqual(rc_big, 1)
                self.assertIn(str(one_gib + 1), err_big.getvalue())
                self.assertIn("1 GiB", err_big.getvalue())
                over_file.unlink()

                # 3. A small file and a sparse one of exactly 1 GiB fail the whole-tree cap with total size & limit,
                #    before the large one is copied
                (base / "tree_src").mkdir(mode=0o700)
                inst_tree = _make_fake_install(base / "tree_src")
                for idx, size in enumerate((8192, one_gib)):
                    pf = inst_tree / f"chunk{idx}.bin"
                    with open(pf, "wb") as fh:
                        os.ftruncate(fh.fileno(), size)
                    pf.chmod(0o600)
                out_tree, err_tree = io.StringIO(), io.StringIO()
                rc_tree = cli_entry.run(
                    ["local", "connect", "overtree", "--install-root", str(inst_tree)],
                    stdout=out_tree, stderr=err_tree,
                    manager_factory=lambda: mgr,
                    auth_runner=_fake_auth,
                    allow_closed_live_route_for_testing=True,
                )
                self.assertEqual(rc_tree, 1)
                self.assertIn("1 GiB", err_tree.getvalue())
                self.assertIn(str(one_gib), err_tree.getvalue())
                self.assertIn(str(one_gib + 8192), err_tree.getvalue())



if __name__ == "__main__":
    unittest.main()
