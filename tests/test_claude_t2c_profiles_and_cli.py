"""Offline tests for Claude T2c workstation profiles, key transitions, CLI entry, and oc-sandbox dispatcher.

Strictly offline: fake `claude` installs, scratch account roots, and a scratch checkout whose account helpers are stubs.
Zero live Claude logins, zero real credentials, zero host probes. The account commands find their state through the
passwd database, not `HOME`, so no test starts one: the launcher and the command entry are tested apart.
"""

from __future__ import annotations

import contextlib
import fcntl
import functools
import io
import json
import os
from pathlib import Path
import secrets
import shutil
import socket
import stat
import struct
import subprocess
import sys
import tempfile
import threading
import time
import types
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from oc_claude import cli_entry, t2c_accounting, t2c_egress, t2c_holder, t2c_launch, t2c_namespace, t2c_pin, t2c_profiles, t2c_protocol, t2c_session_adapter
from oc_claude.t2c_launch import T2cRefusal
from oc_providers.contracts import ProviderInstanceSpec, ProviderIntegrityError, ReadinessState
from oc_providers.launch_limits import LaunchBudgetCoordinator
from oc_providers.ordinary_holds import OrdinaryHoldError, OrdinaryHoldRecord, OrdinaryHoldStore, PendingSendEntry, derive_keyed_account_key
from tests.fixtures import seccomp_profile as shared
from tests.fixtures.seccomp_profile import RealAccountAccess, account_home, guard_real_accounts, launcher_checkout

setUpModule = guard_real_accounts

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


class TestClaudeProfileModels(unittest.TestCase):
    expected = (
        "claude-fable-5-2", "claude-fable-5-1", "claude-fable-5",
        "claude-opus-5-6", "claude-opus-5-5", "claude-opus-5", "claude-opus-4-8",
        "claude-opus-4-7", "claude-opus-4-6", "claude-sonnet-5-6", "claude-sonnet-5-5",
        "claude-sonnet-5", "claude-sonnet-4-6", "claude-haiku-5-5",
    )

    def setUp(self):
        self.home = Path(self.enterContext(tempfile.TemporaryDirectory()))
        (self.home / "opencode-sandbox").mkdir(mode=0o700)
        self.manager = t2c_profiles.ClaudeProfileManager(home_dir=self.home, allow_closed_live_route_for_testing=True)
        self.install = _make_fake_install(self.home)
        self.directory = self.manager.profiles_root / "work"

    def connect(self, models, label="work"):
        return self.manager.connect(
            label, install_root=self.install, stream=io.StringIO(), billing_prompt_fn=lambda _: "y",
            auth_runner=lambda *_: t2c_profiles.AuthStatusResult("2.1.257", "claude", models=models),
        )

    def test_connect_orders_and_deduplicates_only_reported_models(self):
        self.assertEqual(t2c_profiles.APPROVED_CLAUDE_MODELS, self.expected)
        self.assertEqual(self.connect([*reversed(self.expected), self.expected[2], "old"]).models, self.expected)
        self.assertEqual(self.connect((self.expected[5], self.expected[1])).models, (self.expected[1], self.expected[5]))
        digest = t2c_pin.compute_tree_digest(self.install)
        for names in ("claude-sonnet-4-6", ([],), (None,), (self.expected[1], 7), (), ("old",)):
            auth = t2c_profiles.AuthStatusResult("2.1.257", "claude", models=names)
            with self.subTest(names=names), self.assertRaises(t2c_profiles.ClaudeProfileError):
                self.manager._verify_auth_and_models(self.install, digest, auth)

    def test_only_ready_profiles_can_drop_unlisted_names(self):
        self.connect(self.expected)
        data = json.loads((self.directory / "profile.json").read_bytes())
        model = self.expected[0]
        limit = [model, *(f"old-{i}" for i in range(63))]
        cases = ([], None, model, ["old"], [model, []], [model, "bad name"], [model, model],
                 [model, "old", "old"], [*limit, "one-more"])
        for state in ("ready", "enrolling", "disconnecting"):
            for models in (*cases, [model], limit):
                with self.subTest(state=state, models=models):
                    t2c_profiles._atomic_write_json(self.directory, "profile.json", dict(data, state=state, models=models))
                    rec, = self.manager.load_records()
                    valid = models == [model] or (state == "ready" and models == limit)
                    self.assertEqual(rec.state, state if valid else "damaged")
                    self.assertEqual(rec.models, (model,) if valid else ())
                    self.assertEqual(rec.ignored_unlisted_models, valid and models == limit)

    def test_status_and_preflight_warn_once_without_rewriting_or_disclosing(self):
        from oc_providers.catalog import _select_model_for_instance

        original = ["claude-sonnet-4-6", "claude-haiku-4-5", "claude-opus-4-6", "private-old-name"]
        expected = ("claude-opus-4-6", "claude-sonnet-4-6")
        for label in ("work", "personal"):
            self.connect(self.expected, label)
            directory = self.manager.profiles_root / label
            data = json.loads((directory / "profile.json").read_bytes())
            t2c_profiles._atomic_write_json(directory, "profile.json", dict(data, models=original))
        adapter = t2c_session_adapter.ClaudeT2cSessionAdapter(
            home_dir=self.home, allow_closed_live_route_for_testing=True, scan_credentials=False,
            version_probe_fn=lambda _, pin: (pin.claude_version, pin.tree_sha256),
            feature_flags_fn=lambda _: {},
        )
        out, err, status = io.StringIO(), io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            self.assertEqual(self.manager.status(stream=status), 0)
            for _ in range(2):
                self.assertIsNone(adapter.active_label())
                self.assertEqual(adapter._safe_load_profiles()["work"].models, expected)
            self.assertEqual(err.getvalue(), "")
            for label in ("work", "personal") * 2:
                spec = ProviderInstanceSpec("claude", label, True, "subscription")
                pf = adapter.preflight_instance(spec)
                self.assertEqual(pf.models, expected)
                self.assertEqual(_select_model_for_instance(pf, None), "claude-sonnet-4-6")
        self.assertEqual(out.getvalue(), "")
        warning = "Some saved Claude models are no longer available. Reconnect to refresh the list."
        for stream in (status, err):
            for label in ("work", "personal"):
                self.assertEqual(stream.getvalue().count(f"{label}: {warning}"), 1)
            self.assertNotIn("private-old-name", stream.getvalue())
        self.assertEqual(json.loads((self.directory / "profile.json").read_bytes())["models"], original)
        with patch.object(t2c_profiles, "_atomic_write_json", wraps=t2c_profiles._atomic_write_json) as write:
            self.assertEqual(self.manager.disconnect("work", stream=io.StringIO()), 0)
        journal, = [call.args[2] for call in write.call_args_list if call.args[1] == "profile.json"]
        self.assertEqual(journal["models"], list(expected))
        self.assertNotIn("ignored_unlisted_models", journal)
        self.assertEqual(self.connect(self.expected).models, self.expected)

    def carry(self, store, source):
        dest = "d" * 64
        t2c_profiles._carry_over_hold_and_rolling(
            hold_store=store, rolling_root=self.manager.rolling_root, sandbox_root=self.manager.sandbox_root,
            source_key=source, dest_key=dest,
        )
        record = store.inspect_account(dest).record
        self.assertEqual(record.account_key, dest)
        return record

    def test_real_hold_preserves_usage_and_finding(self):
        key = self.connect(self.expected).account_hold_key
        store = self.manager._make_hold_store()
        record = OrdinaryHoldRecord(
            "claude", key, "post_run_state_anomaly", int(time.time()), "a" * 32, "b" * 32, "c" * 32,
            "claude-fable-5-2", 1_000_000, 8192, 1_008_192, 123, 45, 2, "post_run_scan_error",
        )
        store.settle_pending_send(
            key, operation_id=record.operation_id, settlement_outcome=record.reason,
            hold_on_ambiguity=True, hold_record=record,
        )
        carried = self.carry(store, key)
        for field in ("reason", "model", "worst_case_input", "worst_case_output", "worst_case_units",
                      "observed_input", "observed_output", "consecutive_missing_usage", "finding_kind"):
            self.assertEqual(getattr(carried, field), getattr(record, field))

    def test_crash_carries_oldest_pending_with_operation_tiebreak(self):
        key = self.connect(self.expected).account_hold_key
        store = self.manager._make_hold_store()
        with store.write_fence(key, wait=0.5) as account:
            for op, model, tokens, timestamp in (
                ("a", "claude-sonnet-4-6", 200_000, 20), ("c", "claude-opus-4-6", 200_000, 10),
                ("b", "claude-fable-5-2", 1_000_000, 10),
            ):
                store.record_pending_send_locked(account, PendingSendEntry(
                    op * 32, "f" * 32, op * 32, model, tokens, 32_768, tokens + 32_768, timestamp,
                ))
        record = self.carry(store, key)
        self.assertEqual(record.model, "claude-fable-5-2")
        self.assertEqual((record.worst_case_input, record.worst_case_output, record.worst_case_units),
                         (1_000_000, 32_768, 1_032_768))

    def test_synthetic_holds_use_the_explicit_sonnet_row(self):
        key = self.connect(self.expected).account_hold_key
        store = self.manager._make_hold_store()
        # Reordering the catalogue must never change the evidence for an unfinished run.
        self.enterContext(patch.object(t2c_profiles, "APPROVED_CLAUDE_MODELS", self.expected))
        self.assertTrue(t2c_profiles._latch_previous_run_hold(store, key))
        marker = store.inspect_account(key).record
        with store.write_fence("e" * 64, wait=0.5) as account:
            fd = os.open("ordinary-hold.json", os.O_CREAT | os.O_WRONLY, 0o600, dir_fd=account.dir_fd)
            os.close(fd)
        for record in (marker, self.carry(store, "e" * 64)):
            self.assertEqual(record.model, "claude-sonnet-4-6")
            self.assertEqual((record.worst_case_input, record.worst_case_output, record.worst_case_units),
                             (1_000_000, 32_768, 1_032_768))


class ClaudeStateFolderCase(unittest.TestCase):
    """A Claude state in a scratch folder. Every path the product derives is injected."""

    def setUp(self):
        self.home = Path(self.enterContext(tempfile.TemporaryDirectory(prefix="oc-state-"))).resolve()
        self.sandbox = self.home / "opencode-sandbox"
        self.sandbox.mkdir(mode=0o700)
        self.state = self.home / ".local" / "state" / "oc-sandbox" / "claude"
        self.uid = os.getuid()

    def make(self, path):
        """Create a folder like the product does, whatever the umask is."""
        for folder in (*reversed(path.parents), path):
            if not folder.exists():
                folder.mkdir()
                folder.chmod(0o700)
        return path

    def open_dir(self, path, **options):
        return t2c_profiles._open_state_dir(
            path, state_root=self.state, sandbox_root=self.sandbox, uid=self.uid, **options,
        )

    def refusal(self, call, *args, **kwargs):
        with self.assertRaises(t2c_profiles.ClaudeProfileError) as caught:
            call(*args, **kwargs)
        return caught.exception


class TestClaudeStateFolder(ClaudeStateFolderCase):
    def test_a_missing_folder_is_reported_and_only_created_on_request(self):
        self.assertIsNone(self.open_dir(self.state / "profiles"))
        self.assertFalse((self.home / ".local").exists())
        fd = self.open_dir(self.state / "profiles", create=True)
        self.addCleanup(os.close, fd)
        for folder in (self.state / "profiles", *list((self.state / "profiles").parents)[:4]):
            self.assertEqual(stat.S_IMODE(folder.lstat().st_mode), 0o700, folder)

    def test_a_writable_state_folder_is_refused_with_and_without_the_sticky_bit(self):
        self.make(self.state / "profiles")
        for folder in (self.state, self.state / "profiles"):
            for mode in (0o770, 0o1770, 0o777, 0o1777, 0o3770):
                with self.subTest(folder=folder.name, mode=oct(mode)):
                    folder.chmod(mode)
                    for target in (self.state / "profiles", self.state / "missing"):
                        if folder == target or folder in target.parents:
                            refused = self.refusal(self.open_dir, target, create=True)
                            self.assertEqual(refused.code, "writable_ancestor")
                            self.assertIn(f"chmod go-w {folder}", str(refused))
                    self.assertEqual(stat.S_IMODE(folder.lstat().st_mode), mode)
                    self.assertFalse((self.state / "missing").exists())
                    folder.chmod(0o700)

    def test_a_writable_folder_of_the_user_above_the_state_is_refused(self):
        self.make(self.state)
        (self.home / ".local").chmod(0o1770 if self.uid else 0o770)
        self.assertEqual(self.refusal(self.open_dir, self.state).code, "writable_ancestor")

    def test_only_a_system_folder_above_may_be_sticky_and_writable(self):
        def info(mode, uid):
            return SimpleNamespace(st_mode=stat.S_IFDIR | mode, st_uid=uid)
        check = functools.partial(t2c_profiles._check_dir_stat_trusted, cur=Path("/x"), uid=1000)
        check(info(0o1777, 0), own=False)
        check(info(0o755, 0), own=False)
        check(info(0o700, 1000), own=True)
        for own, mode, uid, code in (
            (True, 0o1777, 0, "untrusted_owner"), (True, 0o755, 0, "untrusted_owner"),
            (True, 0o1770, 1000, "writable_ancestor"), (False, 0o1770, 1000, "writable_ancestor"),
            (False, 0o770, 1000, "writable_ancestor"), (False, 0o777, 0, "writable_ancestor"),
            (False, 0o700, 1001, "untrusted_owner"),
        ):
            with self.subTest(own=own, mode=oct(mode), uid=uid):
                self.assertEqual(self.refusal(check, info(mode, uid), own=own).code, code)

    def test_links_and_files_are_refused_at_every_step(self):
        target = self.home / "elsewhere"
        self.make(target / "oc-sandbox" / "claude" / "profiles")
        (self.home / ".local").mkdir(mode=0o700)
        (self.home / ".local" / "state").symlink_to(target)
        self.assertEqual(self.refusal(self.open_dir, self.state / "profiles").code, "symlink_in_path")
        (self.home / ".local" / "state").unlink()
        self.make(self.state)
        (self.state / "profiles").write_text("x", encoding="ascii")
        self.assertIn("Not a directory", str(self.refusal(self.open_dir, self.state / "profiles", create=True)))

    def test_the_opening_itself_does_not_follow_a_link(self):
        """The path walk only names the reason; the opened folder decides."""
        target = self.home / "elsewhere"
        target.mkdir(mode=0o700)
        self.make(self.state)
        (self.state / "profiles").symlink_to(target)
        with patch.object(t2c_profiles, "_verify_trusted_ancestor_walk"):
            self.assertEqual(self.refusal(self.open_dir, self.state / "profiles").code, "untrusted_dir")
            (self.state / "profiles").unlink()
            (self.state / "profiles").mkdir(mode=0o700)
            (self.state / "profiles").chmod(0o1770)
            self.assertEqual(self.refusal(self.open_dir, self.state / "profiles").code, "writable_ancestor")

    def test_the_system_link_at_home_is_the_only_one_that_is_replaced(self):
        for link, expected in (("/var/home", ["var", "home"]), ("/home", ["home"])):
            seen = []

            def part(_parent, name, **_options):
                seen.append(name)
                if len(seen) == len(expected):
                    raise FileNotFoundError(name)
                return os.open(self.home, os.O_PATH)

            with (
                self.subTest(link=link), patch.object(t2c_profiles, "_verify_trusted_ancestor_walk"),
                patch.object(t2c_profiles.os.path, "realpath", return_value=link),
                patch.object(t2c_profiles, "_open_state_part", side_effect=part),
            ):
                state = Path("/home/user/state")
                self.assertIsNone(t2c_profiles._open_state_dir(
                    state, state_root=state, sandbox_root=self.sandbox, uid=self.uid,
                ))
                self.assertEqual(seen, expected)

    def test_an_account_folder_must_exist_and_be_closed_to_others(self):
        account = self.state / "profiles" / "work"
        open_account = functools.partial(
            t2c_profiles._open_trusted_profile_dir_fd, account, sandbox_root=self.sandbox, uid=self.uid,
        )
        self.assertIn("is missing", str(self.refusal(open_account)))
        self.make(account).chmod(0o755)
        refused = str(self.refusal(open_account))
        self.assertIn("mode 0755", refused)
        self.assertIn(f"chmod 700 {account}", refused)
        self.assertEqual(stat.S_IMODE(account.lstat().st_mode), 0o755)

    def test_the_handle_stays_with_the_checked_folder(self):
        self.make(self.state / "profiles" / "work")
        fd = self.open_dir(self.state / "profiles")
        self.addCleanup(os.close, fd)
        (self.state / "profiles").rename(self.state / "moved")
        (self.state / "profiles").mkdir(mode=0o700)
        self.assertEqual(os.listdir(t2c_profiles._fd_path(fd)), ["work"])

    def test_no_handle_is_left_open_after_a_refusal(self):
        self.make(self.state)
        (self.state / "profiles").write_text("x", encoding="ascii")
        before = sorted(os.listdir("/proc/self/fd"))
        for call in range(3):
            self.refusal(self.open_dir, self.state / "profiles")
            self.assertIsNone(self.open_dir(self.state / "missing"))
        self.state.chmod(0o1770)
        self.refusal(self.open_dir, self.state)
        self.assertEqual(sorted(os.listdir("/proc/self/fd")), before)

    def test_a_folder_named_profiles_above_the_state_is_not_taken_for_ours(self):
        root = Path("/srv/profiles/home/.local/state/oc-sandbox/claude")
        for path, expected in (
            (root, root), (root / "locks", root / "locks"),
            (root / "profiles" / "work", root), (root / "profiles" / "work" / "cfg-0123456789abcdef", root),
        ):
            self.assertEqual(t2c_profiles._account_state_root(path), expected)

    def test_paths_are_checked_before_another_program_gets_them(self):
        account = self.state / "profiles" / "work"
        self.make(account)
        folder, missing = account / "cfg-0123456789abcdef", account / "bin-0123456789abcdef"
        folder.mkdir(mode=0o700)
        t2c_profiles.check_state_paths(folder, missing, sandbox_root=self.sandbox)
        missing.symlink_to(folder)
        refused = self.refusal(t2c_profiles.check_state_paths, folder, missing, sandbox_root=self.sandbox)
        self.assertEqual(refused.code, "symlink_in_path")


class TestClaudeStateFolderCallers(ClaudeStateFolderCase):
    """Every command and the launch use the checked folder and leave a refused one alone."""

    def setUp(self):
        super().setUp()
        self.manager = t2c_profiles.ClaudeProfileManager(
            home_dir=self.home, config_root=self.home / ".config" / "oc-sandbox", sandbox_root=self.sandbox,
            state_root=self.state, allow_closed_live_route_for_testing=True,
        )
        self.install = _make_fake_install(self.home)
        self.record = self.connect()
        self.key = self.record.account_hold_key
        self.outside = self.make(self.home / "outside")
        self.probes = []

    def sign_in(self, _bin_dir, cfg_dir):
        (cfg_dir / ".credentials.json").write_text("{}", encoding="ascii")
        (cfg_dir / ".credentials.json").chmod(0o600)
        return t2c_profiles.AuthStatusResult("2.1.257", "claude", models=TestClaudeProfileModels.expected)

    def connect(self, label="work", auth_runner=None):
        return self.manager.connect(
            label, install_root=self.install, stream=io.StringIO(), billing_prompt_fn=lambda _: "y",
            auth_runner=auth_runner or self.sign_in,
        )

    def recover(self):
        return self.manager.recover_hold("work", confirm_fn=lambda _: True, stream=io.StringIO())

    def disconnect(self):
        return self.manager.disconnect("work", confirm_fn=lambda _: True, stream=io.StringIO())

    def attest(self):
        return self.manager.attest_billing("work", prompt_fn=lambda _: "y", stream=io.StringIO())

    def status(self):
        out = io.StringIO()
        return self.manager.status(stream=out), out.getvalue()

    def adapter(self):
        def probe(root, pin):
            self.probes.append(root)
            return pin.claude_version, t2c_pin.compute_tree_digest(root)
        return t2c_session_adapter.ClaudeT2cSessionAdapter(
            home_dir=self.home, config_root=self.home / ".config" / "oc-sandbox", sandbox_root=self.sandbox,
            state_root=self.state, scan_credentials=False, allow_closed_live_route_for_testing=True,
            version_probe_fn=probe,
        )

    def preflight(self):
        spec = ProviderInstanceSpec(kind="claude", label="work", enabled=True, auth_mode="subscription")
        return self.adapter().preflight_instance(spec)

    def open_slot(self, preflight):
        return self.adapter().open_discovery_slot(
            preflight, slot_index=0, slot_root=self.home / "slot", port=18080, worker_token="w" * 32,
            acknowledged_exposure_digest="", on_revoke=lambda _index: None,
        )

    def contents(self, root):
        return {
            str(path.relative_to(root)): (path.lstat().st_mode, path.read_bytes() if path.is_file() else b"")
            for path in sorted(root.rglob("*"))
        }

    def replace_by_link(self, folder, target):
        """Move the folder to `target` and leave a link at its old name."""
        folder.rename(target)
        folder.symlink_to(target)

    # The usage ledger.

    def ledger_faults(self):
        rolling = self.state / "rolling"

        def link(folder, target):
            return lambda: self.replace_by_link(folder, target), lambda: (folder.unlink(), target.rename(folder))

        def mode(folder, value):
            return lambda: folder.chmod(value), lambda: folder.chmod(0o700)

        return {
            "link": link(rolling, self.outside / "rolling"),
            "link into the sandbox": link(rolling, self.sandbox / "rolling"),
            "link at the account": link(rolling / self.key, self.outside / "account"),
            "writable": mode(rolling, 0o770),
            "writable and sticky": mode(rolling, 0o1770),
            "account open to others": mode(rolling / self.key, 0o750),
        }

    def test_the_launch_and_recover_hold_refuse_an_unsafe_ledger_folder(self):
        ledger = t2c_accounting.DurableRollingLedger(self.state / "rolling" / self.key)
        ledger.reserve("orphan", 1_000)
        ready = self.preflight()
        self.assertEqual(ready.readiness, ReadinessState.READY, ready.route_policy)
        for name, (spoil, restore) in self.ledger_faults().items():
            with self.subTest(fault=name):
                spoil()
                before = [self.contents(root) for root in (self.outside, self.sandbox, self.state / "rolling")]
                self.refusal(self.recover)
                refused = self.preflight()
                self.assertEqual(refused.readiness, ReadinessState.NEEDS_VERIFY)
                self.assertIn("Claude state unavailable", refused.route_policy)
                with self.assertRaises(ProviderIntegrityError) as caught:
                    with self.open_slot(ready):
                        self.fail("a slot was opened")
                self.assertEqual(caught.exception.code, "claude_slot_invalid")
                self.assertFalse((self.home / "slot").exists())
                after = [self.contents(root) for root in (self.outside, self.sandbox, self.state / "rolling")]
                self.assertEqual(after, before)
                restore()
        self.assertEqual(self.recover(), 0)

    def test_an_open_ledger_stays_with_the_checked_folder(self):
        rolling = self.state / "rolling"
        ledger = t2c_profiles.open_rolling_ledger(rolling, self.key, sandbox_root=self.sandbox)
        ledger.record_tokens(1_000)
        rolling.rename(self.home / "moved")
        rolling.symlink_to(self.outside)
        self.assertEqual(ledger.record_tokens(500), (1_500, 1_500))
        self.assertEqual(self.contents(self.outside), {})
        rolling.unlink()
        (self.home / "moved").rename(rolling)
        (rolling / self.key).chmod(0o755)
        with self.assertRaises(T2cRefusal) as caught:
            ledger.record_tokens(1)
        self.assertEqual(caught.exception.code, "untrusted_ledger_dir")

    def test_ledger_handles_are_closed_and_origins_keep_the_account_key(self):
        before = sorted(os.listdir("/proc/self/fd"))
        rolling, other = self.state / "rolling", "d" * 64
        self.assertIsNone(t2c_profiles.open_rolling_ledger(rolling, other, sandbox_root=self.sandbox, existing_only=True))
        self.assertFalse((rolling / other).exists())
        t2c_profiles.open_rolling_ledger(rolling, self.key, sandbox_root=self.sandbox).record_tokens(1_000)
        t2c_profiles._carry_over_hold_and_rolling(
            hold_store=self.manager._make_hold_store(), rolling_root=rolling, sandbox_root=self.sandbox,
            source_key=self.key, dest_key=other,
        )
        origins = json.loads((rolling / other / "rolling-origins.json").read_text(encoding="ascii"))
        self.assertEqual(set(origins), {self.key})
        self.assertEqual(sorted(os.listdir("/proc/self/fd")), before)

    # The folder of one account.

    def test_an_account_folder_open_to_others_is_refused_unread(self):
        account = self.state / "profiles" / "work"
        for mode in (0o755, 0o750, 0o710, 0o770, 0o1770):
            with self.subTest(mode=oct(mode)):
                account.chmod(mode)
                before = self.contents(account)
                with patch.object(t2c_profiles, "_read_bounded_file", wraps=t2c_profiles._read_bounded_file) as read:
                    code, text = self.status()
                    refused = self.preflight()
                    self.assertIn("mode", str(self.refusal(self.connect)))
                    self.assertIn("mode", str(self.refusal(self.attest)))
                self.assertNotIn("profile.json", [call.args[0].name for call in read.call_args_list])
                self.assertEqual(code, 1)
                self.assertNotIn("ready", text)
                self.assertIn(f"mode {mode:04o}", text)
                self.assertIn(f"chmod 700 {account}", text)
                self.assertEqual(refused.readiness, ReadinessState.NEEDS_VERIFY)
                self.assertIn(f"chmod 700 {account}", refused.route_policy)
                self.assertNotIn("disconnect", refused.route_policy + text)
                self.assertEqual(self.probes, [])
                self.assertEqual(self.contents(account), before)
                self.assertEqual(stat.S_IMODE(account.lstat().st_mode), mode)
        account.chmod(0o700)
        self.assertEqual(self.status()[0], 0)
        account.chmod(0o755)
        self.assertEqual(self.disconnect(), 0)
        self.assertFalse(account.exists())

    def test_a_folder_inside_the_account_that_is_open_to_others_gets_the_same_advice(self):
        for folder, mode in ((self.record.config_dir, 0o700), (self.record.install_root, 0o500)):
            with self.subTest(folder=folder.name[:3]):
                folder.chmod(0o755)
                refused = self.preflight()
                self.assertEqual(refused.readiness, ReadinessState.NEEDS_VERIFY)
                self.assertIn(f"chmod 700 {folder}", refused.route_policy)
                self.assertNotIn("disconnect", refused.route_policy)
                folder.chmod(mode)
        self.assertEqual(self.preflight().readiness, ReadinessState.READY)

    def assert_refused_as_foreign(self, folder):
        code, text = self.status()
        refused = self.preflight()
        self.assertEqual(code, 1)
        self.assertEqual(refused.readiness, ReadinessState.NEEDS_VERIFY)
        for shown in (text, refused.route_policy, str(self.refusal(self.attest))):
            self.assertIn(f"'{folder}' belongs to another user (uid {self.uid + 1})", shown)
            self.assertNotIn("chmod", shown)
            self.assertNotIn("disconnect", shown)
        self.assertEqual(self.probes, [])

    def test_a_folder_of_another_user_is_refused_without_a_command(self):
        real = os.fstat
        for folder in (self.state / "profiles" / "work", self.record.config_dir):
            for mode in (0o700, 0o755):
                with self.subTest(folder=folder.name[:4], mode=oct(mode)):
                    folder.chmod(mode)
                    inode = folder.lstat().st_ino

                    def fstat(fd, inode=inode):
                        info = real(fd)
                        return SimpleNamespace(st_mode=info.st_mode, st_uid=self.uid + 1) if info.st_ino == inode else info

                    with patch.object(t2c_profiles.os, "fstat", side_effect=fstat):
                        self.assert_refused_as_foreign(folder)
                    self.assertEqual(stat.S_IMODE(folder.lstat().st_mode), mode)
                    folder.chmod(0o700)

    def test_a_closed_folder_of_another_user_is_refused_without_a_command(self):
        account, real_open, real_lstat = self.state / "profiles" / "work", os.open, os.lstat

        def opened(path, *args, **kwargs):
            if Path(path).name == account.name:
                raise PermissionError(13, "Permission denied")
            return real_open(path, *args, **kwargs)

        def lstat(path, **kwargs):
            info = real_lstat(path, **kwargs)
            foreign = Path(path).name == account.name
            return SimpleNamespace(st_mode=info.st_mode, st_uid=self.uid + 1) if foreign else info

        with (
            patch.object(t2c_profiles.os, "open", side_effect=opened),
            patch.object(t2c_profiles.os, "lstat", side_effect=lstat),
        ):
            self.assert_refused_as_foreign(account)

    def test_the_launch_still_advises_to_disconnect_a_damaged_account(self):
        (self.state / "profiles" / "work" / "profile.json").write_text("{", encoding="ascii")
        self.assertIn("run `oc-sandbox claude disconnect work` before reconnecting.", self.preflight().route_policy)

    def test_the_program_and_sign_in_folders_are_not_reached_through_a_link(self):
        self.record.install_root.chmod(0o700)  # a read-only folder cannot be moved
        for folder in (self.record.install_root, self.record.config_dir):
            with self.subTest(folder=folder.name[:3]):
                self.replace_by_link(folder, self.outside / folder.name)
                code, text = self.status()
                self.assertEqual(code, 1)
                self.assertNotIn("ready", text)
                self.assertEqual(self.preflight().readiness, ReadinessState.NEEDS_VERIFY)
                self.assertEqual(self.probes, [])
                folder.unlink()
                (self.outside / folder.name).rename(folder)
        self.record.install_root.chmod(0o500)
        self.assertEqual(self.preflight().readiness, ReadinessState.READY)

    def test_connect_does_not_read_through_a_link_at_the_account(self):
        account = self.state / "profiles" / "work"
        self.replace_by_link(account, self.outside / "account")
        before = self.contents(self.outside)
        with patch.object(t2c_profiles, "_parse_profile_record", wraps=t2c_profiles._parse_profile_record) as parse:
            self.refusal(self.connect)
        parse.assert_not_called()
        self.assertEqual(self.contents(self.outside), before)

    def test_the_paths_are_checked_right_before_and_after_the_sign_in_program(self):
        events = []

        def check(*paths, sandbox_root):
            events.append(tuple(path.name[:4] for path in paths))
            self.assertEqual(sandbox_root, self.sandbox)

        def sign_in(bin_dir, cfg_dir):
            events.append("sign-in")
            return self.sign_in(bin_dir, cfg_dir)

        with patch.object(t2c_profiles, "check_state_paths", side_effect=check):
            self.connect(auth_runner=sign_in)
        self.assertEqual(events, [("bin-", "cfg-"), "sign-in", ("bin-", "cfg-")])

    def test_the_launch_checks_the_paths_before_it_probes_the_program(self):
        broker_type = t2c_session_adapter.ClaudeT2cBroker
        account = self.state / "profiles" / "work"
        broker = SimpleNamespace(
            _sandbox_root=self.sandbox, _profile_dir=account, _version_probe_fn=self.fail,
            _snapshot=SimpleNamespace(
                install_root=self.record.install_root, config_dir=self.record.config_dir, binary_pin=None,
            ),
        )
        broker._check_state_paths = functools.partial(broker_type._check_state_paths, broker)
        broker._check_state_paths(self.state / "locks", *self.record.install_root.parents[:2])
        self.state.chmod(0o1770 if self.uid else 0o770)
        for call in (
            functools.partial(broker_type._verify_installation_for_spawn, broker, "0"),
            functools.partial(broker._check_state_paths, self.state / "locks"),
        ):
            with self.assertRaises(T2cRefusal) as caught:
                call()
            self.assertEqual(caught.exception.code, "untrusted_state_dir")

    def test_the_launch_refuses_a_folder_outside_the_account_folder(self):
        broker_type = t2c_session_adapter.ClaudeT2cBroker
        inside = {"install_root": self.record.install_root, "config_dir": self.record.config_dir, "binary_pin": None}
        elsewhere = self.make(self.state / "profiles" / "other" / "cfg-0123456789abcdef")
        for name, folder in (
            ("install_root", self.outside), ("config_dir", self.outside), ("config_dir", elsewhere),
            ("config_dir", self.record.config_dir / "below"), ("install_root", self.record.config_dir.parent),
        ):
            broker = SimpleNamespace(
                _sandbox_root=self.sandbox, _profile_dir=self.state / "profiles" / "work", _version_probe_fn=self.fail,
                _snapshot=SimpleNamespace(**{**inside, name: folder}),
            )
            broker._check_state_paths = functools.partial(broker_type._check_state_paths, broker)
            with self.subTest(name=name, folder=folder.name), self.assertRaises(T2cRefusal) as caught:
                broker_type._verify_installation_for_spawn(broker, "0")
            self.assertEqual(caught.exception.code, "untrusted_state_dir")

    # The hold folder.

    def test_recover_hold_does_not_look_into_a_linked_hold_folder(self):
        slot = self.manager._make_hold_store().acquire_live_slot(self.key)
        self.addCleanup(slot.release_without_unlink)
        self.assertEqual(self.refusal(self.recover).code, "live_slot_active")
        self.replace_by_link(self.state / "holds", self.outside / "holds")
        self.assertEqual(self.refusal(self.recover).code, "symlink_in_path")

    def test_an_unusable_hold_folder_is_reported_by_status_and_launch(self):
        holds = self.state / "holds"
        holds.rename(self.outside / "holds")
        for name, spoil in (
            ("file", lambda: holds.write_text("x", encoding="ascii")),
            ("broken link", lambda: holds.symlink_to(self.outside / "missing")),
        ):
            with self.subTest(fault=name):
                spoil()
                self.assertIn(str(holds), str(self.refusal(self.status)))
                refused = self.preflight()
                self.assertEqual(refused.readiness, ReadinessState.NEEDS_VERIFY)
                self.assertIn("Claude state unavailable (", refused.route_policy)
                self.assertIn(str(holds), refused.route_policy)
                self.assertFalse((self.outside / "missing").exists())
                holds.unlink()

    def test_the_launch_creates_no_hold_folder_in_an_unsafe_state(self):
        holds = self.state / "holds"
        holds.rename(self.outside / "holds")
        self.state.chmod(0o1770)
        with self.assertRaises(OrdinaryHoldError) as caught:
            self.adapter()._make_hold_store()
        self.assertIn(f"chmod go-w {self.state}", str(caught.exception))
        self.assertFalse(holds.exists())

    def test_recover_hold_and_disconnect_work_before_a_hold_folder_exists(self):
        holds = self.state / "holds"
        for call in (self.recover, self.disconnect):
            holds.rename(self.outside / call.__name__)
            with self.subTest(command=call.__name__):
                self.assertIs(self.manager._live_slot_active(), False)
                self.assertIs(self.manager._live_slot_active(self.key), False)
                self.assertEqual(call(), 0)
            holds.mkdir(mode=0o700, exist_ok=True)
        self.assertEqual(os.listdir(self.state / "profiles"), [".registration.lock"])

    # The folder of all accounts.

    def test_a_writable_state_folder_without_accounts_is_refused_by_every_command(self):
        (self.state / "profiles").rename(self.outside / "profiles")
        before = self.contents(self.state)
        for mode in (0o770, 0o1770):
            self.state.chmod(mode)
            for call in (self.status, self.recover, self.disconnect, self.connect, self.attest):
                with self.subTest(mode=oct(mode), command=call.__name__):
                    self.assertIn(f"chmod go-w {self.state}", str(self.refusal(call)))
            refused = self.preflight()
            self.assertEqual(refused.readiness, ReadinessState.NEEDS_VERIFY)
            self.assertIn(f"chmod go-w {self.state}", refused.route_policy)
            self.assertEqual(stat.S_IMODE(self.state.lstat().st_mode), mode)
        self.assertEqual(self.contents(self.state), before)

    def test_a_file_in_place_of_the_account_list_is_reported(self):
        profiles = self.state / "profiles"
        profiles.rename(self.outside / "profiles")
        profiles.write_text("x", encoding="ascii")
        for call in (self.status, self.recover, self.disconnect):
            self.assertIn(str(profiles), str(self.refusal(call)))
        self.assertIn(str(profiles), self.preflight().route_policy)

    def exchanged(self, name):
        """Exchange `profiles` for a link after its check, right before the function `name` works with it."""
        real, profiles = getattr(t2c_profiles, name), self.state / "profiles"
        self.make(self.outside / "decoy" / "planted")

        def exchange(*args, **kwargs):
            if not profiles.is_symlink():
                profiles.rename(self.state / "moved")
                profiles.symlink_to(self.outside / "decoy")
            return real(*args, **kwargs)
        return patch.object(t2c_profiles, name, side_effect=exchange)

    def test_a_missing_accounts_folder_lists_no_account_and_is_not_created(self):
        profiles = self.state / "profiles"
        self.assertEqual([r.label for r in t2c_profiles._scan_profile_records(profiles, uid=os.getuid())], ["work"])
        profiles.rename(self.outside / "profiles")
        self.assertEqual(t2c_profiles._scan_profile_records(profiles, uid=os.getuid()), [])
        self.assertEqual(self.manager.load_records(), [])
        self.assertFalse(profiles.exists())

    def test_accounts_are_listed_from_the_checked_folder(self):
        with self.exchanged("_scan_profile_records"):
            records = self.manager.load_records()
        self.assertEqual([record.label for record in records], ["work"])
        self.assertEqual(records[0].config_dir, self.record.config_dir)
        self.assertEqual(records[0].install_root, self.record.install_root)

    def test_commands_lock_and_change_only_the_checked_folder(self):
        for call in (self.recover, self.disconnect):
            with self.subTest(command=call.__name__), self.exchanged("_registration_lock"):
                self.assertEqual(call(), 0)
            self.assertEqual(sorted(self.contents(self.outside / "decoy")), ["planted"])
            (self.state / "profiles").unlink()
            (self.state / "moved").rename(self.state / "profiles")
        self.assertEqual(os.listdir(self.state / "profiles"), [".registration.lock"])

    # Folders of earlier versions.

    def test_folders_made_by_earlier_versions_keep_working(self):
        account = self.state / "profiles" / "work"
        self.make(self.state / "rolling" / self.key)
        for folder, mode in (
            *((folder, 0o755) for folder in (self.home / ".local", self.state.parent.parent, self.state.parent)),
            *((folder, 0o700) for folder in (self.state, account.parent, account, self.record.config_dir)),
            *((self.state / name, 0o700) for name in ("holds", "locks")),
            # The launch once created `rolling` with the usual umask when it was missing.
            (self.state / "rolling", 0o755), (self.state / "rolling" / self.key, 0o700),
            (self.record.install_root, 0o500),
        ):
            folder.chmod(mode)
        self.assertEqual(self.status()[0], 0)
        ready = self.preflight()
        self.assertEqual(ready.readiness, ReadinessState.READY, ready.route_policy)
        with self.open_slot(ready):
            pass
        self.assertEqual(self.recover(), 0)
        self.assertEqual(self.attest().label, "work")
        for mask in (0o002, 0o022, 0o077):
            with self.subTest(umask=oct(mask)):
                self.addCleanup(os.umask, os.umask(mask))
                self.assertEqual(self.connect().state, "ready")
                self.assertEqual(self.preflight().readiness, ReadinessState.READY)
        self.assertEqual(self.disconnect(), 0)
        self.assertEqual(self.status(), (0, "No Claude profiles registered.\n"))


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

            # Reconnect 'ops' in-place without canonical UUID MUST be refused (R7 canonical -> shared downgrade guard)!
            with self.assertRaises(t2c_profiles.ClaudeProfileError) as e_down:
                mgr.connect("ops", install_root=inst, auth_runner=_auth_shared, stream=io.StringIO())
            self.assertEqual(e_down.exception.code, "different_account_reconnect_refused")
            # After explicit disconnect, enrolling 'ops' as shared_unverified preserves BOTH hold AND 5h/7d usage!
            self.assertEqual(mgr.disconnect("ops", stream=io.StringIO()), 0)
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

    def test_connect_requires_registration_and_profile_locks(self):
        self._assert_maintenance_requires_locks("connect")

    def test_recover_hold_requires_registration_and_profile_locks(self):
        self._assert_maintenance_requires_locks("recover-hold")

    def test_disconnect_requires_registration_and_profile_locks(self):
        self._assert_maintenance_requires_locks("disconnect")

    def test_lock_refusals_leave_the_profile_ready_with_the_same_account_key(self):
        self._assert_maintenance_requires_locks("connect", "recover-hold", "disconnect", check_profile=True)

    def _assert_maintenance_requires_locks(self, *commands, check_profile=False):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            sandbox = base / "sandbox"
            sandbox.mkdir(mode=0o700)
            manager = t2c_profiles.ClaudeProfileManager(
                home_dir=base, sandbox_root=sandbox, state_root=base / "state",
                allow_closed_live_route_for_testing=True,
            )
            install = _make_fake_install(base)
            label = "work"

            def auth(_bin, _cfg):
                return t2c_profiles.AuthStatusResult(claude_version="2.1.257", entrypoint_relpath="claude")

            def connect():
                return manager.connect(label, install_root=install, auth_runner=auth, stream=io.StringIO())

            with patch.object(t2c_profiles, "_default_billing_tty_prompt_fn", return_value="y"):
                original = connect()
                operations = {
                    "connect": connect,
                    "recover-hold": lambda: manager.recover_hold(label, stream=io.StringIO()),
                    "disconnect": lambda: manager.disconnect(label, stream=io.StringIO()),
                }
                for command in commands:
                    operation = operations[command]
                    with (
                        patch.object(t2c_profiles, "_registration_lock", side_effect=t2c_profiles.ClaudeProfileError(
                            "untrusted_lock", "registration fixture",
                        )),
                        self.assertRaisesRegex(t2c_profiles.ClaudeProfileError, "registration fixture"),
                    ):
                        operation()
                    with (
                        manager._hold_profile_lock(label, action="fixture", uid=os.getuid()),
                        self.assertRaisesRegex(t2c_profiles.ClaudeProfileError, "session or refresh is active"),
                    ):
                        operation()
            if check_profile:
                current, = manager.load_records()
                self.assertEqual((current.state, current.account_hold_key), ("ready", original.account_hold_key))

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
                with (
                    patch.object(OrdinaryHoldStore, "prepare_recovery", autospec=True,
                                 side_effect=OrdinaryHoldStore.prepare_recovery) as prepare_while_live,
                    self.assertRaises(t2c_profiles.ClaudeProfileError) as e_live,
                ):
                    mgr.recover_hold("alpha", confirm_fn=lambda _p: True, stream=io.StringIO())
                self.assertEqual(prepare_while_live.call_count, 0)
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
                self.assertIn("Claude is not available yet: required protections are still missing.", err.getvalue())
                self.assertEqual(cli_entry.run(["local", "disconnect", "missing"], stdout=out, stderr=err, manager_factory=lambda: mgr), 1)
                self.assertEqual(cli_entry.run(["local", "recover-hold", "missing"], stdout=out, stderr=err, manager_factory=lambda: mgr), 1)
            with patch.object(cli_entry, "load_cli", side_effect=ValueError("bad")):
                err2 = io.StringIO()
                self.assertEqual(cli_entry.run(["local", "status"], stderr=err2), 1)

            # The real ./oc-sandbox in a scratch checkout: its account helpers are stubs that print their arguments,
            # because a scratch HOME does not move the account state (stub podman records every call).
            launcher = launcher_checkout(base)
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
            # 1. The commands reach the isolated entry with exactly their arguments and make 0 podman calls. What the
            #    entry answers while the live route is closed is checked in process above.
            for claude_args in (
                ("status",),
                ("connect", "work", "--install-root", str(base)),
                ("disconnect", "work"),
                ("recover-hold", "work"),
            ):
                r_ok = subprocess.run(
                    [str(launcher), "claude", *claude_args], env=env_cli, capture_output=True, text=True, timeout=10.0,
                )
                self.assertEqual(r_ok.returncode, 0, r_ok.stderr)
                self.assertEqual(json.loads(r_ok.stdout), ["oc_claude/cli_entry.py", "local", *claude_args])
                self.assertFalse(podman_log.exists())

            # 2. Invalid label & misplaced --install-root are rejected by the bash dispatcher, before the entry starts
            for claude_args in (("disconnect", "Bad_Label"), ("status", "--install-root", str(base))):
                r_bad = subprocess.run(
                    [str(launcher), "claude", *claude_args], env=env_cli, capture_output=True, text=True, timeout=10.0,
                )
                self.assertEqual(r_bad.returncode, 2)
                self.assertEqual(r_bad.stdout, "")

            # 4. `oc-sandbox --provider claude` & `--provider claude/work` (local & --remote) fail closed on LIVE_ROUTE_OPEN
            #    offline before any DNS, SSH, key store, or Podman call!
            unavail = "Claude is not available yet: required protections are still missing."
            for extra_args in ((), ("--remote",)):
                for prov in ("claude", "claude/work"):
                    r_p = subprocess.run(
                        [str(launcher), *extra_args, "--provider", prov],
                        env=env_cli, capture_output=True, text=True, timeout=10.0,
                    )
                    self.assertNotEqual(r_p.returncode, 0)
                    self.assertEqual(r_p.stdout, "")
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
            with account_home(home), patch.dict(os.environ, {"HOME": str(base)}):
                self.assertEqual(t2c_profiles._default_home(), home.resolve())
                default_mgr = t2c_profiles.ClaudeProfileManager()
            self.assertEqual(default_mgr.state_root, home.resolve() / ".local" / "state" / "oc-sandbox" / "claude")
            self.assertEqual(default_mgr.sandbox_root, home.resolve() / "opencode-sandbox")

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
            with self.assertRaisesRegex(t2c_profiles.ClaudeProfileError, "as a folder"):
                t2c_profiles._ensure_private_dir(f_not_dir, sandbox_root=sbox, uid=uid)
            d_other = base / "other_owner_dir"
            d_other.mkdir(mode=0o700)
            with patch.object(t2c_profiles.os, "fstat", return_value=SimpleNamespace(st_mode=stat.S_IFDIR | 0o700, st_uid=uid + 1)):
                with self.assertRaisesRegex(t2c_profiles.ClaudeProfileError, "owned by uid"):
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
                with self.assertRaisesRegex(t2c_profiles.ClaudeProfileError, r"Check \.registration\.lock"):
                    with t2c_profiles._registration_lock(p_tmp, uid=uid, command="connect", out=io.StringIO()):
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
            t2c_profiles._carry_over_hold_and_rolling(hold_store=hs, rolling_root=mgr.rolling_root, sandbox_root=sbox, source_key=k1, dest_key=k1)
            t2c_profiles._carry_over_hold_and_rolling(hold_store=hs, rolling_root=mgr.rolling_root, sandbox_root=sbox, source_key=k1, dest_key=k2)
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
            t2c_profiles._carry_over_hold_and_rolling(hold_store=hs, rolling_root=mgr.rolling_root, sandbox_root=sbox, source_key=k1, dest_key=k2)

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
            closed_runner = cli_entry._build_default_connect_runner(
                label="w",
                manager=SimpleNamespace(state_root=base, sandbox_root=base / "sb"),
                allow_closed_live_route_for_testing=False,
            )
            with self.assertRaisesRegex(t2c_profiles.ClaudeProfileError, "Claude is not available yet"):
                closed_runner(base, base)
            ok_mgr = SimpleNamespace(connect=lambda *a, **kw: None, state_root=base, sandbox_root=base / "sb")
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
                self.assertEqual(
                    cli_entry.run(
                        ["local", "connect", "w", "--install-root", "/tmp"],
                        manager_factory=lambda: ok_mgr,
                        allow_closed_live_route_for_testing=True,
                    ),
                    0,
                )
                kb_mgr = SimpleNamespace(
                    connect=lambda *a, **kw: (_ for _ in ()).throw(KeyboardInterrupt()),
                    state_root=base,
                    sandbox_root=base / "sb",
                )
                kb_err = io.StringIO()
                self.assertEqual(
                    cli_entry.run(
                        ["local", "connect", "w", "--install-root", "/tmp"],
                        stderr=kb_err,
                        manager_factory=lambda: kb_mgr,
                        auth_runner=lambda b, c: None,
                        allow_closed_live_route_for_testing=True,
                    ),
                    130,
                )
                self.assertIn("cancelled", kb_err.getvalue())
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
                [str(launcher_checkout(base)), "claude", "connect", "work", "--install-root", str(safe_sib / ".." / "opencode-sandbox")],
                env={"HOME": str(home), "PATH": "/usr/bin:/bin", "LC_ALL": "C"},
                capture_output=True, text=True, timeout=10.0,
            )
            self.assertEqual(r_dot.returncode, 2)
            self.assertEqual(r_dot.stdout, "")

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
                    mgr_c3.connect("first", install_root=inst, auth_runner=_auth(u1), stream=io.StringIO())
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

        expected_msg = "Claude is not available yet: required protections are still missing."
        self.assertIs(live_route.LIVE_ROUTE_OPEN, False)
        self.assertEqual(live_route.CLAUDE_UNAVAILABLE_MESSAGE, expected_msg)
        self.assertNotIn("claude connect", expected_msg.lower())
        self.assertFalse(
            any("registry.py" in item and "mounted_homes" in item for item in live_route.REQUIRED_CLOSED_GAPS_BEFORE_OPEN)
        )
        self.assertFalse(
            any("t2c_launch.py" in item and "t2c_protocol.py" in item for item in live_route.REQUIRED_CLOSED_GAPS_BEFORE_OPEN)
        )
        self.assertEqual(len(live_route.REQUIRED_CLOSED_GAPS_BEFORE_OPEN), 1)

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
        with tempfile.TemporaryDirectory(prefix="oc-t2c-reg-") as scratch, account_home(scratch):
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

            # Also via cli_entry.run while live route is closed; the launcher only hands the arguments over to it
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
                [str(launcher_checkout(base)), "claude", "connect", "work", "--install-root", str(inst)],
                env={"HOME": str(home), "PATH": "/usr/bin:/bin", "LC_ALL": "C"},
                capture_output=True, text=True, timeout=10.0,
            )
            self.assertEqual(r_sh.returncode, 0, r_sh.stderr)
            self.assertEqual(
                json.loads(r_sh.stdout),
                ["oc_claude/cli_entry.py", "local", "connect", "work", "--install-root", str(inst)],
            )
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
            launcher = launcher_checkout(base)

            for kind in ("valid", "corrupt", "broken_symlink", "fifo"):
                self._populate_leftover_stage0(leftover, kind)
                with (
                    patch.object(os, "open", side_effect=_spy_os_open),
                    patch.object(builtins, "open", side_effect=_spy_open),
                ):
                    self._assert_in_process_paths_ignore_stage0(
                        home=home, cfg=cfg, sbox=sbox, state=state, inst=inst, unavail=unavail,
                    )
                for cli_args in (("--provider", "claude/work"), ("--remote", "--provider", "claude/work")):
                    res = subprocess.run(
                        [str(launcher), *cli_args], env=env_cli, capture_output=True, text=True, timeout=10.0,
                    )
                    self.assertNotEqual(res.returncode, 0, (kind, cli_args))
                    self.assertIn(unavail, res.stderr, (kind, cli_args))
                    self.assertEqual(res.stdout, "", (kind, cli_args))
                # The launcher hands these over without looking at the file; the entry itself is checked in process above.
                for cli_args in (("connect", "work", "--install-root", str(inst)), ("status",)):
                    res = subprocess.run(
                        [str(launcher), "claude", *cli_args], env=env_cli, capture_output=True, text=True, timeout=10.0,
                    )
                    self.assertEqual(res.returncode, 0, (kind, res.stderr))
                    self.assertEqual(json.loads(res.stdout), ["oc_claude/cli_entry.py", "local", *cli_args])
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

            # 1. The launcher checks the attest-billing arguments and hands only good ones to the isolated entry
            stub_bin = base / "stub-bin"
            stub_bin.mkdir(mode=0o700)
            podman_log = base / "podman.log"
            (stub_bin / "podman").write_text(f"#!/bin/sh\necho \"$@\" >> {podman_log}\nexit 99\n", encoding="ascii")
            (stub_bin / "podman").chmod(0o700)
            env_cli = {"HOME": str(home), "PATH": f"{stub_bin}:/usr/bin:/bin", "LC_ALL": "C"}
            launcher = launcher_checkout(base)
            for cli_args in (
                ("claude", "attest-billing", "work"),
                ("claude", "attest-billing", "work", "--ttl-days", "15"),
            ):
                r_cl = subprocess.run([str(launcher), *cli_args], env=env_cli, capture_output=True, text=True, timeout=10.0)
                self.assertEqual(r_cl.returncode, 0, r_cl.stderr)
                self.assertEqual(json.loads(r_cl.stdout), ["oc_claude/cli_entry.py", "local", *cli_args[1:]])
            for bad_args in (
                ("claude", "attest-billing", "Bad_Label"),
                ("claude", "attest-billing", "work", "--ttl-days", "0"),
                ("claude", "attest-billing", "work", "--ttl-days", "31"),
                ("claude", "attest-billing", "work", "--ttl-days", "abc"),
            ):
                r_bad = subprocess.run([str(launcher), *bad_args], env=env_cli, capture_output=True, text=True, timeout=10.0)
                self.assertEqual(r_bad.returncode, 2)
                self.assertEqual(r_bad.stdout, "")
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
                    elif (
                        ftype == "control_response"
                        and isinstance(frame.get("response"), dict)
                        and frame["response"].get("request_id") == "init1"
                    ):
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

            install_root, pin = _make_fake_claude_install(pdir)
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
            self.assertIn(b"Claude billing attestation expired", raw_exp)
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
            self.assertFalse(hold_store.inspect_account(ak).held)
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

    def test_signin_version_guard_refuses_malformed_probe_output(self) -> None:
        """Second line: probe_pinned_claude_version refuses this earlier."""
        from oc_claude import t2c_connect

        bin_dir = Path(self.enterContext(tempfile.TemporaryDirectory()))
        digest = t2c_pin.compute_tree_digest(bin_dir)

        def probe(_bin_dir, _pin, **_kwargs):
            return "malformed-version", digest

        with self.assertRaises(t2c_profiles.ClaudeProfileError) as refused:
            t2c_connect.verify_signin_claude_version(
                bin_dir, tree_sha256=digest, entrypoint_relpath="claude", probe_version_fn=probe,
            )
        self.assertEqual(refused.exception.code, "invalid_claude_version")
        self.assertEqual(str(refused.exception), "Probed Claude version did not match expected format.")
        self.assertEqual(list(bin_dir.iterdir()), [])

    def test_signin_r2_sanitizer_url_tty_custody_auth_status_and_invalid_grant(self) -> None:
        """Unit tests for t2c_connect sanitizer (BiDi/CR/OSC/CSI), Decision 1 URL rules, TTY secret input, lstat-only custody, auth status, version floor, and helpers."""
        import builtins
        import errno
        import pty
        import signal
        import stat
        import termios
        from oc_claude import t2c_connect, t2c_launch, t2c_namespace, t2c_pin

        # 0. Static audit: ZERO Variant B HTTP callback symbols & ZERO shutil.rmtree in t2c_connect.py
        connect_src = (REPO_ROOT / "oc_claude" / "t2c_connect.py").read_text(encoding="utf-8")
        for forbidden in ("HTTPServer", "ThreadingHTTPServer", "BaseHTTPRequestHandler", "redirect_uri", "127.0.0.1", "shutil.rmtree"):
            self.assertNotIn(forbidden, connect_src)

        # 1. invalid_grant helper & bounded rolling tail buffer
        self.assertTrue(t2c_connect.is_invalid_grant_output("Error: INVALID_GRANT token revoked"))
        self.assertFalse(t2c_connect.is_invalid_grant_output("transient_network_error"))
        t2c_connect.raise_if_invalid_grant("work", "ok")
        with self.assertRaises(t2c_profiles.ClaudeProfileError) as e_ig:
            t2c_connect.raise_if_invalid_grant("work", "oauth invalid_grant")
        self.assertEqual(e_ig.exception.code, "invalid_grant_reauth_required")
        self.assertIn("oc-sandbox claude connect work", str(e_ig.exception))
        tail_buf = bytearray()
        t2c_connect._append_bounded_tail(tail_buf, b"", cap=8)
        self.assertEqual(tail_buf, b"")
        t2c_connect._append_bounded_tail(tail_buf, b"abcd", cap=8)
        t2c_connect._append_bounded_tail(tail_buf, b"efghij", cap=8)
        self.assertEqual(bytes(tail_buf), b"cdefghij")
        t2c_connect._append_bounded_tail(tail_buf, b"0123456789", cap=8)
        self.assertEqual(bytes(tail_buf), b"23456789")

        # 2. Stateful streaming terminal sanitizer: split OSC 52/8, DCS, APC, CSI, C0/C1, SGR, BiDi, bare CR, UTF-8
        san = t2c_connect.TerminalOutputSanitizer()
        self.assertEqual(san.feed(b""), b"")
        p1 = san.feed(b"hello \x1b]52;c;SGVs")
        p2 = san.feed(b"bG8=\x07 world \x1b]8;;https://evil.example\x1b\\ok\x1b[32mG\x1b[0m")
        p3 = san.feed(b"\x1b[6n\x1b[c\x1bPfoo\x1bXbar\x1b\\a\x1b_baz\x1b\\b\x1b7\x00\x07\x7f\xc2\x85\t\r\n")
        p4 = san.feed(b"\x1b]" + (b"x" * 4096) + b"Z")
        p5 = san.feed(b"\x1b[" + (b"1" * 70) + b"m!\x1b]abc\x1bQdef\x07!\xc3")
        p6 = san.feed(b"\xa9\x1b[3")
        p7 = san.flush()
        self.assertEqual(p1 + p2 + p3 + p4 + p5 + p6 + p7, "hello  world ok\x1b[32mG\x1b[0mab\t\nZ!!é".encode("utf-8"))
        # BiDi override/isolate controls and bare CR spoof attempts are stripped completely
        bidi_raw = "A\u202eB\u2066C\u200eD\u061cE\rhttps://evil.example\r\nOK".encode("utf-8")
        self.assertEqual(t2c_connect.sanitize_terminal_output(bidi_raw), b"ABCDEhttps://evil.example\nOK")
        san2 = t2c_connect.TerminalOutputSanitizer()
        self.assertEqual(san2.feed(b"\xe2"), b"")
        self.assertEqual(san2.flush(), "\ufffd".encode("utf-8"))

        # 3. Decision 1 URL rules, wrapped line unwrapping, and P3 non-join on "Code:" / "Waiting..."
        good_url = "https://claude.ai/oauth/authorize?code=1&client_id=abc&state=xyz"
        self.assertEqual(t2c_connect.validate_single_auth_url(good_url), good_url)
        self.assertEqual(
            t2c_connect.validate_single_auth_url("https://claude.ai:443/oauth/authorize?foo=bar"),
            "https://claude.ai:443/oauth/authorize?foo=bar",
        )
        wrapped = "Open:\n\x1b[32mhttps://claude.ai/oauth/auth\x1b[0m\norize?a=1&b=\n2\nCode:\nWaiting...\n"
        unwrapped = t2c_connect.unwrap_wrapped_urls(wrapped)
        self.assertEqual(unwrapped, "Open:\nhttps://claude.ai/oauth/authorize?a=1&b=2\nCode:\nWaiting...\n")
        for bad_url in (
            "",
            "https://claude.ai/oauth/authorize?" + "a" * 2048,
            "https://claude.ai/oauth/authorize?é=1",
            "http://claude.ai/oauth/authorize?a=1",
            "https://evil.example/oauth/authorize?a=1",
            "https://claude.ai:8443/oauth/authorize?a=1",
            "https://user@claude.ai/oauth/authorize?a=1",
            "https://user:pw@claude.ai/oauth/authorize?a=1",
            "https://claude.ai/other/path?a=1",
        ):
            with self.assertRaises(t2c_profiles.ClaudeProfileError) as e_u:
                t2c_connect.validate_single_auth_url(bad_url)
            self.assertEqual(e_u.exception.code, "disallowed_auth_url")
        tracker = t2c_connect.AuthUrlTracker()
        self.assertIsNone(tracker.inspect_text("no url here"))
        self.assertEqual(tracker.inspect_text(f"Visit {good_url}"), good_url)
        self.assertEqual(tracker.inspect_text(f"Repeat {good_url}"), good_url)
        with self.assertRaises(t2c_profiles.ClaudeProfileError) as e_multi:
            tracker.inspect_text("https://claude.ai/oauth/authorize?other=2")
        self.assertEqual(e_multi.exception.code, "multiple_auth_urls")

        # 4. require_foreground_tty_fd, zero_bytearray, _trim_secret_bytearray_in_place, _write_all_fd & read_secret_code_from_tty
        sb = bytearray(b"  secret-123  \r\n")
        t2c_connect._trim_secret_bytearray_in_place(sb)
        self.assertEqual(bytes(sb), b"secret-123")
        t2c_connect._trim_secret_bytearray_in_place(sb)
        self.assertEqual(bytes(sb), b"secret-123")
        t2c_connect.zero_bytearray(sb)
        self.assertEqual(bytes(sb), b"\x00" * 10)

        with patch.object(t2c_connect.os, "open", side_effect=OSError(errno.ENXIO, "no tty")):
            with self.assertRaises(t2c_profiles.ClaudeProfileError) as e_nt:
                t2c_connect.require_foreground_tty_fd()
            self.assertEqual(e_nt.exception.code, "no_controlling_tty")
        m_fd, s_fd = pty.openpty()
        try:
            with (
                patch.object(t2c_connect.os, "open", return_value=os.dup(s_fd)),
                patch.object(t2c_connect.os, "tcgetpgrp", return_value=os.getpgrp() + 999),
            ):
                with self.assertRaises(t2c_profiles.ClaudeProfileError) as e_bg:
                    t2c_connect.require_foreground_tty_fd()
                self.assertEqual(e_bg.exception.code, "not_foreground_tty")
            with (
                patch.object(t2c_connect.os, "open", return_value=os.dup(s_fd)),
                patch.object(t2c_connect.os, "tcgetpgrp", return_value=os.getpgrp()),
            ):
                got_fd = t2c_connect.require_foreground_tty_fd()
                os.close(got_fd)

            # _write_all_fd retries InterruptedError
            real_write = os.write
            write_calls = [0]
            def _flaky_write(fd, data):
                write_calls[0] += 1
                if write_calls[0] == 1:
                    raise InterruptedError()
                return real_write(fd, data)
            with patch.object(t2c_connect.os, "write", side_effect=_flaky_write):
                t2c_connect._write_all_fd(s_fd, b"hi")
            self.assertEqual(os.read(m_fd, 16), b"hi")

            # read_secret_code_from_tty on real PTY: TCIFLUSH discards pre-typed input, hides ECHO, restores termios, trims in-place
            import select as _select

            def _drain_master() -> None:
                while _select.select([m_fd], [], [], 0.0)[0]:
                    if not os.read(m_fd, 4096):
                        break

            def _feed_tty(data: bytes, *, expect: bytes) -> tuple[threading.Thread, list[bool]]:
                _drain_master()
                matched = [False]

                def _worker():
                    seen = bytearray()
                    deadline = time.monotonic() + 3.0
                    while time.monotonic() < deadline and expect not in seen:
                        rlist, _, _ = _select.select([m_fd], [], [], 0.02)
                        if rlist:
                            chunk = os.read(m_fd, 4096)
                            if not chunk:
                                break
                            seen.extend(chunk)
                    if expect in seen:
                        matched[0] = True
                        os.write(m_fd, data)

                t = threading.Thread(target=_worker, daemon=True)
                t.start()
                return t, matched

            orig_attr = termios.tcgetattr(s_fd)
            os.write(m_fd, b"stale-pretyped\n")
            t1, m1 = _feed_tty(b"  my-paste-code#state1  \n", expect=b"Code-1: ")
            secret_buf = t2c_connect.read_secret_code_from_tty(
                s_fd,
                b"Code-1: ",
                deadline=t2c_connect._signin_clock() + 5.0,
                consume_egress_refusal=lambda: None,
                is_child_done=lambda: False,
                on_abort=lambda: None,
            )
            t1.join(timeout=2.0)
            self.assertTrue(m1[0])
            self.assertEqual(bytes(secret_buf), b"my-paste-code#state1")
            t2c_connect.zero_bytearray(secret_buf)
            self.assertEqual(termios.tcgetattr(s_fd)[3] & termios.ECHO, orig_attr[3] & termios.ECHO)
            _drain_master()

            # Empty input cancels and calls on_abort
            aborted_flag = [False]
            t2, m2 = _feed_tty(b"   \n", expect=b"Code-2: ")
            with self.assertRaises(t2c_profiles.ClaudeProfileError) as e_empty:
                t2c_connect.read_secret_code_from_tty(
                    s_fd, b"Code-2: ", deadline=t2c_connect._signin_clock() + 5.0,
                    consume_egress_refusal=lambda: None, is_child_done=lambda: False,
                    on_abort=lambda: aborted_flag.__setitem__(0, True),
                )
            t2.join(timeout=2.0)
            self.assertTrue(m2[0])
            self.assertEqual(e_empty.exception.code, "signin_cancelled")
            self.assertTrue(aborted_flag[0])

            # Control char rejected & size cap rejected
            t3, m3 = _feed_tty(b"abc\x01\n", expect=b"Code-3: ")
            with self.assertRaises(t2c_profiles.ClaudeProfileError) as e_ctl:
                t2c_connect.read_secret_code_from_tty(
                    s_fd, b"Code-3: ", deadline=t2c_connect._signin_clock() + 5.0,
                    consume_egress_refusal=lambda: None, is_child_done=lambda: False, on_abort=lambda: None,
                )
            t3.join(timeout=2.0)
            self.assertTrue(m3[0])
            self.assertEqual(e_ctl.exception.code, "invalid_secret_code")
            t4, m4 = _feed_tty(b"abcdef\n", expect=b"Code-4: ")
            with self.assertRaises(t2c_profiles.ClaudeProfileError) as e_len:
                t2c_connect.read_secret_code_from_tty(
                    s_fd, b"Code-4: ", deadline=t2c_connect._signin_clock() + 5.0,
                    consume_egress_refusal=lambda: None, is_child_done=lambda: False, on_abort=lambda: None,
                    max_bytes=4,
                )
            t4.join(timeout=2.0)
            self.assertTrue(m4[0])
            self.assertEqual(e_len.exception.code, "secret_code_too_long")

            # Egress refusal, timeout, child exit, signal abort, and InterruptedError during select/read
            with self.assertRaises(t2c_profiles.ClaudeProfileError) as e_eg:
                t2c_connect.read_secret_code_from_tty(
                    s_fd, b"Code-eg: ", deadline=t2c_connect._signin_clock() + 5.0,
                    consume_egress_refusal=lambda: ("evil.example", "refused"),
                    is_child_done=lambda: False, on_abort=lambda: None,
                )
            self.assertEqual(e_eg.exception.code, "claude_egress_refused")
            with self.assertRaises(t2c_profiles.ClaudeProfileError) as e_to:
                t2c_connect.read_secret_code_from_tty(
                    s_fd, b"Code-to: ", deadline=t2c_connect._signin_clock() - 1.0,
                    consume_egress_refusal=lambda: None, is_child_done=lambda: False, on_abort=lambda: None,
                )
            self.assertEqual(e_to.exception.code, "signin_timeout")
            with self.assertRaises(t2c_profiles.ClaudeProfileError) as e_done:
                t2c_connect.read_secret_code_from_tty(
                    s_fd, b"Code-done: ", deadline=t2c_connect._signin_clock() + 5.0,
                    consume_egress_refusal=lambda: None, is_child_done=lambda: True, on_abort=lambda: None,
                )
            self.assertEqual(e_done.exception.code, "signin_failed")

            # Signal handler abort via SIGINT + select/read InterruptedError paths
            def _send_sigint_on_first_select(timeout=None):
                del timeout
                os.kill(os.getpid(), signal.SIGINT)
                raise InterruptedError()
            with patch.object(t2c_connect.selectors.DefaultSelector, "select", side_effect=_send_sigint_on_first_select):
                with self.assertRaises(t2c_profiles.ClaudeProfileError) as e_sig:
                    t2c_connect.read_secret_code_from_tty(
                        s_fd, b"Code-sig: ", deadline=t2c_connect._signin_clock() + 5.0,
                        consume_egress_refusal=lambda: None, is_child_done=lambda: False, on_abort=lambda: None,
                    )
                self.assertEqual(e_sig.exception.code, "signin_cancelled")

            # Non-abort InterruptedError on os.read retries cleanly and reads remaining bytes
            t5, m5 = _feed_tty(b"okcode\n", expect=b"Code-5: ")
            real_os_read = os.read
            read_intr = [0]
            def _intr_once_read(fd, n):
                if fd == s_fd and read_intr[0] == 0:
                    read_intr[0] = 1
                    raise InterruptedError()
                return real_os_read(fd, n)
            sel_none = [0]
            real_select = t2c_connect.selectors.DefaultSelector.select
            def _none_once_select(self_sel, timeout=None):
                sel_none[0] += 1
                if sel_none[0] == 1:
                    return []
                if sel_none[0] == 2:
                    raise InterruptedError()
                return real_select(self_sel, timeout=timeout)
            with (
                patch.object(t2c_connect.os, "read", side_effect=_intr_once_read),
                patch.object(t2c_connect.selectors.DefaultSelector, "select", _none_once_select),
            ):
                got_code = t2c_connect.read_secret_code_from_tty(
                    s_fd, b"Code-5: ", deadline=t2c_connect._signin_clock() + 5.0,
                    consume_egress_refusal=lambda: None, is_child_done=lambda: False, on_abort=lambda: None,
                )
                self.assertEqual(bytes(got_code), b"okcode")
                t2c_connect.zero_bytearray(got_code)
            t5.join(timeout=2.0)
            self.assertTrue(m5[0])
        finally:
            os.close(m_fd)
            os.close(s_fd)

        # 5. verify_credentials_file_lstat: ZERO open()/os.open() on .credentials.json
        with tempfile.TemporaryDirectory(prefix="oc-t2c-conn-unit-") as td:
            base = Path(td)
            cfg = base / "cfg"
            cfg.mkdir(mode=0o700)
            cred = cfg / ".credentials.json"
            cred.write_text('{"secret":"never-open"}\n', encoding="utf-8")
            cred.chmod(0o600)
            real_open = builtins.open
            real_os_open = os.open
            def _forbid_cred_open(path, *a, **kw):
                if ".credentials.json" in str(path):
                    raise AssertionError("forbidden open on .credentials.json")
                return real_open(path, *a, **kw)
            def _forbid_cred_os_open(path, *a, **kw):
                if ".credentials.json" in str(path):
                    raise AssertionError("forbidden os.open on .credentials.json")
                return real_os_open(path, *a, **kw)
            with (
                patch.object(builtins, "open", side_effect=_forbid_cred_open),
                patch.object(os, "open", side_effect=_forbid_cred_os_open),
            ):
                t2c_connect.verify_credentials_file_lstat(cfg)
            # Bad cases: wide cred, empty cred, hardlink cred, symlink cred, missing cred, wide cfg dir, missing cfg dir
            cred.chmod(0o644)
            with self.assertRaises(t2c_profiles.ClaudeProfileError) as e_cm:
                t2c_connect.verify_credentials_file_lstat(cfg)
            self.assertEqual(e_cm.exception.code, "insecure_credentials_file")
            cred.chmod(0o600)
            cred.write_bytes(b"")
            with self.assertRaises(t2c_profiles.ClaudeProfileError):
                t2c_connect.verify_credentials_file_lstat(cfg)
            cred.write_bytes(b"x")
            hl = cfg / "hardlink"
            os.link(cred, hl)
            with self.assertRaises(t2c_profiles.ClaudeProfileError):
                t2c_connect.verify_credentials_file_lstat(cfg)
            hl.unlink()
            cred.unlink()
            with self.assertRaises(t2c_profiles.ClaudeProfileError) as e_miss:
                t2c_connect.verify_credentials_file_lstat(cfg)
            self.assertEqual(e_miss.exception.code, "missing_credentials_file")
            os.symlink("/etc/passwd", cred)
            with self.assertRaises(t2c_profiles.ClaudeProfileError):
                t2c_connect.verify_credentials_file_lstat(cfg)
            cred.unlink()
            cfg.chmod(0o755)
            with self.assertRaises(t2c_profiles.ClaudeProfileError) as e_cd:
                t2c_connect.verify_credentials_file_lstat(cfg)
            self.assertEqual(e_cd.exception.code, "untrusted_cfg_dir")
            cfg.chmod(0o700)
            with self.assertRaises(t2c_profiles.ClaudeProfileError):
                t2c_connect.verify_credentials_file_lstat(base / "no-such-cfg")

            # 6. parse_auth_status_json (exact 5 fields, zero PII stored/logged)
            good_status = json.dumps({
                "loggedIn": True,
                "storedClaudeAiLogin": True,
                "authMethod": "claude.ai",
                "apiProvider": "firstParty",
                "apiKeySource": "none",
                "email": "private-never-stored@example.com",
                "orgId": "org-ignored",
            }).encode("utf-8")
            parsed = t2c_connect.parse_auth_status_json(good_status, entrypoint_relpath="claude", claude_version="2.1.355")
            self.assertEqual(parsed.claude_version, "2.1.355")
            self.assertIsNone(parsed.canonical_account_id)
            self.assertNotIn("private-never-stored", repr(parsed))
            # apiKeySource=None also accepted
            good_none_key = json.dumps({
                "loggedIn": True, "storedClaudeAiLogin": True,
                "authMethod": "claude.ai", "apiProvider": "firstParty", "apiKeySource": None,
            }).encode("utf-8")
            self.assertEqual(
                t2c_connect.parse_auth_status_json(good_none_key, entrypoint_relpath="claude", claude_version="2.1.355").auth_method,
                "oauth",
            )
            deep_json = ("[" * 20) + "0" + ("]" * 20)
            for bad_raw, exp_code in (
                (b"x" * (64 * 1024 + 1), "invalid_auth_status"),
                (b"\xff\xfe", "invalid_auth_status"),
                (b'{"loggedIn": true, "loggedIn": true}', "invalid_auth_status"),
                (b'{"loggedIn": NaN}', "invalid_auth_status"),
                (b"not-json", "invalid_auth_status"),
                (b"[]", "invalid_auth_status"),
                (f'{{"a":{deep_json}}}'.encode("ascii"), "invalid_auth_status"),
                (b'{"loggedIn": false, "storedClaudeAiLogin": true, "authMethod": "claude.ai", "apiProvider": "firstParty"}', "not_logged_in"),
                (b'{"loggedIn": true, "storedClaudeAiLogin": false, "authMethod": "claude.ai", "apiProvider": "firstParty"}', "invalid_auth_method"),
                (b'{"loggedIn": true, "storedClaudeAiLogin": true, "authMethod": "apiKey", "apiProvider": "firstParty"}', "invalid_auth_method"),
                (b'{"loggedIn": true, "storedClaudeAiLogin": true, "authMethod": "claude.ai", "apiProvider": "bedrock"}', "invalid_auth_provider"),
                (b'{"loggedIn": true, "storedClaudeAiLogin": true, "authMethod": "claude.ai", "apiProvider": "firstParty", "apiKeySource": "env"}', "invalid_auth_method"),
            ):
                with self.assertRaises(t2c_profiles.ClaudeProfileError) as e_as:
                    t2c_connect.parse_auth_status_json(bad_raw, entrypoint_relpath="claude", claude_version="2.1.355")
                self.assertEqual(e_as.exception.code, exp_code)

            # 7. Verify the pinned entrypoint and exact version before sign-in.
            bin_dir = base / "bin"
            bin_dir.mkdir(mode=0o700)
            with self.assertRaises(t2c_profiles.ClaudeProfileError) as e_me:
                t2c_connect.resolve_pinned_entrypoint_relpath(base / "no-bin")
            self.assertEqual(e_me.exception.code, "missing_pinned_entrypoint")
            with self.assertRaises(t2c_profiles.ClaudeProfileError):
                t2c_connect.resolve_pinned_entrypoint_relpath(bin_dir)
            exe = bin_dir / "claude"
            exe.write_text("#!/bin/sh\n", encoding="utf-8")
            exe.chmod(0o600)
            with self.assertRaises(t2c_profiles.ClaudeProfileError) as e_nx:
                t2c_connect.resolve_pinned_entrypoint_relpath(bin_dir)
            self.assertEqual(e_nx.exception.code, "non_executable_pinned_entrypoint")
            exe.chmod(0o700)
            self.assertEqual(t2c_connect.resolve_pinned_entrypoint_relpath(bin_dir), "claude")
            digest = t2c_pin.compute_tree_digest(bin_dir)
            for wrong in ("2.1.247", "2.1.257", "2.1.356"):
                with self.subTest(wrong=wrong), self.assertRaises(t2c_profiles.ClaudeProfileError) as refused:
                    t2c_connect.verify_signin_claude_version(
                        bin_dir, tree_sha256=digest, entrypoint_relpath="claude",
                        probe_version_fn=lambda *_args, **_kw: (wrong, digest),
                    )
                self.assertEqual(refused.exception.code, "claude_connection_policy_unmeasured")
                self.assertEqual(str(refused.exception),
                                 f"This version of oc-sandbox needs Claude Code 2.1.355, but found {wrong}.")
            # Bad return shape (bare str like r1's broken stub!) fails closed cleanly instead of crashing with TypeError
            with self.assertRaises(t2c_profiles.ClaudeProfileError) as e_shape:
                t2c_connect.verify_signin_claude_version(
                    bin_dir, tree_sha256=digest, entrypoint_relpath="claude",
                    probe_version_fn=lambda _b, _p, **_kw: "2.1.355",  # type: ignore[arg-type,return-value]
                )
            self.assertEqual(e_shape.exception.code, "invalid_claude_version")
            # Digest mismatch fails closed
            with self.assertRaises(t2c_profiles.ClaudeProfileError) as e_dm:
                t2c_connect.verify_signin_claude_version(
                    bin_dir, tree_sha256=digest, entrypoint_relpath="claude",
                    probe_version_fn=lambda _b, _p, **_kw: ("2.1.355", "0" * 64),
                )
            self.assertEqual(e_dm.exception.code, "binary_tree_digest_mismatch")
            # T2cRefusal wrapped to ClaudeProfileError
            with self.assertRaises(t2c_profiles.ClaudeProfileError) as e_pr:
                t2c_connect.verify_signin_claude_version(
                    bin_dir, tree_sha256=digest, entrypoint_relpath="claude",
                    probe_version_fn=lambda _b, _p, **_kw: (_ for _ in ()).throw(
                        t2c_launch.T2cRefusal("claude_version_probe_failed", direction="host", message_type="pin")
                    ),
                )
            self.assertEqual(e_pr.exception.code, "claude_version_probe_failed")

            # 8. _cleanup_oauth_refresh_lock delegates to t2c_namespace.cleanup_stale_oauth_refresh_lock
            (cfg / ".oauth_refresh.lock").mkdir(mode=0o700)
            (cfg / ".oauth_refresh.lock.owner").write_text('{"pid":2}\n', encoding="utf-8")
            (cfg / ".oauth_refresh.lock.owner").chmod(0o600)
            removed = t2c_connect._cleanup_oauth_refresh_lock(cfg, uid=os.getuid())
            self.assertEqual(set(removed), {".oauth_refresh.lock", ".oauth_refresh.lock.owner"})
            with patch.object(
                t2c_connect,
                "cleanup_stale_oauth_refresh_lock",
                side_effect=t2c_launch.T2cRefusal("untrusted_oauth_refresh_lock", direction="host", message_type="namespace"),
            ):
                with self.assertRaises(t2c_profiles.ClaudeProfileError) as e_lk:
                    t2c_connect._cleanup_oauth_refresh_lock(cfg, uid=os.getuid())
                self.assertEqual(e_lk.exception.code, "untrusted_oauth_refresh_lock")

            # 9. Holder env builder, short runtime root errors, and fd-relative dir cleanup error paths
            env_login = t2c_connect.build_signin_holder_env(for_login=True)
            self.assertNotIn("DISABLE_LOGIN_COMMAND", env_login)
            self.assertEqual(env_login["COLUMNS"], "2048")
            env_status = t2c_connect.build_signin_holder_env(for_login=False)
            self.assertEqual(env_status["DISABLE_LOGIN_COMMAND"], "1")

            self.assertTrue(t2c_connect._remove_private_dir_tree(base / "nonexistent-parent" / "child"))
            not_a_dir = base / "file.txt"
            not_a_dir.write_text("x", encoding="utf-8")
            self.assertFalse(t2c_connect._remove_private_dir_tree(not_a_dir / "child"))
            with patch.object(t2c_connect, "_unlink_tree_fd_relative", side_effect=OSError(errno.EACCES, "denied")):
                self.assertFalse(t2c_connect._remove_private_dir_tree(cfg))

            with self.assertRaises(t2c_profiles.ClaudeProfileError) as e_rt1:
                t2c_connect._create_short_connect_ns_root(base / "missing-base", sandbox_root=base / "sb", uid=os.getuid())
            self.assertEqual(e_rt1.exception.code, "signin_runtime_root_unavailable")
            with patch.object(t2c_connect.os, "mkdir", side_effect=OSError(errno.ENOSPC, "full")):
                with self.assertRaises(t2c_profiles.ClaudeProfileError) as e_rt2:
                    t2c_connect._create_short_connect_ns_root(base, sandbox_root=base / "sb", uid=os.getuid())
                self.assertEqual(e_rt2.exception.code, "signin_runtime_root_unavailable")
            with patch.object(
                t2c_connect.os,
                "fstat",
                return_value=os.stat_result((stat.S_IFDIR | 0o755, 0, 0, 1, os.getuid(), 0, 0, 0, 0, 0)),
            ):
                with self.assertRaises(t2c_profiles.ClaudeProfileError) as e_rt3:
                    t2c_connect._create_short_connect_ns_root(base, sandbox_root=base / "sb", uid=os.getuid())
                self.assertEqual(e_rt3.exception.code, "signin_runtime_root_untrusted")
            long_base = base / ("x" * 90)
            long_base.mkdir(mode=0o700)
            with self.assertRaises(t2c_profiles.ClaudeProfileError) as e_rt4:
                t2c_connect._create_short_connect_ns_root(long_base, sandbox_root=base / "sb", uid=os.getuid())
            self.assertEqual(e_rt4.exception.code, "signin_socket_path_too_long")
            self.assertEqual(list(long_base.iterdir()), [])
            # Verify unused helper import exercised cleanly
            self.assertIsNotNone(t2c_namespace.check_profile_run_open_marker)

    def test_signin_r2_real_runtime_deps_and_standin_return_shape_parity(self) -> None:
        """Exercise EVERY REAL function in SigninRuntimeDeps and verify stand-in return shapes match real return shapes."""
        from contextlib import nullcontext
        import pty
        import subprocess
        from oc_claude import t2c_connect, t2c_egress_bridge, t2c_namespace, t2c_pin, t2c_preflight

        with tempfile.TemporaryDirectory(prefix="oc-t2c-realdeps-") as td:
            base = Path(td)
            sb = base / "opencode-sandbox"
            sb.mkdir(mode=0o700)
            bin_dir = base / "bin"
            bin_dir.mkdir(mode=0o700)
            exe = bin_dir / "claude"
            exe.write_text("#!/bin/sh\n", encoding="utf-8")
            exe.chmod(0o500)
            bin_dir.chmod(0o500)
            cfg_dir = base / "cfg"
            cfg_dir.mkdir(mode=0o700)
            ns_root = t2c_connect._create_short_connect_ns_root(Path("/tmp"), sandbox_root=sb, uid=os.getuid())
            try:
                tree_sha = t2c_pin.compute_tree_digest(bin_dir)

                # 1. REAL _default_passwd_home -> str starting with "/"
                real_pw_home = t2c_connect._default_passwd_home()
                self.assertIs(type(real_pw_home), str)
                self.assertTrue(real_pw_home.startswith("/"))

                # 2. REAL subprocess.Popen -> subprocess.Popen with poll/wait/returncode/stdin/stdout/stderr
                real_proc = subprocess.Popen(
                    [sys.executable, "-c", "pass"],
                    stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                )
                try:
                    self.assertEqual(real_proc.wait(timeout=5.0), 0)
                    self.assertIsInstance(real_proc, subprocess.Popen)
                finally:
                    t2c_connect._close_proc_pipes(real_proc)

                # 3. REAL require_foreground_tty_fd -> int fd (verified against real PTY slave)
                m_fd, s_fd = pty.openpty()
                try:
                    with (
                        patch.object(t2c_connect.os, "open", return_value=os.dup(s_fd)),
                        patch.object(t2c_connect.os, "tcgetpgrp", return_value=os.getpgrp()),
                    ):
                        real_tty_fd = t2c_connect.require_foreground_tty_fd()
                    try:
                        self.assertIs(type(real_tty_fd), int)
                        self.assertGreaterEqual(real_tty_fd, 0)
                        # 4. REAL read_secret_code_from_tty -> bytearray
                        import select as _select

                        real_pty_matched = [False]

                        def _feed_real_pty():
                            seen = bytearray()
                            deadline = time.monotonic() + 3.0
                            while time.monotonic() < deadline and b"Enter-real: " not in seen:
                                rlist, _, _ = _select.select([m_fd], [], [], 0.02)
                                if rlist:
                                    chunk = os.read(m_fd, 4096)
                                    if not chunk:
                                        break
                                    seen.extend(chunk)
                            if b"Enter-real: " in seen:
                                real_pty_matched[0] = True
                                os.write(m_fd, b"real-pty-secret\n")
                        feeder = threading.Thread(target=_feed_real_pty, daemon=True)
                        feeder.start()
                        real_secret = t2c_connect.read_secret_code_from_tty(
                            real_tty_fd,
                            b"Enter-real: ",
                            deadline=t2c_connect._signin_clock() + 5.0,
                            consume_egress_refusal=lambda: None,
                            is_child_done=lambda: False,
                            on_abort=lambda: None,
                        )
                        feeder.join(timeout=2.0)
                        self.assertTrue(real_pty_matched[0])
                        self.assertIs(type(real_secret), bytearray)
                        self.assertEqual(bytes(real_secret), b"real-pty-secret")
                        t2c_connect.zero_bytearray(real_secret)
                    finally:
                        os.close(real_tty_fd)
                finally:
                    os.close(m_fd)
                    os.close(s_fd)

                # 5. REAL verify_workstation_claude_preflight -> None (mocking only systemctl subprocess, plus bwrap check if absent)
                fake_systemd_ok = subprocess.CompletedProcess(["systemctl"], 0, b"Version=255\n", b"")
                preflight_bin_ctx = (
                    nullcontext()
                    if os.path.exists(t2c_namespace.HOST_BWRAP_PATH)
                    else patch.object(t2c_preflight, "_check_host_exec_binary", side_effect=lambda bd, name, **_kw: str(bd / name))
                )
                with preflight_bin_ctx:
                    real_pre_ret = t2c_preflight.verify_workstation_claude_preflight(
                        (Path(t2c_egress_bridge.__file__).resolve(), bin_dir, cfg_dir, ns_root),
                        sandbox_root=sb,
                        run_cmd=lambda *a, **kw: fake_systemd_ok,
                        bus_env_fn=lambda: {"PATH": "/usr/bin:/bin"},
                    )
                self.assertIsNone(real_pre_ret)

                # 6. REAL probe_pinned_claude_version -> tuple[str, str] (P1-1 regression! Fails on r1!)
                probe_pin = t2c_pin.ClaudeBinaryPin(
                    sdk_version=t2c_connect.PINNED_SDK_VERSION,
                    claude_version="0.0.0",
                    tree_sha256=tree_sha,
                    entrypoint_relpath="claude",
                )
                with patch.object(t2c_pin, "verify_trusted_bwrap_binary", return_value=None):
                    real_probe_out = t2c_pin.probe_pinned_claude_version(
                        bin_dir,
                        probe_pin,
                        expected_uid=os.getuid(),
                        run_cmd=lambda *a, **kw: subprocess.CompletedProcess(a[0], 0, b"2.1.355 (Claude Code)\n", b""),
                    )
                self.assertIs(type(real_probe_out), tuple)
                self.assertEqual(len(real_probe_out), 2)
                self.assertEqual(real_probe_out, ("2.1.355", tree_sha))
                # Passing the REAL probe_pinned_claude_version into verify_signin_claude_version succeeds!
                with patch.object(t2c_pin, "verify_trusted_bwrap_binary", return_value=None):
                    verified_ver = t2c_connect.verify_signin_claude_version(
                        bin_dir,
                        tree_sha256=tree_sha,
                        entrypoint_relpath="claude",
                        uid=os.getuid(),
                        probe_version_fn=lambda b, p, **kw: t2c_pin.probe_pinned_claude_version(
                            b, p, run_cmd=lambda *a, **k: subprocess.CompletedProcess(a[0], 0, b"2.1.355 (Claude Code)\n", b""), **kw
                        ),
                    )
                self.assertEqual(verified_ver, "2.1.355")

                # 7. REAL start_bridged_unit_process -> 4-tuple (Popen, T2cNamespacePlan, BrokerControlServer, Callable)
                step_ns = ns_root / "login"
                step_ns.mkdir(mode=0o700)
                captured_unit_argv: list[tuple[str, ...]] = []
                def _stub_popen(argv, **_kw):
                    captured_unit_argv.append(tuple(argv))
                    return subprocess.Popen(
                        [sys.executable, "-c", "pass"],
                        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                    )
                with (
                    patch.object(t2c_namespace, "_verify_early_bwrap_binary", return_value=None),
                    patch.object(t2c_egress_bridge, "systemd_user_bus_env", return_value={"PATH": "/usr/bin:/bin"}),
                    patch.object(t2c_egress_bridge, "make_unit_stopper", return_value=lambda: None),
                ):
                    real_started = t2c_egress_bridge.start_bridged_unit_process(
                        ns_root=step_ns,
                        pinned_tree_root=bin_dir,
                        pinned_tree_sha256=tree_sha,
                        entrypoint_relpath="claude",
                        claude_config_dir=cfg_dir,
                        derived_workspace_path="/sandbox",
                        holder_argv=("/run/oc-claude-bin/claude", "auth", "login"),
                        holder_env=t2c_connect.build_signin_holder_env(for_login=True),
                        passwd_home=real_pw_home,
                        runtime_max_sec=300,
                        popen_fn=_stub_popen,
                        allow_closed_live_route_for_testing=True,
                    )
                try:
                    self.assertIs(type(real_started), tuple)
                    self.assertEqual(len(real_started), 4)
                    r_proc, r_plan, r_ctrl, r_kill = real_started
                    self.assertIsInstance(r_proc, subprocess.Popen)
                    self.assertIsInstance(r_plan, t2c_namespace.T2cNamespacePlan)
                    self.assertIsInstance(r_ctrl, t2c_egress_bridge.BrokerControlServer)
                    self.assertTrue(callable(r_kill))
                    # Verify pkg2c's native UMask=0077 is already present in unit_argv (no duplicate wrapper needed)
                    self.assertIn("--property=UMask=0077", captured_unit_argv[0])
                    # Verify real AF_UNIX control.sock exists and is bound under <= 107 bytes
                    sock_path = step_ns / t2c_egress_bridge.CONTROL_SOCK_NAME
                    self.assertTrue(sock_path.exists())
                    self.assertLessEqual(len(os.fsencode(sock_path)), 107)
                    r_proc.wait(timeout=5.0)
                finally:
                    r_kill()
                    t2c_connect._close_proc_pipes(r_proc)

                # 8. Stand-in return-shape parity check against EVERY field of SigninRuntimeDeps
                defaults = t2c_connect.SigninRuntimeDeps()
                self.assertEqual(
                    set(t2c_connect.SigninRuntimeDeps.__slots__),
                    {
                        "open_tty_fn", "preflight_fn", "probe_version_fn",
                        "start_bridged_fn", "popen_fn", "read_secret_fn",
                        "passwd_home_fn", "runtime_tmp_root",
                    },
                )
                self.assertIs(defaults.open_tty_fn, t2c_connect.require_foreground_tty_fd)
                self.assertIs(defaults.preflight_fn, t2c_preflight.verify_workstation_claude_preflight)
                self.assertIs(defaults.probe_version_fn, t2c_pin.probe_pinned_claude_version)
                self.assertIs(defaults.start_bridged_fn, t2c_egress_bridge.start_bridged_unit_process)
                self.assertIs(defaults.popen_fn, subprocess.Popen)
                self.assertIs(defaults.read_secret_fn, t2c_connect.read_secret_code_from_tty)
                self.assertIs(defaults.passwd_home_fn, t2c_connect._default_passwd_home)
                # Compare stand-in tuple/type shapes with real outputs captured above
                standin_probe = ("2.1.355", tree_sha)
                self.assertEqual(type(standin_probe), type(real_probe_out))
                self.assertEqual(len(standin_probe), len(real_probe_out))
                self.assertEqual(tuple(type(x) for x in standin_probe), tuple(type(x) for x in real_probe_out))
            finally:
                bin_dir.chmod(0o700)
                self.assertTrue(t2c_connect._remove_private_dir_tree(ns_root))

    def test_signin_r2_short_runtime_root_32char_label_and_symlink_home_af_unix_bind(self) -> None:
        """P1-2 & P2-4 regression: 32-char label + /var/home/<8>-length & symlinked /home->var/home binds real AF_UNIX control.sock and cleans 0500/0000 scratch."""
        import pty
        import subprocess
        from oc_claude import t2c_connect, t2c_egress_bridge, t2c_namespace, t2c_pin

        label_32 = "claude-max-label-0123456789abcde"
        self.assertEqual(len(label_32), 32)
        self.assertTrue(t2c_profiles.is_valid_instance_label(label_32))

        with tempfile.TemporaryDirectory(prefix="oc-t2c-afunix-") as td:
            root = Path(td)
            # Simulate realistic OSTree/Silverblue layout: <root>/var/home/abcdefgh with symlink <root>/home -> var/home
            var_home_user = root / "var" / "home" / "abcdefgh"
            var_home_user.mkdir(parents=True, mode=0o700)
            symlink_home = root / "home"
            os.symlink("var/home", symlink_home)
            self.assertEqual((symlink_home / "abcdefgh").resolve(), var_home_user.resolve())
            # Also verify realistic length comparison (>= len("/var/home/abcdefgh") == 18 bytes)
            self.assertGreaterEqual(len(os.fsencode(var_home_user)), len(b"/var/home/abcdefgh"))

            inst = _make_fake_install(var_home_user)
            sb = var_home_user / "opencode-sandbox"
            sb.mkdir(mode=0o700)
            state_dir = var_home_user / ".local" / "state" / "oc-sandbox" / "claude"
            # Verify r1's old layout under profiles/<32-char-label>/connect-<16hex>/status/control.sock WOULD have overflowed 107 bytes!
            r1_old_sock = state_dir / "profiles" / label_32 / "connect-0123456789abcdef" / "status" / "control.sock"
            self.assertGreater(len(os.fsencode(r1_old_sock)), 107)

            mgr = t2c_profiles.ClaudeProfileManager(
                home_dir=var_home_user,
                sandbox_root=sb,
                state_root=state_dir,
                allow_closed_live_route_for_testing=True,
            )
            short_base = Path("/tmp") / f"oc-r2-{secrets.token_hex(4)}"
            short_base.mkdir(mode=0o700)
            seen_control_socks: list[Path] = []
            seen_ns_roots: list[Path] = []

            def _make_script_proc(script: str) -> subprocess.Popen[bytes]:
                return subprocess.Popen(
                    [sys.executable, "-c", script],
                    stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                )

            def _real_start_with_stub_popen(**kw):
                ns_root = kw["ns_root"]
                seen_ns_roots.append(ns_root.parent)
                seen_control_socks.append(ns_root / t2c_egress_bridge.CONTROL_SOCK_NAME)
                sub_argv = tuple(kw["holder_argv"][1:])
                cfg_dir = kw["claude_config_dir"]
                def _popen_step(_argv, **_pk):
                    if sub_argv == ("auth", "login"):
                        # Simulate holder writing 0600 .credentials.json + read-only 0500 subdir inside writable scratch/tmp!
                        script = (
                            "import os, pathlib, sys\n"
                            "sys.stdout.write('Open:\\nhttps://claude.ai/oauth/authorize?client_id=t&state=s\\n')\n"
                            "sys.stdout.flush()\n"
                            "code = sys.stdin.readline().strip()\n"
                            "assert code == 'paste-ok#1'\n"
                            f"cfg = pathlib.Path({str(cfg_dir)!r})\n"
                            "(cfg / '.credentials.json').write_text('{\"tok\":1}\\n')\n"
                            "os.chmod(cfg / '.credentials.json', 0o600)\n"
                            f"scr_tmp = pathlib.Path({str(ns_root / 'scratch' / 'tmp')!r})\n"
                            "d5 = scr_tmp / 'ro500'; d5.mkdir(mode=0o700); (d5 / 'f').write_text('x'); os.chmod(d5, 0o500)\n"
                        )
                    else:
                        script = (
                            "import json, sys\n"
                            "sys.stdout.write(json.dumps({'loggedIn': True, 'storedClaudeAiLogin': True, "
                            "'authMethod': 'claude.ai', 'apiProvider': 'firstParty', 'apiKeySource': 'none'}))\n"
                            "sys.stdout.flush()\n"
                        )
                    return _make_script_proc(script)
                with (
                    patch.object(t2c_namespace, "_verify_early_bwrap_binary", return_value=None),
                    patch.object(t2c_egress_bridge, "systemd_user_bus_env", return_value={"PATH": "/usr/bin:/bin"}),
                    patch.object(t2c_egress_bridge, "make_unit_stopper", return_value=lambda: None),
                ):
                    return t2c_egress_bridge.start_bridged_unit_process(**{**kw, "popen_fn": _popen_step})

            m_fd, s_fd = pty.openpty()
            try:
                deps = t2c_connect.SigninRuntimeDeps(
                    open_tty_fn=lambda: os.dup(s_fd),
                    preflight_fn=lambda paths, sandbox_root: None,
                    probe_version_fn=lambda b, p, **kw: t2c_pin.probe_pinned_claude_version(
                        b, p, run_cmd=lambda *a, **k: subprocess.CompletedProcess(a[0], 0, b"2.1.355 (Claude Code)\n", b""), **kw
                    ),
                    start_bridged_fn=_real_start_with_stub_popen,
                    read_secret_fn=lambda *a, **kw: bytearray(b"paste-ok#1"),
                    passwd_home_fn=lambda: "/var/home/abcdefgh",
                    runtime_tmp_root=short_base,
                )
                runner = t2c_connect.make_interactive_auth_runner(
                    label=label_32,
                    state_root=mgr.state_root,
                    sandbox_root=mgr.sandbox_root,
                    allow_closed_live_route_for_testing=True,
                    deps=deps,
                )
                out, err = io.StringIO(), io.StringIO()
                with (
                    patch.object(t2c_pin, "verify_trusted_bwrap_binary", return_value=None),
                    patch.object(cli_entry, "load_cli", return_value=t2c_profiles),
                    patch.object(t2c_profiles, "_default_billing_tty_prompt_fn", return_value="y"),
                ):
                    rc = cli_entry.run(
                        ["local", "connect", label_32, "--install-root", str(inst)],
                        stdout=out,
                        stderr=err,
                        manager_factory=lambda: mgr,
                        auth_runner=runner,
                        allow_closed_live_route_for_testing=True,
                    )
                self.assertEqual(rc, 0, msg=err.getvalue())
                self.assertEqual(len(seen_control_socks), 2)
                for sock_p in seen_control_socks:
                    self.assertTrue(str(sock_p).startswith(str(short_base) + "/oc-cc-"))
                    self.assertLessEqual(len(os.fsencode(sock_p)), 107)
                # Both connect runtime dirs (including 0500 & 0000 subdirs!) were removed completely
                self.assertEqual(list(short_base.iterdir()), [])
                for ns_p in seen_ns_roots:
                    self.assertFalse(ns_p.exists())
                # Verify /home -> /var/home normalization in ancestor walk works with symlinked home path
                self.assertEqual(
                    t2c_profiles._normalize_var_home(Path("/var/home/abcdefgh/.local/state")),
                    Path("/home/abcdefgh/.local/state"),
                )
            finally:
                os.close(m_fd)
                os.close(s_fd)
                t2c_connect._remove_private_dir_tree(short_base)

    def test_signin_r2_real_entry_lifecycle_cancel_errors_unconfirmed_reap_and_orphan_disconnect(self) -> None:
        """F1/F2/F3/P1-3 regressions via real cli_entry.run for BOTH first sign-in and reconnect across every abort/error/unconfirmed-reap path."""
        import pty
        import subprocess
        from oc_claude import t2c_connect, t2c_egress_bridge, t2c_launch, t2c_namespace, t2c_pin
        from oc_providers.ordinary_holds import OrdinaryHoldStore

        def _make_fake_plan(ns_root: Path, cfg_dir: Path) -> t2c_namespace.T2cNamespacePlan:
            ws = ns_root / "empty"
            ms = ns_root / "managed"
            et = ns_root / "etc"
            sc = ns_root / "scratch"
            for d in (ws, ms, et, sc, sc / "tmp", sc / "runtime", sc / "home"):
                d.mkdir(parents=True, exist_ok=True, mode=0o700)
            return t2c_namespace.T2cNamespacePlan(
                unit=t2c_namespace.reserve_t2c_unit(),
                description="test",
                argv=("/usr/bin/systemd-run", "--property=UMask=0077", "--", "/usr/bin/bwrap"),
                workspace_dir=ws,
                managed_settings_dir=ms,
                etc_dir=et,
                scratch_dir=sc,
                config_lock_path=cfg_dir / "refresh.lock",
                post_execve_dumpable_note="test",
            )

        class _FakeCtrl:
            def __init__(self, refusal=None):
                self._refusal = refusal
                self.closed = False

            def consume_egress_refusal(self):
                return self._refusal

            def close(self):
                self.closed = True

        class _HungProc:
            def __init__(self):
                r1, w1 = os.pipe()
                r2, w2 = os.pipe()
                r3, w3 = os.pipe()
                os.write(w2, b"https://claude.ai/oauth/authorize?client_id=t\n")
                os.close(w2)
                os.close(w3)
                os.close(r1)
                self.stdin = os.fdopen(w1, "wb", buffering=0)
                self.stdout = os.fdopen(r2, "rb", buffering=0)
                self.stderr = os.fdopen(r3, "rb", buffering=0)
                self.returncode = None

            def poll(self):
                return None

            def wait(self, timeout=None):
                raise subprocess.TimeoutExpired(["claude"], timeout or 1.0)

        with tempfile.TemporaryDirectory(prefix="oc-t2c-lifecycle-") as td:
            base = Path(td)
            sb = base / "opencode-sandbox"
            sb.mkdir(mode=0o700)
            inst = _make_fake_install(base)
            state_dir = base / "state"
            short_base = Path("/tmp") / f"oc-lc-{secrets.token_hex(4)}"
            short_base.mkdir(mode=0o700)
            m_fd, s_fd = pty.openpty()
            stop_drain = threading.Event()
            def _drain_pty():
                while not stop_drain.is_set():
                    try:
                        rlist, _, _ = __import__("select").select([m_fd], [], [], 0.02)
                        if rlist:
                            os.read(m_fd, 4096)
                    except OSError:
                        break
            drainer = threading.Thread(target=_drain_pty, daemon=True)
            drainer.start()
            try:
                mgr = t2c_profiles.ClaudeProfileManager(
                    home_dir=base,
                    sandbox_root=sb,
                    state_root=state_dir,
                    allow_closed_live_route_for_testing=True,
                )

                def _run_cli_connect(label: str, *, mode: str) -> tuple[int, str, str]:
                    leaked_procs: list[subprocess.Popen[bytes]] = []
                    code_sent = False
                    tty_output = bytearray()
                    def _start_bridged(**kw):
                        ns_root = kw["ns_root"]
                        cfg_dir = kw["claude_config_dir"]
                        sub_argv = tuple(kw["holder_argv"][1:])
                        plan = _make_fake_plan(ns_root, cfg_dir)
                        if mode == "launch_fail_refusal":
                            raise t2c_launch.T2cRefusal("unit_failed", direction="host", message_type="namespace")
                        if mode == "launch_fail_bridge":
                            raise t2c_egress_bridge.EgressBridgeError("bridge_failed")
                        if mode == "launch_fail_oserror":
                            raise OSError("/secret/host/path/never-leak")
                        if mode == "unconfirmed_reap_hang" and sub_argv == ("auth", "login"):
                            return _HungProc(), plan, _FakeCtrl(), (lambda: None)
                        if mode == "unconfirmed_reap_kill_err" and sub_argv == ("auth", "login"):
                            p = subprocess.Popen(
                                [
                                    sys.executable, "-c",
                                    "import sys; sys.stdout.write('https://claude.ai/oauth/authorize?a=1\\n'); sys.stdout.flush(); sys.stdin.readline()",
                                ],
                                stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                            )
                            leaked_procs.append(p)
                            def _bad_kill():
                                raise t2c_launch.T2cRefusal("unit_stop_unconfirmed", direction="host", message_type="namespace")
                            return p, plan, _FakeCtrl(), _bad_kill
                        if sub_argv == ("auth", "login"):
                            if mode == "wrong_code":
                                script = (
                                    "import sys; sys.stdout.write('https://claude.ai/oauth/authorize?a=1\\n'); "
                                    "sys.stdout.flush(); sys.stdin.readline(); sys.stderr.write('bad code\\n'); sys.exit(1)"
                                )
                            elif mode in ("ctrlc_before_url", "timeout", "egress_refusal"):
                                script = "import time; time.sleep(30)"
                            else:
                                script = (
                                    "import os, pathlib, sys\n"
                                    "sys.stdout.write('https://claude.ai/oauth/authorize?a=1\\n'); sys.stdout.flush()\n"
                                    "code = sys.stdin.readline().strip()\n"
                                    f"cfg = pathlib.Path({str(cfg_dir)!r})\n"
                                    "(cfg / '.credentials.json').write_text('{\"tok\":1}\\n')\n"
                                    "os.chmod(cfg / '.credentials.json', 0o600)\n"
                                )
                        else:
                            script = (
                                "import json, sys\n"
                                "sys.stdout.write(json.dumps({'loggedIn': True, 'storedClaudeAiLogin': True, "
                                "'authMethod': 'claude.ai', 'apiProvider': 'firstParty', 'apiKeySource': 'none'}))\n"
                                "sys.stdout.flush()\n"
                            )
                        proc = subprocess.Popen(
                            [sys.executable, "-c", script],
                            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                        )
                        refusal = ("evil.example", "blocked") if mode == "egress_refusal" else None
                        def _kill_proc():
                            if proc.poll() is None:
                                proc.kill()
                                proc.wait(timeout=3.0)
                        return proc, plan, _FakeCtrl(refusal=refusal), _kill_proc

                    def _read_secret(*_a, **kw):
                        if mode == "ctrlc_at_prompt":
                            kw["on_abort"]()
                            raise t2c_profiles.ClaudeProfileError("signin_cancelled", "Claude sign-in was cancelled.")
                        if mode == "empty_input":
                            kw["on_abort"]()
                            raise t2c_profiles.ClaudeProfileError("signin_cancelled", "Claude sign-in was cancelled.")
                        return bytearray(b"good-code#1")

                    deps = t2c_connect.SigninRuntimeDeps(
                        open_tty_fn=lambda: os.dup(s_fd),
                        preflight_fn=lambda paths, sandbox_root: None,
                        probe_version_fn=lambda b, p, **kw: ("2.1.355", p.tree_sha256),
                        start_bridged_fn=_start_bridged,
                        read_secret_fn=_read_secret,
                        passwd_home_fn=lambda: str(base),
                        runtime_tmp_root=short_base,
                    )
                    runner = t2c_connect.make_interactive_auth_runner(
                        label=label, state_root=mgr.state_root, sandbox_root=mgr.sandbox_root,
                        allow_closed_live_route_for_testing=True, deps=deps,
                    )
                    out, err = io.StringIO(), io.StringIO()
                    orig_select = t2c_connect.selectors.DefaultSelector.select
                    send_paste = t2c_connect._send_paste_code_to_child
                    write_all = t2c_connect._write_all_fd

                    def _send(*args, **kwargs):
                        nonlocal code_sent
                        send_paste(*args, **kwargs)
                        code_sent = True

                    def _capture_tty(fd, data):
                        tty_output.extend(data)
                        write_all(fd, data)

                    def _ctrlc_select(self_sel, timeout=None):
                        if mode == "ctrlc_before_url" or (mode == "ctrlc_after_code" and code_sent):
                            raise KeyboardInterrupt()
                        if mode == "cancel_after_code" and code_sent:
                            raise t2c_profiles.ClaudeProfileError("signin_cancelled", "Claude sign-in was cancelled.")
                        return orig_select(self_sel, timeout=timeout)
                    timeout_patch = patch.object(t2c_connect, "LOGIN_TIMEOUT_S", 0.05) if mode == "timeout" else patch.object(t2c_connect, "LOGIN_TIMEOUT_S", 30.0)
                    try:
                        with (
                            patch.object(cli_entry, "load_cli", return_value=t2c_profiles),
                            patch.object(t2c_profiles, "_default_billing_tty_prompt_fn", return_value="y"),
                            patch.object(t2c_connect.selectors.DefaultSelector, "select", _ctrlc_select),
                            patch.object(t2c_connect, "_send_paste_code_to_child", side_effect=_send),
                            patch.object(t2c_connect, "_write_all_fd", side_effect=_capture_tty),
                            timeout_patch,
                        ):
                            rc = cli_entry.run(
                                ["local", "connect", label, "--install-root", str(inst)],
                                stdout=out, stderr=err,
                                manager_factory=lambda: mgr,
                                auth_runner=runner,
                                allow_closed_live_route_for_testing=True,
                            )
                        warning = "The sign-in may still be listed in your Anthropic account. You can remove it there."
                        self.assertNotIn(warning.encode("ascii"), tty_output)
                        self.assertEqual(err.getvalue().count(warning), int(code_sent and rc != 0))
                        if mode in ("ctrlc_after_code", "cancel_after_code", "wrong_code", "unconfirmed_reap_kill_err"):
                            self.assertTrue(code_sent)
                        return rc, out.getvalue(), err.getvalue()
                    finally:
                        for lp in leaked_procs:
                            if lp.poll() is None:
                                lp.kill()
                                lp.wait(timeout=3.0)
                            t2c_connect._close_proc_pipes(lp)

                # Run EVERY recoverable abort/error case on BOTH first sign-in AND reconnect!
                recoverable_modes = (
                    ("ctrlc_at_prompt", 1),
                    ("ctrlc_before_url", 130),
                    ("ctrlc_after_code", 130),
                    ("cancel_after_code", 1),
                    ("empty_input", 1),
                    ("timeout", 1),
                    ("egress_refusal", 1),
                    ("launch_fail_refusal", 1),
                    ("launch_fail_bridge", 1),
                    ("launch_fail_oserror", 1),
                    ("wrong_code", 1),
                )
                for phase in ("first", "reconnect"):
                    lbl = f"lc-{phase}"
                    if phase == "reconnect":
                        rc_init, _o, e_init = _run_cli_connect(lbl, mode="ok")
                        self.assertEqual(rc_init, 0, msg=e_init)
                    for mode, exp_rc in recoverable_modes:
                        rc, _out, err_txt = _run_cli_connect(lbl, mode=mode)
                        self.assertEqual(rc, exp_rc, msg=f"{phase}/{mode}: {err_txt}")
                        if mode == "launch_fail_oserror":
                            self.assertNotIn("/secret/host/path", err_txt)
                        # Marker MUST be removed, short runtime root MUST be cleaned up!
                        self.assertFalse(t2c_namespace.check_profile_run_open_marker(mgr.locks_root, lbl))
                        self.assertEqual(list(short_base.iterdir()), [])
                        if phase == "first":
                            self.assertFalse((mgr.profiles_root / lbl).exists())
                        else:
                            recs = {r.label: r for r in mgr.load_records()}
                            self.assertEqual(recs[lbl].state, "ready")
                        # Immediate subsequent connect MUST succeed!
                        rc_ok, _o2, e_ok = _run_cli_connect(lbl, mode="ok")
                        self.assertEqual(rc_ok, 0, msg=f"retry after {phase}/{mode}: {e_ok}")
                        if phase == "first":
                            self.assertEqual(mgr.disconnect(lbl, stream=io.StringIO()), 0)

                # Unconfirmed reap on FIRST sign-in: marker stays, NO profile dir created, connect names disconnect, disconnect clears marker, next connect succeeds!
                lbl_u1 = "unreap-first"
                rc_u1, _o, e_u1 = _run_cli_connect(lbl_u1, mode="unconfirmed_reap_hang")
                self.assertEqual(rc_u1, 1)
                self.assertTrue(t2c_namespace.check_profile_run_open_marker(mgr.locks_root, lbl_u1))
                self.assertFalse((mgr.profiles_root / lbl_u1).exists())
                # Second connect refuses BEFORE mkdir (no empty broken dir!) and names exact working command!
                rc_ref, _o, e_ref = _run_cli_connect(lbl_u1, mode="ok")
                self.assertEqual(rc_ref, 1)
                unfinished_run_message = (
                    f"Previous run for '{lbl_u1}' did not finish cleanly; "
                    f"run `oc-sandbox claude disconnect {lbl_u1}` before reconnecting."
                )
                self.assertIn(unfinished_run_message, e_ref)
                self.assertFalse((mgr.profiles_root / lbl_u1).exists())
                # Helper to answer _default_attended_prompt on a REAL PTY for cli_entry.run disconnect/recover-hold
                def _run_cli_attended(argv: list[str], *, answer: bytes) -> tuple[int, str, str]:
                    am_fd, as_fd = pty.openpty()
                    real_tp_open = t2c_profiles.os.open
                    def _open_pty(path, *a, **kw):
                        if str(path) == "/dev/tty":
                            return os.dup(as_fd)
                        return real_tp_open(path, *a, **kw)
                    def _answer_after_prompt():
                        seen = bytearray()
                        deadline = time.monotonic() + 3.0
                        while time.monotonic() < deadline and b"[y/N]" not in seen:
                            rlist, _, _ = __import__("select").select([am_fd], [], [], 0.02)
                            if rlist:
                                seen.extend(os.read(am_fd, 4096))
                        os.write(am_fd, answer)
                    feeder = threading.Thread(target=_answer_after_prompt, daemon=True)
                    feeder.start()
                    out_a, err_a = io.StringIO(), io.StringIO()
                    try:
                        with (
                            patch.object(cli_entry, "load_cli", return_value=t2c_profiles),
                            patch.object(t2c_profiles.os, "open", side_effect=_open_pty),
                            patch.object(t2c_profiles.os, "tcgetpgrp", return_value=os.getpgrp()),
                        ):
                            rc_a = cli_entry.run(argv, stdout=out_a, stderr=err_a, manager_factory=lambda: mgr)
                        return rc_a, out_a.getvalue(), err_a.getvalue()
                    finally:
                        feeder.join(timeout=2.0)
                        os.close(am_fd)
                        os.close(as_fd)

                # Declined disconnect on REAL PTY keeps marker (rc 1)
                rc_d0, _o_d0, _e_d0 = _run_cli_attended(["local", "disconnect", lbl_u1], answer=b"n\n")
                self.assertEqual(rc_d0, 1)
                self.assertTrue(t2c_namespace.check_profile_run_open_marker(mgr.locks_root, lbl_u1))
                # Live slot active blocks orphan-marker disconnect!
                hstore = OrdinaryHoldStore(mgr.holds_root, "claude", require_scope_key=True, sandbox_root=sb)
                live_lock = hstore.acquire_live_slot("a" * 64)
                try:
                    with self.assertRaises(t2c_profiles.ClaudeProfileError) as e_ls:
                        mgr.disconnect(lbl_u1, confirm_fn=lambda _p: True, stream=io.StringIO())
                    self.assertEqual(e_ls.exception.code, "live_slot_active")
                finally:
                    hstore.release_live_slot_clean(live_lock)
                # Removal failure on orphan marker raises run_marker_remove_failed
                with patch.object(t2c_profiles, "remove_profile_run_open_marker", return_value=False):
                    with self.assertRaises(t2c_profiles.ClaudeProfileError) as e_rf:
                        mgr.disconnect(lbl_u1, confirm_fn=lambda _p: True, stream=io.StringIO())
                    self.assertEqual(e_rf.exception.code, "run_marker_remove_failed")
                # Approved disconnect via real cli_entry.run on REAL PTY clears marker, then next connect succeeds!
                rc_d1, _o_d1, err_d1 = _run_cli_attended(["local", "disconnect", lbl_u1], answer=b"y\n")
                self.assertEqual(rc_d1, 0, msg=err_d1)
                self.assertFalse(t2c_namespace.check_profile_run_open_marker(mgr.locks_root, lbl_u1))
                rc_after1, _o, e_after1 = _run_cli_connect(lbl_u1, mode="ok")
                self.assertEqual(rc_after1, 0, msg=e_after1)

                # Orphan-marker disconnect also works when profiles_root does not exist at all!
                state_nop = base / "state-noprofiles"
                mgr_nop = t2c_profiles.ClaudeProfileManager(home_dir=base, sandbox_root=sb, state_root=state_nop)
                t2c_profiles._ensure_private_dir(mgr_nop.locks_root, sandbox_root=sb, uid=os.getuid())
                t2c_namespace.create_profile_run_open_marker(mgr_nop.locks_root, "orphan-only", launch_id="0" * 32)
                self.assertFalse(mgr_nop.profiles_root.exists())
                self.assertEqual(mgr_nop.disconnect("orphan-only", confirm_fn=lambda _p: True, stream=io.StringIO()), 0)
                self.assertFalse(t2c_namespace.check_profile_run_open_marker(mgr_nop.locks_root, "orphan-only"))

                # Unconfirmed reap (kill_fn raises unit_stop_unconfirmed) on RECONNECT: prior profile intact, connect names recover-hold, recover-hold clears it, next connect succeeds!
                lbl_u2 = "unreap-reconn"
                rc_i2, _o, e_i2 = _run_cli_connect(lbl_u2, mode="ok")
                self.assertEqual(rc_i2, 0, msg=e_i2)
                rc_u2, _o, _e = _run_cli_connect(lbl_u2, mode="unconfirmed_reap_kill_err")
                self.assertEqual(rc_u2, 1)
                self.assertTrue(t2c_namespace.check_profile_run_open_marker(mgr.locks_root, lbl_u2))
                rc_ref2, _o, e_ref2 = _run_cli_connect(lbl_u2, mode="ok")
                self.assertEqual(rc_ref2, 1)
                self.assertIn(f"oc-sandbox claude recover-hold {lbl_u2}", e_ref2)
                rc_rh, _o_rh, err_rh = _run_cli_attended(["local", "recover-hold", lbl_u2], answer=b"y\n")
                self.assertEqual(rc_rh, 0, msg=err_rh)
                self.assertFalse(t2c_namespace.check_profile_run_open_marker(mgr.locks_root, lbl_u2))
                rc_after2, _o, e_after2 = _run_cli_connect(lbl_u2, mode="ok")
                self.assertEqual(rc_after2, 0, msg=e_after2)

                # KeyboardInterrupt inside _open_confined_step (ambiguous spawn state) preserves .run-open
                lbl_kbi = "kbi-prespawn"
                with patch.object(t2c_connect, "_open_confined_step", side_effect=KeyboardInterrupt()):
                    rc_kbi, _ok, _ek = _run_cli_connect(lbl_kbi, mode="ok")
                self.assertEqual(rc_kbi, 130)
                self.assertTrue(t2c_namespace.check_profile_run_open_marker(mgr.locks_root, lbl_kbi))
                self.assertEqual(mgr.disconnect(lbl_kbi, confirm_fn=lambda _p: True, stream=io.StringIO()), 0)
            finally:
                stop_drain.set()
                drainer.join(timeout=2.0)
                os.close(m_fd)
                os.close(s_fd)
                t2c_connect._remove_private_dir_tree(short_base)

    def test_failed_connect_warns_after_sending_code(self) -> None:
        cases = (
            ("signin-failed", 1, "Claude sign-in failed (exit code 1)."),
            ("attempts-exhausted", 1, "Claude sign-in failed after 3 confirmation code attempts; staged files were removed."),
            ("missing-credentials", 1, "Claude sign-in did not create a valid local credential store."),
            ("status-timeout", 1, "Claude auth status verification timed out."),
            ("status-failed", 1, "Claude auth status verification failed (exit code 1)."),
            ("not-logged-in", 1, "Claude sign-in did not complete a logged-in session."),
            ("billing-interrupt", 130, "cancelled."),
            ("billing-decline", 1, "Billing attestation declined; nothing was written."),
        )
        for mode, rc, error in cases:
            with self.subTest(mode=mode):
                self._check_connect_after_code_notice(mode, rc, error, code_sent=True)

    def test_connect_omits_notice_before_sending_code_and_after_success(self) -> None:
        self._check_connect_after_code_notice("before-code", 1, "Claude sign-in was cancelled.", code_sent=False)
        self._check_connect_after_code_notice("success", 0, "", code_sent=True)

    def _check_connect_after_code_notice(self, mode: str, rc: int, error: str, *, code_sent: bool) -> None:
        from types import SimpleNamespace
        from oc_claude import t2c_connect

        tmp_root = Path("/tmp")
        profile_tmp_root = tmp_root if tmp_root.stat().st_uid in (0, os.getuid()) else Path.home().resolve()
        sent_codes = []

        def read_login(*, proc, progress, **_kwargs):
            if mode == "before-code":
                raise t2c_profiles.ClaudeProfileError("signin_cancelled", "Claude sign-in was cancelled.")
            t2c_connect._send_paste_code_to_child(proc, bytearray(b"fake-code#state"), progress=progress)
            if mode == "attempts-exhausted":
                raise t2c_profiles.ClaudeProfileError(
                    "signin_code_attempts_exhausted", t2c_connect._MSG_CODE_ATTEMPTS_EXHAUSTED,
                )
            return "https://claude.ai/oauth/authorize?test", b"", b""

        def read_status(**_kwargs):
            if mode == "status-timeout":
                raise t2c_profiles.ClaudeProfileError("auth_status_timeout", "Claude auth status verification timed out.")
            if mode == "not-logged-in":
                return b'{"loggedIn":false}', b""
            return (
                b'{"loggedIn":true,"storedClaudeAiLogin":true,"authMethod":"claude.ai",'
                b'"apiProvider":"firstParty","apiKeySource":"none"}', b"",
            )

        def run_step(ctx, *, for_login, step_fn, **_kwargs):
            with io.BytesIO() as stdin:
                try:
                    payload = step_fn(SimpleNamespace(stdin=stdin), None, None)
                finally:
                    if for_login:
                        sent_codes.append(stdin.getvalue())
            if for_login and mode != "missing-credentials":
                cred = ctx.cfg_dir / ".credentials.json"
                cred.write_bytes(b"{}")
                cred.chmod(0o600)
            exit_code = int(mode == ("signin-failed" if for_login else "status-failed"))
            return payload, exit_code, None, None

        def billing_prompt(_prompt):
            if mode == "billing-interrupt":
                raise KeyboardInterrupt
            if mode == "billing-decline":
                return ""
            return "yes"

        with (
            tempfile.TemporaryDirectory(prefix="oc-notice-", dir=profile_tmp_root) as td,
            tempfile.TemporaryDirectory(prefix="oc-notice-", dir=tmp_root) as runtime_td,
            tempfile.TemporaryFile(dir=td) as tty,
        ):
            base = Path(td)
            runtime_root = Path(runtime_td)
            manager = t2c_profiles.ClaudeProfileManager(
                home_dir=base, state_root=base / "state", sandbox_root=base / "sandbox",
                allow_closed_live_route_for_testing=True,
            )
            install = _make_fake_install(base)
            deps = t2c_connect.SigninRuntimeDeps(
                open_tty_fn=lambda: os.dup(tty.fileno()),
                preflight_fn=lambda *_args, **_kwargs: None,
                probe_version_fn=lambda _bin, pin, **_kwargs: ("2.1.355", pin.tree_sha256),
                passwd_home_fn=lambda: str(base), runtime_tmp_root=runtime_root,
            )
            runner = t2c_connect.make_interactive_auth_runner(
                label="work", state_root=manager.state_root, sandbox_root=manager.sandbox_root,
                allow_closed_live_route_for_testing=True, deps=deps,
            )
            stdout, stderr = io.StringIO(), io.StringIO()
            with (
                patch.object(cli_entry, "load_cli", return_value=t2c_profiles),
                patch.object(t2c_profiles, "_default_billing_tty_prompt_fn", side_effect=billing_prompt),
                patch.object(t2c_connect, "_run_confined_step_with_marker", side_effect=run_step),
                patch.object(t2c_connect, "_run_login_relay_loop", side_effect=read_login),
                patch.object(t2c_connect, "_read_bounded_auth_status_streams", side_effect=read_status),
                patch.object(t2c_connect, "_verify_post_run_state"),
            ):
                result = cli_entry.run(
                    ["local", "connect", "work", "--install-root", str(install)],
                    stdout=stdout, stderr=stderr, manager_factory=lambda: manager, auth_runner=runner,
                    allow_closed_live_route_for_testing=True,
                )

            notice = "The sign-in may still be listed in your Anthropic account. You can remove it there."
            lines = [f"oc-sandbox claude: {error}"] if rc else []
            if rc and code_sent:
                lines.append(notice)
            self.assertEqual(result, rc, stderr.getvalue())
            self.assertEqual(stderr.getvalue().splitlines(), lines)
            self.assertNotIn(notice, stdout.getvalue())
            tty.seek(0)
            self.assertNotIn(notice.encode("ascii"), tty.read())
            self.assertEqual(sent_codes, [b"fake-code#state\n"] if code_sent else [b""])
            self.assertEqual((manager.profiles_root / "work").exists(), rc == 0)
            self.assertEqual(list(runtime_root.iterdir()), [])

    def test_signin_login_scans_scratch_after_reap(self):
        self._assert_signin_post_run_scan("login", "scratch")

    def test_signin_status_scans_workspace_after_reap(self):
        self._assert_signin_post_run_scan("status", "workspace")

    def test_signin_status_scans_config_after_reap(self):
        self._assert_signin_post_run_scan("status", "config")

    def _assert_signin_post_run_scan(self, phase, surface):
        from oc_claude import t2c_connect

        base = Path(self.enterContext(tempfile.TemporaryDirectory()))
        cfg, workspace, scratch = (base / name for name in ("config", "workspace", "scratch"))
        for directory in (cfg, workspace, scratch, scratch / "tmp", scratch / "runtime", scratch / "home"):
            directory.mkdir(mode=0o700)
        label = f"{phase}-{surface}"
        if surface == "workspace":
            (workspace / "fixture-artifact").touch()
        else:
            directory = cfg if surface == "config" else scratch / "tmp"
            (directory / "fixture-link").symlink_to("missing-target")

        plan = t2c_namespace.T2cNamespacePlan(
            unit=t2c_namespace.reserve_t2c_unit(), description="fixture", argv=(),
            workspace_dir=workspace, managed_settings_dir=base, etc_dir=base, scratch_dir=scratch,
            config_lock_path=cfg / "refresh.lock", post_execve_dumpable_note="fixture",
        )
        ctx = t2c_connect._SigninContext(
            label=label, bin_dir=base, cfg_dir=cfg, locks_dir=base, sandbox_root=base,
            tree_sha256="a" * 64, entrypoint_relpath="claude", passwd_home=str(base), uid=os.getuid(),
            allow_closed_live_route_for_testing=True, deps=t2c_connect.SigninRuntimeDeps(),
        )
        if phase == "login":
            payload = ("https://claude.ai/oauth/authorize?fixture=1", b"", b"")
            run = t2c_connect._run_confined_auth_login
            kwargs = {"tty_fd": -1, "deadline": 0.0, "progress": t2c_profiles._SigninProgress()}
        else:
            payload = (
                b'{"loggedIn":true,"storedClaudeAiLogin":true,"authMethod":"claude.ai",'
                b'"apiProvider":"firstParty","apiKeySource":"none"}', b"",
            )
            run = t2c_connect._run_confined_auth_status
            kwargs = {"claude_version": t2c_launch.CLAUDE_WIRE_COUNT_VERSION}

        with (
            patch.object(t2c_connect, "_run_confined_step_with_marker", return_value=(payload, 0, plan, None)),
            self.assertRaises(t2c_profiles.ClaudeProfileError) as refused,
        ):
            run(ctx, ns_root=base, **kwargs)
        self.assertEqual(refused.exception.code, "post_run_state_anomaly")
        self.assertEqual(
            str(refused.exception),
            f"Claude sign-in post-run scan detected an unexpected workspace, scratch, or config artifact for '{label}'.",
        )

    def test_signin_r2_interleaved_streams_post_run_scan_tail_invalid_grant_and_edge_branches(self) -> None:
        """Regressions for interleaved stdout/stderr URL relay, F5 post-run scan rollback, tail/stdout invalid_grant, and complete branch coverage."""
        import errno
        import pty
        import subprocess
        from types import SimpleNamespace
        from oc_claude import t2c_connect, t2c_launch, t2c_namespace, t2c_preflight

        def _make_plan(ns_root: Path, cfg_dir: Path) -> t2c_namespace.T2cNamespacePlan:
            ws, ms, et, sc = ns_root / "empty", ns_root / "managed", ns_root / "etc", ns_root / "scratch"
            for d in (ws, ms, et, sc, sc / "tmp", sc / "runtime", sc / "home"):
                d.mkdir(parents=True, exist_ok=True, mode=0o700)
            return t2c_namespace.T2cNamespacePlan(
                unit=t2c_namespace.reserve_t2c_unit(), description="test",
                argv=("/usr/bin/systemd-run", "--property=UMask=0077", "--", "/usr/bin/bwrap"),
                workspace_dir=ws, managed_settings_dir=ms, etc_dir=et, scratch_dir=sc,
                config_lock_path=cfg_dir / "refresh.lock", post_execve_dumpable_note="test",
            )

        class _Ctrl:
            def __init__(self, post_reap_refusal=None, proc_ref=None):
                self._post_reap_refusal = post_reap_refusal
                self._proc_ref = proc_ref

            def consume_egress_refusal(self):
                if self._post_reap_refusal is not None and (self._proc_ref is None or self._proc_ref.poll() is not None):
                    val = self._post_reap_refusal
                    self._post_reap_refusal = None
                    return val
                return None

            def close(self):
                return None

        with tempfile.TemporaryDirectory(prefix="oc-t2c-edges-") as td:
            base = Path(td)
            sb = base / "opencode-sandbox"
            sb.mkdir(mode=0o700)
            inst = _make_fake_install(base)
            state_dir = base / "state"
            short_base = Path("/tmp") / f"oc-ed-{secrets.token_hex(4)}"
            short_base.mkdir(mode=0o700)
            m_fd, s_fd = pty.openpty()
            stop_drain2 = threading.Event()
            def _drain_pty2():
                while not stop_drain2.is_set():
                    try:
                        rlist, _, _ = __import__("select").select([m_fd], [], [], 0.02)
                        if rlist:
                            os.read(m_fd, 4096)
                    except OSError:
                        break
            drainer2 = threading.Thread(target=_drain_pty2, daemon=True)
            drainer2.start()
            try:
                mgr = t2c_profiles.ClaudeProfileManager(
                    home_dir=base, sandbox_root=sb, state_root=state_dir, allow_closed_live_route_for_testing=True,
                )

                # Closed route & invalid label guards
                with self.assertRaises(t2c_profiles.ClaudeProfileError) as e_cl:
                    t2c_connect.run_interactive_claude_signin(
                        label="a", bin_dir=inst, cfg_dir=base, state_root=state_dir, sandbox_root=sb,
                        allow_closed_live_route_for_testing=False,
                    )
                self.assertEqual(e_cl.exception.code, "claude_live_route_closed")
                with self.assertRaises(t2c_profiles.ClaudeProfileError) as e_il:
                    t2c_connect.run_interactive_claude_signin(
                        label="BAD!", bin_dir=inst, cfg_dir=base, state_root=state_dir, sandbox_root=sb,
                        allow_closed_live_route_for_testing=True,
                    )
                self.assertEqual(e_il.exception.code, "invalid_label")

                # 1. Interleaved split-chunk stdout URL + concurrent stderr warning + trailing blank line immediate flush
                def _run_scenario(label: str, *, login_script: str, status_script: str, login_refusals=None, status_refusals=None, preflight_fn=None):
                    def _start(**kw):
                        ns_root, cfg_dir = kw["ns_root"], kw["claude_config_dir"]
                        plan = _make_plan(ns_root, cfg_dir)
                        is_login = tuple(kw["holder_argv"][1:]) == ("auth", "login")
                        raw_code = login_script if is_login else status_script
                        code = raw_code.replace("__CFG__", str(cfg_dir)).replace("__WS__", str(plan.workspace_dir)).replace("__SCR__", str(plan.scratch_dir))
                        proc = subprocess.Popen(
                            [sys.executable, "-c", code],
                            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                        )
                        ctrl = _Ctrl(login_refusals if is_login else status_refusals, proc_ref=proc)
                        def _kill():
                            if proc.poll() is None:
                                proc.kill()
                                proc.wait(timeout=3.0)
                        return proc, plan, ctrl, _kill

                    deps = t2c_connect.SigninRuntimeDeps(
                        open_tty_fn=lambda: os.dup(s_fd),
                        preflight_fn=preflight_fn or (lambda paths, sandbox_root: None),
                        probe_version_fn=lambda b, p, **kw: ("2.1.355", p.tree_sha256),
                        start_bridged_fn=_start,
                        read_secret_fn=lambda *a, **kw: bytearray(b"code-1#state-1"),
                        passwd_home_fn=lambda: str(base),
                        runtime_tmp_root=short_base,
                    )
                    runner = t2c_connect.make_interactive_auth_runner(
                        label=label, state_root=mgr.state_root, sandbox_root=mgr.sandbox_root,
                        allow_closed_live_route_for_testing=True, deps=deps,
                    )
                    with patch.object(t2c_profiles, "_default_billing_tty_prompt_fn", return_value="y"):
                        return mgr.connect(label, install_root=inst, auth_runner=runner, stream=io.StringIO())

                ok_status = (
                    "import json, sys; sys.stdout.write(json.dumps("
                    "{'loggedIn': True, 'storedClaudeAiLogin': True, 'authMethod': 'claude.ai', "
                    "'apiProvider': 'firstParty', 'apiKeySource': 'none'})); sys.stdout.flush()"
                )
                interleaved_login = (
                    "import os, pathlib, sys, time\n"
                    "sys.stdout.write('https://claude.ai/oauth/auth'); sys.stdout.flush()\n"
                    "sys.stderr.write('stderr-warning-mid-url\\n'); sys.stderr.flush()\n"
                    "time.sleep(0.02)\n"
                    "sys.stdout.write('orize?client_id=1\\n&state=2\\n\\n'); sys.stdout.flush()\n"
                    "sys.stdin.readline()\n"
                    "p = pathlib.Path('__CFG__') / '.credentials.json'; p.write_text('{\"t\":1}\\n'); os.chmod(p, 0o600)\n"
                )
                with (
                    patch.object(t2c_connect, "verify_signin_claude_version", wraps=t2c_connect.verify_signin_claude_version) as verify_version,
                    patch.object(t2c_connect, "_cleanup_oauth_refresh_lock", wraps=t2c_connect._cleanup_oauth_refresh_lock) as clean_lock,
                    patch.object(t2c_connect, "verify_credentials_file_lstat", wraps=t2c_connect.verify_credentials_file_lstat) as verify_credentials,
                ):
                    rec_il = _run_scenario("interleave", login_script=interleaved_login, status_script=ok_status)
                self.assertEqual(verify_version.call_count, 1)
                self.assertEqual(clean_lock.call_count, 3)
                self.assertEqual(verify_credentials.call_count, 2)
                self.assertEqual(rec_il.state, "ready")

                # 2. F5 post-run state scan anomaly on auth login (symlink & 0000 scratch dir!) AND on auth status -> rolls back before commit & cleans 0000 dir!
                login_plant_symlink = (
                    "import os, pathlib, sys\n"
                    "sys.stdout.write('https://claude.ai/oauth/authorize?a=1\\n'); sys.stdout.flush(); sys.stdin.readline()\n"
                    "p = pathlib.Path('__CFG__') / '.credentials.json'; p.write_text('{\"t\":1}\\n'); os.chmod(p, 0o600)\n"
                    "os.symlink('/etc/passwd', pathlib.Path('__SCR__') / 'tmp' / 'bad-link')\n"
                )
                with self.assertRaises(t2c_profiles.ClaudeProfileError) as e_s1:
                    _run_scenario("anom-login", login_script=login_plant_symlink, status_script=ok_status)
                self.assertEqual(e_s1.exception.code, "post_run_state_anomaly")
                self.assertFalse((mgr.profiles_root / "anom-login").exists())

                login_plant_0000 = (
                    "import os, pathlib, sys\n"
                    "sys.stdout.write('https://claude.ai/oauth/authorize?a=1\\n'); sys.stdout.flush(); sys.stdin.readline()\n"
                    "p = pathlib.Path('__CFG__') / '.credentials.json'; p.write_text('{\"t\":1}\\n'); os.chmod(p, 0o600)\n"
                    "d0 = pathlib.Path('__SCR__') / 'tmp' / 'ro000'; d0.mkdir(mode=0o700); (d0 / 'f').write_text('y'); os.chmod(d0, 0o000)\n"
                )
                with self.assertRaises(t2c_profiles.ClaudeProfileError) as e_s0:
                    _run_scenario("anom-0000", login_script=login_plant_0000, status_script=ok_status)
                self.assertEqual(e_s0.exception.code, "post_run_state_anomaly")
                self.assertFalse((mgr.profiles_root / "anom-0000").exists())
                # 0000 dir was still removed cleanly by fd-relative chmod-before-unlink!
                self.assertEqual(list(short_base.iterdir()), [])

                ok_login = (
                    "import os, pathlib, sys\n"
                    "sys.stdout.write('https://claude.ai/oauth/authorize?a=1\\n'); sys.stdout.flush(); sys.stdin.readline()\n"
                    "p = pathlib.Path('__CFG__') / '.credentials.json'; p.write_text('{\"t\":1}\\n'); os.chmod(p, 0o600)\n"
                )
                status_plant_symlink = (
                    "import os, pathlib, json, sys\n"
                    "os.symlink('/etc/passwd', pathlib.Path('__SCR__') / 'tmp' / 'bad-status-link')\n"
                    "sys.stdout.write(json.dumps({'loggedIn': True, 'storedClaudeAiLogin': True, "
                    "'authMethod': 'claude.ai', 'apiProvider': 'firstParty', 'apiKeySource': 'none'})); sys.stdout.flush()\n"
                )
                with self.assertRaises(t2c_profiles.ClaudeProfileError) as e_s2:
                    _run_scenario("anom-status", login_script=ok_login, status_script=status_plant_symlink)
                self.assertEqual(e_s2.exception.code, "post_run_state_anomaly")
                self.assertFalse((mgr.profiles_root / "anom-status").exists())

                # 3. P2-3 invalid_grant beyond 16 KiB of stderr AND on stdout on non-zero exit (login & status)
                login_tail_ig = (
                    "import sys; sys.stdout.write('https://claude.ai/oauth/authorize?a=1\\n'); sys.stdout.flush(); "
                    "sys.stdin.readline(); sys.stderr.write(('n' * 20000) + ' invalid_grant\\n'); sys.exit(1)"
                )
                with self.assertRaises(t2c_profiles.ClaudeProfileError) as e_ig1:
                    _run_scenario("ig-tail", login_script=login_tail_ig, status_script=ok_status)
                self.assertEqual(e_ig1.exception.code, "invalid_grant_reauth_required")

                login_stdout_ig = (
                    "import sys; sys.stdout.write('https://claude.ai/oauth/authorize?a=1\\n'); sys.stdout.flush(); "
                    "sys.stdin.readline(); sys.stdout.write('error: invalid_grant\\n'); sys.exit(1)"
                )
                with self.assertRaises(t2c_profiles.ClaudeProfileError) as e_ig2:
                    _run_scenario("ig-out", login_script=login_stdout_ig, status_script=ok_status)
                self.assertEqual(e_ig2.exception.code, "invalid_grant_reauth_required")

                status_stdout_ig = "import sys; sys.stdout.write('invalid_grant'); sys.exit(1)"
                with self.assertRaises(t2c_profiles.ClaudeProfileError) as e_ig3:
                    _run_scenario("ig-sout", login_script=ok_login, status_script=status_stdout_ig)
                self.assertEqual(e_ig3.exception.code, "invalid_grant_reauth_required")

                status_err_fail = "import sys; sys.stderr.write('boom'); sys.exit(2)"
                with self.assertRaises(t2c_profiles.ClaudeProfileError) as e_sf:
                    _run_scenario("st-fail", login_script=ok_login, status_script=status_err_fail)
                self.assertEqual(e_sf.exception.code, "auth_status_failed")

                # 4. Missing auth URL, auth status >64 KiB cap, preflight failure, post-read egress refusals
                with self.assertRaises(t2c_profiles.ClaudeProfileError) as e_mu:
                    _run_scenario("no-url", login_script="import sys; sys.stdout.write('hello\\n')", status_script=ok_status)
                self.assertEqual(e_mu.exception.code, "missing_auth_url")

                with self.assertRaises(t2c_profiles.ClaudeProfileError) as e_big:
                    _run_scenario("big-st", login_script=ok_login, status_script="import sys; sys.stdout.write('x' * 70000)")
                self.assertEqual(e_big.exception.code, "invalid_auth_status")

                def _bad_pre(_paths, *, sandbox_root):
                    raise t2c_preflight.WorkstationClaudePreflightError("claude_systemd_bus_unavailable", "no bus", "start systemd")
                with self.assertRaises(t2c_profiles.ClaudeProfileError) as e_pf:
                    _run_scenario("bad-pf", login_script=ok_login, status_script=ok_status, preflight_fn=_bad_pre)
                self.assertEqual(e_pf.exception.code, "claude_systemd_bus_unavailable")

                # Post-read egress refusals on login and status
                with self.assertRaises(t2c_profiles.ClaudeProfileError) as e_pr1:
                    _run_scenario("pr-log", login_script=ok_login, status_script=ok_status, login_refusals=("bad.host", "x"))
                self.assertEqual(e_pr1.exception.code, "claude_egress_refused")
                with self.assertRaises(t2c_profiles.ClaudeProfileError) as e_pr2:
                    _run_scenario("pr-st", login_script=ok_login, status_script=ok_status, status_refusals=("bad2.host", "x"))
                self.assertEqual(e_pr2.exception.code, "claude_egress_refused")

                # 5. Direct helper edge branches for 100% branch coverage on t2c_connect.py
                # _flush_partial_login_tail with pending_url_lines + tail_text AND pending_url_lines alone AND tail_text alone
                t_u = t2c_connect.AuthUrlTracker()
                pend: list[str] = ["https://claude.ai/oauth/auth"]
                lb = bytearray(b"orize?x=1")
                t2c_connect._flush_partial_login_tail(line_buf=lb, pending_url_lines=pend, tracker=t_u, tty_fd=s_fd)
                self.assertEqual(t_u.seen_url, "https://claude.ai/oauth/authorize?x=1")
                pend2: list[str] = ["https://claude.ai/oauth/authorize?x=1"]
                t2c_connect._flush_partial_login_tail(line_buf=bytearray(), pending_url_lines=pend2, tracker=t_u, tty_fd=s_fd)
                t2c_connect._flush_partial_login_tail(line_buf=bytearray(b"tail"), pending_url_lines=[], tracker=t_u, tty_fd=s_fd)
                t2c_connect._flush_partial_login_tail(line_buf=bytearray(), pending_url_lines=[], tracker=t_u, tty_fd=s_fd)
                # _handle_complete_login_line when continuation keeps ending with URL (stays pending)
                pend3: list[str] = ["https://claude.ai/oauth/auth"]
                t2c_connect._handle_complete_login_line(b"orize?x=1", pending_url_lines=pend3, tracker=t_u, tty_fd=s_fd)
                self.assertEqual(len(pend3), 2)

                # _send_paste_code_to_child OSError zeroes code_buf
                class _BrokenStdin:
                    def write(self, _d):
                        raise OSError("broken pipe")
                    def flush(self):
                        return None
                    def close(self):
                        return None
                sec_b = bytearray(b"secret")
                with self.assertRaises(t2c_profiles.ClaudeProfileError) as e_sp:
                    t2c_connect._send_paste_code_to_child(SimpleNamespace(stdin=_BrokenStdin()), sec_b)  # type: ignore[arg-type]
                self.assertEqual(e_sp.exception.code, "signin_failed")
                self.assertEqual(bytes(sec_b), b"\x00" * 6)

                # _handle_login_stream_read: InterruptedError, EIO, other OSError, sanitized-to-empty chunk, non-empty flush tail on EOF
                st_line = t2c_connect._StreamLineState(t2c_connect.TerminalOutputSanitizer(), bytearray(), [], bytearray())
                with patch.object(t2c_connect.os, "read", side_effect=InterruptedError()):
                    self.assertTrue(t2c_connect._handle_login_stream_read(0, st_line))
                with patch.object(t2c_connect.os, "read", return_value=b"\x00\x07"):
                    self.assertTrue(t2c_connect._handle_login_stream_read(0, st_line))
                with patch.object(t2c_connect.os, "read", side_effect=OSError(errno.EIO, "eio")):
                    self.assertFalse(t2c_connect._handle_login_stream_read(0, st_line))
                with patch.object(t2c_connect.os, "read", side_effect=OSError(errno.EBADF, "badf")):
                    with self.assertRaises(OSError):
                        t2c_connect._handle_login_stream_read(0, st_line)
                # EOF with pending incomplete UTF-8 byte in sanitizer triggers flush tail append
                st_line.sanitizer.feed(b"\xe2")
                class _FakeSel:
                    def unregister(self, _fd):
                        return None
                st_relay = t2c_connect._LoginRelayState(st_line, t2c_connect._StreamLineState(t2c_connect.TerminalOutputSanitizer(), bytearray(), [], bytearray()), t2c_connect.AuthUrlTracker())
                with patch.object(t2c_connect.os, "read", return_value=b""):
                    t2c_connect._process_login_events(_FakeSel(), [(SimpleNamespace(fd=1, data="out"), 1)], st_relay)  # type: ignore[arg-type]
                self.assertTrue(st_line.tail_capture)

                # _read_auth_status_fd: InterruptedError, EIO, other OSError; _read_bounded_auth_status_streams: InterruptedError select/read & no-stdin
                with patch.object(t2c_connect.os, "read", side_effect=InterruptedError()):
                    self.assertIsNone(t2c_connect._read_auth_status_fd(0))
                with patch.object(t2c_connect.os, "read", side_effect=OSError(errno.EIO, "eio")):
                    self.assertEqual(t2c_connect._read_auth_status_fd(0), b"")
                with patch.object(t2c_connect.os, "read", side_effect=OSError(errno.EBADF, "badf")):
                    with self.assertRaises(OSError):
                        t2c_connect._read_auth_status_fd(0)
                r_out, w_out = os.pipe()
                r_err, w_err = os.pipe()
                os.write(w_out, b'{"ok":1}')
                os.close(w_out)
                os.close(w_err)
                fake_st_proc = SimpleNamespace(stdin=None, stdout=os.fdopen(r_out, "rb", buffering=0), stderr=os.fdopen(r_err, "rb", buffering=0))
                sel_calls = [0]
                real_sel = t2c_connect.selectors.DefaultSelector.select
                def _intr_sel(self_s, timeout=None):
                    sel_calls[0] += 1
                    if sel_calls[0] == 1:
                        raise InterruptedError()
                    return real_sel(self_s, timeout=timeout)
                rd_calls = [0]
                real_rd_as = t2c_connect._read_auth_status_fd
                def _none_rd(fd):
                    rd_calls[0] += 1
                    if rd_calls[0] == 1:
                        return None
                    return real_rd_as(fd)
                try:
                    with (
                        patch.object(t2c_connect.selectors.DefaultSelector, "select", _intr_sel),
                        patch.object(t2c_connect, "_read_auth_status_fd", side_effect=_none_rd),
                    ):
                        got_o, got_e = t2c_connect._read_bounded_auth_status_streams(
                            proc=fake_st_proc, control_srv=_Ctrl(), kill_fn=lambda: None,  # type: ignore[arg-type]
                        )
                    self.assertEqual(got_o, b'{"ok":1}')
                    self.assertEqual(got_e, b"")
                finally:
                    t2c_connect._close_proc_pipes(fake_st_proc)  # type: ignore[arg-type]

                # Login relay loop InterruptedError select retry
                r_lo, w_lo = os.pipe()
                r_le, w_le = os.pipe()
                os.close(w_lo)
                os.close(w_le)
                fake_l_proc = SimpleNamespace(stdin=None, stdout=os.fdopen(r_lo, "rb", buffering=0), stderr=os.fdopen(r_le, "rb", buffering=0), poll=lambda: 0)
                lsel = [0]
                def _intr_lsel(self_s, timeout=None):
                    lsel[0] += 1
                    if lsel[0] == 1:
                        raise InterruptedError()
                    return real_sel(self_s, timeout=timeout)
                try:
                    with patch.object(t2c_connect.selectors.DefaultSelector, "select", _intr_lsel):
                        u_seen, _ob, _eb = t2c_connect._run_login_relay_loop(
                            proc=fake_l_proc, control_srv=_Ctrl(), kill_fn=lambda: None, tty_fd=s_fd,  # type: ignore[arg-type]
                            read_secret_fn=lambda *a, **kw: bytearray(b"x#y"), deadline=t2c_connect._signin_clock() + 10.0,
                        )
                    self.assertIsNone(u_seen)
                finally:
                    t2c_connect._close_proc_pipes(fake_l_proc)  # type: ignore[arg-type]

                # Marker write failure, marker remove failure, and connect_ns_root cleanup failure (both standalone & unwinding)
                with patch.object(
                    t2c_connect, "create_profile_run_open_marker",
                    side_effect=t2c_launch.T2cRefusal("run_marker_write_failed", direction="host", message_type="namespace"),
                ):
                    with self.assertRaises(t2c_profiles.ClaudeProfileError) as e_mw:
                        _run_scenario("mk-fail", login_script=ok_login, status_script=ok_status)
                    self.assertEqual(e_mw.exception.code, "run_marker_write_failed")
                with patch.object(t2c_connect, "remove_profile_run_open_marker", return_value=False):
                    with self.assertRaises(t2c_profiles.ClaudeProfileError) as e_mr:
                        _run_scenario("mr-fail", login_script=ok_login, status_script=ok_status)
                    self.assertEqual(e_mr.exception.code, "run_marker_remove_failed")
                    t2c_namespace.remove_profile_run_open_marker(mgr.locks_root, "mr-fail")
                with patch.object(t2c_connect, "_remove_private_dir_tree", return_value=False):
                    with self.assertRaises(t2c_profiles.ClaudeProfileError) as e_cf1:
                        _run_scenario("cl-fail1", login_script=ok_login, status_script=ok_status)
                    self.assertEqual(e_cf1.exception.code, "signin_cleanup_failed")
                    err_cap = io.StringIO()
                    with patch.object(t2c_connect.sys, "stderr", err_cap):
                        with self.assertRaises(t2c_profiles.ClaudeProfileError) as e_cf2:
                            _run_scenario("cl-fail2", login_script="import sys; sys.exit(1)", status_script=ok_status)
                    self.assertEqual(e_cf2.exception.code, "signin_failed")
                    self.assertIn("failed to remove temporary sign-in runtime directory", err_cap.getvalue())

                # _ensure_step_process_reaped with has_unit=False and already-exited proc
                p_done = SimpleNamespace(poll=lambda: 0, wait=lambda timeout=None: 0, stdin=None, stdout=None, stderr=None)
                self.assertEqual(t2c_connect._ensure_step_process_reaped(p_done, lambda: None, has_unit=False), 0)  # type: ignore[arg-type]
                # _check_run_open_marker_for_profile damaged existing profile refusal branch (already in pkg2c; verify message)
                dmg_lbl = "dmg-mk"
                dmg_dir = mgr.profiles_root / dmg_lbl
                dmg_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
                (dmg_dir / "profile.json").write_text("not-json", encoding="utf-8")
                t2c_namespace.create_profile_run_open_marker(mgr.locks_root, dmg_lbl, launch_id="1" * 32)
                with self.assertRaises(t2c_profiles.ClaudeProfileError) as e_dm:
                    mgr.connect(dmg_lbl, install_root=inst, auth_runner=lambda b, c: t2c_profiles.AuthStatusResult("2.1.355", "claude"), stream=io.StringIO())
                self.assertIn(f"oc-sandbox claude disconnect {dmg_lbl}", str(e_dm.exception))
                self.assertEqual(mgr.disconnect(dmg_lbl, confirm_fn=lambda _p: True, stream=io.StringIO()), 0)
                # Symlinked profile dir -> profile_not_found; tampered symlink marker -> untrusted_run_marker
                sym_lbl = "sym-prof"
                os.symlink(str(base), mgr.profiles_root / sym_lbl)
                with self.assertRaises(t2c_profiles.ClaudeProfileError) as e_sp2:
                    mgr.disconnect(sym_lbl, confirm_fn=lambda _p: True, stream=io.StringIO())
                self.assertEqual(e_sp2.exception.code, "profile_not_found")
                (mgr.profiles_root / sym_lbl).unlink()
                bad_mk_lbl = "bad-mk"
                os.symlink("/etc/passwd", mgr.locks_root / f"{bad_mk_lbl}.run-open")
                with self.assertRaises(t2c_profiles.ClaudeProfileError) as e_bm:
                    mgr.disconnect(bad_mk_lbl, confirm_fn=lambda _p: True, stream=io.StringIO())
                self.assertEqual(e_bm.exception.code, "untrusted_run_marker")
                (mgr.locks_root / f"{bad_mk_lbl}.run-open").unlink()
            finally:
                stop_drain2.set()
                drainer2.join(timeout=2.0)
                os.close(m_fd)
                os.close(s_fd)
                t2c_connect._remove_private_dir_tree(short_base)

    def test_signin_r3_devbox_sticky_tmp_ancestor_custody_and_strict_state_walk(self) -> None:
        """P1 regression (devbox /tmp uid 65534): sticky /tmp allowed ONLY as ancestor of short runtime root."""
        import stat
        from oc_claude import t2c_connect

        uid = os.getuid()
        tmp_path = Path("/", "tmp")
        var_tmp_path = Path("/", "var", "tmp")
        sb = Path("/", "home", "user", "opencode-sandbox")
        real_lstat = Path.lstat
        real_fstat = os.fstat
        real_os_open = os.open

        def _mk_stat(st_mode: int, st_uid: int) -> os.stat_result:
            return os.stat_result((st_mode, 1, 1, 1, st_uid, st_uid, 0, 0, 0, 0))

        # 1. Owner 65534 with sticky bit on /tmp PASSES for _create_short_connect_ns_root (direct /tmp AND /tmp/<sub>)
        with tempfile.TemporaryDirectory(prefix="oc-r3-base-", dir=str(tmp_path)) as sub_td:
            sub_base = Path(sub_td)
            opened_flags: list[tuple[object, int, int | None]] = []

            def _lstat_tmp_nobody_sticky(self_p: Path) -> os.stat_result:
                if self_p == tmp_path:
                    return _mk_stat(stat.S_IFDIR | 0o1777, 65534)
                return real_lstat(self_p)

            def _fstat_tmp_nobody_sticky(fd: int) -> os.stat_result:
                st = real_fstat(fd)
                tmp_real = real_lstat(tmp_path)
                if (st.st_dev, st.st_ino) == (tmp_real.st_dev, tmp_real.st_ino):
                    return _mk_stat(stat.S_IFDIR | 0o1777, 65534)
                return st

            def _track_open(path, flags, *args, **kwargs):
                opened_flags.append((path, flags, kwargs.get("dir_fd")))
                return real_os_open(path, flags, *args, **kwargs)

            with (
                patch.object(Path, "lstat", _lstat_tmp_nobody_sticky),
                patch.object(t2c_connect.os, "fstat", side_effect=_fstat_tmp_nobody_sticky),
                patch.object(t2c_connect.os, "open", side_effect=_track_open),
            ):
                ns_direct = t2c_connect._create_short_connect_ns_root(tmp_path, sandbox_root=sb, uid=uid)
                try:
                    self.assertEqual(ns_direct.parent, tmp_path)
                    st_ns = real_lstat(ns_direct)
                    self.assertTrue(stat.S_ISDIR(st_ns.st_mode))
                    self.assertEqual(st_ns.st_uid, uid)
                    self.assertEqual(stat.S_IMODE(st_ns.st_mode), 0o700)
                    # Verify child was opened with O_NOFOLLOW through parent dir_fd
                    child_opens = [
                        (f, dfd) for (p, f, dfd) in opened_flags
                        if p == ns_direct.name and dfd is not None
                    ]
                    self.assertEqual(len(child_opens), 1)
                    self.assertTrue(bool(child_opens[0][0] & os.O_NOFOLLOW))
                finally:
                    self.assertTrue(t2c_connect._remove_private_dir_tree(ns_direct))

                ns_nested = t2c_connect._create_short_connect_ns_root(sub_base, sandbox_root=sb, uid=uid)
                try:
                    self.assertEqual(ns_nested.parent, sub_base)
                    self.assertEqual(stat.S_IMODE(real_lstat(ns_nested).st_mode), 0o700)
                finally:
                    self.assertTrue(t2c_connect._remove_private_dir_tree(ns_nested))

            # 2. Strict state/profile walk STILL refuses /tmp owned by 65534+sticky (allow_sticky_tmp_ancestor=False)
            with patch.object(Path, "lstat", _lstat_tmp_nobody_sticky):
                with self.assertRaises(t2c_profiles.ClaudeProfileError) as e_strict:
                    t2c_profiles._verify_trusted_ancestor_walk(
                        sub_base / "state", sandbox_root=sb, uid=uid,
                    )
                self.assertEqual(e_strict.exception.code, "untrusted_owner")

                # 3. /tmp as the TARGET itself is NEVER allowed (even with allow_sticky_tmp_ancestor=True)
                with self.assertRaises(t2c_profiles.ClaudeProfileError) as e_target_nobody:
                    t2c_profiles._verify_trusted_ancestor_walk(
                        tmp_path, sandbox_root=sb, uid=uid, allow_sticky_tmp_ancestor=True,
                    )
                self.assertEqual(e_target_nobody.exception.code, "untrusted_owner")

        # 4. /tmp as target with owner 0 + sticky is also refused when allow_sticky_tmp_ancestor=True
        def _lstat_override(overrides: dict[Path, os.stat_result]):
            def _fn(self_p: Path) -> os.stat_result:
                if self_p in overrides:
                    return overrides[self_p]
                return real_lstat(self_p)
            return _fn

        with patch.object(Path, "lstat", _lstat_override({tmp_path: _mk_stat(stat.S_IFDIR | 0o1777, 0)})):
            with self.assertRaises(t2c_profiles.ClaudeProfileError) as e_target_root:
                t2c_profiles._verify_trusted_ancestor_walk(
                    tmp_path, sandbox_root=sb, uid=uid, allow_sticky_tmp_ancestor=True,
                )
            self.assertEqual(e_target_root.exception.code, "writable_ancestor")

        # 5. Negative cases: missing sticky (65534 and 0), another uid (1234), another path (/var/tmp with 65534 or 0), symlink
        other_uid = 1234 if uid != 1234 else 2345
        negative_cases = [
            ("nobody_no_sticky_777", tmp_path, {tmp_path: _mk_stat(stat.S_IFDIR | 0o0777, 65534)}, "untrusted_owner"),
            ("nobody_no_sticky_755", tmp_path, {tmp_path: _mk_stat(stat.S_IFDIR | 0o0755, 65534)}, "untrusted_owner"),
            ("root_no_sticky_777", tmp_path, {tmp_path: _mk_stat(stat.S_IFDIR | 0o0777, 0)}, "writable_ancestor"),
            ("other_uid_sticky", tmp_path, {tmp_path: _mk_stat(stat.S_IFDIR | 0o1777, other_uid)}, "untrusted_owner"),
            (
                "other_path_nobody_sticky",
                var_tmp_path,
                {Path("/", "var"): _mk_stat(stat.S_IFDIR | 0o0755, 0), var_tmp_path: _mk_stat(stat.S_IFDIR | 0o1777, 65534)},
                "untrusted_owner",
            ),
            (
                "other_path_root_sticky",
                var_tmp_path,
                {Path("/", "var"): _mk_stat(stat.S_IFDIR | 0o0755, 0), var_tmp_path: _mk_stat(stat.S_IFDIR | 0o1777, 0)},
                "writable_ancestor",
            ),
            ("symlink_tmp_root", tmp_path, {tmp_path: _mk_stat(stat.S_IFLNK | 0o0777, 0)}, "symlink_in_path"),
            ("symlink_tmp_nobody", tmp_path, {tmp_path: _mk_stat(stat.S_IFLNK | 0o0777, 65534)}, "symlink_in_path"),
        ]
        for label_case, base_candidate, ov, expected_code in negative_cases:
            with self.subTest(case=label_case):
                with patch.object(Path, "lstat", _lstat_override(ov)):
                    with self.assertRaises(t2c_profiles.ClaudeProfileError) as e_neg:
                        t2c_connect._create_short_connect_ns_root(base_candidate, sandbox_root=sb, uid=uid)
                    self.assertEqual(e_neg.exception.code, expected_code)

        # 6. TOCTOU defense: fstat(base_fd) disagrees with lstat after open
        with (
            patch.object(Path, "lstat", _lstat_override({tmp_path: _mk_stat(stat.S_IFDIR | 0o1777, 65534)})),
            patch.object(t2c_connect.os, "fstat", return_value=_mk_stat(stat.S_IFDIR | 0o1777, other_uid)),
        ):
            with self.assertRaises(t2c_profiles.ClaudeProfileError) as e_toctou:
                t2c_connect._create_short_connect_ns_root(tmp_path, sandbox_root=sb, uid=uid)
            self.assertEqual(e_toctou.exception.code, "untrusted_owner")

        # 7. Same-class devbox /run/host/home -> var/home uid-65534 symlink in t2c_preflight
        from oc_claude import t2c_preflight

        run_host = Path("/", "run", "host")
        host_home_link = run_host / "home"
        host_twin_leaf = host_home_link / "user" / "bridge.py"
        other_link = run_host / "other"
        other_twin_leaf = other_link / "bridge.py"
        real_os_lstat = os.lstat

        def _os_lstat_override(overrides: dict[Path, os.stat_result]):
            def _fn(p):
                pp = Path(p)
                if pp in overrides:
                    return overrides[pp]
                if pp in (run_host, Path("/", "run"), Path("/")):
                    return _mk_stat(stat.S_IFDIR | 0o0755, 0)
                if pp in (host_home_link / "user", host_twin_leaf, other_twin_leaf):
                    return _mk_stat(stat.S_IFREG | 0o0644, uid)
                return real_os_lstat(p)
            return _fn

        # Exact /run/host/home -> var/home owned by uid 65534 passes ONLY with run_host_root=run_host
        with (
            patch.object(t2c_preflight.os, "lstat", side_effect=_os_lstat_override({host_home_link: _mk_stat(stat.S_IFLNK | 0o0777, 65534)})),
            patch.object(t2c_preflight.os, "readlink", return_value="var/home"),
        ):
            self.assertFalse(t2c_preflight._has_user_symlink_component(host_twin_leaf, run_host_root=run_host))
            self.assertTrue(t2c_preflight._has_user_symlink_component(host_twin_leaf))
            # Leaf symlink at /run/host/home itself is STILL refused
            self.assertTrue(t2c_preflight._has_user_symlink_component(host_home_link, run_host_root=run_host))
        # /run/host/home pointing elsewhere or unreadable readlink is STILL refused
        with (
            patch.object(t2c_preflight.os, "lstat", side_effect=_os_lstat_override({host_home_link: _mk_stat(stat.S_IFLNK | 0o0777, 65534)})),
            patch.object(t2c_preflight.os, "readlink", return_value="/etc"),
        ):
            self.assertTrue(t2c_preflight._has_user_symlink_component(host_twin_leaf, run_host_root=run_host))
        with (
            patch.object(t2c_preflight.os, "lstat", side_effect=_os_lstat_override({host_home_link: _mk_stat(stat.S_IFLNK | 0o0777, 65534)})),
            patch.object(t2c_preflight.os, "readlink", side_effect=OSError("boom")),
        ):
            self.assertTrue(t2c_preflight._has_user_symlink_component(host_twin_leaf, run_host_root=run_host))
        # Non-/run/host/home symlink under /run/host owned by 65534 is STILL refused
        with patch.object(t2c_preflight.os, "lstat", side_effect=_os_lstat_override({other_link: _mk_stat(stat.S_IFLNK | 0o0777, 65534)})):
            self.assertTrue(t2c_preflight._has_user_symlink_component(other_twin_leaf, run_host_root=run_host))
        # User-owned or other-uid symlink at /run/host/home is STILL refused
        for bad_uid in (uid, other_uid):
            with (
                patch.object(t2c_preflight.os, "lstat", side_effect=_os_lstat_override({host_home_link: _mk_stat(stat.S_IFLNK | 0o0777, bad_uid)})),
                patch.object(t2c_preflight.os, "readlink", return_value="var/home"),
            ):
                self.assertTrue(t2c_preflight._has_user_symlink_component(host_twin_leaf, run_host_root=run_host))

    def test_paste_code_shape_validation_retry_progress_and_zeroing(self) -> None:
        import pty
        import select
        from types import SimpleNamespace
        from oc_claude import t2c_connect

        # 1. Pure shape & prompt-line validators
        for bad_raw in (
            b"",
            b"a",
            b"a#",
            b"#a",
            b"nohash",
            b"a#b#c",
            b"a #b",
            b"a#\tb",
            b"a\x01#b",
            b"a\x7f#b",
            "caf\u00e9#state".encode("utf-8"),
        ):
            self.assertFalse(t2c_connect.is_valid_paste_code_shape(bytearray(bad_raw)), bad_raw)
        for good_raw in (b"a#b", b"CODE_123-abc#STATE_456.xyz"):
            self.assertTrue(t2c_connect.is_valid_paste_code_shape(bytearray(good_raw)), good_raw)
        self.assertTrue(t2c_connect.is_code_prompt_line("Paste code here if prompted > "))
        self.assertTrue(t2c_connect.is_code_prompt_line("\x1b[32mPaste code here if prompted > \x1b[0m"))
        self.assertFalse(t2c_connect.is_code_prompt_line("That doesn't look like the full code."))
        self.assertFalse(t2c_connect.is_code_prompt_line("Working..."))

        # Cover close_stdin=True branch in _send_paste_code_to_child
        closed_flag = [False]

        class _CloseStdin:
            def write(self, _d):
                return len(_d)

            def flush(self):
                return None

            def close(self):
                closed_flag[0] = True

        cb_close = bytearray(b"c1#s1")
        t2c_connect._send_paste_code_to_child(
            SimpleNamespace(stdin=_CloseStdin()), cb_close, close_stdin=True  # type: ignore[arg-type]
        )
        self.assertTrue(closed_flag[0])
        self.assertEqual(bytes(cb_close), b"\x00" * 5)

        class _Ctrl:
            def consume_egress_refusal(self):
                return None

            def close(self):
                return None

        def _drain_fd(fd: int) -> bytes:
            out = bytearray()
            while select.select([fd], [], [], 0.02)[0]:
                try:
                    chunk = os.read(fd, 4096)
                except OSError:
                    break
                if not chunk:
                    break
                out.extend(chunk)
            return bytes(out)

        # 2. Malformed codes rejected locally (never sent, zeroed immediately) + silent check never reprompts
        m_fd, s_fd = pty.openpty()
        try:
            # Direct call without on_text callback covers default on_text=None path on plain lines
            t2c_connect._handle_complete_login_line(
                b"plain info line", pending_url_lines=[], tracker=t2c_connect.AuthUrlTracker(), tty_fd=s_fd
            )
            _drain_fd(m_fd)
            script_shape_and_silence = (
                "import sys, time\n"
                "sys.stdout.write('https://claude.ai/oauth/authorize?opaque123\\n')\n"
                "sys.stdout.write('Paste code here if prompted > ')\n"
                "sys.stdout.flush()\n"
                "line = sys.stdin.readline().strip()\n"
                "assert line == 'GOOD1#STATE1', f'unexpected:{line!r}'\n"
                "time.sleep(0.35)\n"
                "sys.stdout.write('Done\\n')\n"
                "sys.stdout.flush()\n"
            )
            proc = subprocess.Popen(
                [sys.executable, "-IB", "-c", script_shape_and_silence],
                stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            )
            try:
                b1 = bytearray(b"missinghash")
                b2 = bytearray(b"has space#state")
                b3 = bytearray(b"GOOD1#STATE1")
                supplied = [b1, b2, b3]
                calls = [0]

                def _read_seq(*_a, **_kw):
                    idx = calls[0]
                    calls[0] += 1
                    return supplied[idx]

                seen_url, out_t, err_t = t2c_connect._run_login_relay_loop(
                    proc=proc, control_srv=_Ctrl(), kill_fn=proc.kill, tty_fd=s_fd,  # type: ignore[arg-type]
                    read_secret_fn=_read_seq, deadline=t2c_connect._signin_clock() + 10.0,
                )
                self.assertEqual(proc.wait(timeout=3.0), 0)
            finally:
                t2c_connect._close_proc_pipes(proc)
            tty_out = _drain_fd(m_fd)
            self.assertEqual(seen_url, "https://claude.ai/oauth/authorize?opaque123")
            self.assertEqual(calls[0], 3)
            self.assertEqual(bytes(b1), b"\x00" * len(b1))
            self.assertEqual(bytes(b2), b"\x00" * len(b2))
            self.assertEqual(bytes(b3), b"\x00" * len(b3))
            self.assertEqual(
                tty_out.count(b"That is not the whole code. Copy all of it, including the # in the middle."),
                2,
            )
            self.assertEqual(tty_out.count(b"Checking the code with Claude ..."), 1)
            for secret_b in (b"missinghash", b"has space#state", b"GOOD1#STATE1"):
                self.assertNotIn(secret_b, tty_out)
                self.assertNotIn(secret_b, out_t)
                self.assertNotIn(secret_b, err_t)

            # 3. Child reprompts with partial prompt line (no trailing newline), then accepts 2nd code
            script_reprompt_ok = (
                "import sys\n"
                "sys.stdout.write('https://claude.ai/oauth/authorize?opaque456\\n')\n"
                "sys.stdout.write('Paste code here if prompted > ')\n"
                "sys.stdout.flush()\n"
                "first = sys.stdin.readline().strip()\n"
                "assert first == 'TRY1#ST1', first\n"
                "sys.stdout.write('Invalid code. Try again.\\n')\n"
                "sys.stdout.write('Paste code here if prompted > ')\n"
                "sys.stdout.flush()\n"
                "second = sys.stdin.readline().strip()\n"
                "assert second == 'TRY2#ST2', second\n"
                "sys.stdout.write('Signed in\\n')\n"
                "sys.stdout.flush()\n"
            )
            proc2 = subprocess.Popen(
                [sys.executable, "-IB", "-c", script_reprompt_ok],
                stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            )
            try:
                r1 = bytearray(b"TRY1#ST1")
                r2 = bytearray(b"TRY2#ST2")
                r_seq = [r1, r2]
                r_calls = [0]

                def _read_r(*_a, **_kw):
                    idx = r_calls[0]
                    r_calls[0] += 1
                    return r_seq[idx]

                t2c_connect._run_login_relay_loop(
                    proc=proc2, control_srv=_Ctrl(), kill_fn=proc2.kill, tty_fd=s_fd,  # type: ignore[arg-type]
                    read_secret_fn=_read_r, deadline=t2c_connect._signin_clock() + 10.0,
                )
                self.assertEqual(proc2.wait(timeout=3.0), 0)
            finally:
                t2c_connect._close_proc_pipes(proc2)
            tty_out2 = _drain_fd(m_fd)
            self.assertEqual(r_calls[0], 2)
            self.assertEqual(bytes(r1), b"\x00" * len(r1))
            self.assertEqual(bytes(r2), b"\x00" * len(r2))
            self.assertEqual(tty_out2.count(b"Checking the code with Claude ..."), 2)
            for secret_b in (b"TRY1#ST1", b"TRY2#ST2"):
                self.assertNotIn(secret_b, tty_out2)

            # 4. End-to-end connect() rollback after 3 codes when child asks a 4th time (complete line with \n)
            with tempfile.TemporaryDirectory() as td, tempfile.TemporaryDirectory(prefix="oc-st-", dir="/tmp") as st_td:
                base = Path(td)
                os.chmod(base, 0o700)
                short_base = Path(st_td)
                os.chmod(short_base, 0o700)
                sb = base / "sandbox"
                sb.mkdir(mode=0o700)
                inst = base / "install"
                inst.mkdir(mode=0o700)
                (inst / "claude").write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
                os.chmod(inst / "claude", 0o755)
                mgr = t2c_profiles.ClaudeProfileManager(
                    home_dir=base, state_root=base / "state", sandbox_root=sb, allow_closed_live_route_for_testing=True,
                )
                script_exhaust = (
                    "import sys\n"
                    "sys.stdout.write('https://claude.ai/oauth/authorize?opaque789\\n')\n"
                    "sys.stdout.write('Paste code here if prompted > \\n')\n"
                    "sys.stdout.flush()\n"
                    "for _ in range(3):\n"
                    "    _ = sys.stdin.readline()\n"
                    "    sys.stdout.write('Code rejected.\\nPaste code here if prompted > \\n')\n"
                    "    sys.stdout.flush()\n"
                    "sys.stdin.readline()\n"
                )
                e_bufs = [bytearray(b"BAD1#ST1"), bytearray(b"BAD2#ST2"), bytearray(b"BAD3#ST3")]
                e_calls = [0]

                def _read_e(*_a, **_kw):
                    idx = e_calls[0]
                    e_calls[0] += 1
                    return e_bufs[idx]

                def _start_exhaust(**kw):
                    ns_root, cfg_dir = kw["ns_root"], kw["claude_config_dir"]
                    ws, ms, et, sc = ns_root / "empty", ns_root / "managed", ns_root / "etc", ns_root / "scratch"
                    for d in (ws, ms, et, sc, sc / "tmp", sc / "runtime", sc / "home"):
                        d.mkdir(parents=True, exist_ok=True, mode=0o700)
                    plan = t2c_namespace.T2cNamespacePlan(
                        unit=t2c_namespace.reserve_t2c_unit(), description="test",
                        argv=("/usr/bin/systemd-run", "--property=UMask=0077", "--", "/usr/bin/bwrap"),
                        workspace_dir=ws, managed_settings_dir=ms, etc_dir=et, scratch_dir=sc,
                        config_lock_path=cfg_dir / "refresh.lock", post_execve_dumpable_note="test",
                    )
                    p_ex = subprocess.Popen(
                        [sys.executable, "-IB", "-c", script_exhaust],
                        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                    )

                    def _kill_ex():
                        if p_ex.poll() is None:
                            p_ex.kill()
                            p_ex.wait(timeout=3.0)

                    return p_ex, plan, _Ctrl(), _kill_ex

                deps_ex = t2c_connect.SigninRuntimeDeps(
                    open_tty_fn=lambda: os.dup(s_fd),
                    preflight_fn=lambda _paths, sandbox_root: None,
                    probe_version_fn=lambda _b, p, **_kw: ("2.1.355", p.tree_sha256),
                    start_bridged_fn=_start_exhaust,
                    read_secret_fn=_read_e,
                    passwd_home_fn=lambda: str(base),
                    runtime_tmp_root=short_base,
                )
                runner_ex = t2c_connect.make_interactive_auth_runner(
                    label="exhaust3", state_root=mgr.state_root, sandbox_root=mgr.sandbox_root,
                    allow_closed_live_route_for_testing=True, deps=deps_ex,
                )
                with self.assertRaises(t2c_profiles.ClaudeProfileError) as e_ex:
                    mgr.connect("exhaust3", install_root=inst, auth_runner=runner_ex, stream=io.StringIO())
                self.assertEqual(e_ex.exception.code, "signin_code_attempts_exhausted")
                self.assertIn("3 confirmation code attempts", str(e_ex.exception))
                self.assertEqual(e_calls[0], 3)
                for b in e_bufs:
                    self.assertEqual(bytes(b), b"\x00" * len(b))
                self.assertFalse((mgr.profiles_root / "exhaust3").exists())
                tty_out3 = _drain_fd(m_fd)
                self.assertEqual(tty_out3.count(b"Checking the code with Claude ..."), 3)
                for secret_b in (b"BAD1#ST1", b"BAD2#ST2", b"BAD3#ST3"):
                    self.assertNotIn(secret_b, tty_out3)
                    self.assertNotIn(secret_b.decode("ascii"), str(e_ex.exception))
        finally:
            os.close(m_fd)
            os.close(s_fd)

    def test_paste_code_r2_pre_send_drain_late_prompt_and_url_block(self) -> None:
        import pty
        import select
        from types import SimpleNamespace
        from oc_claude import t2c_connect

        class _Ctrl:
            def consume_egress_refusal(self):
                return None

        def _drain_fd(fd: int) -> bytes:
            out = bytearray()
            while select.select([fd], [], [], 0.02)[0]:
                try:
                    chunk = os.read(fd, 4096)
                except OSError:
                    break
                if not chunk:
                    break
                out.extend(chunk)
            return bytes(out)

        # Zeroing still runs even when proc.stdin is None (assert inside try)
        zb = bytearray(b"s1#s2")
        with self.assertRaises(AssertionError):
            t2c_connect._send_paste_code_to_child(SimpleNamespace(stdin=None), zb)  # type: ignore[arg-type]
        self.assertEqual(bytes(zb), b"\x00" * len(zb))

        m_fd, s_fd = pty.openpty()
        try:
            # (a) Late initial prompt (> URL_SETTLE_DELAY_S) arrives while user is in read_secret_fn ->
            # pre-send drain clears it so valid 1st code succeeds with calls == 1 and child_rc == 0.
            script_a = (
                "import sys, time\n"
                "sys.stdout.write('https://claude.ai/oauth/authorize?opaqueA\\n')\n"
                "sys.stdout.flush()\n"
                "time.sleep(0.35)\n"
                "sys.stdout.write('Paste code here if prompted > ')\n"
                "sys.stdout.flush()\n"
                "code = sys.stdin.readline().strip()\n"
                "assert code == 'GOODA#STATEA', code\n"
                "time.sleep(0.25)\n"
                "sys.stdout.write('Login successful\\n')\n"
                "sys.stdout.flush()\n"
            )
            proc_a = subprocess.Popen(
                [sys.executable, "-IB", "-c", script_a],
                stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            )
            try:
                calls_a = [0]
                buf_a = bytearray(b"GOODA#STATEA")

                def _read_a(*_a, **kw):
                    calls_a[0] += 1
                    if calls_a[0] == 1:
                        time.sleep(0.45)
                        return buf_a
                    while not kw["is_child_done"]():
                        time.sleep(0.02)
                    raise AssertionError("spurious second prompt")

                seen_a, out_a, _err_a = t2c_connect._run_login_relay_loop(
                    proc=proc_a, control_srv=_Ctrl(), kill_fn=proc_a.kill, tty_fd=s_fd,  # type: ignore[arg-type]
                    read_secret_fn=_read_a, deadline=t2c_connect._signin_clock() + 10.0,
                )
                self.assertEqual(proc_a.wait(timeout=3.0), 0)
            finally:
                t2c_connect._close_proc_pipes(proc_a)
            _drain_fd(m_fd)
            self.assertEqual(seen_a, "https://claude.ai/oauth/authorize?opaqueA")
            self.assertEqual(calls_a[0], 1)
            self.assertEqual(bytes(buf_a), b"\x00" * len(buf_a))
            self.assertIn(b"Login successful", out_a)

            # (b) Prompt arrives right AFTER code #1 is written, triggering real read_secret_code_from_tty
            # for prompt #2; child exits 0 after 1.0s without needing a 2nd code -> no error, no rollback.
            script_b = (
                "import sys, time\n"
                "sys.stdout.write('https://claude.ai/oauth/authorize?opaqueB\\n')\n"
                "sys.stdout.write('Paste code here if prompted > ')\n"
                "sys.stdout.flush()\n"
                "code = sys.stdin.readline().strip()\n"
                "assert code == 'GOODB#STATEB', code\n"
                "sys.stdout.write('Paste code here if prompted > ')\n"
                "sys.stdout.flush()\n"
                "time.sleep(1.0)\n"
                "sys.stdout.write('Signed in cleanly\\n')\n"
                "sys.stdout.flush()\n"
            )
            proc_b = subprocess.Popen(
                [sys.executable, "-IB", "-c", script_b],
                stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            )
            stop_b = threading.Event()
            sent_b = [False]
            seen_pty_b = bytearray()

            def _feed_once_b():
                while not stop_b.is_set():
                    if select.select([m_fd], [], [], 0.02)[0]:
                        chunk = os.read(m_fd, 4096)
                        if chunk:
                            seen_pty_b.extend(chunk)
                            if (not sent_b[0]) and b"(input hidden) and press Enter: " in seen_pty_b:
                                sent_b[0] = True
                                os.write(m_fd, b"GOODB#STATEB\n")

            feeder_b = threading.Thread(target=_feed_once_b, daemon=True)
            feeder_b.start()
            try:
                seen_b, out_b, _err_b = t2c_connect._run_login_relay_loop(
                    proc=proc_b, control_srv=_Ctrl(), kill_fn=proc_b.kill, tty_fd=s_fd,  # type: ignore[arg-type]
                    read_secret_fn=t2c_connect.read_secret_code_from_tty, deadline=t2c_connect._signin_clock() + 10.0,
                )
                self.assertEqual(proc_b.wait(timeout=3.0), 0)
            finally:
                stop_b.set()
                feeder_b.join(timeout=3.0)
                t2c_connect._close_proc_pipes(proc_b)
            _drain_fd(m_fd)
            self.assertEqual(seen_b, "https://claude.ai/oauth/authorize?opaqueB")
            self.assertIn(b"Signed in cleanly", out_b)
            self.assertNotIn(b"GOODB#STATEB", seen_pty_b)

            # (c) Forbidden URL emitted while user is entering code -> pre-send drain refuses,
            # code is NEVER sent to stdin, and code_buf is zeroed.
            with tempfile.TemporaryDirectory() as td_c:
                marker_c = Path(td_c) / "received.txt"
                script_c = (
                    "import pathlib, select, sys, time\n"
                    "sys.stdout.write('https://claude.ai/oauth/authorize?opaqueC\\n')\n"
                    "sys.stdout.write('Paste code here if prompted > \\n')\n"
                    "sys.stdout.flush()\n"
                    "time.sleep(0.30)\n"
                    "sys.stdout.write('https://evil.example/phish\\n')\n"
                    "sys.stdout.flush()\n"
                    "if select.select([sys.stdin], [], [], 0.4)[0]:\n"
                    "    data = sys.stdin.readline()\n"
                    "    if data:\n"
                    f"        pathlib.Path({str(marker_c)!r}).write_text(data, encoding='utf-8')\n"
                )
                proc_c = subprocess.Popen(
                    [sys.executable, "-IB", "-c", script_c],
                    stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                )
                buf_c = bytearray(b"SECRETC#STATEC")
                read_c_called = [0]
                try:
                    def _read_c(*_a, **_kw):
                        read_c_called[0] += 1
                        time.sleep(0.45)
                        return buf_c

                    with self.assertRaises(t2c_profiles.ClaudeProfileError) as e_c:
                        t2c_connect._run_login_relay_loop(
                            proc=proc_c, control_srv=_Ctrl(), kill_fn=proc_c.kill, tty_fd=s_fd,  # type: ignore[arg-type]
                            read_secret_fn=_read_c, deadline=t2c_connect._signin_clock() + 10.0,
                        )
                    self.assertEqual(e_c.exception.code, "disallowed_auth_url")
                    proc_c.wait(timeout=3.0)
                finally:
                    if proc_c.poll() is None:
                        proc_c.kill()
                        proc_c.wait(timeout=3.0)
                    t2c_connect._close_proc_pipes(proc_c)
                _drain_fd(m_fd)
                self.assertEqual(read_c_called[0], 1)
                self.assertEqual(bytes(buf_c), b"\x00" * len(buf_c))
                self.assertFalse(marker_c.exists(), "Secret code must not be sent after forbidden URL")

            # (d) Post-send reprompt emitted immediately after a URL line (_flush_pending_url_block)
            script_d = (
                "import sys\n"
                "sys.stdout.write('https://claude.ai/oauth/authorize?opaqueD\\n')\n"
                "sys.stdout.write('Paste code here if prompted > ')\n"
                "sys.stdout.flush()\n"
                "first = sys.stdin.readline().strip()\n"
                "assert first == 'D1#S1', first\n"
                "sys.stdout.write('https://claude.ai/oauth/authorize?opaqueD\\nPaste code here if prompted > \\n')\n"
                "sys.stdout.flush()\n"
                "second = sys.stdin.readline().strip()\n"
                "assert second == 'D2#S2', second\n"
                "sys.stdout.write('OK-D\\n')\n"
                "sys.stdout.flush()\n"
            )
            proc_d = subprocess.Popen(
                [sys.executable, "-IB", "-c", script_d],
                stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            )
            try:
                d_bufs = [bytearray(b"D1#S1"), bytearray(b"D2#S2")]
                d_calls = [0]

                def _read_d(*_a, **_kw):
                    idx = d_calls[0]
                    d_calls[0] += 1
                    return d_bufs[idx]

                _u_d, out_d, _e_d = t2c_connect._run_login_relay_loop(
                    proc=proc_d, control_srv=_Ctrl(), kill_fn=proc_d.kill, tty_fd=s_fd,  # type: ignore[arg-type]
                    read_secret_fn=_read_d, deadline=t2c_connect._signin_clock() + 10.0,
                )
                self.assertEqual(proc_d.wait(timeout=3.0), 0)
            finally:
                t2c_connect._close_proc_pipes(proc_d)
            _drain_fd(m_fd)
            self.assertEqual(d_calls[0], 2)
            self.assertIn(b"OK-D", out_d)
            for b in d_bufs:
                self.assertEqual(bytes(b), b"\x00" * len(b))

            # (e) Edge branches for pre-send drain: child exits before code #1, child exits during
            # pre-send drain on prompt #2, and max_reads cap.
            script_e1 = (
                "import sys, time\n"
                "sys.stdout.write('https://claude.ai/oauth/authorize?opaqueE1\\n')\n"
                "sys.stdout.write('Paste code here if prompted > \\n')\n"
                "sys.stdout.flush()\n"
                "time.sleep(0.30)\n"
            )
            proc_e1 = subprocess.Popen(
                [sys.executable, "-IB", "-c", script_e1],
                stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            )
            buf_e1 = bytearray(b"E1#S1")
            try:
                def _read_e1(*_a, **_kw):
                    time.sleep(0.45)
                    return buf_e1

                with self.assertRaises(t2c_profiles.ClaudeProfileError) as e_e1:
                    t2c_connect._run_login_relay_loop(
                        proc=proc_e1, control_srv=_Ctrl(), kill_fn=proc_e1.kill, tty_fd=s_fd,  # type: ignore[arg-type]
                        read_secret_fn=_read_e1, deadline=t2c_connect._signin_clock() + 10.0,
                    )
                self.assertEqual(e_e1.exception.code, "signin_failed")
            finally:
                if proc_e1.poll() is None:
                    proc_e1.kill()
                proc_e1.wait(timeout=3.0)
                t2c_connect._close_proc_pipes(proc_e1)
            self.assertEqual(bytes(buf_e1), b"\x00" * len(buf_e1))

            script_e2 = (
                "import sys, time\n"
                "sys.stdout.write('https://claude.ai/oauth/authorize?opaqueE2\\n')\n"
                "sys.stdout.write('Paste code here if prompted > \\n')\n"
                "sys.stdout.flush()\n"
                "sys.stdin.readline()\n"
                "sys.stdout.write('Paste code here if prompted > ')\n"
                "sys.stdout.flush()\n"
                "time.sleep(0.25)\n"
            )
            proc_e2 = subprocess.Popen(
                [sys.executable, "-IB", "-c", script_e2],
                stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            )
            e2_bufs = [bytearray(b"E2A#S1"), bytearray(b"E2B#S2")]
            e2_calls = [0]
            try:
                def _read_e2(*_a, **_kw):
                    idx = e2_calls[0]
                    e2_calls[0] += 1
                    if idx == 1:
                        time.sleep(0.45)
                    return e2_bufs[idx]

                t2c_connect._run_login_relay_loop(
                    proc=proc_e2, control_srv=_Ctrl(), kill_fn=proc_e2.kill, tty_fd=s_fd,  # type: ignore[arg-type]
                    read_secret_fn=_read_e2, deadline=t2c_connect._signin_clock() + 10.0,
                )
            finally:
                if proc_e2.poll() is None:
                    proc_e2.kill()
                proc_e2.wait(timeout=3.0)
                t2c_connect._close_proc_pipes(proc_e2)
            self.assertEqual(proc_e2.returncode, 0)
            for b in e2_bufs:
                self.assertEqual(bytes(b), b"\x00" * len(b))

            # Direct _drain_pre_send_child_output max_reads cap branch
            r_cap, w_cap = os.pipe()
            os.write(w_cap, b"line1\n")
            sel_cap = t2c_connect.selectors.DefaultSelector()
            sel_cap.register(r_cap, t2c_connect.selectors.EVENT_READ, data="out")
            try:
                st_cap = t2c_connect._LoginRelayState(
                    t2c_connect._StreamLineState(t2c_connect.TerminalOutputSanitizer(), bytearray(), [], bytearray()),
                    t2c_connect._StreamLineState(t2c_connect.TerminalOutputSanitizer(), bytearray(), [], bytearray()),
                    t2c_connect.AuthUrlTracker(),
                )
                io_cap = t2c_connect._LoginRelayIO(
                    proc=SimpleNamespace(poll=lambda: None), control_srv=_Ctrl(), kill_fn=lambda: None,  # type: ignore[arg-type]
                    tty_fd=s_fd, read_secret_fn=lambda *_a, **_k: bytearray(), deadline=t2c_connect._signin_clock() + 10.0,
                )
                self.assertTrue(
                    t2c_connect._drain_pre_send_child_output(sel_cap, state=st_cap, io_ctx=io_cap, max_reads=1)
                )
            finally:
                sel_cap.close()
                os.close(r_cap)
                os.close(w_cap)
            # First prompt still treats pre-entry child exit as child-done (allow_child_exit=False)
            seen_first_exit = [False]

            def _read_first_exit(_tty_fd, _prompt, *, is_child_done, **_kw):
                seen_first_exit[0] = bool(is_child_done())
                raise t2c_profiles.ClaudeProfileError("signin_failed", "child exited before first code")

            io_first_exit = t2c_connect._LoginRelayIO(
                proc=SimpleNamespace(poll=lambda: 1), control_srv=_Ctrl(), kill_fn=lambda: None,  # type: ignore[arg-type]
                tty_fd=s_fd, read_secret_fn=_read_first_exit, deadline=t2c_connect._signin_clock() + 10.0,
            )
            with self.assertRaises(t2c_profiles.ClaudeProfileError):
                t2c_connect._read_valid_paste_code(io_first_exit, allow_child_exit=False)
            self.assertTrue(seen_first_exit[0])
            _drain_fd(m_fd)
        finally:
            os.close(m_fd)
            os.close(s_fd)

    def test_signin_displays_shared_window_and_keeps_separate_status_limit(self) -> None:
        from oc_claude import t2c_connect
        from oc_providers.signin_ui import format_signin_window

        wall_start = 1_800_000_010.0
        boot_start = 4_000.0
        boot_now = boot_start
        limits = []
        tty_output = bytearray()

        def run_step(_ctx, *, runtime_max_sec, step_fn, **_kwargs):
            nonlocal boot_now
            limits.append(runtime_max_sec)
            boot_now += 7.0  # Time spent starting a holder is part of the login window.
            return step_fn(None, None, None), 0, None, None

        def read_login(*, deadline, **_kwargs):
            self.assertEqual(deadline, boot_start + 600)
            self.assertEqual(deadline - boot_now, 593)
            return "https://claude.ai/oauth/authorize?test", b"", b""

        def read_status(*, timeout_s, **_kwargs):
            self.assertEqual(timeout_s, 30)
            return (
                b'{"loggedIn":true,"storedClaudeAiLogin":true,"authMethod":"claude.ai",'
                b'"apiProvider":"firstParty","apiKeySource":"none"}',
                b"",
            )

        with (
            tempfile.TemporaryDirectory() as td,
            tempfile.TemporaryFile() as tty,
            patch.object(t2c_connect, "_create_short_connect_ns_root", return_value=Path(td)),
            patch.object(t2c_connect, "resolve_pinned_entrypoint_relpath", return_value="claude"),
            patch.object(t2c_connect, "compute_tree_digest", return_value="unused"),
            patch.object(t2c_connect, "_ensure_private_dir", return_value=Path(td)),
            patch.object(t2c_connect, "verify_signin_claude_version", return_value="2.1.355"),
            patch.object(t2c_connect, "_cleanup_oauth_refresh_lock"),
            patch.object(t2c_connect, "_verify_post_run_state"),
            patch.object(t2c_connect, "verify_credentials_file_lstat"),
            patch.object(t2c_connect, "_run_confined_step_with_marker", side_effect=run_step),
            patch.object(t2c_connect, "_run_login_relay_loop", side_effect=read_login),
            patch.object(t2c_connect, "_read_bounded_auth_status_streams", side_effect=read_status),
            patch.object(t2c_connect, "_write_all_fd", side_effect=lambda _fd, data: tty_output.extend(data)),
            patch.object(t2c_connect.time, "time", return_value=wall_start),
            patch.object(t2c_connect.time, "clock_gettime", side_effect=lambda _clock: boot_now) as clock,
        ):
            base = Path(td)
            deps = t2c_connect.SigninRuntimeDeps(
                open_tty_fn=lambda: os.dup(tty.fileno()),
                passwd_home_fn=lambda: str(base),
                preflight_fn=lambda *_args, **_kwargs: None,
            )
            t2c_connect.run_interactive_claude_signin(
                label="work", bin_dir=base, cfg_dir=base, state_root=base, sandbox_root=base,
                allow_closed_live_route_for_testing=True, deps=deps,
            )
            clock.assert_called_once_with(time.CLOCK_BOOTTIME)
        self.assertEqual(limits, [600, 30])
        self.assertIn(format_signin_window(600, now=wall_start).encode("ascii"), tty_output)
        self.assertIn(b"Press Ctrl-C to cancel.", tty_output)
        self.assertIn(b"Verifying Claude sign-in", tty_output)

    def test_unmeasured_version_is_refused_before_interactive_login(self) -> None:
        from oc_claude import t2c_connect

        with tempfile.TemporaryDirectory() as td, tempfile.TemporaryFile() as tty:
            base = Path(td)
            runtime = base / "runtime"
            runtime.mkdir(mode=0o700)
            bin_dir = base / "bin"
            bin_dir.mkdir(mode=0o700)
            entrypoint = bin_dir / "claude"
            entrypoint.write_text("#!/bin/sh\nprintf '%s\\n' '2.1.356 (Claude Code)'\n", encoding="ascii")
            entrypoint.chmod(0o500)
            deps = t2c_connect.SigninRuntimeDeps(
                open_tty_fn=lambda: os.dup(tty.fileno()), passwd_home_fn=lambda: str(base),
                preflight_fn=lambda *_args, **_kwargs: None,
                probe_version_fn=lambda _bins, pin, **_kwargs: ("2.1.356", pin.tree_sha256),
            )
            with (
                patch.object(t2c_connect, "_create_short_connect_ns_root", return_value=runtime),
                patch.object(t2c_connect, "_ensure_private_dir", return_value=base),
                patch.object(t2c_connect, "_run_confined_auth_login") as login,
                self.assertRaises(t2c_profiles.ClaudeProfileError) as refused,
            ):
                t2c_connect.run_interactive_claude_signin(
                    label="work", bin_dir=bin_dir, cfg_dir=base, state_root=base, sandbox_root=base,
                    allow_closed_live_route_for_testing=True, deps=deps,
                )
            login.assert_not_called()
            self.assertEqual(str(refused.exception),
                             "This version of oc-sandbox needs Claude Code 2.1.355, but found 2.1.356.")

    def test_unexpected_signin_failure_after_a_sent_code_carries_the_account_note(self) -> None:
        from oc_claude import t2c_connect

        for codes_sent in (0, 1):
            failure = RuntimeError("login stopped")

            def fail_login(_ctx, *, progress, codes_sent=codes_sent, failure=failure, **_kwargs):
                progress.codes_sent = codes_sent
                raise failure

            with (
                self.subTest(codes_sent=codes_sent),
                tempfile.TemporaryDirectory() as td,
                tempfile.TemporaryFile() as tty,
                patch.object(t2c_connect, "_create_short_connect_ns_root", return_value=Path(td)),
                patch.object(t2c_connect, "resolve_pinned_entrypoint_relpath", return_value="claude"),
                patch.object(t2c_connect, "compute_tree_digest", return_value="unused"),
                patch.object(t2c_connect, "_ensure_private_dir", return_value=Path(td)),
                patch.object(t2c_connect, "verify_signin_claude_version", return_value="2.1.355"),
                patch.object(t2c_connect, "_cleanup_oauth_refresh_lock"),
                patch.object(t2c_connect, "_run_confined_auth_login", side_effect=fail_login),
            ):
                base = Path(td)
                deps = t2c_connect.SigninRuntimeDeps(
                    open_tty_fn=lambda tty=tty: os.dup(tty.fileno()),
                    passwd_home_fn=lambda base=base: str(base),
                    preflight_fn=lambda *_args, **_kwargs: None,
                )
                with self.assertRaises(RuntimeError) as raised:
                    t2c_connect.run_interactive_claude_signin(
                        label="work", bin_dir=base, cfg_dir=base, state_root=base, sandbox_root=base,
                        allow_closed_live_route_for_testing=True, deps=deps,
                    )
                self.assertIs(raised.exception, failure)
                notes = [
                    "The sign-in may still be listed in your Anthropic account. You can remove it there.",
                ] if codes_sent else []
                self.assertEqual(getattr(failure, "__notes__", []), notes)

    def test_signin_boottime_jump_refuses_late_paste_and_warns_after_send(self) -> None:
        from types import SimpleNamespace
        from oc_claude import t2c_connect

        boot_start = 5_000.0
        deadline = boot_start + 600
        real_drain = t2c_connect._drain_pre_send_child_output
        notice = "The sign-in may still be listed in your Anthropic account. You can remove it there."
        for expire in ("first paste", "exchange", "retry paste"):
            with self.subTest(expire=expire), contextlib.ExitStack() as stack:
                boot_now = boot_start
                reads = []
                received = bytearray()
                stopped = []
                tty = stack.enter_context(tempfile.TemporaryFile())
                out_fd, out_writer = os.pipe()
                err_fd, err_writer = os.pipe()
                stack.callback(os.close, out_writer)
                stack.callback(os.close, err_writer)
                stdout = stack.enter_context(os.fdopen(out_fd, "rb", buffering=0))
                stderr = stack.enter_context(os.fdopen(err_fd, "rb", buffering=0))
                os.write(out_writer, b"https://claude.ai/oauth/authorize?test\n")

                def read_clock(clock_id):
                    self.assertEqual(clock_id, time.CLOCK_BOOTTIME)
                    return boot_now

                def read_paste(_tty_fd, _prompt, *, deadline, **_kwargs):
                    nonlocal boot_now
                    self.assertEqual(deadline, boot_start + 600)
                    boot_now = deadline - 1
                    code = bytearray(b"first#state" if not reads else b"retry#state")
                    reads.append(code)
                    return code

                def after_flush():
                    nonlocal boot_now
                    if expire == "exchange":
                        boot_now = deadline
                    elif expire == "retry paste":
                        os.write(out_writer, b"Paste code here if prompted >\n")

                def drain_then_suspend(*args, **kwargs):
                    nonlocal boot_now
                    streams_open = real_drain(*args, **kwargs)
                    if expire == "first paste" or len(reads) == 2:
                        boot_now = deadline
                    return streams_open

                stdin = SimpleNamespace(write=received.extend, flush=after_flush, close=lambda: None)
                proc = SimpleNamespace(stdin=stdin, stdout=stdout, stderr=stderr, poll=lambda: None)
                control = SimpleNamespace(consume_egress_refusal=lambda: None)
                progress = t2c_connect._SigninProgress()
                with (
                    patch.object(t2c_connect.time, "clock_gettime", side_effect=read_clock),
                    patch.object(t2c_connect.time, "monotonic", return_value=123.0),
                    patch.object(t2c_connect, "URL_SETTLE_DELAY_S", 0.0),
                    patch.object(t2c_connect, "RELAY_POLL_INTERVAL_S", 0.0),
                    patch.object(t2c_connect, "_drain_pre_send_child_output", side_effect=drain_then_suspend),
                    self.assertRaises(t2c_profiles.ClaudeProfileError) as error,
                ):
                    t2c_connect._run_login_relay_loop(
                        proc=proc, control_srv=control, kill_fn=lambda: stopped.append(True),
                        tty_fd=tty.fileno(), read_secret_fn=read_paste, deadline=deadline, progress=progress,
                    )
                self.assertEqual(error.exception.code, "signin_timeout")
                self.assertEqual(stopped, [True])
                self.assertIn("Staged files were removed.", str(error.exception))
                def report(message):
                    t2c_connect._report_standalone_signin_failure(error.exception, tty.fileno(), message)

                if expire == "first paste":
                    progress.warn_on_abort(report)
                    self.assertNotIn(notice, str(error.exception))
                else:
                    with self.assertRaises(t2c_profiles.ClaudeProfileError) as warned:
                        progress.warn_on_abort(report)
                    self.assertEqual(warned.exception.code, "signin_timeout")
                    self.assertEqual(str(warned.exception), f"{error.exception} {notice}")
                if expire == "exchange":
                    progress.warn_on_abort(lambda message: t2c_connect._report_standalone_signin_failure(
                        KeyboardInterrupt(), tty.fileno(), message,
                    ))
                    tty.seek(0)
                    self.assertEqual(tty.read().count(f"\n{notice}\n".encode("ascii")), 1)
                self.assertEqual(received, b"" if expire == "first paste" else b"first#state\n")
                self.assertEqual(len(reads), 2 if expire == "retry paste" else 1)
                self.assertTrue(all(buf == b"\x00" * len(buf) for buf in reads))

    def test_signin_boottime_jump_restores_hidden_tty(self) -> None:
        import pty
        import termios
        from oc_claude import t2c_connect

        master, tty = pty.openpty()
        try:
            deadline = 1_600.0
            now = deadline - 1
            before = termios.tcgetattr(tty)
            aborted = []

            def read_byte(*_args, **_kwargs):
                nonlocal now
                self.assertFalse(termios.tcgetattr(tty)[3] & termios.ECHO)
                now = deadline
                return b"c"

            with (
                patch.object(t2c_connect.time, "clock_gettime", side_effect=lambda _clock: now) as clock,
                patch.object(t2c_connect, "_read_one_secret_byte", side_effect=read_byte),
                patch.object(t2c_connect, "zero_bytearray", wraps=t2c_connect.zero_bytearray) as zero,
                self.assertRaises(t2c_profiles.ClaudeProfileError) as error,
            ):
                t2c_connect.read_secret_code_from_tty(
                    tty, b"Code: ", deadline=deadline, consume_egress_refusal=lambda: None,
                    is_child_done=lambda: False, on_abort=lambda: aborted.append(True),
                )
            self.assertEqual(error.exception.code, "signin_timeout")
            self.assertEqual(aborted, [True])
            self.assertEqual(termios.tcgetattr(tty), before)
            zero.assert_called_once_with(bytearray(b"\x00"))
            self.assertEqual([call.args for call in clock.call_args_list], [(time.CLOCK_BOOTTIME,)] * 2)
        finally:
            os.close(master)
            os.close(tty)

    def test_registration_contention_guides_all_commands_and_times_out(self) -> None:
        from datetime import datetime, timedelta, timezone

        class Output(io.StringIO):
            flush_count = 0

            def flush(self):
                self.flush_count += 1
                super().flush()

        wall_start = 1_800_000_010.0
        wait_end = datetime(2027, 1, 15, 17, 32, 10, tzinfo=timezone(timedelta(hours=-6), "CST"))
        tmp_root = Path("/tmp")
        profile_tmp_root = tmp_root if tmp_root.stat().st_uid in (0, os.getuid()) else Path.home().resolve()
        with tempfile.TemporaryDirectory(dir=profile_tmp_root) as td:
            base = Path(td)
            sandbox = base / "sandbox"
            sandbox.mkdir(mode=0o700)
            manager = t2c_profiles.ClaudeProfileManager(
                home_dir=base, state_root=base / "state", sandbox_root=sandbox,
                allow_closed_live_route_for_testing=True,
            )
            manager.profiles_root.mkdir(mode=0o700, parents=True)
            lock_path = manager.profiles_root / ".registration.lock"
            uid = os.getuid()
            commands = {
                "connect": lambda out: manager.connect(
                    "other", install_root=base / "unused", stream=out,
                    auth_runner=lambda *_args: self.fail("contender reached sign-in"),
                ),
                "disconnect": lambda out: manager.disconnect("other", stream=out),
                "recover-hold": lambda out: manager.recover_hold("other", stream=out),
                "attest-billing": lambda out: manager.attest_billing("other", stream=out),
            }
            with t2c_profiles._registration_lock(manager.profiles_root, uid=uid, command="connect", out=io.StringIO()):
                inode = lock_path.stat().st_ino
                self.assertEqual(lock_path.read_bytes(), b"connect\n")
                for name, run in commands.items():
                    with self.subTest(command=name):
                        out = Output()
                        now = 100.0

                        def sleep(duration):
                            nonlocal now
                            self.assertGreater(duration, 0)
                            self.assertEqual(out.flush_count, 1)
                            self.assertEqual(
                                out.getvalue(),
                                "`oc-sandbox claude connect` is still running for a Claude account. "
                                "Waiting for it until 17:32:10 CST at most.\n",
                            )
                            now += 1 if now == 100 else 29

                        with (
                            patch.object(t2c_profiles.time, "clock_gettime", side_effect=lambda _clock: now),
                            patch.object(t2c_profiles.time, "time", return_value=wall_start),
                            patch.object(t2c_profiles.time, "sleep", side_effect=sleep) as slept,
                            patch.object(t2c_profiles, "datetime") as local_datetime,
                            self.assertRaises(t2c_profiles.ClaudeProfileError) as error,
                        ):
                            local_datetime.fromtimestamp.return_value.astimezone.return_value = wait_end
                            run(out)
                        self.assertEqual(error.exception.code, "registration_lock_busy", str(error.exception))
                        self.assertEqual(
                            str(error.exception), "Another Claude command is still running. Try again when it has finished.",
                        )
                        local_datetime.fromtimestamp.assert_called_once_with(wall_start + 30)
                        self.assertEqual(slept.call_count, 2)
                        self.assertEqual(lock_path.read_bytes(), b"connect\n")
            self.assertEqual(lock_path.read_bytes(), b"")
            self.assertEqual(lock_path.stat().st_ino, inode)

            with self.assertRaisesRegex(RuntimeError, "command failed"):
                with t2c_profiles._registration_lock(
                    manager.profiles_root, uid=uid, command="disconnect", out=io.StringIO(),
                ):
                    self.assertEqual(lock_path.read_bytes(), b"disconnect\n")
                    raise RuntimeError("command failed")
            self.assertEqual(lock_path.read_bytes(), b"")
            self.assertEqual(lock_path.stat().st_ino, inode)

    def test_registration_wait_handles_legacy_metadata_and_release_at_cutoff(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            profiles = Path(td)
            lock_path = profiles / ".registration.lock"
            fd = os.open(lock_path, os.O_RDWR | os.O_CREAT | os.O_EXCL, 0o600)
            try:
                scenarios = ((b"", 30), (b"connect\n\x1b[2J" + b"x" * 64, 1))
                for contents, wait in scenarios:
                    with self.subTest(wait=wait):
                        fcntl.flock(fd, fcntl.LOCK_EX)
                        os.ftruncate(fd, 0)
                        os.pwrite(fd, contents, 0)
                        out = io.StringIO()
                        now = 100.0

                        def release(_duration):
                            nonlocal now
                            fcntl.flock(fd, fcntl.LOCK_UN)
                            now += wait

                        with (
                            patch.object(t2c_profiles.time, "clock_gettime", side_effect=lambda _clock: now),
                            patch.object(t2c_profiles.time, "sleep", side_effect=release) as slept,
                        ):
                            contender = t2c_profiles._registration_lock(
                                profiles, uid=os.getuid(), command="recover-hold", out=out,
                            )
                            if wait == 30:
                                with self.assertRaisesRegex(t2c_profiles.ClaudeProfileError, "Try again when it has finished"):
                                    with contender:
                                        self.fail("waiter acquired registration lock after its cutoff")
                            else:
                                with contender:
                                    self.assertEqual(lock_path.read_bytes(), b"recover-hold\n")
                        slept.assert_called_once()
                        self.assertTrue(out.getvalue().startswith(
                            "Another Claude command is still running for a Claude account. Waiting for it until "
                        ))
                        self.assertNotIn("\x1b", out.getvalue())
                        self.assertEqual(lock_path.read_bytes(), b"")
            finally:
                os.close(fd)

    def test_registration_rejects_unsafe_lock_inode_without_writing_metadata(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            profiles = Path(td)
            lock_path = profiles / ".registration.lock"
            original = profiles / "original"
            original.write_bytes(b"original data")
            original.chmod(0o600)

            def make_world_readable():
                lock_path.touch()
                lock_path.chmod(0o644)

            for make_unsafe in (
                lambda: lock_path.symlink_to(original),
                lambda: os.link(original, lock_path),
                make_world_readable,
            ):
                make_unsafe()
                try:
                    with self.assertRaises(t2c_profiles.ClaudeProfileError) as error:
                        with t2c_profiles._registration_lock(
                            profiles, uid=os.getuid(), command="connect", out=io.StringIO(),
                        ):
                            self.fail("unsafe lock inode accepted")
                    self.assertEqual(error.exception.code, "untrusted_lock")
                    self.assertIn(".registration.lock in the Claude profiles folder", str(error.exception))
                    self.assertIn("own regular file, with mode 0600 and no second link", str(error.exception))
                    self.assertEqual(original.read_bytes(), b"original data")
                finally:
                    lock_path.unlink()

            with self.assertRaisesRegex(ValueError, "Unknown Claude registration command"):
                with t2c_profiles._registration_lock(profiles, uid=os.getuid(), command="status", out=io.StringIO()):
                    self.fail("non-registration command acquired the lock")
            self.assertFalse(lock_path.exists())

    def test_registration_metadata_failure_keeps_command_under_lock(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            profiles = Path(td)
            lock_path = profiles / ".registration.lock"
            fd = os.open(lock_path, os.O_RDWR | os.O_CREAT | os.O_EXCL, 0o600)
            try:
                cases = (
                    ("ftruncate", {"side_effect": OSError("full")}, "disconnect"),
                    ("pwrite", {"side_effect": OSError("full")}, "recover-hold"),
                    ("pwrite", {"return_value": 1}, "connect"),
                )
                for operation, behavior, command in cases:
                    with self.subTest(operation=operation, command=command):
                        with patch.object(t2c_profiles.os, operation, **behavior):
                            with t2c_profiles._registration_lock(
                                profiles, uid=os.getuid(), command=command, out=io.StringIO(),
                            ):
                                self.assertEqual(lock_path.read_bytes(), b"")
                                with self.assertRaises(BlockingIOError):
                                    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                        self.assertEqual(lock_path.read_bytes(), b"")
            finally:
                os.close(fd)
            with t2c_profiles._registration_lock(profiles, uid=os.getuid(), command="connect", out=io.StringIO()):
                self.assertEqual(lock_path.read_bytes(), b"connect\n")

    def test_signin_refuses_egress_after_login_reader_returns(self) -> None:
        self._check_egress_refusal_after_reader_returns("login")

    def test_signin_refuses_egress_after_status_reader_returns(self) -> None:
        self._check_egress_refusal_after_reader_returns("status")

    def test_signin_requires_confirmed_holder_reap_before_removing_run_marker(self):
        from types import SimpleNamespace
        from oc_claude import t2c_connect

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            ctx = SimpleNamespace(locks_dir=root, label="reap-test", uid=os.getuid())
            proc = SimpleNamespace(poll=lambda: 0)
            control = SimpleNamespace(close=lambda: None, consume_egress_refusal=lambda: None)
            marker = root / "reap-test.run-open"
            with (
                patch.object(t2c_connect, "_open_confined_step", return_value=(proc, object(), control, lambda: None)),
                patch.object(t2c_connect, "_ensure_step_process_reaped", return_value=None),
                self.assertRaises(t2c_profiles.ClaudeProfileError) as reap_failure,
            ):
                t2c_connect._run_confined_step_with_marker(
                    ctx, ns_root=root, sub_argv=("auth", "status", "--json"), for_login=False,
                    runtime_max_sec=1, step_fn=lambda *_: (b"{}", b""),
                )
            self.assertEqual(reap_failure.exception.code, "signin_reap_unconfirmed")
            self.assertTrue(marker.is_file())

    def test_signed_out_probe_refuses_egress_after_status_reader_returns(self) -> None:
        self._check_egress_refusal_after_reader_returns("status", signed_out_probe=True)

    def test_signed_out_probe_runs_preflight_and_scans_after_reaping(self) -> None:
        self._check_egress_refusal_after_reader_returns(None, signed_out_probe=True)

    def test_signin_warns_after_code_for_late_login_and_status_egress_refusals(self) -> None:
        for step in ("login", "status"):
            with self.subTest(step=step):
                self._check_egress_refusal_after_reader_returns(step, sent_code=True)

    def _check_egress_refusal_after_reader_returns(
        self, refused_step: str | None, *, signed_out_probe: bool = False, sent_code: bool = False,
    ) -> None:
        from types import SimpleNamespace
        from oc_claude import t2c_connect

        # Runtime custody accepts sticky /tmp mapped to nobody, but profile custody requires a trusted owner.
        tmp_root = Path("/tmp")
        profile_tmp_root = tmp_root if tmp_root.stat().st_uid in (0, os.getuid()) else Path.home().resolve()
        with (
            tempfile.TemporaryDirectory(prefix="oc-refusal-", dir=profile_tmp_root) as td,
            tempfile.TemporaryDirectory(prefix="oc-refusal-", dir=tmp_root) as runtime_td,
            contextlib.ExitStack() as resources,
        ):
            base = Path(td)
            runtime_root = Path(runtime_td)
            sandbox = base / "sandbox"
            sandbox.mkdir(mode=0o700)
            install = _make_fake_install(base)
            cfg = base / "cfg"
            cfg.mkdir(mode=0o700)
            state = base / "state"
            label = "late-refusal"
            marker = state / "locks" / f"{label}.run-open"
            tty = resources.enter_context(tempfile.TemporaryFile(dir=base))
            holder_streams = []
            events = []
            refused_host = "blocked.example"

            def start_holder(*, ns_root, holder_argv, claude_config_dir, **_kwargs):
                self.assertTrue(marker.is_file())
                step = holder_argv[2]
                if step == "login":
                    self.assertTrue((claude_config_dir.parent / "profile.json").is_file())
                    cred = claude_config_dir / ".credentials.json"
                    cred.write_bytes(b"{}")
                    cred.chmod(0o600)

                workspace = ns_root / "workspace"
                scratch = ns_root / "scratch"
                for directory in (workspace, scratch / "tmp", scratch / "runtime", scratch / "home"):
                    directory.mkdir(mode=0o700, parents=True)
                plan = t2c_namespace.T2cNamespacePlan(
                    unit="oc-claude-test.service", description="test", argv=holder_argv,
                    workspace_dir=workspace, managed_settings_dir=ns_root / "managed", etc_dir=ns_root / "etc",
                    scratch_dir=scratch, config_lock_path=claude_config_dir / "refresh.lock",
                    post_execve_dumpable_note="test",
                )
                pipes = tuple(resources.enter_context(io.BytesIO()) for _ in range(3))
                connection = resources.enter_context(io.BytesIO())
                holder_streams.extend((*pipes, connection))
                proc = SimpleNamespace(stdin=pipes[0], stdout=pipes[1], stderr=pipes[2], poll=lambda: 0)
                refusal = None

                def consume_refusal():
                    nonlocal refusal
                    result, refusal = refusal, None
                    if result is not None:
                        self.assertTrue(all(pipe.closed for pipe in pipes))
                    events.append((step, "refusal consumed" if result else "control clear"))
                    return result

                def stop_unit():
                    nonlocal refusal
                    # The real reap path stops the unit after the reader has returned its payload.
                    events.append((step, "unit stopped"))
                    if step == refused_step:
                        refusal = (refused_host, "blocked")

                control = SimpleNamespace(consume_egress_refusal=consume_refusal, close=connection.close)
                return proc, plan, control, stop_unit

            def finish_reader(step, control_srv, payload):
                self.assertIsNone(control_srv.consume_egress_refusal())
                events.append((step, "reader returned"))
                return payload

            def read_login(*, proc, control_srv, progress, **_kwargs):
                if sent_code:
                    t2c_connect._send_paste_code_to_child(proc, bytearray(b"test-code#state"), progress=progress)
                    self.assertEqual(proc.stdin.getvalue(), b"test-code#state\n")
                return finish_reader("login", control_srv, ("https://claude.ai/oauth/authorize?test", b"", b""))

            def read_status(*, control_srv, **_kwargs):
                if signed_out_probe:
                    raw_status = b'{"loggedIn":false,"authMethod":"none"}'
                else:
                    raw_status = (b'{"loggedIn":true,"storedClaudeAiLogin":true,"authMethod":"claude.ai",'
                                  b'"apiProvider":"firstParty","apiKeySource":"none"}')
                return finish_reader("status", control_srv, (raw_status, b""))

            def preflight(_paths, *, sandbox_root):
                self.assertEqual(sandbox_root, sandbox)
                events.append(("status", "preflight"))

            deps = t2c_connect.SigninRuntimeDeps(
                open_tty_fn=lambda: os.dup(tty.fileno()),
                preflight_fn=preflight if refused_step is None else lambda _paths, *, sandbox_root: None,
                probe_version_fn=lambda _bin, pin, **_kwargs: ("2.1.355", pin.tree_sha256),
                start_bridged_fn=start_holder,
                passwd_home_fn=lambda: str(base),
                runtime_tmp_root=runtime_root,
            )
            manager = t2c_profiles.ClaudeProfileManager(
                home_dir=base, sandbox_root=sandbox, state_root=state, allow_closed_live_route_for_testing=True,
            )
            if refused_step is None:
                original_scan = t2c_connect._verify_post_run_state

                def record_scan(ctx, plan):
                    self.assertTrue(all(pipe.closed for pipe in holder_streams))
                    events.append(("status", "scan"))
                    return original_scan(ctx, plan)

                with (
                    patch.object(t2c_connect, "_read_bounded_auth_status_streams", side_effect=read_status),
                    patch.object(t2c_connect, "_verify_post_run_state", side_effect=record_scan),
                ):
                    signed_out = t2c_connect.probe_confined_auth_status_signed_out(
                        label=label, bin_dir=install, cfg_dir=cfg, state_root=state, sandbox_root=sandbox,
                        allow_closed_live_route_for_testing=True, deps=deps,
                    )
                self.assertTrue(signed_out)
                self.assertEqual(events[0], ("status", "preflight"))
                self.assertEqual(events[-1], ("status", "scan"))
                self.assertIn(("status", "unit stopped"), events[1:-1])
                self.assertFalse(marker.exists())
                self.assertEqual(list(runtime_root.iterdir()), [])
                return

            with (
                patch.object(t2c_connect, "_run_login_relay_loop", side_effect=read_login),
                patch.object(t2c_connect, "_read_bounded_auth_status_streams", side_effect=read_status),
                self.assertRaises(t2c_profiles.ClaudeProfileError) as error,
            ):
                if signed_out_probe:
                    t2c_connect.probe_confined_auth_status_signed_out(
                        label=label, bin_dir=install, cfg_dir=cfg, state_root=state, sandbox_root=sandbox,
                        allow_closed_live_route_for_testing=True, deps=deps,
                    )
                else:
                    runner = t2c_connect.make_interactive_auth_runner(
                        label=label, state_root=state, sandbox_root=sandbox,
                        allow_closed_live_route_for_testing=True, deps=deps,
                    )
                    manager.connect(
                        label, install_root=install, auth_runner=runner, stream=io.StringIO(),
                        billing_prompt_fn=lambda _prompt: self.fail("refused sign-in reached billing confirmation"),
                    )

            subject = "Claude sign-in" if refused_step == "login" else "Claude auth status"
            self.assertEqual(error.exception.code, "claude_egress_refused")
            expected_message = f"{subject} attempted a disallowed network connection ({refused_host})."
            self.assertEqual(str(error.exception), expected_message)
            notice = "The sign-in may still be listed in your Anthropic account. You can remove it there."
            self.assertEqual(getattr(error.exception, "__notes__", []), [notice] if sent_code else [])
            expected_steps = ("login", "status") if refused_step == "status" and not signed_out_probe else (refused_step,)
            expected_events = []
            for step in expected_steps:
                expected_events.extend([
                    (step, "control clear"), (step, "reader returned"), (step, "unit stopped"),
                    (step, "refusal consumed" if step == refused_step else "control clear"),
                ])
            self.assertEqual(events, expected_events)
            self.assertTrue(all(stream.closed for stream in holder_streams))
            self.assertFalse(marker.exists())
            self.assertEqual(list(runtime_root.iterdir()), [])
            self.assertFalse((manager.profiles_root / label).exists())

    def test_signed_out_marker_status_connect_clear_and_confined_auth_status_probe(self) -> None:
        import builtins
        from oc_claude import t2c_connect, t2c_profiles

        # 1. format_signed_out_message & parse_auth_status_signed_out
        self.assertEqual(
            t2c_profiles.format_signed_out_message("work"),
            "Claude profile 'work' is signed out; run `oc-sandbox claude connect work`.",
        )
        self.assertEqual(
            t2c_profiles.format_signed_out_message(""),
            "Claude profile is signed out; run `oc-sandbox claude connect <label>`.",
        )
        self.assertTrue(t2c_connect.parse_auth_status_signed_out(b'{"loggedIn":false,"authMethod":"none"}'))
        self.assertTrue(t2c_connect.parse_auth_status_signed_out(b'{"loggedIn":true,"authMethod":"none"}'))
        self.assertFalse(t2c_connect.parse_auth_status_signed_out(b'{"loggedIn":true,"authMethod":"claude.ai"}'))

        with tempfile.TemporaryDirectory(prefix="oc-so-unit-") as td:
            base = Path(td)
            os.chmod(base, 0o700)
            sbox = base / "opencode-sandbox"
            state = base / "state"
            inst = base / "inst"
            for d in (sbox, state, inst):
                d.mkdir(mode=0o700)
                os.chmod(d, 0o700)
            exe = inst / "claude"
            exe.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            exe.chmod(0o700)

            mgr = t2c_profiles.ClaudeProfileManager(
                home_dir=base, state_root=state, sandbox_root=sbox, allow_closed_live_route_for_testing=True,
            )
            def _auth_ok(_b: Path, c: Path) -> t2c_profiles.AuthStatusResult:
                cred = c / ".credentials.json"
                cred.write_text('{"placeholder":"369-bytes-like-real"}', encoding="utf-8")
                os.chmod(cred, 0o600)
                return t2c_profiles.AuthStatusResult("2.1.257", "claude", "11111111-1111-4111-8111-111111111111")

            rec = mgr.connect("work", install_root=inst, auth_runner=_auth_ok, stream=io.StringIO(), billing_prompt_fn=lambda _p: "y")
            label_dir = mgr.profiles_root / "work"
            cfg_name = rec.config_dir.name

            # Validation errors on record_profile_signed_out and negative read_profile_signed_out_reason cases
            with self.assertRaises(t2c_profiles.ClaudeProfileError):
                t2c_profiles.record_profile_signed_out(label_dir, label="bad!label", cfg_dir_name=cfg_name, reason="auth_status_logged_out", sandbox_root=sbox)
            with self.assertRaises(t2c_profiles.ClaudeProfileError):
                t2c_profiles.record_profile_signed_out(label_dir, label="work", cfg_dir_name="bad-cfg", reason="auth_status_logged_out", sandbox_root=sbox)
            with self.assertRaises(t2c_profiles.ClaudeProfileError):
                t2c_profiles.record_profile_signed_out(label_dir, label="work", cfg_dir_name=cfg_name, reason="guessed_lstat", sandbox_root=sbox)
            with self.assertRaises(t2c_profiles.ClaudeProfileError):
                t2c_profiles.record_profile_signed_out(label_dir, label="work", cfg_dir_name=cfg_name, reason="auth_status_logged_out", sandbox_root=sbox, now_unix=True)  # type: ignore[arg-type]
            self.assertIsNone(t2c_profiles.read_profile_signed_out_reason(label_dir, label="work", cfg_dir_name="bad-cfg", sandbox_root=sbox))
            self.assertIsNone(t2c_profiles.read_profile_signed_out_reason(sbox / "work", label="work", cfg_dir_name=cfg_name, sandbox_root=sbox))
            self.assertIsNone(t2c_profiles.read_profile_signed_out_reason(label_dir, label="work", cfg_dir_name=cfg_name, sandbox_root=sbox))

            # P2-2: malformed / bool version / bool timestamp / extra keys / wrong cfg_dir / wrong label ignored safely
            marker = label_dir / t2c_profiles._SIGNED_OUT_FILE
            other_cfg = "cfg-0000000000000000" if cfg_name != "cfg-0000000000000000" else "cfg-1111111111111111"
            for bad_body in (
                "not-json",
                f'{{"version":true,"label":"work","cfg_dir":"{cfg_name}","reason":"auth_status_logged_out","recorded_at_unix":1700000000}}',
                f'{{"version":1,"label":"work","cfg_dir":"{cfg_name}","reason":"auth_status_logged_out","recorded_at_unix":true}}',
                f'{{"version":2,"label":"work","cfg_dir":"{cfg_name}","reason":"auth_status_logged_out","recorded_at_unix":1700000000}}',
                f'{{"version":1,"label":"other","cfg_dir":"{cfg_name}","reason":"auth_status_logged_out","recorded_at_unix":1700000000}}',
                f'{{"version":1,"label":"work","cfg_dir":"{other_cfg}","reason":"auth_status_logged_out","recorded_at_unix":1700000000}}',
                f'{{"version":1,"label":"work","cfg_dir":"{cfg_name}","reason":["unhashable"],"recorded_at_unix":1700000000}}',
                f'{{"version":1,"label":"work","cfg_dir":"{cfg_name}","reason":"auth_status_logged_out","recorded_at_unix":1700000000,"extra":1}}',
            ):
                marker.write_text(bad_body, encoding="utf-8")
                os.chmod(marker, 0o600)
                self.assertIsNone(
                    t2c_profiles.read_profile_signed_out_reason(label_dir, label="work", cfg_dir_name=cfg_name, sandbox_root=sbox),
                    bad_body,
                )

            # Valid cfg_dir-bound signed-out marker -> status reports "signed out" + `oc-sandbox claude connect work`, zero .credentials.json opens
            t2c_profiles.record_profile_signed_out(
                label_dir, label="work", cfg_dir_name=cfg_name, reason="auth_status_logged_out", sandbox_root=sbox, now_unix=1700000000,
            )
            self.assertEqual(
                t2c_profiles.read_profile_signed_out_reason(label_dir, label="work", cfg_dir_name=cfg_name, sandbox_root=sbox),
                "auth_status_logged_out",
            )
            # Mismatched cfg_dir on read returns None (stale marker from cfg-<old> can never poison cfg-<new>)
            self.assertIsNone(
                t2c_profiles.read_profile_signed_out_reason(label_dir, label="work", cfg_dir_name=other_cfg, sandbox_root=sbox),
            )
            real_open = builtins.open
            real_os_open = os.open
            def _no_cred_open(p, *a, **kw):
                if ".credentials.json" in str(p):
                    raise AssertionError("forbidden open on .credentials.json")
                return real_open(p, *a, **kw)
            def _no_cred_os_open(p, *a, **kw):
                if ".credentials.json" in str(p):
                    raise AssertionError("forbidden os.open on .credentials.json")
                return real_os_open(p, *a, **kw)
            buf = io.StringIO()
            with patch.object(builtins, "open", side_effect=_no_cred_open), patch.object(os, "open", side_effect=_no_cred_os_open):
                rc = mgr.status(stream=buf)
            self.assertEqual(rc, 0)
            self.assertIn("- work: signed out | run `oc-sandbox claude connect work`", buf.getvalue())

            # Failed reconnect on an existing signed-out profile MUST preserve signed-out.json
            def _auth_fail(_b: Path, _c: Path) -> t2c_profiles.AuthStatusResult:
                raise t2c_profiles.ClaudeProfileError("signin_cancelled", "cancelled")

            with self.assertRaises(t2c_profiles.ClaudeProfileError):
                mgr.connect("work", install_root=inst, auth_runner=_auth_fail, stream=io.StringIO(), billing_prompt_fn=lambda _p: "y")
            self.assertTrue(marker.exists())
            self.assertEqual(
                t2c_profiles.read_profile_signed_out_reason(label_dir, label="work", cfg_dir_name=cfg_name, sandbox_root=sbox),
                "auth_status_logged_out",
            )

            # Successful reconnect clears signed-out.json automatically and status returns to ready
            old_cfg = cfg_name
            rec = mgr.connect("work", install_root=inst, auth_runner=_auth_ok, stream=io.StringIO(), billing_prompt_fn=lambda _p: "y")
            self.assertNotEqual(rec.config_dir.name, old_cfg)
            self.assertFalse(marker.exists())
            # Even if an old-snapshot writer writes a marker for old_cfg after reconnect, status for new cfg remains ready
            t2c_profiles.record_profile_signed_out(
                label_dir, label="work", cfg_dir_name=old_cfg, reason="auth_status_logged_out", sandbox_root=sbox, now_unix=1700000001,
            )
            buf2 = io.StringIO()
            self.assertEqual(mgr.status(stream=buf2), 0)
            self.assertIn("- work: ready |", buf2.getvalue())
            marker.unlink()

            # 2. probe_confined_auth_status_signed_out: closed route gate, invalid label, egress refusal, rc=1 signed-out, rc=0 logged-in
            with self.assertRaises(t2c_profiles.ClaudeProfileError) as closed_err:
                t2c_connect.probe_confined_auth_status_signed_out(
                    label="work", bin_dir=rec.install_root, cfg_dir=rec.config_dir, state_root=state, sandbox_root=sbox,
                )
            self.assertEqual(closed_err.exception.code, "claude_live_route_closed")
            with self.assertRaises(t2c_profiles.ClaudeProfileError) as inv_err:
                t2c_connect.probe_confined_auth_status_signed_out(
                    label="bad!label", bin_dir=rec.install_root, cfg_dir=rec.config_dir, state_root=state, sandbox_root=sbox,
                    allow_closed_live_route_for_testing=True,
                )
            self.assertEqual(inv_err.exception.code, "invalid_label")
            rt_root = base / "rt"
            rt_root.mkdir(mode=0o700)
            deps = t2c_connect.SigninRuntimeDeps(
                runtime_tmp_root=rt_root,
                passwd_home_fn=lambda: base,
                preflight_fn=lambda *_a, **_k: None,
            )
            with (
                patch.object(t2c_connect, "_run_confined_step_with_marker", return_value=((b'{"loggedIn":false,"authMethod":"none"}', b""), 1, object(), None)),
                patch.object(t2c_connect, "_verify_post_run_state", return_value=None),
            ):
                self.assertTrue(
                    t2c_connect.probe_confined_auth_status_signed_out(
                        label="work", bin_dir=rec.install_root, cfg_dir=rec.config_dir, state_root=state, sandbox_root=sbox,
                        allow_closed_live_route_for_testing=True, deps=deps,
                    )
                )
            with (
                patch.object(t2c_connect, "_run_confined_step_with_marker", return_value=((b'{"loggedIn":true,"authMethod":"claude.ai"}', b""), 0, object(), None)),
                patch.object(t2c_connect, "_verify_post_run_state", return_value=None),
            ):
                self.assertFalse(
                    t2c_connect.probe_confined_auth_status_signed_out(
                        label="work", bin_dir=rec.install_root, cfg_dir=rec.config_dir, state_root=state, sandbox_root=sbox,
                        allow_closed_live_route_for_testing=True, deps=deps,
                    )
                )
            with patch.object(t2c_connect, "_run_confined_step_with_marker", return_value=((b"", b""), 1, object(), ("evil.example", "blocked"))):
                with self.assertRaises(t2c_profiles.ClaudeProfileError) as eg_err:
                    t2c_connect.probe_confined_auth_status_signed_out(
                        label="work", bin_dir=rec.install_root, cfg_dir=rec.config_dir, state_root=state, sandbox_root=sbox,
                        allow_closed_live_route_for_testing=True, deps=deps,
                    )
                self.assertEqual(eg_err.exception.code, "claude_egress_refused")


class ClaudeCommandProcessTests(unittest.TestCase):
    """The command as the launcher starts it: an isolated Python that finds only the packages of the entry file."""

    _START = """\
import os, pwd, runpy, sys
checkout, home = sys.argv[1:]
pwd.getpwuid = lambda uid: pwd.struct_passwd(("account", "x", uid, os.getgid(), "", home, "/bin/sh"))
sys.argv = [checkout + "/oc_claude/cli_entry.py", "local", "status"]
try:
    runpy.run_path(sys.argv[0], run_name="__main__")
except SystemExit as end:
    status = end.code
from oc_claude import t2c_connect
print("connect:", t2c_connect.make_interactive_auth_runner.__name__)
print("loaded:", *sorted({name.partition(".")[0] for name in sys.modules if name.startswith("oc_")}))
raise SystemExit(status)
"""

    def test_the_real_command_starts_isolated_and_imports_all_it_needs(self):
        home = Path(self.enterContext(tempfile.TemporaryDirectory(prefix="oc-command-"))).resolve()
        home.chmod(0o700)
        done = subprocess.run(
            [sys.executable, "-IB", "-c", self._START, str(REPO_ROOT), str(home)],
            cwd="/", env={"HOME": str(home), "PATH": "/usr/bin:/bin"},
            stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=60.0,
        )
        self.assertEqual((done.returncode, done.stderr), (0, ""))
        self.assertEqual(done.stdout.splitlines()[-3:], [
            "No Claude profiles registered.",
            "connect: make_interactive_auth_runner",
            "loaded: oc_claude oc_egress oc_providers",
        ])


class RealAccountGuardTests(unittest.TestCase):
    """The guard of the account suites catches each kind of access. A scratch home stands in for the real one."""

    def setUp(self):
        self.base = Path(self.enterContext(tempfile.TemporaryDirectory(prefix="oc-guard-"))).resolve()
        self.base.chmod(0o700)
        self.home = self.base / "home"
        self.state_parent = self.home / ".local" / "state"
        self.ran = self.base / "program-ran"
        program_dir = self.home / ".local" / "bin"
        for directory in (self.home, self.home / ".local", self.state_parent, program_dir):
            directory.mkdir(mode=0o700)
        self.program = program_dir / "claude"
        self.program.write_text(f"#!/bin/sh\n: > '{self.ran}'\n", encoding="ascii")
        self.program.chmod(0o700)
        self.state = self.state_parent / "oc-sandbox"
        self.guard = shared.AccountGuard(str(self.home))
        self.guard.start()
        self.addCleanup(self.guard.stop)

    def assert_recorded(self, kind, count=1):
        found = self.guard.take()
        self.assertEqual([text.partition(": ")[0] for text in found], [kind] * count, found)

    def assert_refused(self, kind, call):
        with self.assertRaises(RealAccountAccess):
            call()
        self.assert_recorded(kind)

    def python(self, code, *args, prefix=()):
        return subprocess.run(
            [*prefix, sys.executable, "-IB", "-c", code, *map(str, args)], capture_output=True, text=True, timeout=30.0,
        )

    def test_every_way_to_reach_the_state_folder_is_refused_and_changes_nothing(self):
        parent = os.open(self.state_parent, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
        self.addCleanup(os.close, parent)
        name = self.state.name
        for title, call in (
            ("stat", lambda: os.stat(self.state)),
            ("exists", self.state.exists),
            ("lstat below", lambda: os.lstat(self.state / "claude")),
            ("stat from a descriptor", lambda: os.stat(name, dir_fd=parent, follow_symlinks=False)),
            ("open from a descriptor", lambda: os.open(name, os.O_RDONLY | os.O_DIRECTORY, dir_fd=parent)),
            ("mkdir from a descriptor", lambda: os.mkdir(name, 0o700, dir_fd=parent)),
            ("mkdir", self.state.mkdir),
            ("lock file", lambda: os.open(self.state / "a.lock", os.O_RDWR | os.O_CREAT, 0o600)),
            ("read", lambda: open(self.state / "profile.json", encoding="ascii")),
            ("list", lambda: os.listdir(self.state)),
            ("link", lambda: os.symlink("elsewhere", self.state)),
            ("rename", lambda: os.rename(self.ran, self.state)),
            ("sign-in folder", lambda: os.stat(self.home / ".config" / "oc-sandbox" / "openai")),
            ("own Claude folder", lambda: os.listdir(self.home / ".claude")),
            ("own Claude file", lambda: os.stat(self.home / ".claude.json")),
            ("Claude folder of the sandbox", lambda: os.stat(self.home / "opencode-sandbox" / ".claude")),
            ("Claude file of the sandbox", lambda: os.stat(self.home / "opencode-sandbox" / ".claude.json")),
        ):
            with self.subTest(title):
                self.assert_refused(shared.STATE, call)
        self.assertEqual(os.listdir(self.state_parent), [])
        self.assertEqual(self.guard.take(), [])

    def test_the_default_roots_of_the_account_packages_are_refused(self):
        from oc_google import registration as google_registration

        def google_lock():
            with google_registration.google_account_session_lock("d" * 64, shared=False):
                self.fail("the account lock was created")

        with account_home(self.home):
            for title, call in (
                ("claude status", lambda: t2c_profiles.ClaudeProfileManager().status(stream=io.StringIO())),
                ("claude holds", lambda: t2c_session_adapter.ClaudeT2cSessionAdapter()._make_hold_store()),
                ("google labels", google_registration.RegistrationJournal.list_labels),
                ("google lock", google_lock),
            ):
                with self.subTest(title):
                    self.assert_refused(shared.STATE, call)
        self.assertEqual(os.listdir(self.state_parent), [])

    def test_the_installed_claude_program_and_the_default_runner_are_refused(self):
        link = self.base / "linked-program"
        link.symlink_to(self.program)
        path = {"PATH": str(self.program.parent)}
        default_runner = types.FunctionType(
            compile("_default_namespace_runner()", "adapter-code", "eval"), vars(t2c_session_adapter),
        )
        for title, kind, call in (
            ("absolute", shared.PROGRAM, lambda: subprocess.run([str(self.program), "--version"], timeout=10.0)),
            ("from PATH", shared.PROGRAM, lambda: subprocess.run(["claude", "--version"], env=path, timeout=10.0)),
            ("behind env", shared.PROGRAM, lambda: subprocess.run(["/usr/bin/env", "-i", str(self.program)], timeout=10.0)),
            ("through a link", shared.PROGRAM, lambda: subprocess.run([str(link)], timeout=10.0)),
            ("spawn", shared.PROGRAM, lambda: os.posix_spawn(str(self.program), [str(self.program)], {})),
            ("read", shared.PROGRAM, self.program.read_bytes),
            ("default runner", shared.RUNNER, default_runner),
        ):
            with self.subTest(title):
                self.assert_refused(kind, call)
        self.assertFalse(self.ran.exists())

    def test_the_network_is_refused_and_local_sockets_are_not(self):
        documentation_host = ("192.0.2.1", 9)
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
            for title, call in (
                ("connect", lambda: probe.connect(documentation_host)),
                ("send", lambda: probe.sendto(b"x", documentation_host)),
                ("name", lambda: socket.create_connection(("claude.invalid", 443), timeout=1.0)),
                ("old lookup", lambda: socket.gethostbyname("claude.invalid")),
            ):
                with self.subTest(title):
                    self.assert_refused(shared.NETWORK, call)
        with socket.create_server(("127.0.0.1", 0)) as server:
            socket.create_connection(("localhost", server.getsockname()[1]), timeout=5.0).close()
        with socket.socket(socket.AF_UNIX) as server, socket.socket(socket.AF_UNIX) as client:
            server.bind("\0" + self.base.name)
            server.listen(1)
            client.connect(server.getsockname())
        self.assertEqual(self.guard.take(), [])

    def test_a_python_child_is_guarded_too_even_when_it_hides_the_refusal(self):
        reach = "import os, sys\nos.stat(sys.argv[1])\n"
        child = self.python(reach, self.state)
        self.assertEqual(child.returncode, 1)
        self.assertIn("RealAccountAccess: real account state", child.stderr)
        self.assert_recorded(shared.STATE)

        hidden = "import os, sys\ntry:\n    os.mkdir(sys.argv[1])\nexcept BaseException:\n    pass\n"
        self.assertEqual(self.python(hidden, self.state, prefix=("/usr/bin/env", "-i", "A=b")).returncode, 0)
        self.assert_recorded(shared.STATE)

        nested = "import subprocess, sys\nsubprocess.run([sys.executable, '-c', *sys.argv[1:]], stderr=subprocess.DEVNULL)\n"
        self.assertEqual(self.python(nested, reach, self.state).returncode, 0)
        self.assert_recorded(shared.STATE)

        start = "import subprocess, sys\nsubprocess.run([sys.argv[1] + '/claude'])\n"
        self.assertEqual(self.python(start, self.program.parent).returncode, 1)
        self.assert_recorded(shared.PROGRAM)
        connect = "import socket\nsocket.socket(type=socket.SOCK_DGRAM).connect(('192.0.2.1', 9))\n"
        self.assertEqual(self.python(connect).returncode, 1)
        self.assert_recorded(shared.NETWORK)

        self.assertFalse(self.ran.exists())
        self.assertEqual(os.listdir(self.state_parent), [])

    def test_every_form_of_a_python_child_is_guarded_and_keeps_its_names(self):
        folder = self.base / "programs"
        folder.mkdir(mode=0o700)
        code = (
            "import os, sys\n"
            "try:\n    os.stat(sys.argv[1])\n    print('reached')\nexcept BaseException as error:\n    print(type(error).__name__)\n"
            "print(__name__, sys.argv, globals().get('__file__'), repr(sys.path[0]))\n"
        )
        script = folder / "script.py"
        script.write_text(code, encoding="ascii")
        direct, wrapped = folder / "direct", folder / "wrapped"
        direct.write_text(f"#!{sys.executable} -B\n{code}", encoding="ascii")
        wrapped.write_text(f"#!/usr/bin/env python3\n{code}", encoding="ascii")
        for program in (direct, wrapped):
            program.chmod(0o700)
        state = str(self.state)
        beside = repr(str(folder))
        for title, argv, text, first, file, path in (
            ("file", [sys.executable, "-B", str(script), state], None, str(script), str(script), beside),
            ("relative file", [sys.executable, "-B", "script.py", state], None, "script.py", str(script), beside),
            ("first line", [str(direct), state], None, str(direct), str(direct), beside),
            ("first line with env", [str(wrapped), state], None, str(wrapped), str(wrapped), beside),
            ("behind env", ["/usr/bin/env", "-i", "A=b", sys.executable, str(script), state], None,
             str(script), str(script), beside),
            ("input", [sys.executable, "-IB", "-", state], code, "-", None, None),
        ):
            with self.subTest(title):
                done = subprocess.run(
                    argv, input=text, cwd=folder, env={"PATH": "/usr/bin:/bin"}, capture_output=True, text=True, timeout=30.0,
                )
                self.assertEqual((done.returncode, done.stderr), (0, ""))
                refusal, names = done.stdout.splitlines()
                self.assertEqual(refusal, "RealAccountAccess")
                self.assertTrue(names.startswith(f"__main__ {[first, state]} {file} "), names)
                if path is not None:
                    self.assertTrue(names.endswith(path), names)
                self.assert_recorded(shared.STATE)
        direct.chmod(0o600)
        with self.assertRaises(PermissionError):
            subprocess.run([str(direct), state], timeout=30.0)
        refused = subprocess.run([sys.executable, "-B", str(script), str(self.base)], capture_output=True, text=True, timeout=30.0)
        self.assertEqual(refused.stdout.splitlines()[0], "reached")
        self.assertEqual(self.guard.take(), [])
        self.assertEqual(os.listdir(self.state_parent), [])

    def test_python_in_any_other_form_is_refused_before_it_starts(self):
        mark = f"open({str(self.ran)!r}, 'w').close()"
        script = self.base / "script.py"
        script.write_text(mark, encoding="ascii")
        folder = self.base / "folder"
        folder.mkdir(mode=0o700)
        (folder / "__main__.py").write_text(mark, encoding="ascii")
        tools = self.base / "tools"
        tools.mkdir(mode=0o700)
        for name, line in (("plain", sys.executable), ("split", f"/usr/bin/env -S {sys.executable} -B")):
            (tools / name).write_text(f"#!{line}\n{mark}\n", encoding="ascii")
            (tools / name).chmod(0o700)
        path = {"PATH": f"{tools}:/usr/bin:/bin"}
        for title, args, options in (
            ("module", [sys.executable, "-m", "this"], {}),
            ("long code", [sys.executable, "-c", mark + "#" * 100_000], {}),
            ("no code", [sys.executable, "-c"], {}),
            ("code in the same word", [sys.executable, f"-Bc{mark}"], {}),
            ("only code in the same word", [sys.executable, f"-c{mark}", str(script)], {}),
            ("unknown option", [sys.executable, "--check-hash-based-pycs", "never", str(script)], {}),
            ("folder", [sys.executable, str(folder)], {}),
            ("env with one string", ["/usr/bin/env", "-S", f"{sys.executable} {script}"], {}),
            ("env that removes a name", ["env", "-u", "HOME", sys.executable, str(script)], {}),
            ("first line with env and one string", [str(tools / "split")], {}),
            ("script from PATH", ["plain"], {"env": path}),
            ("script from PATH behind env", ["env", "plain"], {"env": path}),
            ("executable", ["any-name", str(script)], {"executable": sys.executable}),
            ("one string", sys.executable, {"input": mark.encode()}),
            ("shell string", f"{sys.executable} {script}", {"shell": True}),
        ):
            with self.subTest(title):
                self.assert_refused(
                    "child the guard cannot follow", lambda args=args, options=options: subprocess.run(args, timeout=30.0, **options),
                )
        with self.subTest("more words than a list"):
            self.assert_refused("child the guard cannot follow", lambda: subprocess.Popen([sys.executable, str(script)], -1))
        self.assertFalse(self.ran.exists())

    def test_a_link_into_a_protected_folder_is_no_way_around(self):
        links = self.base / "links"
        links.mkdir(mode=0o700)
        (links / "state").symlink_to(self.state)
        (links / "file").symlink_to(self.state / "profile.json")
        (links / "parent").symlink_to("../home/.local/state")
        (links / "again").symlink_to("parent")
        (links / "program").symlink_to(self.program)
        (links / "deep").symlink_to(self.program.parent)
        at = os.open(links, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
        self.addCleanup(os.close, at)
        for title, kind, call in (
            ("read below", shared.STATE, lambda: open(links / "state" / "profile.json", encoding="ascii")),
            ("read the file", shared.STATE, (links / "file").read_bytes),
            ("list", shared.STATE, lambda: os.listdir(links / "state")),
            ("chain", shared.STATE, lambda: os.stat(links / "again" / "oc-sandbox")),
            ("write", shared.STATE, lambda: open(links / "parent" / "oc-sandbox" / "new", "w", encoding="ascii")),
            ("remove", shared.STATE, lambda: os.unlink(links / "parent" / "oc-sandbox")),
            ("behind two dots", shared.STATE, lambda: os.stat(f"{links}/deep/../state/oc-sandbox")),
            ("from a descriptor", shared.STATE, lambda: os.stat("state", dir_fd=at)),
            ("open from a descriptor", shared.STATE, lambda: os.open("state/profile.json", os.O_RDONLY, dir_fd=at)),
            ("through /proc", shared.STATE, lambda: os.stat(f"/proc/self/fd/{at}/state/profile.json")),
            ("program", shared.PROGRAM, (links / "program").read_bytes),
        ):
            with self.subTest(title):
                self.assert_refused(kind, call)
        # Linux follows 40 links in one name. The last one can still lead into the folder.
        for number in range(41):
            (links / f"hop{number}").symlink_to(f"hop{number - 1}" if number else self.state)
        self.assert_refused(shared.STATE, lambda: os.stat(links / "hop39"))
        with self.assertRaises(OSError):
            os.stat(links / "hop40")
        # The links themselves are scratch.
        self.assertTrue(os.path.islink(links / "state"))
        os.unlink(links / "state")
        self.assertEqual(self.guard.take(), [])

    def test_a_program_search_may_ask_for_an_entry_below_the_claude_folder_and_do_nothing_else_there(self):
        tools = self.home / ".claude" / "tools"
        with shared._quiet():
            tools.mkdir(parents=True, mode=0o700)
            (tools / "helper").write_text("#!/bin/sh\nexit 0\n", encoding="ascii")
            (tools / "helper").chmod(0o700)
            (tools / "alias").symlink_to(self.state)
        with patch.dict(os.environ, {"PATH": f"{tools}:/usr/bin:/bin"}):
            self.guard.searched = shared.AccountGuard(str(self.home)).searched
            self.assertEqual(shutil.which("helper"), str(tools / "helper"))
            self.assertIsNone(shutil.which("no-such-program"))
        self.assertEqual(self.guard.take(), [])
        for title, call in (
            ("read", (tools / "helper").read_bytes),
            ("write", lambda: (tools / "new").write_bytes(b"")),
            ("list", lambda: os.listdir(tools)),
            ("folder itself", lambda: os.stat(tools)),
            ("below an entry", lambda: os.stat(tools / "helper" / "more")),
            ("beside it", lambda: os.stat(self.home / ".claude" / "settings.json")),
            ("link out of it", lambda: os.stat(tools / "alias")),
        ):
            with self.subTest(title):
                self.assert_refused(shared.STATE, call)

    def test_a_child_whose_record_is_lost_ends_at_once_and_is_noticed(self):
        """Also when the child is a grandchild and the process between them ignores how it ended."""
        lost = (
            "import os, sys\n"
            "report = sys.modules['_account_guard']._active[-1].report\n"
            "{}\n"
            "try:\n    os.stat(sys.argv[1])\nexcept BaseException:\n    pass\nprint('went on')\n"
        )
        between = (
            "import subprocess, sys\n"
            "print(subprocess.run([sys.executable, '-c', *sys.argv[1:]], capture_output=True, text=True).stdout + 'done')\n"
        )
        ways = [
            ("removed", "os.unlink(report)"),
            # Neither a write nor the removal of the record works here, whoever runs the test.
            ("replaced", "os.unlink(report); os.mkdir(report)"),
        ]
        if os.geteuid():
            ways.append(("not writable", "os.chmod(report, 0o400); os.chmod(os.path.dirname(report), 0o500)"))
        reports = Path(self.guard.report).parent
        for title, way in ways:
            for nested in (False, True):
                with self.subTest(title, nested=nested):
                    try:
                        if nested:
                            done = self.python(between, lost.format(way), self.state)
                            self.assertEqual((done.returncode, done.stdout), (0, "done\n"))
                        else:
                            done = self.python(lost.format(way), self.state)
                            self.assertEqual((done.returncode, done.stdout), (119, ""))
                    finally:
                        reports.chmod(0o700)
                    self.assert_recorded("child the guard cannot follow")

    def test_a_child_without_a_place_for_its_record_does_not_start(self):
        reports = Path(self.guard.report).parent
        reports.rename(self.base / "aside")
        try:
            with self.assertRaisesRegex(RealAccountAccess, "no place for its records"):
                self.python(f"open({str(self.ran)!r}, 'w').close()")
        finally:
            (self.base / "aside").rename(reports)
        self.assert_recorded("child the guard cannot follow")
        self.assertFalse(self.ran.exists())

    def test_a_child_record_that_arrives_while_records_are_read_is_kept(self):
        child = shared.AccountGuard(str(self.home), self.guard.scratch, self.guard.new_report())

        def report(detail):
            with self.assertRaises(RealAccountAccess):
                child.refuse(shared.STATE, detail)

        report("first")
        real_loads = json.loads

        def loads(line):
            if not late:
                late.append(True)
                report("second")
            return real_loads(line)

        late = []
        with patch.object(json, "loads", loads):
            found = self.guard.take()
        self.assertEqual([text.splitlines()[0] for text in found], [f"{shared.STATE}: first"])
        self.assertEqual([text.splitlines()[0] for text in self.guard.take()], [f"{shared.STATE}: second"])

    def test_the_default_runner_is_guarded_whenever_the_adapter_is_loaded(self):
        done = self.python(
            "import sys\n"
            "sys.path.insert(0, sys.argv[1])\n"
            "from oc_claude import t2c_session_adapter as adapter\n"
            "eval(compile('_default_namespace_runner()', 'adapter-code', 'eval'), vars(adapter))\n",
            REPO_ROOT,
        )
        self.assertEqual(done.returncode, 1)
        self.assertIn("RealAccountAccess: default Claude runner", done.stderr)
        self.assert_recorded(shared.RUNNER)

    def tools(self):
        folder = Path(tempfile.mkdtemp(dir=self.base))
        for name in ("mkdir", "cat", "grep"):
            (folder / name).symlink_to(shutil.which(name, path="/usr/bin:/bin"))
        return folder

    def shell(self, path, home, text=False, cwd=None):
        """What a shell finds through PATH alone: its HOME, its PATH, and what `claude` printed and how it ended."""
        made = Path(tempfile.mkdtemp(dir=self.base)) / "made"
        script = "mkdir \"$MADE\"; printf '%s\\n' \"$HOME\" \"$PATH\" | cat | grep ''; claude 2>/dev/null; echo \"$?\""
        done = subprocess.run(
            script if text else ["/bin/sh", "-c", script], shell=text, cwd=cwd, timeout=10.0, capture_output=True, text=True,
            env={"HOME": str(home), "PATH": path, "MADE": str(made)},
        )
        self.assertTrue(made.is_dir(), done.stderr)
        found_home, found_path, *answer = done.stdout.splitlines()
        return found_home, found_path, answer

    def test_a_program_the_guard_cannot_follow_gets_no_account(self):
        tools, stub, installed = self.tools(), self.base / "stub", self.program.parent
        stub.mkdir(mode=0o700)
        (stub / "claude").write_text("#!/bin/sh\necho stub\n", encoding="ascii")
        (stub / "claude").chmod(0o700)
        # The mark is the place of the folder with the refusing program.
        for title, text, path, answer in (
            ("list", False, f"@{installed}:{tools}", ["1"]),
            ("text", True, f"@{installed}:{tools}", ["1"]),
            ("last entry", False, f"{tools}:@{installed}", ["1"]),
            ("stub ahead", False, f"{stub}:{tools}:@{installed}", ["stub", "0"]),
        ):
            with self.subTest(title):
                home, found, ended = self.shell(path.replace("@", ""), self.home, text)
                self.assertEqual(
                    (os.listdir(home), found, ended), ([], path.replace("@", f"{self.guard.scratch}/programs:"), answer),
                )
                self.assert_recorded(shared.PROGRAM, int(answer == ["1"]))
        self.assertFalse(self.ran.exists())
        self.assertEqual(self.shell(str(tools), self.base), (str(self.base), str(tools), ["127"]))
        if not any(map(os.path.lexists, shared._SYSTEM_PROGRAMS)):
            self.assertEqual(self.shell("/usr/bin:/bin", self.base)[1], "/usr/bin:/bin")

    def test_a_refusal_is_noticed_also_when_no_file_can_be_written(self):
        # The limit stands for a full disk, and the shell hides how the program ended.
        subprocess.run(
            ["/bin/sh", "-c", "ulimit -f 0; claude 2>/dev/null || true"],
            env={"PATH": str(self.program.parent)}, check=True, timeout=10.0,
        )
        self.assert_recorded(shared.PROGRAM)
        self.assertFalse(self.ran.exists())

    def test_a_guard_whose_refusing_program_cannot_run_does_not_start(self):
        active, guard = list(shared._active), shared.AccountGuard(str(self.home))
        with patch.object(shared.shutil, "which", return_value=None), self.assertRaisesRegex(RealAccountAccess, "no program can run"):
            guard.start()
        self.assertEqual(shared._active, active)
        self.assertFalse(os.path.lexists(guard.scratch))

    def test_an_installation_for_the_whole_system_is_refused_and_the_system_programs_stay(self):
        system, version = self.tools(), self.base / "version"
        version.write_text(f"#!/bin/sh\n: > '{self.ran}'\n", encoding="ascii")
        version.chmod(0o700)
        for installed in (False, True):
            if installed:
                (system / "claude").symlink_to(version)
            with (
                self.subTest(installed=installed), patch.object(shared, "_SYSTEM_PROGRAMS", (str(system / "claude"),)),
                patch.object(shared, "_DEFAULT_PATH", str(system)),
            ):
                guard = shared.AccountGuard(str(self.home))
                guard.start()
                try:
                    ahead = f"{guard.scratch}/programs:" if installed else ""
                    # An empty entry, and an empty PATH, mean the folder the child starts in.
                    for path, cwd in (
                        (f"@{system}", None), (f"{self.base}:@{system}", None), (f"@{system}:", self.base), ("@", system),
                    ):
                        found = self.shell(path.replace("@", ""), self.base, cwd=cwd)[1:]
                        self.assertEqual(found, (path.replace("@", ahead), ["1" if installed else "127"]), path)
                    subprocess.run(["cat"], env={"PATH": str(system)}, stdin=subprocess.DEVNULL, check=True, timeout=10.0)
                    # A child without PATH uses the default of the system.
                    self.assertEqual(shared._unwatched_env({}, "."), {"PATH": f"{ahead}{system}"} if installed else {})
                    for program in (system / "claude", version) if installed else ():
                        with self.assertRaises(RealAccountAccess):
                            subprocess.run([str(program)], timeout=10.0)
                finally:
                    found = [entry.partition(": ")[0] for entry in guard.stop()]
                self.assertEqual(found, [shared.PROGRAM] * (6 if installed else 0))
        self.assertFalse(self.ran.exists())

    def test_a_suite_fails_when_a_program_it_started_changed_the_state(self):
        with shared._quiet():
            self.state.mkdir(mode=0o700)
            (self.state / "old").touch()
        for title, script in (
            ("new file", ": > \"$1/new\""), ("changed file", "echo x > \"$1/old\""),
            ("other permissions", "chmod 640 \"$1/old\""), ("removed file", "rm \"$1/new\""),
        ):
            with self.subTest(title):
                with (
                    patch.object(shared, "_ACCOUNT_HOME", str(self.home)),
                    patch.object(unittest, "addModuleCleanup") as register,
                ):
                    guard_real_accounts()
                subprocess.run(["/bin/sh", "-c", script, "_", str(self.state)], check=True, timeout=10.0)
                with self.assertRaisesRegex(RealAccountAccess, "changed account state: .*another program of this account"):
                    register.call_args.args[0]()
        self.assertEqual(self.guard.take(), [])

    def test_only_a_child_with_the_exact_code_a_suite_names_starts_unchanged(self):
        code = "import sys\nprint(open('/proc/self/cmdline', 'rb').read().split(b'\\0')[3] == sys.argv[1].encode())\n"
        self.assertEqual(self.python(code, code).stdout, "False\n")
        with patch.object(shared, "_exact", {code}):
            self.assertEqual(self.python(code, code).stdout, "True\n")
            self.assertEqual(self.python(code + "\n", code + "\n").stdout, "False\n")
            nested = "import subprocess, sys\nsubprocess.run([sys.executable, '-IB', '-c', sys.argv[1], sys.argv[1]])\n"
            self.assertEqual(self.python(nested, code).stdout, "True\n")

    def test_a_python_child_that_stays_inside_its_scratch_runs_as_before(self):
        code = "from __future__ import annotations\nimport sys\nprint(__name__, sys.argv)\nraise SystemExit(7)\n"
        child = self.python(code, "one", "two words")
        self.assertEqual((child.returncode, child.stderr), (7, ""))
        self.assertEqual(child.stdout, "__main__ ['-c', 'one', 'two words']\n")
        self.assertEqual(self.guard.take(), [])

    def test_the_account_commands_of_this_checkout_are_refused_and_a_scratch_checkout_is_not(self):
        # Each start would end with a usage message if the guard let it through.
        for argv in (
            [str(REPO_ROOT / "oc-sandbox"), "claude", "no-such-command"],
            ["/bin/bash", str(REPO_ROOT / "oc-sandbox"), "google", "no-such-command"],
            [sys.executable, "-IB", str(REPO_ROOT / "oc_claude" / "cli_entry.py")],
            [sys.executable, "-IB", str(REPO_ROOT / "oc_google" / "cli_entry.py")],
            [sys.executable, "-IB", str(REPO_ROOT / "oc-openai-session.py"), "--remote-session"],
            [str(REPO_ROOT / "oc-sandbox"), "--provider", "claude/work", "-n"],
            [str(REPO_ROOT / "oc-sandbox"), "-n", "--provider=google"],
        ):
            with self.subTest(argv=argv):
                self.assert_refused(shared.COMMAND, lambda argv=argv: subprocess.run(argv, capture_output=True, timeout=10.0))
        done = subprocess.run(
            [str(launcher_checkout(self.base)), "claude", "status"], env={"HOME": str(self.home), "PATH": "/usr/bin:/bin"},
            capture_output=True, text=True, timeout=10.0,
        )
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertEqual(json.loads(done.stdout), ["oc_claude/cli_entry.py", "local", "status"])
        self.assertEqual(self.guard.take(), [])

    def test_a_launcher_copy_that_looks_into_the_account_home_is_refused(self):
        launcher = self.base / "oc-sandbox"
        shutil.copy2(REPO_ROOT / "oc-sandbox", launcher)
        for argv in (
            [str(launcher), "-i", "relay-0", "-n"], ["/bin/bash", str(launcher), "-n", "-i", "relay-0"],
            ["bash", "-o", "pipefail", str(launcher), "-i", "relay-0"],
        ):
            with self.subTest(argv=argv):
                self.assert_refused(shared.COMMAND, lambda argv=argv: subprocess.run(argv, capture_output=True, timeout=10.0))
        env = {"HOME": str(self.home), "PATH": "/usr/bin:/bin"}
        skipped = subprocess.run([str(launcher), "-l", "-n", "-a"], env=env, capture_output=True, text=True, timeout=10.0)
        self.assertIn("-a only makes sense with -d", skipped.stderr)
        shared.launcher_uses_only_home(launcher)
        done = subprocess.run(
            [str(launcher), "-i", "relay-0", "-n"], env=env, capture_output=True, text=True, timeout=10.0,
        )
        self.assertEqual(done.returncode, 2)
        self.assertIn("invalid instance name", done.stderr)
        self.assertEqual(self.guard.take(), [])
        with self.assertRaisesRegex(AssertionError, "in another way now"):
            shared.launcher_uses_only_home(launcher)

    def test_a_suite_with_the_guard_fails_the_test_that_hides_an_access(self):
        def hide():
            with contextlib.suppress(AssertionError):
                os.stat(self.state)

        class Example(unittest.TestCase):
            def test_clean(self):
                """Reach nothing."""

            def test_hidden(self):
                hide()

        with (
            patch.object(shared, "_ACCOUNT_HOME", str(self.home)),
            patch.object(unittest, "addModuleCleanup") as register,
        ):
            guard_real_accounts()
        finish = register.call_args.args[0]
        result = unittest.TestResult()
        try:
            # Not as a suite: a suite would run the module fixtures of this file a second time.
            for name in ("test_clean", "test_hidden"):
                Example(name).run(result)
            hide()
        finally:
            with self.assertRaisesRegex(RealAccountAccess, "outside a test"):
                finish()
        self.assertEqual(result.testsRun, 2)
        self.assertEqual(result.errors, [])
        ((failed, message),) = result.failures
        self.assertEqual(failed.id().rpartition(".")[2], "test_hidden")
        self.assertIn(str(self.state), message)


if __name__ == "__main__":
    unittest.main()
