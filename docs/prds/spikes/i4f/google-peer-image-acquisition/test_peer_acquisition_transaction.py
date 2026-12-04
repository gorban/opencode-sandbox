"""Offline transaction tests with synthetic commands and proxy settlements."""

from contextlib import contextmanager
from dataclasses import replace
import hashlib
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from peer_acquisition_commands import build_inspect, build_pull, build_save
from peer_acquisition_stage import EXPORT_RECEIPT_NAME, FinalizedStage, finalize_stage
from peer_acquisition_transaction import (
    AcquisitionTransactionError, ProxySettlement, run_acquisition_transaction,
)
from peer_image_inspect import project_image_inspect
from peer_image_receipt import _pull_image_id
from peer_origin_server import ServeOutcome
from test_peer_acquisition_commands import _paths
from test_peer_acquisition_plan import _load, _raw, _record
from test_peer_image_archive import _fixture
from test_peer_image_receipt import _DIFF_IDS, _IMAGE_ID, _PULL, _inspect_bytes


class FakeGuest:
    generation = "pull-01"

    def __init__(self):
        self.events = []
        self.commands = []
        self.deadlines = []
        self.deny = ProxySettlement("deny-01", ServeOutcome(1, policy_denied=1))
        self.actual = ProxySettlement(self.generation, ServeOutcome(2, authorized_clean=2))
        self.outputs = {"pull": _PULL, "inspect": _inspect_bytes(), "save": b""}
        self.failures = {}
        self.export_overrides = {}
        self.finalized_overrides = {}
        self.suppress_pull_error = False

    def _record(self, event, deadline):
        self.events.append(event)
        self.deadlines.append(deadline)
        if event in self.failures:
            raise self.failures[event]

    def verify_deny_probe(self, _plan, deadline):
        self._record("deny", deadline)
        return self.deny

    @contextmanager
    def pull_proxy(self, _plan, deadline):
        self._record("ready", deadline)
        try:
            yield self
        except (RuntimeError, KeyboardInterrupt, SystemExit):
            if not self.suppress_pull_error:
                raise
        finally:
            self._record("proxy-exit", deadline)

    def settle(self, deadline):
        self._record("settle", deadline)
        return self.actual

    def execute(self, command, deadline, *, stdout_limit):
        operation = command.argv[2]
        self.last_operation = operation
        self._record(operation, deadline)
        self.commands.append((command, stdout_limit))
        return self.outputs[operation]

    def verify_command_quiescence(self, deadline):
        self._record(self.last_operation + "-quiescence", deadline)

    def verify_export(self, _paths, source_receipt, source_receipt_sha256, deadline):
        self._record("verify", deadline)
        source = json.loads(source_receipt)
        record = {
            "schema": "google-peer-oci-export-v1",
            "archive_size": 10240,
            "archive_sha256": "b" * 64,
            "manifest_digest": "sha256:" + "c" * 64,
            "config_digest": "sha256:" + source["image_id"],
            "layer_digests": ["sha256:" + "d" * 64 for _ in source["diff_ids"]],
            "diff_ids": source["diff_ids"],
            "source_receipt_sha256": source_receipt_sha256,
            **self.export_overrides,
        }
        raw = json.dumps(record, sort_keys=True, separators=(",", ":")).encode("ascii")
        base = FinalizedStage(
            record["archive_size"], record["archive_sha256"], source_receipt_sha256,
            hashlib.sha256(raw).hexdigest(), raw,
        )
        self.finalized = replace(base, **self.finalized_overrides)
        return self.finalized


class TransactionTests(unittest.TestCase):
    def setUp(self):
        self.plan = _load(_raw(_record()))
        self.paths = _paths()
        self.deadline = 20
        clock = patch("peer_acquisition_transaction.time.monotonic", return_value=1)
        self.clock = clock.start()
        self.addCleanup(clock.stop)

    def transaction(self, guest):
        return run_acquisition_transaction(self.plan, self.paths, guest, deadline=self.deadline)

    def test_exact_sequence_proxy_environments_and_receipt_hashes(self):
        guest = FakeGuest()
        result = self.transaction(guest)
        self.assertEqual(guest.events, [
            "deny", "ready", "pull", "pull-quiescence", "settle", "proxy-exit",
            "inspect", "inspect-quiescence", "save", "save-quiescence", "verify",
        ])
        self.assertEqual(set(guest.deadlines), {self.deadline})
        self.assertEqual(guest.commands, [
            (build_pull(self.plan, self.paths), 72),
            (build_inspect(self.paths, _IMAGE_ID), 128 * 1024),
            (build_save(self.paths, _IMAGE_ID), 4096),
        ])
        self.assertEqual(result.plan_sha256, self.plan.sha256)
        self.assertEqual(result.image_id, "sha256:" + _IMAGE_ID)
        self.assertEqual(result.deny_probe, guest.deny)
        self.assertEqual(result.pull_proxy, guest.actual)
        self.assertEqual(result.source_receipt_sha256, hashlib.sha256(result.source_receipt).hexdigest())
        self.assertEqual(result.export_receipt_sha256, hashlib.sha256(result.export_receipt).hexdigest())
        self.assertIs(result.export_receipt, guest.finalized.export_receipt)
        self.assertEqual(json.loads(result.export_receipt)["diff_ids"], _DIFF_IDS)

    def test_real_archive_verifier_composes_with_save_and_receipt(self):
        archive, fixture = _fixture()
        archive_sha256 = hashlib.sha256(archive).hexdigest()

        class ArchiveGuest(FakeGuest):
            def execute(self, command, deadline, *, stdout_limit):
                result = super().execute(command, deadline, stdout_limit=stdout_limit)
                if command.argv[2] == "save":
                    path.write_bytes(archive)
                    path.chmod(0o600)
                return result

            def verify_export(self, paths, receipt, _receipt_sha, _deadline):
                return finalize_stage(paths.archive, receipt)

        with tempfile.TemporaryDirectory(prefix="oc-peer-transaction-") as root:
            path = Path(root) / "image.tar"
            self.paths = _paths(archive=str(path))
            guest = ArchiveGuest()
            guest.outputs["pull"] = (f"sha256:{fixture['image_id']}\n").encode("ascii")
            guest.outputs["inspect"] = _inspect_bytes(
                Id=fixture["image_id"], RootFS={"Type": "layers", "Layers": fixture["diff_ids"]},
            )
            result = self.transaction(guest)
            self.assertEqual(result.export_receipt, (path.parent / EXPORT_RECEIPT_NAME).read_bytes())
        self.assertEqual(json.loads(result.export_receipt)["archive_sha256"], archive_sha256)
        self.assertEqual(json.loads(result.export_receipt)["config_digest"], result.image_id)

    def test_requires_a_positive_independently_reaped_deny_probe(self):
        for deny in (
            None, ServeOutcome(1, policy_denied=1),
            ProxySettlement("../unsafe", ServeOutcome(1, policy_denied=1)),
            ProxySettlement("deny-01", ServeOutcome(1, authorized_clean=1)),
            ProxySettlement("deny-01", ServeOutcome(2, policy_denied=1, parent_stopped=1)),
        ):
            with self.subTest(deny=deny):
                guest = FakeGuest()
                guest.deny = deny
                with self.assertRaisesRegex(AcquisitionTransactionError, "isolated deny probe"):
                    self.transaction(guest)
                self.assertEqual(guest.events, ["deny"])

    def test_refuses_deny_generation_reuse_before_running_pull(self):
        guest = FakeGuest()
        guest.generation = guest.deny.generation
        with self.assertRaisesRegex(AcquisitionTransactionError, "pull and proxy settlement"):
            self.transaction(guest)
        self.assertEqual(guest.events, ["deny", "ready", "proxy-exit"])

    def test_refuses_missing_mismatched_or_nonclean_actual_pull_outcomes(self):
        cases = (
            None, ProxySettlement("mixed-02", ServeOutcome(1, authorized_clean=1)),
            ProxySettlement("pull-01", ServeOutcome(0)),
            ProxySettlement("pull-01", ServeOutcome(129, authorized_clean=129)),
            ProxySettlement("pull-01", ServeOutcome(True, authorized_clean=1)),
            ProxySettlement("pull-01", ServeOutcome(1, authorized_clean=True)),
            ProxySettlement("pull-01", ServeOutcome(2, authorized_clean=1)),
            ProxySettlement("pull-01", ServeOutcome(2, authorized_clean=1, policy_denied=1)),
            ProxySettlement("pull-01", ServeOutcome(2, authorized_clean=1, operational_failure=1)),
            ProxySettlement("pull-01", ServeOutcome(2, authorized_clean=1, parent_stopped=1)),
            ProxySettlement("pull-01", ServeOutcome(2, authorized_clean=1, endpoint_rejected=1)),
        )
        for actual in cases:
            with self.subTest(actual=actual):
                guest = FakeGuest()
                guest.actual = actual
                with self.assertRaisesRegex(AcquisitionTransactionError, "pull and proxy settlement"):
                    self.transaction(guest)
                self.assertEqual(guest.events, [
                    "deny", "ready", "pull", "pull-quiescence", "settle", "proxy-exit",
                ])

    def test_no_local_command_after_failed_pull_settlement_or_close(self):
        for event, suppressed in (
            ("pull", False), ("pull", True), ("settle", False), ("settle", True),
            ("proxy-exit", False),
        ):
            with self.subTest(event=event, suppressed=suppressed):
                guest = FakeGuest()
                guest.failures[event] = RuntimeError("private adapter diagnostic")
                guest.suppress_pull_error = suppressed
                with self.assertRaisesRegex(AcquisitionTransactionError,
                                            "^Acquisition failed during pull and proxy settlement$") as error:
                    self.transaction(guest)
                self.assertIsNone(error.exception.__context__)
                self.assertEqual(guest.events[-1], "proxy-exit")
                self.assertEqual(guest.events.count("pull"), 1)
                self.assertNotIn("inspect", guest.events)

    def test_pull_identity_must_be_complete_and_match_inspect_before_save(self):
        for command, stdout, stage in (
            ("pull", b"a" * 12, "pull and proxy settlement"),
            ("pull", b"a" * 73, "pull and proxy settlement"),
            ("inspect", _inspect_bytes(Id="f" * 64), "offline image inspection"),
            ("inspect", _inspect_bytes(Architecture="arm64"), "offline image inspection"),
        ):
            with self.subTest(command=command, stage=stage):
                guest = FakeGuest()
                guest.outputs[command] = stdout
                with self.assertRaisesRegex(AcquisitionTransactionError, stage):
                    self.transaction(guest)
                self.assertNotIn("save", guest.events)
                self.assertNotIn("verify", guest.events)

    def test_save_failure_does_not_verify_or_retry(self):
        guest = FakeGuest()
        guest.failures["save"] = RuntimeError("synthetic save failure")
        with self.assertRaisesRegex(AcquisitionTransactionError, "offline image export"):
            self.transaction(guest)
        self.assertEqual(guest.events[-2:], ["save", "save-quiescence"])

    def test_command_quiescence_failure_prevents_using_output_or_advancing(self):
        for command, stage, later in (
            ("pull", "pull and proxy settlement", ("settle", "inspect", "save", "verify")),
            ("inspect", "offline image inspection", ("save", "verify")),
            ("save", "offline image export", ("verify",)),
        ):
            with self.subTest(command=command):
                guest = FakeGuest()
                check = command + "-quiescence"
                guest.failures[check] = RuntimeError("owned process state uncertain")
                with (
                    patch("peer_acquisition_transaction._pull_image_id", wraps=_pull_image_id) as image_id,
                    patch("peer_acquisition_transaction.project_image_inspect",
                          wraps=project_image_inspect) as project,
                    self.assertRaisesRegex(AcquisitionTransactionError, stage),
                ):
                    self.transaction(guest)
                if command == "pull":
                    image_id.assert_not_called()
                if command != "save":
                    project.assert_not_called()
                self.assertEqual(guest.events.count(command), 1)
                self.assertEqual(guest.events.count(check), 1)
                self.assertTrue(set(later).isdisjoint(guest.events))
                self.assertEqual(guest.events.count("proxy-exit"), 1)

    def test_proxy_cleanup_cannot_suppress_or_replace_active_control(self):
        for control_type in (KeyboardInterrupt, SystemExit):
            for cleanup in ("suppress", "ordinary error", "replacement control"):
                with self.subTest(control=control_type.__name__, cleanup=cleanup):
                    guest = FakeGuest()
                    control = control_type("original control")
                    guest.failures["pull"] = control
                    if cleanup == "suppress":
                        guest.suppress_pull_error = True
                    elif cleanup == "ordinary error":
                        guest.failures["pull-quiescence"] = RuntimeError("private process check")
                        guest.failures["proxy-exit"] = RuntimeError("private cleanup error")
                    else:
                        guest.failures["proxy-exit"] = SystemExit("replacement control")
                    with self.assertRaises(control_type) as error:
                        self.transaction(guest)
                    self.assertIs(error.exception, control)
                    self.assertIsNone(error.exception.__context__)
                    self.assertIsNone(error.exception.__cause__)
                    self.assertEqual(guest.events, [
                        "deny", "ready", "pull", "pull-quiescence", "proxy-exit",
                    ])

    def test_export_verification_correlates_closed_evidence(self):
        for changes in (
            {"config_digest": "sha256:" + "f" * 64},
            {"source_receipt_sha256": "f" * 64},
            {"archive_size": 0}, {"archive_sha256": "missing"},
            {"diff_ids": list(reversed(_DIFF_IDS))},
            {"layer_digests": []}, {"unexpected": False},
        ):
            with self.subTest(changes=changes):
                guest = FakeGuest()
                guest.export_overrides = changes
                with self.assertRaisesRegex(AcquisitionTransactionError, "archive verification"):
                    self.transaction(guest)
                self.assertEqual(guest.events[-3:], ["save", "save-quiescence", "verify"])

    def test_finalized_pins_are_exact_and_receipt_bytes_are_canonical(self):
        for overrides in (
            {"archive_size": True}, {"archive_size": 10241},
            {"archive_sha256": "f" * 64}, {"source_receipt_sha256": "f" * 64},
            {"export_receipt_sha256": "f" * 64}, {"export_receipt": None},
            {"export_receipt": b" " * (64 * 1024 + 1)},
        ):
            with self.subTest(overrides=overrides.keys()):
                guest = FakeGuest()
                guest.finalized_overrides = overrides
                with self.assertRaisesRegex(AcquisitionTransactionError, "archive verification"):
                    self.transaction(guest)

        guest = FakeGuest()
        verify = guest.verify_export

        def noncanonical(*args):
            finalized = verify(*args)
            raw = finalized.export_receipt + b"\n"
            return replace(finalized, export_receipt=raw,
                           export_receipt_sha256=hashlib.sha256(raw).hexdigest())

        guest.verify_export = noncanonical
        with self.assertRaisesRegex(AcquisitionTransactionError, "archive verification"):
            self.transaction(guest)

    def test_final_deadline_check_and_preflight_fails_before_side_effects(self):
        guest = FakeGuest()
        self.plan = replace(self.plan, sha256="bad plan hash")
        with self.assertRaisesRegex(AcquisitionTransactionError, "preflight"):
            self.transaction(guest)
        self.assertEqual(guest.events, [])
        self.plan = _load(_raw(_record()))

        verify = guest.verify_export

        def finishes_late(*args):
            self.clock.return_value = self.deadline
            return verify(*args)

        guest.verify_export = finishes_late
        with self.assertRaisesRegex(AcquisitionTransactionError, "archive verification"):
            self.transaction(guest)
        self.assertEqual(guest.events[-1], "verify")


if __name__ == "__main__":
    unittest.main()
