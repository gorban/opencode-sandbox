"""Check bounded ordinary pool projection from synthetic protected inputs."""

from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, contextmanager, nullcontext
from dataclasses import asdict, replace
import errno
import fcntl
from hashlib import sha256
import json
import os
from pathlib import Path
import socket
import subprocess
from tempfile import TemporaryDirectory
from threading import Lock, Thread, current_thread
from typing import cast
import unittest
from unittest.mock import Mock, patch

from oc_openai.exposure import ExposureLedger
from oc_openai.scoped_exposure import ScopedClaim, ScopedExposure, _ANCHOR as _LEGACY_ANCHOR, _JOURNAL as _LEGACY_JOURNAL
from oc_providers import ordinary_charge_publication as publication
from oc_providers import ordinary_charged_candidate as charged
from oc_providers import ordinary_exposure_reservation as reservation
from oc_providers.contracts import ActiveBinding, MAX_PROVIDER_SLOTS, ProviderIntegrityError
from oc_providers.ordinary_composer import _BootMoment
from oc_providers.ordinary_first_dispatch import _FirstWriteReceipt
from oc_providers.prepared_route import PreparedRouteBinding
from oc_providers.standing_policy_fs import ObjectIdentity
from oc_providers.exposure_accounting import (
    OutstandingDebit, PoolBinding, PoolSnapshot, SettledDebit, SettlementOutcome, project_exposure,
)
from oc_providers.standing_policy_records import ExposureLimits, ExposureObservation, PolicyError

LIMITS = ExposureLimits("synthetic-shared-scope", "tokens", "window", 8, 2, 30, 4, 2)
BINDING = PoolBinding(LIMITS.scope, LIMITS.units, LIMITS.window, 2, 0, "a" * 64)
EMPTY = PoolSnapshot(BINDING, (), (), False)
CHARGED = SettledDebit("b" * 64, 2, 2, 10, 2, 7, SettlementOutcome.VERIFIED_CHARGED)
UNSENT = SettledDebit("c" * 64, 2, 2, 10, 0, 0, SettlementOutcome.VERIFIED_NO_SEND)
ACTIVE = OutstandingDebit("d" * 64, 2, 2, 10, False)
MAX_NUMBER = (1 << 63) - 1
REFUSAL = "policy_invalid_exposure_snapshot"


def project(snapshot=EMPTY, *, limits=LIMITS, expected=BINDING, rule_limits=(LIMITS, LIMITS)):
    return project_exposure(limits, expected=expected, rule_limits=rule_limits, snapshot=snapshot)


class ExposureAccountingTests(unittest.TestCase):
    def assert_refusal(self, snapshot=EMPTY, **inputs):
        with self.assertRaises(PolicyError) as refused:
            project(snapshot, **inputs)
        self.assertEqual(refused.exception.code, REFUSAL)
        self.assertEqual(str(refused.exception), REFUSAL)
        self.assertIsNone(refused.exception.__context__)

    def test_empty_and_mixed_complete_snapshots(self):
        self.assertEqual(
            project(rule_limits=(LIMITS,) * MAX_PROVIDER_SLOTS),
            ExposureObservation(LIMITS, False, 8, 2, 30),
        )
        mixed = replace(EMPTY, settled=(CHARGED, UNSENT), outstanding=(ACTIVE,))
        self.assertEqual(project(mixed), ExposureObservation(LIMITS, False, 4, 1, 13))

    def test_each_dimension_exactly_exhausted_without_hold(self):
        other = replace(ACTIVE, operation="e" * 64)
        for candidate, expected in (
            (replace(EMPTY, outstanding=(replace(ACTIVE, attempts=8),)), (0, 1, 20)),
            (replace(EMPTY, outstanding=(ACTIVE, other)), (4, 0, 10)),
            (replace(EMPTY, outstanding=(replace(ACTIVE, reserved_usage=30),)), (6, 1, 0)),
        ):
            with self.subTest(expected=expected):
                observed = project(candidate)
                self.assertEqual(observed, ExposureObservation(LIMITS, False, *expected))
                self.assertFalse(observed.permits(LIMITS, LIMITS.delegated_units, LIMITS.upstream_attempts))

    def test_each_independently_over_cap_holds_every_dimension(self):
        for rows in (
            (replace(ACTIVE, attempts=9),),
            tuple(replace(ACTIVE, operation=f"{index:064x}", attempts=1, reserved_usage=1) for index in range(3)),
            (replace(ACTIVE, reserved_usage=31),),
        ):
            with self.subTest(rows=len(rows)):
                self.assertEqual(
                    project(replace(EMPTY, outstanding=rows)),
                    ExposureObservation(LIMITS, True, 0, 0, 0),
                )

    def test_sum_over_signed_64_bit_cap_cannot_wrap(self):
        limits = replace(LIMITS, requests=MAX_NUMBER, usage=MAX_NUMBER)
        settled = replace(CHARGED, reserved_attempts=MAX_NUMBER, attempts=MAX_NUMBER)
        self.assertEqual(
            project(replace(EMPTY, settled=(settled,), outstanding=(ACTIVE,)), limits=limits, rule_limits=(limits,)),
            ExposureObservation(limits, True, 0, 0, 0),
        )

    def test_same_digest_cannot_substitute_other_binding(self):
        for binding in (
            replace(BINDING, scope="different-shared-scope"),
            replace(BINDING, units="requests"),
            replace(BINDING, window="other-window"),
            replace(BINDING, epoch=BINDING.epoch + 1),
            replace(BINDING, revision=BINDING.revision + 1),
            replace(BINDING, snapshot_digest="f" * 64),
        ):
            with self.subTest(binding=binding):
                self.assert_refusal(replace(EMPTY, binding=binding))

    def test_expected_scheme_must_match_limits_even_when_snapshot_agrees(self):
        expected = replace(BINDING, units="requests")
        self.assert_refusal(replace(EMPTY, binding=expected), expected=expected)

    def test_binding_refuses_out_of_domain_epoch_revision_and_digest(self):
        for binding in (
            replace(BINDING, epoch=0),
            replace(BINDING, epoch=MAX_NUMBER + 1),
            replace(BINDING, revision=-1),
            replace(BINDING, snapshot_digest="A" * 64),
        ):
            with self.subTest(binding=binding):
                self.assert_refusal(replace(EMPTY, binding=binding), expected=binding)

    def test_rule_bindings_must_include_full_exact_limits(self):
        self.assert_refusal(rule_limits=cast(tuple[ExposureLimits, ...], None))
        for rules in (
            (),
            cast(tuple[ExposureLimits, ...], [LIMITS]),
            (LIMITS,) * (MAX_PROVIDER_SLOTS + 1),
            (LIMITS, replace(LIMITS, requests=7)),
            (LIMITS, replace(LIMITS, usage=31)),
            (LIMITS, replace(LIMITS, upstream_attempts=1)),
            (LIMITS, replace(LIMITS, delegated_units=3)),
        ):
            with self.subTest(rules=len(rules)):
                self.assert_refusal(rule_limits=rules)

    def test_forged_limits_booleans_cannot_compare_equal_to_integer(self):
        limits = replace(LIMITS, requests=1, upstream_attempts=1)
        forged = replace(limits)
        object.__setattr__(forged, "requests", True)
        self.assertEqual(forged, limits)
        self.assert_refusal(limits=limits, rule_limits=(forged,))
        self.assert_refusal(limits=forged, rule_limits=(limits,))

    def test_forged_limits_cannot_bypass_existing_numeric_invariants(self):
        for name, value in (
            ("upstream_attempts", LIMITS.requests + 1),
            ("delegated_units", LIMITS.usage + 1),
            ("requests", MAX_NUMBER + 1),
            ("concurrency", 0),
        ):
            forged = replace(LIMITS)
            object.__setattr__(forged, name, value)
            with self.subTest(field=name):
                self.assert_refusal(limits=forged, rule_limits=(forged,))

    def test_exact_scalar_validation_precedes_binding_comparison(self):
        false_revision = replace(BINDING, revision=cast(int, False))
        self.assertEqual(false_revision, BINDING)
        self.assert_refusal(replace(EMPTY, binding=false_revision))
        self.assert_refusal(expected=false_revision)

        class TextSubclass(str):
            pass

        string_scope = replace(BINDING, scope=TextSubclass(BINDING.scope))
        self.assertEqual(string_scope, BINDING)
        self.assert_refusal(replace(EMPTY, binding=string_scope))

    def test_missing_fields_refuse_even_in_exact_dataclass(self):
        self.assert_refusal(object.__new__(PoolSnapshot))
        self.assert_refusal(expected=object.__new__(PoolBinding))
        self.assert_refusal(limits=object.__new__(ExposureLimits))
        self.assert_refusal(rule_limits=(object.__new__(ExposureLimits),))
        self.assert_refusal(replace(EMPTY, settled=(object.__new__(SettledDebit),)))
        self.assert_refusal(replace(EMPTY, outstanding=(object.__new__(OutstandingDebit),)))

    def test_no_refusal_degrades_to_verified_empty_snapshot(self):
        self.assert_refusal(cast(PoolSnapshot, None))
        self.assert_refusal(replace(EMPTY, held=cast(bool, 1)))
        self.assert_refusal(replace(EMPTY, settled=cast(tuple[SettledDebit, ...], [])))
        self.assert_refusal(replace(EMPTY, outstanding=cast(tuple[OutstandingDebit, ...], [])))

    def test_duplicate_operation_refuses_within_and_across_partitions(self):
        for snapshot in (
            replace(EMPTY, settled=(CHARGED, replace(UNSENT, operation=CHARGED.operation))),
            replace(EMPTY, outstanding=(ACTIVE, replace(ACTIVE, unresolved=True))),
            replace(EMPTY, settled=(CHARGED,), outstanding=(replace(ACTIVE, operation=CHARGED.operation),)),
        ):
            with self.subTest(snapshot=snapshot):
                self.assert_refusal(snapshot)

    def test_exact_combined_row_cap_and_oversized_view(self):
        unsent = tuple(replace(UNSENT, operation=f"{index:064x}") for index in range(4_095))
        full = replace(EMPTY, settled=unsent, outstanding=(ACTIVE,))
        self.assertEqual(project(full), ExposureObservation(LIMITS, False, 6, 1, 20))
        oversized = replace(full, outstanding=(ACTIVE, replace(ACTIVE, operation="e" * 64)))
        self.assert_refusal(oversized)

    def test_invalid_values_refuse_even_when_already_held(self):
        held = replace(EMPTY, held=True)
        for row in (
            replace(ACTIVE, operation="g" * 64),
            replace(ACTIVE, operation="f" * 63),
            replace(ACTIVE, operation="F" * 64),
            replace(ACTIVE, attempts=cast(int, True)),
            replace(ACTIVE, reserved_usage=-1),
            replace(ACTIVE, reserved_usage=MAX_NUMBER + 1),
            replace(ACTIVE, unresolved=cast(bool, 0)),
            replace(ACTIVE, epoch=BINDING.epoch + 1),
        ):
            with self.subTest(row=row):
                self.assert_refusal(replace(held, outstanding=(row,)))

    def test_unresolved_row_does_not_hide_a_later_invalid_row(self):
        unresolved = replace(ACTIVE, unresolved=True)
        invalid = replace(ACTIVE, operation="e" * 64, attempts=0)
        self.assert_refusal(replace(EMPTY, outstanding=(unresolved, invalid)))

    def test_charged_and_no_send_outcomes_are_closed_and_bounded(self):
        for row in (
            replace(CHARGED, attempts=0),
            replace(CHARGED, attempts=1),
            replace(CHARGED, attempts=3),
            replace(CHARGED, attempts=0, usage=0),
            replace(CHARGED, usage=11),
            replace(CHARGED, usage=-1),
            replace(CHARGED, reserved_usage=0, usage=0),
            replace(CHARGED, reserved_attempts=cast(int, True), attempts=1),
            replace(CHARGED, outcome=cast(SettlementOutcome, "verified_charged")),
            replace(CHARGED, outcome=object.__new__(SettlementOutcome)),
            replace(UNSENT, attempts=1),
            replace(UNSENT, usage=1),
            replace(UNSENT, reserved_attempts=0),
        ):
            with self.subTest(row_type=type(row.outcome), attempts=row.attempts, usage=row.usage):
                self.assert_refusal(replace(EMPTY, settled=(row,)))

    def test_charged_attempts_remain_counted_at_zero_actual_usage(self):
        settled = replace(CHARGED, usage=0)
        snapshot = replace(EMPTY, settled=(settled,))
        self.assertEqual(project(snapshot), ExposureObservation(LIMITS, False, 6, 2, 30))

    def test_earlier_or_future_epoch_invalid_in_current_settled_partition(self):
        for epoch in (BINDING.epoch - 1, BINDING.epoch + 1):
            with self.subTest(epoch=epoch):
                self.assert_refusal(replace(EMPTY, settled=(replace(CHARGED, epoch=epoch),)))

    def test_reported_ambiguity_and_old_active_claim_hold(self):
        for row in (replace(ACTIVE, unresolved=True), replace(ACTIVE, epoch=BINDING.epoch - 1)):
            with self.subTest(row=row):
                self.assertEqual(
                    project(replace(EMPTY, outstanding=(row,))),
                    ExposureObservation(LIMITS, True, 0, 0, 0),
                )

    def test_protected_hold_covers_old_terminal_attribution_without_outstanding(self):
        fresh = replace(BINDING, epoch=BINDING.epoch + 1, revision=1, snapshot_digest="f" * 64)
        held = PoolSnapshot(fresh, (), (), True)
        self.assertEqual(project(held, expected=fresh), ExposureObservation(LIMITS, True, 0, 0, 0))
        # The owner alone can remove this hold after establishing wholly historical attribution.
        verified_fresh = replace(fresh, revision=2, snapshot_digest="e" * 64)
        snapshot = PoolSnapshot(verified_fresh, (), (), False)
        self.assertEqual(project(snapshot, expected=verified_fresh), ExposureObservation(LIMITS, False, 8, 2, 30))

    def test_opaque_identifiers_are_omitted_from_dto_representations(self):
        for identifier, record in (
            (BINDING.scope, BINDING),
            (BINDING.snapshot_digest, BINDING),
            (CHARGED.operation, CHARGED),
            (ACTIVE.operation, ACTIVE),
        ):
            with self.subTest(record_type=type(record)):
                self.assertNotIn(identifier, repr(record))


class _SpendFence:
    """Synthetic spent identities shared across independently held contexts."""

    def __init__(self):
        self.guard = Lock()
        self.keys = set()


class _Witness:
    """Independent synthetic state through both durable decision edges."""

    def __init__(self, head):
        self.head = head
        self.events = []
        self.hooks = {}
        self.fence = _SpendFence()

    def _mark(self, phase):
        self.events.append(phase)
        if phase in self.hooks:
            self.hooks[phase]()

    def readback(self):
        self._mark(f"read-{self.events.count('read')}")
        self.events.append("read")
        with self.fence.guard:
            return self.head

    def prepare(self, proposal):
        self._mark("prepare")
        keys = {
            ("operation", proposal.operation),
            ("generation", proposal.generation),
            ("submission", proposal.submission_commitment),
            ("grant", proposal.grant_commitment),
        }
        with self.fence.guard:
            if self.head != proposal.base or not self.fence.keys.isdisjoint(keys):
                raise PolicyError("synthetic witness refused")
            self.fence.keys.update(keys)
            self.head = reservation._WitnessHead(reservation._Phase.PREPARED_BLOCKING, proposal, "8" * 64)
        self._mark("prepared")
        return self.head

    def complete(self, prepared):
        self._mark("complete")
        with self.fence.guard:
            if self.head != prepared:
                raise AssertionError("witness refused")
            self.head = replace(prepared, phase=reservation._Phase.RECORDED_UNRESOLVED, commit_id="9" * 64)
        self._mark("completed")
        return self.head


class _ReservationCase:
    """Fixture-only provisioner. The leaf itself receives existing descriptors."""

    _PACKET = b"final synthetic provider buffer"
    _DIGEST = sha256(_PACKET).hexdigest()

    def __init__(self, stack, *, snapshot=EMPTY, limits=LIMITS):
        self.root = Path(stack.enter_context(TemporaryDirectory()))
        self.root.chmod(0o700)
        self.witness_file = self.root / reservation._JOURNAL
        self.lock_path = self.root / reservation._LOCK
        self.binding, self.base = self._base(snapshot, limits)
        self.snapshot = replace(snapshot, binding=self.binding)
        self.witness_file.write_bytes(self.base)
        self.lock_path.touch()
        self.witness_file.chmod(0o600)
        self.lock_path.chmod(0o600)
        directory = self._open(stack, self.root, os.O_RDONLY | os.O_DIRECTORY)
        append_fd = self._open(stack, self.witness_file, os.O_WRONLY | os.O_APPEND)
        read_fd = self._open(stack, self.witness_file, os.O_RDONLY)
        lock_fd = self._open(stack, self.lock_path, os.O_RDWR)
        self.files = reservation._HeldFiles(
            directory, append_fd, read_fd, lock_fd, os.geteuid(),
            self.measure(directory), self.measure(read_fd), self.measure(lock_fd),
        )
        self.intent = reservation.ReservationIntent(
            PreparedRouteBinding(ActiveBinding("google", "registered", "credential-gen", "work", "selection"),
                                 "subscription", "synthetic-model", "owner policy", "worker-id", "turn-id",
                                 "2" * 64, "3" * 64, "4" * 64),
            self.binding, "f" * 64, "private-owner", "lease-generation", "cohort", "a" * 64, "b" * 64,
            "c" * 64, "d" * 64, "e" * 64, "0" * 64, 1, 4,
        )
        self.wire = reservation.FinalProviderWrite(self._PACKET, self._DIGEST, len(self._PACKET), "egress-id", "1" * 64)
        self.approved = reservation._ApprovedWire(self._DIGEST, len(self._PACKET), "egress-id", "1" * 64, True)
        self.prior = reservation._BaseHead("7" * 64, self.binding, sha256(self.base).hexdigest(), self.intent.cohort)
        self.witness = _Witness(self.prior)
        self.authority = reservation._Authority(
            self.intent, self.approved, self.files, "6" * 64, self.snapshot, limits, (limits,), self.prior,
            _BootMoment(100, "boot", "resume"),
        )
        self.observe_override = {}
        self.observations = 0

    @staticmethod
    def _open(stack, path, flags):
        fd = os.open(path, flags | os.O_NOFOLLOW | os.O_CLOEXEC)
        stack.callback(os.close, fd)
        return fd

    @staticmethod
    def _base(snapshot, limits):
        binding = snapshot.binding
        record = {
            "pool": dict(scope=binding.scope, units=binding.units, window=binding.window,
                         revision=binding.revision, epoch=binding.epoch),
            "limits": asdict(limits),
            "settled": sorted((dict(asdict(debit), outcome=debit.outcome.value) for debit in snapshot.settled),
                              key=lambda row: row["operation"]),
            "outstanding": sorted((asdict(debit) for debit in snapshot.outstanding), key=lambda row: row["operation"]),
            "held": snapshot.held,
        }
        encode = lambda value: (json.dumps(value, sort_keys=True, separators=(",", ":")) + "\n").encode("ascii")
        normalized = sha256(b"ordinary-exposure-pool-snapshot-v1\0" + encode(record)).hexdigest()
        return replace(binding, snapshot_digest=normalized), encode(dict(record, version=1, kind="base", cohort="cohort"))

    @staticmethod
    def measure(fd):
        info = os.fstat(fd)
        return ObjectIdentity("synthetic-mount", info.st_dev, info.st_ino, "fixture-incarnation")

    def observe(self, authority):
        self.observations += 1
        return replace(reservation._Current(authority, _BootMoment(self.observations, "boot", "resume"), False),
                       **self.observe_override)

    def held(self, **kwargs):
        current = kwargs.pop("current", self.observe)
        measure = kwargs.pop("measure", self.measure)
        return reservation.HeldExposureAppend._from_owner(
            replace(self.authority, **kwargs), require_current=current, measure=measure, continuity=self.witness,
        )

    def append(self, held=None, intent=None, wire=None):
        return reservation.record_possible_send(held or self.held(), intent or self.intent, wire or self.wire)


class ChargedCandidateTests(unittest.TestCase):
    def fixture(self, *, provider="google", limits=LIMITS, revision=0, include_journal=False):
        stack = ExitStack()
        self.addCleanup(stack.close)
        start = replace(EMPTY, binding=replace(BINDING, revision=revision),
                        settled=(CHARGED, UNSENT), outstanding=(ACTIVE,))
        case = _ReservationCase(stack, snapshot=start, limits=limits)
        binding = replace(case.intent.route, registration=replace(case.intent.route.registration, provider=provider))
        intent = replace(case.intent, route=binding, generation=binding.registration.generation)
        case.intent = intent
        case.authority = replace(case.authority, intent=intent, rule_limits=(limits, limits))
        recorded = case.append()
        receipt = _FirstWriteReceipt(
            binding, intent.owner, "native-holder", "first-attempt", intent.operation,
            recorded.commit_id, sha256(b"accepted write").hexdigest(), case.wire.packet_sha256,
            intent.grant_commitment, case.wire.endpoint_commitment, _BootMoment(10, "boot", "resume"),
            recorded, intent.worker_transfer_commitment, sha256(b"native return").hexdigest(),
        )
        raw = case.witness_file.read_bytes()
        journal = charged._ActiveJournalReadback(
            recorded.pool, "cohort", sha256(raw).hexdigest(), sha256(raw[len(case.base):]).hexdigest(),
        )
        pending = OutstandingDebit(intent.operation, recorded.pool.epoch, intent.attempts, intent.reserved_usage, True)
        current = replace(case.snapshot, binding=recorded.pool, outstanding=(ACTIVE, pending))
        held = charged._HeldCharge(
            receipt, recorded, intent, case.witness.head, journal, current, limits, (limits, limits),
            "usage-observer", "terminal-association", limits.units,
        )
        scope = charged._ChargeScope(
            binding, receipt.owner_instance, receipt.holder, receipt.attempt, receipt.endpoint_commitment,
            receipt.original_worker_transfer_commitment, receipt.first_write_receipt, receipt.provider_application_sha256,
            receipt.operation, receipt.durable_spend_receipt, recorded.pool, recorded.file_sha256, recorded.frame_sha256,
        )
        usage = charged._ChargedUsage(
            scope, held.usage_observer, held.terminal_association, limits.units, 1, 2,
            sha256(b"independent terminal evidence").hexdigest(),
        )
        if include_journal:
            return held, usage, raw
        return held, usage

    @staticmethod
    def fixture_view(held, usage, snapshot, *, limit_override=None):
        """Model separately supplied complete evidence, with no new journal or witness."""
        limits = held.limits if limit_override is None else limit_override
        normalized, _ = _ReservationCase._base(snapshot, limits)
        recorded = replace(held.recorded, pool=normalized)
        return (
            replace(held, recorded=recorded, receipt=replace(held.receipt, recorded_reservation=recorded),
                    witness=replace(held.witness, proposal=replace(held.witness.proposal, pool=normalized)),
                    journal=replace(held.journal, pool=normalized), snapshot=replace(snapshot, binding=normalized),
                    limits=limits, rule_limits=(limits, limits)),
            replace(usage, scope=replace(usage.scope, pool=normalized)),
        )

    @staticmethod
    def next_snapshot(held, usage):
        debit = SettledDebit(
            held.intent.operation, held.recorded.pool.epoch, held.intent.attempts, held.intent.reserved_usage,
            usage.attempts, usage.usage, SettlementOutcome.VERIFIED_CHARGED,
        )
        return replace(
            held.snapshot, binding=replace(held.recorded.pool, revision=held.recorded.pool.revision + 1),
            settled=(*held.snapshot.settled, debit),
            outstanding=tuple(row for row in held.snapshot.outstanding if row.operation != held.intent.operation),
        )

    @contextmanager
    def no_effects(self):
        with ExitStack() as stack:
            spies = [
                stack.enter_context(patch.object(module, name, side_effect=AssertionError(name)))
                for module, name in (
                    (os, "open"), (os, "pread"), (os, "write"), (os, "fsync"), (socket, "socket"),
                    (reservation, "record_possible_send"), (_Witness, "prepare"), (_Witness, "complete"),
                )
            ]
            try:
                yield
            finally:
                for spy in spies:
                    spy.assert_not_called()

    def assert_refuses(self, held, usage):
        with self.no_effects(), self.assertRaisesRegex(
            ProviderIntegrityError, "^ordinary_charged_candidate_refused$",
        ) as caught:
            charged._build_charged_candidate(held, usage)
        self.assertTrue(caught.exception.__suppress_context__)

    def test_exact_canonical_output_keeps_independent_rows_and_is_inert(self):
        for provider in ("google", "claude"):
            with self.subTest(provider=provider):
                held, usage = self.fixture(provider=provider)
                expected, expected_base = _ReservationCase._base(self.next_snapshot(held, usage), held.limits)
                charge = [asdict(usage.scope), usage.observer, usage.terminal_association, usage.units,
                          usage.attempts, usage.usage, usage.terminal_evidence_sha256]
                charge_bytes = (json.dumps(charge, sort_keys=True, ensure_ascii=True, separators=(",", ":"))
                                + "\n").encode("ascii")
                with self.no_effects():
                    result = charged._build_charged_candidate(held, usage)
                    reordered = replace(held.snapshot, settled=held.snapshot.settled[::-1],
                                        outstanding=held.snapshot.outstanding[::-1])
                    self.assertEqual(charged._build_charged_candidate(replace(held, snapshot=reordered), usage), result)
                self.assertEqual((result.operation, result.prior_reservation_commit),
                                 (held.recorded.operation, held.recorded.commit_id))
                self.assertEqual((result.prior_file_sha256, result.prior_frame_sha256),
                                 (held.recorded.file_sha256, held.recorded.frame_sha256))
                self.assertEqual((result.before, result.after), (held.recorded.pool, expected))
                self.assertEqual(result.base, expected_base)
                self.assertEqual(result.base_sha256, sha256(expected_base).hexdigest())
                self.assertEqual(result.terminal_charge_commitment, sha256(
                    b"ordinary-exposure-terminal-charge-v1\0" + charge_bytes,
                ).hexdigest())
                for item in (held, held.journal, usage, usage.scope, result):
                    self.assertNotIn(held.intent.operation, repr(item))
                    self.assertNotIn(usage.terminal_evidence_sha256, repr(item))

    def test_exhaustion_and_hold_settle_but_do_not_allow_next_append(self):
        for status in ("available", "exhausted", "unresolved", "explicit hold"):
            with self.subTest(status=status):
                limits = replace(LIMITS, requests=5) if status == "exhausted" else LIMITS
                held, usage = self.fixture(limits=limits)
                if status == "unresolved":
                    pending = (replace(ACTIVE, unresolved=True), held.snapshot.outstanding[-1])
                    held, usage = self.fixture_view(held, usage, replace(held.snapshot, outstanding=pending))
                if status == "explicit hold":
                    held, usage = self.fixture_view(held, usage, replace(held.snapshot, held=True))
                with self.no_effects():
                    result = charged._build_charged_candidate(held, usage)
                settled = self.next_snapshot(held, usage)
                self.assertEqual(result.base, _ReservationCase._base(settled, limits)[1])
                next_case = _ReservationCase(self.enterContext(ExitStack()), snapshot=settled, limits=limits)
                with self.no_effects():
                    if status == "available":
                        new_intent = replace(next_case.intent, operation="8" * 64)
                        self.assertEqual(reservation._candidate(next_case.authority, new_intent, next_case.wire).base,
                                         result.base)
                    else:
                        with self.assertRaisesRegex(PolicyError, "^ordinary_exposure_reservation_refused$"):
                            reservation._candidate(next_case.authority, next_case.intent, next_case.wire)

    def test_equal_amounts_on_different_routes_cannot_substitute(self):
        google, google_usage = self.fixture(provider="google")
        claude, claude_usage = self.fixture(provider="claude")
        self.assertEqual((google_usage.attempts, google_usage.usage), (claude_usage.attempts, claude_usage.usage))
        self.assert_refuses(google, claude_usage)
        self.assert_refuses(claude, google_usage)

    def test_usage_observation_must_bind_exact_attempt_and_use_strict_counts(self):
        held, valid = self.fixture()
        for changed in (
            {"observer": "other-observer"}, {"terminal_association": "other-association"},
            {"terminal_evidence_sha256": "missing"}, {"units": "requests"},
            {"attempts": True}, {"attempts": 2}, {"usage": False}, {"usage": -1}, {"usage": 5},
        ):
            with self.subTest(changed=tuple(changed)):
                self.assert_refuses(held, replace(valid, **changed))
        for field in (
            "endpoint_commitment", "worker_transfer_commitment", "first_write_receipt", "application_request_sha256",
            "operation", "reservation_commit", "file_sha256", "frame_sha256",
        ):
            with self.subTest(field=field):
                self.assert_refuses(held, replace(valid, scope=replace(valid.scope, **{field: "5" * 64})))
        with self.no_effects():
            zero = charged._build_charged_candidate(held, replace(valid, usage=0))
        self.assertEqual(json.loads(zero.base)["settled"][-1]["usage"], 0)

    def test_terminal_evidence_cannot_alias_existing_commitment_domains(self):
        held, valid = self.fixture()
        for token in (
            valid.scope.application_request_sha256, valid.scope.worker_transfer_commitment,
            held.journal.file_sha256, held.recorded.pool.snapshot_digest,
            held.witness.proposal.base.file_sha256, held.intent.submission_commitment,
            held.receipt.binding.config_digest, held.receipt.binding.placement_digest, held.receipt.binding.exposure_digest,
        ):
            with self.subTest(token=token):
                self.assert_refuses(held, replace(valid, terminal_evidence_sha256=token))

    def test_intent_generation_and_operation_transfer_domains_are_independent(self):
        held, usage = self.fixture()
        intent = replace(held.intent, generation="crossed-generation")
        owner = reservation._commitment(
            "ordinary-exposure-owner-v1", [intent.owner, intent.generation, intent.submission_commitment],
        )
        rewritten = replace(held.witness.proposal, generation=intent.generation, owner_commitment=owner)
        self.assert_refuses(replace(held, intent=intent, witness=replace(held.witness, proposal=rewritten)), usage)
        alias = held.receipt.endpoint_commitment
        receipt = replace(held.receipt, original_worker_transfer_commitment=alias)
        scope = replace(usage.scope, worker_transfer_commitment=alias)
        self.assert_refuses(
            replace(held, receipt=receipt, intent=replace(held.intent, worker_transfer_commitment=alias)),
            replace(usage, scope=scope),
        )

    def test_scope_requires_ordinary_subscription_route_and_exact_witness_revision_step(self):
        openai, openai_usage = self.fixture(provider="openai")
        self.assert_refuses(openai, openai_usage)
        held, usage = self.fixture()
        snapshot = held.snapshot
        skip_revision = replace(snapshot, binding=replace(snapshot.binding, revision=snapshot.binding.revision + 1))
        self.assert_refuses(*self.fixture_view(held, usage, skip_revision))
        for change in ({"window": "other-window"}, {"epoch": snapshot.binding.epoch + 1}):
            with self.subTest(change=change):
                crossed = replace(snapshot, binding=replace(snapshot.binding, **change))
                self.assert_refuses(*self.fixture_view(held, usage, crossed))

    def test_original_records_and_independent_readback_are_required(self):
        held, usage = self.fixture()
        proposal = held.witness.proposal
        for changed in (
            {"recorded": replace(held.recorded)},
            {"receipt": replace(held.receipt, durable_spend_receipt="1" * 64)},
            {"witness": replace(held.witness, commit_id="1" * 64)},
            {"witness": replace(held.witness, phase=reservation._Phase.PREPARED_BLOCKING)},
            {"witness": replace(held.witness, proposal=replace(proposal, owner_commitment="1" * 64))},
            {"journal": replace(held.journal, file_sha256=proposal.base.file_sha256)},
            {"journal": replace(held.journal, frame_sha256="1" * 64)},
            {"journal": replace(held.journal, cohort="crossed-cohort")},
            {"snapshot": replace(held.snapshot, binding=replace(held.snapshot.binding, window="other-window"))},
            {"rule_limits": (replace(held.limits, requests=held.limits.requests + 1),)},
            {"limits": replace(held.limits, requests=held.limits.requests + 1)},
        ):
            with self.subTest(changed=tuple(changed)):
                self.assert_refuses(replace(held, **changed), usage)

    def test_self_consistent_wrong_views_cannot_replace_held_snapshot(self):
        held, usage = self.fixture()
        reordered_charges = (replace(CHARGED, operation=UNSENT.operation), replace(UNSENT, operation=CHARGED.operation))
        swapped = replace(held.snapshot, settled=reordered_charges)
        swapped_binding, _ = _ReservationCase._base(swapped, held.limits)
        unchanged_totals = replace(swapped, binding=swapped_binding)
        before = project_exposure(
            held.limits, expected=held.recorded.pool, rule_limits=held.rule_limits, snapshot=held.snapshot,
        )
        self.assertEqual(project_exposure(
            held.limits, expected=swapped_binding, rule_limits=held.rule_limits, snapshot=unchanged_totals,
        ), before)
        for candidate in (
            unchanged_totals,
            replace(held.snapshot, settled=(UNSENT,)),
            replace(held.snapshot, binding=replace(held.snapshot.binding, revision=3)),
            replace(held.snapshot, binding=replace(held.snapshot.binding, epoch=BINDING.epoch + 1)),
            replace(held.snapshot, outstanding=held.snapshot.outstanding + (held.snapshot.outstanding[-1],)),
        ):
            with self.subTest(candidate=type(candidate)):
                self.assert_refuses(replace(held, snapshot=candidate), usage)

    def test_exact_row_must_be_unresolved_and_keep_its_original_bounds(self):
        held, usage = self.fixture()
        pending = held.snapshot.outstanding[-1]
        for outstanding in (
            (ACTIVE,), (ACTIVE, replace(pending, unresolved=False)),
            (ACTIVE, replace(pending, epoch=pending.epoch - 1)),
            (ACTIVE, replace(pending, attempts=2)),
            (ACTIVE, replace(pending, reserved_usage=pending.reserved_usage + 1)),
        ):
            with self.subTest(outstanding=outstanding):
                inputs = self.fixture_view(held, usage, replace(held.snapshot, outstanding=outstanding))
                self.assert_refuses(*inputs)

    def test_revision_row_and_bytes_bounds_refuse(self):
        held, usage = self.fixture(revision=MAX_NUMBER - 1)
        self.assert_refuses(held, usage)
        held, usage = self.fixture()
        rows = tuple(replace(UNSENT, operation=f"{index:064x}") for index in range(4_095))
        too_many = self.fixture_view(held, usage, replace(held.snapshot, settled=rows))
        self.assert_refuses(*too_many)
        _, raw = _ReservationCase._base(self.next_snapshot(held, usage), held.limits)
        with patch.object(reservation, "_MAX_BYTES", len(raw) - 1):
            self.assert_refuses(held, usage)

    def test_incomplete_or_corrupt_records_have_one_fixed_refusal(self):
        held, usage = self.fixture()
        for broken in (None, object.__new__(charged._HeldCharge),
                       replace(held, journal=object.__new__(charged._ActiveJournalReadback))):
            self.assert_refuses(broken, usage)
        for broken in (None, object.__new__(charged._ChargedUsage), replace(usage, scope=object())):
            self.assert_refuses(held, broken)
        with patch.object(reservation, "_snapshot_record", side_effect=ValueError("private record")):
            self.assert_refuses(held, usage)


class _PublicationCase:
    def __init__(self, tests, *, inputs=None, clock=None):
        if inputs is None:
            source = ChargedCandidateTests()
            tests.addCleanup(source.doCleanups)
            inputs = source.fixture(include_journal=True)
        held, usage, old_bytes = inputs
        self.clock = clock
        candidate = charged._build_charged_candidate(held, usage)
        identities = tuple(ObjectIdentity("fixture-mount", 1, inode, f"object-{inode}") for inode in range(1, 5))
        directory, lock, old, new = identities
        self.spent_predecessor_sequence = 36
        spent = publication._SpentCheckpoint(
            self.spent_predecessor_sequence, 37, "0" * 64, held.witness.commit_id, held.witness.proposal.base.commit_id,
        )
        spent = replace(spent, seal=self.checkpoint_seal(candidate.before, held.intent.cohort, spent))
        self.transition = publication._Transition(
            held.receipt, held.witness, candidate.before, candidate.after, usage.terminal_evidence_sha256,
            candidate.terminal_charge_commitment, directory, lock,
            publication._FilePin(old, len(old_bytes), candidate.prior_file_sha256),
            publication._FilePin(new, len(candidate.base), candidate.base_sha256), spent,
        )
        self.candidate, self.old_bytes = candidate, old_bytes
        self.fds = publication._Descriptors(41, 42, 43, 44)
        self.state = held.witness
        self.lease = None
        self.moment = 0
        self.owner_count = 0
        self.active_new = False
        self.exchange_count = 0
        self.trace = []
        self.faults = {}
        self.observation = {}
        # The observer retains source evidence independently of the proposed transition.
        terminal = [asdict(usage.scope), usage.observer, usage.terminal_association,
                    usage.units, usage.attempts, usage.usage, usage.terminal_evidence_sha256]
        encoded = json.dumps(terminal, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")
        self.history_observation = {
            "prior": held.witness, "receipt": held.receipt, "spent": spent,
            "spent_predecessor_sequence": self.spent_predecessor_sequence,
            "terminal_attribution": usage.terminal_evidence_sha256,
            "terminal_charge": sha256(b"ordinary-exposure-terminal-charge-v1\0" + encoded + b"\n").hexdigest(),
        }
        self.read_override = None
        self.live = True

    @staticmethod
    def checkpoint_seal(pool, cohort, spent):
        record = [1, pool.scope, cohort, pool.units, pool.window, pool.epoch,
                  spent.predecessor_sequence, spent.sequence, spent.predecessor_commit, spent.reservation_commit]
        encoded = (json.dumps(record, sort_keys=True, separators=(",", ":"), ensure_ascii=True) + "\n").encode("ascii")
        return sha256(b"ordinary-exposure-spent-checkpoint-v1\0" + encoded).hexdigest()

    def attempt(self, **lease_changes):
        self.owner_count += 1
        self.lease = replace(publication._Lease(
            f"invocation-{self.owner_count}", f"lease-{self.owner_count}", os.getpid(), current_thread(),
            1000, _BootMoment(1000, f"boot-{self.owner_count}", "resume"),
        ), **lease_changes)
        if self.clock is None:
            self.moment = 0
        ports = publication._Ports(self.current, self.read, self.advance, self.inspect, self.history,
                                   self.sync, self.exchange)
        return publication._PublicationAttempt(self.transition, self.candidate, self.lease, self.fds, ports)

    def current(self, lease):
        if self.clock is not None:
            return publication._Live(self.lease, self.clock(), self.live)
        self.moment += 1
        moment = replace(lease.cutoff, nanoseconds=self.moment)
        return publication._Live(self.lease, moment, self.live)

    @staticmethod
    def phase(state):
        if type(state) is reservation._WitnessHead:
            return "recorded"
        step = state.history[-1]
        return step.phase.value + ("-inspection" if step.inspection else "")

    def read(self):
        self.trace.append(("read", self.phase(self.state)))
        if self.read_override is not None:
            return self.read_override
        return self.state

    def advance(self, expected, proposed):
        event = ("advance", self.phase(proposed))
        self.trace.append(event)
        if self.state != expected:
            return False
        persist, result = self.faults.pop(event, (True, True))
        if persist:
            self.state = proposed
        if isinstance(result, BaseException):
            raise result
        return result

    def observe_phase(self, observer):
        phase = self.phase(self.state)
        self.trace.append((observer, phase))
        if phase not in ("recorded", "committed"):
            if self.state.history[-1].inspection != self.lease.invocation:
                raise AssertionError("observation lacks its own authoritative inspection")
        return phase

    def inspect(self, fds, names, maximum):
        phase = self.observe_phase("inspect")
        if fds != self.fds or names != ("exposure.lock", "ordinary-exposure-reservations-v1.jsonl",
                                        "ordinary-exposure-next-v1.jsonl") or maximum != 131_073:
            raise AssertionError("observation used unexpected descriptors or names")
        action = self.faults.pop(("inspect", phase), None)
        if isinstance(action, BaseException):
            raise action
        t = self.transition
        active, stage = (t.new.identity, t.old.identity) if self.active_new else (t.old.identity, t.new.identity)
        return replace(publication._PairReadback(
            self.lease,
            publication._DescriptorReadback(fds.directory, t.directory, 1000, 0o40700, 2, 0, True),
            publication._DescriptorReadback(fds.lock, t.lock, 1000, 0o100600, 1, 2, True),
            publication._DescriptorReadback(fds.old, t.old.identity, 1000, 0o100600, 1, 0, True),
            publication._DescriptorReadback(fds.new, t.new.identity, 1000, 0o100600, 1, 0, True),
            t.lock, active, stage, True, self.old_bytes, self.candidate.base,
        ), **self.observation)

    def history(self, lease):
        self.observe_phase("history")
        if lease is not self.lease:
            raise AssertionError("history used unexpected lease")
        return publication._HistoryReadback(**{"lease": lease, **self.history_observation})

    def sync(self, fd):
        event = ("sync", fd, self.phase(self.state))
        self.trace.append(event)
        result = self.faults.pop(event, True)
        if isinstance(result, BaseException):
            raise result
        return result

    def exchange(self, fds, active, stage):
        if (fds, active, stage) != (self.fds, "ordinary-exposure-reservations-v1.jsonl",
                                    "ordinary-exposure-next-v1.jsonl"):
            raise AssertionError("wrong exchange inputs")
        if self.phase(self.state) != "exchange_armed":
            raise AssertionError("exchange lacked confirmed arm")
        self.trace.append(("exchange", "exchange_armed"))
        self.exchange_count += 1
        effect, result = self.faults.pop(("exchange", "exchange_armed"), (True, True))
        if effect:
            self.active_new = not self.active_new
        if isinstance(result, BaseException):
            raise result
        return result


class ChargePublicationTests(unittest.TestCase):
    def assert_window_refuses(self, call, *args):
        with self.assertRaisesRegex(ProviderIntegrityError, "^ordinary_charge_publication_refused$") as caught:
            call(*args)
        self.assertTrue(caught.exception.__suppress_context__)

    def test_window_retains_the_accounting_readbacks_and_evidence_by_identity(self):
        case = _PublicationCase(self)
        attempt = case.attempt()
        initial = case.state
        window = publication._PublicationWindow(case.transition.receipt)
        self.assertEqual(repr(window), "_PublicationWindow(<redacted>)")
        self.assert_window_refuses(window.confirmed)
        evidence = window.publish(attempt)
        self.assert_window_refuses(window.confirmed)
        window.close()
        run = window.confirmed()
        self.assertIs(run.attempt, attempt)
        self.assertIs(run.lease, case.lease)
        self.assertIs(run.fds, case.fds)
        self.assertIs(run.initial, initial)
        self.assertIs(run.committed, case.state)
        self.assertIs(run.committed.transition, case.transition)
        self.assertIs(run.evidence, evidence)
        self.assertEqual(repr(run), "_PublicationRun(<redacted>)")
        self.assertEqual(evidence.witness_commit, case.state.history[-1].commit)
        self.assertEqual(case.exchange_count, 1)
        self.refuse(attempt)

    def test_window_cannot_label_prepared_armed_or_committed_recovery_as_fresh(self):
        for fault in (("advance", "prepared"), ("exchange", "exchange_armed"), ("advance", "committed")):
            with self.subTest(fault=fault):
                case = _PublicationCase(self)
                case.faults[fault] = (True, KeyboardInterrupt())
                with self.assertRaises(KeyboardInterrupt):
                    case.attempt().run()
                attempt = case.attempt()
                window = publication._PublicationWindow(case.transition.receipt)
                evidence = window.publish(attempt)
                window.close()
                self.assert_window_refuses(window.confirmed)
                self.assertEqual(evidence.witness_commit, case.state.history[-1].commit)
                self.assertEqual(case.phase(case.state), "committed")
                self.assertEqual(case.exchange_count, 1)
                if fault == ("advance", "prepared"):
                    self.assertEqual(
                        [step.inspection for step in case.state.history if step.inspection is not None],
                        [case.lease.invocation, case.lease.invocation],
                    )

    def test_window_refuses_wrong_receipt_type_subclass_and_uninitialized_attempt_before_effects(self):
        class AttemptSubclass(publication._PublicationAttempt):
            pass

        case = _PublicationCase(self)
        attempt = case.attempt()
        self.assert_window_refuses(publication._PublicationWindow, object())
        subclass = AttemptSubclass(case.transition, case.candidate, case.lease, case.fds, attempt._ports)
        for offered, receipt in (
            (attempt, replace(case.transition.receipt)),
            (object(), case.transition.receipt),
            (subclass, case.transition.receipt),
            (object.__new__(publication._PublicationAttempt), case.transition.receipt),
        ):
            with self.subTest(offered=type(offered).__name__):
                window = publication._PublicationWindow(receipt)
                self.assert_window_refuses(window.publish, offered)
                self.assert_window_refuses(window.publish, attempt)
                window.close()
                self.assert_window_refuses(window.confirmed)
                self.assertEqual(case.trace, [])
        attempt.run()
        self.assertEqual(case.exchange_count, 1)

    def test_window_refuses_spent_attempt_without_reading_or_exchanging_again(self):
        case = _PublicationCase(self)
        attempt = case.attempt()
        attempt.run()
        trace = tuple(case.trace)
        window = publication._PublicationWindow(case.transition.receipt)
        self.assert_window_refuses(window.publish, attempt)
        window.close()
        self.assert_window_refuses(window.confirmed)
        self.assertEqual(tuple(case.trace), trace)
        self.assertEqual(case.exchange_count, 1)

    def test_window_foreign_pid_and_thread_refuse_without_mutating_creator_state(self):
        case = _PublicationCase(self)
        attempt = case.attempt()
        window = publication._PublicationWindow(case.transition.receipt)

        def foreign_actor():
            self.assert_window_refuses(window.publish, attempt)
            self.assert_window_refuses(window.close)
            self.assert_window_refuses(window.confirmed)

        with ThreadPoolExecutor(max_workers=1) as pool:
            pool.submit(foreign_actor).result(timeout=5)
        with patch.object(publication, "getpid", return_value=os.getpid() + 1):
            foreign_actor()
        self.assertEqual(case.trace, [])
        evidence = window.publish(attempt)
        with ThreadPoolExecutor(max_workers=1) as pool:
            pool.submit(foreign_actor).result(timeout=5)
        window.close()
        self.assertIs(window.confirmed().evidence, evidence)
        self.assertEqual(case.exchange_count, 1)

    def test_window_premature_close_and_repeated_use_cannot_retain_a_run(self):
        case = _PublicationCase(self)
        attempt = case.attempt()
        empty = publication._PublicationWindow(case.transition.receipt)
        empty.close()
        self.assert_window_refuses(empty.publish, attempt)
        self.assert_window_refuses(empty.confirmed)
        self.assertEqual(case.trace, [])

        for repeat in ("publish", "close"):
            with self.subTest(repeat=repeat):
                case = _PublicationCase(self)
                attempt = case.attempt()
                window = publication._PublicationWindow(case.transition.receipt)
                window.publish(attempt)
                trace = tuple(case.trace)
                if repeat == "publish":
                    self.assert_window_refuses(window.publish, attempt)
                else:
                    window.close()
                window.close()
                self.assert_window_refuses(window.confirmed)
                self.assertEqual(tuple(case.trace), trace)
                self.assertEqual(case.exchange_count, 1)

    def test_nested_publish_or_close_withholds_delivery_even_when_accounting_commits(self):
        for nested in ("publish", "close"):
            with self.subTest(nested=nested):
                case = _PublicationCase(self)
                attempt = case.attempt()
                window = publication._PublicationWindow(case.transition.receipt)

                def inspect(*args):
                    if nested == "publish":
                        self.assert_window_refuses(window.publish, attempt)
                    else:
                        window.close()
                    return case.inspect(*args)

                attempt._ports = replace(attempt._ports, inspect_pair=inspect)
                self.assert_window_refuses(window.publish, attempt)
                window.close()
                self.assert_window_refuses(window.confirmed)
                self.assertEqual(case.phase(case.state), "committed")
                self.assertEqual(case.exchange_count, 1)

    def test_window_translates_contradiction_and_cannot_replay_after_interruption(self):
        case = _PublicationCase(self)
        case.observation["no_follow"] = False
        window = publication._PublicationWindow(case.transition.receipt)
        self.assert_window_refuses(window.publish, case.attempt())
        window.close()
        self.assert_window_refuses(window.confirmed)
        self.assertEqual(case.exchange_count, 0)

        case = _PublicationCase(self)
        case.faults[("advance", "committed")] = (True, KeyboardInterrupt())
        attempt = case.attempt()
        window = publication._PublicationWindow(case.transition.receipt)
        with self.assertRaises(KeyboardInterrupt):
            window.publish(attempt)
        window.close()
        self.assert_window_refuses(window.confirmed)
        trace = tuple(case.trace)
        self.assert_window_refuses(window.publish, attempt)
        self.assertEqual(tuple(case.trace), trace)
        self.assertEqual(case.phase(case.state), "committed")
        self.assertEqual(case.exchange_count, 1)

    def test_window_refuses_equal_replacement_of_the_frozen_transition_on_readback(self):
        case = _PublicationCase(self)
        attempt = case.attempt()
        window = publication._PublicationWindow(case.transition.receipt)

        def swap_transition():
            record = case.read()
            if case.phase(record) == "committed":
                return replace(record, transition=replace(case.transition))
            return record

        attempt._ports = replace(attempt._ports, read_witness=swap_transition)
        self.assert_window_refuses(window.publish, attempt)
        window.close()
        self.assert_window_refuses(window.confirmed)
        self.assertEqual(case.phase(case.state), "committed")
        self.assertEqual(case.exchange_count, 1)

    def test_changed_terminal_cannot_redefine_history_before_publication(self):
        case = _PublicationCase(self)
        case.transition = replace(case.transition, terminal_attribution=sha256(b"another terminal").hexdigest())
        self.refuse(case.attempt())
        self.assertEqual(case.exchange_count, 0)
        self.assertFalse(any(event[0] in ("sync", "advance") for event in case.trace))

    def test_phase_v1_preserves_original_receipt_projection(self):
        transition = _PublicationCase(self).transition
        legacy_fields = (
            "binding", "owner_instance", "holder", "attempt", "operation", "durable_spend_receipt",
            "first_write_receipt", "provider_application_sha256", "grant_commitment", "endpoint_commitment",
            "accepted_at", "recorded_reservation", "original_worker_transfer_commitment",
        )
        record = asdict(transition)
        receipt = record["receipt"]
        self.assertEqual(tuple(receipt), (*legacy_fields, "native_return_sha256"))
        record["receipt"] = {name: receipt[name] for name in legacy_fields}
        record["prior"]["phase"] = transition.prior.phase.value
        previous = transition.prior.commit_id
        values = [previous, record, "prepared", None]
        encoded = json.dumps(values, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")
        expected = sha256(b"ordinary-exposure-publication-phase-v1\0" + encoded + b"\n").hexdigest()

        def commitment(**changes):
            updated = replace(transition, receipt=replace(transition.receipt, **changes))
            return publication._step_commit(updated, publication._Phase.PREPARED, None, previous)

        self.assertEqual(commitment(), expected)
        self.assertEqual(commitment(native_return_sha256="c" * 64), expected)
        for name in legacy_fields:
            with self.subTest(name=name):
                self.assertNotEqual(commitment(**{name: None}), expected)

    def test_publication_validates_native_return_even_outside_v1_projection(self):
        case = _PublicationCase(self)
        invalid = replace(case.transition.receipt, native_return_sha256="A" * 64)
        case.transition = replace(case.transition, receipt=invalid)
        self.refuse(case.attempt())
        self.assertEqual(case.trace, [])

    def refuse(self, attempt):
        with self.assertRaisesRegex(ProviderIntegrityError, "^ordinary_charge_publication_refused$") as caught:
            attempt.run()
        self.assertTrue(caught.exception.__suppress_context__)

    def assert_ordered(self, trace, sequence):
        pending = iter(trace)
        for event in sequence:
            self.assertIn(event, pending)

    def test_normal_publication_requires_exact_durable_and_file_order(self):
        case = _PublicationCase(self)
        attempt = case.attempt()
        result = attempt.run()
        self.assertEqual(result.after, case.candidate.after)
        self.assertEqual((result.active, result.retained),
                         (case.transition.new.identity, case.transition.old.identity))
        self.assertEqual(result.witness_commit, case.state.history[-1].commit)
        self.assertEqual(case.exchange_count, 1)
        self.assert_ordered(case.trace, (
            ("inspect", "recorded"), ("history", "recorded"), ("sync", 44, "recorded"),
            ("sync", 41, "recorded"), ("inspect", "recorded"), ("history", "recorded"),
            ("read", "recorded"), ("advance", "prepared"), ("read", "prepared"),
            ("advance", "prepared-inspection"), ("read", "prepared-inspection"), ("inspect", "prepared-inspection"),
            ("advance", "exchange_armed"), ("read", "exchange_armed"), ("exchange", "exchange_armed"),
            ("advance", "exchange_armed-inspection"), ("read", "exchange_armed-inspection"),
            ("inspect", "exchange_armed-inspection"), ("history", "exchange_armed-inspection"),
            ("sync", 44, "exchange_armed-inspection"), ("sync", 41, "exchange_armed-inspection"),
            ("inspect", "exchange_armed-inspection"), ("history", "exchange_armed-inspection"),
            ("advance", "committed"), ("read", "committed"),
        ))
        self.assertEqual(case.state.transition.spent, case.transition.spent)
        self.assertNotIn(case.candidate.operation, repr(result))
        self.refuse(attempt)

    def test_uncertain_arm_acknowledgment_refuses_despite_authoritative_readback(self):
        case = _PublicationCase(self)
        case.faults[("advance", "exchange_armed")] = (True, OSError("lost arm result"))
        self.refuse(case.attempt())
        self.assertEqual(case.exchange_count, 0)
        self.assertEqual(case.trace[-1], ("read", "exchange_armed"))

    def test_positive_port_status_cannot_replace_missing_arm_or_inspection_readback(self):
        for phase, prior in (("exchange_armed", "prepared-inspection"),
                             ("prepared-inspection", "prepared")):
            with self.subTest(phase=phase):
                case = _PublicationCase(self)
                case.faults[("advance", phase)] = (False, True)
                self.refuse(case.attempt())
                self.assertEqual(case.trace[-1], ("read", prior))
                self.assertEqual(case.exchange_count, 0)
                if phase == "prepared-inspection":
                    self.assertNotIn(("inspect", phase), case.trace)

    def test_prepared_recovery_requires_mark_and_sync_before_one_exchange(self):
        case = _PublicationCase(self)
        case.faults[("advance", "prepared")] = (True, False)
        self.refuse(case.attempt())
        case.trace.clear()
        case.attempt().run()
        self.assert_ordered(case.trace, (
            ("read", "prepared"), ("advance", "prepared-inspection"), ("read", "prepared-inspection"),
            ("inspect", "prepared-inspection"), ("sync", 44, "prepared-inspection"),
            ("sync", 41, "prepared-inspection"), ("inspect", "prepared-inspection"),
            ("advance", "exchange_armed"), ("read", "exchange_armed"), ("exchange", "exchange_armed"),
        ))
        self.assertEqual(case.exchange_count, 1)

    def test_equal_uncertain_exchange_results_recover_by_names_without_repeating(self):
        for effect in (False, True):
            with self.subTest(effect=effect):
                case = _PublicationCase(self)
                case.faults[("exchange", "exchange_armed")] = (effect, OSError("exchange result lost"))
                self.refuse(case.attempt())
                self.assertEqual(case.phase(case.state), "exchange_armed")
                case.trace.clear()
                if effect:
                    case.attempt().run()
                    self.assert_ordered(case.trace, (
                        ("advance", "exchange_armed-inspection"), ("read", "exchange_armed-inspection"),
                        ("inspect", "exchange_armed-inspection"), ("sync", 44, "exchange_armed-inspection"),
                        ("sync", 41, "exchange_armed-inspection"), ("inspect", "exchange_armed-inspection"),
                        ("advance", "committed"), ("read", "committed"),
                    ))
                else:
                    self.refuse(case.attempt())
                    self.assertEqual(case.phase(case.state), "quarantined")
                    self.assertNotIn(("sync", 44, "exchange_armed-inspection"), case.trace)
                self.assertEqual(case.exchange_count, 1)

    def test_all_sync_failures_block_progress_in_normal_and_recovery_phases(self):
        cases = (
            ("recorded", None),
            ("prepared-inspection", ("advance", "prepared")),
            ("exchange_armed-inspection", None),
            ("exchange_armed-inspection", ("exchange", "exchange_armed")),
        )
        for phase, recover_from in cases:
            for fd in (41, 44):
                with self.subTest(phase=phase, fd=fd, recover_from=recover_from):
                    case = _PublicationCase(self)
                    if recover_from is not None:
                        case.faults[recover_from] = (True, False)
                        self.refuse(case.attempt())
                    case.faults[("sync", fd, phase)] = False
                    self.refuse(case.attempt())
                    self.assertIn(("sync", fd, phase), case.trace)
                    if fd == 44:
                        self.assertNotIn(("sync", 41, phase), case.trace)
                    self.assertNotIn(("advance", "committed"), case.trace)
                    self.assertEqual(case.exchange_count, int(phase == "exchange_armed-inspection"))

    def test_durable_quarantine_stays_closed_when_the_files_later_look_right(self):
        case = _PublicationCase(self)
        case.faults[("advance", "prepared")] = (True, False)
        self.refuse(case.attempt())
        case.active_new = True
        case.faults[("advance", "quarantined")] = (True, OSError("quarantine response lost"))
        self.refuse(case.attempt())
        self.assertEqual(case.trace[-1], ("read", "quarantined"))
        case.active_new = False
        case.trace.clear()
        self.refuse(case.attempt())
        self.assertEqual(case.trace, [("read", "quarantined")])
        self.assertEqual(case.exchange_count, 0)

    def test_unconfirmed_or_abandoned_inspection_never_restarts(self):
        for missed_readback in (True, False):
            with self.subTest(missed_readback=missed_readback):
                case = _PublicationCase(self)
                initial = case.attempt()
                case.faults[("advance", "prepared")] = (True, False)
                self.refuse(initial)
                case.active_new = True
                if missed_readback:
                    case.faults[("advance", "prepared-inspection")] = (True, False)
                    self.refuse(case.attempt())
                    self.assertNotIn(("inspect", "prepared-inspection"), case.trace)
                else:
                    crash = KeyboardInterrupt()
                    case.faults[("advance", "quarantined")] = (False, crash)
                    attempt = case.attempt()
                    with self.assertRaises(KeyboardInterrupt) as raised:
                        attempt.run()
                    self.assertIs(raised.exception, crash)
                    self.assertIn(("inspect", "prepared-inspection"), case.trace)
                case.active_new = False
                case.trace.clear()
                self.refuse(case.attempt())
                self.assertEqual(case.trace, [("read", "prepared-inspection")])
                self.assertEqual(case.exchange_count, 0)

    def test_wrong_inode_mount_or_history_is_quarantined_under_a_mark(self):
        for control in ("inode", "mount", "stage peer", "advanced", "regressed", "checkpoint", "terminal"):
            with self.subTest(control=control):
                case = _PublicationCase(self)
                case.faults[("exchange", "exchange_armed")] = (True, False)
                self.refuse(case.attempt())
                if control in ("inode", "mount"):
                    identity = case.transition.new.identity
                    change = {"inode": identity.inode + 1} if control == "inode" else {"mount": "wrong-mount"}
                    case.observation["active"] = replace(identity, **change)
                elif control == "stage peer":
                    identity = case.transition.old.identity
                    case.observation["stage"] = replace(identity, inode=identity.inode + 1)
                elif control == "terminal":
                    case.history_observation["terminal_attribution"] = "8" * 64
                else:
                    spent = case.transition.spent
                    change = ({"seal": "8" * 64} if control == "checkpoint"
                              else {"sequence": spent.sequence + (1 if control == "advanced" else -1)})
                    case.history_observation["spent"] = replace(spent, **change)
                self.refuse(case.attempt())
                self.assertEqual(case.phase(case.state), "quarantined")
                self.assertNotIn(("advance", "committed"), case.trace)
                self.assertEqual(case.exchange_count, 1)

    def test_digest_shaped_checkpoint_cannot_substitute_for_context_bound_seal(self):
        case = _PublicationCase(self)
        forged = replace(case.transition.spent, seal=sha256(b"unrelated checkpoint seal").hexdigest())
        case.transition = replace(case.transition, spent=forged)
        case.history_observation["spent"] = forged
        self.refuse(case.attempt())
        self.assertEqual(case.trace, [])
        self.assertEqual(case.exchange_count, 0)

    def test_checkpoint_seal_covers_the_exact_scope_cohort_and_window(self):
        case = _PublicationCase(self)
        t = case.transition
        cohort = t.prior.proposal.base.cohort
        for pool, label in (
            (replace(t.before, scope="other-scope"), cohort),
            (replace(t.before, units="other-units"), cohort),
            (replace(t.before, window="other-window"), cohort),
            (replace(t.before, epoch=t.before.epoch + 1), cohort),
            (t.before, "other-cohort"),
        ):
            with self.subTest(pool=pool, cohort=label):
                crossed = replace(t.spent, seal=case.checkpoint_seal(pool, label, t.spent))
                case.transition = replace(t, spent=crossed)
                self.refuse(case.attempt())
                self.assertEqual(case.trace, [])

    def test_checkpoint_seal_does_not_substitute_for_sequence_or_predecessor_validation(self):
        case = _PublicationCase(self)
        t = case.transition
        for forged in (
            replace(t.spent, predecessor_sequence=35),
            replace(t.spent, predecessor_sequence=True, sequence=2),
            replace(t.spent, predecessor_sequence=0, sequence=-1),
            replace(t.spent, predecessor_sequence=MAX_NUMBER, sequence=MAX_NUMBER + 1),
            replace(t.spent, predecessor_commit="5" * 64),
            replace(t.spent, reservation_commit="5" * 64),
        ):
            with self.subTest(forged=forged):
                framed = replace(forged, seal=case.checkpoint_seal(t.before, t.prior.proposal.base.cohort, forged))
                case.transition = replace(t, spent=framed)
                self.refuse(case.attempt())
                self.assertEqual(case.trace, [])

        advanced = replace(t.spent, predecessor_sequence=37, sequence=38)
        advanced = replace(advanced, seal=case.checkpoint_seal(t.before, t.prior.proposal.base.cohort, advanced))
        case.transition = replace(t, spent=advanced)
        case.history_observation["spent"] = advanced
        self.refuse(case.attempt())
        self.assertEqual(case.trace, [("read", "recorded"), ("inspect", "recorded"), ("history", "recorded")])

    def test_malformed_authenticated_pair_or_history_is_durably_quarantined(self):
        for side in ("named pair", "spent history"):
            with self.subTest(side=side):
                case = _PublicationCase(self)
                case.faults[("exchange", "exchange_armed")] = (True, False)
                self.refuse(case.attempt())
                if side == "named pair":
                    case.observation["no_follow"] = False
                else:
                    case.history_observation["spent"] = replace(case.transition.spent, sequence=True)
                case.trace.clear()
                self.refuse(case.attempt())
                self.assertEqual(case.trace[-2:], [("advance", "quarantined"), ("read", "quarantined")])
                self.assertEqual(case.phase(case.state), "quarantined")
                self.assertEqual(case.exchange_count, 1)

    def test_malformed_committed_observation_leaves_witness_untouched(self):
        case = _PublicationCase(self)
        case.attempt().run()
        committed = case.state
        case.observation["no_follow"] = False
        case.trace.clear()
        self.refuse(case.attempt())
        self.assertIs(case.state, committed)
        self.assertEqual(case.trace, [("read", "committed"), ("inspect", "committed")])
        self.assertEqual(case.exchange_count, 1)

    def test_unavailable_or_off_lease_observation_cannot_mutate_witness(self):
        for port in ("inspect_pair", "read_history"):
            for unavailable in (False, True):
                with self.subTest(port=port, unavailable=unavailable):
                    case = _PublicationCase(self)
                    case.faults[("exchange", "exchange_armed")] = (True, False)
                    self.refuse(case.attempt())
                    attempt = case.attempt()
                    foreign = replace(case.lease)
                    case.observation["lease"] = foreign if port == "inspect_pair" else case.lease
                    case.history_observation["lease"] = foreign if port == "read_history" else case.lease
                    if unavailable:
                        attempt._ports = replace(attempt._ports, **{port: lambda *args: None})
                    case.trace.clear()
                    self.refuse(attempt)
                    self.assertEqual(case.phase(case.state), "exchange_armed-inspection")
                    self.assertNotIn(("advance", "quarantined"), case.trace)
                    self.assertNotIn(("advance", "committed"), case.trace)
                    self.assertEqual(case.exchange_count, 1)

    def test_lost_malformed_observation_quarantine_remains_closed(self):
        case = _PublicationCase(self)
        case.faults[("exchange", "exchange_armed")] = (True, False)
        self.refuse(case.attempt())
        case.observation["no_follow"] = False
        case.faults[("advance", "quarantined")] = (False, OSError("lost quarantine"))
        self.refuse(case.attempt())
        self.assertEqual(case.trace[-2:], [("advance", "quarantined"), ("read", "exchange_armed-inspection")])
        case.observation.clear()
        case.trace.clear()
        self.refuse(case.attempt())
        self.assertEqual(case.trace, [("read", "exchange_armed-inspection")])
        self.assertEqual(case.exchange_count, 1)

    def test_committed_receipt_recovery_rechecks_without_mutation(self):
        case = _PublicationCase(self)
        case.faults[("advance", "committed")] = (True, False)
        self.refuse(case.attempt())
        self.assertEqual(case.trace[-1], ("read", "committed"))
        case.trace.clear()
        self.assertEqual(case.attempt().run().after, case.candidate.after)
        self.assertEqual(case.trace, [("read", "committed"), ("inspect", "committed"),
                                     ("history", "committed"), ("read", "committed")])
        case.active_new = False
        case.trace.clear()
        self.refuse(case.attempt())
        self.assertEqual(case.trace, [("read", "committed"), ("inspect", "committed")])
        self.assertEqual(case.exchange_count, 1)

    def test_wrong_actor_stale_lease_and_cutoff_never_exchange(self):
        for change in ({"pid": os.getpid() + 1}, {"thread": Thread()},
                       {"cutoff": _BootMoment(1, "boot-1", "resume")}):
            with self.subTest(change=tuple(change)):
                case = _PublicationCase(self)
                self.refuse(case.attempt(**change))
                self.assertEqual(case.trace, [])
        case = _PublicationCase(self)
        stale = case.attempt()
        case.attempt()
        self.refuse(stale)
        self.assertEqual(case.trace, [])

    def test_clock_rollback_refuses_before_first_namespace_observation(self):
        case = _PublicationCase(self)
        attempt = case.attempt()

        def rollback(lease):
            current = case.current(lease)
            if case.trace:
                return replace(current, moment=replace(current.moment, nanoseconds=0))
            return current

        attempt._ports = replace(attempt._ports, current=rollback)
        self.refuse(attempt)
        self.assertEqual(case.trace, [("read", "recorded")])

    def test_revocation_after_arm_readback_blocks_exchange(self):
        case = _PublicationCase(self)
        attempt = case.attempt()

        def revoked_readback():
            state = case.read()
            if case.phase(state) == "exchange_armed":
                case.live = False
            return state

        attempt._ports = replace(attempt._ports, read_witness=revoked_readback)
        self.refuse(attempt)
        self.assertEqual(case.trace[-1], ("read", "exchange_armed"))
        self.assertEqual(case.exchange_count, 0)

    def test_invalid_old_frame_must_not_start_publication(self):
        case = _PublicationCase(self)
        raw = b"missing the base and last frame split"
        checksum = sha256(raw).hexdigest()
        t = case.transition
        prior = replace(t.prior, proposal=replace(t.prior.proposal, file_sha256=checksum))
        receipt = replace(t.receipt, recorded_reservation=replace(t.receipt.recorded_reservation, file_sha256=checksum))
        case.transition = replace(t, receipt=receipt, prior=prior, old=replace(t.old, size=len(raw), sha256=checksum))
        case.candidate = replace(case.candidate, prior_file_sha256=checksum)
        case.state, case.old_bytes = prior, raw
        self.refuse(case.attempt())
        self.assertEqual(case.trace, [("read", "recorded"), ("inspect", "recorded")])

    def test_forged_history_or_predecessor_does_not_authorize_any_effect(self):
        case = _PublicationCase(self)
        case.faults[("advance", "prepared")] = (True, False)
        self.refuse(case.attempt())
        observed = case.state
        phase = observed.history[-1]
        for commit in (case.transition.prior.commit_id, "4" * 64):
            with self.subTest(commit=commit):
                case.state = replace(observed, history=(replace(phase, commit=commit),))
                case.trace.clear()
                self.refuse(case.attempt())
                self.assertEqual(case.trace, [("read", "prepared")])

    def test_prior_grant_and_credential_generation_must_match_retained_receipt(self):
        for change in ({"generation": "different-generation"}, {"grant_commitment": "8" * 64}):
            with self.subTest(change=tuple(change)):
                case = _PublicationCase(self)
                prior = case.transition.prior
                case.state = replace(prior, proposal=replace(prior.proposal, **change))
                case.transition = replace(case.transition, prior=case.state)
                self.refuse(case.attempt())
                self.assertEqual(case.trace, [])

    def test_proposal_owner_commitment_cannot_name_another_owner(self):
        case = _PublicationCase(self)
        t = case.transition
        prior, proposal = t.prior, t.prior.proposal
        foreign = reservation._commitment(
            "ordinary-exposure-owner-v1", ["other-owner", proposal.generation, proposal.submission_commitment],
        )
        case.state = replace(prior, proposal=replace(proposal, owner_commitment=foreign))
        case.transition = replace(t, prior=case.state)
        self.refuse(case.attempt())
        self.assertEqual(case.trace, [])

    def test_purpose_commitments_cannot_alias_other_bound_digests(self):
        for role in ("terminal charge", "terminal attribution", "original transfer"):
            with self.subTest(role=role):
                case = _PublicationCase(self)
                t = case.transition
                if role == "terminal charge":
                    case.transition = replace(t, terminal_charge=t.prior.commit_id)
                    case.candidate = replace(case.candidate, terminal_charge_commitment=t.prior.commit_id)
                elif role == "terminal attribution":
                    case.transition = replace(t, terminal_attribution=t.spent.seal)
                else:
                    crossed = replace(t.receipt, original_worker_transfer_commitment=t.receipt.binding.config_digest)
                    case.transition = replace(t, receipt=crossed)
                self.refuse(case.attempt())
                self.assertEqual(case.trace, [])

    def test_successor_binding_and_file_digest_must_both_advance(self):
        for role in ("prior snapshot", "base snapshot", "prior bytes", "base bytes"):
            with self.subTest(role=role):
                case = _PublicationCase(self)
                t = case.transition
                base = t.prior.proposal.base
                if role in ("prior snapshot", "base snapshot"):
                    reused = t.before.snapshot_digest if role == "prior snapshot" else base.pool.snapshot_digest
                    after = replace(t.after, snapshot_digest=reused)
                    case.transition = replace(t, after=after)
                    case.candidate = replace(case.candidate, after=after)
                else:
                    old_bytes, _, _ = case.old_bytes.rsplit(b"\n", 2)
                    reused_bytes = case.old_bytes if role == "prior bytes" else old_bytes + b"\n"
                    checksum = sha256(reused_bytes).hexdigest()
                    case.transition = replace(t, new=replace(t.new, size=len(reused_bytes), sha256=checksum))
                    case.candidate = replace(case.candidate, base=reused_bytes, base_sha256=checksum)
                self.refuse(case.attempt())
                self.assertEqual(case.trace, [])

    def test_attempt_cannot_be_constructed_for_a_different_thread(self):
        case = _PublicationCase(self)
        results = []

        def run():
            try:
                results.append(attempt.run())
            except ProviderIntegrityError as error:
                results.append(error)

        actor = Thread(target=run)
        attempt = case.attempt(thread=actor)
        actor.start()
        actor.join(timeout=5)
        self.assertFalse(actor.is_alive())
        self.assertEqual(len(results), 1)
        self.assertIs(type(results[0]), ProviderIntegrityError)
        self.assertEqual(case.trace, [])

    def test_exact_file_pair_cannot_supply_independent_route_or_acceptance_evidence(self):
        for control in ("route", "accepted_at", "first_write_receipt", "terminal_charge"):
            with self.subTest(control=control):
                case = _PublicationCase(self)
                case.faults[("exchange", "exchange_armed")] = (True, False)
                self.refuse(case.attempt())
                receipt = case.transition.receipt
                if control == "terminal_charge":
                    case.history_observation["terminal_charge"] = "8" * 64
                else:
                    replacements = {
                        "route": {"binding": replace(receipt.binding, model="different-model")},
                        "accepted_at": {"accepted_at": replace(receipt.accepted_at, nanoseconds=11)},
                        "first_write_receipt": {"first_write_receipt": "8" * 64},
                    }
                    case.history_observation["receipt"] = replace(receipt, **replacements[control])
                self.refuse(case.attempt())
                self.assertIn(("history", "exchange_armed-inspection"), case.trace)
                self.assertEqual(case.phase(case.state), "quarantined")
                self.assertNotIn(("advance", "committed"), case.trace)
                self.assertEqual(case.exchange_count, 1)

    def test_foreign_and_unavailable_witness_do_not_engage_effect_ports(self):
        for invalid in (False, object(), None):
            with self.subTest(invalid=type(invalid)):
                case = _PublicationCase(self)
                attempt = case.attempt()
                case.read_override = invalid
                if invalid is None:
                    case.state = replace(case.transition.prior, commit_id="8" * 64)
                self.refuse(attempt)
                self.assertEqual(case.trace, [("read", "recorded")])


class ExposureReservationTests(unittest.TestCase):
    def case(self, **kwargs):
        stack = ExitStack()
        self.addCleanup(stack.close)
        return _ReservationCase(stack, **kwargs)

    def assert_append_refused(self, call, *args, **kwargs):
        with self.assertRaisesRegex(PolicyError, "^ordinary_exposure_reservation_refused$") as caught:
            call(*args, **kwargs)
        self.assertTrue(caught.exception.__suppress_context__)

    def assert_pristine(self, case):
        self.assertEqual(case.witness_file.read_bytes(), case.base)
        self.assertEqual(case.witness.head, case.prior)
        self.assertNotIn("prepare", case.witness.events)

    @contextmanager
    def assert_no_outbound(self):
        entries = (
            (socket, "socket"), (socket, "socketpair"), (socket, "create_connection"),
            (socket, "getaddrinfo"), (subprocess, "Popen"), (Thread, "start"),
        )
        with ExitStack() as sentinels:
            outbound = [sentinels.enter_context(patch.object(owner, name, side_effect=AssertionError(name)))
                        for owner, name in entries]
            try:
                yield
            finally:
                for call in outbound:
                    call.assert_not_called()

    @staticmethod
    def append_then_effect(case, effect, held=None, intent=None):
        result = case.append(held, intent)
        effect(result)
        return result

    def read_held_journal(self, case):
        files = case.files
        for fd in (files.directory, files.append_fd, files.lock_fd):
            self.assertGreater(os.fstat(fd).st_ino, 0)
        size = os.fstat(files.read_fd).st_size
        raw = os.pread(files.read_fd, size + 1, 0)
        self.assertEqual(len(raw), size)
        return raw

    def assert_retired(self, case):
        files = case.files
        for fd in (files.directory, files.append_fd, files.read_fd, files.lock_fd):
            with self.assertRaises(OSError) as closed:
                os.fstat(fd)
            self.assertEqual(closed.exception.errno, errno.EBADF)
        self.assertFalse(case.root.exists())

    def test_legacy_individual_claim_works_without_new_held_and_external_joins(self):
        with self.assert_no_outbound(), ExitStack() as custody:
            case = _ReservationCase(custody)
            legacy_root = Path(custody.enter_context(TemporaryDirectory()))
            compatible = Mock(return_value=None)
            legacy = ScopedExposure(ExposureLedger(legacy_root), "4" * 64, require_compatible=compatible)
            claim = ScopedClaim("a" * 32, "b" * 32, case.intent.operation[:32],
                                case.intent.route.config_digest, case.intent.route.model, case.wire.packet_sha256, 2, 2)

            def legacy_effect():
                raw = (legacy_root / _LEGACY_JOURNAL).read_bytes()
                self.assertEqual(json.loads(raw)["claims"], [{"claim": asdict(claim), "usage": None}])
                anchor = json.loads((legacy_root / _LEGACY_ANCHOR).read_bytes())
                self.assertEqual(anchor["journal_sha256"], sha256(raw).hexdigest())
                return "legacy in-memory effect"

            old_writer = Mock(side_effect=legacy_effect)
            legacy.activate()
            result = legacy.first_write(claim, slot_fence=nullcontext, check=lambda: None, write=old_writer)
            self.assertEqual(result, "legacy in-memory effect")
            old_writer.assert_called_once_with()
            self.assertEqual(compatible.call_count, 3)

            new_writer = Mock()
            case.witness.head = None
            with patch.object(reservation.os, "write", wraps=os.write) as write_call, patch.object(
                reservation.os, "fsync", wraps=os.fsync,
            ) as sync_call:
                self.assert_append_refused(self.append_then_effect, case, new_writer, legacy)
                self.assertEqual(case.witness.events, [])
                self.assert_append_refused(self.append_then_effect, case, new_writer, case.held())
            write_call.assert_not_called()
            sync_call.assert_not_called()
            new_writer.assert_not_called()
            self.assertEqual(case.witness.events, ["read-0", "read"])
            self.assertIsNone(case.witness.readback())
            self.assertEqual(self.read_held_journal(case), case.base)
        self.assert_retired(case)
        self.assertFalse(legacy_root.exists())

    def test_inert_effect_follows_recorded_witness_and_final_local_readback(self):
        timeline = []
        with self.assert_no_outbound(), ExitStack() as custody:
            case = _ReservationCase(custody)
            held = case.held()
            readback, pread = case.witness.readback, os.pread

            def observe_witness():
                head = readback()
                if isinstance(head, reservation._WitnessHead) and head.phase is reservation._Phase.RECORDED_UNRESOLVED:
                    timeline.append(("witness", head.commit_id))
                return head

            def observe_bytes(fd, size, offset):
                raw = pread(fd, size, offset)
                head = case.witness.head
                if isinstance(head, reservation._WitnessHead) and head.phase is reservation._Phase.RECORDED_UNRESOLVED:
                    timeline.append(("journal", sha256(raw).hexdigest()))
                return raw

            def observe_effect(receipt):
                self.assertEqual(timeline, [("witness", receipt.commit_id), ("journal", receipt.file_sha256)])
                timeline.append(("effect", receipt.operation))

            effect = Mock(side_effect=observe_effect)
            with patch.object(case.witness, "readback", side_effect=observe_witness), patch.object(
                reservation.os, "pread", side_effect=observe_bytes,
            ):
                receipt = self.append_then_effect(case, effect, held)
                self.assert_append_refused(self.append_then_effect, case, effect, held)
            effect.assert_called_once_with(receipt)
            self.assertEqual([stage for stage, _ in timeline], ["witness", "journal", "effect"])
            witness = case.witness.readback()
            self.assertIs(witness.phase, reservation._Phase.RECORDED_UNRESOLVED)
            self.assertEqual(witness.commit_id, receipt.commit_id)
            raw = self.read_held_journal(case)
            self.assertTrue(raw.startswith(case.base))
            self.assertEqual(sha256(raw).hexdigest(), receipt.file_sha256)
            self.assertEqual(sha256(raw[len(case.base):]).hexdigest(), receipt.frame_sha256)
        self.assert_retired(case)

    def test_exact_single_append_sync_and_normalized_readback(self):
        case = self.case(snapshot=replace(EMPTY, settled=(UNSENT, CHARGED)))
        writes = []
        syncs = []
        write, fsync = os.write, os.fsync

        def append(fd, data):
            self.assertEqual(case.witness.head.phase, reservation._Phase.PREPARED_BLOCKING)
            self.assertEqual(case.witness.events[:4], ["read-0", "read", "prepare", "prepared"])
            self.assertEqual(case.witness.events[-2:], ["read-1", "read"])
            writes.append((fd, data))
            return write(fd, data)

        def sync_file(fd):
            self.assertEqual(case.witness.head.phase, reservation._Phase.PREPARED_BLOCKING)
            syncs.append(fd)
            fsync(fd)

        held = case.held()
        with patch.object(reservation.os, "write", side_effect=append), patch.object(
            reservation.os, "fsync", side_effect=sync_file,
        ), patch.object(reservation.os, "open", side_effect=AssertionError), patch.object(
            reservation.fcntl, "flock", side_effect=AssertionError,
        ):
            result = case.append(held)
        raw = case.witness_file.read_bytes()
        self.assertEqual(len(writes), 1)
        self.assertEqual(syncs, [case.files.append_fd])
        self.assertEqual(raw, case.base + writes[0][1])
        frame = json.loads(writes[0][1])
        self.assertEqual(frame["operation"], case.intent.operation)
        self.assertEqual(frame["prior_file_sha256"], case.prior.file_sha256)
        self.assertEqual(frame["provider_application_request_sha256"], case._DIGEST)
        self.assertEqual(frame["worker_body_sha256"], case.intent.worker_body_sha256)
        self.assertEqual(frame["reserved_usage"], 4)
        view = replace(case.snapshot, binding=replace(case.binding, revision=1),
                       outstanding=(OutstandingDebit(case.intent.operation, case.binding.epoch, 1, 4, True),))
        normalized, _ = case._base(view, LIMITS)
        self.assertEqual(result.pool, normalized)
        self.assertEqual(result.file_sha256, sha256(raw).hexdigest())
        self.assertEqual(result.frame_sha256, sha256(writes[0][1]).hexdigest())
        self.assertEqual(result.commit_id, case.witness.head.commit_id)
        self.assertIs(case.witness.head.phase, reservation._Phase.RECORDED_UNRESOLVED)
        self.assertEqual(case.witness.events, ["read-0", "read", "prepare", "prepared", "read-1", "read",
                                              "complete", "completed", "read-2", "read"])
        for value in (case.intent, case.wire, case.files, case.approved, case.prior, case.authority,
                      held, case.witness.head, case.witness.head.proposal, result):
            self.assertNotIn(case.intent.owner, repr(value))
            self.assertNotIn(case.intent.operation, repr(value))
            self.assertNotIn(case._PACKET.decode(), repr(value))
        self.assertNotIn(case._PACKET, raw)
        self.assertNotIn(case.intent.owner.encode(), raw)
        self.assertNotIn(case.intent.submission_commitment.encode(), writes[0][1])
        self.assert_append_refused(case.append, held)
        self.assertEqual(os.fstat(case.files.read_fd).st_size, len(raw))
        self.assertEqual(case.witness_file.read_bytes(), raw)

    def test_exact_inputs_and_no_replay_under_new_caller_ids(self):
        case = self.case()
        candidates = {
            "owner": "foreign",
            "generation": "other-lease",
            "cohort": "another-cohort",
            "operation": "0" * 64,
            "grant_commitment": "6" * 64,
            "submission_commitment": "6" * 64,
            "retirement_commitment": "6" * 64,
            "custody_commitment": "6" * 64,
            "worker_body_sha256": "6" * 64,
            "worker_transfer_commitment": "6" * 64,
            "attempts": True,
            "reserved_usage": 3,
            "route": replace(case.intent.route, model="other-model"),
            "pool": replace(case.binding, revision=1),
        }
        for field, wrong in candidates.items():
            with self.subTest(field=field):
                self.assert_append_refused(case.append, None, replace(case.intent, **{field: wrong}))
                self.assert_pristine(case)
        self.assert_append_refused(reservation.record_possible_send, case.held(), object(), case.wire)
        self.assert_append_refused(reservation.record_possible_send, object(), case.intent, case.wire)
        self.assert_append_refused(reservation.HeldExposureAppend)
        self.assert_append_refused(reservation.HeldExposureAppend._from_owner, object(),
                                   require_current=case.observe, measure=case.measure, continuity=case.witness)
        self.assert_pristine(case)

    def test_wire_attestation_binds_packet_before_hashing_and_endpoint(self):
        case = self.case()
        wire = case.wire
        for invalid in (replace(wire, packet=b"x" * len(wire.packet)), replace(wire, packet_sha256="2" * 64),
                        replace(wire, endpoint_commitment="2" * 64), replace(wire, egress_evidence="other-id"),
                        replace(wire, packet_size=1), replace(wire, packet=bytearray(wire.packet))):
            with self.subTest(wire=invalid):
                self.assert_append_refused(case.append, None, None, invalid)
                self.assert_pristine(case)
        for packet in (b"", b"x" * (reservation._MAX_BYTES + 1)):
            oversized = replace(wire, packet_size=len(packet), packet=packet)
            with patch.object(reservation, "digest", side_effect=AssertionError) as digest_call:
                self.assert_append_refused(case.append, None, None, oversized)
            digest_call.assert_not_called()
        self.assert_append_refused(case.append, case.held(wire=replace(case.approved, tool_free=False)))
        self.assert_pristine(case)

    def test_headroom_held_mapping_and_duplicate_normalized_operation(self):
        case = self.case()
        self.assert_append_refused(case.append, case.held(rule_limits=(replace(LIMITS, usage=31),)))
        self.assert_append_refused(case.append, case.held(prior=replace(case.prior, file_sha256="6" * 64)))
        self.assert_pristine(case)
        for snapshot in (
            replace(EMPTY, held=True),
            replace(EMPTY, outstanding=(replace(ACTIVE, unresolved=True),)),
            replace(EMPTY, outstanding=(ACTIVE, replace(ACTIVE, operation="e" * 64))),
            replace(EMPTY, settled=(replace(CHARGED, reserved_usage=30, usage=29),)),
            replace(EMPTY, settled=(replace(CHARGED, reserved_attempts=8, attempts=8),)),
            replace(EMPTY, settled=(replace(UNSENT, operation="f" * 64),)),
        ):
            with self.subTest(snapshot=snapshot):
                candidate = self.case(snapshot=snapshot)
                self.assert_append_refused(candidate.append)
                self.assert_pristine(candidate)
        too_small = self.case(limits=replace(LIMITS, delegated_units=3))
        self.assert_append_refused(too_small.append)
        self.assert_pristine(too_small)

    def test_preprepare_row_revision_and_file_bounds(self):
        def rows(n):
            return tuple(replace(UNSENT, operation=f"{index:064x}") for index in range(n))

        candidates = (
            self.case(snapshot=replace(EMPTY, settled=rows(4096))),
            self.case(snapshot=replace(EMPTY, binding=replace(BINDING, revision=MAX_NUMBER))),
            self.case(snapshot=replace(EMPTY, settled=rows(800))),
        )
        for case in candidates:
            self.assert_append_refused(case.append)
            self.assert_pristine(case)
        close = next(self.case(snapshot=replace(EMPTY, settled=rows(n))) for n in range(600, 800)
                     if reservation._MAX_BYTES - 850 < len(_ReservationCase._base(
                         replace(EMPTY, settled=rows(n)), LIMITS)[1]) <= reservation._MAX_BYTES)
        self.assertLessEqual(len(close.base), reservation._MAX_BYTES)
        self.assert_append_refused(close.append)
        self.assert_pristine(close)

    def test_base_refuses_partial_noncanonical_duplicates_and_extra_records(self):
        for corrupt in (
            lambda base: base.rstrip(b"\n"),
            lambda base: b" " + base[:-1],
            lambda base: base + b"{}\n",
            lambda base: base.replace(b'"v', b'"version":1,"v', 1),
            lambda base: base.replace(b"cohort", b"COHORT", 1),
        ):
            case = self.case()
            bad = corrupt(case.base)
            case.witness_file.write_bytes(bad)
            self.assert_append_refused(case.append)
            self.assertEqual(case.witness_file.read_bytes(), bad)
            self.assertEqual(case.witness.head, case.prior)
            self.assertNotIn("prepare", case.witness.events)

    def test_fd_flags_identity_and_private_inode_checks(self):
        for change in ("cloexec", "append", "journal-mode", "directory-mode", "lock-mode", "rename",
                       "symlink", "hardlink", "measurement", "reader-rights", "read-short"):
            with self.subTest(change=change):
                case = self.case()
                if change == "cloexec":
                    os.set_inheritable(case.files.lock_fd, True)
                elif change == "append":
                    fcntl.fcntl(case.files.append_fd, fcntl.F_SETFL, 0)
                elif change == "journal-mode":
                    case.witness_file.chmod(0o644)
                elif change == "directory-mode":
                    case.root.chmod(0o755)
                elif change == "lock-mode":
                    case.lock_path.chmod(0o644)
                elif change in ("rename", "symlink"):
                    former = case.root / "former"
                    case.witness_file.rename(former)
                    if change == "symlink":
                        case.witness_file.symlink_to(former)
                    else:
                        case.witness_file.write_bytes(case.base)
                        case.witness_file.chmod(0o600)
                elif change == "hardlink":
                    os.link(case.witness_file, case.root / "extra-link")
                if change == "measurement":
                    held = case.held(measure=lambda fd: replace(case.measure(fd), incarnation="new"))
                elif change == "reader-rights":
                    stack = ExitStack()
                    self.addCleanup(stack.close)
                    reader = case._open(stack, case.witness_file, os.O_RDWR)
                    held = case.held(files=replace(case.files, read_fd=reader))
                else:
                    held = case.held()
                with patch.object(reservation.os, "pread", return_value=b"") if change == "read-short" else nullcontext():
                    self.assert_append_refused(case.append, held)
                self.assert_pristine(case)

    def test_path_only_lock_descriptor_refuses_before_storage(self):
        with ExitStack() as custody:
            case = _ReservationCase(custody)
            descriptor = case._open(custody, case.lock_path, os.O_PATH)
            self.assertNotEqual(descriptor, case.files.lock_fd)
            self.assertTrue(fcntl.fcntl(descriptor, fcntl.F_GETFD) & fcntl.FD_CLOEXEC)
            self.assertTrue(fcntl.fcntl(descriptor, fcntl.F_GETFL) & os.O_PATH)
            self.assertEqual(case.measure(descriptor), case.files.lock)
            held = case.held(files=replace(case.files, lock_fd=descriptor))
            with patch.object(reservation.os, "write", wraps=os.write) as write_call, patch.object(
                reservation.os, "fsync", wraps=os.fsync,
            ) as sync_call:
                self.assert_append_refused(case.append, held)
            write_call.assert_not_called()
            sync_call.assert_not_called()
            self.assert_pristine(case)
        self.assert_retired(case)

    def test_unknown_context_and_duplicate_descriptor_refuse_before_storage(self):
        case = self.case()
        for files in (None, replace(case.files, owner_uid=True), replace(case.files, read_fd=-1),
                      replace(case.files, read_fd=case.files.append_fd), replace(case.files, lock=None),
                      replace(case.files, lock=case.files.journal)):
            self.assert_append_refused(case.append, case.held(files=files))
        self.assert_append_refused(case.append, case.held(ancestry="wrong"))
        self.assert_append_refused(case.append, case.held(cutoff=None))
        self.assert_pristine(case)

    def test_coherent_restore_without_current_witness_cannot_authorize(self):
        case = self.case()
        case.append()
        case.witness_file.write_bytes(case.base)
        self.assert_append_refused(case.append)
        self.assertEqual(case.witness_file.read_bytes(), case.base)
        self.assertEqual(case.witness.events.count("prepare"), 1)
        self.assertIs(case.witness.head.phase, reservation._Phase.RECORDED_UNRESOLVED)
        for observed in (None, replace(case.prior, pool=replace(case.binding, revision=1))):
            blocked = self.case()
            blocked.witness.head = observed
            self.assert_append_refused(blocked.append)
            self.assertEqual(blocked.witness_file.read_bytes(), blocked.base)
            self.assertNotIn("prepare", blocked.witness.events)

    def test_independent_spend_fence_rejects_new_operation_for_used_submission_or_grant(self):
        for reused in ("submission_commitment", "grant_commitment"):
            with self.subTest(reused=reused):
                original = self.case()
                original.append()
                subsequent = self.case()
                subsequent.witness.fence = original.witness.fence
                fresh = "0" * 64
                other = "grant_commitment" if reused == "submission_commitment" else "submission_commitment"
                intent = replace(subsequent.intent, owner="new-owner", generation="new-lease",
                                 operation=fresh, **{other: "5" * 64})
                held = subsequent.held(intent=intent)
                self.assert_append_refused(subsequent.append, held, intent)
                self.assertEqual(subsequent.witness.head, subsequent.prior)
                self.assertEqual(subsequent.witness_file.read_bytes(), subsequent.base)
                self.assertNotIn("prepared", subsequent.witness.events)

    def _assert_spent_identity_refused(self, reused):
        original = self.case()
        original_result = original.append()
        self.assertIs(original.witness.head.phase, reservation._Phase.RECORDED_UNRESOLVED)
        self.assertEqual(original.witness.readback().commit_id, original_result.commit_id)

        def new_context():
            case = self.case()
            case.witness.fence = original.witness.fence
            return case

        subsequent = new_context()
        fresh = replace(subsequent.intent, owner="new-owner", operation="0" * 64,
                        generation="new-lease", submission_commitment="5" * 64, grant_commitment="6" * 64)
        attempted = replace(fresh, **{reused: getattr(original.intent, reused)})
        for field in ("operation", "generation", "submission_commitment", "grant_commitment"):
            with self.subTest(identity=field):
                self.assertEqual(getattr(attempted, field) == getattr(original.intent, field), field == reused)
        effect = Mock()

        def append_then_effect(case, intent):
            held = case.held(intent=intent)
            result = case.append(held, intent)
            effect(result)
            return result

        with patch.object(reservation.os, "write", wraps=os.write) as write_call, patch.object(
            reservation.os, "fsync", wraps=os.fsync,
        ) as sync_call:
            self.assert_append_refused(append_then_effect, subsequent, attempted)
        write_call.assert_not_called()
        sync_call.assert_not_called()
        effect.assert_not_called()
        self.assertEqual(subsequent.witness.readback(), subsequent.prior)
        self.assertEqual(subsequent.witness_file.read_bytes(), subsequent.base)
        self.assertIn("prepare", subsequent.witness.events)
        self.assertNotIn("prepared", subsequent.witness.events)

        control = new_context()
        result = append_then_effect(control, fresh)
        self.assertEqual(result.operation, fresh.operation)
        self.assertIs(control.witness.head.phase, reservation._Phase.RECORDED_UNRESOLVED)
        self.assertEqual(control.witness.readback().commit_id, result.commit_id)
        self.assertEqual(control.witness.readback().proposal.generation, fresh.generation)
        self.assertEqual(sha256(control.witness_file.read_bytes()).hexdigest(), result.file_sha256)
        effect.assert_called_once_with(result)

    def test_independent_spend_fence_rejects_used_operation_with_other_join_keys_fresh(self):
        self._assert_spent_identity_refused("operation")

    def test_independent_spend_fence_rejects_used_generation_with_other_join_keys_fresh(self):
        self._assert_spent_identity_refused("generation")

    def test_foreign_process_cannot_enter_or_poison_the_reservation(self):
        pid = os.getpid()
        current, measure, continuity = Mock(), Mock(), Mock()
        authority = object.__new__(reservation._Authority)
        intent, wire = object(), object()
        with patch.object(reservation, "getpid", return_value=pid, create=True) as process, \
                patch.object(reservation, "_validate_inputs", side_effect=AssertionError) as validate, \
                patch.object(reservation, "os") as storage, patch.object(reservation, "fcntl") as locking:
            held = reservation.HeldExposureAppend._from_owner(
                authority, require_current=current, measure=measure, continuity=continuity,
            )
            process.return_value = pid + 1
            self.assert_append_refused(reservation.record_possible_send, held, intent, wire)
            validate.assert_not_called()
            self.assertFalse(held._used)

            process.return_value = pid
            self.assert_append_refused(reservation.record_possible_send, held, intent, wire)
            self.assertTrue(held._used)

            process.return_value = pid + 1
            self.assert_append_refused(reservation.record_possible_send, held, intent, wire)
            self.assertFalse(held._reentered)

        validate.assert_called_once_with(authority, intent, wire)
        for effect in (current, measure, continuity, storage, locking):
            self.assertEqual(effect.mock_calls, [])

    def test_process_change_inside_currentness_callback_refuses_before_append(self):
        case = self.case()
        pid = os.getpid()
        with patch.object(reservation, "getpid", return_value=pid) as process, \
                patch.object(reservation.os, "write", wraps=os.write) as write, \
                patch.object(reservation.os, "fsync", wraps=os.fsync) as sync:
            def forked_current(authority):
                process.return_value = pid + 1
                return case.observe(authority)

            held = case.held(current=forked_current)
            self.assert_append_refused(case.append, held)
            write.assert_not_called()
            sync.assert_not_called()
        self.assert_pristine(case)

    def test_fork_inside_currentness_callback_cannot_write_journal(self):
        case = self.case()
        child = [None]
        status = []
        journal_attempts = []

        def current(authority):
            if child[0] is None:
                child[0] = os.fork()
                if child[0]:
                    _, waited = os.waitpid(child[0], 0)
                    status.append(os.waitstatus_to_exitcode(waited))
                    raise ValueError("stop parent before its append")
            return case.observe(authority)

        def guarded_write(fd, data):
            if fd == case.files.append_fd:
                journal_attempts.append(True)
                return len(data)
            raise AssertionError("unexpected write")

        held = case.held(current=current)
        with patch.object(reservation.os, "write", side_effect=guarded_write):
            try:
                self.assert_append_refused(case.append, held)
            except BaseException:
                if child[0] == 0:
                    os._exit(2)
                raise
        if child[0] == 0:
            os._exit(1 if journal_attempts else 0)
        self.assertEqual(status, [0])
        self.assertEqual(journal_attempts, [])
        self.assert_pristine(case)

    def test_thread_reentry_and_clock_scope(self):
        case = self.case()
        held = case.held()
        with ThreadPoolExecutor(max_workers=1) as executor:
            executor.submit(self.assert_append_refused, case.append, held).result()
        self.assert_pristine(case)

        def try_reentry():
            self.assert_append_refused(case.append, held)

        case.witness.hooks["prepared"] = try_reentry
        self.assert_append_refused(case.append, held)
        self.assertIs(case.witness.head.phase, reservation._Phase.PREPARED_BLOCKING)
        self.assertEqual(case.witness_file.read_bytes(), case.base)
        for clock in (_BootMoment(100, "boot", "resume"), _BootMoment(1, "changed", "resume"),
                      _BootMoment(1, "boot", "changed"), _BootMoment(1, "boot", "resume", "CLOCK_MONOTONIC")):
            stopped = self.case()
            stopped.observe_override["moment"] = clock
            self.assert_append_refused(stopped.append)
            self.assert_pristine(stopped)

        def rewind(authority):
            moment = 40 if case.observations < 2 else 10
            return replace(case.observe(authority), moment=_BootMoment(moment, "boot", "resume"))

        case = self.case()
        self.assert_append_refused(case.append, case.held(current=rewind))
        self.assert_pristine(case)

    def test_stop_and_lease_checks_remain_closed_at_each_persistence_boundary(self):
        for boundary in ("read-0", "prepared", "read-1", "completed", "read-2"):
            with self.subTest(boundary=boundary):
                case = self.case()
                case.witness.hooks[boundary] = lambda: case.observe_override.update(stopped=True)
                held = case.held()
                self.assert_append_refused(case.append, held)
                self.assert_append_refused(case.append, held)
                if boundary == "read-0":
                    self.assert_pristine(case)
                elif boundary in ("prepared", "read-1"):
                    self.assertIs(case.witness.head.phase, reservation._Phase.PREPARED_BLOCKING)
                    self.assertEqual(case.witness_file.read_bytes(), case.base)
                else:
                    self.assertIs(case.witness.head.phase, reservation._Phase.RECORDED_UNRESOLVED)
                    self.assertGreater(case.witness_file.stat().st_size, len(case.base))
        for update in ({"stopped": True}, {"authority": object()}):
            case = self.case()
            case.observe_override.update(update)
            self.assert_append_refused(case.append)
            self.assert_pristine(case)

    def test_prepared_prefix_retained_on_short_append_fsync_or_final_byte_failure(self):
        real_write, real_pread = os.write, os.pread
        for boundary in ("short-write", "write-error", "fsync-error", "readback-error", "replaced"):
            with self.subTest(boundary=boundary), self.assert_no_outbound():
                with ExitStack() as custody:
                    case = _ReservationCase(custody)
                    held = case.held()
                    effect = Mock()

                    def write(fd, data):
                        if boundary == "short-write":
                            return real_write(fd, data[:19])
                        if boundary == "write-error":
                            raise OSError("private fault")
                        return real_write(fd, data)

                    def sync(_fd):
                        if boundary == "fsync-error":
                            raise OSError("private fault")
                        if boundary == "replaced":
                            former = case.root / "former"
                            case.witness_file.rename(former)
                            case.witness_file.write_bytes(case.base)
                            case.witness_file.chmod(0o600)

                    def read(fd, size, offset):
                        raw = real_pread(fd, size, offset)
                        return raw[:-1] if boundary == "readback-error" and raw != case.base else raw

                    with patch.object(reservation.os, "write", side_effect=write) as write_call, patch.object(
                        reservation.os, "fsync", side_effect=sync,
                    ) as sync_call, patch.object(reservation.os, "pread", side_effect=read):
                        self.assert_append_refused(self.append_then_effect, case, effect, held)
                    write_call.assert_called_once()
                    if boundary == "short-write":
                        sync_call.assert_not_called()
                    self.assert_append_refused(self.append_then_effect, case, effect, held)
                    self.assert_append_refused(self.append_then_effect, case, effect)
                    effect.assert_not_called()
                    witness = case.witness.readback()
                    self.assertIs(witness.phase, reservation._Phase.PREPARED_BLOCKING)
                    self.assertNotIn("complete", case.witness.events)
                    raw = self.read_held_journal(case)
                    self.assertTrue(raw.startswith(case.base))
                    if boundary == "short-write":
                        self.assertEqual(len(raw), len(case.base) + 19)
                self.assert_retired(case)

    def test_late_stop_during_final_normalization_and_reused_witness_id(self):
        with self.assert_no_outbound():
            with ExitStack() as custody:
                case = _ReservationCase(custody)
                decode = json.loads
                effect = Mock()

                def decode_and_stop(frame):
                    parsed = decode(frame)
                    if case.witness.head.phase is reservation._Phase.RECORDED_UNRESOLVED:
                        case.observe_override["stopped"] = True
                    return parsed

                with patch.object(reservation.json, "loads", side_effect=decode_and_stop):
                    self.assert_append_refused(self.append_then_effect, case, effect)
                witness = case.witness.readback()
                self.assertIs(witness.phase, reservation._Phase.RECORDED_UNRESOLVED)
                raw = self.read_held_journal(case)
                self.assertGreater(len(raw), len(case.base))
                self.assertEqual(sha256(raw).hexdigest(), witness.proposal.file_sha256)
                effect.assert_not_called()

                another = _ReservationCase(custody)
                another.witness.hooks["completed"] = lambda: setattr(
                    another.witness, "head", replace(another.witness.head, commit_id=another.prior.commit_id),
                )
                self.assert_append_refused(self.append_then_effect, another, effect)
                self.assertGreater(len(self.read_held_journal(another)), len(another.base))
                effect.assert_not_called()
            self.assert_retired(case)
            self.assert_retired(another)

    def test_continuity_lost_ack_corrupt_readback_and_primary_interrupt(self):
        for boundary in ("prepared", "completed"):
            for failure in (OSError("private message"), KeyboardInterrupt("primary"), SystemExit(7)):
                with self.subTest(boundary=boundary, error=type(failure)):
                    case = self.case()
                    held = case.held()

                    def fail():
                        raise failure

                    case.witness.hooks[boundary] = fail
                    if type(failure) is OSError:
                        self.assert_append_refused(case.append, held)
                    else:
                        with self.assertRaises(type(failure)) as interrupted:
                            case.append(held)
                        self.assertIs(interrupted.exception, failure)
                    self.assert_append_refused(case.append, held)
                    self.assertIs(case.witness.head.phase, reservation._Phase.PREPARED_BLOCKING if boundary == "prepared"
                                  else reservation._Phase.RECORDED_UNRESOLVED)
        for boundary in ("read-1", "read-2"):
            case = self.case()
            case.witness.hooks[boundary] = lambda: setattr(
                case.witness, "head", replace(case.witness.head, commit_id="5" * 64),
            )
            self.assert_append_refused(case.append)
            self.assertEqual(case.witness.head.commit_id, "5" * 64)
            if boundary == "read-1":
                self.assertEqual(case.witness_file.read_bytes(), case.base)


if __name__ == "__main__":
    unittest.main()
