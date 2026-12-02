"""Check bounded ordinary pool projection from synthetic protected inputs."""

from dataclasses import replace
from typing import cast
import unittest

from oc_providers.contracts import MAX_PROVIDER_SLOTS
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
