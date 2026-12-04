"""Offline contracts for shared named-provider admission and original-worker handoff."""

from array import array
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
import ctypes
import errno
from hashlib import sha256
import json
import os
import socket
from threading import Event, Lock
import time
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from oc_claude.text_protocol import _WIRE_BYTES
from oc_google.text_protocol import MAX_HTTP_BODY
from oc_openai.session_protocol import MAX_INTERACTIVE_HEADER
from oc_providers import ordinary_entry_client as entry_client
from oc_providers import ordinary_entry_transport as transport
from oc_providers.catalog import (
    APPROVED_OPENCODE_PACKAGES_BY_KIND,
    DiscoveryBilling,
    DiscoveryCatalog,
    DiscoveryExclusion,
    DiscoveryExclusionReason,
    DiscoveryPlacement,
    DiscoveryRow,
    DiscoverySuggestionStatus,
    DiscoveryTarget,
    DiscoveryUiMode,
    ResolvedLaunchPlan,
    expected_provider_display_name,
)
from oc_providers.contracts import (
    ActiveBinding,
    ExposureHoldSummary,
    InstancePreflight,
    ProviderInstanceSpec,
    ProviderIntegrityError,
    RELAY_PORT_MAX,
    RELAY_PORT_MIN,
    ReadinessState,
    scoped_provider_id,
)
from oc_providers import ordinary_active_turn as active_turn
from oc_providers.ordinary_discovery_config import StockDiscoveryConfig, _MAX_BYTES, _encode_config
from oc_providers.ordinary_entry_codec import encode_ordinary_launch_intent, parse_ordinary_launch_args
from oc_providers.ordinary_first_request import (
    ApprovedFirstWorkerTurn,
    FirstWorkerTextTarget,
    ObservedFirstWorkerRequest,
    VerifiedFirstWorkerRequest,
    verify_ordinary_first_request,
)
from oc_providers.ordinary_selected_route import (
    HeldOrdinaryDiscovery,
    OrdinarySelection,
    OrdinarySelectionContext,
    PreparedSelectionApproval,
    project_ordinary_selected_route,
)
from oc_providers.prepared_route import (
    PreparedRouteBinding,
    build_prepared_worker_config,
    PreparedRouteGrant,
    PreparedRouteGrantRef,
    project_prepared_route,
)
from oc_providers import ordinary_composer as composer
from oc_providers import ordinary_selected_route, worker_handoff
from oc_providers.worker_handoff import (
    WorkerHandoffError,
    WorkerHandoffBinding,
    receive_original_worker,
    send_original_worker,
)


def ready(kind, label, models, exposure_hold=None):
    return InstancePreflight(
        spec=ProviderInstanceSpec(kind, label, True, "subscription"),
        readiness=ReadinessState.READY,
        models=models,
        exposure_hold=exposure_hold,
        route_policy="synthetic",
    )


class _GrantFixture:
    def setUp(self):
        self.binding = PreparedRouteBinding(
            registration=ActiveBinding("google", "lineage", "generation", "home", "epoch"),
            auth_mode="subscription", model="shared", route_policy="synthetic", worker_incarnation="worker-a", turn="turn-a",
            config_digest="a" * 64, placement_digest="b" * 64, exposure_digest=None,
        )
        self.current = self.binding
        self.stop = Event()
        self.grant = PreparedRouteGrant(
            self.binding, fence=Lock(), pending_stop=self.stop,
            current_binding=self.current_binding, deadline=time.monotonic() + 5,
        )
        self.request_digest = sha256(b"synthetic request").hexdigest()

    def current_binding(self):
        if isinstance(self.current, BaseException):
            raise self.current
        return self.current


class _ActiveTurnCase:
    def __init__(self, binding, stop):
        self.acceptance = composer._BootMoment(10, "synthetic-boot", "synthetic-resume")
        self.moment = replace(self.acceptance, nanoseconds=20)
        self.cutoff = replace(self.acceptance, nanoseconds=60)
        self.stop = stop
        self.key = active_turn._TurnKey(
            binding, "synthetic-owner", "synthetic-holder", "synthetic-attempt",
            self.digest(b"spent-grant"), self.digest(b"owned-endpoint"),
        )
        self.accepted = active_turn._AcceptedSpend(
            self.key, self.digest(b"durable reservation"), self.digest(b"confirmed full first write"),
            self.digest(b"final provider application"), self.acceptance,
        )
        self.terminal = active_turn._Terminal("synthetic-terminal", self.digest(b"terminal observation"))
        self.observe = Mock(side_effect=lambda key, ordinal: self.observation(ordinal))
        self.clock = Mock(side_effect=lambda: self.moment)
        self.issued = False

    @staticmethod
    def digest(data):
        return sha256(data).hexdigest()

    def observation(self, ordinal, /, **overrides):
        fields = dict(accepted=self.accepted, ordinal=ordinal, state=active_turn._ObservedState.ACTIVE,
                      at=self.moment, terminal=None)
        fields.update(overrides)
        return active_turn._TurnObservation(**fields)

    def open(self, **overrides):
        fields = dict(accepted=self.accepted, cutoff=self.cutoff, stop=self.stop,
                      clock=self.clock, observe=self.observe)
        fields.update(overrides)
        accepted = fields.pop("accepted")
        return active_turn._open_active_turn(accepted, **fields)

    def open_once_under_owner_fence(self, accepted):
        if self.issued or accepted is not self.accepted:
            raise ProviderIntegrityError("synthetic_owner_refused")
        self.issued = True
        return self.open()


class OrdinaryActiveTurnTests(_GrantFixture, unittest.TestCase):
    def make_turn(self, binding=None):
        return _ActiveTurnCase(self.binding if binding is None else binding, Event())

    def assert_turn_refused(self, operation, *args, **kwargs):
        with self.assertRaisesRegex(ProviderIntegrityError, "^ordinary_active_turn_refused$") as raised:
            operation(*args, **kwargs)
        self.assertTrue(raised.exception.__suppress_context__)

    def assert_turn_closed(self, case, view):
        observed = case.observe.call_count
        sampled = case.clock.call_count
        self.assert_turn_refused(view.check, case.key)
        self.assert_turn_refused(view.confirm_terminal, case.key, case.terminal)
        self.assertIsNone(view.close())
        self.assertEqual(case.observe.call_count, observed)
        self.assertEqual(case.clock.call_count, sampled)

    def test_stable_readback_after_one_consumed_prepared_grant_under_held_fence(self):
        case = self.make_turn()
        application = case.accepted.provider_application_sha256
        self.assertNotEqual(application, self.request_digest)
        effects = []

        def record(binding, digest):
            effects.append((binding, digest))

        def write():
            self.assertEqual(effects, [(self.binding, application)])
            effects.append("first confirmed write")

        def dispatch():
            self.grant.dispatch_once(
                self.grant.reference, self.binding, application, record_possibly_sent=record, write=write,
            )

        dispatch()
        with self.assertRaisesRegex(ProviderIntegrityError, "prepared_route_refused"):
            self.grant.require_prepared(self.grant.reference, self.binding)
        with self.assertRaisesRegex(ProviderIntegrityError, "prepared_route_refused"):
            dispatch()
        fence = Lock()
        operations = []

        def clock():
            self.assertTrue(fence.locked())
            operations.append("sample")
            return case.moment

        def observe(key, ordinal):
            self.assertTrue(fence.locked())
            self.assertEqual(key, case.key)
            operations.append(ordinal)
            return case.observation(ordinal)

        case.clock.side_effect = clock
        case.observe.side_effect = observe
        fd_count = len(os.listdir("/proc/self/fd"))
        with patch.object(PreparedRouteGrant, "retire") as retire, patch.object(socket, "socket") as new_socket:
            with fence:
                view = case.open_once_under_owner_fence(case.accepted)
                self.assertIsNone(view.check(case.key))
                self.assertIsNone(view.check(case.key))
                self.assertIsNone(view.close())
            retire.assert_not_called()
            new_socket.assert_not_called()
        self.assertEqual(operations, ["sample", 1, "sample", "sample", 2, "sample", "sample", 3, "sample"])
        self.assertEqual(len(os.listdir("/proc/self/fd")), fd_count)
        self.assertEqual(effects, [(self.binding, application), "first confirmed write"])
        self.assert_turn_closed(case, view)
        with self.assertRaisesRegex(ProviderIntegrityError, "synthetic_owner_refused"):
            with fence:
                case.open_once_under_owner_fence(replace(case.accepted))

    def test_open_only_accepts_exact_complete_ordinary_subscription_evidence(self):
        class EventSubclass(Event):
            pass

        case = self.make_turn()
        binding = case.key.binding
        malformed_binding = object.__new__(PreparedRouteBinding)
        for field, candidates in {
            "accepted": (
                True, self.grant, object.__new__(active_turn._AcceptedSpend),
                replace(case.accepted, key=True),
                replace(case.accepted, key=replace(case.key, binding=malformed_binding)),
                replace(case.accepted, key=replace(case.key, owner="bad/owner")),
                replace(case.accepted, key=replace(case.key, holder="")),
                replace(case.accepted, key=replace(case.key, attempt=False)),
                replace(case.accepted, key=replace(case.key, grant_commitment="wrong")),
                replace(case.accepted, key=replace(case.key, endpoint_commitment=None)),
                replace(case.accepted, key=replace(case.key, binding=replace(binding, auth_mode="api_key"))),
                replace(case.accepted, key=replace(case.key, binding=replace(
                    binding, registration=replace(binding.registration, provider="openai")))),
                replace(case.accepted, durable_spend_receipt=None),
                replace(case.accepted, first_write_receipt=False),
                replace(case.accepted, provider_application_sha256="A" * 64),
                replace(case.accepted, provider_application_sha256=case.key.endpoint_commitment),
                replace(case.accepted, accepted_at=replace(case.acceptance, domain="CLOCK_MONOTONIC")),
            ),
            "cutoff": (None, replace(case.cutoff, nanoseconds=True)),
            "stop": (None, EventSubclass(), SimpleNamespace(is_set=lambda: False)),
            "clock": (False,),
            "observe": (False,),
        }.items():
            for candidate in candidates:
                with self.subTest(field=field, candidate=type(candidate).__name__):
                    self.assert_turn_refused(case.open, **{field: candidate})
        self.assert_turn_refused(active_turn._ActiveTurnView)
        case.observe.assert_not_called()
        case.clock.assert_not_called()

        claude_binding = replace(binding, registration=replace(binding.registration, provider="claude"))
        claude = self.make_turn(claude_binding)
        view = claude.open()
        self.assertIsNone(view.check(claude.key))
        self.assertIsNone(view.close())

    def test_spent_or_retired_grant_alone_cannot_authorize_active_readback(self):
        for confirmed in (False, True):
            with self.subTest(confirmed=confirmed):
                case = self.make_turn()
                grant = PreparedRouteGrant(case.key.binding, fence=Lock(), pending_stop=case.stop,
                                           current_binding=self.current_binding, deadline=time.monotonic() + 5)
                if confirmed:
                    grant.dispatch_once(
                        grant.reference, case.key.binding, case.accepted.provider_application_sha256,
                        record_possibly_sent=lambda *_: None, write=lambda: None,
                    )
                else:
                    grant.retire()
                with self.assertRaisesRegex(ProviderIntegrityError, "prepared_route_refused"):
                    grant.require_prepared(grant.reference, case.key.binding)
                case.observe.side_effect = None
                case.observe.return_value = True
                self.assert_turn_refused(case.open)
                case.observe.assert_called_once()

    def test_wrong_expected_key_refuses_before_clock_or_observation(self):
        seed = self.make_turn()
        key = seed.key
        binding = key.binding
        registration = binding.registration
        candidates = (
            None, object.__new__(active_turn._TurnKey), replace(key, owner="different-owner"),
            replace(key, holder="different-holder"), replace(key, attempt="different-attempt"),
            replace(key, grant_commitment=seed.digest(b"another grant")),
            replace(key, endpoint_commitment=seed.digest(b"another endpoint")),
            *[replace(key, binding=replace(binding, **change)) for change in (
                {"registration": replace(registration, registration_id="other-registration")},
                {"registration": replace(registration, generation="other-generation")},
                {"registration": replace(registration, selection_epoch="other-selection")},
                {"worker_incarnation": "other-worker"}, {"turn": "other-turn"}, {"model": "other-model"},
                {"route_policy": "other-policy"}, {"config_digest": seed.digest(b"other config")},
                {"placement_digest": seed.digest(b"other placement")}, {"exposure_digest": seed.digest(b"other exposure")},
            )],
        )
        for wrong in candidates:
            with self.subTest(wrong_type=type(wrong).__name__):
                case = self.make_turn()
                view = case.open()
                case.clock.reset_mock()
                case.observe.reset_mock()
                self.assert_turn_refused(view.check, wrong)
                self.assert_turn_closed(case, view)
                case.clock.assert_not_called()
                case.observe.assert_not_called()

    def test_independent_readback_rejects_crossed_acceptance_and_digest_domain(self):
        seed = self.make_turn()
        accepted = seed.accepted
        candidates = (
            None, object.__new__(active_turn._AcceptedSpend), replace(accepted, first_write_receipt=None),
            replace(accepted, accepted_at=replace(accepted.accepted_at, nanoseconds=11)),
            replace(accepted, key=replace(seed.key, attempt="another-attempt")),
            replace(accepted, key=replace(seed.key, holder="another-holder")),
            replace(accepted, durable_spend_receipt=seed.digest(b"different reservation")),
            replace(accepted, first_write_receipt=seed.digest(b"not the confirmed first write")),
            replace(accepted, provider_application_sha256=self.request_digest),
            replace(accepted, provider_application_sha256=seed.digest(b"native helper frame")),
        )
        for crossed in candidates:
            with self.subTest(crossed_type=type(crossed).__name__):
                case = self.make_turn()
                case.observe.side_effect = lambda key, ordinal: case.observation(ordinal, accepted=crossed)
                self.assert_turn_refused(case.open)
                case.observe.assert_called_once()

    def test_clock_window_uses_boot_resume_and_exact_before_and_after_samples(self):
        seed = self.make_turn()
        good = seed.moment
        cutoff = seed.cutoff
        view = seed.open(cutoff=replace(cutoff, nanoseconds=good.nanoseconds + 1))
        self.assertIsNone(view.check(seed.key))
        view.close()
        for name, before, observed, after, expected_reads in (
            ("before accepted", replace(good, nanoseconds=9), good, good, 0),
            ("before wrong boot", replace(good, boot_id="substituted"), good, good, 0),
            ("before unknown", None, good, good, 0),
            ("at cutoff", cutoff, good, good, 0),
            ("after at cutoff", good, good, cutoff, 1),
            ("after resumed", good, good, replace(good, resume_epoch="new-resume"), 1),
            ("after wrong clock", good, good, replace(good, domain="CLOCK_MONOTONIC"), 1),
            ("observation predates sample", good, replace(good, nanoseconds=19), good, 1),
            ("observation follows sample", good, replace(good, nanoseconds=21), good, 1),
            ("wrong observation boot", good, replace(good, boot_id="substituted"), good, 1),
            ("wrong observation resume", good, replace(good, resume_epoch="new-resume"), good, 1),
            ("after rewinds", good, good, replace(good, nanoseconds=19), 1),
        ):
            with self.subTest(name=name):
                case = self.make_turn()
                case.clock.side_effect = (before, after)
                case.observe.side_effect = lambda key, ordinal: case.observation(ordinal, at=observed)
                self.assert_turn_refused(case.open)
                self.assertEqual(case.observe.call_count, expected_reads)

        case = self.make_turn()
        case.clock.side_effect = (case.acceptance, replace(good, nanoseconds=21), good)
        view = case.open()
        self.assert_turn_refused(view.check, case.key)
        case.observe.assert_called_once()
        self.assert_turn_closed(case, view)
        self.assert_turn_refused(case.open, cutoff=case.acceptance)
        self.assert_turn_refused(case.open, cutoff=replace(case.cutoff, resume_epoch="other-resume"))
        case.observe.assert_called_once()

    def test_ordinal_must_be_fresh_exact_and_bounded(self):
        case = self.make_turn()
        case.observe.side_effect = lambda key, ordinal: case.observation(ordinal, ordinal=True)
        self.assert_turn_refused(case.open)
        case.observe.assert_called_once_with(case.key, 1)
        for ordinal in (0, 1, 3):
            with self.subTest(ordinal=ordinal):
                case = self.make_turn()
                view = case.open()
                case.observe.side_effect = lambda key, requested: case.observation(requested, ordinal=ordinal)
                self.assert_turn_refused(view.check, case.key)
                self.assertEqual(case.observe.call_args.args, (case.key, 2))
                self.assert_turn_closed(case, view)

        case = self.make_turn()
        view = case.open()
        self.assertEqual(active_turn._MAX_ORDINAL, (1 << 31) - 1)
        view._ordinal = active_turn._MAX_ORDINAL - 1
        self.assertIsNone(view.check(case.key))
        self.assertEqual(case.observe.call_args.args, (case.key, active_turn._MAX_ORDINAL))
        self.assert_turn_refused(view.check, case.key)
        self.assertEqual(case.observe.call_count, 2)
        self.assertEqual(case.clock.call_count, 4)
        self.assert_turn_closed(case, view)

    def test_stop_before_during_or_after_observation_closes_without_retry(self):
        case = self.make_turn()
        case.stop.set()
        self.assert_turn_refused(case.open)
        case.clock.assert_not_called()
        case.observe.assert_not_called()

        for stage, expected_clocks, expected_reads in (("before", 1, 0), ("observe", 1, 1), ("after", 2, 1)):
            with self.subTest(stage=stage):
                case = self.make_turn()
                view = case.open()
                case.clock.reset_mock()
                case.observe.reset_mock()

                def clock():
                    if stage == "before" or stage == "after" and case.clock.call_count == 2:
                        case.stop.set()
                    return case.moment

                def observe(key, ordinal):
                    if stage == "observe":
                        case.stop.set()
                    return case.observation(ordinal)

                case.clock.side_effect = clock
                case.observe.side_effect = observe
                self.assert_turn_refused(view.check, case.key)
                self.assertEqual(case.clock.call_count, expected_clocks)
                self.assertEqual(case.observe.call_count, expected_reads)
                case.stop.clear()
                self.assert_turn_closed(case, view)

    def test_terminal_confirmation_is_exact_one_time_readback_and_clears_references(self):
        case = self.make_turn()
        observed_state = active_turn._ObservedState
        view = case.open_once_under_owner_fence(case.accepted)
        case.observe.side_effect = lambda key, ordinal: case.observation(
            ordinal, state=observed_state.TERMINAL, terminal=case.terminal,
        )
        self.assertIsNone(view.confirm_terminal(replace(case.key), replace(case.terminal)))
        self.assertEqual(case.observe.call_args.args, (case.key, 2))
        for held in (view._accepted, view._cutoff, view._stop, view._clock, view._observe):
            self.assertIsNone(held)
        for private in (case.key, case.accepted, case.terminal, case.observation(1), view):
            for value in (case.key.owner, case.key.holder, case.key.attempt, case.terminal.terminal_id,
                          case.accepted.durable_spend_receipt, case.accepted.provider_application_sha256):
                self.assertNotIn(value, repr(private))
        self.assert_turn_closed(case, view)
        with self.assertRaisesRegex(ProviderIntegrityError, "synthetic_owner_refused"):
            case.open_once_under_owner_fence(case.accepted)

    def test_live_check_refuses_terminal_or_malformed_observation(self):
        seed = self.make_turn()
        observed_state = active_turn._ObservedState
        for fields in (
            {"state": True}, {"state": observed_state.TERMINAL, "terminal": seed.terminal},
            {"state": observed_state.TERMINAL}, {"terminal": seed.terminal},
        ):
            with self.subTest(fields=tuple(fields)):
                case = self.make_turn()
                view = case.open()
                case.observe.side_effect = lambda key, ordinal: case.observation(ordinal, **fields)
                self.assert_turn_refused(view.check, case.key)
                self.assert_turn_closed(case, view)
        for malformed in (None, object.__new__(active_turn._TurnObservation)):
            case = self.make_turn()
            case.observe.side_effect = None
            case.observe.return_value = malformed
            self.assert_turn_refused(case.open)
            case.observe.assert_called_once()

    def test_terminal_check_refuses_wrong_expected_or_observed_evidence(self):
        seed = self.make_turn()
        terminal = seed.terminal
        observed_state = active_turn._ObservedState
        for wrong in (None, replace(terminal, terminal_id=""), object.__new__(active_turn._Terminal)):
            case = self.make_turn()
            view = case.open()
            self.assert_turn_refused(view.confirm_terminal, case.key, wrong)
            case.observe.assert_called_once()
            self.assert_turn_closed(case, view)
        for fields in (
            {"state": observed_state.ACTIVE, "terminal": terminal},
            {"terminal": None},
            {"terminal": replace(terminal, observation_sha256="bad")},
            {"terminal": replace(terminal, terminal_id="wrong-terminal")},
            {"terminal": replace(terminal, observation_sha256=seed.digest(b"alternate proof"))},
            {"accepted": replace(seed.accepted, key=replace(seed.key, attempt="other-attempt"))},
            {"ordinal": 1},
        ):
            with self.subTest(fields=tuple(fields)):
                case = self.make_turn()
                view = case.open()
                details = dict(state=observed_state.TERMINAL, terminal=case.terminal)
                details.update(fields)
                case.observe.side_effect = lambda key, ordinal: case.observation(ordinal, **details)
                self.assert_turn_refused(view.confirm_terminal, case.key, case.terminal)
                self.assert_turn_closed(case, view)

    def test_cross_thread_operations_leave_owner_view_and_ordinal_unchanged(self):
        case = self.make_turn()
        view = case.open()
        with ThreadPoolExecutor(max_workers=1) as executor:
            for operation, args in (
                (view.check, (case.key,)), (view.confirm_terminal, (case.key, case.terminal)), (view.close, ()),
            ):
                executor.submit(self.assert_turn_refused, operation, *args).result(timeout=5)
        case.observe.assert_called_once_with(case.key, 1)
        self.assertEqual(case.clock.call_count, 2)
        self.assertIsNone(view.check(case.key))
        self.assertEqual(case.observe.call_args.args, (case.key, 2))
        self.assertIsNone(view.close())
        self.assert_turn_closed(case, view)

    def test_copied_thread_identity_does_not_authorize_a_different_process(self):
        case = self.make_turn()
        view = case.open()
        with patch.object(active_turn, "getpid", return_value=os.getpid() + 1):
            self.assert_turn_refused(view.check, case.key)
            self.assert_turn_refused(view.confirm_terminal, case.key, case.terminal)
            self.assert_turn_refused(view.close)
        case.observe.assert_called_once_with(case.key, 1)
        self.assertEqual(case.clock.call_count, 2)
        self.assertIsNone(view.check(case.key))
        self.assertEqual(case.observe.call_args.args, (case.key, 2))
        self.assertIsNone(view.close())

    def test_process_drift_inside_callbacks_refuses_before_next_read(self):
        pid = os.getpid()
        for stage, expected_reads in (("clock", 0), ("observe", 1)):
            with self.subTest(stage=stage):
                case = self.make_turn()
                view = case.open()
                case.clock.reset_mock()
                case.observe.reset_mock()
                with patch.object(active_turn, "getpid", return_value=pid) as identity:
                    def clock():
                        if stage == "clock":
                            identity.return_value = pid + 1
                        return case.moment

                    def observe(key, ordinal):
                        identity.return_value = pid + 1
                        return case.observation(ordinal)

                    case.clock.side_effect = clock
                    case.observe.side_effect = observe
                    self.assert_turn_refused(view.check, case.key)
                case.clock.assert_called_once()
                self.assertEqual(case.observe.call_count, expected_reads)
                self.assert_turn_closed(case, view)

    def test_swallowed_nested_operations_poison_before_return_and_hide_context(self):
        for stage, operation in (("before", "check"), ("observe", "confirm_terminal"),
                                 ("observe", "close"), ("after", "close")):
            with self.subTest(stage=stage, operation=operation):
                case = self.make_turn()
                view = case.open()
                case.clock.reset_mock()
                case.observe.reset_mock()
                args = {
                    "check": (case.key,), "confirm_terminal": (case.key, case.terminal), "close": (),
                }[operation]

                def handle_nested_refusal():
                    try:
                        raise OSError("private observer path")
                    except OSError:
                        self.assert_turn_refused(getattr(view, operation), *args)

                def clock():
                    if stage == "before" or stage == "after" and case.clock.call_count == 2:
                        handle_nested_refusal()
                    return case.moment

                def observe(key, ordinal):
                    if stage == "observe":
                        handle_nested_refusal()
                    return case.observation(ordinal)

                case.clock.side_effect = clock
                case.observe.side_effect = observe
                self.assert_turn_refused(view.check, case.key)
                self.assertEqual(case.observe.call_count, int(stage != "before"))
                self.assertEqual(case.clock.call_count, 2 if stage == "after" else 1)
                self.assert_turn_closed(case, view)

    def test_callback_failures_and_primary_interrupts_permanently_close_the_view(self):
        for stage, error in (
            ("observe", OSError("private observer origin")),
            ("first clock", KeyboardInterrupt("synthetic interrupt")),
            ("observe", SystemExit("synthetic exit")),
            ("last clock", KeyboardInterrupt("synthetic after-read interrupt")),
        ):
            with self.subTest(stage=stage, error=type(error).__name__):
                case = self.make_turn()
                view = case.open()

                def fail(*args):
                    try:
                        raise ValueError("private callback context")
                    except ValueError:
                        raise error

                if stage == "observe":
                    case.observe.side_effect = fail
                elif stage == "first clock":
                    case.clock.side_effect = fail
                else:
                    case.clock.reset_mock()
                    case.clock.side_effect = lambda: case.moment if case.clock.call_count == 1 else fail()
                if isinstance(error, Exception):
                    self.assert_turn_refused(view.check, case.key)
                else:
                    with self.assertRaises(type(error)) as interrupted:
                        view.check(case.key)
                    self.assertIs(interrupted.exception, error)
                    self.assertTrue(interrupted.exception.__suppress_context__)
                self.assert_turn_closed(case, view)

    def test_open_validation_preserves_primary_interrupt_before_any_callbacks(self):
        case = self.make_turn()
        primary = KeyboardInterrupt("synthetic validation interrupt")

        def interrupt(_accepted):
            try:
                raise ValueError("private validation context")
            except ValueError:
                raise primary

        with patch.object(active_turn, "_validate_accepted", side_effect=interrupt):
            with self.assertRaises(KeyboardInterrupt) as interrupted:
                case.open()
        self.assertIs(interrupted.exception, primary)
        self.assertTrue(interrupted.exception.__suppress_context__)
        case.clock.assert_not_called()
        case.observe.assert_not_called()


class _OrdinarySelectionFixture:
    def make_case(self, kind="google", mode=DiscoveryUiMode.FULL, *, suggest=True):
        targets = (DiscoveryTarget("google", "home", "shared"), DiscoveryTarget("claude", "work", "shared"))
        target = next(row for row in targets if row.kind == kind)
        suggestion = next(row for row in targets if row != target) if suggest else None
        catalog = DiscoveryCatalog(
            tuple(DiscoveryRow(row, scoped_provider_id(row.kind, row.label), f"shared - {row.label}",
                               DiscoveryBilling.NO_CHARGE, DiscoveryBilling.NO_CHARGE) for row in targets),
            (DiscoveryExclusion("openai", "personal", DiscoveryExclusionReason.UNQUALIFIED),),
            suggestion,
            DiscoverySuggestionStatus.SELECTED if suggest else DiscoverySuggestionStatus.ABSENT,
        )
        raw = _encode_config(catalog)
        collected = StockDiscoveryConfig(raw, catalog)
        context = OrdinarySelectionContext("request-a", sha256(raw).hexdigest(), DiscoveryPlacement(mode, "foreground"),
                                           "d" * 64)
        held = HeldOrdinaryDiscovery(context, collected, catalog)
        selection = OrdinarySelection(context, "pick-a", target)
        binding = PreparedRouteBinding(
            registration=ActiveBinding(target.kind, "lineage", "generation", target.label, "epoch"),
            auth_mode="subscription", model="shared", route_policy="synthetic", worker_incarnation="worker-a",
            turn="turn-a", config_digest="a" * 64, placement_digest="b" * 64, exposure_digest=None,
        )
        plan = ResolvedLaunchPlan(
            (ready("google", "home", ("shared", "extra")), ready("claude", "work", ("shared", "other"))),
            (), {}, binding.scoped_id, "shared", mode.value, "cli",
        )
        approval = PreparedSelectionApproval(context.request_id, selection.event_id, target, "b" * 64, plan, binding)
        return collected, held, selection, approval

class OrdinarySelectedRouteTests(_OrdinarySelectionFixture, unittest.TestCase):
    refusal = "ordinary_selected_route_refused"

    def assert_refused(self, collected, held, selection, approval):
        with patch.object(ordinary_selected_route, "project_prepared_route") as projector:
            with self.assertRaisesRegex(ProviderIntegrityError, f"^{self.refusal}$"):
                project_ordinary_selected_route(collected, held=held, selection=selection, approval=approval)
            projector.assert_not_called()

    def test_projects_exact_gemini_or_claude_selection_in_full_and_mini(self):
        for kind in ("google", "claude"):
            for mode in DiscoveryUiMode:
                with self.subTest(kind=kind, mode=mode):
                    collected, held, selection, approval = self.make_case(kind, mode)
                    self.assertNotEqual(selection.target, collected.catalog.suggestion)
                    with patch.object(ordinary_selected_route, "project_prepared_route",
                                      wraps=project_prepared_route) as projector, \
                            patch.object(PreparedRouteGrant, "project_launch") as grant:
                        projection = project_ordinary_selected_route(
                            collected, held=held, selection=selection, approval=approval,
                        )
                    grant.assert_not_called()
                    projector.assert_called_once()
                    self.assertIs(projector.call_args.args[0], approval.plan)
                    self.assertIs(projector.call_args.args[1], approval.binding)
                    row, = projection.worker_plan.admitted
                    self.assertEqual(row.spec.scoped_id, approval.binding.scoped_id)
                    self.assertEqual(row.models, (selection.target.model,))
                    self.assertEqual(projection.worker_plan.ui_mode, mode.value)

    def test_projection_reuses_prepared_exposure_validation(self):
        collected, held, selection, approval = self.make_case()
        hold = ExposureHoldSummary("test-hold", 1, 0, "c" * 64)
        picked, sibling = approval.plan.admitted
        plan = replace(approval.plan, admitted=(replace(picked, exposure_hold=hold), sibling),
                       acknowledged_digests={hold.scope_id: hold.digest})
        binding = replace(approval.binding, exposure_digest=hold.digest)
        projection = project_ordinary_selected_route(
            collected, held=held, selection=selection, approval=replace(approval, plan=plan, binding=binding),
        )
        self.assertEqual(projection.worker_plan.acknowledged_digests, {hold.scope_id: hold.digest})
        invalid = replace(approval, plan=replace(plan, acknowledged_digests={hold.scope_id: "e" * 64}), binding=binding)
        with self.assertRaisesRegex(ProviderIntegrityError, f"^{self.refusal}$"):
            project_ordinary_selected_route(collected, held=held, selection=selection, approval=invalid)

    def test_refuses_substitution_even_when_display_bytes_are_identical(self):
        collected, held, selection, approval = self.make_case(suggest=False)
        catalog = held.catalog
        first, second = catalog.rows
        exclusion, = catalog.exclusions
        changed = (
            replace(catalog, rows=(replace(first, credit=DiscoveryBilling.KNOWN_CHARGE), second)),
            replace(catalog, exclusions=(replace(exclusion, reason=DiscoveryExclusionReason.HELD),)),
            replace(catalog, suggestion_status=DiscoverySuggestionStatus.UNAVAILABLE),
        )
        self.assert_refused(replace(collected), held, selection, approval)
        for other in changed:
            with self.subTest(catalog=other):
                self.assertEqual(_encode_config(other), collected.config_bytes)
                substituted = replace(collected, catalog=other)
                self.assert_refused(substituted, replace(held, collected=substituted), selection, approval)

    def test_refuses_altered_or_invalid_display_evidence(self):
        collected, held, selection, approval = self.make_case()
        raw = collected.config_bytes
        for changed in (bytearray(raw), b"x" * (_MAX_BYTES + 1)):
            with self.subTest(kind=type(changed), size=len(changed)):
                altered = replace(collected, config_bytes=changed)
                with patch.object(ordinary_selected_route, "sha256") as digest:
                    self.assert_refused(altered, replace(held, collected=altered), selection, approval)
                digest.assert_not_called()
        altered = replace(collected, config_bytes=raw + b" ")
        self.assert_refused(altered, replace(held, collected=altered), selection, approval)
        context = replace(held.context, display_digest=sha256(altered.config_bytes).hexdigest())
        self.assert_refused(altered, replace(held, collected=altered, context=context),
                            replace(selection, context=context), approval)
        for catalog in (replace(held.catalog, rows=held.catalog.rows + (held.catalog.rows[0],)),
                        replace(held.catalog, exclusions=(DiscoveryExclusion(
                            "google", "home", DiscoveryExclusionReason.UNQUALIFIED),))):
            with self.subTest(catalog=catalog):
                altered = replace(collected, catalog=catalog)
                self.assert_refused(altered, replace(held, collected=altered, catalog=catalog), selection, approval)

    def test_refuses_crossed_requests_events_placements_and_rows(self):
        collected, held, selection, approval = self.make_case()
        for changed in (replace(selection.context, request_id="request-b"),
                        replace(selection.context, display_digest="f" * 64),
                        replace(selection.context, placement_digest="b" * 64),
                        replace(selection.context, placement=DiscoveryPlacement(DiscoveryUiMode.MINI, "foreground"))):
            self.assert_refused(collected, held, replace(selection, context=changed), approval)
        for changed in (replace(approval, request_id="request-b"), replace(approval, event_id="pick-b"),
                        replace(approval, target=DiscoveryTarget("claude", "work", "shared")),
                        replace(approval, prepared_placement_digest=held.context.placement_digest)):
            self.assert_refused(collected, held, selection, changed)
        unqualified = DiscoveryTarget("openai", "personal", "shared")
        binding = replace(approval.binding, registration=replace(
            approval.binding.registration, provider=unqualified.kind, label=unqualified.label,
        ))
        plan = replace(approval.plan, initial_provider_id=binding.scoped_id,
                       admitted=approval.plan.admitted + (ready("openai", "personal", ("shared",)),))
        self.assert_refused(collected, held, replace(selection, target=unqualified),
                            replace(approval, target=unqualified, binding=binding, plan=plan))

    def test_refuses_malformed_context_selection_and_binding(self):
        collected, held, selection, approval = self.make_case()
        for wrong_context in (None, replace(held.context, request_id="!"),
                              replace(held.context, display_digest="invalid"),
                              replace(held.context, placement_digest="invalid"),
                              replace(held.context, placement=DiscoveryPlacement("full", "foreground"))):
            self.assert_refused(collected, replace(held, context=wrong_context), selection, approval)
        for wrong_selection in (None, replace(selection, event_id="!"),
                                replace(selection, target=DiscoveryTarget("google", "home"))):
            self.assert_refused(collected, held, wrong_selection, approval)
        forged = replace(approval.binding)
        object.__setattr__(forged, "config_digest", "private-invalid-config")
        for changed in (None, replace(approval, request_id="!"), replace(approval, event_id="!"),
                        replace(approval, target=None), replace(approval, prepared_placement_digest="invalid"),
                        replace(approval, binding=None), replace(approval, binding=forged),
                        replace(approval, binding=replace(approval.binding, model="other")),
                        replace(approval, binding=object.__new__(PreparedRouteBinding))):
            self.assert_refused(collected, held, selection, changed)
        self.assert_refused(None, held, selection, approval)
        self.assert_refused(collected, None, selection, approval)

    def test_refuses_malformed_prepared_plan_and_wrong_mode_or_model(self):
        collected, held, selection, approval = self.make_case()
        plan = approval.plan
        row = plan.admitted[0]
        malformed = (
            {"admitted": []}, {"excluded": []}, {"acknowledged_digests": []},
            {"excluded": (None,)}, {"acknowledged_digests": {42: "d" * 64}},
            {"acknowledged_digests": {"scope": "invalid"}}, {"initial_provider_id": None},
            {"initial_provider_id": "claude--work"}, {"initial_model": None}, {"initial_model": "other"},
            {"ui_mode": DiscoveryUiMode.FULL}, {"ui_mode": "mini"}, {"ui_source": None},
            {"admitted": (None,)}, {"admitted": (replace(row, spec=None),)},
            {"admitted": (replace(row, spec=replace(row.spec, kind="invalid")),)},
            {"admitted": (replace(row, spec=replace(row.spec, auth_mode=None)),)},
            {"admitted": (replace(row, spec=replace(row.spec, auth_mode="invalid")),)},
            {"admitted": (replace(row, route_policy=None),)}, {"admitted": (replace(row, models=[]),)},
            {"admitted": (replace(row, models=("invalid slug",)),)},
            {"admitted": (replace(row, exposure_hold=object()),)},
            {"admitted": (replace(row, exposure_hold=ExposureHoldSummary(42, 1, 0, "c" * 64)),)},
        )
        self.assert_refused(collected, held, selection, replace(approval, plan=None))
        for change in malformed:
            with self.subTest(change=change):
                self.assert_refused(collected, held, selection, replace(approval, plan=replace(plan, **change)))

    def test_dtos_redact_and_incomplete_wrapper_refuses(self):
        collected, held, selection, approval = self.make_case()
        for value in (held.context, held, selection, approval):
            with self.subTest(dto=type(value)):
                incomplete = object.__new__(type(value))
                expected = f"{type(value).__name__}(<redacted>)"
                self.assertEqual(repr(value), expected)
                self.assertEqual(repr(incomplete), expected)
        self.assert_refused(collected, object.__new__(HeldOrdinaryDiscovery), selection, approval)
        self.assert_refused(collected, held, selection, replace(approval, plan=object.__new__(ResolvedLaunchPlan)))

    def test_encoder_interrupt_propagates_before_projecting(self):
        collected, held, selection, approval = self.make_case()
        with patch.object(ordinary_selected_route, "_encode_config", side_effect=KeyboardInterrupt), \
                patch.object(ordinary_selected_route, "project_prepared_route") as projector:
            with self.assertRaises(KeyboardInterrupt):
                project_ordinary_selected_route(collected, held=held, selection=selection, approval=approval)
        projector.assert_not_called()


class _ComposerCase:
    def __init__(self, collected, held, selection):
        self.collected = collected
        self.held = held
        self.selection = selection
        self.now = composer._BootMoment(10, "test-boot", "resume-a")
        self.pins = composer._Pins("proposal-a", "seat-a", "input-a", "endpoint-a", 1, replace(self.now, nanoseconds=200))
        self.opening = composer._Opening(composer._Observation(selection, self.pins, self.now))
        self.consumed = False
        self.consume_calls = 0
        self.owner = composer._Owner(consume_opening=self.consume_opening, require_current=self.require_current)

    def consume_opening(self, opening, selection, pins):
        self.consume_calls += 1
        if self.consumed or opening is not self.opening or selection is not self.selection or pins is not self.pins:
            raise ValueError("synthetic action was not current")
        self.consumed = True
        return self.now

    def require_current(self, selection, pins):
        if selection is not self.selection or pins is not self.pins:
            raise ValueError("synthetic context was not current")
        return self.now

    def observe(self):
        self.now = replace(self.now, nanoseconds=self.now.nanoseconds + 1)
        return composer._Observation(self.selection, self.pins, self.now)

    def open(self, **changes):
        arguments = dict(held=self.held, selection=self.selection, owner=self.owner, pins=self.pins, opening=self.opening)
        arguments.update(changes)
        return composer._open_composer(self.collected, **arguments)

    def arm(self):
        self.session = self.open()
        self.display = self.session.display(self.owner)
        self.generation = self.display.render_generation
        self.draft = self.display.draft
        self.session.arm(self.owner, composer._DisplayAck(self.observe(), self.generation, self.draft.digest))

    def render(self, event):
        self.draft = self.session.edit(self.owner, event)
        self.generation += 1
        ack = composer._DraftAck(self.observe(), self.generation, self.draft.revision, self.draft.digest)
        self.session.ack_draft(self.owner, ack)

    def replace_prompt(self, prompt):
        self.render(composer._Replace(self.observe(), self.draft.revision, prompt))

    def enter_event(self):
        return composer._Enter(self.observe(), self.generation, self.draft.revision, self.draft.digest)


class OrdinaryFirstWorkerRequestTests(_OrdinarySelectionFixture, unittest.TestCase):
    prompt = "  café sandbox  "
    instructions = "Synthetic stock instruction"

    def make_turn(self, kind="google", mode=DiscoveryUiMode.FULL):
        collected, held, selection, approval = self.make_case(kind, mode)
        case = _ComposerCase(collected, held, selection)
        case.arm()
        case.replace_prompt(self.prompt.encode())
        case.session.enter(case.owner, case.enter_event())
        submission = case.session.take_submission(case.owner)
        target = FirstWorkerTextTarget(RELAY_PORT_MIN, "synthetic-bearer", sha256(self.instructions.encode()).hexdigest(), 512)
        approved = ApprovedFirstWorkerTurn(approval, selection, submission.row, submission.draft.digest, "transfer-a", target)
        raw = self.wire(self.request_body())
        observed = ObservedFirstWorkerRequest(
            approval.request_id, approval.event_id, approval.binding, approved.transfer_id, sha256(raw).hexdigest(),
        )
        return raw, submission, approved, observed

    def request_body(self, text=None):
        return {
            "model": "shared", "input": [{
                "type": "message", "role": "user",
                "content": [{"type": "input_text", "text": self.prompt if text is None else text}],
            }],
            "instructions": self.instructions, "max_output_tokens": 512,
            "include": ["reasoning.encrypted_content"], "prompt_cache_key": "ses_synthetic",
            "store": False, "stream": True,
        }

    @staticmethod
    def wire(body, *, route=b"POST /v1/responses", token=b"synthetic-bearer", port=RELAY_PORT_MIN, header=b""):
        payload = body if type(body) is bytes else json.dumps(body, ensure_ascii=False).encode()
        return b"\r\n".join((
            route + b" HTTP/1.1",
            f"Host: 127.0.0.1:{port}".encode(),
            b"Authorization: Bearer " + token,
            b"Content-Type: application/json",
            f"Content-Length: {len(payload)}".encode() + header,
            b"", payload,
        ))

    def assert_refused(self, raw, submission, approved, observed):
        with self.assertRaisesRegex(ProviderIntegrityError, "^ordinary_first_request_refused$") as caught:
            verify_ordinary_first_request(raw, submission=submission, approved=approved, observed=observed)
        self.assertTrue(caught.exception.__suppress_context__)

    def assert_refused_wire(self, raw, submission, approved, observed):
        self.assert_refused(raw, submission, approved, replace(observed, request_sha256=sha256(raw).hexdigest()))

    def test_projects_exact_first_text_evidence_without_consuming_or_dispatching(self):
        for kind, mode in (("google", DiscoveryUiMode.FULL), ("claude", DiscoveryUiMode.MINI)):
            with self.subTest(kind=kind):
                raw, submission, approved, observed = self.make_turn(kind, mode)
                with patch.object(PreparedRouteGrant, "project_launch") as grant, \
                        patch.object(composer._Composer, "take_submission") as take:
                    def verify():
                        return verify_ordinary_first_request(
                            raw, submission=submission, approved=approved, observed=observed,
                        )

                    result = verify()
                    self.assertEqual(result, verify())
                grant.assert_not_called()
                take.assert_not_called()
                self.assertEqual(result, VerifiedFirstWorkerRequest(
                    observed.request_id, observed.event_id, observed.binding, observed.transfer_id,
                    observed.request_sha256, approved.prompt_sha256,
                ))
                for evidence in (approved, approved.target, observed, result):
                    self.assertEqual(repr(evidence), f"{type(evidence).__name__}(<redacted>)")

    def test_requires_exact_owner_types_and_submission_chronology(self):
        raw, submission, approved, observed = self.make_turn()
        self.assert_refused(raw, None, approved, observed)
        self.assert_refused(raw, submission, None, observed)
        self.assert_refused(raw, submission, approved, None)
        changes = {
            "selection": None,
            "pins": replace(submission.pins, seat="bad pin"),
            "draft": replace(submission.draft, revision=True),
            "render_generation": submission.pins.initial_render_generation,
            "displayed_at": submission.draft_displayed_at,
            "draft_displayed_at": submission.submitted_at,
            "submitted_at": submission.pins.cutoff,
        }
        for field, value in changes.items():
            with self.subTest(field=field):
                self.assert_refused(raw, replace(submission, **{field: value}), approved, observed)
        for moment in (replace(submission.submitted_at, resume_epoch="later"),
                       replace(submission.submitted_at, domain="CLOCK_MONOTONIC")):
            self.assert_refused(raw, replace(submission, submitted_at=moment), approved, observed)

    def test_missing_fields_on_exact_slotted_evidence_have_a_redacted_refusal(self):
        raw, submission, approved, observed = self.make_turn()
        for incomplete in (
            (object.__new__(composer._Submission), approved, observed),
            (submission, object.__new__(ApprovedFirstWorkerTurn), observed),
            (submission, approved, object.__new__(ObservedFirstWorkerRequest)),
            (submission, replace(approved, target=object.__new__(FirstWorkerTextTarget)), observed),
        ):
            with self.subTest(evidence=tuple(type(value).__name__ for value in incomplete)):
                self.assert_refused(raw, *incomplete)

    def test_refuses_changed_prompt_even_with_consistent_wire_receipts(self):
        for kind in ("google", "claude"):
            _, submission, approved, observed = self.make_turn(kind)
            for text in ("", " ", "x\t", "x\u202e"):
                with self.subTest(kind=kind, forged_text=text):
                    raw = self.wire(self.request_body(text))
                    digest = sha256(text.encode()).hexdigest()
                    draft = replace(submission.draft, prompt=text.encode(), digest=digest)
                    self.assert_refused_wire(
                        raw, replace(submission, draft=draft), replace(approved, prompt_sha256=digest), observed,
                    )
            for text in (self.prompt.replace("é", "e\u0301"), self.prompt.strip()):
                with self.subTest(kind=kind, changed_wire=text):
                    self.assert_refused_wire(self.wire(self.request_body(text)), submission, approved, observed)

    def test_refuses_stale_or_crossed_owner_evidence_even_over_same_bytes(self):
        raw, submission, approved, observed = self.make_turn()
        for field, value in (
            ("request_id", "older-request"), ("event_id", "stale-event"), ("transfer_id", "crossed-transfer"),
            ("binding", None), ("request_sha256", "x" * 64),
        ):
            with self.subTest(field=field):
                self.assert_refused(raw, submission, approved, replace(observed, **{field: value}))
        for field, value in (
            ("worker_incarnation", "new-worker"), ("turn", "old-turn"), ("config_digest", "c" * 64),
            ("placement_digest", "c" * 64), ("exposure_digest", "c" * 64),
            ("registration", replace(observed.binding.registration, generation="new-generation")),
        ):
            with self.subTest(binding=field):
                self.assert_refused(raw, submission, approved, replace(observed, binding=replace(observed.binding, **{field: value})))
        stale = replace(approved.selection, context=replace(approved.selection.context, request_id="another-request"))
        self.assert_refused(raw, submission, replace(approved, selection=stale), observed)
        self.assert_refused(raw, submission, replace(approved, row=replace(approved.row, credit=DiscoveryBilling.KNOWN_CHARGE)), observed)
        self.assert_refused(raw, submission, replace(approved, prompt_sha256="c" * 64), observed)
        equivalent = self.wire(json.dumps(self.request_body(), ensure_ascii=True).encode())
        self.assert_refused(equivalent, submission, approved, observed)
        result = verify_ordinary_first_request(
            equivalent, submission=submission, approved=approved,
            observed=replace(observed, request_sha256=sha256(equivalent).hexdigest()),
        )
        self.assertEqual(result.request_sha256, sha256(equivalent).hexdigest())

    def test_refuses_unavailable_wrong_mode_and_unapproved_bindings(self):
        raw, submission, approved, observed = self.make_turn()
        approval = approved.approval
        for plan in (replace(approval.plan, admitted=()), replace(approval.plan, ui_mode="mini")):
            self.assert_refused(raw, submission, replace(approved, approval=replace(approval, plan=plan)), observed)
        for binding in (replace(approval.binding, exposure_digest="c" * 64),
                        replace(approval.binding, auth_mode="api_key"),
                        replace(approval.binding, placement_digest=approved.selection.context.placement_digest)):
            with self.subTest(binding=binding):
                replacement = replace(approval, binding=binding, prepared_placement_digest=binding.placement_digest)
                self.assert_refused(raw, submission, replace(approved, approval=replacement), replace(observed, binding=binding))
        openai = DiscoveryTarget("openai", "personal", "shared")
        row = DiscoveryRow(openai, scoped_provider_id(openai.kind, openai.label), "shared - personal",
                           DiscoveryBilling.NO_CHARGE, DiscoveryBilling.NO_CHARGE)
        self.assert_refused(raw, replace(submission, row=row), replace(approved, row=row), observed)
        selection = replace(approved.selection, target=openai)
        binding = replace(approval.binding, registration=replace(approval.binding.registration, provider="openai", label="personal"))
        replacement = replace(approval, target=openai, binding=binding)
        self.assert_refused(
            raw, replace(submission, row=row, selection=selection),
            replace(approved, row=row, selection=selection, approval=replacement), replace(observed, binding=binding),
        )

    def test_refuses_non_text_payloads_on_both_providers(self):
        extra_fields = (
            {"tools": []},
            {"tools": [{"type": "function", "name": "synthetic", "parameters": {"type": "object"}}]},
            {"tool_choice": "none"}, {"previous_response_id": "response_1"},
            {"continuation": "second"}, {"reasoning": {"effort": "medium"}}, {"model": "other"},
            {"instructions": "changed"}, {"max_output_tokens": 511},
        )
        for kind in ("google", "claude"):
            _, submission, approved, observed = self.make_turn(kind)
            for extra in extra_fields:
                with self.subTest(kind=kind, extra=extra):
                    self.assert_refused_wire(self.wire(self.request_body() | extra), submission, approved, observed)
            body = self.request_body()
            body["input"].append({"type": "message", "role": "user", "content": []})
            self.assert_refused_wire(self.wire(body), submission, approved, observed)

    def test_refuses_bad_framing_and_unpinned_target(self):
        body = self.request_body()
        raw, submission, approved, observed = self.make_turn()
        for port in (RELAY_PORT_MIN - 1, RELAY_PORT_MAX + 1, True):
            target = replace(approved.target, port=port)
            self.assert_refused(raw, submission, replace(approved, target=target), observed)
        for wire in (
            b"missing separator", self.wire(b"\xff"), self.wire(body, token=b"wrong"),
            self.wire(body, port=RELAY_PORT_MIN + 1), self.wire(body, route=b"POST /v1/other"),
            self.wire(b"", route=b"GET /v1/models"), raw + b"\r\nextra",
            self.wire(body, header=b"\r\nUser-Agent: " + b"x" * MAX_INTERACTIVE_HEADER),
            self.wire(b" " * (MAX_HTTP_BODY + 1)),
            b" " * (MAX_INTERACTIVE_HEADER + MAX_HTTP_BODY + 5),
        ):
            self.assert_refused_wire(wire, submission, approved, observed)
        _, submission, approved, observed = self.make_turn("claude")
        self.assert_refused_wire(b" " * (_WIRE_BYTES + 1), submission, approved, observed)


class OrdinaryComposerTests(_OrdinarySelectionFixture, unittest.TestCase):
    def make_composer(self, kind="google", mode=DiscoveryUiMode.FULL):
        collected, held, selection, _ = self.make_case(kind, mode)
        return _ComposerCase(collected, held, selection)

    def assert_closed(self, case):
        with self.assertRaisesRegex(composer._ComposerRefused, "^ordinary_composer_refused$"):
            case.session.take_submission(case.owner)
        self.assertIsNone(case.session._draft)
        self.assertIsNone(case.session._submission)

    def test_exact_scoped_selection_and_prompt_render_round_trip(self):
        for kind in ("google", "claude"):
            for mode in DiscoveryUiMode:
                with self.subTest(kind=kind, mode=mode):
                    case = self.make_composer(kind, mode)
                    with patch.object(PreparedRouteGrant, "project_launch") as dispatch, \
                            patch.object(ordinary_selected_route, "project_prepared_route") as project:
                        case.arm()
                        self.assertIs(case.display.selection, case.selection)
                        held_row = next(row for row in case.held.catalog.rows if row.target == case.selection.target)
                        self.assertIs(case.display.row, held_row)
                        self.assertEqual(case.display.draft.prompt, b"")
                        case.replace_prompt("  café ".encode())
                        case.render(composer._Paste(case.observe(), case.draft.revision, 3, "界".encode()))
                        event = case.enter_event()
                        self.assertIsNone(case.session.enter(case.owner, event))
                        receipt = case.session.take_submission(case.owner)
                        dispatch.assert_not_called()
                        project.assert_not_called()
                    expected = "  c界afé ".encode()
                    self.assertEqual(receipt.draft.prompt, expected)
                    self.assertEqual(receipt.draft.digest, sha256(expected).hexdigest())
                    self.assertIs(receipt.pins, case.pins)
                    self.assertIs(receipt.selection, case.selection)
                    self.assertIs(receipt.row, held_row)
                    self.assertEqual(receipt.draft.revision, 2)
                    self.assertEqual(receipt.render_generation, 3)
                    self.assertLess(receipt.displayed_at.nanoseconds, receipt.draft_displayed_at.nanoseconds)
                    self.assertLess(receipt.draft_displayed_at.nanoseconds, receipt.submitted_at.nanoseconds)
                    self.assertIs(receipt.submitted_at, event.observation.moment)
                    for value in (receipt, receipt.draft, event):
                        self.assertNotIn("café", repr(value))
                    self.assertNotIn(case.pins.endpoint, repr(receipt))
                    self.assert_closed(case)

    def test_opening_refuses_worker_proposal_and_wrong_or_replayed_evidence(self):
        case = self.make_composer()
        mismatched = replace(case.opening, observation=replace(case.opening.observation,
                             pins=replace(case.pins, proposal_epoch="proposal-b")))
        for changes in (
            {"opening": case.selection}, {"opening": object.__new__(composer._Opening)},
            {"opening": mismatched}, {"pins": replace(case.pins, seat="")},
            {"pins": replace(case.pins, initial_render_generation=True)},
            {"pins": object()}, {"owner": object()},
            {"opening": replace(case.opening, observation=object())},
            {"opening": replace(case.opening, observation=replace(case.opening.observation,
                                selection=replace(case.selection, event_id="pick-b")))},
        ):
            with self.subTest(fields=tuple(changes)):
                with self.assertRaisesRegex(composer._ComposerRefused, "^ordinary_composer_refused$"):
                    case.open(**changes)
        self.assertEqual(case.consume_calls, 0)
        unqualified = replace(case.opening)
        with self.assertRaisesRegex(composer._ComposerRefused, "^ordinary_composer_refused$"):
            case.open(opening=unqualified)
        self.assertEqual(case.consume_calls, 1)
        other_case = self.make_composer()
        other_case.open()
        with self.assertRaisesRegex(composer._ComposerRefused, "^ordinary_composer_refused$"):
            other_case.open()
        self.assertEqual(other_case.consume_calls, 1)

    def test_opening_closes_on_uncertain_consume_or_inconsistent_clock(self):
        for result in (None, composer._BootMoment(9, "test-boot", "resume-a")):
            with self.subTest(result=result):
                case = self.make_composer()
                with patch.object(case.owner, "_consume_opening", return_value=result) as consume:
                    with self.assertRaisesRegex(composer._ComposerRefused, "^ordinary_composer_refused$"):
                        case.open()
                    consume.return_value = case.now
                    with self.assertRaisesRegex(composer._ComposerRefused, "^ordinary_composer_refused$"):
                        case.open()
                    consume.assert_called_once()
        with self.assertRaisesRegex(composer._ComposerRefused, "^ordinary_composer_refused$"):
            composer._Owner(consume_opening=None, require_current=lambda *args: case.now)

    def test_reentry_during_open_cannot_be_swallowed_by_owner(self):
        case = self.make_composer()

        def reenter(*args):
            try:
                case.open(owner=owner)
            except composer._ComposerRefused:
                return case.now
            self.fail("reentrant opening succeeded")

        owner = composer._Owner(consume_opening=reenter, require_current=case.require_current)
        with self.assertRaisesRegex(composer._ComposerRefused, "^ordinary_composer_refused$"):
            case.open(owner=owner)

    def test_refuses_catalog_duplicate_or_malformed_row_before_owner_consumption(self):
        for variant in ("duplicate", "wrong-billing-type", "wrong-provider-id"):
            with self.subTest(variant=variant):
                case = self.make_composer()
                first, second = case.held.catalog.rows
                changed = (
                    (first, first) if variant == "duplicate"
                    else (replace(first, credit="no_charge"), second) if variant == "wrong-billing-type"
                    else (replace(first, scoped_provider_id=second.scoped_provider_id), second)
                )
                malformed = replace(case.held.catalog, rows=changed)
                case.collected = replace(case.collected, catalog=malformed)
                case.held = replace(case.held, collected=case.collected, catalog=malformed)
                with self.assertRaisesRegex(composer._ComposerRefused, "^ordinary_composer_refused$"):
                    case.open()
                self.assertEqual(case.consume_calls, 0)

    def test_rejects_prearmed_events_and_invalid_initial_display(self):
        for violation in ("enter", "arm-before-display", "bad-generation", "bad-digest", "old-render", "duplicate-display"):
            with self.subTest(violation=violation):
                case = self.make_composer()
                case.session = case.open()
                if violation != "arm-before-display":
                    case.display = case.session.display(case.owner)
                ack = composer._DisplayAck(case.observe(), 1, sha256(b"").hexdigest())
                with self.assertRaisesRegex(composer._ComposerRefused, "^ordinary_composer_refused$"):
                    if violation == "enter":
                        case.session.enter(case.owner, composer._Enter(case.observe(), 1, 0, ack.digest))
                    elif violation == "duplicate-display":
                        case.session.display(case.owner)
                    else:
                        if violation == "bad-generation":
                            ack = replace(ack, render_generation=2)
                        elif violation == "bad-digest":
                            ack = replace(ack, digest="0" * 64)
                        elif violation == "old-render":
                            ack = replace(ack, observation=replace(ack.observation, moment=case.opening.observation.moment))
                        case.session.arm(case.owner, ack)
                self.assert_closed(case)

    def test_requires_current_visible_draft_before_enter(self):
        for violation in ("pending-enter", "old-ack", "digest", "revision", "generation", "enter-generation", "bad-event"):
            with self.subTest(violation=violation):
                case = self.make_composer()
                case.arm()
                draft = case.session.edit(case.owner, composer._Replace(case.observe(), 0, b"selected prompt"))
                rendered = composer._DraftAck(case.observe(), 2, draft.revision, draft.digest)
                with self.assertRaisesRegex(composer._ComposerRefused, "^ordinary_composer_refused$"):
                    if violation == "pending-enter":
                        case.session.enter(case.owner, case.enter_event())
                    elif violation == "enter-generation":
                        case.session.ack_draft(case.owner, rendered)
                        case.session.enter(case.owner, composer._Enter(case.observe(), 1, draft.revision, draft.digest))
                    elif violation == "bad-event":
                        case.session.ack_draft(case.owner, rendered)
                        case.session.edit(case.owner, object())
                    else:
                        if violation == "old-ack":
                            at_edit = replace(case.now, nanoseconds=case.now.nanoseconds - 1)
                            rendered = replace(rendered, observation=replace(rendered.observation, moment=at_edit))
                        elif violation == "generation":
                            rendered = replace(rendered, render_generation=1)
                        elif violation == "revision":
                            rendered = replace(rendered, revision=True)
                        else:
                            rendered = replace(rendered, digest="0" * 64)
                        case.session.ack_draft(case.owner, rendered)
                self.assert_closed(case)

    def test_render_ack_must_follow_presentation_of_bytes_to_renderer(self):
        for initial in (True, False):
            with self.subTest(initial=initial):
                case = self.make_composer()
                if initial:
                    case.session = case.open()
                    premature = case.observe()
                    case.observe()
                    display = case.session.display(case.owner)
                    ack = composer._DisplayAck(premature, display.render_generation, display.draft.digest)
                    accept_ack = case.session.arm
                else:
                    case.arm()
                    edit = composer._Replace(case.observe(), 0, b"intended text")
                    premature = case.observe()
                    case.observe()
                    draft = case.session.edit(case.owner, edit)
                    ack = composer._DraftAck(premature, 2, draft.revision, draft.digest)
                    accept_ack = case.session.ack_draft
                with self.assertRaisesRegex(composer._ComposerRefused, "^ordinary_composer_refused$"):
                    accept_ack(case.owner, ack)
                self.assert_closed(case)

    def test_queued_edit_predating_initial_arming_sample_cannot_change_draft(self):
        case = self.make_composer()
        case.session = case.open()
        display = case.session.display(case.owner)
        initial = composer._DisplayAck(case.observe(), display.render_generation, display.draft.digest)
        queued_edit = composer._Replace(case.observe(), display.draft.revision, b"queued input")
        case.observe()
        case.session.arm(case.owner, initial)
        with self.assertRaisesRegex(composer._ComposerRefused, "^ordinary_composer_refused$"):
            case.session.edit(case.owner, queued_edit)
        self.assert_closed(case)

    def test_queued_enter_predating_draft_arming_sample_cannot_submit(self):
        case = self.make_composer()
        case.arm()
        draft = case.session.edit(case.owner, composer._Replace(case.observe(), 0, b"visible draft"))
        acknowledged = composer._DraftAck(case.observe(), 2, draft.revision, draft.digest)
        queued_enter = composer._Enter(case.observe(), 2, draft.revision, draft.digest)
        case.observe()
        case.session.ack_draft(case.owner, acknowledged)
        with self.assertRaisesRegex(composer._ComposerRefused, "^ordinary_composer_refused$"):
            case.session.enter(case.owner, queued_enter)
        self.assert_closed(case)

    def test_literal_rejections_keep_the_prior_draft_and_advance_event_time(self):
        case = self.make_composer()
        case.arm()
        case.replace_prompt(b"visible")
        malformed = ("\0", "\x1f", "\x7f", "\x85", "\u2028", "\u2029", "\u061c", "\u200e", "\u200f",
                     "\u202a", "\u202b", "\u202c", "\u202d", "\u202e", "\u2066", "\u2067", "\u2068", "\u2069")
        rejected = [part.encode() for part in malformed]
        rejected.extend([b"\xed\xa0\x80", b"\xc3", b"newline\n", b"carriage\r", b"\x1b", b"a" * 513, "text"])
        for payload in rejected:
            with self.subTest(payload=payload):
                event = composer._Replace(case.observe(), case.draft.revision, payload)
                with self.assertRaisesRegex(composer._EditRefused, "^ordinary_composer_edit_refused$"):
                    case.session.edit(case.owner, event)
        retained = case.draft
        for index in (-1, len(retained.prompt) + 1, False):
            with self.subTest(index=index):
                with self.assertRaisesRegex(composer._EditRefused, "^ordinary_composer_edit_refused$"):
                    case.session.edit(case.owner, composer._Paste(case.observe(), retained.revision, index, b"x"))
        with self.assertRaisesRegex(composer._EditRefused, "^ordinary_composer_edit_refused$"):
            case.session.edit(case.owner, composer._Paste(case.observe(), retained.revision, 0, b"a" * 512))
        case.session.enter(case.owner, case.enter_event())
        self.assertIs(case.session.take_submission(case.owner).draft, retained)

        case = self.make_composer()
        case.arm()
        event = case.enter_event()
        with self.assertRaisesRegex(composer._EditRefused, "^ordinary_composer_edit_refused$"):
            case.session.enter(case.owner, event)
        with self.assertRaisesRegex(composer._ComposerRefused, "^ordinary_composer_refused$"):
            case.session.enter(case.owner, event)
        self.assert_closed(case)

    def test_exact_byte_limit_whitespace_and_both_paste_ends(self):
        for prompt, index, payload in ((b"", 0, b" " * 512), (b" " * 510, 510, "é".encode())):
            with self.subTest(size=len(prompt)):
                case = self.make_composer()
                case.arm()
                case.replace_prompt(prompt)
                case.render(composer._Paste(case.observe(), case.draft.revision, index, payload))
                case.session.enter(case.owner, case.enter_event())
                receipt = case.session.take_submission(case.owner)
                self.assertEqual(receipt.draft.prompt, prompt + payload)
                self.assertEqual(len(receipt.draft.prompt), 512)

    def test_refuses_each_clock_and_session_binding_failure(self):
        for variant in ("type", "bool", "negative", "boot", "resume", "domain", "cutoff", "owner-expiry",
                        "scope", "future", "reverse-owner", "replay", "partial-event", "stale-edit"):
            with self.subTest(variant=variant):
                case = self.make_composer()
                case.arm()
                observed = case.observe()
                updated = {
                    "bool": {"nanoseconds": True}, "negative": {"nanoseconds": -1},
                    "boot": {"boot_id": "other-boot"}, "resume": {"resume_epoch": "resume-b"},
                    "domain": {"domain": "CLOCK_MONOTONIC"}, "cutoff": {"nanoseconds": 200},
                    "future": {"nanoseconds": case.now.nanoseconds + 1},
                    "replay": {"nanoseconds": case.now.nanoseconds - 1},
                }
                if variant in updated:
                    observed = replace(observed, moment=replace(observed.moment, **updated[variant]))
                elif variant == "type":
                    observed = replace(observed, moment=10)
                elif variant == "scope":
                    observed = replace(observed, pins=replace(case.pins, endpoint="another-endpoint"))
                elif variant == "reverse-owner":
                    case.now = replace(case.now, nanoseconds=1)
                elif variant == "owner-expiry":
                    case.now = case.pins.cutoff
                event = composer._Replace(observed, 0, b"prompt")
                if variant == "partial-event":
                    event = object.__new__(composer._Replace)
                elif variant == "stale-edit":
                    event = replace(event, revision=1)
                with self.assertRaisesRegex(composer._ComposerRefused, "^ordinary_composer_refused$"):
                    case.session.edit(case.owner, event)
                self.assert_closed(case)

    def test_cancel_revocation_callback_interrupt_and_duplicate_submit(self):
        for variant in ("cancel", "duplicate", "exception", "interrupt", "wrong-owner"):
            with self.subTest(variant=variant):
                case = self.make_composer()
                case.arm()
                case.replace_prompt(b"sensitive literal")
                case.session.enter(case.owner, case.enter_event())
                if variant == "cancel":
                    case.session.close(case.owner)
                    case.session.close(case.owner)
                    with self.assertRaises(composer._ComposerRefused):
                        case.session.close(object())
                elif variant == "duplicate":
                    with self.assertRaises(composer._ComposerRefused):
                        case.session.enter(case.owner, case.enter_event())
                elif variant == "wrong-owner":
                    with self.assertRaises(composer._ComposerRefused):
                        case.session.take_submission(self.make_composer().owner)
                else:
                    error = KeyboardInterrupt() if variant == "interrupt" else ValueError("sensitive literal")
                    with patch.object(case.owner, "_require_current", side_effect=error):
                        raised = KeyboardInterrupt if variant == "interrupt" else composer._ComposerRefused
                        with self.assertRaises(raised) as failure:
                            case.session.take_submission(case.owner)
                    self.assertNotIn("sensitive literal", str(failure.exception))
                self.assert_closed(case)

    def test_foreign_thread_refuses_and_reentry_cannot_return_witness(self):
        case = self.make_composer()
        case.arm()
        case.replace_prompt(b"visible")
        case.session.enter(case.owner, case.enter_event())
        with ThreadPoolExecutor(max_workers=1) as pool:
            for method in (case.session.take_submission, case.session.close):
                result = pool.submit(method, case.owner)
                with self.assertRaises(composer._ComposerRefused):
                    result.result(timeout=5)

        def reenter(*args):
            try:
                case.session.close(object())
            except composer._ComposerRefused:
                return case.now
            self.fail("reentrant wrong-owner close succeeded")

        with patch.object(case.owner, "_require_current", side_effect=reenter):
            with self.assertRaises(composer._ComposerRefused):
                case.session.take_submission(case.owner)
        self.assert_closed(case)


    def test_reentry_after_currentness_check_closes_instead_of_returning_draft(self):
        for recoverable in (True, False):
            with self.subTest(recoverable=recoverable):
                case = self.make_composer()
                case.arm()
                event = composer._Replace(case.observe(), 0, b"\n" if recoverable else b"selected prompt")
                new_draft = composer._new_draft

                def attempt_reentry(previous, edit):
                    with self.assertRaises(composer._ComposerRefused):
                        case.session.close(case.owner)
                    return new_draft(previous, edit)

                with patch.object(composer, "_new_draft", side_effect=attempt_reentry):
                    with self.assertRaises(composer._ComposerRefused):
                        case.session.edit(case.owner, event)
                self.assert_closed(case)


class PreparedRouteTests(_GrantFixture, unittest.TestCase):
    def test_exact_selected_model_only_in_worker_plan(self):
        hold = ExposureHoldSummary("sibling-hold", 1, 1, "c" * 64)
        catalog = (
            ready("google", "home", ("shared", "extra")),
            ready("google", "team", ("shared",), exposure_hold=hold),
            ready("claude", "home", ("opus",)),
            ready("openai", "home", ("gpt",)),
        )
        discovery = {
            ("google--home", "extra"), ("google--team", "shared"),
            ("claude--home", "opus"), ("openai--home", "gpt"),
        }
        for mode in ("full", "mini"):
            with self.subTest(mode=mode):
                plan = ResolvedLaunchPlan(
                    catalog, (), {hold.scope_id: hold.digest}, "google--home", "shared", mode, "cli",
                )
                projection = project_prepared_route(plan, self.binding)
                self.assertEqual(projection.worker_plan.admitted, (replace(catalog[0], models=("shared",)),))
                self.assertEqual(projection.worker_plan.acknowledged_digests, {})
                self.assertEqual(projection.worker_plan.ui_mode, mode)
                self.assertEqual({(r.scoped_provider_id, r.upstream_model_id) for r in projection.discovery}, discovery)

    def test_model_label_epoch_generation_and_instance_are_exact(self):
        mismatched = (
            replace(self.binding, model="extra"),
            replace(self.binding, turn="turn-b"),
            replace(self.binding, worker_incarnation="worker-b"),
            replace(self.binding, registration=replace(self.binding.registration, label="team")),
            replace(self.binding, registration=replace(self.binding.registration, selection_epoch="epoch-b")),
            replace(self.binding, registration=replace(self.binding.registration, generation="generation-b")),
        )
        for binding in mismatched:
            with self.subTest(binding=binding):
                with self.assertRaisesRegex(ProviderIntegrityError, "prepared_route_refused"):
                    self.grant.require_prepared(self.grant.reference, binding)
        with self.assertRaisesRegex(ProviderIntegrityError, "prepared_route_refused"):
            self.grant.require_prepared(PreparedRouteGrantRef("different"), self.binding)
        self.grant.require_prepared(self.grant.reference, self.binding)

    def test_record_before_the_only_dispatch(self):
        events = []

        def send():
            self.assertEqual(events, [(self.binding, self.request_digest)])
            events.append("send")
            return "ok"

        def dispatch():
            return self.grant.dispatch_once(
                self.grant.reference, self.binding, self.request_digest,
                record_possibly_sent=lambda *args: events.append(args), write=send,
            )

        with ThreadPoolExecutor(max_workers=2) as pool:
            futures = [pool.submit(dispatch) for _ in range(2)]
        outcomes = []
        for future in futures:
            try:
                outcomes.append(future.result())
            except ProviderIntegrityError as exc:
                outcomes.append(exc.code)
        self.assertCountEqual(outcomes, ["ok", "prepared_route_refused"])
        self.assertEqual(events, [(self.binding, self.request_digest), "send"])

    def test_stop_during_claim_is_sticky_and_prevents_upstream(self):
        def claim(_binding, _digest):
            self.stop.set()

        with self.assertRaisesRegex(ProviderIntegrityError, "prepared_route_refused"):
            self.grant.dispatch_once(
                self.grant.reference, self.binding, self.request_digest,
                record_possibly_sent=claim, write=lambda: self.fail("upstream send"),
            )
        self.stop.clear()
        with self.assertRaisesRegex(ProviderIntegrityError, "prepared_route_refused"):
            self.grant.require_prepared(self.grant.reference, self.binding)

    def test_observed_lineage_drift_permanently_retires_the_grant(self):
        self.current = replace(self.binding, config_digest="e" * 64)
        with self.assertRaisesRegex(ProviderIntegrityError, "prepared_route_refused"):
            self.grant.require_prepared(self.grant.reference, self.binding)
        self.current = self.binding
        with self.assertRaisesRegex(ProviderIntegrityError, "prepared_route_refused"):
            self.grant.require_prepared(self.grant.reference, self.binding)

    def test_verifier_failure_seals_the_grant_and_hides_exception(self):
        effects = []
        refusals = []
        for current in (OSError("private verifier detail"), self.binding):
            self.current = current
            try:
                self.grant.dispatch_once(
                    self.grant.reference, self.binding, self.request_digest,
                    record_possibly_sent=lambda *_: effects.append("claim"),
                    write=lambda: effects.append("write"),
                )
            except Exception as error:
                refusals.append((type(error), str(error)))
        self.assertEqual(effects, [])
        self.assertEqual(refusals, [(ProviderIntegrityError, "prepared_route_refused")] * 2)

    def test_verifier_result_requires_exact_binding_type(self):
        class Impostor:
            def __eq__(self, other):
                return True

        self.current = Impostor()
        with self.assertRaisesRegex(ProviderIntegrityError, "prepared_route_refused"):
            self.grant.require_prepared(self.grant.reference, self.binding)
        self.current = self.binding
        with self.assertRaisesRegex(ProviderIntegrityError, "prepared_route_refused"):
            self.grant.require_prepared(self.grant.reference, self.binding)

    def test_route_policy_must_be_plain_string(self):
        class Policy(str):
            pass

        for policy in (42, Policy("synthetic")):
            with self.subTest(policy=policy):
                with self.assertRaisesRegex(ProviderIntegrityError, "invalid_prepared_route_binding"):
                    replace(self.binding, route_policy=policy)

    def test_slot_and_projection_refuse_changed_preflight_authority(self):
        active = ready("google", "home", ("shared",))
        self.assertEqual(self.grant.for_open_slot(active), self.grant.reference)
        changed = {
            "readiness": replace(active, readiness=ReadinessState.DISCONNECTED),
            "enabled": replace(active, spec=replace(active.spec, enabled=False)),
            "exposure": replace(active, exposure_hold=ExposureHoldSummary("new", 1, 1, "c" * 64)),
        }
        for field, preflight in changed.items():
            plan = ResolvedLaunchPlan((preflight,), (), {}, "google--home", "shared", "full", "cli")
            with self.subTest(field=field, boundary="project"):
                with self.assertRaises(ProviderIntegrityError):
                    self.grant.project_launch(plan)
            with self.subTest(field=field, boundary="open"):
                with self.assertRaises(ProviderIntegrityError):
                    self.grant.for_open_slot(preflight)


class _ConfigAdapter:
    def provider_config_entry(self, item, *, port, worker_token, display_label):
        return {
            "name": expected_provider_display_name(item, display_label),
            "package": sorted(APPROVED_OPENCODE_PACKAGES_BY_KIND[item.spec.kind])[0],
            "settings": {"baseURL": f"http://127.0.0.1:{port}/v1", "apiKey": worker_token},
            "models": {slug: {"name": slug, "limit": {"context": 1000, "output": 100},
                              "capabilities": {"tools": True, "input": ["text", "image"], "output": ["text"]}}
                       for slug in item.models},
        }


class PreparedRouteRefusalTests(_GrantFixture, unittest.TestCase):
    """Each refusal of a prepared grant, and the worker config it allows."""

    hold = ExposureHoldSummary("own-hold", 1, 0, "c" * 64)

    def plan(self, *admitted, acknowledged=None, model="shared"):
        return ResolvedLaunchPlan(admitted, (), acknowledged or {}, "google--home", model, "full", "cli")

    def test_worker_config_keeps_one_model_with_tools_and_snapshots_off(self):
        projection = project_prepared_route(self.plan(ready("google", "home", ("shared", "extra"))), self.binding)
        payload = build_prepared_worker_config(
            projection, {"google": _ConfigAdapter()}, {"google--home": 8401}, {"google--home": "tok"})
        self.assertEqual(payload["model"], "google--home/shared")
        self.assertEqual(list(payload["providers"]["google--home"]["models"]), ["shared"])
        self.assertEqual(payload["providers"]["google--home"]["models"]["shared"]["capabilities"],
                         {"tools": False, "input": ["text"], "output": ["text"]})
        self.assertEqual((payload["snapshots"], payload["plugins"], "mcp" in payload),
                         (False, ["-opencode.tool.*"], False))

    def test_own_exposure_hold_must_be_the_one_acknowledged_and_bound(self):
        held = ready("google", "home", ("shared",), exposure_hold=self.hold)
        bound = replace(self.binding, exposure_digest=self.hold.digest)
        projection = project_prepared_route(self.plan(held, acknowledged={"own-hold": self.hold.digest}), bound)
        self.assertEqual(projection.worker_plan.acknowledged_digests, {"own-hold": self.hold.digest})
        with self.assertRaisesRegex(ProviderIntegrityError, "prepared_route_exposure_mismatch"):
            project_prepared_route(self.plan(held), bound)
        with self.assertRaisesRegex(ProviderIntegrityError, "prepared_route_exposure_mismatch"):
            project_prepared_route(self.plan(ready("google", "home", ("shared",))), bound)

    def test_projection_refuses_another_initial_model(self):
        with self.assertRaisesRegex(ProviderIntegrityError, "prepared_route_selection_mismatch"):
            project_prepared_route(self.plan(ready("google", "home", ("shared", "extra")), model="extra"),
                                   self.binding)

    def test_slot_reference_needs_the_one_bound_model(self):
        with self.assertRaisesRegex(ProviderIntegrityError, "prepared_route_selection_mismatch"):
            self.grant.for_open_slot(ready("google", "home", ("shared", "extra")))

    def test_grant_needs_a_binding_and_a_finite_future_deadline(self):
        for binding, deadline in ((self.binding, time.monotonic() - 1), (self.binding, float("nan")),
                                  (object(), time.monotonic() + 5)):
            with self.subTest(deadline=deadline), \
                    self.assertRaisesRegex(ProviderIntegrityError, "invalid_prepared_route_grant"):
                PreparedRouteGrant(binding, fence=Lock(), pending_stop=self.stop,
                                   current_binding=self.current_binding, deadline=deadline)

    def test_config_digest_must_match_and_a_mismatch_retires_the_grant(self):
        self.grant.require_config_digest("a" * 64)
        for digest in (None, "d" * 64):
            with self.subTest(digest=digest), \
                    self.assertRaisesRegex(ProviderIntegrityError, "prepared_route_config_mismatch"):
                self.grant.require_config_digest(digest)
        with self.assertRaisesRegex(ProviderIntegrityError, "prepared_route_refused"):
            self.grant.require_prepared(self.grant.reference, self.binding)

    def test_interrupted_verification_retires_the_grant_and_propagates(self):
        self.current = KeyboardInterrupt()
        with self.assertRaises(KeyboardInterrupt):
            self.grant.require_prepared(self.grant.reference, self.binding)
        self.current = self.binding
        with self.assertRaisesRegex(ProviderIntegrityError, "prepared_route_refused"):
            self.grant.require_prepared(self.grant.reference, self.binding)

    def test_dispatch_refuses_a_malformed_request_digest_and_retire_seals(self):
        with self.assertRaisesRegex(ProviderIntegrityError, "prepared_route_request_digest"):
            self.grant.dispatch_once(self.grant.reference, self.binding, "not-a-digest",
                                     record_possibly_sent=lambda *_: self.fail("claimed"),
                                     write=lambda: self.fail("sent"))
        self.grant.require_prepared(self.grant.reference, self.binding)
        self.grant.retire()
        with self.assertRaisesRegex(ProviderIntegrityError, "prepared_route_refused"):
            self.grant.require_prepared(self.grant.reference, self.binding)


class _HandoffFixture:
    def setUp(self):
        self.receiver, self.relay = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        self.addCleanup(self.receiver.close)
        self.addCleanup(self.relay.close)
        self.listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.addCleanup(self.listener.close)
        self.listener.bind(("127.0.0.1", 0))
        self.listener.listen(1)
        endpoint = self.listener.getsockname()
        self.worker = socket.create_connection(endpoint, timeout=2)
        self.addCleanup(self.worker.close)
        self.accepted, _ = self.listener.accept()
        self.addCleanup(self.accepted.close)
        self.binding = WorkerHandoffBinding("google--home", "worker-a", "relay-a", endpoint[1])
        self.key = b"f" * 32
        self.peer = (os.getpid(), os.getuid(), os.getgid())
        self.deadline = time.monotonic() + 3

    def receive(self):
        return receive_original_worker(
            self.receiver, self.binding, self.key, relay_credentials=self.peer, deadline=self.deadline,
        )


class OrdinaryEntryTransportTests(unittest.TestCase):
    def setUp(self):
        self.intent = parse_ordinary_launch_args(("--mini", "--provider=claude/work"))
        self.payload = encode_ordinary_launch_intent(self.intent)

    def pair(self, kind=socket.SOCK_SEQPACKET):
        left, right = socket.socketpair(socket.AF_UNIX, kind)
        for endpoint in (left, right):
            endpoint.setblocking(False)
            self.addCleanup(endpoint.close)
        return left, right

    def receive(self, endpoint, deadline=200):
        return transport.receive_ordinary_request(endpoint, deadline_boottime_ns=deadline)

    def send(self, endpoint, deadline=200):
        return transport.send_ordinary_request(endpoint, self.intent, deadline_boottime_ns=deadline)

    def check_closed(self, endpoint, action):
        with self.assertRaisesRegex(transport.OrdinaryEntryTransportRefused, "^ordinary_entry_transport_refused$"):
            action(endpoint)
        self.assertEqual(endpoint.fileno(), -1)

    def test_real_native_round_trip_preserves_identity_and_next_packet(self):
        sender, receiver = self.pair()
        for argv in ((), ("--mini",), ("--provider=claude/work",), ("--no-mini", "--provider", "google")):
            with self.subTest(argv=argv):
                intended = parse_ordinary_launch_args(argv)
                deadline = time.clock_gettime_ns(time.CLOCK_BOOTTIME) + 1_000_000_000
                self.assertIs(transport.send_ordinary_request(sender, intended, deadline_boottime_ns=deadline), sender)
                returned, actual = self.receive(receiver, deadline)
                self.assertIs(returned, receiver)
                self.assertEqual(actual, intended)
                self.assertFalse(returned.getblocking())
                self.assertFalse(os.get_blocking(returned.fileno()))
                self.assertFalse(os.get_inheritable(returned.fileno()))
        sender.send(self.payload)
        sender.send(b"second record for owner")
        deadline = time.clock_gettime_ns(time.CLOCK_BOOTTIME) + 1_000_000_000
        self.assertIs(self.receive(receiver, deadline)[0], receiver)
        self.assertEqual(receiver.recv(128), b"second record for owner")
        with self.assertRaises(BlockingIOError):
            sender.recv(128)

    def test_real_empty_unready_truncated_or_invalid_records_close_receiver(self):
        cases = (None, b"", b"x" * 129, self.payload[:-1], self.payload + b"{}", b"shutdown")
        with patch.object(transport.time, "clock_gettime_ns", return_value=100):
            for record in cases:
                with self.subTest(record=record):
                    sender, receiver = self.pair()
                    if record == b"shutdown":
                        sender.shutdown(socket.SHUT_WR)
                    elif record is not None:
                        sender.send(record)
                    self.check_closed(receiver, self.receive)

    def test_real_unexpected_rights_and_credentials_do_not_leak_descriptors(self):
        with patch.object(transport.time, "clock_gettime_ns", return_value=100):
            for count in (0, 1, 2):
                with self.subTest(count=count):
                    sender, receiver = self.pair()
                    if count == 0:
                        receiver.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 1)
                        sender.send(self.payload)
                    else:
                        descriptors = os.pipe()
                        for descriptor in descriptors:
                            self.addCleanup(os.close, descriptor)
                        sender.sendmsg([self.payload], [(socket.SOL_SOCKET, socket.SCM_RIGHTS,
                                                         array("i", descriptors[:count]))])
                    before = len(os.listdir("/proc/self/fd"))
                    self.check_closed(receiver, self.receive)
                    self.assertEqual(len(os.listdir("/proc/self/fd")), before - 1)

    def test_wrong_socket_modes_and_kernel_identity_refuse_before_io(self):
        with patch.object(transport, "_native_calls") as native:
            for setting in (True, 0.5, "blocking fd", "inheritable"):
                with self.subTest(setting=setting):
                    _, receiver = self.pair()
                    if setting == "blocking fd":
                        os.set_blocking(receiver.fileno(), True)
                    elif setting == "inheritable":
                        os.set_inheritable(receiver.fileno(), True)
                    elif setting is True:
                        receiver.setblocking(True)
                    else:
                        receiver.settimeout(setting)
                    self.check_closed(receiver, self.receive)
            _, stream = self.pair(socket.SOCK_STREAM)
            self.check_closed(stream, self.receive)
            unconnected = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
            unconnected.setblocking(False)
            self.addCleanup(unconnected.close)
            self.check_closed(unconnected, self.receive)
            closed = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
            closed.close()
            self.check_closed(closed, self.receive)
            native.assert_not_called()

    def test_wrong_kernel_domain_or_listener_refuses(self):
        for option, invalid in ((socket.SO_DOMAIN, socket.AF_INET), (socket.SO_ACCEPTCONN, 1)):
            with self.subTest(option=option):
                _, receiver = self.pair()
                original = receiver.getsockopt

                def metadata(level, name):
                    return invalid if name == option else original(level, name)

                with patch.object(socket.socket, "getsockopt", side_effect=metadata), \
                        patch.object(transport, "_native_calls") as native:
                    self.check_closed(receiver, self.receive)
                    native.assert_not_called()

    def test_exact_type_gate_never_calls_subclass_methods(self):
        class ForeignSocket(socket.socket):
            def close(self):
                raise AssertionError("foreign close called")

        foreign = ForeignSocket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        self.addCleanup(socket.socket.close, foreign)
        for value in (foreign, object()):
            with self.subTest(value_type=type(value)):
                with self.assertRaises(transport.OrdinaryEntryTransportRefused):
                    self.receive(value)
        self.assertGreaterEqual(foreign.fileno(), 0)

    def test_bad_deadline_and_intent_are_inside_single_close_custody(self):
        real_close = socket.socket.close
        for choice in ("deadline", "intent"):
            with self.subTest(choice=choice):
                endpoint, _ = self.pair()
                with patch.object(socket.socket, "close", autospec=True, side_effect=real_close) as close:
                    if choice == "deadline":
                        self.check_closed(endpoint, lambda sock: self.receive(sock, True))
                    else:
                        self.check_closed(endpoint, lambda sock: transport.send_ordinary_request(
                            sock, object(), deadline_boottime_ns=200,
                        ))
                    close.assert_called_once_with(endpoint)

    def test_native_attempt_is_not_retried_on_eintr_or_short_send(self):
        for operation, result in ((self.send, -1), (self.receive, -1), (self.send, 2), (self.send, True)):
            with self.subTest(operation=operation.__name__, result=result):
                endpoint, _ = self.pair()
                calls = []

                def native(*args):
                    calls.append((args[0], ctypes.get_errno()))
                    ctypes.set_errno(errno.EINTR)
                    return result if len(calls) == 1 else len(self.payload)

                descriptor = endpoint.fileno()
                ctypes.set_errno(errno.EAGAIN)
                with patch.object(transport, "_native_calls", return_value=(native, native)), \
                        patch.object(transport.time, "clock_gettime_ns", return_value=100):
                    self.check_closed(endpoint, operation)
                self.assertEqual(calls, [(descriptor, 0)])

    def test_wrong_clock_samples_refuse_before_or_after_single_attempt(self):
        for samples, calls in (
            ([200], 0), ([0], 0), ([True], 0), ([OSError("clock unavailable")], 0),
            ([100, 200], 1), ([100, 99], 1), ([100, OSError("clock lost")], 1),
        ):
            with self.subTest(samples=samples):
                self.check_clock_refusal(self.send, samples, calls)
                self.check_clock_refusal(self.receive, samples, calls)

    def check_clock_refusal(self, operation, samples, calls):
        endpoint, _ = self.pair()

        def receive(fd, message, flags):
            header = ctypes.cast(message, ctypes.POINTER(transport._MessageHeader)).contents
            ctypes.memmove(header.iov.contents.base, self.payload, len(self.payload))
            return len(self.payload)

        send = Mock(return_value=len(self.payload))
        received = Mock(side_effect=receive)
        with patch.object(transport, "_native_calls", return_value=(send, received)), \
                patch.object(transport.time, "clock_gettime_ns", side_effect=samples):
            self.check_closed(endpoint, operation)
        self.assertEqual(send.call_count + received.call_count, calls)

    def test_malformed_native_counts_flags_and_metadata_refuse(self):
        length = len(self.payload)
        invalid = (
            (129, "flags", 0), (0, "flags", 0), (True, "flags", 0),
            (length, "flags", -0x80000000), (length, "flags", int(socket.MSG_OOB)),
            (length, "control_length", 1), (length, "control", 1),
            (length, "name_length", 1), (length, "name", 1),
        )
        for count, field, value in invalid:
            with self.subTest(count=count, field=field):
                _, receiver = self.pair()

                def native(fd, message, flags):
                    header = ctypes.cast(message, ctypes.POINTER(transport._MessageHeader)).contents
                    setattr(header, field, value)
                    ctypes.memmove(header.iov.contents.base, self.payload, len(self.payload))
                    return count

                with patch.object(transport, "_native_calls", return_value=(None, native)), \
                        patch.object(transport.time, "clock_gettime_ns", return_value=100), \
                        patch.object(transport, "decode_ordinary_launch_intent") as decode:
                    self.check_closed(receiver, self.receive)
                    decode.assert_not_called()

    def test_failed_or_deferred_close_is_distinct_quarantine(self):
        self.assertFalse(issubclass(transport.OrdinaryEntryTransportCloseUncertain,
                                    transport.OrdinaryEntryTransportRefused))
        _, receiver = self.pair()
        with receiver.makefile("rb"):
            with self.assertRaisesRegex(transport.OrdinaryEntryTransportCloseUncertain,
                                        "^ordinary_entry_transport_close_uncertain$"):
                self.receive(receiver, True)
            self.assertGreaterEqual(receiver.fileno(), 0)
        self.assertEqual(receiver.fileno(), -1)

        _, receiver = self.pair()
        with patch.object(socket.socket, "close", side_effect=OSError("private path")) as close:
            with self.assertRaisesRegex(transport.OrdinaryEntryTransportCloseUncertain,
                                        "^ordinary_entry_transport_close_uncertain$"):
                self.receive(receiver, True)
            close.assert_called_once()
        self.assertGreaterEqual(receiver.fileno(), 0)

    def test_original_interrupt_survives_secondary_cleanup_error(self):
        for secondary in (OSError("close failed"), SystemExit(9)):
            with self.subTest(secondary=type(secondary)):
                _, receiver = self.pair()
                interrupted = KeyboardInterrupt()
                fake = Mock(side_effect=interrupted)
                with patch.object(socket.socket, "close", side_effect=secondary) as close, \
                        patch.object(transport, "_native_calls", return_value=(None, fake)), \
                        patch.object(transport.time, "clock_gettime_ns", return_value=100):
                    with self.assertRaises(KeyboardInterrupt) as observed:
                        self.receive(receiver)
                    self.assertIs(observed.exception, interrupted)
                    close.assert_called_once()

    def test_system_exit_survives_successful_single_close(self):
        _, receiver = self.pair()
        stop = SystemExit(9)
        receive = Mock(side_effect=stop)
        real_close = socket.socket.close
        with patch.object(socket.socket, "close", autospec=True, side_effect=real_close) as close, \
                patch.object(transport, "_native_calls", return_value=(None, receive)), \
                patch.object(transport.time, "clock_gettime_ns", return_value=100):
            with self.assertRaises(SystemExit) as result:
                self.receive(receiver)
            self.assertIs(result.exception, stop)
            close.assert_called_once_with(receiver)
        self.assertEqual(receiver.fileno(), -1)

    def test_qualified_platform_and_native_loading_required(self):
        for owner, field, value in (
            (transport, "sys", SimpleNamespace(platform="other")),
            (transport.os, "uname", Mock(return_value=SimpleNamespace(machine="other"))),
            (transport.os, "confstr", Mock(return_value="different libc")),
            (transport.ctypes, "sizeof", Mock(return_value=1)),
            (transport, "_layout_matches", Mock(return_value=False)),
            (transport, "socket", SimpleNamespace()),
            (transport.ctypes, "CDLL", Mock(side_effect=OSError("native library absent"))),
        ):
            with self.subTest(field=field), patch.object(owner, field, value):
                if field == "socket":
                    action = transport._native_calls
                    with self.assertRaises(transport.OrdinaryEntryTransportRefused):
                        action()
                else:
                    _, receiver = self.pair()
                    self.check_closed(receiver, self.receive)
        self.assertFalse(transport._layout_matches(transport._Iovec, 15, (0, 8)))
        self.assertFalse(transport._layout_matches(transport._Iovec, 16, (8, 0)))


class OrdinaryEntryClientTests(unittest.TestCase):
    attempt_id = "approved-attempt"
    deadline = 200

    def pair(self):
        left, right = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        for endpoint in (left, right):
            endpoint.setblocking(False)
            self.addCleanup(endpoint.close)
        return left, right

    def claim(self, connection, intent=None):
        if intent is None:
            intent = parse_ordinary_launch_args(())
        return entry_client.ClaimedEntryAttempt(connection, intent, self.attempt_id, self.deadline)

    @staticmethod
    def owner(claim):
        return SimpleNamespace(claim_entry_attempt=Mock(return_value=claim))

    def transfer(self, owner, argv=(), *, expected=None):
        return entry_client.transfer_ordinary_client_request(
            argv, owner=owner, expected_attempt_id=self.attempt_id if expected is None else expected,
        )

    def assert_refused(self, error, owner, argv=(), *, expected=None):
        with self.assertRaises(error) as result:
            self.transfer(owner, argv, expected=expected)
        self.assertIs(type(result.exception), error)
        return result.exception

    def test_real_owner_claim_sends_one_canonical_record_and_returns_same_socket(self):
        forms = ((), ("--no-mini",), ("--mini",), ("--provider=claude/work",))
        for argv in forms:
            with self.subTest(argv=argv):
                sender, peer = self.pair()
                approved = parse_ordinary_launch_args(argv)
                claim = self.claim(sender, approved)
                owner = self.owner(claim)
                with patch.object(transport.time, "clock_gettime_ns", return_value=100):
                    result = self.transfer(owner, argv)
                owner.claim_entry_attempt.assert_called_once_with(approved)
                self.assertIs(result.connection, sender)
                self.assertEqual(result.attempt_id, self.attempt_id)
                self.assertEqual(repr(claim), "ClaimedEntryAttempt(<redacted>)")
                self.assertEqual(repr(result), "TransferredOrdinaryClientRequest(<redacted>)")
                self.assertEqual(peer.recv(128), encode_ordinary_launch_intent(approved))
                with self.assertRaises(BlockingIOError):
                    peer.recv(128)

    def test_invalid_argv_and_id_never_claim_or_send(self):
        owner = self.owner(None)
        with patch.object(entry_client, "send_ordinary_request") as send:
            self.assert_refused(entry_client.OrdinaryEntryClientRefused, owner, ("--unsupported",))
            self.assert_refused(entry_client.OrdinaryEntryClientRefused, owner, expected="bad id")
        owner.claim_entry_attempt.assert_not_called()
        send.assert_not_called()

    def test_owner_refusal_and_interrupt_keep_socket_with_owner(self):
        sender, _ = self.pair()
        owner = self.owner(None)
        owner.claim_entry_attempt.side_effect = ValueError("private owner details")
        with patch.object(entry_client, "send_ordinary_request") as send:
            error = self.assert_refused(entry_client.OrdinaryEntryClientRefused, owner)
            self.assertEqual(str(error), "ordinary_entry_client_refused")
            self.assertTrue(error.__suppress_context__)
            interrupted = KeyboardInterrupt()
            owner.claim_entry_attempt.side_effect = interrupted
            with self.assertRaises(KeyboardInterrupt) as result:
                self.transfer(owner)
            self.assertIs(result.exception, interrupted)
        send.assert_not_called()
        self.assertGreaterEqual(sender.fileno(), 0)

    def test_owner_duplicate_refusal_leaves_first_transfer_intact(self):
        sender, peer = self.pair()
        claim = self.claim(sender)
        owner = self.owner(None)
        owner.claim_entry_attempt.side_effect = (claim, ValueError("attempt already consumed"))
        with patch.object(transport.time, "clock_gettime_ns", return_value=100):
            result = self.transfer(owner)
            self.assert_refused(entry_client.OrdinaryEntryClientRefused, owner)
        self.assertIs(result.connection, sender)
        self.assertEqual(peer.recv(128), encode_ordinary_launch_intent(claim.intent))
        with self.assertRaises(BlockingIOError):
            peer.recv(128)

    def test_wrong_or_uninitialized_claim_leaves_foreign_socket_untouched(self):
        class ForeignSocket(socket.socket):
            def close(self):
                raise AssertionError("foreign close called")

        foreign = ForeignSocket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        self.addCleanup(socket.socket.close, foreign)
        with patch.object(entry_client, "send_ordinary_request") as send:
            for returned in (None, object.__new__(entry_client.ClaimedEntryAttempt), self.claim(foreign)):
                self.assert_refused(entry_client.OrdinaryEntryClientCloseUncertain, self.owner(returned))
        send.assert_not_called()
        self.assertGreaterEqual(foreign.fileno(), 0)

    def test_crossed_id_or_invalid_owned_claim_closes_once_before_transport(self):
        real_close = socket.socket.close
        variants = (
            {"attempt_id": "different-attempt"},
            {"intent": parse_ordinary_launch_args(("--mini",))},
            {"intent": object()},
            {"deadline_boottime_ns": True},
        )
        for updates in variants:
            with self.subTest(field=tuple(updates)):
                sender, _ = self.pair()
                owner = self.owner(replace(self.claim(sender), **updates))
                with patch.object(socket.socket, "close", autospec=True, side_effect=real_close) as close, \
                        patch.object(transport.time, "clock_gettime_ns", return_value=100), \
                        patch.object(entry_client, "send_ordinary_request") as send:
                    self.assert_refused(entry_client.OrdinaryEntryClientRefused, owner)
                close.assert_called_once_with(sender)
                send.assert_not_called()
                self.assertEqual(sender.fileno(), -1)

    def test_expiry_or_clock_loss_before_transport_closes_once_without_send(self):
        real_close = socket.socket.close
        for clock in (self.deadline, OSError("private timing detail")):
            with self.subTest(clock=type(clock)):
                sender, _ = self.pair()
                owner = self.owner(self.claim(sender))
                with patch.object(socket.socket, "close", autospec=True, side_effect=real_close) as close, \
                        patch.object(transport.time, "clock_gettime_ns", side_effect=[clock]), \
                        patch.object(entry_client, "send_ordinary_request") as send:
                    self.assert_refused(entry_client.OrdinaryEntryClientRefused, owner)
                close.assert_called_once_with(sender)
                send.assert_not_called()
                self.assertEqual(sender.fileno(), -1)

    def test_expiry_after_real_send_is_transfer_uncertain_and_never_retried(self):
        sender, peer = self.pair()
        claim = self.claim(sender)
        owner = self.owner(claim)
        real_close = socket.socket.close
        with patch.object(socket.socket, "close", autospec=True, side_effect=real_close) as close, \
                patch.object(transport.time, "clock_gettime_ns", side_effect=[100, 101, self.deadline]), \
                patch.object(entry_client, "send_ordinary_request", wraps=transport.send_ordinary_request) as send:
            self.assert_refused(entry_client.OrdinaryEntryClientTransferUncertain, owner)
        close.assert_called_once_with(sender)
        send.assert_called_once()
        self.assertEqual(sender.fileno(), -1)
        self.assertEqual(peer.recv(128), encode_ordinary_launch_intent(claim.intent))

    def test_uncertain_transport_quarantines_without_second_close(self):
        for error in (transport.OrdinaryEntryTransportCloseUncertain(), OSError("private detail")):
            with self.subTest(error=type(error)):
                sender, _ = self.pair()
                owner = self.owner(self.claim(sender))
                with patch.object(socket.socket, "close", autospec=True) as close, \
                        patch.object(transport.time, "clock_gettime_ns", return_value=100), \
                        patch.object(entry_client, "send_ordinary_request", side_effect=error) as send:
                    refused = self.assert_refused(entry_client.OrdinaryEntryClientCloseUncertain, owner)
                self.assertEqual(str(refused), "ordinary_entry_client_close_uncertain")
                close.assert_not_called()
                send.assert_called_once()
                self.assertGreaterEqual(sender.fileno(), 0)

    def test_interrupt_in_transport_propagates_with_one_close(self):
        sender, _ = self.pair()
        owner = self.owner(self.claim(sender))
        original = KeyboardInterrupt()
        fake_native = Mock(side_effect=original)
        real_close = socket.socket.close
        with patch.object(socket.socket, "close", autospec=True, side_effect=real_close) as close, \
                patch.object(transport.time, "clock_gettime_ns", return_value=100), \
                patch.object(transport, "_native_calls", return_value=(fake_native, None)):
            with self.assertRaises(KeyboardInterrupt) as result:
                self.transfer(owner)
        self.assertIs(result.exception, original)
        fake_native.assert_called_once()
        close.assert_called_once_with(sender)
        self.assertEqual(sender.fileno(), -1)

    def test_local_interrupt_survives_secondary_interrupt_during_close(self):
        sender, _ = self.pair()
        owner = self.owner(self.claim(sender))
        original = KeyboardInterrupt()
        with patch.object(socket.socket, "close", side_effect=SystemExit(9)) as close, \
                patch.object(entry_client, "_sample", side_effect=original), \
                patch.object(entry_client, "send_ordinary_request") as send:
            with self.assertRaises(KeyboardInterrupt) as result:
                self.transfer(owner)
        self.assertIs(result.exception, original)
        close.assert_called_once()
        send.assert_not_called()

    def test_mismatched_return_does_not_close_or_adopt_foreign_socket(self):
        sender, peer = self.pair()
        owner = self.owner(self.claim(sender))
        real_close = socket.socket.close
        with patch.object(socket.socket, "close", autospec=True, side_effect=real_close) as close, \
                patch.object(transport.time, "clock_gettime_ns", return_value=100), \
                patch.object(entry_client, "send_ordinary_request", return_value=peer):
            self.assert_refused(entry_client.OrdinaryEntryClientTransferUncertain, owner)
        close.assert_called_once_with(sender)
        self.assertEqual(sender.fileno(), -1)
        self.assertGreaterEqual(peer.fileno(), 0)

    def test_result_failure_retires_exactly_once_or_quarantines_deferred_close(self):
        sender, _ = self.pair()
        self.check_result_failure(sender, entry_client.OrdinaryEntryClientTransferUncertain)
        self.assertEqual(sender.fileno(), -1)

        deferred, _ = self.pair()
        with deferred.makefile("rb"):
            self.check_result_failure(deferred, entry_client.OrdinaryEntryClientCloseUncertain)
            self.assertGreaterEqual(deferred.fileno(), 0)
        self.assertEqual(deferred.fileno(), -1)

    def check_result_failure(self, endpoint, expected_error):
        owner = self.owner(self.claim(endpoint))
        real_close = socket.socket.close
        with patch.object(socket.socket, "close", autospec=True, side_effect=real_close) as close, \
                patch.object(transport.time, "clock_gettime_ns", return_value=100), \
                patch.object(entry_client, "send_ordinary_request", return_value=endpoint), \
                patch.object(entry_client, "TransferredOrdinaryClientRequest", side_effect=ValueError("private result")):
            self.assert_refused(expected_error, owner)
        close.assert_called_once_with(endpoint)


class WorkerHandoffTests(_HandoffFixture, unittest.TestCase):
    def test_transferred_descriptor_is_the_original_worker_stream(self):
        request = b"synthetic request bytes"
        response = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
        self.worker.sendall(request)
        with ThreadPoolExecutor(max_workers=1) as pool:
            relayed = pool.submit(
                send_original_worker, self.relay, self.accepted, self.binding, self.key, deadline=self.deadline,
            )
            with self.receive() as client:
                relayed.result()
                self.assertEqual(self.accepted.fileno(), -1)
                self.assertFalse(os.get_inheritable(client.fileno()))
                self.assertEqual(client.recv(len(request)), request)
                self.assertEqual(client.send(response), len(response))
        with self.worker.makefile("rb") as output:
            self.assertEqual(output.read(), response)

    def test_wrong_credential_despite_expected_socket_type(self):
        self.peer = (self.peer[0] + 1, *self.peer[1:])
        with self.assertRaisesRegex(WorkerHandoffError, "worker_handoff_relay_identity"):
            self.receive()

    def test_challenge_proof_cannot_cross_routes(self):
        sibling = replace(self.binding, scoped_id="google--team")
        with ThreadPoolExecutor(max_workers=1) as pool:
            relayed = pool.submit(
                send_original_worker, self.relay, self.accepted, sibling, self.key, deadline=self.deadline,
            )
            with self.assertRaisesRegex(WorkerHandoffError, "worker_handoff_proof"):
                self.receive()
            relayed.result()

    def test_extra_descriptors_refused_and_closed(self):
        before = len(os.listdir("/proc/self/fd"))

        def relay_extra_descriptors():
            self.relay.recv(32)
            descriptors = array("i", [self.accepted.fileno()] * 4)
            self.relay.sendmsg([b"x" * 32], [(socket.SOL_SOCKET, socket.SCM_RIGHTS, descriptors)])

        with ThreadPoolExecutor(max_workers=1) as pool:
            relayed = pool.submit(relay_extra_descriptors)
            with self.assertRaisesRegex(WorkerHandoffError, "worker_handoff_ancillary"):
                self.receive()
            relayed.result()
        self.assertEqual(len(os.listdir("/proc/self/fd")), before)



class _ShortSocket(socket.socket):
    """A real control socket whose writes report fewer bytes than asked."""

    short = frozenset()

    def send(self, data, *args):
        return 0 if "send" in self.short else super().send(data, *args)

    def sendmsg(self, buffers, *args):
        return 0 if "sendmsg" in self.short else super().sendmsg(buffers, *args)


def _short(sock, *operations):
    wrapped = _ShortSocket(fileno=os.dup(sock.fileno()))
    wrapped.short = frozenset(operations)
    return wrapped


class WorkerHandoffRefusalTests(_HandoffFixture, unittest.TestCase):
    """Each way a transfer can fail closes what it holds and names the step."""

    def relay_by_hand(self, receipt):
        challenge = self.relay.recv(32)
        proof = worker_handoff._frame(self.key, challenge, self.binding, self.accepted.getpeername())
        rights = (socket.SOL_SOCKET, socket.SCM_RIGHTS, array("i", [self.accepted.fileno()]))
        self.relay.sendmsg([proof], [rights])
        self.relay.send(receipt)

    def test_control_must_be_a_seqpacket_socket_with_a_full_key(self):
        stream_a, stream_b = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
        self.addCleanup(stream_a.close)
        self.addCleanup(stream_b.close)
        for control, key in ((self.receiver, b"short"), (self.receiver, "f" * 32), (stream_a, self.key)):
            with self.subTest(key=key), self.assertRaisesRegex(WorkerHandoffError, "worker_handoff_control"):
                receive_original_worker(control, self.binding, key, relay_credentials=self.peer, deadline=self.deadline)

    def test_an_expired_deadline_stops_before_any_write(self):
        self.deadline = time.monotonic() - 1
        with self.assertRaisesRegex(TimeoutError, "expired"):
            self.receive()

    def connection(self, source="127.0.0.1"):
        """A fresh accepted worker stream and a fresh control pair with the challenge queued."""
        worker = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.addCleanup(worker.close)
        worker.bind((source, 0))
        worker.connect(self.listener.getsockname())
        accepted, _ = self.listener.accept()
        self.addCleanup(accepted.close)
        receiver, relay = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        self.addCleanup(receiver.close)
        self.addCleanup(relay.close)
        receiver.send(b"c" * 32)
        return accepted, relay

    def test_a_worker_on_another_port_or_address_is_refused_by_the_relay(self):
        accepted, relay = self.connection()
        moved = replace(self.binding, listening_port=self.binding.listening_port + 1)
        with self.assertRaisesRegex(WorkerHandoffError, "worker_handoff_socket"):
            send_original_worker(relay, accepted, moved, self.key, deadline=self.deadline)
        accepted, relay = self.connection("127.0.0.2")
        with self.assertRaisesRegex(WorkerHandoffError, "worker_handoff_peer"):
            send_original_worker(relay, accepted, self.binding, self.key, deadline=self.deadline)

    def test_short_writes_are_refused_on_both_sides(self):
        receiver = _short(self.receiver, "send")
        self.addCleanup(receiver.close)
        with self.assertRaisesRegex(WorkerHandoffError, "worker_handoff_incomplete"):
            receive_original_worker(receiver, self.binding, self.key,
                                    relay_credentials=self.peer, deadline=self.deadline)
        for operation in ("sendmsg", "send"):
            accepted, relay = self.connection()
            relay = _short(relay, operation)
            self.addCleanup(relay.close)
            with self.subTest(operation=operation), \
                    self.assertRaisesRegex(WorkerHandoffError, "worker_handoff_incomplete"):
                send_original_worker(relay, accepted, self.binding, self.key, deadline=self.deadline)

    def test_credentials_instead_of_a_descriptor_are_refused(self):
        self.receiver.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 1)

        def relay_without_rights():
            self.relay.recv(32)
            self.relay.send(b"x" * 32)

        with ThreadPoolExecutor(max_workers=1) as pool:
            relayed = pool.submit(relay_without_rights)
            with self.assertRaisesRegex(WorkerHandoffError, "worker_handoff_ancillary"):
                self.receive()
            relayed.result()

    def test_a_receipt_other_than_the_close_marker_is_refused(self):
        before = len(os.listdir("/proc/self/fd"))
        with ThreadPoolExecutor(max_workers=1) as pool:
            relayed = pool.submit(self.relay_by_hand, b"X")
            with self.assertRaisesRegex(WorkerHandoffError, "worker_handoff_unclean_transfer"):
                self.receive()
            relayed.result()
        self.assertEqual(len(os.listdir("/proc/self/fd")), before)

    def test_a_descriptor_that_cannot_become_a_socket_is_closed(self):
        before = len(os.listdir("/proc/self/fd"))
        with ThreadPoolExecutor(max_workers=1) as pool:
            relayed = pool.submit(self.relay_by_hand, b"C")
            with patch.object(worker_handoff.socket, "socket", side_effect=OSError("no socket")), \
                    self.assertRaisesRegex(OSError, "no socket"):
                self.receive()
            relayed.result()
        self.assertEqual(len(os.listdir("/proc/self/fd")), before)


if __name__ == "__main__":
    unittest.main()
