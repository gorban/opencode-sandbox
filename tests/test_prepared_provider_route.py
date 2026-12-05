"""Offline contracts for shared named-provider admission and original-worker handoff."""

from array import array
from contextlib import contextmanager
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
import ctypes
import errno
from hashlib import sha256
import json
import os
import socket
from threading import Event, Lock, Thread
import time
from traceback import format_exception
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from oc_claude.text_protocol import _WIRE_BYTES
from oc_google.text_protocol import MAX_HTTP_BODY
from oc_openai.session_protocol import MAX_INTERACTIVE_HEADER
from oc_providers import ordinary_entry_client as entry_client
from oc_providers import ordinary_entry_transport as transport
from oc_providers import ordinary_first_dispatch as first_dispatch
from oc_providers import ordinary_first_request, prepared_route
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
from oc_providers import ordinary_parent_entry as parent_entry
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
from oc_providers import ordinary_generation_switch as switch
from oc_providers import ordinary_installed_client as installed_client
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
        if kind == "openai":
            targets += (DiscoveryTarget("openai", "probe", "shared"),)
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


class _FirstWorkerFixture(_OrdinarySelectionFixture):
    prompt = "  café sandbox  "
    instructions = "Synthetic stock instruction"

    def make_composed(self, kind="google", mode=DiscoveryUiMode.FULL, *, prompt=None):
        collected, held, selection, approval = self.make_case(kind, mode)
        case = _ComposerCase(collected, held, selection)
        case.arm()
        case.replace_prompt(self.prompt.encode() if prompt is None else prompt)
        event = case.enter_event()
        case.session.enter(case.owner, event)
        return case, approval, event.observation.moment

    def make_worker_target(self):
        return FirstWorkerTextTarget(
            RELAY_PORT_MIN, "synthetic-bearer", sha256(self.instructions.encode()).hexdigest(), 512,
        )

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


class OrdinaryFirstWorkerRequestTests(_FirstWorkerFixture, unittest.TestCase):
    def make_turn(self, kind="google", mode=DiscoveryUiMode.FULL):
        case, approval, _ = self.make_composed(kind, mode)
        submission = case.session.take_submission(case.owner)
        approved = ApprovedFirstWorkerTurn(
            approval, case.selection, submission.row, submission.draft.digest, "transfer-a", self.make_worker_target(),
        )
        raw = self.wire(self.request_body())
        observed = ObservedFirstWorkerRequest(
            approval.request_id, approval.event_id, approval.binding, approved.transfer_id, sha256(raw).hexdigest(),
        )
        return raw, submission, approved, observed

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


class _FiniteGrantFence:
    """Use a real non-reentrant lock without letting a regression hang the suite."""

    def __init__(self):
        self.lock = Lock()
        self.reacquisitions = 0

    def __enter__(self):
        if not self.lock.acquire(timeout=0.25):
            self.reacquisitions += 1
            raise AssertionError("grant fence was acquired from a callback under the same fence")

    def __exit__(self, *exc):
        self.lock.release()


class _FirstDispatchCase:
    def __init__(self, composed, approval, submitted, target, raw):
        self.composed = composed
        self.approval = approval
        self.submitted = submitted
        self.target = target
        self.raw = raw
        self.pins = first_dispatch._FirstWritePins(
            "synthetic-owner", "synthetic-workspace", composed.selection, composed.pins,
            replace(submitted, nanoseconds=500),
        )
        self.prepared = first_dispatch._PreparedObservation(
            approval.request_id, approval.event_id, composed.selection.context.placement_digest,
            "synthetic-discovery-retirement", "e" * 64, approval.prepared_placement_digest,
            approval.binding.worker_incarnation, "f" * 64, self.moment(220), self.moment(240),
        )
        self.samples = {"start": self.moment(100), "ready": self.moment(260), "capture": self.moment(300)}
        self.current = Mock(side_effect=lambda _pins, phase, _prepared: self.samples[phase])
        self.dispatch = first_dispatch._FirstDispatch(require_current=self.current)
        self.fence = _FiniteGrantFence()
        self.stop = Event()
        self.grant_current = Mock(return_value=approval.binding)
        self.grant_deadline = prepared_route.time.monotonic() + 30
        self.grant = PreparedRouteGrant(
            approval.binding, fence=self.fence, pending_stop=self.stop,
            current_binding=self.grant_current, deadline=self.grant_deadline,
        )
        self.grant.retire = Mock(wraps=self.grant.retire)
        self.observed = ObservedFirstWorkerRequest(
            approval.request_id, approval.event_id, approval.binding, "transfer-a", sha256(raw).hexdigest(),
        )

    def moment(self, nanoseconds, **changes):
        return replace(self.submitted, nanoseconds=nanoseconds, **changes)

    def start(self, **changes):
        arguments = dict(
            composer=self.composed.session, owner=self.composed.owner, pins=self.pins,
            collected=self.composed.collected, held=self.composed.held,
        )
        arguments.update(changes)
        session = arguments.pop("composer")
        owner = arguments.pop("owner")
        return self.dispatch.start(session, owner, **arguments)

    def ready(self, **changes):
        arguments = dict(
            approval=self.approval, prepared=self.prepared, target=self.target, transfer_id=self.observed.transfer_id,
            grant=self.grant, ref=self.grant.reference,
        )
        arguments.update(changes)
        return self.dispatch.ready(**arguments)

    def capture(self, raw=None, **changes):
        arguments = {"observed": self.observed}
        arguments.update(changes)
        return self.dispatch.capture(self.raw if raw is None else raw, **arguments)


class OrdinaryFirstDispatchTests(_FirstWorkerFixture, unittest.TestCase):
    def setUp(self):
        self.effects = [
            self.enterContext(patch.object(owner, name, side_effect=AssertionError("unexpected external effect")))
            for owner, name in (
                (PreparedRouteGrant, "dispatch_once"),
                (PreparedRouteGrant, "project_launch"),
                (PreparedRouteGrant, "for_open_slot"),
                (socket, "socket"),
                (os, "open"),
            )
        ]
        for effect in self.effects:
            self.addCleanup(effect.assert_not_called)

    def make_dispatch(self, kind="google", mode=DiscoveryUiMode.FULL, *, prompt=None, exposure=False):
        composed, approval, submitted = self.make_composed(kind, mode, prompt=prompt)
        if exposure:
            hold = ExposureHoldSummary("model-exposure", 1, 1, "c" * 64)
            binding = replace(approval.binding, exposure_digest=hold.digest)
            admitted = tuple(
                replace(item, exposure_hold=hold) if item.spec.scoped_id == binding.scoped_id else item
                for item in approval.plan.admitted
            )
            plan = replace(approval.plan, admitted=admitted, acknowledged_digests={hold.scope_id: hold.digest})
            approval = replace(approval, binding=binding, plan=plan)
        return _FirstDispatchCase(
            composed, approval, submitted, self.make_worker_target(), self.wire(self.request_body()),
        )

    def assert_refuses(self, operation, *args, **kwargs):
        with self.assertRaisesRegex(ProviderIntegrityError, "^ordinary_first_dispatch_refused$") as caught:
            operation(*args, **kwargs)
        self.assertIsNone(caught.exception.__cause__)
        return caught.exception

    def assert_closed(self, case):
        self.assertIs(case.dispatch._state, first_dispatch._Status.CLOSED)
        self.assert_refuses(case.capture)
        self.assert_refuses(case.ready)
        case.dispatch.close()

    def run_bounded(self, operation):
        failures = []

        def run():
            try:
                operation()
            except BaseException as error:
                failures.append(error)

        thread = Thread(target=run, daemon=True)
        thread.start()
        thread.join(timeout=2)
        self.assertFalse(thread.is_alive(), "first-dispatch callback failed to complete")
        if failures:
            raise failures[0]

    def test_seals_google_and_claude_after_the_display_window_using_real_decoders(self):
        for provider, mode in (("google", DiscoveryUiMode.FULL), ("claude", DiscoveryUiMode.MINI)):
            with self.subTest(provider=provider):
                case = self.make_dispatch(provider, mode)
                take_submission = case.composed.session.take_submission
                with patch.object(case.composed.session, "take_submission", wraps=take_submission) as take, \
                        patch.object(ordinary_first_request, "lower_text_request",
                                     wraps=ordinary_first_request.lower_text_request) as google, \
                        patch.object(ordinary_first_request, "lower_stock_request",
                                     wraps=ordinary_first_request.lower_stock_request) as claude:
                    self.assertIsNone(case.start())
                    take.assert_called_once_with(case.composed.owner)
                    started = case.dispatch._state
                    self.assertIs(type(started), first_dispatch._Started)
                    self.assertEqual(repr(started), "_Started(<redacted>)")
                    self.assertIsNone(case.ready())
                    ready = case.dispatch._state
                    self.assertIs(type(ready), first_dispatch._Ready)
                    self.assertEqual(repr(ready), "_Ready(<redacted>)")
                    self.assertIsNone(case.capture())
                    selected, other = (google, claude) if provider == "google" else (claude, google)
                    selected.assert_called_once()
                    other.assert_not_called()
                sealed = case.dispatch._state
                self.assertIs(type(sealed), first_dispatch._Sealed)
                self.assertEqual(sealed.verified, VerifiedFirstWorkerRequest(
                    case.observed.request_id, case.observed.event_id, case.approval.binding,
                    case.observed.transfer_id, sha256(case.raw).hexdigest(),
                    sha256(self.prompt.encode()).hexdigest(),
                ))
                self.assertIs(sealed.grant, case.grant)
                self.assertIs(sealed.ref, case.grant.reference)
                self.assertEqual(sealed.pins, case.pins)
                self.assertEqual(sealed.prepared, case.prepared)
                self.assertEqual(set(sealed.__slots__), {"verified", "pins", "prepared", "grant", "ref"})
                for value in (case.dispatch, sealed, case.pins, case.prepared, sealed.verified):
                    self.assertEqual(repr(value), f"{type(value).__name__}(<redacted>)")
                self.assertEqual([call.args[1] for call in case.current.call_args_list],
                                 ["start", "ready", "ready", "capture"])
                for call in case.current.call_args_list:
                    pins, phase, prepared = call.args
                    self.assertEqual(pins, case.pins)
                    self.assertEqual(prepared, None if phase == "start" else case.prepared)
                self.assertEqual(case.grant_current.call_count, 2)
                case.grant.retire.assert_not_called()
                self.assert_refuses(case.capture)
                self.assert_closed(case)
                case.grant.retire.assert_called_once_with()

    def test_closing_fresh_or_started_owner_does_not_retire_a_candidate(self):
        for started in (False, True):
            with self.subTest(started=started):
                case = self.make_dispatch()
                if started:
                    case.start()
                case.dispatch.close()
                self.assert_closed(case)
                self.assert_refuses(case.start)
                case.grant.retire.assert_not_called()
                case.grant_current.assert_not_called()

    def test_phase_replay_and_out_of_order_calls_are_terminal(self):
        for stage in ("fresh-ready", "fresh-capture", "started-start", "started-capture", "ready-ready"):
            with self.subTest(stage=stage):
                before, method = stage.split("-")
                case = self.make_dispatch()
                if before != "fresh":
                    case.start()
                if before == "ready":
                    case.ready()
                self.assert_refuses(getattr(case, method))
                self.assert_closed(case)
                self.assertEqual(case.grant.retire.call_count, int(before == "ready"))

    def test_start_requires_exact_input_types_before_take(self):
        class SubstituteComposer(composer._Composer):
            def take_submission(self, _owner):
                raise AssertionError("subclass was trusted")

        for kind in ("composer", "owner", "pins", "selection", "composer-pins", "cutoff"):
            with self.subTest(kind=kind):
                case = self.make_dispatch()
                supplied = {
                    "composer": {"composer": object.__new__(SubstituteComposer)},
                    "owner": {"owner": object()},
                    "pins": {"pins": object.__new__(first_dispatch._FirstWritePins)},
                    "selection": {"pins": replace(case.pins, selection=object.__new__(OrdinarySelection))},
                    "composer-pins": {"pins": replace(case.pins, composer_pins=object.__new__(composer._Pins))},
                    "cutoff": {"pins": replace(case.pins, cutoff=object.__new__(composer._BootMoment))},
                }
                with patch.object(case.composed.session, "take_submission",
                                  wraps=case.composed.session.take_submission) as take:
                    self.assert_refuses(case.start, **supplied[kind])
                    take.assert_not_called()
                self.assert_closed(case)

    def test_start_refuses_whitespace_and_openai_before_any_preparation(self):
        for provider, prompt in (("google", b"   "), ("openai", b"literal")):
            with self.subTest(provider=provider):
                case = self.make_dispatch(provider, prompt=prompt)
                self.assert_refuses(case.start)
                self.assert_closed(case)
                case.grant_current.assert_not_called()
                case.grant.retire.assert_not_called()

    def test_start_rejects_crossed_or_duplicate_display_and_row(self):
        for variant in ("event", "display", "placement", "row", "duplicate"):
            with self.subTest(variant=variant):
                case = self.make_dispatch()
                selection = case.pins.selection
                context = selection.context
                if variant == "event":
                    changes = {"pins": replace(case.pins, selection=replace(selection, event_id="crossed"))}
                elif variant == "display":
                    changes = {"collected": replace(case.composed.collected)}
                elif variant == "placement":
                    crossed = replace(selection, context=replace(context, placement_digest="b" * 64))
                    changes = {"pins": replace(case.pins, selection=crossed)}
                elif variant == "row":
                    crossed = replace(selection, target=DiscoveryTarget("claude", "work", "shared"))
                    changes = {"pins": replace(case.pins, selection=crossed)}
                else:
                    held = case.composed.held
                    catalog = replace(held.catalog, rows=held.catalog.rows + (held.catalog.rows[0],))
                    collected = replace(held.collected, catalog=catalog)
                    changes = {"held": replace(held, collected=collected, catalog=catalog), "collected": collected}
                self.assert_refuses(case.start, **changes)
                self.assert_closed(case)

    def test_start_checks_submission_and_first_write_cutoff_exactly(self):
        for delta, valid in ((0, False), (-1, False), (285_000_000_000, True), (285_000_000_001, False)):
            with self.subTest(delta=delta):
                case = self.make_dispatch()
                cutoff = case.moment(case.submitted.nanoseconds + delta)
                pins = replace(case.pins, cutoff=cutoff)
                if valid:
                    self.assertIsNone(case.start(pins=pins))
                else:
                    self.assert_refuses(case.start, pins=pins)
                case.dispatch.close()
                case.grant.retire.assert_not_called()

    def test_start_validates_the_consumed_subscription_submission(self):
        alterations = (
            ("other-type", lambda _: object()),
            ("missing-record", lambda _: object.__new__(composer._Submission)),
            ("generation", lambda value: replace(value, render_generation=value.pins.initial_render_generation)),
            ("initial-display", lambda value: replace(value, displayed_at=value.draft_displayed_at)),
            ("draft-display", lambda value: replace(value, draft_displayed_at=value.submitted_at)),
            ("revision", lambda value: replace(value, draft=replace(value.draft, revision=True))),
            ("digest", lambda value: replace(value, draft=replace(value.draft, digest="c" * 64))),
            ("row", lambda value: replace(value, row=replace(value.row, credit=DiscoveryBilling.KNOWN_CHARGE))),
        )
        for label, alter in alterations:
            with self.subTest(label=label):
                case = self.make_dispatch()
                take = case.composed.session.take_submission
                with patch.object(case.composed.session, "take_submission", side_effect=lambda owner: alter(take(owner))):
                    self.assert_refuses(case.start)
                self.assert_closed(case)
                case.current.assert_not_called()
                case.grant.retire.assert_not_called()

    def test_start_boot_clock_cannot_predate_submit_or_cross_scope(self):
        for variant in ("submit", "cutoff", "boot", "resume", "domain", "type"):
            with self.subTest(variant=variant):
                case = self.make_dispatch()
                sample = {
                    "submit": case.moment(case.submitted.nanoseconds - 1),
                    "cutoff": case.pins.cutoff,
                    "boot": case.moment(100, boot_id="different-boot"),
                    "resume": case.moment(100, resume_epoch="different-resume"),
                    "domain": case.moment(100, domain="CLOCK_MONOTONIC"),
                    "type": case.pins.cutoff.nanoseconds,
                }
                case.samples["start"] = sample[variant]
                self.assert_refuses(case.start)
                self.assert_closed(case)
                case.grant.retire.assert_not_called()

    def test_ready_rejects_crossed_or_malformed_observation_before_calling_grant(self):
        for field, value in (
            ("request_id", "older-request"), ("event_id", "other-event"), ("discovery_placement_digest", "b" * 64),
            ("discovery_retirement_id", ""), ("retirement_receipt_sha256", "unobserved"),
            ("prepared_placement_digest", "d" * 64), ("worker_incarnation", "old-worker"),
            ("empty_generation_sha256", None),
        ):
            with self.subTest(field=field):
                case = self.make_dispatch()
                case.start()
                self.assert_refuses(case.ready, prepared=replace(case.prepared, **{field: value}))
                self.assert_closed(case)
                case.grant_current.assert_not_called()
                case.grant.retire.assert_not_called()

    def test_ready_requires_independent_ordered_retirement_and_fresh_placement_observation(self):
        for variant in ("predates-start", "equal", "not-current", "boot", "resume", "domain", "absent"):
            with self.subTest(variant=variant):
                case = self.make_dispatch()
                case.start()
                retired, prepared = case.prepared.retired_at, case.prepared.prepared_at
                comparison = {
                    "predates-start": (case.moment(99), prepared),
                    "equal": (retired, retired),
                    "not-current": (retired, case.moment(261)),
                    "boot": (retired, replace(prepared, boot_id="other-boot")),
                    "resume": (replace(retired, resume_epoch="other-resume"), prepared),
                    "domain": (replace(retired, domain="CLOCK_MONOTONIC"), prepared),
                }
                if variant == "absent":
                    observation = None
                else:
                    retired, prepared = comparison[variant]
                    observation = replace(case.prepared, retired_at=retired, prepared_at=prepared)
                self.assert_refuses(case.ready, prepared=observation)
                self.assert_closed(case)
                case.grant_current.assert_not_called()
                case.grant.retire.assert_not_called()

    def test_ready_validates_route_holder_target_and_reference_before_grant_adoption(self):
        for variant in ("approval", "binding", "plan", "target", "transfer", "grant", "ref", "cloned-ref"):
            with self.subTest(variant=variant):
                case = self.make_dispatch()
                case.start()
                binding = replace(case.approval.binding, auth_mode="api_key")
                options = {
                    "approval": {"approval": replace(case.approval, event_id="other-event")},
                    "binding": {"approval": replace(case.approval, binding=binding)},
                    "plan": {"approval": replace(case.approval, plan=replace(case.approval.plan, ui_mode="mini"))},
                    "target": {"target": replace(case.target, port=True)},
                    "transfer": {"transfer_id": "bad transfer"},
                    "grant": {"grant": object()},
                    "ref": {"ref": object.__new__(PreparedRouteGrantRef)},
                    "cloned-ref": {"ref": replace(case.grant.reference)},
                }
                self.assert_refuses(case.ready, **options[variant])
                self.assert_closed(case)
                case.grant_current.assert_not_called()
                case.grant.retire.assert_not_called()

    def test_ready_copies_approval_map_before_caller_mutation(self):
        case = self.make_dispatch(exposure=True)
        case.start()
        caller_map = case.approval.plan.acknowledged_digests
        pristine = dict(caller_map)
        case.ready()
        internal_map = case.dispatch._state.approved.approval.plan.acknowledged_digests
        self.assertIsNot(internal_map, caller_map)
        caller_map.clear()
        caller_map["new-scope"] = "d" * 64
        self.assertEqual(internal_map, pristine)
        self.assertIsNone(case.capture())
        case.dispatch.close()
        case.grant.retire.assert_called_once_with()

    def test_second_ready_sample_cannot_regress_or_expire_before_adoption(self):
        for second in (259, 500):
            with self.subTest(second=second):
                case = self.make_dispatch()
                case.start()
                case.current.side_effect = [case.moment(260), case.moment(second)]
                self.assert_refuses(case.ready)
                case.grant_current.assert_called_once_with()
                self.assert_closed(case)
                case.grant.retire.assert_not_called()

    def test_crossed_grant_binding_is_refused_without_retiring_the_candidate(self):
        case = self.make_dispatch()
        case.start()
        foreign_binding = replace(case.approval.binding, worker_incarnation="crossed-holder")
        foreign = PreparedRouteGrant(
            foreign_binding, fence=Lock(), pending_stop=Event(),
            current_binding=lambda: foreign_binding, deadline=time.monotonic() + 30,
        )
        with patch.object(foreign, "retire", wraps=foreign.retire) as retire:
            self.assert_refuses(case.ready, grant=foreign, ref=foreign.reference)
            self.assert_closed(case)
            retire.assert_not_called()
        case.grant.retire.assert_not_called()

    def test_capture_rejects_crossed_observation_and_retires_only_accepted_grant(self):
        for field in ("request_id", "event_id", "transfer_id", "binding", "request_sha256"):
            with self.subTest(field=field):
                case = self.make_dispatch()
                foreign = self.make_dispatch()
                case.start()
                case.ready()
                wrong = replace(case.approval.binding, worker_incarnation="crossed-worker")
                value = wrong if field == "binding" else "c" * 64 if field == "request_sha256" else "crossed"
                self.assert_refuses(case.capture, observed=replace(case.observed, **{field: value}))
                self.assert_closed(case)
                case.grant.retire.assert_called_once_with()
                foreign.grant.retire.assert_not_called()

    def test_capture_refuses_changed_literal_and_tools_with_self_consistent_receipts(self):
        for provider in ("google", "claude"):
            for variant in ("literal", "tools"):
                with self.subTest(provider=provider, variant=variant):
                    case = self.make_dispatch(provider)
                    case.start()
                    case.ready()
                    body = (self.request_body(self.prompt.strip()) if variant == "literal"
                            else self.request_body() | {"tools": []})
                    raw = self.wire(body)
                    observed = replace(case.observed, request_sha256=sha256(raw).hexdigest())
                    self.assert_refuses(case.capture, raw, observed=observed)
                    self.assert_closed(case)
                    case.grant.retire.assert_called_once_with()

    def test_capture_requires_current_boot_and_nonregressing_unexpired_sample(self):
        for variant in ("reverse", "equal-cutoff", "resume", "boot", "domain", "unavailable"):
            with self.subTest(variant=variant):
                case = self.make_dispatch()
                case.start()
                case.ready()
                case.samples["capture"] = {
                    "reverse": case.moment(259),
                    "equal-cutoff": case.pins.cutoff,
                    "resume": case.moment(300, resume_epoch="resumed"),
                    "boot": case.moment(300, boot_id="boot-b"),
                    "domain": case.moment(300, domain="CLOCK_MONOTONIC"),
                    "unavailable": None,
                }[variant]
                self.assert_refuses(case.capture)
                self.assert_closed(case)
                case.grant.retire.assert_called_once_with()

    def test_grant_clock_and_stop_are_independent_of_valid_first_write_clock(self):
        for variant in ("expired", "stopped"):
            with self.subTest(variant=variant):
                monotonic = Mock(return_value=10.0)
                with patch.object(prepared_route, "time", SimpleNamespace(monotonic=monotonic)):
                    case = self.make_dispatch()
                    case.start()
                    case.ready()
                    if variant == "expired":
                        monotonic.return_value = case.grant_deadline
                    else:
                        case.stop.set()
                    self.assertLess(case.samples["capture"].nanoseconds, case.pins.cutoff.nanoseconds)
                    self.assert_refuses(case.capture)
                    self.assert_closed(case)
                    case.grant_current.assert_called_once_with()
                    case.grant.retire.assert_called_once_with()

    def test_malformed_raw_request_and_observation_cannot_seal(self):
        for variant in ("bytes-subclass", "observation", "nested"):
            with self.subTest(variant=variant):
                case = self.make_dispatch()
                case.start()
                case.ready()
                if variant == "bytes-subclass":
                    class ByteImpostor(bytes):
                        pass

                    self.assert_refuses(case.capture, ByteImpostor(case.raw))
                else:
                    observation = (object.__new__(ObservedFirstWorkerRequest) if variant == "observation"
                                   else replace(case.observed, binding=object.__new__(PreparedRouteBinding)))
                    self.assert_refuses(case.capture, observed=observation)
                self.assert_closed(case)
                case.grant.retire.assert_called_once_with()

    def test_cross_thread_calls_have_no_effect_before_or_after_adoption(self):
        for adopted in (False, True):
            with self.subTest(adopted=adopted):
                case = self.make_dispatch()
                if adopted:
                    case.start()
                    case.ready()
                prior_state = case.dispatch._state
                current_calls = case.current.call_count
                grant_calls = case.grant_current.call_count

                def foreign_attempts():
                    for operation in (case.start, case.ready, case.capture, case.dispatch.close):
                        self.assert_refuses(operation)

                self.run_bounded(foreign_attempts)
                self.assertIs(case.dispatch._state, prior_state)
                self.assertEqual(case.current.call_count, current_calls)
                self.assertEqual(case.grant_current.call_count, grant_calls)
                case.grant.retire.assert_not_called()
                if adopted:
                    case.capture()
                case.dispatch.close()
                self.assertEqual(case.grant.retire.call_count, int(adopted))

    def test_initial_callbacks_recheck_pid_before_each_state_publication(self):
        parent = os.getpid()

        case = self.make_dispatch()
        take = case.composed.session.take_submission
        pid = Mock(return_value=parent)

        def drift_after_take(owner):
            result = take(owner)
            pid.return_value = parent + 1
            return result

        with patch.object(first_dispatch, "getpid", pid), \
                patch.object(case.composed.session, "take_submission", side_effect=drift_after_take):
            self.assert_refuses(case.start)
        self.assertIs(case.dispatch._state, first_dispatch._Status.FRESH)
        self.assertTrue(case.dispatch._active)

        case = self.make_dispatch()
        case.start()
        require_prepared = case.grant.require_prepared
        pid = Mock(return_value=parent)

        def drift_after_grant(*args):
            result = require_prepared(*args)
            pid.return_value = parent + 1
            return result

        with patch.object(first_dispatch, "getpid", pid), \
                patch.object(case.grant, "require_prepared", side_effect=drift_after_grant):
            self.assert_refuses(case.ready)
        self.assertIs(type(case.dispatch._state), first_dispatch._Started)
        case.grant.retire.assert_not_called()

        case = self.make_dispatch()
        case.start()
        case.ready()
        verify = first_dispatch.verify_ordinary_first_request
        pid = Mock(return_value=parent)

        def drift_after_verify(*args, **kwargs):
            result = verify(*args, **kwargs)
            pid.return_value = parent + 1
            return result

        with patch.object(first_dispatch, "getpid", pid), \
                patch.object(first_dispatch, "verify_ordinary_first_request", side_effect=drift_after_verify):
            self.assert_refuses(case.capture)
        self.assertIs(type(case.dispatch._state), first_dispatch._Ready)
        case.grant.retire.assert_not_called()

    def test_grant_reentry_does_not_reacquire_fence_even_if_nested_refusal_is_swallowed(self):
        for adopted in (False, True):
            for swallow in (False, True):
                with self.subTest(adopted=adopted, swallow=swallow):
                    self.run_bounded(lambda: self.check_grant_reentry(adopted, swallow))

    def check_grant_reentry(self, adopted, swallow):
        case = self.make_dispatch()
        case.start()
        if adopted:
            case.ready()
        nested = []

        def reenter():
            try:
                case.dispatch.close()
            except ProviderIntegrityError as error:
                nested.append(error.code)
                case.grant.retire.assert_not_called()
                if swallow:
                    return case.approval.binding
                raise
            self.fail("grant callback was allowed to close its own transaction")

        case.grant_current.side_effect = reenter
        self.assert_refuses(case.capture if adopted else case.ready)
        self.assertEqual(nested, ["ordinary_first_dispatch_refused"])
        self.assertEqual(case.fence.reacquisitions, 0)
        self.assert_closed(case)
        self.assertEqual(case.grant.retire.call_count, int(adopted))

    def test_swallowed_reentry_during_real_composer_take_is_terminal(self):
        case = self.make_dispatch()

        def owner_current(*_):
            self.assert_refuses(case.dispatch.close)
            return case.composed.now

        with patch.object(case.composed.owner, "_require_current", side_effect=owner_current):
            self.assert_refuses(case.start)
        case.current.assert_not_called()
        case.grant.retire.assert_not_called()
        self.assert_closed(case)

    def test_swallowed_currentness_reentry_cannot_commit_any_phase(self):
        for phase in ("start", "ready", "capture"):
            with self.subTest(phase=phase):
                case = self.make_dispatch()
                if phase != "start":
                    case.start()
                if phase == "capture":
                    case.ready()
                previous = case.current.call_count

                def current(_pins, actual, _prepared):
                    self.assertEqual(actual, phase)
                    self.assert_refuses(case.dispatch.close)
                    return case.samples[phase]

                case.current.side_effect = current
                self.assert_refuses(getattr(case, phase))
                self.assertEqual(case.current.call_count, previous + 1)
                self.assert_closed(case)
                self.assertEqual(case.grant.retire.call_count, int(phase == "capture"))

    def test_reentry_and_callback_failure_retires_without_exposing_context(self):
        case = self.make_dispatch()
        case.start()
        case.ready()
        private_detail = "synthetic private callback detail"

        def failing_current(*_):
            self.assert_refuses(case.dispatch.close)
            raise OSError(private_detail)

        case.current.side_effect = failing_current
        refused = self.assert_refuses(case.capture)
        self.assert_closed(case)
        case.grant.retire.assert_called_once_with()
        self.assertNotIn(private_detail, "".join(format_exception(refused)))
        self.assertTrue(refused.__suppress_context__)

    def test_retirement_interrupt_preserves_identity_without_exposing_callback_error(self):
        case = self.make_dispatch()
        case.start()
        case.ready()
        private_detail = "synthetic private currentness error"
        case.current.side_effect = OSError(private_detail)
        interrupted = KeyboardInterrupt()
        case.grant.retire.side_effect = interrupted

        with self.assertRaises(KeyboardInterrupt) as caught:
            case.capture()

        self.assertIs(caught.exception, interrupted)
        self.assert_closed(case)
        case.grant.retire.assert_called_once_with()
        self.assertNotIn(private_detail, "".join(format_exception(interrupted)))
        self.assertTrue(interrupted.__suppress_context__)

    def test_start_and_pre_adoption_interruptions_propagate_without_candidate_retirement(self):
        for phase in ("start", "ready"):
            for interrupted in (KeyboardInterrupt(), SystemExit(71)):
                with self.subTest(phase=phase, interrupt=type(interrupted)):
                    case = self.make_dispatch()
                    if phase == "ready":
                        case.start()
                        case.grant_current.side_effect = interrupted
                    else:
                        case.current.side_effect = interrupted
                    with self.assertRaises(type(interrupted)) as caught:
                        getattr(case, phase)()
                    self.assertIs(caught.exception, interrupted)
                    self.assert_closed(case)
                    case.grant.retire.assert_not_called()

    def test_capture_preserves_primary_interrupt_if_retirement_fails_or_interrupts(self):
        for primary in (KeyboardInterrupt(), SystemExit(72)):
            for secondary in (OSError("synthetic cleanup detail"), KeyboardInterrupt(), SystemExit(73)):
                with self.subTest(primary=type(primary), secondary=type(secondary)):
                    case = self.make_dispatch()
                    case.start()
                    case.ready()
                    case.current.side_effect = primary
                    case.grant.retire.side_effect = secondary
                    with self.assertRaises(type(primary)) as caught:
                        case.capture()
                    self.assertIs(caught.exception, primary)
                    self.assert_closed(case)
                    case.grant.retire.assert_called_once_with()

    def test_first_retirement_error_or_interrupt_is_terminal_without_retry(self):
        for error in (OSError("synthetic cleanup detail"), KeyboardInterrupt(), SystemExit(74)):
            with self.subTest(error=type(error)):
                case = self.make_dispatch()
                case.start()
                case.ready()
                case.grant.retire.side_effect = error
                if isinstance(error, Exception):
                    refused = self.assert_refuses(case.dispatch.close)
                    self.assertTrue(refused.__suppress_context__)
                    self.assertNotIn("synthetic cleanup detail", str(refused))
                else:
                    with self.assertRaises(type(error)) as caught:
                        case.dispatch.close()
                    self.assertIs(caught.exception, error)
                self.assert_closed(case)
                case.grant.retire.assert_called_once_with()

    def test_swallowed_retirement_reentry_cannot_report_success_or_repeat_cleanup(self):
        case = self.make_dispatch()
        case.start()
        case.ready()

        def reenter():
            self.assert_refuses(case.dispatch.close)
            PreparedRouteGrant.retire(case.grant)

        case.grant.retire.side_effect = reenter
        self.assert_refuses(case.dispatch.close)
        self.assert_closed(case)
        case.grant.retire.assert_called_once_with()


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

    def test_process_affinity_refuses_entries_before_callbacks_or_mutation(self):
        parent_pid = os.getpid()
        case = self.make_composer()
        owner_state = (case.owner._opening_attempted, case.owner._active, case.owner._reentered)
        with patch.object(composer, "getpid", return_value=parent_pid + 1), \
                patch.object(case.owner, "_consume_opening") as consume, \
                patch.object(case.owner, "_require_current") as current:
            with self.assertRaises(composer._ComposerRefused):
                case.owner.consume_opening(case.opening, selection=case.selection, pins=case.pins)
            with self.assertRaises(composer._ComposerRefused):
                case.owner.require_current(case.selection, case.pins)
            with self.assertRaises(composer._ComposerRefused):
                case.open()
        consume.assert_not_called()
        current.assert_not_called()
        self.assertEqual(
            (case.owner._opening_attempted, case.owner._active, case.owner._reentered), owner_state,
        )

        cases = []
        pending = self.make_composer()
        pending.session = pending.open()
        cases.append((pending, lambda: pending.session.display(pending.owner)))
        armed = self.make_composer()
        armed.arm()
        cases.append((armed, lambda: armed.session.edit(
            armed.owner, composer._Replace(armed.observe(), armed.draft.revision, b"foreign"),
        )))
        submitted = self.make_composer()
        submitted.arm()
        submitted.replace_prompt(b"visible")
        submitted.session.enter(submitted.owner, submitted.enter_event())
        cases.append((submitted, lambda: submitted.session.take_submission(submitted.owner)))
        closing = self.make_composer()
        closing.arm()
        cases.append((closing, lambda: closing.session.close(closing.owner)))
        closed = self.make_composer()
        closed.arm()
        closed.session.close(closed.owner)
        cases.append((closed, lambda: closed.session.close(closed.owner)))

        for owned, operation in cases:
            with self.subTest(state=owned.session._state):
                state = (
                    owned.session._state, owned.session._display_offered, owned.session._draft,
                    owned.session._submission, owned.owner._active, owned.owner._reentered,
                )
                with patch.object(composer, "getpid", return_value=parent_pid + 1), \
                        patch.object(owned.owner, "_require_current") as current:
                    with self.assertRaises(composer._ComposerRefused):
                        operation()
                current.assert_not_called()
                self.assertEqual(
                    (
                        owned.session._state, owned.session._display_offered, owned.session._draft,
                        owned.session._submission, owned.owner._active, owned.owner._reentered,
                    ),
                    state,
                )

    def test_pid_drift_after_callback_refuses_without_child_cleanup(self):
        parent_pid = os.getpid()
        for variant in ("return", "exception", "keyboard", "system-exit"):
            with self.subTest(variant=variant):
                case = self.make_composer()
                case.session = case.open()
                error = KeyboardInterrupt("primary") if variant == "keyboard" else SystemExit(7)
                process = Mock(return_value=parent_pid)

                def drift(*_):
                    process.return_value = parent_pid + 1
                    if variant == "exception":
                        raise ValueError("private callback detail")
                    if variant in ("keyboard", "system-exit"):
                        raise error
                    return case.now

                before = (case.session._state, case.session._draft, case.owner._opening_attempted)
                with patch.object(composer, "getpid", process), \
                        patch.object(case.owner, "_require_current", side_effect=drift):
                    if variant in ("keyboard", "system-exit"):
                        with self.assertRaises(type(error)) as raised:
                            case.session.display(case.owner)
                        self.assertIs(raised.exception, error)
                    else:
                        with self.assertRaisesRegex(composer._ComposerRefused, "^ordinary_composer_refused$"):
                            case.session.display(case.owner)
                    self.assertTrue(case.owner._active)
                    self.assertEqual((case.session._state, case.session._draft, case.owner._opening_attempted), before)

                # The mocked process represents the child's private copy. Restore the parent's
                # independently retained owner state before proving its original operation continues.
                case.owner._active = False
                case.owner._require_current = case.require_current
                self.assertIs(case.session.display(case.owner).draft, case.session._draft)

    def test_direct_owner_callback_pid_drift_redacts_exception_context(self):
        parent_pid = os.getpid()
        for method in ("require_current", "consume_opening"):
            with self.subTest(method=method):
                case = self.make_composer()
                process = Mock(return_value=parent_pid)

                def drift(*_):
                    process.return_value = parent_pid + 1
                    raise ValueError("private callback detail")

                callback = "_require_current" if method == "require_current" else "_consume_opening"
                with patch.object(composer, "getpid", process), patch.object(case.owner, callback, side_effect=drift):
                    if method == "require_current":
                        invoke = lambda: case.owner.require_current(case.selection, case.pins)
                    else:
                        invoke = lambda: case.owner.consume_opening(
                            case.opening, selection=case.selection, pins=case.pins,
                        )
                    with self.assertRaises(composer._ComposerRefused) as raised:
                        invoke()
                self.assertIsNone(raised.exception.__cause__)
                self.assertTrue(raised.exception.__suppress_context__)

    def test_real_forked_owner_and_closed_composer_refuse_while_parent_continues(self):
        case = self.make_composer()
        case.session = case.open()
        closed = self.make_composer()
        closed.arm()
        closed.session.close(closed.owner)
        child = os.fork()
        if child == 0:
            status = 0
            try:
                before = (case.owner._opening_attempted, case.session._state, case.session._display_offered)
                for operation in (
                    lambda: case.owner.require_current(case.selection, case.pins),
                    lambda: case.session.display(case.owner),
                    lambda: closed.session.close(closed.owner),
                ):
                    try:
                        operation()
                    except composer._ComposerRefused:
                        pass
                    else:
                        status = 1
                if before != (case.owner._opening_attempted, case.session._state, case.session._display_offered):
                    status = 2
            except BaseException:
                status = 3
            os._exit(status)
        _, wait_status = os.waitpid(child, 0)
        self.assertEqual(os.waitstatus_to_exitcode(wait_status), 0)
        self.assertIs(case.session.display(case.owner).draft, case.session._draft)
        self.assertIsNone(closed.session.close(closed.owner))

    def test_real_fork_inside_callback_preserves_parent_and_child_baseexception(self):
        for variant in ("return", "keyboard", "system-exit"):
            with self.subTest(variant=variant):
                case = self.make_composer()
                case.session = case.open()
                forked = [False]
                child = [None]
                error = KeyboardInterrupt("primary") if variant == "keyboard" else SystemExit(9)

                def fork_current(*_):
                    child[0] = os.fork()
                    if child[0] == 0:
                        forked[0] = True
                        if variant in ("keyboard", "system-exit"):
                            raise error
                        return case.now
                    try:
                        _, status = os.waitpid(child[0], 0)
                        self.assertEqual(os.waitstatus_to_exitcode(status), 0)
                    finally:
                        child[0] = None
                    return case.now

                case.owner._require_current = fork_current
                try:
                    display = case.session.display(case.owner)
                except BaseException as raised:
                    if not forked[0]:
                        raise
                    clean = case.session._state is composer._State.PENDING_DISPLAY and case.session._draft is not None
                    if variant == "return":
                        expected = type(raised) is composer._ComposerRefused
                    else:
                        expected = raised is error
                    os._exit(0 if clean and expected and case.owner._active else 4)
                if forked[0]:
                    os._exit(5)
                self.assertIs(display.draft, case.session._draft)
                self.assertFalse(case.owner._active)

    def test_real_fork_inside_opening_callback_preserves_one_use_parent_latch(self):
        case = self.make_composer()
        forked = [False]
        child = [None]

        def fork_opening(*_):
            self.assertTrue(case.owner._opening_attempted)
            child[0] = os.fork()
            if child[0] == 0:
                forked[0] = True
                return case.now
            try:
                _, status = os.waitpid(child[0], 0)
                self.assertEqual(os.waitstatus_to_exitcode(status), 0)
            finally:
                child[0] = None
            return case.now

        case.owner._consume_opening = fork_opening
        try:
            session = case.open()
        except BaseException as raised:
            if not forked[0]:
                raise
            expected = type(raised) is composer._ComposerRefused
            unchanged = case.owner._opening_attempted and case.owner._active
            os._exit(0 if expected and unchanged else 6)
        if forked[0]:
            os._exit(7)
        self.assertIs(session._owner, case.owner)
        self.assertTrue(case.owner._opening_attempted)
        self.assertFalse(case.owner._active)
        self.assertIs(session.display(case.owner).draft, session._draft)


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


class _ParentEntryCase:
    def __init__(self, connection, peer, argv, attempt_id):
        self.connection, self.peer = connection, peer
        self.argv = argv
        info = os.fstat(connection.fileno())
        self.approval = parent_entry._EntryApproval(
            parse_ordinary_launch_args(argv), attempt_id, sha256(attempt_id.encode()).hexdigest(),
            200, info.st_dev, info.st_ino,
        )
        self.current = Mock(return_value=None)
        self.stop = Event()

    def construct(self, connection=None, **overrides):
        configuration = dict(approval=self.approval, expected_attempt_id=self.approval.attempt_id,
                             stop=self.stop, require_current=self.current)
        configuration.update(overrides)
        return parent_entry._ProtectedParentEntryAttempt(
            self.connection if connection is None else connection, **configuration,
        )


class OrdinaryProtectedParentEntryTests(unittest.TestCase):
    pair = OrdinaryEntryClientTests.pair

    def setUp(self):
        clock = patch.object(transport.time, "clock_gettime_ns", return_value=100)
        self.clock = clock.start()
        self.addCleanup(clock.stop)

    def make_case(self, argv=(), attempt_id="protected-attempt"):
        return _ParentEntryCase(*self.pair(), argv, attempt_id)

    def assert_parent_error(self, error_class, operation, *args, **kwargs):
        with self.assertRaises(error_class) as raised:
            operation(*args, **kwargs)
        self.assertIs(type(raised.exception), error_class)
        self.assertTrue(raised.exception.__suppress_context__)
        self.assertNotIn("private", str(raised.exception))
        return raised.exception

    def assert_transfer_refused(self, case, attempt, error_class=parent_entry.OrdinaryParentEntryRefused, *, argv=None):
        self.assert_parent_error(error_class, self.consume, attempt, case.argv if argv is None else argv)

    @staticmethod
    def consume(attempt, argv):
        with attempt.transfer(argv) as receipt:
            return receipt

    def assert_owns_live_socket(self, case):
        self.assertGreaterEqual(case.connection.fileno(), 0)
        with self.assertRaises(BlockingIOError):
            case.peer.recv(128)

    def assert_no_packet_then_closed(self, case):
        self.assertEqual(case.connection.fileno(), -1)
        self.assertEqual(case.peer.recv(128), b"")

    def assert_quarantined(self, case, attempt):
        uncertain = parent_entry.OrdinaryParentEntryCloseUncertain
        self.assert_transfer_refused(case, attempt, uncertain)
        self.assert_parent_error(uncertain, attempt.retire)
        self.assert_parent_error(uncertain, attempt.claim_entry_attempt, case.approval.intent)

    def test_original_pair_sends_one_canonical_record_then_eof(self):
        for argv in ((), ("--no-mini",), ("--mini",), ("--provider", "claude/work")):
            with self.subTest(argv=argv):
                case = self.make_case(argv)
                attempt = case.construct()
                case.current.assert_not_called()
                fence = Lock()

                def current(approval):
                    self.assertTrue(fence.locked())
                    self.assertIs(approval, case.approval)
                    self.assert_owns_live_socket(case)

                case.current.side_effect = current
                real_close = socket.socket.close
                with patch.object(socket.socket, "close", autospec=True, side_effect=real_close) as close, \
                        patch.object(parent_entry, "transfer_ordinary_client_request",
                                     wraps=entry_client.transfer_ordinary_client_request) as client, fence:
                    self.assert_parent_error(parent_entry.OrdinaryParentEntryRefused,
                                             attempt.claim_entry_attempt, case.approval.intent)
                    with attempt.transfer(argv) as receipt:
                        self.assertIs(type(receipt), parent_entry._EntryTransferReceipt)
                        self.assertEqual(receipt.attempt_id, case.approval.attempt_id)
                        self.assertEqual(receipt.approval_sha256, case.approval.approval_sha256)
                        self.assertFalse(hasattr(receipt, "connection"))
                        for item in (attempt, case.approval, receipt):
                            self.assertNotIn(case.approval.attempt_id, repr(item))
                            self.assertNotIn(case.approval.approval_sha256, repr(item))
                        self.assertEqual(case.peer.recv(128), encode_ordinary_launch_intent(case.approval.intent))
                        self.assert_owns_live_socket(case)
                        close.assert_not_called()
                    self.assert_no_packet_then_closed(case)
                    attempt.retire()
                    self.assert_transfer_refused(case, attempt)
                    self.assert_parent_error(parent_entry.OrdinaryParentEntryRefused,
                                             attempt.claim_entry_attempt, case.approval.intent)
                    close.assert_called_once_with(case.connection)
                    client.assert_called_once_with(argv, owner=attempt, expected_attempt_id=case.approval.attempt_id)
                    self.assertIs(client.call_args.args[0], argv)
                case.current.assert_called_once_with(case.approval)

    def test_constructor_rejects_unaccepted_shape_without_callback_or_close(self):
        class EventSubclass(Event):
            pass

        case = self.make_case()
        approval = case.approval
        options = {
            "approval": (
                None, object.__new__(parent_entry._EntryApproval), replace(approval, intent=object()),
                replace(approval, intent=object.__new__(type(approval.intent))),
                replace(approval, attempt_id="bad attempt"), replace(approval, approval_sha256="G" * 64),
                replace(approval, deadline_boottime_ns=True), replace(approval, deadline_boottime_ns=0),
                replace(approval, device=True), replace(approval, device=-1), replace(approval, device=1 << 64),
                replace(approval, inode=True), replace(approval, inode=0), replace(approval, inode=1 << 64),
                replace(approval, device=approval.device + 1), replace(approval, inode=approval.inode + 1),
            ),
            "expected_attempt_id": ("another-attempt", False),
            "stop": (None, EventSubclass(), SimpleNamespace(is_set=lambda: False)),
            "require_current": (False,),
        }
        with patch.object(socket.socket, "close", autospec=True) as close, \
                patch.object(socket.socket, "setblocking", autospec=True) as setter:
            for field, candidates in options.items():
                for candidate in candidates:
                    with self.subTest(field=field, candidate_type=type(candidate).__name__):
                        self.assert_parent_error(parent_entry.OrdinaryParentEntryRefused,
                                                 case.construct, **{field: candidate})
            rejected = Mock()
            self.assert_parent_error(parent_entry.OrdinaryParentEntryRefused, case.construct, rejected)
            self.assertFalse(rejected.mock_calls)
            setter.assert_not_called()
            close.assert_not_called()
        case.current.assert_not_called()
        self.assert_owns_live_socket(case)

    def test_two_exact_same_intent_approvals_remain_distinct(self):
        first = self.make_case(attempt_id="first-attempt")
        second = self.make_case(attempt_id="second-attempt")
        self.assertEqual(first.approval.intent, second.approval.intent)
        self.assert_parent_error(parent_entry.OrdinaryParentEntryRefused, first.construct,
                                 expected_attempt_id=second.approval.attempt_id)
        self.assert_parent_error(parent_entry.OrdinaryParentEntryRefused, first.construct,
                                 approval=second.approval, expected_attempt_id=second.approval.attempt_id)
        self.assert_owns_live_socket(first)
        self.assert_owns_live_socket(second)
        first.current.assert_not_called()
        second.current.assert_not_called()
        first_receipt = self.consume(first.construct(), first.argv)
        second_receipt = self.consume(second.construct(), second.argv)
        self.assertEqual(first_receipt.attempt_id, first.approval.attempt_id)
        self.assertEqual(second_receipt.attempt_id, second.approval.attempt_id)
        self.assertNotEqual(first_receipt.approval_sha256, second_receipt.approval_sha256)
        for case in (first, second):
            self.assertEqual(case.peer.recv(128), encode_ordinary_launch_intent(case.approval.intent))
            self.assert_no_packet_then_closed(case)

    def test_bad_argv_or_wrong_intent_never_reaches_currentness_or_transport(self):
        for argv in (("--bad-option",), ("--mini",), ["--no-mini"]):
            with self.subTest(argv=argv):
                case = self.make_case()
                attempt = case.construct()
                with patch.object(parent_entry, "_retire", wraps=transport._retire) as close, \
                        patch.object(entry_client, "send_ordinary_request") as send:
                    self.assert_transfer_refused(case, attempt, argv=argv)
                    attempt.retire()
                    self.assert_transfer_refused(case, attempt)
                    close.assert_called_once_with(case.connection)
                    send.assert_not_called()
                case.current.assert_not_called()
                self.assert_no_packet_then_closed(case)

    def test_stopped_revoked_or_expired_claim_retires_without_sending(self):
        for stage in ("stop before", "deadline before", "clock missing", "callback refused", "callback non-None",
                      "stop after", "deadline after", "clock rewinds"):
            with self.subTest(stage=stage):
                self.clock.return_value = 100
                case = self.make_case()
                attempt = case.construct()

                def current(_approval):
                    if stage == "callback refused":
                        raise OSError("private authority unavailable")
                    if stage == "callback non-None":
                        return False
                    if stage == "stop after":
                        case.stop.set()
                    if stage == "deadline after":
                        self.clock.return_value = case.approval.deadline_boottime_ns
                    if stage == "clock rewinds":
                        self.clock.return_value = 99
                    return None

                case.current.side_effect = current
                if stage == "stop before":
                    case.stop.set()
                elif stage == "deadline before":
                    self.clock.return_value = case.approval.deadline_boottime_ns
                clock_patch = {"side_effect": OSError("private clock failure")} if stage == "clock missing" else {}
                with patch.object(parent_entry, "_sample", wraps=transport._sample, **clock_patch), \
                        patch.object(parent_entry, "_retire", wraps=transport._retire) as close, \
                        patch.object(entry_client, "send_ordinary_request") as send:
                    self.assert_transfer_refused(case, attempt)
                    close.assert_called_once_with(case.connection)
                    send.assert_not_called()
                self.assertEqual(case.current.call_count, int(stage not in ("stop before", "deadline before", "clock missing")))
                self.assert_no_packet_then_closed(case)

    def test_constructor_proves_socket_mode_and_descriptor_stability(self):
        case = self.make_case()
        original_fd = case.connection.fileno()
        info = os.fstat(original_fd)
        real_fileno = socket.socket.fileno
        changed_mode = SimpleNamespace(st_mode=0, st_dev=info.st_dev, st_ino=info.st_ino)
        with patch.object(parent_entry.os, "fstat", return_value=changed_mode), \
                patch.object(parent_entry, "_retire") as close:
            self.assert_parent_error(parent_entry.OrdinaryParentEntryRefused, case.construct)
            close.assert_not_called()
        association_changed = False

        def fstat(fd):
            nonlocal association_changed
            self.assertEqual(fd, original_fd)
            association_changed = True
            return info

        def fileno(endpoint):
            if endpoint is case.connection and association_changed:
                return real_fileno(case.peer)
            return real_fileno(endpoint)

        with patch.object(parent_entry.os, "fstat", side_effect=fstat), \
                patch.object(socket.socket, "fileno", fileno), \
                patch.object(parent_entry, "_retire") as close:
            self.assert_parent_error(parent_entry.OrdinaryParentEntryRefused, case.construct)
            close.assert_not_called()
        self.assertTrue(association_changed)
        case.current.assert_not_called()
        self.assert_owns_live_socket(case)

    def test_construct_interruption_keeps_original_custody_and_hides_context(self):
        case = self.make_case()
        primary = KeyboardInterrupt("constructor")

        def interrupt(*args):
            try:
                raise OSError("private original descriptor")
            except OSError:
                raise primary

        with patch.object(parent_entry, "_connection_fd", side_effect=interrupt), \
                patch.object(parent_entry, "_retire") as close:
            with self.assertRaises(KeyboardInterrupt) as raised:
                case.construct()
        self.assertIs(raised.exception, primary)
        self.assertTrue(primary.__suppress_context__)
        close.assert_not_called()
        case.current.assert_not_called()
        self.assert_owns_live_socket(case)

    def test_identity_drift_before_export_quarantines_without_touching_a_socket(self):
        case = self.make_case()
        attempt = case.construct()
        original_fd = case.connection.fileno()
        real_fstat = os.fstat

        def fstat(fd):
            info = real_fstat(fd)
            if fd == original_fd and case.current.called:
                return SimpleNamespace(st_mode=info.st_mode, st_dev=info.st_dev, st_ino=info.st_ino + 1)
            return info

        with patch.object(parent_entry.os, "fstat", side_effect=fstat), \
                patch.object(parent_entry, "_retire") as close, \
                patch.object(entry_client, "send_ordinary_request") as send, \
                patch.object(socket.socket, "setblocking", autospec=True) as setter:
            self.assert_transfer_refused(case, attempt, parent_entry.OrdinaryParentEntryCloseUncertain)
            self.assert_parent_error(parent_entry.OrdinaryParentEntryCloseUncertain, attempt.retire)
            self.assert_transfer_refused(case, attempt, parent_entry.OrdinaryParentEntryCloseUncertain)
            close.assert_not_called()
            send.assert_not_called()
            setter.assert_not_called()
        case.current.assert_called_once_with(case.approval)
        self.assert_owns_live_socket(case)

    def test_owned_socket_shape_drift_can_still_close_the_exact_original(self):
        case = self.make_case()
        attempt = case.construct()
        case.current.side_effect = lambda _approval: case.connection.setblocking(True)
        with patch.object(parent_entry, "_retire", wraps=transport._retire) as close, \
                patch.object(entry_client, "send_ordinary_request") as send:
            self.assert_transfer_refused(case, attempt)
            close.assert_called_once_with(case.connection)
            send.assert_not_called()
        self.assert_no_packet_then_closed(case)

    def test_foreign_thread_and_pid_are_inert_before_original_owner_uses_attempt(self):
        case = self.make_case()
        attempt = case.construct()
        operations = (
            (attempt.claim_entry_attempt, (case.approval.intent,)), (attempt.retire, ()),
            (self.consume, (attempt, case.argv)),
        )
        with patch.object(parent_entry, "_retire") as close, \
                patch.object(parent_entry, "transfer_ordinary_client_request") as client:
            with ThreadPoolExecutor(max_workers=1) as executor:
                for operation, args in operations:
                    executor.submit(self.assert_parent_error, parent_entry.OrdinaryParentEntryRefused,
                                    operation, *args).result(timeout=5)
            with patch.object(parent_entry.os, "getpid", return_value=os.getpid() + 1):
                for operation, args in operations:
                    self.assert_parent_error(parent_entry.OrdinaryParentEntryRefused, operation, *args)
            close.assert_not_called()
            client.assert_not_called()
        case.current.assert_not_called()
        self.assert_owns_live_socket(case)
        self.consume(attempt, case.argv)
        self.assertEqual(case.peer.recv(128), encode_ordinary_launch_intent(case.approval.intent))
        self.assert_no_packet_then_closed(case)

    def test_copied_process_cannot_export_or_close_after_callback(self):
        for primary in (None, KeyboardInterrupt("synthetic copied caller")):
            with self.subTest(primary=type(primary).__name__):
                case = self.make_case()
                attempt = case.construct()
                with patch.object(parent_entry.os, "getpid", return_value=os.getpid()) as pid, \
                        patch.object(parent_entry, "_retire") as close, \
                        patch.object(entry_client, "send_ordinary_request") as send:
                    original_pid = pid.return_value

                    def current(_approval):
                        pid.return_value = original_pid + 1
                        if primary is not None:
                            raise primary

                    case.current.side_effect = current
                    if primary is None:
                        self.assert_transfer_refused(case, attempt, parent_entry.OrdinaryParentEntryCloseUncertain)
                    else:
                        with self.assertRaises(KeyboardInterrupt) as raised:
                            self.consume(attempt, case.argv)
                        self.assertIs(raised.exception, primary)
                        self.assertTrue(primary.__suppress_context__)
                    close.assert_not_called()
                    send.assert_not_called()
                self.assert_owns_live_socket(case)

    def test_swallowed_reentry_in_authority_check_poison_closes_once_without_send(self):
        for action in ("claim", "retire", "transfer"):
            with self.subTest(action=action):
                case = self.make_case()
                attempt = case.construct()
                operation, args = {
                    "claim": (attempt.claim_entry_attempt, (case.approval.intent,)), "retire": (attempt.retire, ()),
                    "transfer": (self.consume, (attempt, case.argv)),
                }[action]

                def current(_approval):
                    try:
                        raise ValueError("private reentrant context")
                    except ValueError:
                        self.assert_parent_error(parent_entry.OrdinaryParentEntryRefused, operation, *args)
                    self.assert_owns_live_socket(case)

                case.current.side_effect = current
                with patch.object(parent_entry, "_retire", wraps=transport._retire) as close, \
                        patch.object(entry_client, "send_ordinary_request") as send:
                    self.assert_transfer_refused(case, attempt)
                    close.assert_called_once_with(case.connection)
                    send.assert_not_called()
                case.current.assert_called_once_with(case.approval)
                self.assert_no_packet_then_closed(case)


    def test_pre_export_failure_or_interrupt_has_one_parent_close(self):
        for location in ("driver", "authority"):
            for error in (OSError("private dependency problem"), KeyboardInterrupt("synthetic interrupt")):
                with self.subTest(location=location, error=type(error).__name__):
                    case = self.make_case()
                    attempt = case.construct()

                    def fail(*args, **kwargs):
                        try:
                            raise ValueError("private prior context")
                        except ValueError:
                            raise error

                    driver = entry_client.transfer_ordinary_client_request
                    if location == "driver":
                        driver = fail
                    else:
                        case.current.side_effect = fail
                    with patch.object(parent_entry, "transfer_ordinary_client_request", side_effect=driver), \
                            patch.object(parent_entry, "_retire", wraps=transport._retire) as close, \
                            patch.object(entry_client, "send_ordinary_request") as send:
                        if isinstance(error, Exception):
                            self.assert_transfer_refused(case, attempt)
                        else:
                            with self.assertRaises(KeyboardInterrupt) as raised:
                                self.consume(attempt, case.argv)
                            self.assertIs(raised.exception, error)
                            self.assertTrue(error.__suppress_context__)
                        attempt.retire()
                        close.assert_called_once_with(case.connection)
                        send.assert_not_called()
                    self.assert_no_packet_then_closed(case)

    def test_pre_export_cleanup_interrupt_discards_context_and_quarantines(self):
        for original in (ValueError("private driver rejection"), SystemExit("synthetic driver stop")):
            with self.subTest(original=type(original).__name__):
                case = self.make_case()
                attempt = case.construct()
                cleanup = KeyboardInterrupt("secondary cleanup")
                primary = cleanup if isinstance(original, Exception) else original
                with patch.object(parent_entry, "transfer_ordinary_client_request", side_effect=original), \
                        patch.object(parent_entry, "_retire", side_effect=cleanup) as close:
                    with self.assertRaises(type(primary)) as raised:
                        self.consume(attempt, case.argv)
                    self.assertIs(raised.exception, primary)
                    self.assertTrue(primary.__suppress_context__)
                    self.assert_quarantined(case, attempt)
                    close.assert_called_once_with(case.connection)
                self.assert_owns_live_socket(case)

    def test_interrupt_at_export_preserves_primary_and_never_recloses(self):
        for close_inner in (False, True):
            with self.subTest(close_inner=close_inner):
                case = self.make_case()
                attempt = case.construct()
                primary = KeyboardInterrupt("export")

                def client(argv, *, owner, expected_attempt_id):
                    claim = owner.claim_entry_attempt(parse_ordinary_launch_args(argv))
                    self.assertIs(claim.connection, case.connection)
                    self.assertIs(claim.intent, case.approval.intent)
                    self.assertEqual(claim.attempt_id, expected_attempt_id)
                    self.assertEqual(claim.deadline_boottime_ns, case.approval.deadline_boottime_ns)
                    if close_inner:
                        claim.connection.close()
                    try:
                        raise OSError("private claim return context")
                    except OSError:
                        raise primary

                real_close = socket.socket.close
                with patch.object(parent_entry, "transfer_ordinary_client_request", side_effect=client) as drive, \
                        patch.object(socket.socket, "close", autospec=True, side_effect=real_close) as close, \
                        patch.object(entry_client, "send_ordinary_request") as send:
                    with self.assertRaises(KeyboardInterrupt) as raised:
                        self.consume(attempt, case.argv)
                    self.assertIs(raised.exception, primary)
                    self.assertTrue(primary.__suppress_context__)
                    self.assert_quarantined(case, attempt)
                    drive.assert_called_once()
                    send.assert_not_called()
                    if close_inner:
                        close.assert_called_once_with(case.connection)
                        self.assert_no_packet_then_closed(case)
                    else:
                        close.assert_not_called()
                        self.assert_owns_live_socket(case)

    def test_native_send_failure_and_interrupt_never_trigger_parent_close(self):
        for error in (OSError("private send detail"), KeyboardInterrupt("native send")):
            with self.subTest(error=type(error).__name__):
                case = self.make_case()
                attempt = case.construct()
                native = Mock(side_effect=error)
                real_close = socket.socket.close
                with patch.object(transport, "_native_calls", return_value=(native, None)), \
                        patch.object(socket.socket, "close", autospec=True, side_effect=real_close) as close, \
                        patch.object(parent_entry, "_retire") as outer_close:
                    if isinstance(error, Exception):
                        self.assert_transfer_refused(case, attempt, parent_entry.OrdinaryParentEntryTransferUncertain)
                        attempt.retire()
                        self.assert_transfer_refused(case, attempt)
                    else:
                        with self.assertRaises(KeyboardInterrupt) as raised:
                            self.consume(attempt, case.argv)
                        self.assertIs(raised.exception, error)
                        self.assertTrue(error.__suppress_context__)
                        self.assert_quarantined(case, attempt)
                    outer_close.assert_not_called()
                    close.assert_called_once_with(case.connection)
                    native.assert_called_once()
                self.assert_no_packet_then_closed(case)

    def test_exported_typed_errors_need_independent_closure_corroboration(self):
        variants = (
            (entry_client.OrdinaryEntryClientRefused, parent_entry.OrdinaryParentEntryRefused, "closed"),
            (entry_client.OrdinaryEntryClientTransferUncertain, parent_entry.OrdinaryParentEntryTransferUncertain, "closed"),
            (entry_client.OrdinaryEntryClientRefused, parent_entry.OrdinaryParentEntryCloseUncertain, "live"),
            (entry_client.OrdinaryEntryClientTransferUncertain, parent_entry.OrdinaryParentEntryCloseUncertain, "readback lost"),
            (entry_client.OrdinaryEntryClientCloseUncertain, parent_entry.OrdinaryParentEntryCloseUncertain, "closed"),
            (ValueError, parent_entry.OrdinaryParentEntryCloseUncertain, "live"),
        )
        for client_error, parent_error, state in variants:
            with self.subTest(error=client_error.__name__, state=state):
                case = self.make_case()
                attempt = case.construct()
                exported = False
                real_fileno = socket.socket.fileno

                def client(argv, *, owner, expected_attempt_id):
                    nonlocal exported
                    claimed = owner.claim_entry_attempt(parse_ordinary_launch_args(argv))
                    if state != "live":
                        claimed.connection.close()
                    exported = True
                    raise client_error()

                def fileno(endpoint):
                    if endpoint is case.connection and exported and state == "readback lost":
                        raise OSError("private close observation failure")
                    return real_fileno(endpoint)

                with patch.object(parent_entry, "transfer_ordinary_client_request", side_effect=client), \
                        patch.object(socket.socket, "fileno", fileno), \
                        patch.object(parent_entry, "_retire") as close:
                    self.assert_transfer_refused(case, attempt, parent_error)
                    if parent_error is parent_entry.OrdinaryParentEntryCloseUncertain:
                        self.assert_quarantined(case, attempt)
                    else:
                        attempt.retire()
                        self.assert_transfer_refused(case, attempt)
                    close.assert_not_called()
                if state == "live":
                    self.assert_owns_live_socket(case)
                else:
                    self.assert_no_packet_then_closed(case)

    def test_interruption_during_exported_close_corroboration_never_recloses(self):
        case = self.make_case()
        attempt = case.construct()
        primary = KeyboardInterrupt("synthetic corroboration stop")
        exported = False
        real_fileno = socket.socket.fileno

        def client(argv, *, owner, expected_attempt_id):
            nonlocal exported
            claim = owner.claim_entry_attempt(parse_ordinary_launch_args(argv))
            claim.connection.close()
            exported = True
            raise entry_client.OrdinaryEntryClientRefused()

        def fileno(endpoint):
            if endpoint is case.connection and exported:
                raise primary
            return real_fileno(endpoint)

        with patch.object(parent_entry, "transfer_ordinary_client_request", side_effect=client), \
                patch.object(socket.socket, "fileno", fileno), patch.object(parent_entry, "_retire") as close:
            with self.assertRaises(KeyboardInterrupt) as raised:
                self.consume(attempt, case.argv)
            self.assertIs(raised.exception, primary)
            self.assertTrue(primary.__suppress_context__)
            self.assert_quarantined(case, attempt)
            close.assert_not_called()
        self.assert_no_packet_then_closed(case)

    def test_returned_result_without_a_claim_closes_retained_owner_socket(self):
        case = self.make_case()
        attempt = case.construct()
        fake_success = entry_client.TransferredOrdinaryClientRequest(case.connection, case.approval.attempt_id)
        with patch.object(parent_entry, "transfer_ordinary_client_request", return_value=fake_success), \
                patch.object(parent_entry, "_retire", wraps=transport._retire) as close:
            self.assert_transfer_refused(case, attempt)
            close.assert_called_once_with(case.connection)
        case.current.assert_not_called()
        self.assert_no_packet_then_closed(case)

    def test_exact_returned_type_socket_attempt_and_live_identity_are_required(self):
        for field in ("duck type", "missing fields", "foreign socket", "crossed attempt", "closed original", "changed fd"):
            with self.subTest(field=field):
                case = self.make_case()
                foreign, _ = self.pair()
                attempt = case.construct()
                sent = False
                real_check = parent_entry._connection_fd
                real_close = socket.socket.close

                def client(argv, *, owner, expected_attempt_id):
                    nonlocal sent
                    result = entry_client.transfer_ordinary_client_request(
                        argv, owner=owner, expected_attempt_id=expected_attempt_id,
                    )
                    sent = True
                    if field == "closed original":
                        case.connection.close()
                    candidates = {
                        "duck type": SimpleNamespace(connection=case.connection, attempt_id=expected_attempt_id),
                        "missing fields": object.__new__(entry_client.TransferredOrdinaryClientRequest),
                        "foreign socket": replace(result, connection=foreign),
                        "crossed attempt": replace(result, attempt_id="another-valid-attempt"),
                    }
                    return candidates.get(field, result)

                def descriptor(connection, deadline):
                    if sent and field == "changed fd":
                        return foreign.fileno()
                    return real_check(connection, deadline)

                with patch.object(parent_entry, "transfer_ordinary_client_request", side_effect=client) as drive, \
                        patch.object(parent_entry, "_connection_fd", side_effect=descriptor), \
                        patch.object(socket.socket, "close", autospec=True, side_effect=real_close) as close, \
                        patch.object(socket.socket, "setblocking", autospec=True) as setter:
                    self.assert_transfer_refused(case, attempt, parent_entry.OrdinaryParentEntryCloseUncertain)
                    self.assert_quarantined(case, attempt)
                    drive.assert_called_once()
                    setter.assert_not_called()
                    if field == "closed original":
                        close.assert_called_once_with(case.connection)
                    else:
                        close.assert_not_called()
                self.assertTrue(sent)
                self.assertGreaterEqual(foreign.fileno(), 0)
                self.assertEqual(case.peer.recv(128), encode_ordinary_launch_intent(case.approval.intent))
                if field == "closed original":
                    self.assert_no_packet_then_closed(case)
                else:
                    self.assert_owns_live_socket(case)

    def test_interruption_between_success_and_readoption_preserves_uncertain_custody(self):
        case = self.make_case()
        attempt = case.construct()
        primary = SystemExit("interrupted return")
        returned = False
        real_check = parent_entry._connection_fd

        def client(argv, *, owner, expected_attempt_id):
            nonlocal returned
            result = entry_client.transfer_ordinary_client_request(
                argv, owner=owner, expected_attempt_id=expected_attempt_id,
            )
            returned = True
            return result

        def descriptor(connection, deadline):
            if returned:
                try:
                    raise OSError("private re-adoption readback")
                except OSError:
                    raise primary
            return real_check(connection, deadline)

        with patch.object(parent_entry, "transfer_ordinary_client_request", side_effect=client), \
                patch.object(parent_entry, "_connection_fd", side_effect=descriptor), \
                patch.object(parent_entry, "_retire") as close:
            with self.assertRaises(SystemExit) as raised:
                self.consume(attempt, case.argv)
            self.assertIs(raised.exception, primary)
            self.assertTrue(primary.__suppress_context__)
            self.assert_quarantined(case, attempt)
            close.assert_not_called()
        self.assertEqual(case.peer.recv(128), encode_ordinary_launch_intent(case.approval.intent))
        self.assert_owns_live_socket(case)

    def test_late_or_stopped_after_real_send_is_possible_send_and_single_close(self):
        for stop_after in (False, True):
            with self.subTest(stop_after=stop_after):
                self.clock.return_value = 100
                case = self.make_case()
                attempt = case.construct()

                def client(argv, *, owner, expected_attempt_id):
                    result = entry_client.transfer_ordinary_client_request(
                        argv, owner=owner, expected_attempt_id=expected_attempt_id,
                    )
                    if stop_after:
                        case.stop.set()
                    else:
                        self.clock.return_value = case.approval.deadline_boottime_ns
                    return result

                with patch.object(parent_entry, "transfer_ordinary_client_request", side_effect=client) as drive, \
                        patch.object(parent_entry, "_retire", wraps=transport._retire) as close:
                    self.assert_transfer_refused(case, attempt, parent_entry.OrdinaryParentEntryTransferUncertain)
                    attempt.retire()
                    self.assert_transfer_refused(case, attempt)
                    close.assert_called_once_with(case.connection)
                    drive.assert_called_once()
                self.assertEqual(case.peer.recv(128), encode_ordinary_launch_intent(case.approval.intent))
                self.assert_no_packet_then_closed(case)

    def test_interruption_after_receipt_construction_retires_verified_adopted_socket(self):
        case = self.make_case()
        attempt = case.construct()
        original_receipt = parent_entry._EntryTransferReceipt
        primary = KeyboardInterrupt("before receipt can escape")
        generated = []

        def interrupted_receipt(*params):
            generated.append(original_receipt(*params))
            raise primary

        with patch.object(parent_entry, "_EntryTransferReceipt", side_effect=interrupted_receipt), \
                patch.object(parent_entry, "_retire", wraps=transport._retire) as close:
            with self.assertRaises(KeyboardInterrupt) as raised:
                self.consume(attempt, case.argv)
            self.assertIs(raised.exception, primary)
            self.assertTrue(primary.__suppress_context__)
            attempt.retire()
            close.assert_called_once_with(case.connection)
        self.assertEqual(generated, [original_receipt(case.approval.attempt_id, case.approval.approval_sha256)])
        self.assertEqual(case.peer.recv(128), encode_ordinary_launch_intent(case.approval.intent))
        self.assert_no_packet_then_closed(case)

    def test_interrupt_at_yield_boundary_never_publishes_receipt_or_leaks_owned_socket(self):
        import sys

        case = self.make_case()
        attempt = case.construct()
        manager = attempt.transfer(case.argv)
        frame = manager.gen.gi_frame
        prior_trace = sys.gettrace()
        primary = KeyboardInterrupt("synthetic yield boundary")
        observed_receipts = []

        def at_boundary(current, event, argument):
            if event == "line" and "receipt" in current.f_locals:
                observed_receipts.append(current.f_locals["receipt"])
                raise primary
            return at_boundary

        def trace(current, event, argument):
            return at_boundary if current is frame else None

        with patch.object(parent_entry, "_retire", wraps=transport._retire) as close:
            try:
                sys.settrace(trace)
                with self.assertRaises(KeyboardInterrupt) as raised:
                    with manager:
                        self.fail("interrupted attempt published a receipt")
            finally:
                sys.settrace(prior_trace)
            self.assertIs(raised.exception, primary)
            self.assertTrue(primary.__suppress_context__)
            attempt.retire()
            close.assert_called_once_with(case.connection)
        self.assertEqual(observed_receipts, [parent_entry._EntryTransferReceipt(
            case.approval.attempt_id, case.approval.approval_sha256,
        )])
        self.assertEqual(case.peer.recv(128), encode_ordinary_launch_intent(case.approval.intent))
        self.assert_no_packet_then_closed(case)

    def test_with_body_preserves_ordinary_and_primary_exceptions_with_exact_cleanup(self):
        for body_kind, close_kind in (("ordinary", "ok"), ("ordinary", "false"), ("ordinary", "interrupt"),
                                      ("primary", "ok"), ("primary", "false"), ("primary", "interrupt")):
            with self.subTest(body=body_kind, close=close_kind):
                case = self.make_case()
                attempt = case.construct()
                body = ValueError("private caller exception") if body_kind == "ordinary" else SystemExit("caller stop")
                secondary = KeyboardInterrupt("cleanup stop")
                close = Mock(wraps=transport._retire)
                if close_kind == "false":
                    close.return_value = False
                elif close_kind == "interrupt":
                    close.side_effect = secondary
                expected = type(body)
                if body_kind == "ordinary" and close_kind != "ok":
                    expected = (parent_entry.OrdinaryParentEntryCloseUncertain if close_kind == "false"
                                else KeyboardInterrupt)
                with patch.object(parent_entry, "_retire", close):
                    with self.assertRaises(expected) as raised:
                        with attempt.transfer(case.argv):
                            self.assertEqual(case.peer.recv(128), encode_ordinary_launch_intent(case.approval.intent))
                            self.assert_owns_live_socket(case)
                            raise body
                    if body_kind == "primary" or close_kind == "ok":
                        self.assertIs(raised.exception, body)
                    if expected is KeyboardInterrupt:
                        self.assertIs(raised.exception, secondary)
                    if (body_kind, close_kind) != ("ordinary", "ok"):
                        self.assertTrue(raised.exception.__suppress_context__)
                    if close_kind == "ok":
                        attempt.retire()
                        self.assert_no_packet_then_closed(case)
                    else:
                        self.assert_quarantined(case, attempt)
                        self.assert_owns_live_socket(case)
                    close.assert_called_once_with(case.connection)

    def test_reentrant_retire_does_not_close_underneath_result_body(self):
        case = self.make_case()
        attempt = case.construct()
        with patch.object(parent_entry, "_retire", wraps=transport._retire) as close:
            with attempt.transfer(case.argv):
                self.assert_parent_error(parent_entry.OrdinaryParentEntryRefused, attempt.retire)
                self.assert_transfer_refused(case, attempt)
                close.assert_not_called()
                self.assertEqual(case.peer.recv(128), encode_ordinary_launch_intent(case.approval.intent))
                self.assert_owns_live_socket(case)
            close.assert_called_once_with(case.connection)
        self.assert_no_packet_then_closed(case)

    def test_copied_process_during_result_body_cannot_close_adopted_socket(self):
        case = self.make_case()
        attempt = case.construct()
        own_pid = os.getpid()
        with patch.object(parent_entry.os, "getpid", return_value=own_pid) as pid, \
                patch.object(parent_entry, "_retire") as close:
            with self.assertRaises(parent_entry.OrdinaryParentEntryCloseUncertain) as raised:
                with attempt.transfer(case.argv):
                    pid.return_value = own_pid + 1
            self.assertTrue(raised.exception.__suppress_context__)
            close.assert_not_called()
        self.assertEqual(case.peer.recv(128), encode_ordinary_launch_intent(case.approval.intent))
        self.assert_owns_live_socket(case)

    def test_explicit_retire_checks_real_closure_and_never_retries(self):
        case = self.make_case()
        attempt = case.construct()
        with patch.object(parent_entry, "_retire", wraps=transport._retire) as close:
            self.assertIsNone(attempt.retire())
            self.assertIsNone(attempt.retire())
            self.assert_transfer_refused(case, attempt)
            close.assert_called_once_with(case.connection)
        case.current.assert_not_called()
        self.assert_no_packet_then_closed(case)

        case = self.make_case()
        attempt = case.construct()
        with patch.object(parent_entry, "_retire", return_value=True) as uncorroborated:
            self.assert_parent_error(parent_entry.OrdinaryParentEntryCloseUncertain, attempt.retire)
            self.assert_quarantined(case, attempt)
            uncorroborated.assert_called_once_with(case.connection)
        self.assert_owns_live_socket(case)


class OrdinaryInstalledClientLifecycleTests(unittest.TestCase):
    deadline = 200
    attempt_id = "installed-attempt"

    def setUp(self):
        clock = patch.object(transport.time, "clock_gettime_ns", return_value=100)
        self.clock = clock.start()
        self.addCleanup(clock.stop)

    def make_driver(self, argv=(), *, status="completed"):
        connection, peer = OrdinaryEntryClientTests.pair(self)
        intent = parse_ordinary_launch_args(argv)
        info = os.fstat(connection.fileno())
        approval = parent_entry._EntryApproval(
            intent, self.attempt_id, sha256(b"installed approval").hexdigest(),
            self.deadline, info.st_dev, info.st_ino,
        )
        scope = installed_client._InstalledEntryScope(
            connection, approval, self.attempt_id, Event(), "workspace-a", "seat-a",
            "generation-a", "boot-a", "resume-a", "0" * 64,
        )
        encoded = encode_ordinary_launch_intent(intent)
        scope = replace(scope, invocation_sha256=installed_client._invocation_digest(scope, encoded))
        completion = installed_client._TerminalCompletion(
            self.attempt_id, approval.approval_sha256, scope.invocation_sha256,
            scope.workspace_id, scope.seat_id, scope.foreground_generation,
            scope.boot_id, scope.resume_epoch, "completion-a", status, 110, "0" * 64,
        )
        completion = replace(
            completion, terminal_commitment=installed_client._terminal_digest(completion),
        )
        owner = SimpleNamespace(
            require_current=Mock(return_value=None),
            observe_terminal=Mock(return_value=completion),
            confirm_terminal=Mock(return_value=None),
        )
        return installed_client._InstalledOrdinaryClient(scope, owner), owner, scope, completion, peer

    def run_driver(self, driver, argv=()):
        with patch.object(installed_client, "_sample", side_effect=(90, 120, 130)):
            return driver.run(argv)

    def assert_installed_error(self, error_class, operation, *args):
        with self.assertRaises(error_class) as raised:
            operation(*args)
        self.assertIs(type(raised.exception), error_class)
        self.assertIsNone(raised.exception.__cause__)
        self.assertTrue(raised.exception.__suppress_context__)
        self.assertNotIn("private", str(raised.exception))
        return raised.exception

    def test_real_parent_transfer_observes_terminal_and_retires_once(self):
        for argv in ((), ("--mini",), ("--provider=claude/work",)):
            with self.subTest(argv=argv):
                driver, owner, scope, completion, peer = self.make_driver(argv)
                outcome = self.run_driver(driver, argv)
                self.assertIs(outcome, installed_client._InstalledOutcome.COMPLETED)
                self.assertEqual(installed_client._terminal_exit_status(outcome), 0)
                owner.require_current.assert_called_once_with(scope.approval)
                receipt = owner.observe_terminal.call_args.args[0]
                self.assertEqual(receipt.attempt_id, self.attempt_id)
                owner.observe_terminal.assert_called_once_with(
                    receipt, invocation_sha256=scope.invocation_sha256,
                )
                owner.confirm_terminal.assert_called_once_with(completion)
                self.assertEqual(peer.recv(128), encode_ordinary_launch_intent(scope.approval.intent))
                self.assertEqual(peer.recv(128), b"")
                self.assertEqual(scope.connection.fileno(), -1)
                self.assertEqual(repr(driver), "_InstalledOrdinaryClient(<redacted>)")
                self.assertEqual(repr(scope), "_InstalledEntryScope(<redacted>)")
                self.assertEqual(repr(completion), "_TerminalCompletion(<redacted>)")

    def test_refused_terminal_maps_to_generic_status_without_reopening(self):
        driver, _, _, _, peer = self.make_driver(status="refused")
        outcome = self.run_driver(driver)
        self.assertIs(outcome, installed_client._InstalledOutcome.REFUSED)
        self.assertEqual(installed_client._terminal_exit_status(outcome), 64)
        self.assertEqual(peer.recv(128), encode_ordinary_launch_intent(parse_ordinary_launch_args(())))
        self.assertEqual(peer.recv(128), b"")
        self.assert_installed_error(installed_client.OrdinaryInstalledClientRefused, driver.run, ())

    def test_callback_return_must_be_exact_none_before_send(self):
        driver, owner, scope, _, peer = self.make_driver()
        owner.require_current.return_value = False
        error = self.assert_installed_error(
            installed_client.OrdinaryInstalledClientRefused, self.run_driver, driver,
        )
        self.assertEqual(str(error), "ordinary_installed_client_refused")
        self.assertEqual(peer.recv(128), b"")
        self.assertEqual(scope.connection.fileno(), -1)
        owner.observe_terminal.assert_not_called()

    def test_reentrant_run_or_close_poison_before_send_and_parent_closes(self):
        for operation in ("run", "close"):
            with self.subTest(operation=operation):
                driver, owner, scope, _, peer = self.make_driver()

                def reenter(_approval):
                    target = (lambda: driver.run(())) if operation == "run" else driver.close
                    return self._swallow(target)
                owner.require_current.side_effect = reenter
                self.assert_installed_error(
                    installed_client.OrdinaryInstalledClientRefused, self.run_driver, driver,
                )
                self.assertEqual(peer.recv(128), b"")
                self.assertEqual(scope.connection.fileno(), -1)

    @staticmethod
    def _swallow(operation):
        try:
            operation()
        except installed_client.OrdinaryInstalledClientRefused:
            pass
        return None

    @unittest.skipUnless(hasattr(os, "fork"), "fork is required for copied-process coverage")
    def test_forked_child_cannot_mutate_or_close_parent_operation(self):
        driver, owner, scope, _, peer = self.make_driver()
        read_fd, write_fd = os.pipe()
        self.addCleanup(os.close, read_fd)

        def forked_close(_approval):
            child = os.fork()
            if child == 0:
                try:
                    os.close(read_fd)
                    try:
                        driver.close()
                    except installed_client.OrdinaryInstalledClientRefused:
                        os.write(write_fd, b"refused")
                    os.close(write_fd)
                except BaseException:
                    os._exit(91)
                os._exit(0)
            parent_write = write_fd
            try:
                os.close(parent_write)
                parent_write = None
                _, status = os.waitpid(child, 0)
                child = None
                self.assertEqual(os.waitstatus_to_exitcode(status), 0)
                self.assertEqual(os.read(read_fd, 16), b"refused")
            finally:
                if parent_write is not None:
                    os.close(parent_write)
                if child is not None:
                    os.waitpid(child, 0)
            return None

        owner.require_current.side_effect = forked_close
        self.assertIs(self.run_driver(driver), installed_client._InstalledOutcome.COMPLETED)
        self.assertEqual(peer.recv(128), encode_ordinary_launch_intent(scope.approval.intent))
        self.assertEqual(peer.recv(128), b"")

    def test_non_exception_control_signal_preserves_exact_identity(self):
        class ControlSignal(BaseException):
            pass

        driver, owner, scope, _, peer = self.make_driver()
        signal = ControlSignal("private control detail")
        owner.observe_terminal.side_effect = signal
        with patch.object(installed_client, "_sample", side_effect=(90,)):
            with self.assertRaises(ControlSignal) as raised:
                driver.run(())
        self.assertIs(raised.exception, signal)
        self.assertTrue(signal.__suppress_context__)
        self.assertEqual(scope.connection.fileno(), -1)
        self.assertEqual(peer.recv(128), encode_ordinary_launch_intent(scope.approval.intent))
        self.assertEqual(peer.recv(128), b"")

    def test_terminal_callbacks_and_commitments_fail_closed_after_transfer(self):
        variants = (
            ("observe", ValueError("private owner detail")),
            ("observe", object()),
            ("confirm", False),
        )
        for callback, returned in variants:
            with self.subTest(callback=callback, returned=type(returned).__name__):
                driver, owner, scope, _, peer = self.make_driver()
                target = getattr(owner, f"{callback}_terminal")
                if isinstance(returned, BaseException):
                    target.side_effect = returned
                else:
                    target.return_value = returned
                self.assert_installed_error(
                    installed_client.OrdinaryInstalledClientTerminalUncertain,
                    self.run_driver, driver,
                )
                self.assertEqual(scope.connection.fileno(), -1)
                self.assertEqual(peer.recv(128), encode_ordinary_launch_intent(scope.approval.intent))
                self.assertEqual(peer.recv(128), b"")

    def test_close_uncertainty_and_public_fileno_failure_never_look_clean(self):
        driver, _, scope, _, _ = self.make_driver()
        scope.connection.close()
        driver._phase = installed_client._Phase.TRANSFERRING
        self.assert_installed_error(
            installed_client.OrdinaryInstalledClientCloseUncertain,
            driver._ordinary_failure, parent_entry.OrdinaryParentEntryCloseUncertain(),
        )
        self.assertIs(driver._phase, installed_client._Phase.QUARANTINED)
        self.assert_installed_error(
            installed_client.OrdinaryInstalledClientCloseUncertain, driver.run, (),
        )

        for primary in (KeyboardInterrupt("private control"), ValueError("private ordinary")):
            with self.subTest(primary=type(primary).__name__):
                driver, owner, scope, _, peer = self.make_driver()
                fileno_patch = patch.object(
                    socket.socket, "fileno", autospec=True,
                    side_effect=OSError("private fileno detail"),
                )

                def fail_after_export(*_args, **_kwargs):
                    fileno_patch.start()
                    raise primary

                owner.observe_terminal.side_effect = fail_after_export
                try:
                    with patch.object(installed_client, "_sample", side_effect=(90,)):
                        if isinstance(primary, Exception):
                            self.assert_installed_error(
                                installed_client.OrdinaryInstalledClientCloseUncertain,
                                driver.run, (),
                            )
                        else:
                            with self.assertRaises(type(primary)) as raised:
                                driver.run(())
                            self.assertIs(raised.exception, primary)
                            self.assertTrue(primary.__suppress_context__)
                finally:
                    fileno_patch.stop()
                self.assertIs(driver._phase, installed_client._Phase.QUARANTINED)
                self.assertGreaterEqual(scope.connection.fileno(), 0)
                self.assertEqual(peer.recv(128), encode_ordinary_launch_intent(scope.approval.intent))

    def test_final_closure_readback_preserves_control_signal_identity(self):
        for primary in (KeyboardInterrupt("private final readback"), SystemExit(23)):
            with self.subTest(primary=type(primary).__name__):
                driver, _, scope, _, peer = self.make_driver()
                original_transfer = parent_entry._ProtectedParentEntryAttempt.transfer
                fileno_patch = patch.object(
                    socket.socket, "fileno", autospec=True, side_effect=(primary, -1),
                )
                fileno_call = None

                @contextmanager
                def interrupt_after_close(attempt, argv):
                    with original_transfer(attempt, argv) as receipt:
                        yield receipt
                    nonlocal fileno_call
                    fileno_call = fileno_patch.start()

                try:
                    with patch.object(
                        parent_entry._ProtectedParentEntryAttempt, "transfer", interrupt_after_close,
                    ), patch.object(installed_client, "_sample", side_effect=(90, 120, 130)):
                        with self.assertRaises(type(primary)) as raised:
                            driver.run(())
                    self.assertIs(raised.exception, primary)
                    self.assertTrue(primary.__suppress_context__)
                    self.assertEqual(fileno_call.call_count, 1)
                finally:
                    fileno_patch.stop()
                self.assertIs(driver._phase, installed_client._Phase.QUARANTINED)
                self.assertIs(driver._scope, scope)
                self.assertEqual(scope.connection.fileno(), -1)
                self.assertEqual(peer.recv(128), encode_ordinary_launch_intent(scope.approval.intent))
                self.assertEqual(peer.recv(128), b"")

        driver, _, scope, _, peer = self.make_driver()
        original_transfer = parent_entry._ProtectedParentEntryAttempt.transfer
        fileno_patch = patch.object(
            socket.socket, "fileno", autospec=True,
            side_effect=(OSError("private one-shot final detail"), -1),
        )
        fileno_call = None

        @contextmanager
        def fail_once_after_close(attempt, argv):
            nonlocal fileno_call
            with original_transfer(attempt, argv) as receipt:
                yield receipt
            fileno_call = fileno_patch.start()

        try:
            with patch.object(
                parent_entry._ProtectedParentEntryAttempt, "transfer", fail_once_after_close,
            ), patch.object(installed_client, "_sample", side_effect=(90, 120, 130)):
                self.assert_installed_error(
                    installed_client.OrdinaryInstalledClientCloseUncertain,
                    driver.run, (),
                )
            self.assertEqual(fileno_call.call_count, 1)
        finally:
            fileno_patch.stop()
        self.assertIs(driver._phase, installed_client._Phase.QUARANTINED)
        self.assertIs(driver._scope, scope)
        self.assertEqual(scope.connection.fileno(), -1)
        self.assertEqual(peer.recv(128), encode_ordinary_launch_intent(scope.approval.intent))
        self.assertEqual(peer.recv(128), b"")

    def test_cleanup_readback_preserves_the_active_control_signal(self):
        for primary in (ValueError("ordinary failure"), KeyboardInterrupt("first interruption")):
            with self.subTest(primary=type(primary).__name__):
                driver, _, scope, _, peer = self.make_driver()
                secondary = SystemExit(23)
                original_transfer = parent_entry._ProtectedParentEntryAttempt.transfer
                fileno_patch = patch.object(socket.socket, "fileno", autospec=True, side_effect=secondary)

                @contextmanager
                def fail_after_close(attempt, argv):
                    with original_transfer(attempt, argv) as receipt:
                        yield receipt
                    fileno_patch.start()
                    raise primary

                expected = secondary if isinstance(primary, Exception) else primary
                try:
                    with patch.object(parent_entry._ProtectedParentEntryAttempt, "transfer", fail_after_close):
                        with self.assertRaises(type(expected)) as raised:
                            self.run_driver(driver)
                    self.assertIs(raised.exception, expected)
                    self.assertTrue(expected.__suppress_context__)
                finally:
                    fileno_patch.stop()
                self.assertIs(driver._phase, installed_client._Phase.QUARANTINED)
                self.assertIs(driver._scope, scope)
                self.assertEqual(scope.connection.fileno(), -1)
                self.assertEqual(peer.recv(128), encode_ordinary_launch_intent(scope.approval.intent))
                self.assertEqual(peer.recv(128), b"")

    def test_interrupted_foreign_readback_cannot_quarantine_the_owner(self):
        driver, _, scope, _, _ = self.make_driver()
        interruption = KeyboardInterrupt("interrupted closure readback")
        creator = os.getpid()
        with patch.object(installed_client, "getpid", side_effect=(creator, creator + 1)), patch.object(
            socket.socket, "fileno", autospec=True, side_effect=interruption,
        ):
            with self.assertRaises(KeyboardInterrupt) as raised:
                driver._known_closed()
        self.assertIs(raised.exception, interruption)
        self.assertTrue(interruption.__suppress_context__)
        self.assertIs(driver._phase, installed_client._Phase.FRESH)
        self.assertIs(driver._scope, scope)
        self.assertGreaterEqual(scope.connection.fileno(), 0)

        driver, _, _, _, _ = self.make_driver()
        self.assert_installed_error(
            installed_client.OrdinaryInstalledClientCloseUncertain,
            driver._require_final_closed,
        )
        driver, _, _, _, _ = self.make_driver()
        with patch.object(
            socket.socket, "fileno", autospec=True, side_effect=OSError("private final detail"),
        ):
            self.assert_installed_error(
                installed_client.OrdinaryInstalledClientCloseUncertain,
                driver._require_final_closed,
            )

    def test_final_closure_foreign_callers_never_mutate_creator_state(self):
        driver, _, scope, _, _ = self.make_driver()
        driver._phase = installed_client._Phase.RETIRING
        with ThreadPoolExecutor(max_workers=1) as pool:
            future = pool.submit(driver._require_final_closed)
            with self.assertRaises(installed_client.OrdinaryInstalledClientRefused):
                future.result()
        self.assertIs(driver._phase, installed_client._Phase.RETIRING)

        own_pid = os.getpid()
        with patch.object(installed_client, "getpid", return_value=own_pid) as pid:
            def drift_after_readback(*_args):
                pid.return_value = own_pid + 1
                return -1

            with patch.object(socket.socket, "fileno", autospec=True, side_effect=drift_after_readback):
                self.assert_installed_error(
                    installed_client.OrdinaryInstalledClientRefused,
                    driver._require_final_closed,
                )
        self.assertIs(driver._phase, installed_client._Phase.RETIRING)
        self.assertIs(driver._scope, scope)

        for primary in (OSError("private foreign readback"), KeyboardInterrupt("foreign stop")):
            with self.subTest(primary=type(primary).__name__):
                driver, _, scope, _, _ = self.make_driver()
                driver._phase = installed_client._Phase.RETIRING
                with patch.object(installed_client, "getpid", return_value=own_pid) as pid:
                    def foreign_failure(*_args):
                        pid.return_value = own_pid + 1
                        raise primary

                    with patch.object(
                        socket.socket, "fileno", autospec=True, side_effect=foreign_failure,
                    ):
                        if isinstance(primary, Exception):
                            self.assert_installed_error(
                                installed_client.OrdinaryInstalledClientRefused,
                                driver._require_final_closed,
                            )
                        else:
                            with self.assertRaises(KeyboardInterrupt) as raised:
                                driver._require_final_closed()
                            self.assertIs(raised.exception, primary)
                            self.assertTrue(primary.__suppress_context__)
                self.assertIs(driver._phase, installed_client._Phase.RETIRING)
                self.assertIs(driver._scope, scope)

    def test_final_closure_readback_reentry_cannot_publish_success(self):
        driver, _, scope, _, peer = self.make_driver()
        original_transfer = parent_entry._ProtectedParentEntryAttempt.transfer
        fileno_patch = None

        def reenter_on_readback(*_args):
            self._swallow(driver.close)
            return -1

        @contextmanager
        def reentrant_after_close(attempt, argv):
            nonlocal fileno_patch
            with original_transfer(attempt, argv) as receipt:
                yield receipt
            fileno_patch = patch.object(
                socket.socket, "fileno", autospec=True, side_effect=reenter_on_readback,
            )
            fileno_patch.start()

        try:
            with patch.object(
                parent_entry._ProtectedParentEntryAttempt, "transfer", reentrant_after_close,
            ), patch.object(installed_client, "_sample", side_effect=(90, 120, 130)):
                self.assert_installed_error(
                    installed_client.OrdinaryInstalledClientTerminalUncertain,
                    driver.run, (),
                )
        finally:
            if fileno_patch is not None:
                fileno_patch.stop()
        self.assertTrue(driver._poisoned)
        self.assertIs(driver._phase, installed_client._Phase.CLOSED)
        self.assertIsNone(driver._scope)
        self.assertEqual(scope.connection.fileno(), -1)
        self.assertEqual(peer.recv(128), encode_ordinary_launch_intent(scope.approval.intent))
        self.assertEqual(peer.recv(128), b"")

    @unittest.skipUnless(hasattr(os, "fork"), "fork is required for confirmation-copy coverage")
    def test_fork_during_confirmation_sample_cannot_advance_copied_driver(self):
        driver, _, scope, _, peer = self.make_driver()
        owner_pid = os.getpid()
        read_fd, write_fd = os.pipe()
        child_pid = None
        samples = iter((90, 120))

        def fork_on_confirm(_deadline):
            nonlocal child_pid
            try:
                return next(samples)
            except StopIteration:
                child_pid = os.fork()
                return 130

        try:
            try:
                with patch.object(installed_client, "_sample", side_effect=fork_on_confirm):
                    outcome = driver.run(())
            except BaseException as error:
                if os.getpid() != owner_pid:
                    try:
                        valid = (type(error) is installed_client.OrdinaryInstalledClientRefused
                                 and driver._phase is installed_client._Phase.CONFIRMING
                                 and driver._active and scope.connection.fileno() >= 0)
                        os.close(read_fd)
                        os.write(write_fd, b"valid" if valid else b"invalid")
                    except BaseException:
                        os._exit(91)
                    os._exit(0 if valid else 91)
                raise
            if os.getpid() != owner_pid:
                os._exit(92)
            self.assertIs(outcome, installed_client._InstalledOutcome.COMPLETED)
            os.close(write_fd)
            write_fd = None
            _, status = os.waitpid(child_pid, 0)
            child_pid = None
            self.assertEqual(os.waitstatus_to_exitcode(status), 0)
            self.assertEqual(os.read(read_fd, 16), b"valid")
            self.assertEqual(scope.connection.fileno(), -1)
            self.assertEqual(peer.recv(128), encode_ordinary_launch_intent(scope.approval.intent))
            self.assertEqual(peer.recv(128), b"")
        finally:
            if write_fd is not None:
                os.close(write_fd)
            if child_pid not in (None, 0):
                os.waitpid(child_pid, 0)
            os.close(read_fd)

    def test_pre_parent_interrupt_and_terminal_paths_clear_private_references(self):
        driver, _, scope, _, peer = self.make_driver()
        primary = SystemExit(17)
        with patch.object(installed_client, "_sample", side_effect=primary):
            with self.assertRaises(SystemExit) as raised:
                driver.run(())
        self.assertIs(raised.exception, primary)
        self.assertIs(driver._phase, installed_client._Phase.CLOSED)
        self.assertIsNone(driver._scope)
        self.assertIsNone(driver._owner)
        self.assertGreaterEqual(scope.connection.fileno(), 0)
        with self.assertRaises(BlockingIOError):
            peer.recv(128)

        driver, _, scope, _, _ = self.make_driver()
        self.assertIsNone(driver.close())
        self.assertIsNone(driver._scope)
        self.assertIsNone(driver._owner)
        self.assertGreaterEqual(scope.connection.fileno(), 0)
        self.assert_installed_error(
            installed_client.OrdinaryInstalledClientRefused, driver.run, (),
        )

        driver, _, _, _, _ = self.make_driver()
        self.assertIs(self.run_driver(driver), installed_client._InstalledOutcome.COMPLETED)
        self.assertIsNone(driver._scope)
        self.assertIsNone(driver._owner)

    def test_post_context_reentry_poison_cannot_publish_success(self):
        driver, _, scope, _, peer = self.make_driver()
        original_transfer = parent_entry._ProtectedParentEntryAttempt.transfer

        @contextmanager
        def poisoned_exit(attempt, argv):
            with original_transfer(attempt, argv) as receipt:
                yield receipt
                self._swallow(driver.close)

        with patch.object(parent_entry._ProtectedParentEntryAttempt, "transfer", poisoned_exit):
            self.assert_installed_error(
                installed_client.OrdinaryInstalledClientTerminalUncertain,
                self.run_driver, driver,
            )
        self.assertEqual(scope.connection.fileno(), -1)
        self.assertEqual(peer.recv(128), encode_ordinary_launch_intent(scope.approval.intent))
        self.assertEqual(peer.recv(128), b"")

    def test_pid_drift_during_prepare_cannot_commit_or_close_caller_socket(self):
        driver, _, scope, _, peer = self.make_driver()
        own_pid = os.getpid()
        with patch.object(installed_client, "getpid", return_value=own_pid) as pid:
            def drift(_deadline):
                pid.return_value = own_pid + 1
                return 90

            with patch.object(installed_client, "_sample", side_effect=drift):
                self.assert_installed_error(
                    installed_client.OrdinaryInstalledClientRefused, driver.run, (),
                )
            self.assertIs(driver._phase, installed_client._Phase.FRESH)
            self.assertTrue(driver._active)
        self.assertGreaterEqual(scope.connection.fileno(), 0)
        with self.assertRaises(BlockingIOError):
            peer.recv(128)

    def test_constructor_scope_shape_and_clock_identity_are_exact(self):
        driver, owner, scope, completion, _ = self.make_driver()
        invalid_scopes = (
            replace(scope, stop=object()),
            replace(scope, workspace_id="bad id"),
            replace(scope, invocation_sha256="bad"),
            replace(scope, approval=replace(scope.approval, deadline_boottime_ns=1 << 64)),
        )
        for invalid in invalid_scopes:
            with self.subTest(invalid=repr(invalid)):
                self.assert_installed_error(
                    installed_client.OrdinaryInstalledClientRefused,
                    installed_client._InstalledOrdinaryClient, invalid, owner,
                )

        primary = KeyboardInterrupt("private constructor stop")

        class InterruptedOwner:
            def __getattribute__(self, _name):
                raise primary

        with self.assertRaises(KeyboardInterrupt) as raised:
            installed_client._InstalledOrdinaryClient(scope, InterruptedOwner())
        self.assertIs(raised.exception, primary)
        self.assertTrue(primary.__suppress_context__)
        driver.close()

        for before, observed in ((True, 120), (90, True), (90, 89), (90, self.deadline)):
            with self.subTest(before=before, observed=observed):
                self.assert_installed_error(
                    installed_client.OrdinaryInstalledClientRefused,
                    installed_client._validate_completion,
                    completion, scope, before, observed,
                )

    def test_crossed_completion_and_guard_inputs_refuse_before_later_callbacks(self):
        fields = {
            "workspace_id": "workspace-b", "seat_id": "seat-b",
            "foreground_generation": "generation-b", "boot_id": "boot-b",
            "resume_epoch": "resume-b", "approval_sha256": "a" * 64,
            "invocation_sha256": "b" * 64, "terminal_commitment": "c" * 64,
            "status": "unknown",
        }
        for field, value in fields.items():
            with self.subTest(field=field):
                driver, _, scope, completion, _ = self.make_driver()
                crossed = replace(completion, **{field: value})
                self.assert_installed_error(
                    installed_client.OrdinaryInstalledClientRefused,
                    installed_client._validate_completion, crossed, scope, 90, 120,
                )
                driver.close()

        driver, owner, scope, _, _ = self.make_driver()
        driver._phase = installed_client._Phase.TRANSFERRING
        self.assert_installed_error(
            installed_client.OrdinaryInstalledClientRefused,
            driver._guarded_require_current, replace(scope.approval),
        )
        owner.require_current.assert_not_called()
        scope.stop.set()
        self.assert_installed_error(
            installed_client.OrdinaryInstalledClientRefused,
            driver._guarded_require_current, scope.approval,
        )
        owner.require_current.assert_not_called()

        driver, owner, scope, _, _ = self.make_driver()
        driver._phase = installed_client._Phase.TRANSFERRING
        with ThreadPoolExecutor(max_workers=1) as pool:
            future = pool.submit(driver._guarded_require_current, scope.approval)
            with self.assertRaises(installed_client.OrdinaryInstalledClientRefused):
                future.result()
        owner.require_current.assert_not_called()

    def test_invalid_preconstruction_inputs_never_send_or_close_caller_socket(self):
        driver, owner, scope, _, peer = self.make_driver()
        with patch.object(parent_entry, "transfer_ordinary_client_request") as transfer:
            self.assert_installed_error(
                installed_client.OrdinaryInstalledClientRefused, driver.run, ("--unsupported",),
            )
        transfer.assert_not_called()
        owner.require_current.assert_not_called()
        self.assertGreaterEqual(scope.connection.fileno(), 0)
        with self.assertRaises(BlockingIOError):
            peer.recv(128)

    def test_explicit_close_is_idempotent_and_rejects_foreign_or_quarantined(self):
        driver, _, _, _, _ = self.make_driver()
        self.assertIsNone(driver.close())
        self.assertIsNone(driver.close())

        driver, _, _, _, _ = self.make_driver()
        with patch.object(installed_client, "getpid", return_value=os.getpid() + 1):
            self.assert_installed_error(
                installed_client.OrdinaryInstalledClientRefused, driver.close,
            )
        driver._phase = installed_client._Phase.QUARANTINED
        self.assert_installed_error(
            installed_client.OrdinaryInstalledClientCloseUncertain, driver.close,
        )

    def test_public_helpers_reject_untyped_or_crossed_values(self):
        driver, _, scope, completion, _ = self.make_driver()
        for operation, args in (
            (installed_client._terminal_exit_status, (object(),)),
            (installed_client._frame, (b"not text",)),
            (installed_client._raw_digest, ("bad",)),
            (installed_client._validate_completion, (
                replace(completion, attempt_id="crossed"), scope, 90, 120,
            )),
        ):
            with self.subTest(operation=operation.__name__):
                self.assert_installed_error(
                    installed_client.OrdinaryInstalledClientRefused, operation, *args,
                )
        driver.close()

    def test_internal_failure_mapping_covers_closed_and_uncorroborated_states(self):
        variants = (
            (installed_client._Phase.TRANSFERRING,
             parent_entry.OrdinaryParentEntryTransferUncertain(),
             installed_client.OrdinaryInstalledClientTransferUncertain),
            (installed_client._Phase.CONFIRMING,
             parent_entry.OrdinaryParentEntryCloseUncertain(),
             installed_client.OrdinaryInstalledClientCloseUncertain),
        )
        for phase, source, expected in variants:
            with self.subTest(phase=phase, source=type(source).__name__):
                driver, _, scope, _, _ = self.make_driver()
                scope.connection.close()
                driver._phase = phase
                self.assert_installed_error(expected, driver._ordinary_failure, source)

        driver, _, _, _, _ = self.make_driver()
        driver._phase = installed_client._Phase.OBSERVING
        self.assert_installed_error(
            installed_client.OrdinaryInstalledClientCloseUncertain,
            driver._ordinary_failure, ValueError("private detail"),
        )
        self.assert_installed_error(
            installed_client.OrdinaryInstalledClientCloseUncertain, driver.close,
        )
        self.assertEqual(
            str(installed_client.OrdinaryInstalledClientTransferUncertain()),
            "ordinary_installed_client_transfer_uncertain",
        )

    def test_callback_reentry_and_pid_drift_never_clear_foreign_state(self):
        driver, _, _, _, _ = self.make_driver()
        driver._callback = "outer"
        self.assert_installed_error(
            installed_client.OrdinaryInstalledClientRefused,
            driver._call, "require_current", driver._scope.approval,
        )

        driver, owner, scope, _, peer = self.make_driver()
        own_pid = os.getpid()
        with patch.object(installed_client, "getpid", return_value=own_pid) as pid:
            def drift(_approval):
                pid.return_value = own_pid + 1
                raise ValueError("private copied-process detail")

            owner.require_current.side_effect = drift
            with patch.object(installed_client, "_sample", side_effect=(90,)):
                with self.assertRaises(installed_client.OrdinaryInstalledClientRefused) as raised:
                    driver.run(())
            self.assertTrue(raised.exception.__suppress_context__)
            self.assertEqual(driver._callback, "require_current")
            self.assertTrue(driver._active)
        self.assertEqual(scope.connection.fileno(), -1)
        self.assertEqual(peer.recv(128), b"")

        class ForeignSignal(BaseException):
            pass

        driver, owner, scope, _, peer = self.make_driver()
        signal = ForeignSignal("private copied control")
        with patch.object(installed_client, "getpid", return_value=own_pid) as pid:
            def foreign_signal(_approval):
                pid.return_value = own_pid + 1
                raise signal

            owner.require_current.side_effect = foreign_signal
            with patch.object(installed_client, "_sample", side_effect=(90,)):
                with self.assertRaises(ForeignSignal) as raised:
                    driver.run(())
            self.assertIs(raised.exception, signal)
            self.assertTrue(signal.__suppress_context__)
        self.assertEqual(scope.connection.fileno(), -1)
        self.assertEqual(peer.recv(128), b"")

        driver, owner, scope, _, peer = self.make_driver()
        with patch.object(installed_client, "getpid", return_value=own_pid) as pid:
            def drift_after_return(_approval):
                pid.return_value = own_pid + 1
                return None

            owner.require_current.side_effect = drift_after_return
            with patch.object(installed_client, "_sample", side_effect=(90,)):
                with self.assertRaises(installed_client.OrdinaryInstalledClientRefused) as raised:
                    driver.run(())
            self.assertTrue(raised.exception.__suppress_context__)
        self.assertEqual(scope.connection.fileno(), -1)
        self.assertEqual(peer.recv(128), b"")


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


class _SwitchIssuer:
    """Independently owned test ledger, allocator and grant sink."""

    def __init__(self):
        self.fence = Lock()
        self.epoch = switch._HoldEpoch("canonical-authority", "ledger-incarnation", "revision-0")
        self.scope = "7" * 64
        self.aliases = {
            "claude--work": self.scope, "claude--other": self.scope,
            "google--home": self.scope, "openai--personal": self.scope,
        }
        self.writer_coverage = True
        self.holds = set()
        self.allocations = []
        self.grants = []
        self.retired = []
        self.retirement_attempts = []
        self.retirement_verified = True
        self.closed = False
        self.expected_release = None
        self.change_count = 0

    def proof(self, successor):
        with self.fence:
            scope = self.aliases[successor.binding.scoped_id]
            return switch._ScopeProof(successor, self.epoch, (scope,), self.writer_coverage, scope not in self.holds)

    def _advance_epoch(self):
        self.change_count += 1
        self.epoch = replace(self.epoch, revision=f"revision-{self.change_count}")

    def change_hold(self, scope, present):
        with self.fence:
            if present:
                self.holds.add(scope)
            else:
                self.holds.discard(scope)
            self._advance_epoch()

    def hold_for_alias(self, alias):
        with self.fence:
            self.holds.add(self.aliases[alias])
            self._advance_epoch()

    def remap_alias(self, alias, scope):
        with self.fence:
            self.aliases[alias] = scope
            self._advance_epoch()

    def lose_writer_coverage(self):
        with self.fence:
            # The authority can lose its readback before recording a new revision.
            self.writer_coverage = False

    def inject_overlap_at_same_epoch(self):
        # An inconsistent authority readback must still be refused at the sink.
        # Real publication always uses change_hold and advances the epoch.
        with self.fence:
            self.holds.add(self.scope)

    def _current(self, release):
        return (release is self.expected_release and not self.closed and self.writer_coverage
                and release.scopes.epoch == self.epoch
                and release.scopes.canonical_scopes == (self.aliases[release.successor.binding.scoped_id],)
                and not self.holds.intersection(release.scopes.canonical_scopes))

    def precheck(self, release):
        with self.fence:
            return self._current(release)

    def allocate(self, release, *, lost_reply=False):
        with self.fence:
            if not self._current(release) or self.allocations:
                self.closed = True
                return None
            allocated = release.successor.generation
            self.allocations.append(allocated)
            if lost_reply:
                self.closed = True
                return None
            return allocated

    def issue(self, release, allocation):
        with self.fence:
            if (self._current(release) and len(self.allocations) == 1
                    and allocation is self.allocations[0] and allocation is release.successor.generation):
                self.grants.append(object())
                self.closed = True
                return self.grants[0]
            if self.allocations and not self.grants and not self.retirement_attempts:
                successor = self.allocations[0]
                self.retirement_attempts.append(successor)
                if self.retirement_verified:
                    self.retired.append(successor)
                else:
                    self.holds.update(self.expected_release.scopes.canonical_scopes)
                    self._advance_epoch()
            self.closed = True
            return None


class _SwitchCase:
    def __init__(self, collected, held, selection, approval, *, submit=True, composer_cutoff=None):
        self.composer = _ComposerCase(collected, held, selection)
        self.parked_target = DiscoveryTarget("google", "home", "shared")
        if composer_cutoff is not None:
            cutoff = replace(self.composer.pins.cutoff, nanoseconds=composer_cutoff)
            self.composer.pins = replace(self.composer.pins, cutoff=cutoff)
            observation = composer._Observation(selection, self.composer.pins, self.composer.now)
            self.composer.opening = composer._Opening(observation)
        if submit:
            self.composer.arm()
            self.composer.replace_prompt(b"private prompt")
            self.composer.session.enter(self.composer.owner, self.composer.enter_event())
            self.consumed = switch._Consumed("owner-consumed-transaction",
                                            self.composer.session.take_submission(self.composer.owner))
        self.owner = self.composer.owner
        self.now = replace(self.composer.now, nanoseconds=20)
        self.pins = switch._SwitchPins(
            "foreground", "workspace", "attempt", self.composer.pins.input_epoch, "canonical-authority",
            self.generation("parked", "1" * 64, "2" * 64, grants=("old-grant",)),
            self.generation("discovery", selection.context.placement_digest, "3" * 64, keyless=True),
            replace(self.now, nanoseconds=100),
        )
        generation = replace(self.generation("successor", approval.binding.placement_digest, "4" * 64),
                             process=approval.binding.worker_incarnation)
        self.successor = switch._Successor(generation, approval.binding)
        self.ledger = _SwitchIssuer()
        self.claims = []
        self.current_override = {}
        self.read_override = None
        self.barrier = self.new_barrier()

    @staticmethod
    def generation(prefix, placement, custody, *, keyless=False, grants=()):
        return switch._Generation(
            f"{prefix}-generation", f"{prefix}-process", f"{prefix}-slot",
            None if keyless else f"{prefix}-relay", f"{prefix}-session", (f"{prefix}-endpoint",), grants,
            f"{prefix}-home", f"{prefix}-xdg", f"{prefix}-runtime", f"{prefix}-terminal",
            placement, custody, f"{prefix}-authority",
        )

    def claim(self, pins, consumed):
        if pins is not self.pins or consumed is not self.consumed or self.claims:
            return False
        self.claims.append(consumed.transaction)
        return True

    def observe(self, pins, successor):
        if self.read_override is not None:
            return self.read_override()
        proof = self.ledger.proof(successor) if successor is not None else None
        return replace(switch._Readback(pins, self.now, True, True, False, True, True, proof),
                       **self.current_override)

    def new_barrier(self, **overrides):
        arguments = dict(owner=self.owner, pins=self.pins, claim_consumed=self.claim, require_current=self.observe)
        arguments.update(overrides)
        return switch._GenerationSwitch(**arguments)

    def retirement(self, generation, start):
        moments = tuple(replace(self.now, nanoseconds=start + index) for index in range(4))
        return switch._Retirement(
            self.pins, generation, generation.retirement_authority, f"{generation.generation}-release",
            generation.custody_digest, *moments, True,
        )

    def begin(self):
        self.barrier.begin_replacement(self.owner, self.consumed)
        self.parked = self.retirement(self.pins.parked, 25)
        self.discovery = self.retirement(self.pins.switcher, 21)
        self.now = replace(self.now, nanoseconds=30)

    def finish(self, **overrides):
        observations = dict(parked=self.parked, switcher=self.discovery, successor=self.successor)
        observations.update(overrides)
        return self.barrier.finish_replacement(self.owner, **observations)


class OrdinaryGenerationSwitchTests(_OrdinarySelectionFixture, unittest.TestCase):
    def make_switch(self, kind="claude", **overrides):
        if kind != "openai":
            return _SwitchCase(*self.make_case(kind), **overrides)

        _, held, selection, approval = self.make_case(suggest=False)
        target = DiscoveryTarget("openai", "personal", "shared")
        row = DiscoveryRow(target, "openai--personal", "shared - personal",
                           DiscoveryBilling.NO_CHARGE, DiscoveryBilling.NO_CHARGE)
        catalog = replace(held.catalog, rows=(row,), exclusions=())
        raw = _encode_config(catalog)
        collected = StockDiscoveryConfig(raw, catalog)
        context = replace(selection.context, display_digest=sha256(raw).hexdigest())
        held = HeldOrdinaryDiscovery(context, collected, catalog)
        selection = replace(selection, context=context, target=target)
        registration = replace(approval.binding.registration, provider=kind, label=target.label)
        binding = replace(approval.binding, registration=registration)
        plan = replace(approval.plan, admitted=(ready(kind, target.label, (target.model,)),),
                       initial_provider_id=binding.scoped_id)
        approval = replace(approval, target=target, plan=plan, binding=binding)
        return _SwitchCase(collected, held, selection, approval, **overrides)

    def assert_switch_refused(self, call, *args, **kwargs):
        with self.assertRaisesRegex(ProviderIntegrityError, "^ordinary_generation_switch_refused$"):
            call(*args, **kwargs)

    def assert_foreign_pid_refuses_before_guard(self, barrier, call, *args):
        guard = Mock()
        guard.acquire.side_effect = AssertionError("foreign PID reached the operation guard")
        with (
            patch.object(switch, "getpid", return_value=os.getpid() + 1, create=True),
            patch.object(barrier, "_lock", guard),
        ):
            self.assert_switch_refused(call, *args)
        guard.acquire.assert_not_called()

    def test_foreign_pid_cannot_begin_or_finish_replacement_on_copied_thread(self):
        case = self.make_switch()
        claim = Mock(wraps=case.claim)
        observe = Mock(wraps=case.observe)
        case.barrier = case.new_barrier(claim_consumed=claim, require_current=observe)
        with self.subTest(operation="begin"):
            self.assert_foreign_pid_refuses_before_guard(
                case.barrier, case.barrier.begin_replacement, case.owner, case.consumed,
            )
        claim.assert_not_called()
        observe.assert_not_called()
        case.begin()
        claim.assert_called_once_with(case.pins, case.consumed)
        observe.assert_called_once_with(case.pins, None)

        with self.subTest(operation="finish"):
            self.assert_foreign_pid_refuses_before_guard(case.barrier, case.finish)
        observe.assert_called_once_with(case.pins, None)
        release = case.finish()
        self.assertIs(release.successor, case.successor)
        self.assertEqual(observe.call_count, 2)
        self.assertEqual(case.claims, [case.consumed.transaction])
        self.assertFalse(case.ledger.allocations or case.ledger.grants)

    def test_foreign_pid_cannot_begin_or_finish_abandonment_on_copied_thread(self):
        case = self.make_switch(submit=False)
        claim = Mock(wraps=case.claim)
        observe = Mock(wraps=case.observe)
        barrier = case.new_barrier(claim_consumed=claim, require_current=observe)
        with self.subTest(operation="begin"):
            self.assert_foreign_pid_refuses_before_guard(barrier, barrier.begin_abandonment, case.owner)
        claim.assert_not_called()
        observe.assert_not_called()
        barrier.begin_abandonment(case.owner)
        observe.assert_called_once_with(case.pins, None)

        retired = case.retirement(case.pins.switcher, 21)
        case.now = replace(case.now, nanoseconds=24)
        with self.subTest(operation="finish"):
            self.assert_foreign_pid_refuses_before_guard(barrier, barrier.finish_abandonment, case.owner, retired)
        observe.assert_called_once_with(case.pins, None)
        self.assertIsNone(barrier.finish_abandonment(case.owner, retired))
        self.assertEqual(observe.call_count, 2)
        claim.assert_not_called()
        self.assertFalse(case.ledger.allocations or case.ledger.grants)

    def test_inherited_barrier_refuses_in_a_child_without_entering_effect_ports(self):
        case = self.make_switch()
        case.begin()
        guard = Mock()
        guard.acquire.side_effect = AssertionError("inherited barrier reached the operation guard")
        with (
            patch.object(case.barrier, "_lock", guard),
            patch.object(case.barrier, "_claim_consumed", side_effect=AssertionError("unexpected claim")),
            patch.object(case.barrier, "_require_current", side_effect=AssertionError("unexpected observation")),
        ):
            child = os.fork()
            if child == 0:
                try:
                    self.assert_switch_refused(case.finish)
                except BaseException:
                    os._exit(1)
                os._exit(0)
            _, status = os.waitpid(child, 0)
        self.assertEqual(os.waitstatus_to_exitcode(status), 0)
        self.assertIs(case.finish().successor, case.successor)
        self.assertFalse(case.ledger.allocations or case.ledger.grants)

    def test_process_change_inside_claim_and_currentness_callbacks_refuses(self):
        pid = os.getpid()
        case = self.make_switch()
        observe = Mock(wraps=case.observe)

        with patch.object(switch, "getpid", return_value=pid) as process:
            def forked_claim(pins, consumed):
                process.return_value = pid + 1
                return case.claim(pins, consumed)

            barrier = case.new_barrier(claim_consumed=forked_claim, require_current=observe)
            self.assert_switch_refused(barrier.begin_replacement, case.owner, case.consumed)
        observe.assert_not_called()
        self.assertFalse(case.ledger.allocations or case.ledger.grants)

        case = self.make_switch()
        case.begin()
        with patch.object(switch, "getpid", return_value=pid) as process:
            def forked_current():
                case.read_override = None
                observed = case.observe(case.pins, case.successor)
                process.return_value = pid + 1
                return observed

            case.read_override = forked_current
            self.assert_switch_refused(case.finish)
        self.assertFalse(case.ledger.allocations or case.ledger.grants)

    def test_fork_inside_currentness_callback_cannot_release_replacement(self):
        case = self.make_switch()
        case.begin()
        child = [None]
        status = []

        def current():
            case.read_override = None
            if child[0] is None:
                child[0] = os.fork()
                if child[0]:
                    _, waited = os.waitpid(child[0], 0)
                    status.append(os.waitstatus_to_exitcode(waited))
                    raise ValueError("stop parent before release")
            return case.observe(case.pins, case.successor)

        case.read_override = current
        try:
            self.assert_switch_refused(case.finish)
        except BaseException:
            if child[0] == 0:
                os._exit(2)
            raise
        if child[0] == 0:
            os._exit(0)
        self.assertEqual(status, [0])
        self.assertFalse(case.ledger.allocations or case.ledger.grants)

    def test_consumed_switch_releases_one_private_binding_without_minting_effects(self):
        for kind in ("google", "claude"):
            with self.subTest(kind=kind):
                case = self.make_switch(kind)
                with patch.object(composer._Composer, "take_submission", side_effect=AssertionError) as duplicate:
                    case.begin()
                    release = case.finish()
                    duplicate.assert_not_called()
                self.assertIs(release.selection, case.composer.selection)
                self.assertIs(release.parked, case.parked)
                self.assertIs(release.switcher, case.discovery)
                self.assertIs(release.successor, case.successor)
                self.assertEqual(case.claims, [release.transaction])
                self.assertFalse(case.ledger.allocations or case.ledger.grants)
                for obj in (release, case.barrier, case.consumed, case.pins, release.scopes,
                            release.scopes.epoch, case.successor, case.parked, case.pins.parked,
                            case.observe(case.pins, None)):
                    for secret in ("private prompt", "old-grant", case.consumed.transaction):
                        self.assertNotIn(secret, repr(obj))
                self.assert_switch_refused(case.finish)
                other_barrier = case.new_barrier()
                self.assert_switch_refused(other_barrier.begin_replacement, case.owner, case.consumed)

    def test_abandonment_needs_only_exact_switcher_and_no_submission(self):
        case = self.make_switch(submit=False)
        self.assertIsNone(case.barrier.begin_abandonment(case.owner))
        observed = case.retirement(case.pins.switcher, 21)
        case.now = replace(case.now, nanoseconds=24)
        self.assertIsNone(case.barrier.finish_abandonment(case.owner, observed))
        self.assertFalse(case.claims or case.ledger.allocations or case.ledger.grants)
        self.assert_switch_refused(case.barrier.finish_abandonment, case.owner, observed)
        case = self.make_switch(submit=False)
        case.barrier.begin_abandonment(case.owner)
        self.assert_switch_refused(case.barrier.finish_abandonment, case.owner, case.retirement(case.pins.parked, 21))

    def test_same_route_and_cross_provider_switches_both_require_fresh_resources(self):
        for kind in ("google", "claude"):
            with self.subTest(kind=kind):
                case = self.make_switch(kind)
                case.begin()
                release = case.finish()
                selected = release.selection.target
                if kind == "google":
                    self.assertEqual(case.parked_target, selected)
                else:
                    self.assertNotEqual(case.parked_target.kind, selected.kind)
                    self.assertNotEqual(case.parked_target.label, selected.label)
                    self.assertEqual(case.parked_target.model, selected.model)
                generation = release.successor.generation
                for predecessor in (release.parked.generation, release.switcher.generation):
                    self.assertTrue(set(generation.resources()).isdisjoint(predecessor.resources()))
                    self.assertNotEqual(generation.placement_digest, predecessor.placement_digest)
                    self.assertNotEqual(generation.custody_digest, predecessor.custody_digest)

        for resource in ("generation", "process", "slot", "relay", "session", "endpoints",
                         "home", "xdg", "runtime", "terminal", "placement_digest", "custody_digest"):
            with self.subTest(reused=resource):
                case = self.make_switch("google")
                case.begin()
                old_value = getattr(case.pins.parked, resource)
                generation = replace(case.successor.generation, **{resource: old_value})
                binding = replace(case.successor.binding, worker_incarnation=generation.process,
                                  placement_digest=generation.placement_digest)
                self.assert_switch_refused(case.finish, successor=switch._Successor(generation, binding))
                self.assert_switch_refused(case.finish)

    def test_rejects_invalid_pins_and_generations(self):
        case = self.make_switch()
        bad_switchers = (
            replace(case.pins.switcher, relay="unexpected-relay"),
            replace(case.pins.switcher, grants=("unexpected-grant",)),
            replace(case.pins.switcher, home=case.pins.parked.home),
            replace(case.pins.switcher, custody_digest=case.pins.parked.custody_digest),
            replace(case.pins.switcher, placement_digest=case.pins.parked.placement_digest),
            replace(case.pins.switcher, endpoints=()),
            replace(case.pins.switcher, endpoints=["controller"]),
            replace(case.pins.switcher, grants=["grant"]),
            replace(case.pins.switcher, home=case.pins.switcher.xdg),
            replace(case.pins.switcher, runtime="invalid/spelling"),
            replace(case.pins.switcher, placement_digest="invalid"),
            replace(case.pins.switcher, custody_digest="invalid"),
            replace(case.pins.switcher, retirement_authority="invalid/scope"),
        )
        for bad in bad_switchers:
            self.assert_switch_refused(case.new_barrier, pins=replace(case.pins, switcher=bad))
        for pins in (None, replace(case.pins, cutoff=object()), replace(case.pins, foreground="")):
            self.assert_switch_refused(case.new_barrier, pins=pins)
        for options in ({"owner": object()}, {"claim_consumed": None}, {"require_current": None}):
            self.assert_switch_refused(case.new_barrier, **options)
        with ThreadPoolExecutor(max_workers=1) as executor:
            executor.submit(self.assert_switch_refused, case.new_barrier).result()

    def test_rejects_unrecognized_or_inconsistent_consumption(self):
        case = self.make_switch()
        consumed = case.consumed
        submission = consumed.submission
        alternate_row = next(row for row in case.composer.held.catalog.rows if row is not submission.row)
        selection = submission.selection
        stale_selection = replace(selection, context=replace(selection.context, placement_digest="9" * 64))
        wrong_input = replace(submission.pins, input_epoch="different-input")
        readings = {
            "type": None,
            "transaction": replace(consumed, transaction=""),
            "missing submission": replace(consumed, submission=None),
            "wrong row": replace(consumed, submission=replace(submission, row=alternate_row)),
            "wrong input": replace(consumed, submission=replace(submission, pins=wrong_input)),
            "wrong placement": replace(consumed, submission=replace(submission, selection=stale_selection)),
            "copied receipt": replace(consumed),
        }
        for name, evidence in readings.items():
            with self.subTest(name=name):
                barrier = case.new_barrier()
                self.assert_switch_refused(barrier.begin_replacement, case.owner, evidence)
                self.assert_switch_refused(barrier.begin_replacement, case.owner, consumed)
        self.assertFalse(case.claims or case.ledger.allocations or case.ledger.grants)

    def test_claim_requires_complete_rendered_composer_evidence(self):
        draft_prompt = b"   "
        sample = self.make_switch().consumed.submission
        draft = sample.draft
        readings = {
            "display type": {"displayed_at": None},
            "display scope": {"displayed_at": replace(sample.displayed_at, boot_id="unrelated")},
            "draft display scope": {"draft_displayed_at": replace(sample.draft_displayed_at, resume_epoch="other")},
            "display order": {"displayed_at": sample.draft_displayed_at},
            "submitted too early": {"submitted_at": sample.draft_displayed_at},
            "render generation type": {"render_generation": True},
            "stale render generation": {"render_generation": sample.pins.initial_render_generation},
            "absent draft": {"draft": None},
            "draft revision type": {"draft": replace(draft, revision=True)},
            "stale draft revision": {"draft": replace(draft, revision=0)},
            "blank draft": {"draft": replace(draft, prompt=draft_prompt, digest=sha256(draft_prompt).hexdigest())},
            "invalid draft bytes": {"draft": replace(draft, prompt=b"\xff")},
            "malformed digest": {"draft": replace(draft, digest="not-a-digest")},
            "mismatched digest": {"draft": replace(draft, digest="f" * 64)},
        }
        for name, fields in readings.items():
            with self.subTest(name=name):
                case = self.make_switch()
                current = replace(case.consumed.submission, **fields)
                case.consumed = replace(case.consumed, submission=current)
                claim = Mock(wraps=case.claim)
                observe = Mock(wraps=case.observe)
                barrier = case.new_barrier(claim_consumed=claim, require_current=observe)
                self.assert_switch_refused(barrier.begin_replacement, case.owner, case.consumed)
                claim.assert_not_called()
                observe.assert_not_called()

    def test_only_google_or_claude_subscriptions_can_replace_a_generation(self):
        with self.subTest(kind="openai"):
            case = self.make_switch("openai")
            self.assertEqual(case.consumed.submission.selection.target.kind, "openai")
            self.assert_switch_refused(case.barrier.begin_replacement, case.owner, case.consumed)
            self.assertFalse(case.claims)
        for kind in ("google", "claude"):
            with self.subTest(kind=kind):
                case = self.make_switch(kind)
                case.begin()
                api_key_binding = replace(case.successor.binding, auth_mode="api_key")
                self.assert_switch_refused(case.finish, successor=replace(case.successor, binding=api_key_binding))
                self.assert_switch_refused(case.finish)

    def test_rejects_wrong_clock_and_unsafe_current_readback(self):
        now = self.make_switch().now
        for invalid in (replace(now, nanoseconds=1), replace(now, boot_id="foreign"),
                        replace(now, resume_epoch="foreign"), replace(now, nanoseconds=100)):
            case = self.make_switch()
            case.now = invalid
            self.assert_switch_refused(case.barrier.begin_replacement, case.owner, case.consumed)
            self.assertEqual(case.claims, [case.consumed.transaction])
        overrides = dict(
            continuous=False, stopped=True, foreground_current=False, parked_fenced=False, switcher_keyless=False,
        )
        for name, value in overrides.items():
            with self.subTest(name=name):
                case = self.make_switch()
                case.current_override = {name: value}
                self.assert_switch_refused(case.barrier.begin_replacement, case.owner, case.consumed)
                self.assertEqual(case.claims, [case.consumed.transaction])
        for observe in (lambda case: None, lambda case: replace(switch._Readback(
                case.pins, case.now, True, True, False, True, True), pins=replace(case.pins))):
            case = self.make_switch()
            case.read_override = lambda: observe(case)
            self.assert_switch_refused(case.barrier.begin_replacement, case.owner, case.consumed)
            self.assertFalse(case.ledger.allocations or case.ledger.grants)

    def test_refuses_rewound_readback_after_beginning_retirement(self):
        case = self.make_switch()
        case.begin()
        case.now = replace(case.now, nanoseconds=19)
        self.assert_switch_refused(case.finish)
        self.assert_switch_refused(case.finish)
        self.assertEqual(case.claims, [case.consumed.transaction])

    def test_replacement_cutoff_cannot_outlive_the_consumed_composer_cutoff(self):
        case = self.make_switch(composer_cutoff=23)
        self.assertLess(case.now.nanoseconds, case.consumed.submission.pins.cutoff.nanoseconds)
        self.assert_switch_refused(case.barrier.begin_replacement, case.owner, case.consumed)
        self.assertFalse(case.claims)

    def test_currentness_callback_cannot_claim_the_event_from_another_barrier(self):
        case = self.make_switch()
        other = case.new_barrier()
        nested_releases = []

        def try_another_barrier():
            case.read_override = None
            try:
                other.begin_replacement(case.owner, case.consumed)
            except ProviderIntegrityError:
                return case.observe(case.pins, None)
            parked = case.retirement(case.pins.parked, 25)
            discovery = case.retirement(case.pins.switcher, 21)
            case.now = replace(case.now, nanoseconds=30)
            nested_releases.append(other.finish_replacement(case.owner, parked, discovery, case.successor))
            return case.observe(case.pins, None)

        case.read_override = try_another_barrier
        outer_refused = False
        try:
            case.begin()
        except ProviderIntegrityError:
            outer_refused = True
        self.assertFalse(nested_releases)
        self.assertFalse(outer_refused)
        self.assertEqual(case.claims, [case.consumed.transaction])
        self.assertIs(case.finish().successor, case.successor)
        self.assert_switch_refused(other.finish_replacement, case.owner, case.parked, case.discovery, case.successor)

    def test_rejects_crossed_incomplete_or_nonchronological_retirement(self):
        for variant in ("absent", "crossed", "foreign_pins", "producer", "release_id", "digest",
                        "observation", "reversed", "predates_begin", "replayed_id", "replayed_digest", "future"):
            with self.subTest(variant=variant):
                case = self.make_switch()
                case.begin()
                parked, discovery = case.parked, case.discovery
                candidates = {
                    "absent": None,
                    "crossed": parked,
                    "foreign_pins": replace(discovery, pins=replace(case.pins, attempt="different")),
                    "producer": replace(discovery, producer=case.pins.parked.retirement_authority),
                    "release_id": replace(discovery, release_id=""),
                    "digest": replace(discovery, receipt_digest="wrong"),
                    "observation": replace(discovery, observation_complete=False),
                    "reversed": replace(discovery, quiescent=discovery.endpoints_closed),
                    "predates_begin": replace(discovery, requested=replace(discovery.requested, nanoseconds=19)),
                    "replayed_id": replace(discovery, release_id=parked.release_id),
                    "replayed_digest": replace(discovery, receipt_digest=parked.receipt_digest),
                    "future": replace(discovery, custody_released=replace(discovery.custody_released, nanoseconds=31)),
                }
                self.assert_switch_refused(case.finish, switcher=candidates[variant])
                self.assert_switch_refused(case.finish)

    def test_abandonment_refuses_release_newer_than_readback(self):
        case = self.make_switch(submit=False)
        case.barrier.begin_abandonment(case.owner)
        receipt = case.retirement(case.pins.switcher, 28)
        self.assert_switch_refused(case.barrier.finish_abandonment, case.owner, receipt)

    def test_rejects_nonfresh_or_unapproved_successor_and_scope(self):
        for variant in ("type", "binding_type", "session", "custody", "grant", "placement",
                        "old_placement", "worker", "route", "model", "proof", "crossed",
                        "ineligible", "overlap", "epoch", "authority", "revision", "empty_scopes", "weird_scopes",
                        "non_digest_scope", "duplicate_scope"):
            with self.subTest(variant=variant):
                case = self.make_switch()
                case.begin()
                target = case.successor
                generation, binding = target.generation, target.binding
                candidates = {
                    "type": None,
                    "binding_type": replace(target, binding=None),
                    "session": replace(target, generation=replace(generation, session=case.pins.parked.session)),
                    "custody": replace(target, generation=replace(generation, custody_digest=case.pins.parked.custody_digest)),
                    "grant": replace(target, generation=replace(generation, grants=("different-grant",))),
                    "placement": replace(target, binding=replace(binding, placement_digest="5" * 64)),
                    "old_placement": switch._Successor(
                        replace(generation, placement_digest=case.pins.parked.placement_digest),
                        replace(binding, placement_digest=case.pins.parked.placement_digest),
                    ),
                    "worker": replace(target, binding=replace(binding, worker_incarnation="different-worker")),
                    "route": replace(target, binding=replace(binding, registration=replace(binding.registration, label="other"))),
                    "model": replace(target, binding=replace(binding, model="other-model")),
                }
                proof = case.ledger.proof(target)
                replacements = {
                    "proof": None,
                    "crossed": replace(proof, successor=replace(target)),
                    "ineligible": replace(proof, eligible=False),
                    "overlap": replace(proof, disjoint=False),
                    "epoch": replace(proof, epoch=None),
                    "authority": replace(proof, epoch=replace(proof.epoch, authority="foreign-ledger")),
                    "revision": replace(proof, epoch=replace(proof.epoch, revision="")),
                    "empty_scopes": replace(proof, canonical_scopes=()),
                    "weird_scopes": replace(proof, canonical_scopes=[case.ledger.scope]),
                    "non_digest_scope": replace(proof, canonical_scopes=("unknown",)),
                    "duplicate_scope": replace(proof, canonical_scopes=(case.ledger.scope, case.ledger.scope)),
                }
                if variant in replacements:
                    case.current_override["scopes"] = replacements[variant]
                self.assert_switch_refused(case.finish, successor=candidates.get(variant, target))
                self.assert_switch_refused(case.finish)

    def test_original_interrupt_thread_and_caught_reentry_are_fail_closed(self):
        case = self.make_switch()
        with ThreadPoolExecutor(max_workers=1) as executor:
            executor.submit(self.assert_switch_refused, case.barrier.begin_replacement, case.owner, case.consumed).result()
        case.begin()
        self.assertTrue(case.finish())
        for interruption in (KeyboardInterrupt(), SystemExit()):
            case = self.make_switch()

            def interrupt():
                raise interruption

            case.read_override = interrupt
            with self.assertRaises(type(interruption)) as context:
                case.barrier.begin_replacement(case.owner, case.consumed)
            self.assertIs(context.exception, interruption)
            self.assert_switch_refused(case.barrier.begin_replacement, case.owner, case.consumed)
        case = self.make_switch()
        case.begin()

        def reenter():
            self.assert_switch_refused(case.finish)
            return switch._Readback(case.pins, case.now, True, True, False, True, True, None)

        case.read_override = reenter
        self.assert_switch_refused(case.finish)
        self.assert_switch_refused(case.finish)
        case = self.make_switch()
        self.assert_switch_refused(case.barrier.begin_replacement, self.make_switch().owner, case.consumed)

    def test_primary_interruption_survives_interrupted_cleanup(self):
        case = self.make_switch()
        case.begin()
        primary = KeyboardInterrupt("primary")
        case.read_override = Mock(side_effect=primary)
        close = case.barrier._close

        def interrupt_after_closing():
            close()
            raise SystemExit("cleanup")

        with patch.object(case.barrier, "_close", side_effect=interrupt_after_closing) as cleanup:
            with self.assertRaises(KeyboardInterrupt) as caught:
                case.finish()
        self.assertIs(caught.exception, primary)
        self.assertTrue(caught.exception.__suppress_context__)
        cleanup.assert_called_once_with()
        self.assert_switch_refused(case.finish)

    def issue_case(self):
        case = self.make_switch()
        case.ledger.change_hold("6" * 64, True)
        case.begin()
        release = case.finish()
        case.ledger.expected_release = release
        return case, release

    def _issuer_after_independent_change(self, sink, change, *, epoch_changed, overlap):
        case, release = self.issue_case()
        issuer = case.ledger
        allocation = None
        if sink == "grant":
            allocation = issuer.allocate(release)
            self.assertIs(allocation, case.successor.generation)
        early_check = issuer.precheck(release)
        self.assertTrue(early_check)
        with ThreadPoolExecutor(max_workers=1) as independent_owner:
            independent_owner.submit(change, issuer).result()
        self.assertEqual(issuer.epoch != release.scopes.epoch, epoch_changed)
        self.assertEqual(bool(issuer.holds.intersection(release.scopes.canonical_scopes)), overlap)
        return case, release, allocation, early_check

    def _assert_issuer_sink_refused(self, sink, case, release, allocation):
        issuer = case.ledger
        if sink == "grant":
            self.assertIsNone(issuer.issue(release, allocation), "grant crossed the issuer fence")
            self.assertEqual(issuer.allocations, [case.successor.generation])
            self.assertEqual(issuer.retired, issuer.allocations)
        else:
            self.assertIsNone(issuer.allocate(release), "allocation crossed the issuer fence")
            self.assertFalse(issuer.allocations or issuer.retired)
        self.assertFalse(issuer.grants)

    def _assert_issuer_refusal_after_independent_change(self, sink, change, *, epoch_changed, overlap):
        case, release, allocation, _ = self._issuer_after_independent_change(
            sink, change, epoch_changed=epoch_changed, overlap=overlap,
        )
        self._assert_issuer_sink_refused(sink, case, release, allocation)

    def test_cross_provider_alias_hold_stops_both_sinks_and_exposes_early_check_only(self):
        writer_alias = "google--home"

        def publish_hold(issuer):
            issuer.hold_for_alias(writer_alias)

        for sink in ("allocation", "grant"):
            with self.subTest(sink=sink):
                self._assert_issuer_refusal_after_independent_change(
                    sink, publish_hold, epoch_changed=True, overlap=True,
                )
                case, release, allocation, early_check = self._issuer_after_independent_change(
                    sink, publish_hold, epoch_changed=True, overlap=True,
                )
                issuer = case.ledger
                self.assertEqual(release.successor.binding.scoped_id, "claude--work")
                self.assertIn(issuer.aliases[writer_alias], release.scopes.canonical_scopes)
                # Replace the actual sink check with the value read before the independent writer.
                with patch.object(issuer, "_current", return_value=early_check) as weakened:
                    with self.assertRaisesRegex(AssertionError, f"{sink} crossed the issuer fence"):
                        self._assert_issuer_sink_refused(sink, case, release, allocation)
                weakened.assert_called_once_with(release)
                self.assertEqual(issuer.allocations, [case.successor.generation])
                self.assertEqual(len(issuer.grants), int(sink == "grant"))

    def test_each_issuer_sink_refuses_epoch_drift_without_overlap(self):
        for sink in ("allocation", "grant"):
            with self.subTest(sink=sink):
                self._assert_issuer_refusal_after_independent_change(
                    sink, lambda issuer: issuer.change_hold("5" * 64, True), epoch_changed=True, overlap=False,
                )

    def test_each_issuer_sink_refuses_overlap_even_at_the_same_epoch(self):
        for sink in ("allocation", "grant"):
            with self.subTest(sink=sink):
                self._assert_issuer_refusal_after_independent_change(
                    sink, _SwitchIssuer.inject_overlap_at_same_epoch, epoch_changed=False, overlap=True,
                )

    def test_each_issuer_sink_refuses_canonical_remap_and_unknown_writer_coverage(self):
        for sink in ("allocation", "grant"):
            with self.subTest(sink=sink, change="canonical remap"):
                case, release, allocation, _ = self._issuer_after_independent_change(
                    sink, lambda issuer: issuer.remap_alias("claude--work", "8" * 64),
                    epoch_changed=True, overlap=False,
                )
                self.assertEqual(case.ledger.proof(case.successor).canonical_scopes, ("8" * 64,))
                self._assert_issuer_sink_refused(sink, case, release, allocation)
            with self.subTest(sink=sink, change="unknown writer"):
                self._assert_issuer_refusal_after_independent_change(
                    sink, _SwitchIssuer.lose_writer_coverage, epoch_changed=False, overlap=False,
                )

    def test_unverified_successor_retirement_retains_hold_and_disables_retry(self):
        case, release, allocation, _ = self._issuer_after_independent_change(
            "grant", lambda issuer: issuer.change_hold("5" * 64, True), epoch_changed=True, overlap=False,
        )
        issuer = case.ledger
        issuer.retirement_verified = False
        self.assertIsNone(issuer.issue(release, allocation))
        self.assertEqual(issuer.retirement_attempts, [allocation])
        self.assertFalse(issuer.retired)
        self.assertTrue(set(release.scopes.canonical_scopes).issubset(issuer.holds))
        self.assertFalse(issuer.proof(case.successor).disjoint)
        self.assertIsNone(issuer.allocate(release))
        self.assertIsNone(issuer.issue(release, allocation))
        self.assertEqual(issuer.retirement_attempts, [allocation])
        self.assertEqual(issuer.allocations, [allocation])
        self.assertFalse(issuer.grants)

    def test_issuer_effects_are_reachable_once_and_refuse_lost_ack_or_epoch_reuse(self):
        case, release = self.issue_case()
        issuer = case.ledger
        allocation = issuer.allocate(release)
        self.assertIsNotNone(issuer.issue(release, allocation))
        self.assertIsNone(issuer.issue(release, allocation))
        self.assertEqual(len(issuer.grants), 1)
        self.assertIsNone(issuer.allocate(release))
        case, release = self.issue_case()
        case.ledger.change_hold(case.ledger.scope, True)
        case.ledger.change_hold(case.ledger.scope, False)
        self.assertIsNone(case.ledger.allocate(release))
        self.assertFalse(case.ledger.allocations)
        case, release = self.issue_case()
        self.assertIsNone(case.ledger.allocate(release, lost_reply=True))
        self.assertIsNone(case.ledger.allocate(release))
        self.assertEqual(case.ledger.allocations, [case.successor.generation])
        self.assertFalse(case.ledger.grants)
        case, release = self.issue_case()
        case.ledger.allocate(release)
        self.assertIsNone(case.ledger.issue(release, replace(case.successor.generation)))
        self.assertEqual(case.ledger.retired, [case.successor.generation])
        self.assertFalse(case.ledger.grants)


class OrdinarySuccessorFirstDispatchTests(_FirstWorkerFixture, unittest.TestCase):
    def make_successor(self, kind="claude"):
        collected, held, selection, approval = self.make_case(kind)
        replacement = _SwitchCase(collected, held, selection, approval)
        replacement.begin()
        release = replacement.finish()
        submission = replacement.consumed.submission
        pins = first_dispatch._FirstWritePins(
            "successor-owner", replacement.pins.workspace, selection, submission.pins,
            replace(submission.submitted_at, nanoseconds=100),
        )
        replacement_pins = first_dispatch._ReplacementPins(
            "successor-handoff", release.transaction, replacement.pins.foreground,
            replacement.pins.workspace, replacement.pins.attempt, replacement.pins,
        )
        claimed = first_dispatch._ClaimedReplacement(
            replacement_pins.handoff_id, pins.owner_instance, replacement_pins.foreground,
            replacement_pins.workspace, replacement_pins.attempt, replacement.consumed,
            release, replace(submission.submitted_at, nanoseconds=20),
            replace(submission.submitted_at, nanoseconds=30),
        )
        samples = iter((40, 70, 80, 90, 95))
        current = Mock(side_effect=lambda evidence, phase, prepared: first_dispatch._ReplacementReadback(
            evidence, phase, prepared, replace(submission.submitted_at, nanoseconds=next(samples)),
            True, True, False, True,
        ))
        claim = Mock(return_value=claimed)
        dispatch = first_dispatch._FirstDispatch(require_current=Mock(side_effect=AssertionError("initial observer")))
        prepared = first_dispatch._PreparedObservation(
            approval.request_id, approval.event_id, selection.context.placement_digest,
            release.switcher.release_id, release.switcher.receipt_digest,
            approval.prepared_placement_digest, approval.binding.worker_incarnation, "f" * 64,
            release.switcher.custody_released, replace(submission.submitted_at, nanoseconds=60),
        )
        grant_current = Mock(return_value=approval.binding)
        grant = PreparedRouteGrant(
            approval.binding, fence=Lock(), pending_stop=Event(), current_binding=grant_current,
            deadline=time.monotonic() + 30,
        )
        grant.retire = Mock(wraps=grant.retire)
        raw = self.wire(self.request_body("private prompt"))
        target = self.make_worker_target()
        observed = ObservedFirstWorkerRequest(
            approval.request_id, approval.event_id, approval.binding, "transfer-a", sha256(raw).hexdigest(),
        )
        return SimpleNamespace(
            collected=collected, held=held, selection=selection, approval=approval,
            replacement=replacement, release=release, submission=submission, pins=pins,
            replacement_pins=replacement_pins, claimed=claimed, claim=claim, current=current,
            dispatch=dispatch, prepared=prepared, grant=grant, target=target, raw=raw, observed=observed,
        )

    def start(self, case, **changes):
        arguments = dict(
            pins=case.pins, replacement=case.replacement_pins, collected=case.collected,
            held=case.held, claim_replacement=case.claim,
            require_replacement_current=case.current,
        )
        arguments.update(changes)
        return case.dispatch.start_replacement(**arguments)

    def ready(self, case, **changes):
        arguments = dict(
            approval=case.approval, prepared=case.prepared, target=case.target,
            transfer_id=case.observed.transfer_id, grant=case.grant, ref=case.grant.reference,
        )
        arguments.update(changes)
        return case.dispatch.ready(**arguments)

    def assert_refused(self, call, *args, **kwargs):
        with self.assertRaisesRegex(ProviderIntegrityError, "^ordinary_first_dispatch_refused$"):
            call(*args, **kwargs)

    def assert_fixed_refusal(self, call, *args, **kwargs):
        try:
            call(*args, **kwargs)
        except ProviderIntegrityError as raised:
            self.assertEqual(str(raised), "ordinary_first_dispatch_refused")
            self.assertIsNone(raised.__cause__)
            self.assertTrue(raised.__suppress_context__)
            return raised
        self.fail("fixed refusal was not raised")

    @staticmethod
    def replacement_readback(evidence, phase, prepared, *, sample=40, **changes):
        values = dict(
            evidence=evidence, phase=phase, prepared=prepared,
            moment=replace(evidence.switch_started_at, nanoseconds=sample),
            foreground_current=True, continuous=True, stopped=False,
            successor_eligible=True,
        )
        values.update(changes)
        return first_dispatch._ReplacementReadback(**values)

    def test_google_and_claude_replacements_seal_without_initial_take_or_write(self):
        for kind in ("google", "claude"):
            with self.subTest(kind=kind):
                case = self.make_successor(kind)
                with patch.object(composer._Composer, "take_submission", side_effect=AssertionError), \
                        patch.object(PreparedRouteGrant, "dispatch_once", side_effect=AssertionError):
                    self.assertIsNone(self.start(case))
                    self.assertIs(type(case.dispatch._state), first_dispatch._ReplacementStarted)
                    self.assertIsNone(self.ready(case))
                    self.assertIs(type(case.dispatch._state), first_dispatch._ReplacementReady)
                    self.assertIsNone(case.dispatch.capture(case.raw, observed=case.observed))
                sealed = case.dispatch._state
                self.assertIs(type(sealed), first_dispatch._ReplacementSealed)
                self.assertEqual(sealed.sample, 95)
                self.assertNotIsInstance(sealed, first_dispatch._Sealed)
                self.assertNotIn(case.submission.draft.prompt.decode(), repr(sealed))
                self.assertEqual([call.args[1] for call in case.current.call_args_list], [
                    "replacement_start", "replacement_ready", "replacement_ready",
                    "replacement_capture", "replacement_capture",
                ])
                case.dispatch.close()
                case.grant.retire.assert_called_once_with()

    def test_preclaim_crossed_pins_refuse_without_spending_handoff(self):
        for change in (
            {"replacement": replace(self.make_successor().replacement_pins, attempt="other-attempt")},
            {"replacement": replace(self.make_successor().replacement_pins, workspace="other-workspace")},
            {"pins": replace(self.make_successor().pins, owner_instance="bad/owner")},
        ):
            case = self.make_successor()
            self.assert_refused(self.start, case, **change)
            case.claim.assert_not_called()
            case.grant.retire.assert_not_called()

    def test_preclaim_cutoff_identity_and_order_refuse_without_spending_handoff(self):
        for replacement in (
            lambda case: replace(
                case.replacement_pins,
                switch_pins=replace(case.replacement_pins.switch_pins,
                                    cutoff=replace(case.replacement_pins.switch_pins.cutoff,
                                                   boot_id="other-boot")),
            ),
            lambda case: replace(
                case.replacement_pins,
                switch_pins=replace(case.replacement_pins.switch_pins,
                                    cutoff=replace(case.replacement_pins.switch_pins.cutoff,
                                                   resume_epoch="other-resume")),
            ),
            lambda case: replace(
                case.replacement_pins,
                switch_pins=replace(case.replacement_pins.switch_pins,
                                    cutoff=replace(case.replacement_pins.switch_pins.cutoff,
                                                   domain="other-domain")),
            ),
            lambda case: replace(
                case.replacement_pins,
                switch_pins=replace(case.replacement_pins.switch_pins,
                                    cutoff=replace(case.replacement_pins.switch_pins.cutoff,
                                                   nanoseconds=case.pins.cutoff.nanoseconds - 1)),
            ),
        ):
            case = self.make_successor()
            self.assert_refused(self.start, case, replacement=replacement(case))
            case.claim.assert_not_called()

    def test_claim_is_one_shot_and_crossed_return_is_terminal(self):
        case = self.make_successor()
        case.claim.return_value = replace(case.claimed, handoff_id="other-handoff")
        self.assert_refused(self.start, case)
        case.claim.assert_called_once()
        self.assertIs(case.dispatch._state, first_dispatch._Status.CLOSED)
        self.assert_refused(self.start, case)
        case.claim.assert_called_once()

    def test_initial_currentness_cannot_qualify_replacement(self):
        case = self.make_successor()
        self.assert_refused(
            self.start, case, require_replacement_current=case.dispatch._require_current,
        )
        case.claim.assert_not_called()
        case = self.make_successor()
        case.current.side_effect = lambda *args: replace(case.submission.submitted_at, nanoseconds=40)
        self.assert_refused(self.start, case)

    def test_replacement_readback_requires_exact_identity_flags_and_floor(self):
        variants = (
            lambda evidence, phase, prepared: {"evidence": replace(evidence, attempt="other-attempt")},
            lambda evidence, phase, prepared: {"phase": "replacement_capture"},
            lambda evidence, phase, prepared: {
                "prepared": first_dispatch._PreparedObservation(
                    "request-a", "event-a", "a" * 64, "retirement-a", "b" * 64,
                    "c" * 64, "worker-a", "d" * 64,
                    replace(evidence.switch_started_at, nanoseconds=35),
                    replace(evidence.switch_started_at, nanoseconds=36),
                ),
            },
            lambda evidence, phase, prepared: {"foreground_current": False},
            lambda evidence, phase, prepared: {"foreground_current": 1},
            lambda evidence, phase, prepared: {"continuous": False},
            lambda evidence, phase, prepared: {"stopped": True},
            lambda evidence, phase, prepared: {"successor_eligible": False},
            lambda evidence, phase, prepared: {
                "moment": replace(evidence.switch_started_at, nanoseconds=29),
            },
        )
        for mutate in variants:
            case = self.make_successor()

            def invalid(evidence, phase, prepared, mutate=mutate):
                return self.replacement_readback(
                    evidence, phase, prepared, **mutate(evidence, phase, prepared),
                )

            case.current.side_effect = invalid
            self.assert_refused(self.start, case)
            self.assertIs(case.dispatch._state, first_dispatch._Status.CLOSED)

    def test_duplicate_retirement_identity_and_receipt_refuse(self):
        for field in ("release_id", "receipt_digest"):
            case = self.make_successor()
            switcher = replace(
                case.release.switcher,
                **{field: getattr(case.release.parked, field)},
            )
            release = replace(case.release, switcher=switcher)
            case.claim.return_value = replace(case.claimed, release=release)
            self.assert_refused(self.start, case)
            case.current.assert_not_called()

    def test_ready_requires_exact_successor_binding_and_monotone_readbacks(self):
        case = self.make_successor()
        self.start(case)
        crossed = replace(
            case.approval,
            binding=replace(case.approval.binding, worker_incarnation="other-worker"),
        )
        self.assert_refused(self.ready, case, approval=crossed)
        case.grant.retire.assert_not_called()

        case = self.make_successor()
        self.start(case)
        samples = iter((70, 69))
        case.current.side_effect = lambda evidence, phase, prepared: self.replacement_readback(
            evidence, phase, prepared, sample=next(samples),
        )
        self.assert_refused(self.ready, case)
        case.grant.retire.assert_not_called()

    def test_replacement_prepared_retirement_and_binding_are_exact(self):
        for field, value in (
            ("discovery_retirement_id", "crossed-retirement"),
            ("retirement_receipt_sha256", "0" * 64),
            ("retired_at", composer._BootMoment(25, "other-boot", "resume-a")),
        ):
            with self.subTest(field=field):
                case = self.make_successor()
                self.start(case)
                self.assert_refused(self.ready, case, prepared=replace(case.prepared, **{field: value}))
                case.grant.retire.assert_not_called()

    def test_foreign_pid_is_inert_before_claim_currentness_or_retirement(self):
        case = self.make_successor()
        with patch.object(first_dispatch, "getpid", return_value=os.getpid() + 1):
            self.assert_refused(self.start, case)
        case.claim.assert_not_called()
        case.current.assert_not_called()
        case.grant.retire.assert_not_called()
        self.assertIs(case.dispatch._state, first_dispatch._Status.FRESH)
        self.start(case)
        with patch.object(first_dispatch, "getpid", return_value=os.getpid() + 1):
            self.assert_refused(case.dispatch.close)
        self.assertIs(type(case.dispatch._state), first_dispatch._ReplacementStarted)
        case.grant.retire.assert_not_called()

    def test_foreign_thread_is_inert_in_each_replacement_state(self):
        case = self.make_successor()
        with ThreadPoolExecutor(max_workers=1) as executor:
            executor.submit(self.assert_fixed_refusal, self.start, case).result()
        self.assertIs(case.dispatch._state, first_dispatch._Status.FRESH)
        case.claim.assert_not_called()

        self.start(case)
        with ThreadPoolExecutor(max_workers=1) as executor:
            executor.submit(self.assert_fixed_refusal, self.ready, case).result()
        self.assertIs(type(case.dispatch._state), first_dispatch._ReplacementStarted)

        self.ready(case)
        with ThreadPoolExecutor(max_workers=1) as executor:
            executor.submit(
                self.assert_fixed_refusal, case.dispatch.capture, case.raw,
                observed=case.observed,
            ).result()
        self.assertIs(type(case.dispatch._state), first_dispatch._ReplacementReady)
        case.grant.retire.assert_not_called()

        case.dispatch.capture(case.raw, observed=case.observed)
        with ThreadPoolExecutor(max_workers=1) as executor:
            executor.submit(self.assert_fixed_refusal, case.dispatch.close).result()
        self.assertIs(type(case.dispatch._state), first_dispatch._ReplacementSealed)
        case.grant.retire.assert_not_called()

    def test_pid_drift_after_claim_cannot_publish_or_unwind(self):
        case = self.make_successor()
        parent = os.getpid()
        with patch.object(first_dispatch, "getpid", side_effect=(parent, parent + 1, parent + 1, parent + 1)):
            self.assert_fixed_refusal(self.start, case)
        case.claim.assert_called_once()
        case.current.assert_not_called()
        case.grant.retire.assert_not_called()
        self.assertIs(case.dispatch._state, first_dispatch._Status.FRESH)
        self.assertTrue(case.dispatch._active)

    def test_pid_drift_after_successful_start_cannot_clear_active_owner(self):
        case = self.make_successor()
        parent = os.getpid()
        # Keep ownership through the claim and currentness checks and drift only at cleanup.
        with patch.object(first_dispatch, "getpid", side_effect=(parent, parent, parent, parent + 1)):
            self.start(case)
        self.assertIs(type(case.dispatch._state), first_dispatch._ReplacementStarted)
        self.assertTrue(case.dispatch._active)
        case.claim.assert_called_once()
        case.current.assert_called_once()
        case.grant.retire.assert_not_called()

    def test_pid_drift_during_control_interrupt_skips_unwind_and_preserves_identity(self):
        class StopNow(BaseException):
            pass

        case = self.make_successor()
        primary = StopNow("foreign-control")
        case.claim.side_effect = primary
        parent = os.getpid()
        with patch.object(first_dispatch, "getpid", side_effect=(parent, parent + 1, parent + 1)):
            with self.assertRaises(StopNow) as caught:
                self.start(case)
        self.assertIs(caught.exception, primary)
        self.assertIs(case.dispatch._state, first_dispatch._Status.FRESH)
        self.assertTrue(case.dispatch._active)
        case.grant.retire.assert_not_called()

    @unittest.skipUnless(hasattr(os, "fork"), "requires fork")
    def test_fork_returning_from_claim_cannot_advance_or_unwind(self):
        case = self.make_successor()
        read_fd, write_fd = os.pipe()
        child_pid = None
        child_branch = False
        child_status = None

        def fork_claim(_pins, _replacement):
            nonlocal child_pid, child_branch
            child_pid = os.fork()
            if child_pid == 0:
                child_branch = True
                return case.claimed
            return case.claimed

        case.claim.side_effect = fork_claim
        try:
            try:
                self.start(case)
            except BaseException as raised:
                if child_branch:
                    try:
                        payload = (
                            f"{type(raised).__name__}:{raised}:"
                            f"{case.dispatch._state is first_dispatch._Status.FRESH}:"
                            f"{case.grant.retire.call_count}"
                        ).encode("ascii")
                        os.write(write_fd, payload)
                        os._exit(0)
                    except BaseException:
                        os._exit(3)
                raise
            if child_branch:
                os._exit(2)
            self.assertIs(type(case.dispatch._state), first_dispatch._ReplacementStarted)
            os.close(write_fd)
            payload = os.read(read_fd, 512).decode("ascii")
            self.assertEqual(payload, "ProviderIntegrityError:ordinary_first_dispatch_refused:True:0")
        finally:
            if child_branch:
                os._exit(4)
            if child_pid not in (None, 0):
                waited, child_status = os.waitpid(child_pid, 0)
                self.assertEqual(waited, child_pid)
            for descriptor in (read_fd, write_fd):
                try:
                    os.close(descriptor)
                except OSError:
                    pass
        self.assertTrue(os.WIFEXITED(child_status) and os.WEXITSTATUS(child_status) == 0)

    @unittest.skipUnless(hasattr(os, "fork"), "requires fork")
    def test_fork_interrupt_from_claim_preserves_identity_without_unwind(self):
        class ChildStop(BaseException):
            pass

        case = self.make_successor()
        primary = ChildStop("child-stop")
        read_fd, write_fd = os.pipe()
        child_pid = None
        child_branch = False
        child_status = None

        def fork_claim(_pins, _replacement):
            nonlocal child_pid, child_branch
            child_pid = os.fork()
            if child_pid == 0:
                child_branch = True
                raise primary
            return case.claimed

        case.claim.side_effect = fork_claim
        try:
            try:
                self.start(case)
            except BaseException as raised:
                if child_branch:
                    try:
                        payload = (
                            f"{raised is primary}:"
                            f"{case.dispatch._state is first_dispatch._Status.FRESH}:"
                            f"{case.dispatch._active}:"
                            f"{case.grant.retire.call_count}"
                        ).encode("ascii")
                        os.write(write_fd, payload)
                        os._exit(0)
                    except BaseException:
                        os._exit(3)
                raise
            if child_branch:
                os._exit(2)
            self.assertIs(type(case.dispatch._state), first_dispatch._ReplacementStarted)
            os.close(write_fd)
            payload = os.read(read_fd, 512).decode("ascii")
            self.assertEqual(payload, "True:True:True:0")
        finally:
            if child_branch:
                os._exit(4)
            if child_pid not in (None, 0):
                waited, child_status = os.waitpid(child_pid, 0)
                self.assertEqual(waited, child_pid)
            for descriptor in (read_fd, write_fd):
                try:
                    os.close(descriptor)
                except OSError:
                    pass
        self.assertTrue(os.WIFEXITED(child_status) and os.WEXITSTATUS(child_status) == 0)

    def test_swallowed_reentry_during_claim_is_terminal_before_currentness(self):
        case = self.make_successor()

        def reenter(_pins, _replacement):
            self.assert_refused(case.dispatch.close)
            return case.claimed

        case.claim.side_effect = reenter
        self.assert_refused(self.start, case)
        case.claim.assert_called_once()
        case.current.assert_not_called()
        case.grant.retire.assert_not_called()
        self.assertIs(case.dispatch._state, first_dispatch._Status.CLOSED)

    def test_fixed_refusal_suppresses_callback_context(self):
        case = self.make_successor()
        case.claim.side_effect = ValueError("private callback detail")
        raised = self.assert_fixed_refusal(self.start, case)
        self.assertNotIn("private callback detail", "".join(format_exception(raised)))

    def test_control_interrupt_identity_survives_each_external_boundary(self):
        class StopNow(BaseException):
            pass

        for boundary in ("claim", "current", "grant", "close"):
            with self.subTest(boundary=boundary):
                case = self.make_successor()
                primary = StopNow(boundary)
                if boundary == "claim":
                    case.claim.side_effect = primary
                    call = lambda: self.start(case)
                elif boundary == "current":
                    case.current.side_effect = primary
                    call = lambda: self.start(case)
                else:
                    self.start(case)
                    if boundary == "grant":
                        case.grant.require_prepared = Mock(side_effect=primary)
                        call = lambda: self.ready(case)
                    else:
                        self.ready(case)
                        case.grant.retire.side_effect = primary
                        call = case.dispatch.close
                with self.assertRaises(StopNow) as caught:
                    call()
                self.assertIs(caught.exception, primary)
                self.assertIsNone(caught.exception.__cause__)

    def test_capture_mismatch_and_late_grant_failure_retire_once_without_seal(self):
        case = self.make_successor()
        self.start(case)
        self.ready(case)
        crossed = replace(case.observed, transfer_id="other-transfer")
        self.assert_fixed_refusal(case.dispatch.capture, case.raw, observed=crossed)
        self.assertIs(case.dispatch._state, first_dispatch._Status.CLOSED)
        case.grant.retire.assert_called_once_with()

        case = self.make_successor()
        self.start(case)
        self.ready(case)
        case.grant.require_prepared = Mock(side_effect=ValueError("late grant"))
        self.assert_fixed_refusal(case.dispatch.capture, case.raw, observed=case.observed)
        case.grant.retire.assert_called_once_with()

    def test_close_owns_only_adopted_grants_and_is_idempotent(self):
        fresh = self.make_successor()
        fresh.dispatch.close()
        fresh.grant.retire.assert_not_called()
        fresh.dispatch.close()

        started = self.make_successor()
        self.start(started)
        started.dispatch.close()
        started.grant.retire.assert_not_called()

        candidate = self.make_successor()
        self.start(candidate)
        candidate.grant.require_prepared = Mock(side_effect=ValueError("unadopted"))
        self.assert_fixed_refusal(self.ready, candidate)
        candidate.grant.retire.assert_not_called()

        ready = self.make_successor()
        self.start(ready)
        self.ready(ready)
        ready.dispatch.close()
        ready.dispatch.close()
        ready.grant.retire.assert_called_once_with()

        sealed = self.make_successor()
        self.start(sealed)
        self.ready(sealed)
        sealed.dispatch.capture(sealed.raw, observed=sealed.observed)
        sealed.dispatch.close()
        sealed.dispatch.close()
        sealed.grant.retire.assert_called_once_with()

    def test_replacement_seal_is_not_an_initial_seal_or_writer_input(self):
        case = self.make_successor()
        self.start(case)
        self.ready(case)
        case.dispatch.capture(case.raw, observed=case.observed)
        sealed = case.dispatch._state
        self.assertIs(type(sealed), first_dispatch._ReplacementSealed)
        self.assertFalse(isinstance(sealed, first_dispatch._Sealed))
        self.assertEqual(set(sealed.__slots__), {
            "pins", "prepared", "provenance", "verified", "sample", "grant", "ref",
        })
        self.assertFalse(hasattr(sealed, "submission"))
        self.assertFalse(hasattr(sealed, "current"))

    def test_replacement_records_redact_their_representations(self):
        case = self.make_successor()
        self.assertEqual(repr(case.replacement_pins), "_ReplacementPins(<redacted>)")
        self.assertEqual(repr(case.claimed), "_ClaimedReplacement(<redacted>)")
        self.start(case)
        started = case.dispatch._state
        self.assertEqual(repr(started.provenance), "_ReplacementProvenance(<redacted>)")
        self.assertEqual(repr(started), "_ReplacementStarted(<redacted>)")
        self.assertEqual(
            repr(first_dispatch._ReplacementReadback(
                started.provenance, "replacement_start", None,
                replace(case.submission.submitted_at, nanoseconds=45),
                True, True, False, True,
            )),
            "_ReplacementReadback(<redacted>)",
        )
        self.ready(case)
        self.assertEqual(repr(case.dispatch._state), "_ReplacementReady(<redacted>)")



if __name__ == "__main__":
    unittest.main()
