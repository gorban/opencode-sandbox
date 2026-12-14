"""Offline contracts for shared named-provider admission and original-worker handoff."""

from array import array
from contextlib import ExitStack, contextmanager
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, replace
import ctypes
import errno
from hashlib import sha256
import json
import os
import select
import socket
import stat
import struct
import subprocess
from tempfile import TemporaryDirectory
from threading import Event, Lock, Thread, current_thread
import time
from traceback import format_exception
from types import MethodType, SimpleNamespace
import unittest
from unittest.mock import Mock, call, patch

from oc_claude.text_protocol import _WIRE_BYTES, TextWireError, read_native_turn, render_stock_reply
from oc_google.text_delivery import OriginalWorker, _tcp_identity
from oc_google.text_protocol import MAX_HTTP_BODY, collect_reply
from oc_google.text_turn import GoogleTextBinding, SyntheticGoogleTurn
from oc_google.tool_continuation import ToolContinuation, TurnBinding
from oc_openai.session_protocol import MAX_INTERACTIVE_HEADER, StreamAborted
from oc_providers import ordinary_charge_publication as charge_publication
from oc_providers import ordinary_charged_candidate as charged_candidate
from oc_providers import ordinary_entry_client as entry_client
from oc_providers import ordinary_entry_transport as transport
from oc_providers import ordinary_exposure_reservation as reservation
from oc_providers import ordinary_first_dispatch as first_dispatch
from oc_providers import ordinary_first_read_capture as first_read
from oc_providers import ordinary_gemini_tool_ingress as gemini_ingress
from oc_providers import ordinary_initial_cutover as initial_cutover
from oc_providers import ordinary_first_request, ordinary_text_result as text_result, prepared_route, worker_handoff
from oc_providers import ordinary_text_delivery as text_delivery
from oc_providers.catalog import (
    APPROVED_OPENCODE_PACKAGES_BY_KIND,
    DiscoveryBilling,
    DiscoveryCatalog,
    DiscoveryExclusion,
    DiscoveryExclusionReason,
    DiscoveryInstance,
    DiscoveryPlacement,
    DiscoveryRow,
    DiscoverySuggestionStatus,
    DiscoveryTarget,
    DiscoveryUiMode,
    ResolvedLaunchPlan,
    expected_provider_display_name,
)
from oc_providers.exposure_accounting import OutstandingDebit
from oc_providers.contracts import (
    ActiveBinding,
    ExcludedInstance,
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
from oc_providers import ordinary_installed_acquisition as acquisition
from oc_providers import ordinary_installed_client as installed_client
from oc_providers import ordinary_selected_route, worker_handoff
from oc_providers.worker_handoff import (
    WorkerHandoffError,
    WorkerHandoffBinding,
    receive_original_worker,
    send_original_worker,
)
from tests.test_exposure_accounting import _PublicationCase, _ReservationCase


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
    def __init__(self, composed, approval, submitted, target, raw, *, dispatch=None, pins=None, standalone=True):
        self.composed = composed
        self.approval = approval
        self.submitted = submitted
        self.target = target
        self.raw = raw
        self.pins = pins or first_dispatch._FirstWritePins(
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
        self.dispatch = dispatch or first_dispatch._FirstDispatch(require_current=self.current)
        if standalone:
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

    def native_pins(self, operation="a" * 64):
        google = self.approval.binding.registration.provider == "google"
        return first_dispatch._NativePrompt(
            self.approval.binding, self.observed.request_id, self.observed.event_id, self.observed.transfer_id,
            "holder-a", "attempt-a", operation,
            "session-a" if google else "1" * 32, None if google else "2" * 32,
        )

    def body_witness(self, transfer_commitment):
        boundary = self.raw.index(b"\r\n\r\n") + 4
        return first_dispatch._OriginalWorkerBodyReadback(
            "body-observation", "body-observer", transfer_commitment,
            self.observed.request_id, self.observed.event_id, self.observed.transfer_id,
            self.approval.binding, sha256(self.raw).hexdigest(), boundary, len(self.raw),
            sha256(self.raw[boundary:]).hexdigest(),
        )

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
                self.assertEqual(set(sealed.__slots__), {
                    "verified", "pins", "prepared", "sample", "body_readback", "native_prompt", "grant", "ref",
                })
                self.assertIsNone(sealed.native_prompt)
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

    def assert_native_capture_refused(self, case, body_readback, native_prompt):
        case.current.reset_mock()
        with patch.object(case.grant, "require_prepared") as prepared:
            self.assert_refuses(case.capture, body_readback=body_readback, native_prompt=native_prompt)
        prepared.assert_not_called()
        case.current.assert_not_called()
        self.assert_closed(case)
        case.grant.retire.assert_called_once_with()

    def test_native_capture_requires_exact_approved_fields(self):
        calls = []

        class ForeignString(str):
            def __eq__(self, other):
                calls.append(other)
                return True

        for field, value in (
            ("request_id", "other-request"), ("event_id", "other-event"), ("transfer_id", "other-transfer"),
            ("holder", ""), ("attempt", False), ("operation", "B" * 64), ("session", " "),
            ("challenge", "unexpected-google-challenge"),
            *((field, ForeignString("other")) for field in (
                "request_id", "event_id", "transfer_id", "holder", "attempt", "operation", "session",
            )),
        ):
            with self.subTest(field=field, value=value):
                case = self.make_dispatch()
                case.start()
                case.ready()
                self.assert_native_capture_refused(
                    case, case.body_witness("b" * 64), replace(case.native_pins(), **{field: value}),
                )
                self.assertEqual(calls, [])

    def test_native_capture_requires_original_binding_and_body(self):
        def incomplete(pins, witness):
            object.__delattr__(pins, "session")
            return pins, witness

        for condition, change in (
            ("equal foreign binding", lambda p, w: (replace(p, binding=replace(p.binding)), w)),
            ("missing field", incomplete),
            ("wrong type", lambda p, w: (SimpleNamespace(), w)),
            ("missing body", lambda p, w: (p, None)),
            ("wrong body", lambda p, w: (p, replace(w, body_sha256="d" * 64))),
        ):
            with self.subTest(condition=condition):
                case = self.make_dispatch()
                case.start()
                case.ready()
                pins, witness = change(case.native_pins(), case.body_witness("b" * 64))
                self.assert_native_capture_refused(case, witness, pins)

    def test_claude_native_capture_requires_distinct_codec_identifiers(self):
        for field, value in (
            ("challenge", None), ("challenge", "1" * 32), ("challenge", "A" * 32), ("session", "short-but-opaque"),
        ):
            with self.subTest(field=field, value=value):
                case = self.make_dispatch("claude")
                case.start()
                case.ready()
                self.assert_native_capture_refused(
                    case, case.body_witness("b" * 64), replace(case.native_pins(), **{field: value}),
                )

    def test_native_capture_codec_failure_is_terminal_before_callbacks(self):
        for kind, codec in (("google", "prompt_packet"), ("claude", "native_packet")):
            with self.subTest(kind=kind):
                case = self.make_dispatch(kind)
                case.start()
                case.ready()
                with patch.object(first_dispatch, codec, side_effect=ValueError("private packet")) as encode:
                    self.assert_native_capture_refused(case, case.body_witness("b" * 64), case.native_pins())
                encode.assert_called_once()

    def test_native_capture_rechecks_the_verified_literal_and_provider(self):
        for fault in ("digest", "blank", "provider"):
            with self.subTest(fault=fault):
                case = self.make_dispatch()
                case.start()
                case.ready()
                ready = case.dispatch._state
                pins = case.native_pins()
                body = case.body_witness("b" * 64)
                verified = verify_ordinary_first_request(
                    case.raw, submission=ready.submission, approved=ready.approved, observed=case.observed,
                )
                if fault == "digest":
                    verified = replace(verified, prompt_sha256="c" * 64)
                elif fault == "blank":
                    object.__setattr__(ready.submission.draft, "prompt", b" ")
                else:
                    binding = replace(verified.binding, registration=replace(verified.binding.registration,
                                                                             provider="openai"))
                    verified = replace(verified, binding=binding)
                    pins = replace(pins, binding=binding, session="1" * 32, challenge="2" * 32)
                    body = replace(body, binding=binding)
                with patch.object(first_dispatch, "verify_ordinary_first_request", return_value=verified):
                    self.assert_native_capture_refused(case, body, pins)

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


class _FirstWriteWitness:
    def __init__(self, head):
        self.head = head
        self.phases = []

    def readback(self):
        self.phases.append("readback")
        return self.head

    def prepare(self, proposal):
        self.phases.append("prepare")
        if self.head != proposal.base:
            raise AssertionError("reservation base changed")
        self.head = reservation._WitnessHead(reservation._Phase.PREPARED_BLOCKING, proposal, "8" * 64)
        return self.head

    def complete(self, prepared):
        self.phases.append("complete")
        if self.head != prepared:
            raise AssertionError("reservation preparation changed")
        self.head = replace(prepared, phase=reservation._Phase.RECORDED_UNRESOLVED,
                            commit_id="9" * 64)
        return self.head


class _FirstWriteFixture(_FirstWorkerFixture):
    @staticmethod
    def native_wire(kind, literal=b"  caf\xc3\xa9 sandbox  "):
        if kind == "google":
            return (b'{"jsonrpc":"2.0","id":3,"method":"session/prompt","params":{"sessionId":"session-a",'
                    b'"prompt":[{"type":"text","text":"' + literal + b'"}]}}\n')
        return (b'{"type":"user","session":"11111111111111111111111111111111",'
                b'"challenge":"22222222222222222222222222222222","role":"user","text":"' + literal + b'"}\n')

    def compose_write(self, kind, mode, text, raw, clock, cutoff):
        if mode is None:
            mode = DiscoveryUiMode.FULL if kind == "google" else DiscoveryUiMode.MINI
        text = self.prompt if text is None else text
        composed, approval, submitted = self.make_composed(kind, mode, prompt=text.encode())
        case = _FirstDispatchCase(
            composed, approval, submitted, self.make_worker_target(),
            self.wire(self.request_body(text)) if raw is None else raw,
        )
        case.pins = replace(case.pins, cutoff=case.moment(cutoff))
        case.samples.update(write_preflight=case.moment(320), write_return=case.moment(450))
        if clock is not None:
            case.current.side_effect = lambda _pins, phase, _prepared: (
                clock() if phase.startswith("write_") else case.samples[phase]
            )
        return case, approval, text

    def make_write(self, kind="google", *, witness=True, native=True,
                   captured_transfer_commitment=None, text=None, mode=None, raw=None,
                   operation="a" * 64, transfer_commitment=None, clock=None, cutoff=500, capture=True):
        case, approval, text = self.compose_write(kind, mode, text, raw, clock, cutoff)
        guards = self.prepare_write_grant(case, operation)
        case.start()
        case.ready()
        if not capture:
            case.current.side_effect = lambda _pins, phase, _prepared: clock()
        return self.write_evidence(
            case, kind, text, guards, operation, transfer_commitment, clock,
            capture=capture, witness=witness, native=native,
            captured_transfer_commitment=captured_transfer_commitment,
        )

    def prepare_write_grant(self, case, operation, *, stop=None, lease=None):
        binding = case.approval.binding
        if stop is None:
            stop = Event()
        grant_fence, outer_guard, canonical_guard = Lock(), Lock(), Lock()
        cell = first_dispatch._FirstWriteScopeCell(
            first_dispatch._FirstWriteScopeState(True, operation, binding, lease),
        )
        checker = first_dispatch._FenceFirstWriteCurrent(
            binding, operation, os.getpid(), current_thread(),
            stop, cell, lease,
        )
        case.grant_deadline = time.monotonic() + 30
        case.grant = PreparedRouteGrant(
            binding, fence=grant_fence, pending_stop=stop,
            current_binding=checker, deadline=case.grant_deadline,
        )
        return grant_fence, outer_guard, canonical_guard, checker, cell, stop

    def write_evidence(self, case, kind, text, guards, operation, transfer_commitment, clock, *,
                       capture, witness=True, native=True, captured_transfer_commitment=None, successor=None):
        approval = case.approval
        grant_fence, outer_guard, canonical_guard, checker, cell, stop = guards
        if transfer_commitment is None:
            transfer_commitment = sha256(b"original transfer-a").hexdigest()
        body_readback = (
            case.body_witness(transfer_commitment if captured_transfer_commitment is None
                              else captured_transfer_commitment)
            if successor is None else case.witness
        )
        if capture:
            case.capture(
                body_readback=body_readback if witness else None,
                native_prompt=case.native_pins(operation) if witness and native else None,
            )

        archive = _ReservationCase(self.enterContext(ExitStack())) if successor is None else successor.archive
        packet = json.dumps(
            {"provider": kind, "model": "shared", "text": text}, ensure_ascii=False, separators=(",", ":"),
        ).encode() if successor is None else successor.packet
        packet_digest = sha256(packet).hexdigest()
        grant_commitment = (first_dispatch._grant_commitment(case.grant.reference)
                            if successor is None else successor.permit.grant_commitment)
        intent = replace(
            archive.intent, route=approval.binding, operation=operation, owner=case.pins.owner_instance,
            generation=approval.binding.registration.generation,
            grant_commitment=grant_commitment,
            submission_commitment=sha256(b"consumed submission").hexdigest(),
            retirement_commitment=sha256(b"discovery retirement").hexdigest(),
            custody_commitment=sha256(b"worker custody").hexdigest(),
            worker_body_sha256=body_readback.body_sha256,
            worker_transfer_commitment=transfer_commitment,
        )
        holder, attempt = "holder-a", "attempt-a"
        endpoint = sha256(b"owned endpoint").hexdigest()
        if successor is not None:
            intent = replace(intent, **successor.intent_commitments)
            holder, attempt = successor.permit.holder, successor.lease.attempt
            endpoint = successor.permit.endpoint_commitment
        transport_identity = sha256(b"owned transport").hexdigest()
        transform = sha256(b"transport transform").hexdigest()
        archive.intent = intent
        archive.approved = reservation._ApprovedWire(packet_digest, len(packet), "egress-owner", endpoint, True)
        archive.witness = _FirstWriteWitness(archive.prior)
        archive.authority = replace(
            archive.authority, intent=intent, wire=archive.approved, cutoff=case.pins.cutoff,
        )
        tick = 320 if successor is None else 496

        def fixture_clock():
            nonlocal tick
            tick += 1
            return case.moment(tick)

        clock = fixture_clock if clock is None else clock

        def current(authority):
            return reservation._Current(authority, clock(), False)

        def check_continuity():
            self.assertTrue(outer_guard.locked())
            self.assertTrue(grant_fence.locked())
            self.assertTrue(canonical_guard.locked())
            case.dispatch._write_guard(case.dispatch._state)

        continuity = first_dispatch._FirstWriteContinuity(
            check_continuity, archive.witness.readback, archive.witness.prepare, archive.witness.complete,
        )
        leaf = reservation.HeldExposureAppend._from_owner(
            archive.authority, require_current=current, measure=archive.measure, continuity=continuity,
        )
        effects = []
        release_count = []
        accepted_at = []
        def acquire():
            if not canonical_guard.acquire(blocking=False):
                raise AssertionError("canonical loan acquired twice")
            def release():
                release_count.append(True)
                canonical_guard.release()
            def readback():
                return first_dispatch._LoanRelease(attempt, operation, "loan-a", not canonical_guard.locked())
            return first_dispatch._BorrowedLoan(leaf, "loan-a", release, readback)

        def sink(buffer):
            effects.append(buffer)
            accepted_at.append(clock())
            return len(buffer)

        def acceptance():
            return first_dispatch._ProviderWriteAcceptance(
                "acceptance-observer", "acceptance-a", attempt, operation,
                endpoint, transport_identity, transform, packet_digest, len(packet), accepted_at[0],
            )

        phase_calls = []
        def check_phase(phase):
            nonlocal tick
            phase_calls.append(phase)
            self.assertTrue(outer_guard.locked())
            self.assertEqual(grant_fence.locked(), phase in ("reservation_entry", "known_loan", "sink_entry"))
            if phase == "acceptance":
                tick = max(tick, 450 if successor is None else 550)

        native_digest = sha256(self.native_wire(kind, text.encode())).hexdigest()
        handoffs = (native_digest,) if kind == "google" else (
            sha256(b"original SDK handoff").hexdigest(), native_digest,
        )
        ports = first_dispatch._FirstWritePorts(
            acquire, leaf, leaf._current, leaf._measure, leaf._continuity,
            sink, acceptance, clock, check_phase,
        )
        held = first_dispatch._HeldFirstWrite(
            case.pins.owner_instance, holder, attempt, operation,
            approval.binding, approval.request_id, approval.event_id,
            case.observed.transfer_id, transfer_commitment, body_readback,
            case.grant, case.grant.reference, grant_commitment, grant_fence, outer_guard, canonical_guard,
            checker, cell, stop, archive.binding, intent, intent.cohort, intent.reserved_usage,
            approval.binding.registration.generation, endpoint, transport_identity, transform,
            "egress-owner", packet_digest, len(packet), "application-observer", "application-observation",
            "acceptance-observer", handoffs, case.pins.cutoff, ports,
        )
        observed = first_dispatch._ObservedApplication(
            "application-observation", "application-observer", held.owner_instance, held.holder,
            held.attempt, held.operation, held.request_id, held.event_id, held.binding,
            held.credential_generation, held.transfer_id, held.transfer_commitment,
            held.grant_commitment, held.endpoint_commitment, held.transport_identity,
            held.transport_transform, case.observed.request_sha256, body_readback.body_sha256,
            case.dispatch._state.verified.prompt_sha256 if capture else sha256(text.encode()).hexdigest(),
            handoffs, packet_digest, len(packet), approval.binding.model,
            first_dispatch._ApplicationScope.PRE_WRITE_PROVIDER_APPLICATION_PLAINTEXT,
            first_dispatch._ApplicationPhase.FIRST_INFERENCE,
            first_dispatch._ApplicationShape.SINGLE_LITERAL_TEXT, True, 0, 0, 1, 0,
        )
        offer = first_dispatch._FirstWriteOffer(packet, len(packet), packet_digest)
        return case, held, offer, observed, outer_guard, archive, effects, release_count, phase_calls


class OrdinaryFirstProviderWriteTests(_FirstWriteFixture, unittest.TestCase):
    def make_text_result(self, kind="google"):
        case, held, offer, observed, outer, archive, _, _, _ = self.make_write(kind)
        records = []
        record_possible_send = reservation.record_possible_send

        def observe_reservation(loan, intent, wire):
            recorded = record_possible_send(loan, intent, wire)
            records.append(recorded)
            return recorded

        with outer, patch.object(reservation, "record_possible_send", observe_reservation):
            receipt = case.dispatch.write_first(held, offer, observed)
        recorded, = records
        acceptance = held.ports.observe_acceptance()
        spend_commit = archive.witness.head.commit_id
        first_write = first_dispatch._first_write_acceptance_receipt(acceptance)
        key = active_turn._TurnKey(
            held.binding, held.owner_instance, held.holder, held.attempt, held.grant_commitment,
            held.endpoint_commitment,
        )
        accepted = active_turn._AcceptedSpend(
            key, spend_commit, first_write, offer.packet_sha256, acceptance.accepted_at,
        )
        scope = text_result._ResultScope(
            held.binding, held.owner_instance, held.holder, held.attempt, held.operation, spend_commit,
            first_write, offer.packet_sha256, held.transfer_commitment, held.endpoint_commitment,
        )
        require_total = kind == "google"
        session = "session-a" if require_total else "1" * 32
        prompt = "3" if require_total else "2" * 32
        native_packet_digest = held.local_handoffs[-1]
        policy = text_result._UsagePolicy("synthetic_tokens", 20, 20, require_total)
        origin = text_result._HeldTextResultOrigin(
            receipt, recorded, accepted, held.transfer_commitment, held.cutoff, "app-reader", "response-a",
            "holder-reader", session, prompt, policy, native_packet_digest,
        )
        terminal, decoded, observed_total = self.decode_text_result(kind, held.binding.model, session, prompt)
        holder_result = text_result._ObservedTextResult(
            scope, "holder-reader", terminal, case.moment(470), True, 1, 0, 0, 0, 0, 0,
            decoded.text.encode(),
            text_result._TextUsage("synthetic_tokens", decoded.input_tokens, decoded.output_tokens, observed_total),
        )
        # An independent, inert fixture supplies the application observation.
        app_bytes = b'{"output_count":2,"text":"caf\\u00e9 reply","input_count":3}'
        sample = json.loads(app_bytes)
        app_digest = sha256(app_bytes).hexdigest()
        app_terminal = text_result._TerminalResult("application-terminal", app_digest, app_digest)
        app_result = text_result._ObservedTextResult(
            scope, "app-reader", app_terminal, case.moment(460), True, 1, 0, 0, 0, 0, 0,
            sample["text"].encode(),
            text_result._TextUsage("synthetic_tokens", sample["input_count"], sample["output_count"],
                                   5 if require_total else None),
        )
        return (origin, text_result._ApplicationTextResult("response-a", app_result),
                text_result._NativeTextResult(session, prompt, holder_result, native_packet_digest), case.moment(480))

    def decode_text_result(self, kind, model, session, prompt):
        parts = ("caf", "é reply")
        if kind == "google":
            frames = [{"jsonrpc": "2.0", "method": "session/update", "params": {
                "sessionId": session, "update": {"sessionUpdate": "agent_message_chunk",
                                                 "content": {"type": "text", "text": part}},
            }} for part in parts]
            frames.append({"jsonrpc": "2.0", "id": 3, "result": {"stopReason": "end_turn", "usage": {
                "inputTokens": 3, "outputTokens": 2, "totalTokens": 5,
            }}})
            lines = tuple(json.dumps(frame).encode() + b"\n" for frame in frames)
            wire = b"".join(lines)
            decoded = collect_reply(wire, session_id=session, prompt_limit=20, output_limit=20)
            observed_total = frames[-1]["result"]["usage"]["totalTokens"]
        else:
            route = {"session": session, "challenge": prompt, "model": model}
            frames = [{"type": "delta", **route, "role": "assistant", "text": part} for part in parts]
            frames.append({"type": "result", **route, "stop": "end_turn", "tool_calls": 0,
                           "input_tokens": 3, "output_tokens": 2})
            lines = tuple(json.dumps(frame).encode() + b"\n" for frame in frames)
            wire = b"".join(lines)
            decoded = read_native_turn(lines, session=session, challenge=prompt, model=model,
                                       max_input=20, max_output=20)
            observed_total = None
        terminal = text_result._TerminalResult(
            "holder-terminal", sha256(wire).hexdigest(), sha256(lines[-1]).hexdigest(),
        )
        return terminal, decoded, observed_total

    @staticmethod
    def expected_native_return_digest(receipt, session, correlation, packet_digest):
        pins = [
            receipt.binding.registration.provider, receipt.holder, receipt.attempt, receipt.operation,
            receipt.original_worker_transfer_commitment, session, correlation, packet_digest,
        ]
        canonical_json = json.dumps(pins, sort_keys=True, separators=(",", ":"))
        return sha256(b"ordinary-initial-native-return-v1\0" + canonical_json.encode("ascii") + b"\n").hexdigest()

    def test_initial_text_result_matches_both_native_lanes_without_effects(self):
        for kind in ("google", "claude"):
            with self.subTest(kind=kind):
                origin, app, native, now = self.make_text_result(kind)
                with patch.object(first_dispatch._FirstDispatch, "write_first") as write, \
                     patch.object(reservation, "record_possible_send") as settle, \
                     patch.object(worker_handoff, "send_original_worker") as send:
                    matched = text_result._match_initial_text_result(origin, app, native, now)
                for effect in (write, settle, send):
                    effect.assert_not_called()
                literal = "café reply".encode()
                self.assertIs(matched.receipt, origin.receipt)
                packet_digest = sha256(self.native_wire(kind, self.prompt.encode())).hexdigest()
                self.assertEqual(origin.native_packet_sha256, packet_digest)
                self.assertEqual(native.native_packet_sha256, packet_digest)
                self.assertEqual(origin.receipt.native_return_sha256, self.expected_native_return_digest(
                    origin.receipt, native.holder_session, native.prompt_correlation, packet_digest,
                ))
                self.assertEqual((matched.text_size, matched.text_sha256), (len(literal), sha256(literal).hexdigest()))
                self.assertEqual((matched.usage.input_count, matched.usage.output_count), (3, 2))
                self.assertIs(matched.application_terminal, app.observed.terminal)
                self.assertIs(matched.native_terminal, native.observed.terminal)
                self.assertEqual(matched.application_terminal.transcript_sha256,
                                 matched.application_terminal.terminal_sha256)
                self.assertNotEqual(matched.application_terminal.transcript_sha256,
                                    matched.native_terminal.transcript_sha256)
                self.assertEqual(repr(origin), "_HeldTextResultOrigin(<redacted>)")
                self.assertEqual(repr(native), "_NativeTextResult(<redacted>)")
                self.assertEqual(repr(matched), "_MatchedTextResult(<redacted>)")

    def assert_text_result_refused(self, origin, app, native, now):
        with patch.object(worker_handoff, "send_original_worker") as send:
            with self.assertRaisesRegex(ProviderIntegrityError, "^ordinary_text_result_refused$"):
                text_result._match_initial_text_result(origin, app, native, now)
            send.assert_not_called()

    def test_initial_text_result_refuses_jointly_crossed_native_session_or_challenge(self):
        for kind, change in (
            ("google", {"holder_session": "session-b"}),
            ("claude", {"prompt_correlation": "3" * 32}),
        ):
            with self.subTest(kind=kind):
                origin, app, native, now = self.make_text_result(kind)
                self.assert_text_result_refused(replace(origin, **change), app, replace(native, **change), now)

    def test_initial_text_result_refuses_crossed_native_packet_or_receipt_digest(self):
        different_digest = sha256(b"unrelated native packet").hexdigest()
        for kind in ("google", "claude"):
            with self.subTest(kind=kind):
                origin, app, native, now = self.make_text_result(kind)
                other_origin = replace(origin, native_packet_sha256=different_digest)
                other_native = replace(native, native_packet_sha256=different_digest)
                self.assert_text_result_refused(other_origin, app, native, now)
                self.assert_text_result_refused(origin, app, other_native, now)
                self.assert_text_result_refused(other_origin, app, other_native, now)
                wrong_receipt = replace(origin.receipt, native_return_sha256=different_digest)
                self.assert_text_result_refused(replace(origin, receipt=wrong_receipt), app, native, now)

    def test_initial_text_result_refuses_malformed_native_pins_before_equality(self):
        class ForeignString(str):
            __eq__ = Mock(side_effect=AssertionError("compared malformed primitive"))
            __ne__ = Mock(side_effect=AssertionError("compared malformed primitive"))

        origin, app, native, now = self.make_text_result()
        for field, value in (
            ("holder_session", None), ("prompt_correlation", 3), ("native_packet_sha256", None),
            ("native_packet_sha256", "A" * 64), ("native_packet_sha256", "0" * 63),
            ("holder_session", ForeignString(native.holder_session)),
            ("prompt_correlation", ForeignString(native.prompt_correlation)),
            ("native_packet_sha256", ForeignString(native.native_packet_sha256)),
        ):
            with self.subTest(field=field, value_type=type(value)):
                self.assert_text_result_refused(replace(origin, **{field: value}), app, native, now)
                self.assert_text_result_refused(origin, app, replace(native, **{field: value}), now)
        for value in (None, ForeignString(origin.receipt.native_return_sha256)):
            receipt = replace(origin.receipt, native_return_sha256=value)
            self.assert_text_result_refused(replace(origin, receipt=receipt), app, native, now)
        for record, field in (
            (origin, "native_packet_sha256"), (native, "native_packet_sha256"), (origin.receipt, "native_return_sha256"),
        ):
            with self.subTest(record=type(record), missing=field):
                missing = replace(record)
                object.__delattr__(missing, field)
                if record is origin:
                    self.assert_text_result_refused(missing, app, native, now)
                elif record is native:
                    self.assert_text_result_refused(origin, app, missing, now)
                else:
                    self.assert_text_result_refused(replace(origin, receipt=missing), app, native, now)
        for comparison in (ForeignString.__eq__, ForeignString.__ne__):
            comparison.assert_not_called()

    def test_native_return_commitment_refuses_invalid_provider_and_correlation_pins(self):
        class ForeignString(str):
            __eq__ = Mock(side_effect=AssertionError("compared malformed primitive"))
            __ne__ = Mock(side_effect=AssertionError("compared malformed primitive"))

        google = {
            "provider": "google", "holder": "holder-a", "attempt": "attempt-a", "operation": "a" * 64,
            "worker_transfer_commitment": "b" * 64, "session": "session-a", "correlation": "3",
            "packet_sha256": "c" * 64,
        }
        claude = {**google, "provider": "claude", "session": "1" * 32, "correlation": "2" * 32}
        invalid = (
            (google, {"provider": "openai"}), (google, {"provider": ForeignString("google")}),
            (google, {"holder": None}), (google, {"attempt": "invalid attempt"}),
            (google, {"correlation": "4"}), (google, {"correlation": ForeignString("3")}),
            (google, {"worker_transfer_commitment": "B" * 64}),
            (claude, {"session": "g" * 32}), (claude, {"correlation": "2" * 31}),
            (claude, {"correlation": "1" * 32}),
        )
        for pins, change in invalid:
            with self.subTest(provider=pins["provider"], field=tuple(change)):
                with self.assertRaisesRegex(ProviderIntegrityError, "^ordinary_first_dispatch_refused$"):
                    first_dispatch._native_return_commitment(**{**pins, **change})
        for comparison in (ForeignString.__eq__, ForeignString.__ne__):
            comparison.assert_not_called()

    def test_initial_text_result_refuses_crossed_origin_even_for_equal_text(self):
        origin, app, native, now = self.make_text_result()
        _, _, other_native, _ = self.make_text_result("claude")
        self.assertEqual(app.observed.text, other_native.observed.text)
        self.assert_text_result_refused(origin, app, other_native, now)
        scope = app.observed.scope
        digest = sha256(b"different scope digest").hexdigest()
        crossed_scopes = (
            replace(scope, application_request_sha256=digest), replace(scope, worker_transfer_commitment=digest),
            replace(scope, endpoint_commitment=digest), replace(scope, attempt="another-attempt"),
            replace(scope, binding=replace(scope.binding, model="another-model")),
            replace(scope, binding=replace(scope.binding, registration=replace(
                scope.binding.registration, generation="another-generation",
            ))),
            replace(scope, binding=replace(scope.binding, registration=replace(
                scope.binding.registration, selection_epoch="another-selection",
            ))),
            replace(scope, binding=replace(scope.binding, registration=replace(
                scope.binding.registration, label="another-registration",
            ))),
        )
        for crossed in crossed_scopes:
            with self.subTest(scope=crossed):
                self.assert_text_result_refused(origin, replace(app, observed=replace(app.observed, scope=crossed)),
                                                native, now)
        self.assert_text_result_refused(origin, replace(app, response_association="other-response"), native, now)
        self.assert_text_result_refused(origin, app, replace(native, prompt_correlation="other-prompt"), now)
        self.assert_text_result_refused(origin, app, replace(native, holder_session="other-session"), now)
        self.assert_text_result_refused(replace(origin, accepted=replace(origin.accepted, first_write_receipt=digest)),
                                        app, native, now)

        record = origin.recorded_reservation
        for changed in (replace(record, pool=replace(record.pool, revision=record.pool.revision + 1)),
                        replace(record, file_sha256=digest), replace(record, frame_sha256=digest), replace(record)):
            changed_origin = replace(origin, receipt=replace(origin.receipt, recorded_reservation=changed))
            self.assert_text_result_refused(changed_origin, app, native, now)
        for corrupted in (replace(record, file_sha256=record.frame_sha256),
                          replace(record, pool=replace(record.pool, revision=True)),
                          replace(record, pool=replace(record.pool, revision=0))):
            changed_origin = replace(origin, recorded_reservation=corrupted,
                                     receipt=replace(origin.receipt, recorded_reservation=corrupted))
            self.assert_text_result_refused(changed_origin, app, native, now)

    def test_initial_text_result_refuses_copied_response_identities(self):
        origin, app, native, now = self.make_text_result()
        app_terminal, native_terminal = app.observed.terminal, native.observed.terminal
        copied = {
            "whole native terminal": native_terminal,
            "native terminal ID": replace(app_terminal, terminal_id=native_terminal.terminal_id),
            "native transcript digest": replace(app_terminal, transcript_sha256=native_terminal.transcript_sha256),
            "native terminal digest": replace(app_terminal, terminal_sha256=native_terminal.terminal_sha256),
            "native terminal hash in application transcript": replace(
                app_terminal, transcript_sha256=native_terminal.terminal_sha256,
            ),
        }
        for label, terminal in copied.items():
            with self.subTest(label=label):
                changed = replace(app, observed=replace(app.observed, terminal=terminal))
                self.assert_text_result_refused(origin, changed, native, now)

        scope, record = app.observed.scope, origin.recorded_reservation
        origin_digests = (
            scope.application_request_sha256, scope.worker_transfer_commitment, scope.operation,
            scope.reservation_commit, scope.first_write_receipt, scope.endpoint_commitment,
            origin.receipt.grant_commitment, record.file_sha256, record.frame_sha256, record.pool.snapshot_digest,
            origin.native_packet_sha256, origin.receipt.native_return_sha256,
        )
        for index, digest in enumerate(origin_digests):
            with self.subTest(observer="application", origin_digest=index):
                changed_app = replace(app, observed=replace(
                    app.observed, terminal=replace(app_terminal, transcript_sha256=digest),
                ))
                self.assert_text_result_refused(origin, changed_app, native, now)
            with self.subTest(observer="native", origin_digest=index):
                changed_native = replace(native, observed=replace(
                    native.observed, terminal=replace(native_terminal, terminal_sha256=digest),
                ))
                self.assert_text_result_refused(origin, app, changed_native, now)

    def test_initial_text_result_refuses_overlapping_held_origin_digests(self):
        origin, app, native, now = self.make_text_result()
        scope = app.observed.scope
        record = replace(origin.recorded_reservation, operation=scope.application_request_sha256)
        operation_alias = replace(origin, recorded_reservation=record, receipt=replace(
            origin.receipt, operation=record.operation, recorded_reservation=record,
        ))
        transfer_alias = replace(origin, worker_transfer_commitment=scope.endpoint_commitment, receipt=replace(
            origin.receipt, original_worker_transfer_commitment=scope.endpoint_commitment,
        ))
        packet_alias = replace(origin, native_packet_sha256=scope.application_request_sha256)
        for label, changed, changed_scope in (
            ("operation", operation_alias, replace(scope, operation=record.operation)),
            ("worker transfer", transfer_alias, replace(scope, worker_transfer_commitment=scope.endpoint_commitment)),
            ("native packet", packet_alias, scope),
        ):
            with self.subTest(label=label):
                digest = self.expected_native_return_digest(
                    changed.receipt, changed.holder_session, changed.prompt_correlation, changed.native_packet_sha256,
                )
                changed = replace(changed, receipt=replace(changed.receipt, native_return_sha256=digest))
                changed_app = replace(app, observed=replace(app.observed, scope=changed_scope))
                changed_native = replace(native, observed=replace(native.observed, scope=changed_scope),
                                         native_packet_sha256=changed.native_packet_sha256)
                self.assert_text_result_refused(changed, changed_app, changed_native, now)

        for digest in (scope.application_request_sha256, origin.native_packet_sha256):
            aliased_receipt = replace(origin.receipt, native_return_sha256=digest)
            aliased_origin = replace(origin, receipt=aliased_receipt)
            with self.subTest(aliased_receipt_digest=digest):
                with self.assertRaisesRegex(ProviderIntegrityError, "^ordinary_text_result_refused$"):
                    text_result._validate_result_identities(
                        aliased_origin, scope, app.observed.terminal, native.observed.terminal,
                    )

    def test_initial_text_result_refuses_route_binding_digests_as_reply_evidence(self):
        origin, app, native, now = self.make_text_result()
        # The writer fixture reuses the configuration value as its operation ID
        # and has no exposure seal. Give each digest its own value here.
        binding = replace(origin.receipt.binding, config_digest=sha256(b"held config seal").hexdigest(),
                          exposure_digest=sha256(b"held exposure seal").hexdigest())
        origin = replace(origin, receipt=replace(origin.receipt, binding=binding), accepted=replace(
            origin.accepted, key=replace(origin.accepted.key, binding=binding),
        ))
        app = replace(app, observed=replace(app.observed, scope=replace(app.observed.scope, binding=binding)))
        native = replace(native, observed=replace(
            native.observed, scope=replace(native.observed.scope, binding=binding),
        ))
        self.assertIs(text_result._match_initial_text_result(origin, app, native, now).receipt, origin.receipt)
        for field in ("config_digest", "placement_digest", "exposure_digest"):
            digest = getattr(binding, field)
            with self.subTest(field=field, observer="application"):
                changed = replace(app, observed=replace(
                    app.observed, terminal=replace(app.observed.terminal, terminal_sha256=digest),
                ))
                self.assert_text_result_refused(origin, changed, native, now)
            with self.subTest(field=field, observer="native"):
                changed = replace(native, observed=replace(
                    native.observed, terminal=replace(native.observed.terminal, transcript_sha256=digest),
                ))
                self.assert_text_result_refused(origin, app, changed, now)

    def test_initial_text_result_refuses_incomplete_late_or_different_observation(self):
        origin, app, native, now = self.make_text_result()
        observed, usage = app.observed, app.observed.usage
        invalid = {
            "terminal evidence": {"terminal": None}, "incomplete": {"complete": False},
            "before write": {"observed_at": replace(origin.receipt.accepted_at, nanoseconds=100)},
            "after owner sample": {"observed_at": replace(now, nanoseconds=now.nanoseconds + 1)},
            "at cutoff": {"observed_at": origin.cutoff},
            "other boot": {"observed_at": replace(now, boot_id="other-boot")},
            "other resume": {"observed_at": replace(now, resume_epoch="other-resume")},
            "wrong observer": {"observer": native.observed.observer},
            "extra inference": {"inference_count": 2}, "boolean inference": {"inference_count": True},
            "boolean tool count": {"tool_attempts": False}, "unknown tool count": {"tool_attempts": None},
            "invalid UTF-8": {"text": b"\xed\xa0\x80"},
            "equivalent spelling": {"text": "cafe\u0301 reply".encode()},
            "too long": {"text": b"x" * 4097}, "empty text": {"text": b""},
            "different applicable usage": {"usage": replace(usage, output_count=3, total_count=6)},
            "unknown units": {"usage": replace(usage, units="other_units")},
            "missing total": {"usage": replace(usage, total_count=None)},
            "wrong total": {"usage": replace(usage, total_count=4)},
            "boolean usage": {"usage": replace(usage, input_count=True)},
            "over limit": {"usage": replace(usage, output_count=21, total_count=24)},
        }
        tool_signals = ("tool_callbacks", "tool_attempts", "tool_executions", "tool_declarations", "tool_external_effects")
        for signal in tool_signals:
            invalid[signal] = {signal: 1}
        for label, change in invalid.items():
            with self.subTest(label=label):
                changed = replace(app, observed=replace(observed, **change))
                self.assert_text_result_refused(origin, changed, native, now)
        invalid_cutoff = replace(origin.cutoff, nanoseconds=float(origin.cutoff.nanoseconds))
        self.assert_text_result_refused(replace(origin, cutoff=invalid_cutoff), app, native, now)
        invalid_policy = replace(origin.usage_policy, units="other_units")
        self.assert_text_result_refused(replace(origin, usage_policy=invalid_policy), app, native, now)

    def test_one_real_grant_reservation_release_and_sink_for_gemini_and_claude(self):
        for kind in ("google", "claude"):
            with self.subTest(kind=kind):
                case, held, offer, observed, outer, archive, effects, releases, phases = self.make_write(kind)
                records = []
                record_possible_send = reservation.record_possible_send

                def observe_reservation(loan, intent, wire):
                    recorded = record_possible_send(loan, intent, wire)
                    records.append(recorded)
                    return recorded

                with outer, patch.object(reservation, "record_possible_send", observe_reservation):
                    receipt = case.dispatch.write_first(held, offer, observed)
                self.assertIs(type(receipt), first_dispatch._FirstWriteReceipt)
                witness_head = archive.witness.head
                proposal = witness_head.proposal
                self.assertEqual(len(records), 1)
                recorded = receipt.recorded_reservation
                self.assertIs(recorded, records[0])
                self.assertEqual(recorded.pool, proposal.pool)
                self.assertEqual(recorded.pool.revision, held.prior_pool.revision + 1)
                self.assertEqual(recorded.file_sha256, proposal.file_sha256)
                self.assertEqual(recorded.frame_sha256, proposal.frame_sha256)
                self.assertEqual(recorded.operation, held.operation)
                self.assertEqual(recorded.commit_id, witness_head.commit_id)
                self.assertEqual(recorded.provider_application_request_sha256, offer.packet_sha256)
                self.assertEqual(receipt.durable_spend_receipt, witness_head.commit_id)
                self.assertEqual(receipt.provider_application_sha256, offer.packet_sha256)
                transfer_commitment = receipt.original_worker_transfer_commitment
                self.assertEqual(transfer_commitment, held.body_readback.worker_transfer_commitment)
                self.assertEqual(transfer_commitment, sha256(b"original transfer-a").hexdigest())
                self.assertEqual(repr(receipt), "_FirstWriteReceipt(<redacted>)")
                self.assertEqual(effects, [offer.packet])
                self.assertEqual(releases, [True])
                self.assertEqual(phases, ["preflight", "grant_entry", "reservation_entry",
                                          "known_loan", "sink_entry", "acceptance"])
                self.assertIs(case.dispatch._state, first_dispatch._Status.CLOSED)

    def test_fixed_reply_uses_independent_native_wire_literals(self):
        prompt = "Reply with exactly: ok"
        for kind in ("google", "claude"):
            with self.subTest(kind=kind):
                case, held, offer, observed, outer, archive, effects, releases, _ = self.make_write(kind, text=prompt)
                expected = sha256(self.native_wire(kind, b"Reply with exactly: ok")).hexdigest()
                commitment = case.dispatch._state.native_prompt
                self.assertEqual(commitment.packet_sha256, expected)
                self.assertEqual(held.local_handoffs[-1], expected)
                self.assertNotEqual(offer.packet_sha256, expected)
                self.assertEqual(set(commitment.__slots__), {
                    "holder", "attempt", "operation", "packet_sha256", "native_return_sha256",
                })
                self.assertEqual(repr(commitment), "_NativePromptCommitment(<redacted>)")
                self.assertEqual(repr(case.native_pins()), "_NativePrompt(<redacted>)")
                with outer:
                    case.dispatch.write_first(held, offer, observed)
                self.assertEqual(archive.witness.phases.count("complete"), 1)
                self.assertEqual(effects, [offer.packet])
                self.assertEqual(releases, [True])

    def test_local_handoff_matches_the_submitted_prompt(self):
        changed = (b'{"jsonrpc":"2.0","id":3,"method":"session/prompt","params":{"sessionId":"session-a",'
                   b'"prompt":[{"type":"text","text":" caf\xc3\xa9 sandbox  "}]}}\n')
        for kind, fault, change in (
            ("google", "changed whitespace", lambda _: (sha256(changed).hexdigest(),)),
            ("google", "extra slot", lambda hops: (sha256(b"unexpected extra hop").hexdigest(), *hops)),
            ("claude", "missing SDK slot", lambda hops: hops[1:]),
        ):
            with self.subTest(kind=kind, fault=fault):
                case, held, offer, observed, outer, archive, effects, releases, phases = self.make_write(kind)
                handoffs = change(held.local_handoffs)
                held = replace(held, local_handoffs=handoffs)
                observed = replace(observed, local_handoffs=handoffs)
                sealed = case.dispatch._state
                with outer, self.assertRaisesRegex(ProviderIntegrityError, "^ordinary_first_dispatch_refused$"):
                    case.dispatch.write_first(held, offer, observed)
                self.assertIs(case.dispatch._state, sealed)
                self.assertFalse(case.grant._spent)
                self.assertEqual((archive.witness.phases, effects, releases, phases), ([], [], [], []))

    def assert_native_write_refused(self, fixture, *, held=None, observed=None):
        case, original_held, offer, original_observed, outer, archive, effects, releases, phases = fixture
        sealed = case.dispatch._state
        case.current.reset_mock()
        with (
            outer,
            patch.object(case.grant, "dispatch_once") as dispatch,
            self.assertRaisesRegex(ProviderIntegrityError, "^ordinary_first_dispatch_refused$"),
        ):
            case.dispatch.write_first(
                original_held if held is None else held, offer,
                original_observed if observed is None else observed,
            )
        dispatch.assert_not_called()
        case.current.assert_not_called()
        self.assertIs(case.dispatch._state, sealed)
        self.assertFalse(case.grant._spent)
        self.assertEqual((archive.witness.phases, effects, releases, phases), ([], [], [], []))

    def test_local_native_identities_must_match_the_capture(self):
        for kind, old, new in (
            ("google", b"session-a", b"session-b"),
            ("google", b'"id":3', b'"id":4'),
            ("claude", b"1" * 32, b"3" * 32),
            ("claude", b"2" * 32, b"3" * 32),
        ):
            with self.subTest(kind=kind, crossed=old):
                fixture = self.make_write(kind)
                _, held, _, observed, *_ = fixture
                crossed = self.native_wire(kind).replace(old, new)
                self.assertNotEqual(crossed, self.native_wire(kind))
                handoffs = (*held.local_handoffs[:-1], sha256(crossed).hexdigest())
                self.assert_native_write_refused(
                    fixture, held=replace(held, local_handoffs=handoffs),
                    observed=replace(observed, local_handoffs=handoffs),
                )

        for name, value in (("holder", "other-holder"), ("attempt", "other-attempt"), ("operation", "b" * 64)):
            with self.subTest(pin=name):
                fixture = self.make_write()
                _, held, _, observed, *_ = fixture
                self.assert_native_write_refused(
                    fixture, held=replace(held, **{name: value}), observed=replace(observed, **{name: value}),
                )

    def test_native_write_identities_refuse_before_equality_hooks(self):
        calls = []

        class ForeignString(str):
            def __eq__(self, other):
                calls.append(other)
                return True

        for side in ("held", "observed"):
            for field in ("holder", "attempt", "operation"):
                with self.subTest(side=side, field=field):
                    fixture = self.make_write()
                    _, held, _, observed, *_ = fixture
                    value = held if side == "held" else observed
                    foreign = ForeignString(getattr(value, field))
                    self.assert_native_write_refused(fixture, **{side: replace(value, **{field: foreign})})
                    self.assertEqual(calls, [])

    def test_local_handoff_shape_is_checked_on_both_sides(self):
        calls = []

        class Iterable:
            def __iter__(self):
                calls.append("iteration")
                return iter(())

        class TupleSubclass(tuple):
            def __eq__(self, other):
                calls.append("tuple equality")
                return True

        class DigestSubclass(str):
            def __eq__(self, other):
                calls.append("digest equality")
                return True

        for mutate in (
            lambda value: Iterable(),
            TupleSubclass,
            lambda value: (DigestSubclass(value[0]),),
            lambda value: (value[0].upper(),),
            lambda value: (),
            lambda value: (sha256(b"changed SDK slot").hexdigest(), *value),
        ):
            for side in ("held", "observed"):
                with self.subTest(side=side, mutation=mutate):
                    fixture = self.make_write()
                    _, held, _, observed, *_ = fixture
                    value = held if side == "held" else observed
                    self.assert_native_write_refused(
                        fixture, **{side: replace(value, local_handoffs=mutate(value.local_handoffs))},
                    )
                    self.assertEqual(calls, [])

    def test_first_write_scope_refuses_a_foreign_projection_or_provider(self):
        for fault in ("projection", "provider"):
            with self.subTest(fault=fault):
                fixture = self.make_write()
                case, *_ = fixture
                sealed = case.dispatch._state
                if fault == "projection":
                    sealed = replace(sealed, native_prompt=object())
                else:
                    binding = sealed.verified.binding
                    binding = replace(binding, registration=replace(binding.registration, provider="openai"))
                    sealed = replace(sealed, verified=replace(sealed.verified, binding=binding))
                case.dispatch._state = sealed
                self.assert_native_write_refused(fixture)

    def test_claude_sdk_handoff_still_requires_an_independent_match(self):
        fixture = self.make_write("claude")
        _, held, _, observed, *_ = fixture
        handoffs = (sha256(b"changed SDK slot").hexdigest(), held.local_handoffs[1])
        self.assert_native_write_refused(fixture, observed=replace(observed, local_handoffs=handoffs))

    def test_omitted_native_prompt_seals_only_for_nonwriting_use(self):
        for witness in (True, False):
            with self.subTest(body_witness=witness):
                fixture = self.make_write(witness=witness, native=False)
                case, *_ = fixture
                self.assertIs(type(case.dispatch._state), first_dispatch._Sealed)
                self.assertIsNone(case.dispatch._state.native_prompt)
                self.assertEqual(case.dispatch._state.body_readback is not None, witness)
                self.assert_native_write_refused(fixture)
                case.dispatch.close()
                self.assertTrue(case.grant._spent)

    def test_acceptance_withholds_receipt_for_missing_or_crossed_transfer_readback(self):
        for transfer_commitment in (None, sha256(b"different transfer").hexdigest()):
            with self.subTest(transfer_commitment=transfer_commitment):
                case, held, offer, observed, outer, archive, effects, releases, _ = self.make_write()
                validate_acceptance = first_dispatch._validate_acceptance

                def validate_with_other_readback(attempt, accepted):
                    readback = None if transfer_commitment is None else replace(
                        attempt.sealed.body_readback, worker_transfer_commitment=transfer_commitment,
                    )
                    sealed = replace(attempt.sealed, body_readback=readback)
                    return validate_acceptance(replace(attempt, sealed=sealed), accepted)

                with outer, patch.object(first_dispatch, "_validate_acceptance", validate_with_other_readback):
                    with self.assertRaises(first_dispatch._FirstWriteUncertain):
                        case.dispatch.write_first(held, offer, observed)
                self.assertIs(case.dispatch._state, first_dispatch._Status.QUARANTINED)
                self.assertEqual(case.dispatch._quarantine.durable_spend_receipt, archive.witness.head.commit_id)
                self.assertEqual(effects, [offer.packet])
                self.assertEqual(releases, [True])

    def test_acceptance_quarantines_changed_sealed_native_return_commitment(self):
        for fault, change in (
            ("missing", lambda _: None),
            ("wrong holder", lambda commitment: replace(commitment, holder="other-holder")),
            ("malformed packet", lambda commitment: replace(commitment, packet_sha256="invalid")),
            ("crossed packet", lambda commitment: replace(commitment, packet_sha256="d" * 64)),
            ("malformed return digest", lambda commitment: replace(commitment, native_return_sha256="invalid")),
            ("copied packet digest", lambda commitment: replace(
                commitment, native_return_sha256=commitment.packet_sha256,
            )),
        ):
            with self.subTest(fault=fault):
                case, held, offer, observed, outer, archive, effects, releases, _ = self.make_write()
                validate_acceptance = first_dispatch._validate_acceptance

                def validate_with_changed_commitment(attempt, accepted):
                    sealed = replace(attempt.sealed, native_prompt=change(attempt.sealed.native_prompt))
                    return validate_acceptance(replace(attempt, sealed=sealed), accepted)

                with outer, patch.object(first_dispatch, "_validate_acceptance", validate_with_changed_commitment):
                    with self.assertRaises(first_dispatch._FirstWriteUncertain):
                        case.dispatch.write_first(held, offer, observed)
                self.assertIs(case.dispatch._state, first_dispatch._Status.QUARANTINED)
                self.assertEqual(case.dispatch._quarantine.durable_spend_receipt, archive.witness.head.commit_id)
                self.assertEqual(effects, [offer.packet])
                self.assertEqual(releases, [True])

    def test_nonwrite_states_and_unwitnessed_capture_refuse_before_any_effect(self):
        states = (
            first_dispatch._Status.FRESH, first_dispatch._Status.CLOSED,
            object.__new__(first_dispatch._Started), object.__new__(first_dispatch._Ready),
            object.__new__(first_dispatch._ReplacementSealed),
        )
        for state in states:
            with self.subTest(state=type(state).__name__):
                case, held, offer, observed, outer, archive, effects, releases, phases = self.make_write()
                case.dispatch._state = state
                with outer, self.assertRaisesRegex(ProviderIntegrityError, "^ordinary_first_dispatch_refused$"):
                    case.dispatch.write_first(held, offer, observed)
                self.assertIs(case.dispatch._state, state)
                self.assertEqual((effects, releases, phases), ([], [], []))
                self.assertEqual(archive.witness_file.read_bytes(), archive.base)

        case, held, offer, observed, outer, _, effects, releases, phases = self.make_write(witness=False)
        with outer, self.assertRaisesRegex(ProviderIntegrityError, "^ordinary_first_dispatch_refused$"):
            case.dispatch.write_first(held, offer, observed)
        self.assertIs(type(case.dispatch._state), first_dispatch._Sealed)
        self.assertEqual((effects, releases, phases), ([], [], []))
        case.dispatch.close()
        self.assertIs(case.dispatch._state, first_dispatch._Status.CLOSED)
        self.assertTrue(case.grant._spent)

    def test_crossed_offer_observation_and_held_scope_refuse_before_grant(self):
        cases = (
            ("offered bytes", lambda h, o, v: (h, replace(o, packet=o.packet + b' '), v)),
            ("offered count", lambda h, o, v: (h, replace(o, declared_size=True), v)),
            ("crossed holder", lambda h, o, v: (h, o, replace(v, holder="other-holder"))),
            ("wrong model", lambda h, o, v: (h, o, replace(v, model="other-model"))),
            ("tool declaration", lambda h, o, v: (h, o, replace(v, tool_free=False))),
            ("extra request", lambda h, o, v: (h, o, replace(v, extra_provider_request_count=1))),
            ("foreign endpoint", lambda h, o, v: (h, o, replace(v, endpoint_commitment="f" * 64))),
            ("untrusted body", lambda h, o, v: (replace(h, body_readback=replace(
                h.body_readback, body_sha256="f" * 64)), o, v)),
            ("grant alias", lambda h, o, v: (replace(h, grant_fence=h.outer_guard), o, v)),
        )
        for label, change in cases:
            with self.subTest(label=label):
                case, held, offer, observed, outer, archive, effects, releases, phases = self.make_write()
                held, offer, observed = change(held, offer, observed)
                sealed = case.dispatch._state
                with outer, self.assertRaises(ProviderIntegrityError):
                    case.dispatch.write_first(held, offer, observed)
                self.assertIs(case.dispatch._state, sealed)
                self.assertEqual((effects, releases, phases), ([], [], []))
                self.assertEqual(archive.witness_file.read_bytes(), archive.base)

    def test_crossed_captured_transfer_commitment_refuses_before_grant(self):
        donor_commitment = sha256(b"independently observed different transfer").hexdigest()
        for kind in ("google", "claude"):
            with self.subTest(kind=kind):
                case, held, offer, observed, outer, archive, effects, releases, phases = self.make_write(
                    kind, captured_transfer_commitment=donor_commitment,
                )
                sealed = case.dispatch._state
                self.assertIs(held.body_readback, sealed.body_readback)
                self.assertEqual(held.body_readback.transfer_id, held.transfer_id)
                self.assertEqual(held.body_readback.frame_sha256, sealed.verified.request_sha256)
                self.assertNotEqual(held.body_readback.worker_transfer_commitment, held.transfer_commitment)
                self.assertEqual(held.transfer_commitment, held.intent.worker_transfer_commitment)
                self.assertEqual(held.transfer_commitment, observed.transfer_commitment)
                with outer, self.assertRaisesRegex(ProviderIntegrityError, "^ordinary_first_dispatch_refused$"):
                    case.dispatch.write_first(held, offer, observed)
                self.assertIs(case.dispatch._state, sealed)
                self.assertFalse(case.grant._spent)
                self.assertEqual((effects, releases, phases), ([], [], []))
                self.assertEqual(archive.witness_file.read_bytes(), archive.base)
                case.dispatch.close()

    def test_canonical_loan_cutoff_matches_before_dispatch_and_after_acquisition(self):
        for phase in ("before_dispatch", "known_loan"):
            with self.subTest(phase=phase):
                case, held, offer, observed, outer, archive, effects, releases, phases = self.make_write()
                leaf = held.ports.expected_held
                shifted_authority = replace(leaf._authority, cutoff=case.moment(501))
                sealed = case.dispatch._state
                original_phase = held.ports.check_phase
                def change_after_acquisition(current_phase):
                    original_phase(current_phase)
                    if current_phase == "known_loan":
                        leaf._authority = shifted_authority

                if phase == "before_dispatch":
                    leaf._authority = shifted_authority
                else:
                    held = replace(held, ports=replace(held.ports, check_phase=change_after_acquisition))
                with patch.object(case.grant, "dispatch_once", wraps=case.grant.dispatch_once) as dispatch, \
                        patch.object(case.grant, "retire", wraps=case.grant.retire) as retire:
                    if phase == "before_dispatch":
                        with outer, self.assertRaisesRegex(ProviderIntegrityError, "^ordinary_first_dispatch_refused$"):
                            case.dispatch.write_first(held, offer, observed)
                        dispatch.assert_not_called()
                        retire.assert_not_called()
                        self.assertIs(case.dispatch._state, sealed)
                        self.assertEqual((releases, phases), ([], []))
                    else:
                        with outer, self.assertRaises(first_dispatch._FirstWriteUncertain):
                            case.dispatch.write_first(held, offer, observed)
                        dispatch.assert_called_once()
                        retire.assert_called_once_with()
                        self.assertIs(case.dispatch._state, first_dispatch._Status.QUARANTINED)
                        self.assertIs(case.dispatch._quarantine.loan_custody, first_dispatch._LoanCustody.RELEASED)
                        self.assertEqual(releases, [True])
                        self.assertEqual(phases, ["preflight", "grant_entry", "reservation_entry", "known_loan"])
                self.assertEqual(effects, [])
                self.assertEqual(archive.witness.phases, [])
                self.assertEqual(archive.witness_file.read_bytes(), archive.base)
                self.assertFalse(held.canonical_guard.locked())

    def test_substituted_continuity_methods_and_lookup_refuse_before_any_witness_effect(self):
        for method in ("readback", "prepare", "complete", "foreign_self", "dynamic_lookup"):
            for phase in ("preflight", "known_loan"):
                with self.subTest(method=method, phase=phase), ExitStack() as substitutions:
                    case, held, offer, observed, outer, archive, effects, releases, phases = self.make_write()
                    continuity_type = type(held.ports.held_continuity)
                    called = Mock(side_effect=AssertionError("untrusted continuity method was invoked"))
                    if method == "foreign_self":
                        name = "readback"
                        substitute = MethodType(continuity_type.readback, object())
                    elif method == "dynamic_lookup":
                        name = "__getattribute__"
                        def substitute(adapter, field):
                            if field in ("readback", "prepare", "complete"):
                                return called
                            return object.__getattribute__(adapter, field)
                    else:
                        name, substitute = method, called

                    original_phase = held.ports.check_phase
                    def substitute_inside_loan(current_phase):
                        original_phase(current_phase)
                        if current_phase == "known_loan":
                            substitutions.enter_context(patch.object(continuity_type, name, substitute))

                    if phase == "preflight":
                        substitutions.enter_context(patch.object(continuity_type, name, substitute))
                        refusal = "^ordinary_first_dispatch_refused$"
                    else:
                        held = replace(held, ports=replace(held.ports, check_phase=substitute_inside_loan))
                        refusal = "^ordinary_first_write_uncertain$"
                    with outer, self.assertRaisesRegex(ProviderIntegrityError, refusal):
                        case.dispatch.write_first(held, offer, observed)
                    called.assert_not_called()
                    self.assertFalse(held.ports.expected_held._used)
                    self.assertEqual(archive.witness.phases, [])
                    self.assertEqual(archive.witness_file.read_bytes(), archive.base)
                    self.assertEqual(effects, [])
                    if phase == "preflight":
                        self.assertEqual((phases, releases), ([], []))
                        self.assertFalse(case.grant._spent)
                    else:
                        self.assertEqual(releases, [True])
                        self.assertIs(case.dispatch._quarantine.loan_custody, first_dispatch._LoanCustody.RELEASED)
                        self.assertTrue(case.grant._spent)

    def test_preflight_rewind_retires_once_without_reservation(self):
        case, held, offer, observed, outer, archive, effects, releases, phases = self.make_write()
        case.current.side_effect = lambda _pins, phase, _prepared: (
            case.moment(299) if phase == "write_preflight" else case.samples[phase]
        )
        with patch.object(case.grant, "retire", wraps=case.grant.retire) as retire:
            with outer, self.assertRaises(first_dispatch._FirstWriteRefused):
                case.dispatch.write_first(held, offer, observed)
            retire.assert_called_once_with()
        self.assertIs(case.dispatch._state, first_dispatch._Status.CLOSED)
        self.assertEqual(archive.witness_file.read_bytes(), archive.base)
        self.assertEqual((effects, releases, phases), ([], [], ["preflight"]))

    def test_first_write_refuses_dispatch_and_retirement_when_outer_or_canonical_guard_drifts(self):
        for phase in ("preflight", "grant_entry"):
            for changed_guard in ("outer", "canonical"):
                with self.subTest(phase=phase, guard=changed_guard):
                    case, held, offer, observed, outer, archive, effects, releases, _ = self.make_write()
                    canonical = held.canonical_guard
                    original = held.ports.check_phase

                    def change_guard(current_phase):
                        original(current_phase)
                        if current_phase != phase:
                            return
                        if changed_guard == "outer":
                            outer.release()
                        else:
                            self.assertTrue(canonical.acquire(blocking=False))
                        if phase == "preflight":
                            raise RuntimeError("synthetic first-write guard loss")

                    held = replace(held, ports=replace(held.ports, check_phase=change_guard))
                    outer.acquire()
                    try:
                        with (
                            patch.object(case.grant, "dispatch_once", side_effect=AssertionError) as dispatch,
                            patch.object(case.grant, "retire", wraps=case.grant.retire) as retire,
                        ):
                            with self.assertRaises(first_dispatch._FirstWriteUncertain):
                                case.dispatch.write_first(held, offer, observed)
                            dispatch.assert_not_called()
                            retire.assert_not_called()
                    finally:
                        if canonical.locked():
                            canonical.release()
                        if outer.locked():
                            outer.release()
                    self.assertIs(case.dispatch._state, first_dispatch._Status.QUARANTINED)
                    self.assertFalse(case.grant._spent)
                    self.assertEqual((effects, releases), ([], []))
                    self.assertEqual(archive.witness_file.read_bytes(), archive.base)

    def test_unknown_loan_entry_quarantines_without_guessing_a_close_or_retirement(self):
        case, held, offer, observed, outer, archive, effects, releases, phases = self.make_write()
        def unavailable():
            raise RuntimeError("borrow uncertain")
        held = replace(held, ports=replace(held.ports, acquire_loan=unavailable))
        with patch.object(case.grant, "retire", wraps=case.grant.retire) as retire:
            with outer, self.assertRaises(first_dispatch._FirstWriteUncertain):
                case.dispatch.write_first(held, offer, observed)
            retire.assert_not_called()
        self.assertIs(case.dispatch._state, first_dispatch._Status.QUARANTINED)
        self.assertEqual(case.dispatch._quarantine.loan_custody, first_dispatch._LoanCustody.UNKNOWN)
        self.assertEqual(archive.witness_file.read_bytes(), archive.base)
        self.assertEqual((effects, releases), ([], []))
        with self.assertRaises(first_dispatch._FirstWriteUncertain):
            case.dispatch.close()
        with self.assertRaises(first_dispatch._FirstWriteUncertain):
            case.dispatch.write_first(held, offer, observed)
        self.assertEqual(phases, ["preflight", "grant_entry", "reservation_entry"])

    def test_known_loan_release_failure_preserves_uncertainty_and_zero_sink(self):
        case, held, offer, observed, outer, archive, effects, releases, _ = self.make_write()
        original = held.ports.acquire_loan
        def acquire():
            loan = original()
            def interrupted_release():
                loan.release()
                raise RuntimeError("release readback unavailable")
            return replace(loan, release=interrupted_release)
        held = replace(held, ports=replace(held.ports, acquire_loan=acquire))
        with patch.object(case.grant, "retire", wraps=case.grant.retire) as retire:
            with outer, self.assertRaises(first_dispatch._FirstWriteUncertain):
                case.dispatch.write_first(held, offer, observed)
            retire.assert_not_called()
        self.assertIs(case.dispatch._state, first_dispatch._Status.QUARANTINED)
        self.assertEqual(case.dispatch._quarantine.loan_custody, first_dispatch._LoanCustody.UNKNOWN)
        self.assertEqual(releases, [True])
        self.assertEqual(effects, [])
        self.assertNotEqual(archive.witness_file.read_bytes(), archive.base)

    def test_first_write_loan_cleanup_propagates_first_control_interruption(self):
        for phase in ("release", "readback"):
            for initial in (RuntimeError("synthetic record refused"), SystemExit(71)):
                with self.subTest(phase=phase, initial=type(initial).__name__):
                    case, held, offer, observed, outer, archive, effects, releases, _ = self.make_write()
                    acquire = held.ports.acquire_loan
                    interruption = KeyboardInterrupt("synthetic loan cleanup interrupted")
                    expected = interruption if isinstance(initial, Exception) else initial

                    def interrupt_loan_cleanup():
                        loan = acquire()
                        original = getattr(loan, phase)

                        def interrupt():
                            original()
                            raise interruption

                        return replace(loan, **{phase: interrupt})

                    held = replace(held, ports=replace(held.ports, acquire_loan=interrupt_loan_cleanup))
                    with (
                        patch.object(reservation, "record_possible_send", side_effect=initial) as record,
                        patch.object(case.grant, "retire", wraps=case.grant.retire) as retire,
                        outer,
                    ):
                        with self.assertRaises(type(expected)) as raised:
                            case.dispatch.write_first(held, offer, observed)
                        record.assert_called_once()
                        retire.assert_not_called()
                    self.assertIs(raised.exception, expected)
                    self.assertTrue(raised.exception.__suppress_context__)
                    self.assertIs(case.dispatch._state, first_dispatch._Status.QUARANTINED)
                    self.assertIs(case.dispatch._quarantine.loan_custody, first_dispatch._LoanCustody.UNKNOWN)
                    self.assertEqual((effects, releases), ([], [True]))
                    self.assertEqual(archive.witness_file.read_bytes(), archive.base)

    def test_first_write_ordinary_record_and_loan_cleanup_failures_keep_uncertainty(self):
        case, held, offer, observed, outer, archive, effects, releases, _ = self.make_write()
        acquire = held.ports.acquire_loan

        def unavailable_readback():
            loan = acquire()
            readback = Mock(side_effect=OSError("synthetic loan readback unavailable"))
            return replace(loan, readback=readback)

        held = replace(held, ports=replace(held.ports, acquire_loan=unavailable_readback))
        with (
            patch.object(reservation, "record_possible_send", side_effect=OSError("synthetic record refused")),
            patch.object(case.grant, "retire", wraps=case.grant.retire) as retire,
            outer,
        ):
            with self.assertRaises(first_dispatch._FirstWriteUncertain) as raised:
                case.dispatch.write_first(held, offer, observed)
            retire.assert_not_called()
        self.assertTrue(raised.exception.__suppress_context__)
        self.assertIs(case.dispatch._state, first_dispatch._Status.QUARANTINED)
        self.assertIs(case.dispatch._quarantine.loan_custody, first_dispatch._LoanCustody.UNKNOWN)
        self.assertEqual((effects, releases), ([], [True]))
        self.assertEqual(archive.witness_file.read_bytes(), archive.base)

    def test_first_write_retains_verified_record_on_stop_but_refuses_invalid_or_foreign_receipt(self):
        for mode in ("verified", "invalid", "foreign"):
            with self.subTest(mode=mode):
                case, held, offer, observed, outer, archive, effects, releases, _ = self.make_write()
                original = reservation.record_possible_send
                pid = Mock(return_value=os.getpid())

                def record_and_stop(*args):
                    record = original(*args)
                    held.stop.set()
                    if mode == "foreign":
                        pid.return_value += 1
                    if mode == "invalid":
                        return replace(record, operation="b" * 64)
                    return record

                with (
                    patch.object(reservation, "record_possible_send", side_effect=record_and_stop),
                    patch.object(first_dispatch, "getpid", pid),
                    outer,
                ):
                    expected = ProviderIntegrityError if mode == "foreign" else first_dispatch._FirstWriteUncertain
                    with self.assertRaises(expected):
                        case.dispatch.write_first(held, offer, observed)
                    self.assertIs(archive.witness.head.phase, reservation._Phase.RECORDED_UNRESOLVED)
                    self.assertEqual(effects, [])
                    if mode == "foreign":
                        attempt = case.dispatch._state
                        self.assertIs(type(attempt), first_dispatch._Attempting)
                        self.assertIsNone(attempt.recorded)
                        self.assertIsNone(case.dispatch._quarantine)
                        self.assertEqual(releases, [])
                        pid.return_value = os.getpid()
                        attempt.loan.release()
                    else:
                        self.assertIs(case.dispatch._state, first_dispatch._Status.QUARANTINED)
                        self.assertFalse(case.dispatch._quarantine.sink_may_have_begun)
                        expected_receipt = archive.witness.head.commit_id if mode == "verified" else None
                        self.assertEqual(case.dispatch._quarantine.durable_spend_receipt, expected_receipt)
                        self.assertEqual(releases, [True])

    def test_partial_sink_and_acceptance_mismatch_keep_the_durable_prefix(self):
        for fault in ("short", "acceptance"):
            with self.subTest(fault=fault):
                case, held, offer, observed, outer, archive, effects, releases, _ = self.make_write()
                if fault == "short":
                    def short_sink(packet):
                        effects.append(packet)
                        return len(packet) - 1
                    held = replace(held, ports=replace(held.ports, sink=short_sink))
                else:
                    original = held.ports.observe_acceptance
                    held = replace(held, ports=replace(
                        held.ports, observe_acceptance=lambda: replace(original(), accepted_count=False),
                    ))
                with patch.object(case.grant, "retire", wraps=case.grant.retire) as retire:
                    with outer, self.assertRaises(first_dispatch._FirstWriteUncertain):
                        case.dispatch.write_first(held, offer, observed)
                    retire.assert_called_once_with()
                self.assertIs(case.dispatch._state, first_dispatch._Status.QUARANTINED)
                self.assertEqual(effects, [offer.packet])
                self.assertEqual(releases, [True])
                self.assertNotEqual(archive.witness_file.read_bytes(), archive.base)

    def test_swallowed_reentry_after_a_sink_attempt_never_yields_a_receipt(self):
        case, held, offer, observed, outer, archive, effects, releases, _ = self.make_write()
        def reentering_sink(packet):
            effects.append(packet)
            with self.assertRaisesRegex(ProviderIntegrityError, "^ordinary_first_dispatch_refused$"):
                case.dispatch.close()
            return len(packet)
        held = replace(held, ports=replace(held.ports, sink=reentering_sink))
        with outer, self.assertRaises(first_dispatch._FirstWriteUncertain):
            case.dispatch.write_first(held, offer, observed)
        self.assertEqual(case.dispatch._violations, 1)
        self.assertIs(case.dispatch._state, first_dispatch._Status.QUARANTINED)
        self.assertEqual(effects, [offer.packet])
        self.assertEqual(releases, [True])
        self.assertNotEqual(archive.witness_file.read_bytes(), archive.base)

    def test_swallowed_reentry_during_release_leaves_custody_unknown(self):
        case, held, offer, observed, outer, _, effects, releases, _ = self.make_write()
        original = held.ports.acquire_loan
        def acquire():
            loan = original()
            def release_then_reenter():
                loan.release()
                with self.assertRaisesRegex(ProviderIntegrityError, "^ordinary_first_dispatch_refused$"):
                    case.dispatch.close()
            return replace(loan, release=release_then_reenter)
        held = replace(held, ports=replace(held.ports, acquire_loan=acquire))
        with patch.object(case.grant, "retire", wraps=case.grant.retire) as retire:
            with outer, self.assertRaises(first_dispatch._FirstWriteUncertain):
                case.dispatch.write_first(held, offer, observed)
            retire.assert_not_called()
        self.assertEqual(case.dispatch._violations, 1)
        self.assertEqual(case.dispatch._quarantine.loan_custody, first_dispatch._LoanCustody.UNKNOWN)
        self.assertEqual((effects, releases), ([], [True]))

    def test_first_write_rechecks_scope_after_the_final_pre_sink_clock(self):
        for changes in ({"active": False}, {"operation": "b" * 64}):
            with self.subTest(changes=changes):
                case, held, offer, observed, outer, archive, effects, releases, phases = self.make_write()
                original = held.ports.clock

                def clock():
                    moment = original()
                    if phases and phases[-1] == "sink_entry":
                        self.assertTrue(held.grant_fence.locked())
                        self.assertFalse(held.canonical_guard.locked())
                        held.scope_cell.state = replace(held.scope_cell.state, **changes)
                    return moment

                held = replace(held, ports=replace(held.ports, clock=clock))
                with outer, self.assertRaises(first_dispatch._FirstWriteUncertain):
                    case.dispatch.write_first(held, offer, observed)
                self.assertIs(case.dispatch._state, first_dispatch._Status.QUARANTINED)
                self.assertFalse(case.dispatch._quarantine.sink_may_have_begun)
                self.assertEqual(case.dispatch._quarantine.durable_spend_receipt, archive.witness.head.commit_id)
                self.assertIs(archive.witness.head.phase, reservation._Phase.RECORDED_UNRESOLVED)
                self.assertEqual((effects, releases), ([], [True]))

    def test_primary_interrupt_at_sink_retains_identity_and_the_attempt(self):
        case, held, offer, observed, outer, archive, effects, releases, _ = self.make_write()
        stop = KeyboardInterrupt()
        def interrupt(packet):
            effects.append(packet)
            raise stop
        held = replace(held, ports=replace(held.ports, sink=interrupt))
        with outer, self.assertRaises(KeyboardInterrupt) as caught:
            case.dispatch.write_first(held, offer, observed)
        self.assertIs(caught.exception, stop)
        self.assertIs(case.dispatch._state, first_dispatch._Status.QUARANTINED)
        self.assertEqual((effects, releases), ([offer.packet], [True]))
        self.assertNotEqual(archive.witness_file.read_bytes(), archive.base)


    def test_malformed_exact_type_offer_refuses_without_consuming_the_seal(self):
        case, held, offer, observed, outer, archive, effects, releases, phases = self.make_write()
        sealed = case.dispatch._state
        malformed = object.__new__(first_dispatch._FirstWriteOffer)
        with outer, self.assertRaisesRegex(ProviderIntegrityError, "^ordinary_first_dispatch_refused$") as refusal:
            case.dispatch.write_first(held, malformed, observed)
        self.assertTrue(refusal.exception.__suppress_context__)
        self.assertIs(case.dispatch._state, sealed)
        self.assertFalse(case.dispatch._active)
        self.assertFalse(case.grant._spent)
        self.assertEqual((effects, releases, phases), ([], [], []))
        self.assertEqual(archive.witness_file.read_bytes(), archive.base)
        with outer:
            case.dispatch.write_first(held, offer, observed)
        self.assertEqual(effects, [offer.packet])

    def test_unconfirmed_grant_retirement_preserves_quarantine_without_sink(self):
        case, held, offer, observed, outer, archive, effects, releases, _ = self.make_write()
        stop = KeyboardInterrupt()
        case.current.side_effect = stop
        def interrupt_retirement():
            self.assertFalse(held.grant_fence.locked())
            raise RuntimeError("synthetic cleanup interruption")
        with patch.object(case.grant, "retire", side_effect=interrupt_retirement) as retire:
            with outer, self.assertRaises(KeyboardInterrupt) as caught:
                case.dispatch.write_first(held, offer, observed)
            self.assertIs(caught.exception, stop)
            self.assertIs(case.dispatch._state, first_dispatch._Status.QUARANTINED)
            quarantine = case.dispatch._quarantine
            self.assertFalse(quarantine.reservation_may_have_begun)
            self.assertFalse(quarantine.sink_may_have_begun)
            self.assertIs(quarantine.loan_custody, first_dispatch._LoanCustody.UNACQUIRED)
            self.assertEqual(repr(quarantine), "_Quarantine(<redacted>)")
            with self.assertRaises(first_dispatch._FirstWriteUncertain):
                case.dispatch.close()
            with self.assertRaises(first_dispatch._FirstWriteUncertain):
                case.dispatch._retire()
            retire.assert_called_once_with()
        self.assertEqual((effects, releases), ([], []))
        self.assertEqual(archive.witness_file.read_bytes(), archive.base)

    def test_first_write_retirement_propagates_first_control_interruption(self):
        for initial in (RuntimeError("synthetic preflight refused"), SystemExit(71)):
            with self.subTest(initial=type(initial).__name__):
                case, held, offer, observed, outer, archive, effects, releases, _ = self.make_write()
                case.current.side_effect = initial
                interruption = KeyboardInterrupt("synthetic grant retirement interrupted")
                expected = interruption if isinstance(initial, Exception) else initial
                with patch.object(case.grant, "retire", side_effect=interruption) as retire, outer:
                    with self.assertRaises(type(expected)) as raised:
                        case.dispatch.write_first(held, offer, observed)
                    retire.assert_called_once_with()
                self.assertIs(raised.exception, expected)
                self.assertTrue(raised.exception.__suppress_context__)
                self.assertIs(case.dispatch._state, first_dispatch._Status.QUARANTINED)
                self.assertIs(case.dispatch._quarantine.loan_custody, first_dispatch._LoanCustody.UNACQUIRED)
                self.assertEqual((effects, releases), ([], []))
                self.assertEqual(archive.witness_file.read_bytes(), archive.base)

    def test_all_entry_points_preserve_quarantine_and_refuse_foreign_owner(self):
        case, held, offer, observed, outer, archive, effects, releases, phases = self.make_write()
        unavailable = Mock(side_effect=RuntimeError("synthetic loan unavailable"))
        held = replace(held, ports=replace(held.ports, acquire_loan=unavailable))
        with outer, self.assertRaises(first_dispatch._FirstWriteUncertain):
            case.dispatch.write_first(held, offer, observed)
        quarantine = case.dispatch._quarantine
        current_count = case.current.call_count
        claim = Mock(side_effect=AssertionError("unexpected replacement claim"))
        def replacement():
            case.dispatch.start_replacement(
                pins=case.pins, replacement=None, collected=case.composed.collected,
                held=case.composed.held, claim_replacement=claim, require_replacement_current=claim,
            )

        calls = (case.start, replacement, case.ready, case.capture, case.dispatch.close,
                 lambda: case.dispatch.write_first(held, offer, observed))
        with patch.object(case.grant, "retire", side_effect=AssertionError) as retire:
            for call in calls:
                with patch.object(first_dispatch, "getpid", return_value=os.getpid() + 1):
                    with self.assertRaisesRegex(ProviderIntegrityError, "^ordinary_first_dispatch_refused$"):
                        call()
            for call in calls[:-2]:
                with self.assertRaisesRegex(ProviderIntegrityError, "^ordinary_first_dispatch_refused$"):
                    call()
            for call in calls[-2:]:
                with self.assertRaises(first_dispatch._FirstWriteUncertain):
                    call()
            retire.assert_not_called()
        self.assertIs(case.dispatch._quarantine, quarantine)
        self.assertIs(case.dispatch._state, first_dispatch._Status.QUARANTINED)
        self.assertFalse(case.dispatch._active)
        self.assertEqual(case.dispatch._violations, 0)
        self.assertEqual(case.current.call_count, current_count)
        unavailable.assert_called_once_with()
        claim.assert_not_called()
        self.assertEqual((effects, releases, phases), ([], [], ["preflight", "grant_entry", "reservation_entry"]))
        self.assertEqual(archive.witness_file.read_bytes(), archive.base)

    def test_foreign_owner_at_grant_return_cannot_clean_up_or_mask_interrupt(self):
        for interrupted in (False, True):
            with self.subTest(interrupted=interrupted):
                case, held, offer, observed, outer, archive, effects, releases, phases = self.make_write()
                parent = os.getpid()
                pid = Mock(return_value=parent)
                stop = KeyboardInterrupt()
                check_phase = held.ports.check_phase
                def lose_owner(phase):
                    check_phase(phase)
                    if phase == "reservation_entry":
                        pid.return_value = parent + 1
                        if interrupted:
                            raise stop
                held = replace(held, ports=replace(held.ports, check_phase=lose_owner))
                expected = KeyboardInterrupt if interrupted else ProviderIntegrityError
                with patch.object(first_dispatch, "getpid", pid), patch.object(
                    case.grant, "retire", side_effect=AssertionError,
                ) as retire:
                    with outer, self.assertRaises(expected) as caught:
                        case.dispatch.write_first(held, offer, observed)
                    retire.assert_not_called()
                if interrupted:
                    self.assertIs(caught.exception, stop)
                else:
                    self.assertEqual(str(caught.exception), "ordinary_first_dispatch_refused")
                self.assertTrue(case.dispatch._active)
                self.assertIs(type(case.dispatch._state), first_dispatch._Attempting)
                self.assertFalse(case.dispatch._state.grant_scope_exited)
                self.assertIs(case.dispatch._state.packet, offer.packet)
                self.assertIsNone(case.dispatch._quarantine)
                self.assertFalse(held.grant_fence.locked())
                self.assertFalse(held.canonical_guard.locked())
                self.assertEqual((effects, releases, phases), ([], [], ["preflight", "grant_entry", "reservation_entry"]))
                self.assertEqual(archive.witness_file.read_bytes(), archive.base)

    def test_owner_drift_after_confirmed_grant_call_withholds_acceptance(self):
        case, held, offer, observed, outer, archive, effects, releases, phases = self.make_write()
        parent = os.getpid()
        pid = Mock(return_value=parent)
        dispatch = case.grant.dispatch_once
        def lose_owner_at_return(*args, **kwargs):
            sent = dispatch(*args, **kwargs)
            pid.return_value = parent + 1
            return sent

        with patch.object(first_dispatch, "getpid", pid), patch.object(
            case.grant, "dispatch_once", side_effect=lose_owner_at_return,
        ), patch.object(case.grant, "retire", side_effect=AssertionError) as retire:
            with outer, self.assertRaisesRegex(ProviderIntegrityError, "^ordinary_first_dispatch_refused$"):
                case.dispatch.write_first(held, offer, observed)
            retire.assert_not_called()
        self.assertIs(type(case.dispatch._state), first_dispatch._Attempting)
        self.assertFalse(case.dispatch._state.grant_scope_exited)
        self.assertIs(case.dispatch._state.packet, offer.packet)
        self.assertIsNone(case.dispatch._quarantine)
        self.assertEqual((effects, releases), ([offer.packet], [True]))
        self.assertEqual(phases, ["preflight", "grant_entry", "reservation_entry", "known_loan", "sink_entry"])
        self.assertIs(archive.witness.head.phase, reservation._Phase.RECORDED_UNRESOLVED)
        self.assertFalse(held.grant_fence.locked())
        self.assertFalse(held.canonical_guard.locked())

    def test_forked_writer_preserves_attempt_and_original_owner_retires_once(self):
        case, held, offer, observed, outer, archive, effects, releases, _ = self.make_write()
        parent = os.getpid()
        check_phase = held.ports.check_phase
        attempts = []
        child_statuses = []
        def fork_at_reservation(phase):
            check_phase(phase)
            if phase != "reservation_entry":
                return
            attempts.append(case.dispatch._state)
            child = os.fork()
            if child:
                _, status = os.waitpid(child, 0)
                child_statuses.append(os.waitstatus_to_exitcode(status))
                raise RuntimeError("parent fixture refuses before loan acquisition")

        held = replace(held, ports=replace(held.ports, check_phase=fork_at_reservation))
        with patch.object(case.grant, "retire", wraps=case.grant.retire) as retire:
            with outer:
                try:
                    case.dispatch.write_first(held, offer, observed)
                except BaseException as stopped:
                    if os.getpid() != parent:
                        safe = (type(stopped) is ProviderIntegrityError
                                and str(stopped) == "ordinary_first_dispatch_refused"
                                and attempts[0].packet is offer.packet and not retire.called
                                and not effects and not releases)
                        os._exit(0 if safe else 1)
                    self.assertIs(type(stopped), first_dispatch._FirstWriteRefused)
                else:
                    if os.getpid() != parent:
                        os._exit(2)
                    self.fail("parent fixture did not refuse")
            case.dispatch.close()
            retire.assert_called_once_with()
        self.assertEqual(child_statuses, [0])
        self.assertIsNone(attempts[0].packet)
        self.assertIs(case.dispatch._state, first_dispatch._Status.CLOSED)
        self.assertEqual((effects, releases), ([], []))
        self.assertEqual(archive.witness_file.read_bytes(), archive.base)

    def test_foreign_loan_unwind_preserves_handle_and_limits_cleanup_callbacks(self):
        for drift in ("known_loan", "release", "readback"):
            with self.subTest(drift=drift):
                case, held, offer, observed, outer, archive, effects, releases, _ = self.make_write()
                parent = os.getpid()
                pid = Mock(return_value=parent)
                original_acquire = held.ports.acquire_loan
                original_phase = held.ports.check_phase
                observed_loans = []
                readbacks = Mock()
                def check_phase(phase):
                    original_phase(phase)
                    if phase == "known_loan" and drift == phase:
                        pid.return_value = parent + 1

                def acquire():
                    loan = original_acquire()
                    def release():
                        loan.release()
                        if drift == "release":
                            pid.return_value = parent + 1

                    def readback():
                        result = loan.readback()
                        readbacks()
                        if drift == "readback":
                            pid.return_value = parent + 1
                        return result

                    retained = replace(loan, release=release, readback=readback)
                    observed_loans.append(retained)
                    return retained

                held = replace(held, ports=replace(held.ports, acquire_loan=acquire, check_phase=check_phase))
                with patch.object(first_dispatch, "getpid", pid), patch.object(
                    case.grant, "retire", side_effect=AssertionError,
                ) as retire:
                    with outer, self.assertRaisesRegex(ProviderIntegrityError, "^ordinary_first_dispatch_refused$"):
                        case.dispatch.write_first(held, offer, observed)
                    retire.assert_not_called()
                attempt = case.dispatch._state
                self.assertIs(attempt.loan, observed_loans[0])
                self.assertIs(attempt.loan_custody, first_dispatch._LoanCustody.LIVE)
                self.assertIs(attempt.packet, offer.packet)
                self.assertFalse(attempt.grant_scope_exited)
                self.assertIsNone(case.dispatch._quarantine)
                self.assertEqual(effects, [])
                self.assertEqual(readbacks.call_count, int(drift == "readback"))
                if drift == "known_loan":
                    self.assertEqual(releases, [])
                    self.assertEqual(archive.witness_file.read_bytes(), archive.base)
                    self.assertTrue(held.canonical_guard.locked())
                    observed_loans[0].release()
                else:
                    self.assertEqual(releases, [True])
                    self.assertIs(archive.witness.head.phase, reservation._Phase.RECORDED_UNRESOLVED)
                self.assertFalse(held.canonical_guard.locked())

    def test_sticky_rank_refusal_in_release_readback_prevents_sink_and_retirement(self):
        case, held, offer, observed, outer, archive, effects, releases, _ = self.make_write()
        acquire = held.ports.acquire_loan
        def readback_with_rank_refusal():
            loan = acquire()
            def readback():
                self.assertTrue(held.grant_fence.locked())
                self.assertFalse(held.canonical_guard.locked())
                with self.assertRaisesRegex(ProviderIntegrityError, "^ordinary_first_dispatch_refused$"):
                    case.dispatch._rank_violation()
                return loan.readback()
            return replace(loan, readback=readback)
        held = replace(held, ports=replace(held.ports, acquire_loan=readback_with_rank_refusal))
        with patch.object(case.grant, "retire", side_effect=AssertionError) as retire:
            with outer, self.assertRaises(first_dispatch._FirstWriteUncertain):
                case.dispatch.write_first(held, offer, observed)
            retire.assert_not_called()
        self.assertEqual(case.dispatch._violations, 1)
        self.assertIs(case.dispatch._quarantine.loan_custody, first_dispatch._LoanCustody.UNKNOWN)
        self.assertIs(case.dispatch._state, first_dispatch._Status.QUARANTINED)
        self.assertEqual((effects, releases), ([], [True]))
        self.assertIs(archive.witness.head.phase, reservation._Phase.RECORDED_UNRESOLVED)
        self.assertTrue(archive.witness_file.read_bytes().startswith(archive.base))

    def test_private_first_write_records_have_fixed_redacted_representations(self):
        case, held, offer, observed, outer, _, _, _, _ = self.make_write()
        acquire = held.ports.acquire_loan
        acceptance = held.ports.observe_acceptance
        check_phase = held.ports.check_phase
        values = [held, held.ports, held.body_readback, held.scope_cell, held.scope_cell.state,
                  held.fence_current, held.ports.held_continuity, offer, observed]
        def observe_loan():
            loan = acquire()
            values.append(loan)
            def readback():
                result = loan.readback()
                values.append(result)
                return result
            return replace(loan, readback=readback)

        def observe_acceptance():
            result = acceptance()
            values.append(result)
            return result

        def observe_phase(phase):
            check_phase(phase)
            if phase == "preflight":
                attempt = case.dispatch._state
                self.assertEqual(attempt.packet, offer.packet)
                self.assertEqual(repr(attempt), "_Attempting(<redacted>)")

        held = replace(held, ports=replace(held.ports, acquire_loan=observe_loan, check_phase=observe_phase,
                                           observe_acceptance=observe_acceptance))
        with outer:
            values.append(case.dispatch.write_first(held, offer, observed))
        for record in values:
            with self.subTest(record=type(record).__name__):
                self.assertEqual(repr(record), f"{type(record).__name__}(<redacted>)")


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


class _ReadFixtureConfigAdapter(_ConfigAdapter):
    package = "@opencode/ai/providers/openai-compatible/responses"

    def provider_config_entry(self, item, *, port, worker_token, display_label):
        entry = super().provider_config_entry(item, port=port, worker_token=worker_token, display_label=display_label)
        entry["package"] = self.package
        entry["models"][item.models[0]]["name"] = "Módèle"
        return entry


class OrdinaryPreparedReadProjectionTests(unittest.TestCase):
    package = _ReadFixtureConfigAdapter.package
    marker_content = b"only-local-read-marker-26b2dd07\n"

    @staticmethod
    def _bytes(value):
        return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()

    def _digest(self, domain, value):
        prefix = f"oc-sandbox:prepared-worker-read-{domain}:v1\0".encode()
        return sha256(prefix + self._bytes(value)).hexdigest()

    @staticmethod
    def _marker(content, path="marker.txt"):
        prefix = b"oc-sandbox:prepared-worker-read-marker:v1\0"
        return prepared_route._ReadMarker(path, content, sha256(prefix + path.encode() + b"\0" + content).hexdigest())

    def _case(self, kind="google", *, held=False):
        hold = ExposureHoldSummary("synthetic-held", 1, 0, "c" * 64) if held else None
        binding = PreparedRouteBinding(
            ActiveBinding(kind, f"{kind}-registration", "synthetic-generation", "home", "synthetic-epoch"),
            "subscription", "shared", "synthetic", "synthetic-worker", "synthetic-turn",
            "a" * 64, "b" * 64, None if hold is None else hold.digest,
        )
        sid = binding.scoped_id
        item = ready(kind, "home", (binding.model, "other"), exposure_hold=hold)
        acknowledged = {} if hold is None else {hold.scope_id: hold.digest}
        projection = project_prepared_route(
            ResolvedLaunchPlan((item,), (), acknowledged, sid, binding.model, "full", "cli"), binding,
        )
        ports, tokens = {sid: 8401}, {sid: "synthetic-private-bearer"}
        baseline = build_prepared_worker_config(projection, {kind: _ReadFixtureConfigAdapter()}, ports, tokens)
        binary = "9e0cb0e096666f955c3f72d1b517fd2cb5cca65c2876e1012492d955fc974a7b"
        image = "edc96b3f8ef46d2309577c259167813fc943edd6e344db08848e48ec3ed4f278"
        declaration = ("read", "function", "1" * 64)
        observed = [("initial", "present", [declaration], "2" * 64),
                    ("continuation", "present", [declaration], "3" * 64)]
        pins = prepared_route._ReadPolicyPins(
            binding, "synthetic-owner", "full", "4" * 64, self._marker(self.marker_content),
            binary, image, self.package, "6" * 64, self._digest("baseline", baseline),
            self._digest("manifest", [binary, image, self.package, observed]),
        )
        hops = tuple(prepared_route._ReadHop(phase, shape, (prepared_route._ReadDeclaration(*declaration),), body)
                     for phase, shape, _, body in observed)
        return {
            "binding": binding, "projection": projection, "baseline": baseline,
            "ports": ports, "tokens": tokens, "expected": pins,
            "qualification": prepared_route._ReadQualification(replace(pins), hops),
        }

    def _project(self, case, **changes):
        return prepared_route._project_prepared_worker_read_config(**(case | changes))

    def _refuse(self, case, **changes):
        with self.assertRaises(ProviderIntegrityError) as refused:
            self._project(case, **changes)
        self.assertEqual(str(refused.exception), "prepared_worker_read_projection_refused")
        self.assertIsNone(refused.exception.__context__)
        self.assertIsNone(refused.exception.__cause__)

    def _repin(self, case, baseline):
        pins = replace(case["expected"], baseline_commitment=self._digest("baseline", baseline))
        return case | {"baseline": baseline, "expected": pins,
                       "qualification": replace(case["qualification"], pins=replace(pins))}

    def _model(self, config, binding):
        return config["providers"][binding.scoped_id]["models"][binding.model]

    def test_both_provider_candidates_make_exact_private_delta_and_preserve_proof(self):
        candidates = []
        for kind in ("google", "claude"):
            with self.subTest(kind=kind):
                case = self._case(kind, held=kind == "claude")
                baseline = case["baseline"]
                snapshot = self._bytes(baseline)
                binding = case["binding"]
                projection = case["projection"]
                with patch.object(socket, "socket", side_effect=AssertionError("unexpected effect")) as effect:
                    candidate = self._project(case)
                    effect.assert_not_called()
                candidates.append(candidate)
                expected = json.loads(snapshot)
                self._model(expected, binding)["capabilities"]["tools"] = True
                expected["permissions"].append({"action": "read", "resource": "marker.txt", "effect": "allow"})
                expected["plugins"] = ["-opencode.tool.*", "-opencode.tools", "-opencode.tools.*", "opencode.tool.read"]
                self.assertEqual(candidate.config_bytes, self._bytes(expected))
                self.assertIn("Módèle".encode(), candidate.config_bytes)
                self.assertEqual(candidate.config_commitment, self._digest("config", expected))
                pins = case["expected"]
                binding_commitment = self._digest("binding", [
                    kind, "home", f"{kind}-registration", "synthetic-generation", "synthetic-epoch",
                    "subscription", "shared", "synthetic", "synthetic-worker", "synthetic-turn",
                    "a" * 64, "b" * 64, None if kind == "google" else "c" * 64,
                ])
                self.assertEqual(candidate.binding_commitment, binding_commitment)
                self.assertEqual(candidate.policy_commitment, self._digest("policy", [
                    binding_commitment, "synthetic-owner", "full", "marker.txt", self.package,
                    ["4" * 64, "8d3aa73408dd4b31d94bab3c14633ae638834aa2b87e257e437ab545cd743b22",
                     pins.binary_sha256, pins.image_config_sha256,
                     "6" * 64, self._digest("baseline", baseline), pins.manifest_commitment],
                ]))
                self.assertEqual(candidate.manifest_commitment, pins.manifest_commitment)
                self.assertEqual(self._project(case, baseline=dict(reversed(tuple(baseline.items())))), candidate)
                self.assertEqual(self._bytes(baseline), snapshot)
                self.assertEqual(tuple(row.upstream_model_id for row in projection.discovery), ("other",))
                self.assertEqual(case["ports"], {binding.scoped_id: 8401})
                self.assertEqual(case["tokens"], {binding.scoped_id: "synthetic-private-bearer"})
                with self.assertRaises(AttributeError):
                    candidate.config_bytes = b"changed"
                with self.assertRaises(ProviderIntegrityError):
                    prepared_route.validate_opencode_config(
                        expected, plan=projection.worker_plan, slot_ports=case["ports"],
                        slot_tokens=case["tokens"], proof_hardened=True,
                    )
        self.assertNotEqual(candidates[0].binding_commitment, candidates[1].binding_commitment)
        self.assertNotEqual(candidates[0].policy_commitment, candidates[1].policy_commitment)

    def test_independently_expected_binding_refuses_each_crossed_identity(self):
        case = self._case()
        qualification = case["qualification"]
        binding = case["binding"]
        for field, value in (
            ("provider", "claude"), ("label", "work"), ("registration_id", "other-registration"),
            ("generation", "other-generation"), ("selection_epoch", "other-epoch"),
        ):
            with self.subTest(field=field):
                crossed = replace(binding, registration=replace(binding.registration, **{field: value}))
                self._refuse(case, qualification=replace(qualification, pins=replace(qualification.pins, binding=crossed)))
        for field, value in (
            ("auth_mode", "api_key"), ("model", "other"), ("route_policy", "other-policy"),
            ("worker_incarnation", "other-worker"), ("turn", "other-turn"),
            ("config_digest", "7" * 64), ("placement_digest", "8" * 64), ("exposure_digest", "9" * 64),
        ):
            with self.subTest(field=field):
                crossed = replace(binding, **{field: value})
                self._refuse(case, qualification=replace(qualification, pins=replace(qualification.pins, binding=crossed)))
        self._refuse(case, binding=object())
        self._refuse(case, binding=object.__new__(PreparedRouteBinding))
        self._refuse(case, binding=replace(binding, turn="other-turn"))

    def test_qualification_is_closed_and_matches_expected_pins(self):
        case = self._case()
        qualification = case["qualification"]
        for bad in (None, object(), object.__new__(prepared_route._ReadQualification)):
            self._refuse(case, qualification=bad)
        self._refuse(case, expected=object.__new__(prepared_route._ReadPolicyPins))
        for field, value in (
            ("owner", "other-owner"), ("ui_mode", "mini"), ("workspace_commitment", "7" * 64),
            ("marker", self._marker(self.marker_content, "./marker.txt")), ("binary_sha256", "7" * 64),
            ("image_config_sha256", "8" * 64), ("package", self.package.replace("responses", "chat")),
            ("baseline_commitment", "8" * 64), ("effect_policy_commitment", "9" * 64),
            ("manifest_commitment", "7" * 64),
        ):
            with self.subTest(field=field):
                self._refuse(case, qualification=replace(qualification, pins=replace(qualification.pins, **{field: value})))
        for field, value in (("owner", "bad owner"), ("ui_mode", "unknown"), ("marker", "/marker.txt"),
                             ("workspace_commitment", "X" * 64)):
            with self.subTest(untrusted_expected=field):
                pins = replace(case["expected"], **{field: value})
                self._refuse(case, expected=pins, qualification=replace(qualification, pins=replace(pins)))

    def test_fixed_read_marker_refuses_jointly_attested_substitution_and_bad_bytes(self):
        case = self._case()
        marker = case["expected"].marker
        self.assertEqual(len(marker.content), 32)
        raw_digest = sha256(marker.content).hexdigest()
        self.assertEqual(raw_digest, "83bc08dfd388712ee50387ba430ed48369aeb59574b3809bace61890dfc593c3")
        for label, replacement in (
            ("new suffix", self._marker(b"only-local-read-marker-26b2dd08\n")),
            ("digest shaped", self._marker(b"5" * 64)),
            ("non-ASCII", self._marker(marker.content[:-2] + b"\xff\n")),
            ("embedded NUL", self._marker(b"\0" + marker.content[1:])),
            ("CRLF", self._marker(marker.content[:-1] + b"\r\n")),
            ("short", self._marker(marker.content[:-1])),
            ("long", self._marker(marker.content + b"x" * 4096)),
            ("mutable content", replace(marker, content=bytearray(marker.content))),
            ("misplaced commitment", replace(marker, commitment=raw_digest)),
            ("wrong wire tag", replace(marker, commitment="other")),
            ("uninitialized marker", object.__new__(prepared_route._ReadMarker)),
        ):
            with self.subTest(label=label):
                pins = replace(case["expected"], marker=replacement)
                observation = replace(case["qualification"], pins=replace(pins))
                self._refuse(case, expected=pins, qualification=observation)

    def test_each_ordered_ingress_hop_is_present_singleton_and_held(self):
        case = self._case()
        qualification = case["qualification"]
        initial, continuation = qualification.hops
        for hops in ((initial,), (initial, continuation, continuation), (continuation, initial), [initial, continuation]):
            self._refuse(case, qualification=replace(qualification, hops=hops))
        for index, hop in enumerate(qualification.hops):
            declaration = hop.declarations[0]
            for altered in (
                object.__new__(prepared_route._ReadHop), replace(hop, shape="missing"),
                replace(hop, body_sha256="malformed"), replace(hop, body_sha256="7" * 64),
                replace(hop, declarations=[]), replace(hop, declarations=()),
                replace(hop, declarations=(declaration, declaration)), replace(hop, declarations=(object(),)),
                replace(hop, declarations=(replace(declaration, name="write"),)),
                replace(hop, declarations=(replace(declaration, kind="different"),)),
                replace(hop, declarations=(replace(declaration, schema_sha256="malformed"),)),
                replace(hop, declarations=(replace(declaration, schema_sha256="8" * 64),)),
            ):
                with self.subTest(index=index, altered=altered):
                    hops = list(qualification.hops)
                    hops[index] = altered
                    self._refuse(case, qualification=replace(qualification, hops=tuple(hops)))

    def test_exact_singleton_route_slot_policy_and_exposure(self):
        case = self._case(held=True)
        binding = case["binding"]
        plan = case["projection"].worker_plan
        item = plan.admitted[0]
        for field, value in (
            ("admitted", (item, item)), ("admitted", (replace(item, models=(binding.model, "other")),)),
            ("admitted", (replace(item, route_policy="other-policy"),)),
            ("admitted", (replace(item, exposure_hold=replace(item.exposure_hold, scope_id="bad scope")),)),
            ("excluded", (object(),)), ("ui_mode", "mini"), ("initial_provider_id", "claude--home"),
            ("initial_model", "other"), ("acknowledged_digests", {}),
            ("acknowledged_digests", {"synthetic-held": "7" * 64}),
            ("acknowledged_digests", plan.acknowledged_digests | {"foreign-hold": "7" * 64}),
        ):
            with self.subTest(field=field, value=value):
                projection = replace(case["projection"], worker_plan=replace(plan, **{field: value}))
                self._refuse(case, projection=projection)
        self._refuse(case, projection=replace(case["projection"], discovery=[]))
        for port in (True, 8400, 8417, "8401", 8402):
            with self.subTest(port=port):
                self._refuse(case, ports={binding.scoped_id: port})
        for token in ("", 123, "different"):
            with self.subTest(token=token):
                self._refuse(case, tokens={binding.scoped_id: token})
        self._refuse(case, ports=case["ports"] | {"claude--home": 8402})
        self._refuse(case, tokens={"claude--home": "synthetic-private-bearer"})

        no_hold = self._case()
        projection = no_hold["projection"]
        plan = replace(projection.worker_plan, acknowledged_digests={"foreign-hold": "7" * 64})
        self._refuse(no_hold, projection=replace(projection, worker_plan=plan))

    def test_repinning_does_not_bypass_complete_proof_and_responses_text_policy(self):
        case = self._case()
        binding = case["binding"]
        baseline = case["baseline"]
        for changed in (
            baseline | {"mcp": {}}, baseline | {"snapshots": True}, baseline | {"plugins": []},
            baseline | {"plugins": ["-opencode.tool.*", "opencode.tool.read"]},
            baseline | {"permissions": [{"action": "read", "resource": "marker.txt", "effect": "allow"},
                                       *baseline["permissions"]]},
            {key: value for key, value in baseline.items() if key != "plugins"},
        ):
            self._refuse(self._repin(case, changed))
        for field, value in (("package", self.package.replace("responses", "chat")),
                             ("input", ["text", "image"]), ("output", ["text", "image"])):
            with self.subTest(field=field):
                changed = json.loads(self._bytes(baseline))
                if field == "package":
                    changed["providers"][binding.scoped_id][field] = value
                else:
                    self._model(changed, binding)["capabilities"][field] = value
                prepared_route.validate_opencode_config(
                    changed, plan=case["projection"].worker_plan, slot_ports=case["ports"],
                    slot_tokens=case["tokens"], proof_hardened=True,
                )
                self._refuse(self._repin(case, changed))
        changed = json.loads(self._bytes(baseline))
        self._model(changed, binding)["limit"]["context"] = 1001
        self._refuse(case, baseline=changed)
        self._project(self._repin(case, changed))

    def test_baseline_validation_uses_the_encoded_snapshot_instead_of_the_original_object(self):
        case = self._case()
        baseline = case["baseline"]
        captured = json.loads(self._bytes(baseline))
        provider = captured["providers"][case["binding"].scoped_id]
        provider["package"] = self.package.replace("responses", "chat")
        pinned = self._repin(case, captured)
        captured_bytes = self._bytes(captured)
        checked = prepared_route._checked_read_config_bytes

        def encode(payload):
            if payload is baseline:
                return captured_bytes
            return checked(payload)

        with patch.object(prepared_route, "_checked_read_config_bytes", side_effect=encode):
            self._refuse(pinned, baseline=baseline)

    def test_duplicate_unrelated_commitment_roles_refuse_even_with_matching_records(self):
        case = self._case(held=True)
        pins = case["expected"]
        candidate = self._project(case)
        for conflict in (pins.binding.config_digest, pins.binding.exposure_digest,
                         pins.workspace_commitment, candidate.config_commitment):
            with self.subTest(conflict=conflict):
                crossed = replace(pins, effect_policy_commitment=conflict)
                self._refuse(case, expected=crossed, qualification=replace(case["qualification"], pins=replace(crossed)))

    def test_malformed_tree_refuses_before_the_proof_validator(self):
        case = self._case()
        baseline = case["baseline"]
        child = []
        cyclic = []
        cyclic.append(cyclic)
        deep = []
        for _ in range(17):
            deep = [deep]
        malformed = (
            None, type("DynamicDict", (dict,), {})(baseline), baseline | {42: "invalid"},
            baseline | {"private": [child, child]}, baseline | {"private": cyclic},
            baseline | {"private": deep}, baseline | {"private": [None] * 1024},
            baseline | {"private": "a" * 65_537}, baseline | {"private": "\x00" * 11_000},
            baseline | {"private": float("nan")}, baseline | {"private": 1 << 64},
            baseline | {"private": "\ud800"}, baseline | {"private": object()},
        )
        with patch.object(prepared_route, "validate_opencode_config") as validate:
            for index, value in enumerate(malformed):
                with self.subTest(index=index):
                    self._refuse(case, baseline=value)
            validate.assert_not_called()

    def test_return_validates_closed_delta_and_entire_unchanged_projection(self):
        case = self._case()
        checked = prepared_route._checked_read_config_bytes

        def perturb_candidate(which):
            def encode(payload):
                caps = self._model(payload, case["binding"])["capabilities"]
                if caps["tools"] is True:
                    which(payload, caps)
                return checked(payload)
            return encode

        for label, mutate in (
            ("capabilities", lambda _payload, caps: caps.update(output=["image"])),
            ("permissions", lambda payload, _caps: payload["permissions"].reverse()),
            ("plugins", lambda payload, _caps: payload["plugins"].reverse()),
            ("untouched", lambda payload, _caps: payload.update(snapshots=True)),
        ):
            with self.subTest(label=label), patch.object(
                prepared_route, "_checked_read_config_bytes", side_effect=perturb_candidate(mutate),
            ):
                self._refuse(case)

    def test_redaction_hides_nested_private_inputs_outputs_and_ordinary_failure(self):
        case = self._case()
        pins = case["expected"]
        qualification = case["qualification"]
        candidate = self._project(case)
        for value, label in (
            (pins, "_ReadPolicyPins"), (pins.marker, "_ReadMarker"), (qualification, "_ReadQualification"),
            (qualification.hops[0], "_ReadHop"), (qualification.hops[0].declarations[0], "_ReadDeclaration"),
            (candidate, "_ReadConfigCandidate"),
        ):
            self.assertEqual(repr(value), f"{label}(<redacted>)")
        with patch.object(prepared_route, "validate_opencode_config", side_effect=ValueError("private failure")):
            self._refuse(case)
        stopped = KeyboardInterrupt("synthetic interruption")
        with patch.object(prepared_route, "validate_opencode_config", side_effect=stopped), \
                self.assertRaises(KeyboardInterrupt) as raised:
            self._project(case)
        self.assertIs(raised.exception, stopped)


class OrdinaryFirstReadCaptureTests(_FirstWorkerFixture, unittest.TestCase):
    read = {"type": "function", "name": "read", "parameters": {"type": "object"}}
    stock_session = "ses_synthetic"

    def setUp(self):
        effects = ExitStack()
        self.addCleanup(effects.close)
        boundaries = (
            (socket, "socket"),
            (socket, "socketpair"),
            (subprocess, "Popen"),
            (PreparedRouteGrant, "__init__"),
            (PreparedRouteGrant, "for_open_slot"),
            (PreparedRouteGrant, "project_launch"),
            (PreparedRouteGrant, "dispatch_once"),
            (first_dispatch._FirstDispatch, "_record_first_write"),
            (first_dispatch._FirstDispatch, "_release_write_loan"),
            (reservation, "record_possible_send"),
            (first_dispatch._FirstDispatch, "_sink_first_write"),
            (worker_handoff, "send_original_worker"),
            (ToolContinuation, "_delivery"),
            (ToolContinuation, "begin"),
        )
        for owner, method in boundaries:
            sentinel = effects.enter_context(patch.object(owner, method, side_effect=AssertionError(method)))
            self.addCleanup(sentinel.assert_not_called)

    @staticmethod
    def _sha(data):
        return sha256(data).hexdigest()

    @staticmethod
    def _body_bytes(body, kind="google"):
        return json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=kind == "google").encode()

    def _candidate(self, binding, projection, seed, hops, port, token):
        fixture = OrdinaryPreparedReadProjectionTests()
        ports, tokens = {binding.scoped_id: port}, {binding.scoped_id: token}
        baseline = build_prepared_worker_config(
            projection, {binding.registration.provider: _ReadFixtureConfigAdapter()}, ports, tokens,
        )
        baseline_bytes = fixture._bytes(baseline)
        manifest = [
            seed.binary_sha256, seed.image_config_sha256, seed.package,
            [(hop.phase, hop.shape,
              [(item.name, item.kind, item.schema_sha256) for item in hop.declarations], hop.body_sha256)
             for hop in hops],
        ]
        pins = replace(seed, binding=binding, baseline_commitment=fixture._digest("baseline", baseline),
                       manifest_commitment=fixture._digest("manifest", manifest))
        qualification = prepared_route._ReadQualification(replace(pins), hops)
        candidate = prepared_route._project_prepared_worker_read_config(
            binding, projection, json.loads(baseline_bytes), ports, tokens, pins, qualification,
        )
        return pins, qualification, candidate, baseline_bytes

    def _policy(self, approved):
        binding = approved.approval.binding
        projection = project_prepared_route(approved.approval.plan, binding)
        seed = OrdinaryPreparedReadProjectionTests()._case(binding.registration.provider)["expected"]
        schema_digest = self._sha(self._body_bytes(self.read["parameters"]))
        read = prepared_route._ReadDeclaration("read", "function", schema_digest)
        hops = tuple(prepared_route._ReadHop(phase, "present", (read,), self._sha(calibration)) for phase, calibration in (
            ("initial", b"independent initial calibration"),
            ("continuation", b"independent continuation calibration"),
        ))
        port, token = approved.target.port, approved.target.worker_token
        pins, qualification, candidate, baseline = self._candidate(binding, projection, seed, hops, port, token)
        return first_read._CapturePolicy(
            pins=pins, qualification=qualification, candidate=candidate, baseline=baseline, projection=projection,
            port=port, worker_token=token, tool=first_read._ToolSpec(self._body_bytes(self.read), schema_digest),
        )

    def _gemini(self, intent, policy, observed, declarations):
        approved = intent.approved
        binding = approved.approval.binding
        registration = binding.registration
        route = GoogleTextBinding(binding.scoped_id, binding.model, binding.worker_incarnation,
                                  registration.generation, registration.selection_epoch, binding.config_digest)
        turn = TurnBinding(
            route, intent.worker, "acp-peer", "mcp-peer", "native-session", intent.stock_session,
            10.0, approved.target.instructions_digest, approved.target.output_limit,
            self._sha(self._body_bytes([self.read])), self._sha(b"[]"),
            "/workspace/marker.txt", "fixture marker", "abc-123", "fc_local_1",
        )
        inventory = tuple(gemini_ingress._Declaration(item["name"], item["type"],
                                                     self._sha(self._body_bytes(item))) for item in declarations)
        read = gemini_ingress._Declaration("read", "function", self._sha(self._body_bytes(self.read)))
        initial = gemini_ingress._HopManifest("initial", "present", inventory)
        successor = gemini_ingress._HopManifest("successor", "present", (read,))
        manifest = gemini_ingress._Manifest(policy.pins.binary_sha256, binding.config_digest, initial, successor,
                                           read.digest)
        key = intent.key
        scope = gemini_ingress._Scope(
            binding, key.request_id, key.event_id, approved.prompt_sha256, intent.owner, intent.attempt, intent.worker,
            policy.pins.binary_sha256, gemini_ingress._manifest_digest(manifest), turn, intent.submission.pins.cutoff,
        )
        ids = (key.transfer_id, key.attachment_id, key.frame_id, key.producer_id, key.observation_id)
        expected = gemini_ingress._ExpectedTransfer("initial", scope, *ids)
        readback = gemini_ingress._ObservedTransfer(
            "initial", scope, *ids, observed.frame_sha256, observed.frame_size, observed.body_sha256,
            observed.body_start, observed.body_size, True, observed.completed,
        )
        return first_read._GeminiInputs(scope, manifest, expected, readback)

    def _observe(self, raw, observed):
        body_start = raw.index(b"\r\n\r\n") + 4
        body = raw[body_start:]
        return replace(observed, frame_size=len(raw), frame_sha256=self._sha(raw), body_start=body_start,
                       body_sha256=self._sha(body), body_size=len(body))

    def _case(self, kind="google"):
        composed, approval, _ = self.make_composed(kind)
        submission = composed.session.take_submission(composed.owner)
        approved = ApprovedFirstWorkerTurn(
            approval, composed.selection, submission.row, submission.draft.digest, "transfer-a",
            self.make_worker_target(),
        )
        policy = self._policy(approved)
        key = first_read._TransferKey(
            approval.request_id, approval.event_id, approved.transfer_id,
            "attachment-a", "frame-a", "producer-a", "observation-a",
        )
        intent = first_read._CaptureIntent(
            submission, approved, policy.pins.owner, "attempt-a", "original-worker-stream", key, self.stock_session,
        )
        started, completed, closed, preparse, prereturn = (
            replace(submission.submitted_at, nanoseconds=submission.submitted_at.nanoseconds + offset)
            for offset in range(1, 6)
        )
        raw = self.wire(self._body_bytes(self.request_body() | {"tools": [self.read]}, kind))
        binding = approval.binding
        observed = self._observe(raw, first_read._FrameReadback(
            key, binding, intent.owner, intent.attempt, intent.worker, 0, "", 0, 0, "", started, completed, closed,
            "CLOSED",
        ))
        if kind == "google":
            policy = replace(policy, gemini=self._gemini(intent, policy, observed, (self.read,)))
        current = first_read._CaptureCurrent(
            key.request_id, key.event_id, key.transfer_id, binding, intent.owner, intent.attempt, intent.worker,
            True, False, preparse,
        )
        return SimpleNamespace(raw=raw, intent=intent, policy=policy, observed=observed,
                               before=current, after=replace(current, at=prereturn))

    def _verify(self, case, clock, *, verify=first_read.verify_first_read_capture, **changes):
        raw = changes.pop("raw", case.raw)
        inputs = dict(intent=case.intent, policy=case.policy, observed=case.observed, clock=clock)
        with patch.object(composer._Composer, "take_submission",
                          side_effect=AssertionError("capture attempted another composer take")) as take:
            try:
                return verify(raw, **(inputs | changes))
            finally:
                take.assert_not_called()

    def _refuse(self, case, samples=None, *, calls=0, **changes):
        clock = Mock(side_effect=(case.before, case.after) if samples is None else samples)
        with self.assertRaisesRegex(ProviderIntegrityError, "^ordinary_first_read_capture_refused$") as raised:
            self._verify(case, clock, **changes)
        self.assertEqual(clock.call_count, calls)
        self.assertIsNone(raised.exception.__cause__)
        self.assertIsNone(raised.exception.__context__)

    def _reseal_policy(self, case, *, projection=None, port=None, token=None):
        held = case.policy
        projection = held.projection if projection is None else projection
        port = held.port if port is None else port
        token = held.worker_token if token is None else token
        pins, qualification, candidate, baseline = self._candidate(
            held.pins.binding, projection, held.pins, held.qualification.hops, port, token,
        )
        return replace(held, pins=pins, qualification=qualification, candidate=candidate, baseline=baseline,
                       projection=projection, port=port, worker_token=token)

    def test_verifies_both_closed_captures_with_distinct_commitment_roles(self):
        for kind in ("google", "claude"):
            with self.subTest(kind=kind):
                case = self._case(kind)
                clock = Mock(side_effect=(case.before, case.after))
                receipt = self._verify(case, clock)
                self.assertEqual(clock.call_args_list, [call(), call()])
                self.assertEqual((receipt.key, receipt.binding, receipt.owner, receipt.attempt, receipt.worker),
                                 (case.intent.key, case.observed.binding, case.intent.owner, case.intent.attempt,
                                  case.intent.worker))
                self.assertEqual(receipt.phase, "CLOSED")
                self.assertEqual((receipt.frame_size, receipt.body_start, receipt.body_size, receipt.closed),
                                 (case.observed.frame_size, case.observed.body_start, case.observed.body_size,
                                  case.observed.closed))
                self.assertEqual((receipt.prompt_sha256, receipt.stock_session, receipt.cutoff),
                                 (case.intent.approved.prompt_sha256, case.intent.stock_session,
                                  case.intent.submission.pins.cutoff))
                digests = (
                    ("calibration-body", case.policy.qualification.hops[0].body_sha256),
                    ("original-http-frame", self._sha(case.raw)),
                    ("original-http-body", self._sha(case.raw[case.observed.body_start:])),
                    ("approved-whole-declaration", self._sha(self._body_bytes(self.read))),
                    ("read-policy", case.policy.candidate.policy_commitment),
                    ("worker-config", case.policy.candidate.config_commitment),
                )
                if kind == "google":
                    digests += (("google-projected-body", case.observed.body_sha256),)
                commitments = tuple(
                    (role, self._sha(b"oc-sandbox:ordinary-first-read:v1\0" + role.encode() +
                                     b"\0" + bytes.fromhex(digest))) for role, digest in digests
                )
                self.assertEqual(receipt.digests, digests)
                self.assertEqual(receipt.commitments, commitments)
                self.assertEqual(len(set(dict(commitments).values())), len(commitments))
                self.assertEqual(repr(receipt), "_VerifiedReadCapture(<redacted>)")

    def test_private_capture_returns_the_exact_projection_and_unchanged_receipt(self):
        for kind in ("google", "claude"):
            with self.subTest(kind=kind):
                case = self._case(kind)
                issued = []
                project_initial = gemini_ingress.project_initial

                def remember_projection(*args, **kwargs):
                    projection = project_initial(*args, **kwargs)
                    issued.append(projection)
                    return projection

                with patch.object(gemini_ingress, "project_initial", side_effect=remember_projection) as project:
                    retained = self._verify(case, Mock(side_effect=(case.before, case.after)),
                                            verify=first_read._verify_retained_read_capture)
                    if kind == "google":
                        project.assert_called_once()
                        inputs = case.policy.gemini
                        project.assert_called_with(case.raw[case.observed.body_start:], scope=inputs.scope,
                                                   manifest=inputs.manifest, transfer=inputs.expected,
                                                   observed=inputs.observed)
                        self.assertIs(retained.projection, issued[0])
                    else:
                        project.assert_not_called()
                        self.assertIsNone(retained.projection)
                self.assertEqual(repr(retained), "_RetainedReadCapture(<redacted>)")
                with patch.object(gemini_ingress, "project_initial", wraps=project_initial) as project:
                    public = self._verify(case, Mock(side_effect=(case.before, case.after)))
                self.assertEqual(project.call_count, int(kind == "google"))
                self.assertIs(type(public), first_read._VerifiedReadCapture)
                self.assertEqual(retained.receipt, public)

    def test_reads_final_currentness_after_decoding_projection_and_receipt(self):
        for kind, stop in (("claude", False), ("google", False), ("google", True)):
            with self.subTest(kind=kind, stop=stop):
                self._ordered_capture(kind, stop=stop)

    def _ordered_capture(self, kind, *, stop):
        case = self._case(kind)
        snapshot = case.before
        receipt = first_read._receipt

        def read_current():
            nonlocal snapshot
            current, snapshot = snapshot, case.after
            return current

        def assemble_receipt(*args):
            nonlocal snapshot
            result = receipt(*args)
            if stop:
                snapshot = replace(case.after, stopped=True)
            return result

        milestones = Mock()
        clock = Mock(side_effect=read_current)
        milestones.attach_mock(clock, "clock")
        with (
            patch.object(first_read, "_decode_body", wraps=first_read._decode_body) as decode,
            patch.object(gemini_ingress, "project_initial", wraps=gemini_ingress.project_initial) as project,
            patch.object(first_read, "_receipt", side_effect=assemble_receipt) as assemble,
            patch.object(first_read, "_RetainedReadCapture", wraps=first_read._RetainedReadCapture) as pair,
        ):
            milestones.attach_mock(decode, "decode")
            milestones.attach_mock(project, "project")
            milestones.attach_mock(assemble, "receipt")
            milestones.attach_mock(pair, "pair")
            if stop:
                with self.assertRaisesRegex(ProviderIntegrityError, "^ordinary_first_read_capture_refused$"):
                    self._verify(case, clock)
            else:
                self.assertEqual(self._verify(case, clock).phase, "CLOSED")
        projection = ["project"] if kind == "google" else []
        returned = [] if stop else ["pair"]
        self.assertEqual([event[0] for event in milestones.mock_calls],
                         ["clock", "decode", *projection, "receipt", "clock", *returned])

    def test_google_noncanonical_original_has_separate_canonical_projection_digest(self):
        case = self._case()
        stock = self.request_body() | {"tools": [self.read]}
        raw = self.wire(json.dumps(stock, ensure_ascii=False).encode())
        observed = self._observe(raw, case.observed)
        inputs = self._gemini(case.intent, case.policy, observed, (self.read,))
        retained = self._verify(case, Mock(side_effect=(case.before, case.after)), raw=raw,
                                observed=observed, policy=replace(case.policy, gemini=inputs),
                                verify=first_read._verify_retained_read_capture)
        digests = dict(retained.receipt.digests)
        self.assertNotEqual(observed.body_sha256, case.observed.body_sha256)
        self.assertEqual(digests["original-http-body"], observed.body_sha256)
        self.assertEqual(digests["google-projected-body"], self._sha(retained.projection.projected_body))
        self.assertEqual(digests["google-projected-body"], case.observed.body_sha256)

    def test_refuses_invalid_or_crossed_projection_before_final_currentness(self):
        case = self._case()
        inputs = case.policy.gemini
        valid = gemini_ingress.project_initial(
            case.raw[case.observed.body_start:], scope=inputs.scope, manifest=inputs.manifest,
            transfer=inputs.expected, observed=inputs.observed,
        )
        invalid = (
            ("type", SimpleNamespace(projected_sha256=valid.projected_sha256)),
            ("scope", replace(valid, scope=replace(valid.scope))),
            ("manifest", replace(valid, manifest=replace(valid.manifest))),
            ("observed", replace(valid, observed=replace(valid.observed))),
            ("phase type", replace(valid, phase=None)),
            ("phase", replace(valid, phase="successor")),
            ("digest", replace(valid, projected_sha256="invalid")),
        )
        for label, projection in invalid:
            with self.subTest(label=label):
                with patch.object(gemini_ingress, "project_initial", return_value=projection) as project:
                    self._refuse(case, calls=1, verify=first_read._verify_retained_read_capture)
                project.assert_called_once()

    def test_coherent_other_port_token_or_discovery_fail_before_regeneration_and_clocks(self):
        case = self._case()
        held = case.policy
        projection = held.projection
        first_row, *other_rows = projection.discovery
        changed_row = replace(first_row, display_model="different display metadata")
        port = self._reseal_policy(case, port=held.port + 1)
        token = self._reseal_policy(case, token="other-synthetic-token")
        empty = self._reseal_policy(case, projection=replace(projection, discovery=()))
        metadata = self._reseal_policy(case, projection=replace(projection, discovery=(changed_row, *other_rows)))
        self.assertNotEqual(port.candidate, held.candidate)
        self.assertNotEqual(token.candidate, held.candidate)
        self.assertEqual(empty.candidate, held.candidate)
        self.assertEqual(metadata.candidate, held.candidate)
        plan = projection.worker_plan
        active = plan.admitted[0]
        equality = Mock(side_effect=AssertionError("opaque handle equality"))

        class OtherHandle:
            def __eq__(self, other):
                return equality(other)

        variants = (
            port, token, empty, metadata,
            replace(held, projection=replace(projection, worker_plan=replace(plan, ui_source="synthetic-other"))),
            replace(held, projection=replace(projection, worker_plan=replace(
                plan, admitted=(replace(active, handle=OtherHandle()),),
            ))),
        )
        with patch.object(first_read, "_project_prepared_worker_read_config",
                          wraps=prepared_route._project_prepared_worker_read_config) as regenerate:
            for index, policy in enumerate(variants):
                with self.subTest(index=index):
                    self._refuse(case, policy=policy)
            regenerate.assert_not_called()
        equality.assert_not_called()

    def test_nested_plan_metadata_is_checked_before_projection_or_currentness(self):
        case = self._case("claude")
        approved = case.intent.approved
        approval = approved.approval
        exclusion = ExcludedInstance("google", "default", "not-ready", "Synthetic exclusion")
        valid_plan = replace(approval.plan, excluded=(exclusion,))
        valid_intent = replace(case.intent, approved=replace(approved, approval=replace(approval, plan=valid_plan)))
        self._verify(case, Mock(side_effect=(case.before, case.after)), intent=valid_intent)

        invalid_plan = replace(valid_plan, excluded=(replace(exclusion, detail=False),))
        invalid_intent = replace(case.intent, approved=replace(approved, approval=replace(approval, plan=invalid_plan)))
        first, *remaining = approval.plan.admitted
        hold = ExposureHoldSummary("synthetic-hold", True, 0, "a" * 64)
        malformed_hold = replace(approval.plan, admitted=(replace(first, exposure_hold=hold), *remaining))
        hold_intent = replace(case.intent, approved=replace(approved, approval=replace(approval, plan=malformed_hold)))
        with patch.object(first_read, "project_prepared_route", wraps=project_prepared_route) as project:
            for intent in (invalid_intent, hold_intent):
                self._refuse(case, intent=intent)
            project.assert_not_called()

    def test_refuses_mismatched_candidate_and_baseline_commitments(self):
        case = self._case()
        held = case.policy
        for key in ("config_commitment", "policy_commitment", "manifest_commitment", "binding_commitment"):
            with self.subTest(key=key):
                self._refuse(case, policy=replace(held, candidate=replace(held.candidate, **{key: "0" * 64})))
        alternative = json.loads(held.candidate.config_bytes)
        alternative["snapshots"] = True
        alternative = OrdinaryPreparedReadProjectionTests._bytes(alternative)
        self._refuse(case, policy=replace(held, candidate=replace(
            held.candidate, config_bytes=alternative,
            config_commitment=self._sha(prepared_route._READ_CONFIG_DOMAIN + alternative),
        )))
        self._refuse(case, policy=replace(held, baseline=held.baseline + b" "))
        duplicate = held.baseline.replace(b'"snapshots":false', b'"snapshots":false,"snapshots":false')
        self.assertNotEqual(duplicate, held.baseline)
        self._refuse(case, policy=replace(held, baseline=duplicate))
        initial, continuation = held.qualification.hops
        swapped = replace(initial, body_sha256=case.observed.body_sha256)
        self._refuse(case, policy=replace(held, qualification=replace(held.qualification, hops=(swapped, continuation))))
        self._refuse(case, policy=replace(
            held, tool=replace(held.tool, parameters_sha256=self._sha(held.tool.declaration)),
        ))
        for field in ("workspace_commitment", "effect_policy_commitment", "manifest_commitment"):
            with self.subTest(field=field):
                self._refuse(case, policy=replace(held, pins=replace(held.pins, **{field: "0" * 64})))
        self._refuse(case, policy=self._case("claude").policy)

    def test_refuses_crossed_binding_without_changing_the_displayed_model(self):
        case = self._case()
        binding = case.observed.binding
        registration = binding.registration
        variants = (
            replace(binding, registration=replace(registration, registration_id="another-registration")),
            replace(binding, registration=replace(registration, generation="another-generation")),
            replace(binding, registration=replace(registration, selection_epoch="another-epoch")),
            replace(binding, placement_digest=case.intent.approved.selection.context.placement_digest),
            replace(binding, auth_mode="api_key"),
        )
        for other in variants:
            with self.subTest(binding=other):
                self.assertEqual((other.scoped_id, other.model), (binding.scoped_id, binding.model))
                self._refuse(case, observed=replace(case.observed, binding=other))
        for bad in (None, object.__new__(first_read._FrameReadback)):
            self._refuse(case, observed=bad)
        self._refuse(case, observed=replace(case.observed, owner="other-owner"))

    def test_full_wire_checks_observed_bytes_and_independent_target(self):
        case = self._case("claude")
        body = case.raw[case.observed.body_start:]
        for label, wire in (
            ("Host", self.wire(body, port=case.policy.port + 1)),
            ("bearer", self.wire(body, token=b"other-synthetic")),
            ("route", self.wire(body, route=b"POST /v1/chat/completions")),
            ("length", case.raw + b" "),
            ("duplicate", self.wire(body, header=b"\r\nContent-Length: 1")),
            ("oversized", self.wire(body + b" " * 32768)),
        ):
            with self.subTest(label=label):
                observed = self._observe(wire, case.observed)
                if label == "oversized":
                    self._refuse(case, raw=wire, observed=observed)
                else:
                    clock = Mock(side_effect=(case.before, case.after))
                    with self.assertRaisesRegex(ProviderIntegrityError, "^ordinary_first_read_capture_refused$"):
                        self._verify(case, clock, raw=wire, observed=observed)
                    self.assertLessEqual(clock.call_count, 1)
        for change in (
            {"body_start": case.observed.body_start - 1, "body_size": case.observed.body_size + 1,
             "body_sha256": self._sha(case.raw[case.observed.body_start - 1:])},
            {"frame_sha256": case.observed.body_sha256},
            {"body_sha256": case.observed.frame_sha256},
            {"key": replace(case.intent.key, producer_id="crossed-producer")},
            {"key": replace(case.intent.key, transfer_id="crossed-transfer")},
            {"phase": "INCOMPLETE"},
        ):
            with self.subTest(fields=tuple(change)):
                self._refuse(case, observed=replace(case.observed, **change))

    def test_refuses_raw_tool_drift_even_with_truthful_frame_and_body_readback(self):
        for kind in ("google", "claude"):
            case = self._case(kind)
            stock = self.request_body()
            original = stock | {"tools": [self.read]}
            variants = (
                ("schema", stock | {"tools": [self.read | {"parameters": {"type": "string"}}]}),
                ("description", stock | {"tools": [self.read | {"description": None}]}),
                ("strict", stock | {"tools": [self.read | {"strict": None}]}),
                ("missing", stock),
                ("disabled", original | {"tool_choice": "none"}),
                ("choice", original | {"tool_choice": None}),
                ("parallel", original | {"parallel_tool_calls": None}),
                ("style", original | {"tools": [self.read | {"name": "Read"}]}),
                ("history", original | {"input": stock["input"] * 2}),
                ("reasoning", original | {"reasoning": {"effort": "low"}}),
                ("reference", original | {"previous_response_id": "synthetic-response"}),
                ("model", original | {"model": "other-model"}),
                ("instructions", original | {"instructions": "different synthetic instructions"}),
                ("include", original | {"include": []}),
                ("store", original | {"store": True}),
                ("stream", original | {"stream": False}),
                ("limit", original | {"max_output_tokens": 511}),
                ("session", original | {"prompt_cache_key": "ses_different"}),
                ("literal", self.request_body(self.prompt.strip()) | {"tools": [self.read]}),
                ("float", original | {"max_output_tokens": 512.0}),
                ("large", original | {"max_output_tokens": 1 << 63}),
                ("control", original | {"instructions": "synthetic\u0000"}),
                ("bidi", original | {"instructions": "synthetic\u202e"}),
            )
            encoded = self._body_bytes(original, kind)
            wire_bodies = tuple((label, self._body_bytes(body, kind)) for label, body in variants) + (
                ("duplicate", encoded.replace(b'"name":"read"', b'"name":"read","name":"read"')),
                ("surrogate", encoded.replace(b'"name":"read"', b'"name":"\\ud800"')),
                ("utf8", encoded.replace(b'"name":"read"', b'"name":"\xff"')),
                ("nonfinite", encoded.replace(b"512", b"NaN")),
                ("depth", encoded.replace(b'"type":"object"', b'"type":' + b"[" * 17 + b"0" + b"]" * 17)),
                ("nodes", encoded.replace(b'"type":"object"', b'"type":[' + b"0," * 4096 + b"0]")),
            )
            for label, body in wire_bodies:
                with self.subTest(kind=kind, label=label):
                    raw = self.wire(body)
                    observed = self._observe(raw, case.observed)
                    policy = case.policy
                    if kind == "google":
                        policy = replace(policy, gemini=self._gemini(case.intent, policy, observed, (self.read,)))
                    self._refuse(case, raw=raw, observed=observed, policy=policy, calls=1)

    def test_google_checks_header_and_body_caps_independently(self):
        case = self._case()
        body = case.raw[case.observed.body_start:]
        pad = b"\r\nUser-Agent: "
        head_size = self._observe(self.wire(body, header=pad), case.observed).body_start - 4
        frames = (
            self.wire(body, header=pad + b"x" * (MAX_INTERACTIVE_HEADER - head_size + 1)),
            self.wire(body.ljust(MAX_HTTP_BODY + 1)),
        )
        for raw in frames:
            with self.subTest(size=len(raw)):
                self.assertLess(len(raw), MAX_INTERACTIVE_HEADER + MAX_HTTP_BODY + 4)
                observed = self._observe(raw, case.observed)
                inputs = self._gemini(case.intent, case.policy, observed, (self.read,))
                self._refuse(case, raw=raw, observed=observed, policy=replace(case.policy, gemini=inputs))

    def test_rejects_truthfully_manifested_extra_tool_before_google_can_filter_it(self):
        case = self._case()
        extra = {"type": "function", "name": "other", "parameters": {"type": "object"}}
        body = self._body_bytes(self.request_body() | {"tools": [self.read, extra]})
        raw = self.wire(body)
        observed = self._observe(raw, case.observed)
        inputs = self._gemini(case.intent, case.policy, observed, (self.read, extra))
        filtered = gemini_ingress.project_initial(
            body, scope=inputs.scope, manifest=inputs.manifest, transfer=inputs.expected, observed=inputs.observed,
        )
        self.assertEqual(filtered.projected_body, case.raw[case.observed.body_start:])
        singleton = self._gemini(case.intent, case.policy, observed, (self.read,))
        with patch.object(gemini_ingress, "project_initial", wraps=gemini_ingress.project_initial) as project:
            self._refuse(case, raw=raw, observed=observed, policy=replace(case.policy, gemini=inputs))
            self._refuse(case, raw=raw, observed=observed, policy=replace(case.policy, gemini=singleton), calls=1)
            project.assert_not_called()

    def test_rejects_crossed_google_transfer_and_source_observation_time(self):
        case = self._case()
        inputs = case.policy.gemini
        for observed in (
            replace(inputs.observed, frame_sha256=case.observed.body_sha256),
            replace(inputs.observed, observation_id="other-observation"),
            replace(inputs.observed, at=case.after.at),
        ):
            with self.subTest(observed=observed):
                policy = replace(case.policy, gemini=replace(inputs, observed=observed))
                self._refuse(case, policy=policy)
        claude = self._case("claude")
        self._refuse(claude, policy=replace(claude.policy, gemini=inputs))

    def _rebind_gemini(self, inputs, scope, *, manifest=None, **transfer):
        return replace(inputs, scope=scope, manifest=inputs.manifest if manifest is None else manifest,
                       expected=replace(inputs.expected, scope=scope, **transfer),
                       observed=replace(inputs.observed, scope=scope, **transfer))

    def test_refuses_coherent_google_evidence_detached_from_outer_authority(self):
        case = self._case()
        inputs = case.policy.gemini
        build = self._sha(b"different synthetic Gemini binary")
        manifest = replace(inputs.manifest, build_sha256=build)
        scope = replace(inputs.scope, build_sha256=build, manifest_sha256=gemini_ingress._manifest_digest(manifest))
        other_build = self._rebind_gemini(inputs, scope, manifest=manifest)
        route = inputs.scope.route
        other_route = replace(route, registration=replace(route.registration, registration_id="other-registration"))
        other_scope = self._rebind_gemini(inputs, replace(inputs.scope, route=other_route))
        other_key = self._rebind_gemini(inputs, inputs.scope, attachment_id="other-attachment")
        session = "ses_detached"
        scope = replace(inputs.scope, turn_binding=replace(inputs.scope.turn_binding, stock_session=session))
        body = self._body_bytes(self.request_body() | {"tools": [self.read], "prompt_cache_key": session})
        raw = self.wire(body)
        observed = self._observe(raw, case.observed)
        other_session = self._remap_google_frame(inputs, scope, observed)
        limit = inputs.scope.turn_binding.output_limit - 1
        scope = replace(inputs.scope, turn_binding=replace(inputs.scope.turn_binding, output_limit=limit))
        other_raw = self.wire(self._body_bytes(self.request_body() | {"tools": [self.read], "max_output_tokens": limit}))
        other_readback = self._observe(other_raw, case.observed)
        other_limit = self._remap_google_frame(inputs, scope, other_readback)
        inner = inputs.observed
        other_range = replace(inputs, observed=replace(inner, frame_length=inner.frame_length + 1,
                                                       body_start=inner.body_start + 1))
        for label, candidate, frame, readback in (
            ("build", other_build, case.raw, case.observed),
            ("route", other_scope, case.raw, case.observed),
            ("attachment", other_key, case.raw, case.observed),
            ("session", other_session, raw, observed),
            ("limit", other_limit, other_raw, other_readback),
            ("range", other_range, case.raw, case.observed),
        ):
            with self.subTest(label=label):
                projection = gemini_ingress.project_initial(
                    frame[readback.body_start:], scope=candidate.scope, manifest=candidate.manifest,
                    transfer=candidate.expected, observed=candidate.observed,
                )
                self.assertEqual(projection.projected_sha256, readback.body_sha256)
                self._refuse(case, raw=frame, observed=readback, policy=replace(case.policy, gemini=candidate))

    def _remap_google_frame(self, inputs, scope, observed):
        shifted = self._rebind_gemini(inputs, scope)
        return replace(shifted, observed=replace(
            shifted.observed, body_sha256=observed.body_sha256, frame_sha256=observed.frame_sha256,
            body_length=observed.body_size, frame_length=observed.frame_size,
        ))

    def test_google_alternative_observation_needs_its_own_retained_ordered_sample(self):
        case = self._case()
        inputs = case.policy.gemini
        for sample, calls in ((case.observed.started, 0), (case.after.at, 1)):
            with self.subTest(sample=sample):
                held = replace(inputs, observed=replace(inputs.observed, at=sample), observation_at=sample)
                self._refuse(case, policy=replace(case.policy, gemini=held), calls=calls)
        retained = case.observed.closed
        held = replace(inputs, observed=replace(inputs.observed, at=retained), observation_at=retained)
        clock = Mock(side_effect=(case.before, case.after))
        self._verify(case, clock, policy=replace(case.policy, gemini=held))
        self.assertEqual(clock.call_count, 2)

    def test_orders_captured_phase_and_both_bound_boottime_snapshots(self):
        case = self._case("claude")
        observed = case.observed
        cutoff = case.intent.submission.pins.cutoff
        before, after = case.before, case.after
        start = replace(observed.started, nanoseconds=case.intent.submission.submitted_at.nanoseconds - 1)
        for changed in (
            replace(observed, started=start),
            replace(observed, completed=observed.started, started=observed.closed),
            replace(observed, closed=observed.started),
            replace(observed, closed=cutoff),
        ):
            self._refuse(case, observed=changed)
        for changed in (
            replace(before, at=observed.completed),
            replace(before, at=replace(before.at, domain="CLOCK_MONOTONIC")),
            replace(before, at=replace(before.at, boot_id="other-boot")),
            replace(before, at=replace(before.at, resume_epoch="other-resume")),
            replace(before, at=replace(before.at, nanoseconds=True)),
            replace(before, at=replace(before.at, nanoseconds=1 << 63)),
            replace(before, current=False),
            replace(before, current=1),
            replace(before, transfer_id="another-transfer"),
            replace(before, attempt="other-attempt"),
        ):
            self._refuse(case, samples=(changed, after), calls=1)
        crossed = replace(after.binding, registration=replace(after.binding.registration, selection_epoch="other-epoch"))
        for changed in (
            replace(after, at=cutoff), replace(after, at=observed.closed), replace(after, stopped=True),
            replace(after, binding=crossed), replace(after, owner="other-owner"), replace(after, attempt="other-attempt"),
        ):
            self._refuse(case, samples=(before, changed), calls=2)
        exact_edges = Mock(side_effect=(replace(before, at=observed.closed), replace(after, at=observed.closed)))
        self._verify(case, exact_edges)
        self.assertEqual(exact_edges.call_count, 2)

    def test_preserves_callback_interrupts_and_redacts_ordinary_exception(self):
        case = self._case()
        for error_type in (KeyboardInterrupt, SystemExit):
            for at_return in (False, True):
                with self.subTest(error_type=error_type, at_return=at_return):
                    interruption = error_type("synthetic interruption")
                    samples = (case.before, interruption) if at_return else (interruption,)
                    clock = Mock(side_effect=samples)
                    with self.assertRaises(error_type) as raised:
                        self._verify(case, clock)
                    self.assertIs(raised.exception, interruption)
                    self.assertEqual(clock.call_count, len(samples))
        failure = ValueError("private currentness adapter detail")
        self._refuse(case, samples=(failure,), calls=1)
        self._refuse(case, samples=(case.before, failure), calls=2)

    def _assert_no_retained_capture(self, error):
        frames = []
        trace = error.__traceback__
        while trace is not None:
            frame = trace.tb_frame
            if frame.f_globals is vars(first_read):
                frames.append(frame.f_code.co_name)
                for value in frame.f_locals.values():
                    self.assertNotIsInstance(value, (gemini_ingress._Projection, first_read._RetainedReadCapture))
                if frame.f_code.co_name == "_verify":
                    self.assertNotIn("projection", frame.f_locals)
            trace = trace.tb_next
        self.assertIn("_verify", frames)

    def _fail_final_currentness(self, verify, error):
        case = self._case()
        milestones = Mock()
        clock = Mock(side_effect=(case.before, error))
        milestones.attach_mock(clock, "clock")
        with patch.object(gemini_ingress, "project_initial", wraps=gemini_ingress.project_initial) as project:
            milestones.attach_mock(project, "project")
            if isinstance(error, ValueError):
                with self.assertRaisesRegex(ProviderIntegrityError, "^ordinary_first_read_capture_refused$") as raised:
                    self._verify(case, clock, verify=verify)
                self.assertIsNone(raised.exception.__cause__)
                self.assertIsNone(raised.exception.__context__)
                self._assert_no_retained_capture(error)
            else:
                try:
                    self._verify(case, clock, verify=verify)
                except (KeyboardInterrupt, SystemExit) as interrupted:
                    self.assertIs(interrupted, error)
                    self._assert_no_retained_capture(interrupted)
                else:
                    self.fail("Final currentness interruption did not propagate")
        self.assertEqual([event[0] for event in milestones.mock_calls], ["clock", "project", "clock"])
        self.assertEqual(clock.call_args_list, [call(), call()])

    def test_retained_final_currentness_errors_clear_private_traceback_locals(self):
        for verify in (first_read.verify_first_read_capture, first_read._verify_retained_read_capture):
            for kind in (ValueError, KeyboardInterrupt, SystemExit):
                with self.subTest(verify=verify.__name__, kind=kind.__name__):
                    self._fail_final_currentness(verify, kind("synthetic final currentness failure"))

    def test_old_text_only_verifier_still_accepts_plain_turn_and_refuses_declared_read(self):
        for kind in ("google", "claude"):
            with self.subTest(kind=kind):
                case = self._case(kind)
                intent = case.intent
                approved = intent.approved
                observed = ObservedFirstWorkerRequest(
                    intent.key.request_id, intent.key.event_id, case.observed.binding, intent.key.transfer_id,
                    case.observed.frame_sha256,
                )
                plain = self.wire(self.request_body())
                result = verify_ordinary_first_request(
                    plain, submission=intent.submission, approved=approved,
                    observed=replace(observed, request_sha256=self._sha(plain)),
                )
                self.assertEqual(result.prompt_sha256, intent.approved.prompt_sha256)
                with self.assertRaisesRegex(ProviderIntegrityError, "^ordinary_first_request_refused$"):
                    verify_ordinary_first_request(case.raw, submission=intent.submission,
                                                  approved=approved, observed=observed)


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

    def test_guarded_send_refuses_cleanup_failure_without_raw_fallback(self):
        for cleanup_error in (None, ValueError("private cleanup detail")):
            with self.subTest(cleanup_error=type(cleanup_error)):
                sender, _ = self.pair()
                retire = Mock(return_value=False, side_effect=cleanup_error)
                native = Mock(side_effect=OSError("send failed"))
                with patch.object(transport, "_native_calls", return_value=(native, None)), \
                        patch.object(transport.time, "clock_gettime_ns", return_value=100), \
                        patch.object(transport, "_retire") as raw_close:
                    with self.assertRaisesRegex(transport.OrdinaryEntryTransportCloseUncertain,
                                                "^ordinary_entry_transport_close_uncertain$"):
                        transport.send_ordinary_request(
                            sender, self.intent, deadline_boottime_ns=200, retire_on_failure=retire,
                        )
                native.assert_called_once()
                retire.assert_called_once_with(sender)
                raw_close.assert_not_called()
                self.assertGreaterEqual(sender.fileno(), 0)

    def test_guarded_send_preserves_first_interrupt_without_raw_fallback(self):
        sender, _ = self.pair()
        original = KeyboardInterrupt()
        native = Mock(side_effect=original)
        retire = Mock(side_effect=SystemExit(9))
        with patch.object(transport, "_native_calls", return_value=(native, None)), \
                patch.object(transport.time, "clock_gettime_ns", return_value=100), \
                patch.object(transport, "_retire") as raw_close:
            with self.assertRaises(KeyboardInterrupt) as result:
                transport.send_ordinary_request(
                    sender, self.intent, deadline_boottime_ns=200, retire_on_failure=retire,
                )
        self.assertIs(result.exception, original)
        native.assert_called_once()
        retire.assert_called_once_with(sender)
        raw_close.assert_not_called()
        self.assertGreaterEqual(sender.fileno(), 0)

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

    def test_missing_or_noncallable_retirement_guard_refuses_before_transfer(self):
        for missing in (True, False):
            with self.subTest(missing=missing):
                sender, _ = self.pair()
                claim = replace(self.claim(sender), retire_on_failure=object())
                if missing:
                    object.__delattr__(claim, "retire_on_failure")
                with patch.object(entry_client, "_validate_claim") as validate, \
                        patch.object(entry_client, "send_ordinary_request") as send, \
                        patch.object(transport, "_retire") as raw_close:
                    self.assert_refused(entry_client.OrdinaryEntryClientCloseUncertain, self.owner(claim))
                validate.assert_not_called()
                send.assert_not_called()
                raw_close.assert_not_called()
                self.assertGreaterEqual(sender.fileno(), 0)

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

    def test_foreign_thread_cannot_corroborate_exported_close(self):
        case = self.make_case()
        attempt = case.construct()
        with ThreadPoolExecutor(max_workers=1) as worker:
            foreign = worker.submit(attempt._corroborate_exported_close)
            self.assert_parent_error(parent_entry.OrdinaryParentEntryCloseUncertain, foreign.result, timeout=2)
        self.assert_owns_live_socket(case)
        case.current.assert_not_called()
        self.consume(attempt, case.argv)
        self.assertEqual(case.peer.recv(128), encode_ordinary_launch_intent(case.approval.intent))
        self.assert_no_packet_then_closed(case)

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


class OrdinaryInstalledAcquisitionControlTests(unittest.TestCase):
    endpoint = (3, 71)
    fence = "f1467756e20d6d8844e83afb8f41e5a1c25923f04314541f2eabd3a27782f767"
    receipt_digest = "63fe37a2a3c7d4ed7d23c2bbf2706ccb2dbf095b68a3f981ae58f4bef20d4462"

    def setUp(self):
        self.enterContext(patch.object(acquisition, "_PROCESS_OWNED", None))
        intent = parse_ordinary_launch_args(())
        self.intent_bytes = encode_ordinary_launch_intent(intent)
        self.approval = parent_entry._EntryApproval(intent, "attempt-fixture", "22" * 32, 1000, *self.endpoint)
        self.receipt = parent_entry._EntryTransferReceipt(self.approval.attempt_id, self.approval.approval_sha256)
        self.request = self.packet(acquisition._BOOTSTRAP_REQUEST, {
            "version": 1, "request_nonce": "11" * 32, "intent_record": self.intent_bytes.decode("ascii"),
        })
        self.assertEqual(sha256(self.request).hexdigest(), "b0aeadfc47b4c610717a2903a877eb7ce769b082b3c9b6e009d8429e3feea9e1")
        self.grant_fields = {
            "version": 1, "request_nonce": "11" * 32, "request_sha256": json.loads(self.request)["request_sha256"],
            "attempt_id": self.approval.attempt_id, "approval_sha256": self.approval.approval_sha256,
            "intent_record": self.intent_bytes.decode("ascii"), "workspace_id": "workspace-fixture",
            "seat_id": "seat-fixture", "foreground_generation": "foreground-fixture", "boot_id": "boot-fixture",
            "resume_epoch": "resume-fixture",
            "invocation_sha256": "c30e7f2c4ff1dd001e3a6418e53901738f9a0f233b86b1b5e61bc024f25af2eb",
            "deadline_boottime_ns": 1000, "data_socket_device": 3, "data_socket_inode": 71,
            "issuer_identity_sha256": "33" * 32, "frontend_action_sha256": "44" * 32,
            "workspace_sha256": "55" * 32, "continuity_sha256": "66" * 32,
            "currentness_epoch": "currentness-fixture", "state_sequence": 4, "lease_deadline_boottime_ns": 900,
        }
        self.grant_wire = self.packet(acquisition._BOOTSTRAP_GRANT, self.grant_fields)
        self.assertEqual(sha256(self.grant_wire).hexdigest(), "40c322ae304a325f2e426b18eeb734419a04846fac8ce8ccc223dbd9c9ea1cae")
        self.grant = acquisition._decode_wire(acquisition._BOOTSTRAP_GRANT, self.grant_wire)
        self.lineage = {key: self.grant[key] for key in acquisition._LINEAGE}

    def packet(self, layout, fields):
        encoded = acquisition._encode_wire(layout, fields)
        self.assertIs(type(encoded), bytes)
        return encoded

    def current(self, **replace_fields):
        return self.packet(acquisition._CURRENT, {
            "version": 1, "kind": "current", "phase": "pre_transfer", **self.lineage,
            "challenge_nonce": "77" * 32, "state_sequence": 5, "evaluated_boottime_ns": 110,
            "lease_deadline_boottime_ns": 800, "send_fence_id": "fence-fixture", "send_fence_sha256": self.fence,
            **replace_fields,
        })

    def consumed(self, **replace_fields):
        return self.packet(acquisition._CONSUMED, {
            "version": 1, "kind": "consumed", "phase": "post_transfer", **self.lineage,
            "challenge_nonce": "88" * 32, "state_sequence": 6, "evaluated_boottime_ns": 140,
            "lease_deadline_boottime_ns": 800, "consumed_send_fence_sha256": self.fence,
            "consumed_at_boottime_ns": 120, "client_endpoint_device": 3, "client_endpoint_inode": 71,
            "issuer_data_peer_device": 3, "issuer_data_peer_inode": 72,
            "accepted_request_sha256": sha256(self.intent_bytes).hexdigest(), "transfer_receipt_sha256": self.receipt_digest,
            **replace_fields,
        })

    def stop_packet(self, sequence, fence):
        return self.packet(acquisition._STOP, {
            "version": 1, "kind": "stop", "phase": "async_stop", **self.lineage,
            "state_sequence": sequence, "stopped_boottime_ns": 125,
            "reason_code": "approval_revoked", "retired_send_fence_sha256": fence,
        })

    def state(self):
        return acquisition._CurrentnessState(self.approval, self.grant, 1000, 90)

    def pre_challenge(self):
        state = self.state()
        wire = state.begin_pre(self.approval, "77" * 32, 100)
        self.assertEqual(sha256(wire).hexdigest(), "b98aee845c0594f016098f8aec5025fdb9b9f40c0ba1241dfda12742a13ddb27")
        return state

    def after_parent_callback(self):
        state = self.pre_challenge()
        current = self.current()
        self.assertEqual(sha256(current).hexdigest(), "c607cc55bfd3da3208997aca1fb1594024e9f3b49b79c0a20a234dfb53663eaa")
        state.accept_packet(current, 115)
        self.assertIs(state.phase, acquisition._ControlPhase.PRE_CHALLENGING)
        self.assertTrue(state.publish_armed(116))
        self.assertTrue(state.finish_pre(self.endpoint, 117))
        return state

    def post_challenge(self):
        state = self.after_parent_callback()
        wire = state.begin_post(self.approval, self.receipt, "88" * 32, 130)
        self.assertEqual(sha256(wire).hexdigest(), "e9e5739b53e10019337dea93c4f735a7948a49fe49ba9d4739b0b1bd52f3053f")
        return state

    def test_one_original_fence_and_exact_receipt_confirm_once(self):
        state = self.post_challenge()
        consumed = self.consumed()
        self.assertEqual(sha256(consumed).hexdigest(), "9568737672c0fe44617d99e6ad7e08d17e76a960f39c262ab0453db4be6d0c60")
        state.accept_packet(consumed, 145)
        self.assertIs(state.phase, acquisition._ControlPhase.CONFIRMED)
        self.assertTrue(state.finish_post(self.receipt, self.endpoint, 146))
        self.assertFalse(state.finish_post(self.receipt, self.endpoint, 147))
        self.assertTrue(state.stop.is_set())

    def test_stop_queued_behind_current_prevents_fence_publication(self):
        for staged in (False, True):
            with self.subTest(staged=staged):
                state = self.pre_challenge()
                if staged:
                    state.accept_packet(self.current(), 115)
                wire = self.stop_packet(6 if staged else 5, self.fence if staged else "0" * 64)
                state.accept_packet(wire, 125)
                self.assertIs(state.phase, acquisition._ControlPhase.STOPPED)
                self.assertTrue(state.stop.is_set())
                self.assertFalse(state.publish_armed(126))
                self.assertFalse(state.finish_pre(self.endpoint, 127))

    def test_unsolicited_repeated_and_crossed_control_refuse(self):
        for stage, raw in (
            (self.state, self.current()),
            (self.pre_challenge, self.consumed()),
            (self.after_parent_callback, self.current()),
            (self.post_challenge, self.current()),
            (self.pre_challenge, self.current(challenge_nonce="91" * 32)),
        ):
            with self.subTest(stage=stage.__name__, kind=json.loads(raw)["kind"]):
                state = stage()
                state.accept_packet(raw, 146)
                self.assertIs(state.phase, acquisition._ControlPhase.QUARANTINED)
                self.assertTrue(state.stop.is_set())
        state = self.pre_challenge()
        state.accept_packet(self.current(), 115)
        state.accept_packet(self.current(), 116)
        self.assertFalse(state.publish_armed(117))

    def test_resigned_consumed_reply_cannot_change_lease_data_or_fence(self):
        for fields in (
            {"lease_deadline_boottime_ns": 799}, {"lease_deadline_boottime_ns": 801},
            {"consumed_at_boottime_ns": 110}, {"client_endpoint_inode": 72},
            {"accepted_request_sha256": "99" * 32}, {"transfer_receipt_sha256": "aa" * 32},
            {"consumed_send_fence_sha256": "bb" * 32}, {"state_sequence": 7},
        ):
            with self.subTest(fields=fields):
                state = self.post_challenge()
                state.accept_packet(self.consumed(**fields), 145)
                self.assertFalse(state.finish_post(self.receipt, self.endpoint, 146))
                self.assertTrue(state.stop.is_set())

    def test_creator_fresh_endpoint_and_retained_receipt_are_required(self):
        state = self.pre_challenge()
        state.accept_packet(self.current(), 115)
        self.assertTrue(state.publish_armed(116))
        self.assertFalse(state.finish_pre((3, 72), 117))
        state = self.post_challenge()
        state.accept_packet(self.consumed(), 145)
        self.assertFalse(state.finish_post(replace(self.receipt), self.endpoint, 146))
        state = self.post_challenge()
        state.accept_packet(self.consumed(), 145)
        self.assertFalse(state.finish_post(self.receipt, (3, 72), 146))

    def test_codec_rejects_duplicate_keys_numbers_and_frames_over_limit(self):
        for raw in (
            self.request.replace(b'"version":1', b'"version":1,"version":1'),
            self.request.replace(b'"version":1', b'"version":true'),
            self.request.replace(b'"version":1', b'"version":1.0'),
            self.request[:-1], self.request + self.request,
            self.request.ljust(1025, b" "), self.request.ljust(1024, b" "),
        ):
            self.assertIsNone(acquisition._decode_wire(acquisition._BOOTSTRAP_REQUEST, raw))
        self.assertIsNone(acquisition._decode_wire(acquisition._CURRENT, self.consumed()))
        self.assertIsNone(acquisition._decode_wire(acquisition._CONSUMED, self.consumed() + b"\0"))
        self.assertIsNone(acquisition._encode_wire(acquisition._BOOTSTRAP_GRANT, {
            **self.grant_fields, "deadline_boottime_ns": 2**64,
        }))

    def test_bootstrap_request_requires_canonical_ascii_intent(self):
        fields = json.loads(self.request)
        del fields["request_sha256"]
        for intent in (None, "\u00e9", "{}"):
            with self.subTest(intent=intent):
                invalid = {**fields, "intent_record": intent}
                self.assertIsNone(acquisition._encode_wire(acquisition._BOOTSTRAP_REQUEST, invalid))
        reordered = dict(reversed(tuple(fields.items())))
        self.assertIsNone(acquisition._encode_wire(acquisition._BOOTSTRAP_REQUEST, reordered))
        self.assertIsNone(acquisition._encode_wire(acquisition._BOOTSTRAP_REQUEST, {**fields, "extra": "field"}))
        self.assertEqual(acquisition._encode_wire(acquisition._BOOTSTRAP_REQUEST, fields), self.request)

    def test_control_codec_refuses_a_reply_under_the_wrong_phase(self):
        fields = json.loads(self.current())
        del fields["reply_sha256"]
        self.assertIsNone(acquisition._encode_wire(acquisition._CURRENT, {**fields, "phase": "post_transfer"}))
        self.assertEqual(acquisition._encode_wire(acquisition._CURRENT, fields), self.current())

    def test_pre_challenge_requires_original_approval_and_one_valid_nonce(self):
        for approval, nonce, sent_at in (
            (replace(self.approval), "77" * 32, 100),
            (self.approval, "short-nonce", 100),
            (self.approval, "77" * 32, 89),
        ):
            with self.subTest(approval=approval is self.approval, nonce=nonce, sent_at=sent_at):
                state = self.state()
                self.assertIsNone(state.begin_pre(approval, nonce, sent_at))
                self.assertIs(state.phase, acquisition._ControlPhase.QUARANTINED)
                self.assertTrue(state.stop.is_set())
        state = self.pre_challenge()
        self.assertIsNone(state.begin_pre(self.approval, "88" * 32, 101))
        self.assertIs(state.phase, acquisition._ControlPhase.QUARANTINED)

    def test_post_challenge_requires_fresh_nonce_and_original_transfer_binding(self):
        for receipt, nonce in (
            (self.receipt, "77" * 32),
            (replace(self.receipt, attempt_id="crossed-attempt"), "88" * 32),
            (replace(self.receipt, approval_sha256="95" * 32), "88" * 32),
        ):
            with self.subTest(attempt=receipt.attempt_id, approval=receipt.approval_sha256, nonce=nonce):
                state = self.after_parent_callback()
                self.assertIsNone(state.begin_post(self.approval, receipt, nonce, 130))
                self.assertIs(state.phase, acquisition._ControlPhase.QUARANTINED)
                self.assertTrue(state.stop.is_set())

    def test_stop_must_match_current_lineage_sequence_time_and_fence(self):
        fields = json.loads(self.stop_packet(6, self.fence))
        del fields["stop_sha256"]
        for changes in (
            {"attempt_id": "another-attempt"}, {"state_sequence": 7},
            {"stopped_boottime_ns": 109}, {"stopped_boottime_ns": 127},
            {"retired_send_fence_sha256": "99" * 32},
        ):
            with self.subTest(changes=changes):
                state = self.after_parent_callback()
                state.accept_packet(self.packet(acquisition._STOP, {**fields, **changes}), 126)
                self.assertIs(state.phase, acquisition._ControlPhase.QUARANTINED)
                self.assertTrue(state.stop.is_set())
        state = self.after_parent_callback()
        state.accept_packet(self.stop_packet(6, self.fence), 126)
        self.assertIs(state.phase, acquisition._ControlPhase.STOPPED)

    def test_control_packet_at_lease_expiry_does_not_arm_fence(self):
        state = self.pre_challenge()
        self.assertEqual(repr(state), "_CurrentnessState(<redacted>)")
        state.accept_packet(self.current(), 900)
        self.assertIs(state.phase, acquisition._ControlPhase.QUARANTINED)
        self.assertTrue(state.stop.is_set())
        self.assertFalse(state.publish_armed(900))

    def test_control_ancillary_parser_refuses_incomplete_or_unsupported_records(self):
        header = acquisition._CMSG_HEADER

        def rights(length):
            return header.pack(length, socket.SOL_SOCKET, socket.SCM_RIGHTS)

        for raw, expected in (
            (b"\0" * (header.size - 1), None),
            (rights(header.size + 1), None),
            (rights(header.size + 1) + b"\0", None),
            (header.pack(header.size, socket.SOL_SOCKET, socket.SCM_CREDENTIALS), False),
        ):
            with self.subTest(raw=raw):
                exposed = []
                self.assertIs(acquisition._collect_rights(raw, exposed), expected)
                self.assertEqual(exposed, [])

    def test_control_descriptor_cleanup_requires_definite_close_and_readback(self):
        connection, _ = OrdinaryEntryClientTests.pair(self)
        fd = connection.fileno()
        interruption = KeyboardInterrupt("synthetic close interruption")
        for failure in (OSError(errno.EIO, "synthetic close refusal"), interruption):
            with self.subTest(failure=type(failure).__name__):
                custody = acquisition._ReceiveCustody()
                with (
                    patch.object(acquisition.os, "close", side_effect=failure) as close,
                    patch.object(acquisition, "_verify_closed_fd", wraps=acquisition._verify_closed_fd) as verify,
                ):
                    if failure is interruption:
                        with self.assertRaises(KeyboardInterrupt) as raised:
                            acquisition._close_raw(fd, custody)
                        self.assertIs(raised.exception, interruption)
                    else:
                        acquisition._close_raw(fd, custody)
                close.assert_called_once_with(fd)
                verify.assert_not_called()
                self.assertTrue(custody.quarantined)
                self.assertFalse(acquisition._closed_fd(fd))
        custody = acquisition._ReceiveCustody()
        acquisition._verify_closed_fd(fd, custody)
        self.assertTrue(custody.quarantined)
        custody = acquisition._ReceiveCustody()
        with patch.object(acquisition, "_closed_fd", side_effect=interruption):
            with self.assertRaises(KeyboardInterrupt) as raised:
                acquisition._verify_closed_fd(fd, custody)
            self.assertIs(raised.exception, interruption)
        self.assertTrue(custody.quarantined)

    def test_native_control_requires_both_abi_layouts_before_loading_libc(self):
        for layouts, message in (((False,), "control ABI"), ((True, False), "issuer path ABI")):
            with self.subTest(layouts=layouts):
                with (
                    patch.object(acquisition, "_native_calls", return_value=(Mock(), Mock())),
                    patch.object(acquisition, "_layout_matches", side_effect=layouts),
                    patch.object(acquisition.ctypes, "CDLL") as load,
                ):
                    with self.assertRaisesRegex(OSError, message):
                        acquisition._ControlNative()
                load.assert_not_called()

    def test_native_control_poll_rejects_disagreeing_count_and_readiness_bits(self):
        native = acquisition._ControlNative()
        connection, _ = OrdinaryEntryClientTests.pair(self)
        watched = ((connection.fileno(), select.POLLIN),)
        with patch.object(native, "_poll", return_value=-1) as poll:
            for timeout in (True, -1, acquisition._INT_MAX + 1):
                self.assertIsNone(native.poll_once(watched, timeout))
            self.assertIsNone(native.poll_once((), 0))
            poll.assert_not_called()
            self.assertIsNone(native.poll_once(watched, 0))
            poll.assert_called_once()

        def report_unrequested_event(entries, count, timeout):
            self.assertEqual((count, timeout), (1, 0))
            entries[0].returned = select.POLLPRI
            return 1

        with patch.object(native, "_poll", side_effect=report_unrequested_event) as poll:
            self.assertIsNone(native.poll_once(watched, 0))
            poll.assert_called_once()

    def test_native_control_refuses_invalid_wake_descriptor_and_failed_mount_readback(self):
        native = acquisition._ControlNative()
        with patch.object(native, "_write") as write, patch.object(native, "_read") as read:
            self.assertFalse(native.wake_once(-1))
            self.assertFalse(native.drain_wake(True))
            write.assert_not_called()
            read.assert_not_called()
        with patch.object(native, "_statx", return_value=-1) as statx:
            self.assertIsNone(native.mount_id(acquisition._AT_FDCWD, "/"))
            statx.assert_called_once()

    def test_native_connect_checks_deadline_readiness_sockerr_and_exact_peer_once(self):
        native = acquisition._ControlNative()
        for samples, error, readiness, socket_error, peer, expected in (
            ((10,), 0, 0, 0, acquisition._ISSUER_ENDPOINT, False),
            ((2,), errno.ECONNREFUSED, 0, 0, acquisition._ISSUER_ENDPOINT, False),
            ((2, 10), errno.EINPROGRESS, 0, 0, acquisition._ISSUER_ENDPOINT, False),
            ((2, 3), errno.EINPROGRESS, select.POLLHUP, 0, acquisition._ISSUER_ENDPOINT, False),
            ((2, 3), errno.EINPROGRESS, select.POLLOUT, errno.ECONNREFUSED, acquisition._ISSUER_ENDPOINT, False),
            ((2, 3, 10), errno.EINPROGRESS, select.POLLOUT, 0, acquisition._ISSUER_ENDPOINT, False),
            ((2, 3, 4), errno.EINPROGRESS, select.POLLOUT, 0, "/synthetic-wrong-peer", False),
            ((2, 3, 4), errno.EINPROGRESS, select.POLLOUT, 0, acquisition._ISSUER_ENDPOINT, True),
        ):
            with self.subTest(samples=samples, error=error, readiness=readiness, socket_error=socket_error, peer=peer):
                connection = Mock(spec=socket.socket)
                connection.fileno.return_value = 3
                connection.getsockopt.return_value = socket_error
                connection.getpeername.return_value = peer

                def connect(_fd, _address, _length):
                    ctypes.set_errno(error)
                    return -1

                def poll(entries, count, timeout):
                    self.assertEqual((count, timeout), (1, 1))
                    entries[0].returned = readiness
                    return int(bool(readiness))

                saved_errno = ctypes.get_errno()
                try:
                    with (
                        patch.object(acquisition, "_boottime", side_effect=samples),
                        patch.object(native, "_connect", side_effect=connect) as called,
                        patch.object(native, "_poll", side_effect=poll) as waited,
                    ):
                        self.assertIs(native.connect_issuer(connection, 10), expected)
                finally:
                    ctypes.set_errno(saved_errno)
                self.assertEqual(called.call_count, int(samples[0] < 10))
                valid_wait = bool(len(samples) > 1 and samples[1] < 10)
                self.assertEqual(waited.call_count, int(valid_wait))
                self.assertEqual(connection.getsockopt.call_count, int(valid_wait and readiness == select.POLLOUT))

    def test_native_receive_refuses_uncertain_native_result_without_reuse(self):
        native = acquisition._ControlNative()
        connection, _ = OrdinaryEntryClientTests.pair(self)
        fd = connection.fileno()
        for count, extra in ((-2, 0), (1, 1), (OSError(errno.EIO, "synthetic receive fault"), 0)):
            with self.subTest(count=count, extra=extra):
                custody = acquisition._ReceiveCustody()

                def receive(_fd, record, _flags):
                    if isinstance(count, OSError):
                        raise count
                    header = ctypes.cast(record, ctypes.POINTER(transport._MessageHeader)).contents
                    header.control_length = header.control_length + extra
                    return count

                with patch.object(native, "_recvmsg", side_effect=receive) as called:
                    self.assertIsNone(native.receive_record(fd, custody, frozenset(), grant=False))
                    self.assertIsNone(native.receive_record(fd, custody, frozenset(), grant=False))
                called.assert_called_once()
                self.assertTrue(custody.quarantined)
                self.assertIsNone(custody.record)
                self.assertFalse(acquisition._closed_fd(fd))

    def test_native_receive_rejects_protected_and_duplicate_descriptor_receipts(self):
        native = acquisition._ControlNative()
        connection, peer = OrdinaryEntryClientTests.pair(self)
        fd = connection.fileno()
        duplicate = os.dup(peer.fileno())
        original = acquisition._DescriptorPin.capture(duplicate)
        self.addCleanup(lambda: os.close(duplicate) if original.live() else None)
        for numbers in ((fd,), (duplicate, duplicate)):
            with self.subTest(numbers=numbers):
                custody = acquisition._ReceiveCustody()

                def interpret(_control, exposed):
                    exposed.extend(numbers)
                    return True

                with (
                    patch.object(native, "_recvmsg", return_value=1),
                    patch.object(acquisition, "_collect_rights", side_effect=interpret),
                    patch.object(acquisition, "_close_raw", wraps=acquisition._close_raw) as closed,
                ):
                    self.assertIsNone(native.receive_record(fd, custody, frozenset(), grant=True))
                if numbers[0] == fd:
                    closed.assert_not_called()
                else:
                    closed.assert_called_once_with(duplicate, custody)
                    self.assertTrue(acquisition._closed_fd(duplicate))
                self.assertTrue(custody.quarantined)
                self.assertIsNone(custody.record)
                self.assertFalse(acquisition._closed_fd(fd))

    def test_native_receive_refuses_blocking_received_socket_and_closes_only_transfer(self):
        connection, issuer = OrdinaryEntryClientTests.pair(self)
        donor, _ = OrdinaryEntryClientTests.pair(self)
        donor.setblocking(True)
        native, custody = acquisition._ControlNative(), acquisition._ReceiveCustody()
        issuer.sendmsg([self.grant_wire], [(socket.SOL_SOCKET, socket.SCM_RIGHTS, array("i", [donor.fileno()]))])
        with patch.object(acquisition, "_close_raw", wraps=acquisition._close_raw) as closed:
            self.assertIsNone(native.receive_record(connection.fileno(), custody, frozenset(), grant=True))
        closed.assert_called_once()
        retired = closed.call_args.args[0]
        self.assertNotEqual(retired, donor.fileno())
        self.assertTrue(acquisition._closed_fd(retired))
        self.assertFalse(acquisition._closed_fd(donor.fileno()))
        self.assertFalse(custody.quarantined)
        self.assertIsNone(custody.record)

    def test_native_receive_interrupt_after_record_handoff_retires_once(self):
        connection, issuer = OrdinaryEntryClientTests.pair(self)
        donor, _ = OrdinaryEntryClientTests.pair(self)
        native, custody = acquisition._ControlNative(), acquisition._ReceiveCustody()
        issuer.sendmsg([self.grant_wire], [(socket.SOL_SOCKET, socket.SCM_RIGHTS, array("i", [donor.fileno()]))])
        read_armed = native._read_armed
        interruption = KeyboardInterrupt("synthetic receive handoff interruption")

        def interrupt_after_record(_native, *args):
            record = read_armed(*args)
            self.assertIs(record, custody.record)
            self.assertIsNotNone(record)
            raise interruption

        with (
            patch.object(type(native), "_read_armed", autospec=True, side_effect=interrupt_after_record),
            patch.object(acquisition, "_close_raw", wraps=acquisition._close_raw) as closed,
        ):
            with self.assertRaises(KeyboardInterrupt) as raised:
                native.receive_record(connection.fileno(), custody, frozenset(), grant=True)
            self.assertIs(raised.exception, interruption)
            self.assertTrue(raised.exception.__suppress_context__)
            self.assertIsNone(native.receive_record(connection.fileno(), custody, frozenset(), grant=True))
        closed.assert_called_once()
        self.assertTrue(acquisition._closed_fd(closed.call_args.args[0]))
        self.assertFalse(acquisition._closed_fd(donor.fileno()))
        self.assertTrue(custody.quarantined)
        self.assertIsNone(custody.record)

    def test_control_native_send_and_readiness_on_owned_socketpair(self):
        connection, peer = OrdinaryEntryClientTests.pair(self)
        native = acquisition._ControlNative()
        observed = ((peer.fileno(), select.POLLIN),)
        self.assertEqual(native.poll_once(observed, 0), (0,))
        self.assertTrue(native.send_record(connection.fileno(), self.request))
        self.assertEqual(native.poll_once(observed, 0), (select.POLLIN,))
        self.assertEqual(peer.recv(len(self.request) + 1), self.request)
        self.assertEqual(native.poll_once(observed, 0), (0,))
        self.assertIsNone(native.poll_once(observed + observed, 0))
        self.assertFalse(native.send_record(connection.fileno(), b""))
        self.assertFalse(native.send_record(connection.fileno(), b"x" * 2049))
        peer.close()
        self.assertFalse(native.send_record(connection.fileno(), self.request))

    def test_poll_deadline_is_bounded_and_never_wraps(self):
        self.assertGreater(acquisition._boottime(), 0)
        for observed, deadline, expected in (
            (0, 1, None), (2, 2, None), (4, 3, None), (2, 2**64, None),
            (2, 3, 1), (1, 1_000_001, 1), (1, 1_000_002, 2), (1, 2**64 - 1, 2**31 - 1),
        ):
            with self.subTest(observed=observed, deadline=deadline):
                self.assertEqual(acquisition._remaining_poll_ms(observed, deadline), expected)

    def test_native_grant_holds_received_descriptor_until_sole_adoption(self):
        connection, issuer = OrdinaryEntryClientTests.pair(self)
        data, data_peer = OrdinaryEntryClientTests.pair(self)
        native, custody = acquisition._ControlNative(), acquisition._ReceiveCustody()
        issuer.sendmsg([self.grant_wire], [(socket.SOL_SOCKET, socket.SCM_RIGHTS, array("i", [data.fileno()]))])
        record = native.receive_record(connection.fileno(), custody, frozenset(), grant=True)
        self.assertIs(record, custody.record)
        self.assertEqual(record.payload, self.grant_wire)
        self.assertIsNone(native.receive_record(connection.fileno(), custody, frozenset(), grant=False))
        adopted = record.adopt()
        self.assertIs(type(adopted), socket.socket)
        self.addCleanup(adopted.close)
        self.assertIsNone(custody.record)
        self.assertIsNone(record.adopt())
        self.assertNotEqual(adopted.fileno(), data.fileno())
        self.assertFalse(os.get_blocking(adopted.fileno()))
        self.assertFalse(os.get_inheritable(adopted.fileno()))
        self.assertTrue(os.path.samestat(os.fstat(adopted.fileno()), os.fstat(data.fileno())))
        self.assertTrue(native.send_record(adopted.fileno(), self.request))
        self.assertEqual(data_peer.recv(1024), self.request)
        record.close_unclaimed()
        self.assertGreaterEqual(adopted.fileno(), 0)
        self.assertFalse(custody.quarantined)

    def held_received_record(self, endpoint):
        fd = os.dup(endpoint.fileno())
        identity = os.fstat(fd)

        def retire_fixture_alias():
            if not acquisition._closed_fd(fd) and os.path.samestat(identity, os.fstat(fd)):
                os.close(fd)

        self.addCleanup(retire_fixture_alias)
        custody = acquisition._ReceiveCustody()
        record = acquisition._ReceivedRecord(self.grant_wire, fd, custody)
        custody.record = record
        return record, fd, custody

    def test_received_record_constructor_failure_retires_known_descriptor_once(self):
        original, _ = OrdinaryEntryClientTests.pair(self)
        record, received, custody = self.held_received_record(original)
        self.assertEqual(repr(record), "_ReceivedRecord(<redacted>)")
        with (
            patch.object(acquisition.socket, "socket", side_effect=OSError(errno.ENOTSOCK, "synthetic refusal")) as wrap,
            patch.object(acquisition, "_verify_closed_fd", wraps=acquisition._verify_closed_fd) as verified,
        ):
            self.assertIsNone(record.adopt())
            self.assertIsNone(record.adopt())
            record.close_unclaimed()
        wrap.assert_called_once_with(fileno=received)
        verified.assert_called_once_with(received, custody)
        self.assertTrue(acquisition._closed_fd(received))
        self.assertIsNone(custody.record)
        self.assertFalse(custody.quarantined)
        self.assertFalse(acquisition._closed_fd(original.fileno()))

    def test_received_record_interrupted_constructor_does_not_retry_numeric_close(self):
        original, _ = OrdinaryEntryClientTests.pair(self)
        record, received, custody = self.held_received_record(original)
        interruption = KeyboardInterrupt("synthetic uncertain wrapper ownership")
        with (
            patch.object(acquisition.socket, "socket", side_effect=interruption) as wrap,
            patch.object(acquisition, "_close_raw", wraps=acquisition._close_raw) as closed,
        ):
            with self.assertRaises(KeyboardInterrupt) as raised:
                record.adopt()
            self.assertIs(raised.exception, interruption)
            self.assertTrue(raised.exception.__suppress_context__)
            self.assertIsNone(record.adopt())
            record.close_unclaimed()
        wrap.assert_called_once_with(fileno=received)
        closed.assert_not_called()
        self.assertTrue(custody.quarantined)
        self.assertIsNone(custody.record)
        self.assertFalse(acquisition._closed_fd(received))

    def test_received_record_owned_wrapper_retires_on_peer_refusal_or_interrupt(self):
        interruption = KeyboardInterrupt("synthetic inspection interrupted")
        for failure in (OSError(errno.ENOTCONN, "synthetic disconnect"), interruption):
            with self.subTest(failure=type(failure).__name__):
                original, _ = OrdinaryEntryClientTests.pair(self)
                record, received, custody = self.held_received_record(original)
                with patch.object(acquisition, "_socket_endpoint", side_effect=failure) as inspect:
                    if failure is interruption:
                        with self.assertRaises(KeyboardInterrupt) as raised:
                            record.adopt()
                        self.assertIs(raised.exception, interruption)
                        self.assertTrue(raised.exception.__suppress_context__)
                    else:
                        self.assertIsNone(record.adopt())
                inspect.assert_called_once()
                self.assertTrue(acquisition._closed_fd(received))
                self.assertFalse(acquisition._closed_fd(original.fileno()))
                self.assertIsNone(record.adopt())
                self.assertIsNone(custody.record)
                self.assertIs(custody.quarantined, failure is interruption)

    def test_received_record_interrupted_close_readback_retires_claim_once(self):
        original, _ = OrdinaryEntryClientTests.pair(self)
        record, received, custody = self.held_received_record(original)
        interruption = KeyboardInterrupt("synthetic close readback interrupted")
        with patch.object(acquisition, "_verify_closed_fd", side_effect=interruption) as verified:
            with self.assertRaises(KeyboardInterrupt) as raised:
                record.close_unclaimed()
            self.assertIs(raised.exception, interruption)
            record.close_unclaimed()
        verified.assert_called_once_with(received, custody)
        self.assertTrue(acquisition._closed_fd(received))
        self.assertFalse(acquisition._closed_fd(original.fileno()))
        self.assertTrue(custody.quarantined)
        self.assertIsNone(custody.record)

    def test_received_record_uncorroborated_wrapper_close_quarantines_without_retry(self):
        interruption = KeyboardInterrupt("synthetic wrapper close interrupted")
        for failure in (None, OSError(errno.EIO, "synthetic close failed"), interruption):
            with self.subTest(failure=type(failure).__name__):
                original, _ = OrdinaryEntryClientTests.pair(self)
                record, received, custody = self.held_received_record(original)
                wrapper = Mock(spec=socket.socket)
                wrapper.fileno.return_value = received
                wrapper.close.side_effect = failure
                with (
                    patch.object(acquisition.socket, "socket", return_value=wrapper),
                    patch.object(acquisition, "_socket_endpoint", return_value=False),
                    patch.object(acquisition, "_verify_closed_fd", wraps=acquisition._verify_closed_fd) as verified,
                ):
                    if failure is interruption:
                        with self.assertRaises(KeyboardInterrupt) as raised:
                            record.adopt()
                        self.assertIs(raised.exception, interruption)
                    else:
                        self.assertIsNone(record.adopt())
                    record.close_unclaimed()
                    self.assertIsNone(record.adopt())
                wrapper.close.assert_called_once_with()
                verified.assert_not_called()
                self.assertTrue(custody.quarantined)
                self.assertIsNone(custody.record)
                self.assertFalse(acquisition._closed_fd(received))

    def test_invalid_or_crossed_adopted_descriptor_cannot_prove_retirement(self):
        for expected, reported in ((-1, -1), (71, -1), (71, 72)):
            with self.subTest(expected=expected, reported=reported):
                wrapper = Mock(spec=socket.socket)
                wrapper.fileno.return_value = reported
                custody = acquisition._ReceiveCustody()
                fstat = Mock(side_effect=OSError(errno.EBADF, "fixture descriptor unavailable"))
                with patch.object(acquisition, "os", SimpleNamespace(fstat=fstat)):
                    acquisition._close_adopted(wrapper, expected, custody)
                self.assertTrue(custody.quarantined)
                wrapper.close.assert_not_called()
                fstat.assert_not_called()

        custody = acquisition._ReceiveCustody()
        fstat = Mock(side_effect=OSError(errno.EBADF, "fixture descriptor unavailable"))
        with patch.object(acquisition, "os", SimpleNamespace(fstat=fstat)):
            acquisition._verify_closed_fd(-1, custody)
        self.assertTrue(custody.quarantined)
        fstat.assert_not_called()

    def test_received_descriptor_cannot_alias_protected_or_blocking_endpoint(self):
        original, peer = OrdinaryEntryClientTests.pair(self)
        record, received, _ = self.held_received_record(original)
        self.assertTrue(acquisition._valid_received_fd(received, frozenset({peer.fileno()})))
        self.assertFalse(acquisition._valid_received_fd(received, frozenset({original.fileno()})))
        try:
            original.setblocking(True)
            self.assertFalse(acquisition._valid_received_fd(received, frozenset()))
        finally:
            original.setblocking(False)
            record.close_unclaimed()

    def test_native_receive_refuses_rights_on_control_and_truncation_without_leaks(self):
        for grant, payload, count in (
            (False, self.current(), 1), (True, self.grant_wire, 2),
            (False, b"x" * 2050, 1), (True, b"x" * 4098, 1), (True, self.grant_wire, 5),
        ):
            with self.subTest(grant=grant, length=len(payload), count=count):
                connection, issuer = OrdinaryEntryClientTests.pair(self)
                data, _ = OrdinaryEntryClientTests.pair(self)
                native, custody = acquisition._ControlNative(), acquisition._ReceiveCustody()
                rights = array("i", [data.fileno()] * count)
                issuer.sendmsg([payload], [(socket.SOL_SOCKET, socket.SCM_RIGHTS, rights)])
                with patch.object(acquisition, "_close_raw", wraps=acquisition._close_raw) as closed:
                    self.assertIsNone(native.receive_record(connection.fileno(), custody, frozenset(), grant=grant))
                retired = [call.args[0] for call in closed.call_args_list]
                self.assertEqual(len(retired), min(count, 4))
                self.assertEqual(len(retired), len(set(retired)))
                self.assertNotIn(data.fileno(), retired)
                for fd in retired:
                    with self.assertRaises(OSError) as absent:
                        os.fstat(fd)
                    self.assertEqual(absent.exception.errno, errno.EBADF)
                self.assertIsNone(custody.record)
                self.assertFalse(custody.quarantined)

    def test_unclaimed_grant_and_wrong_socket_type_each_retire_once(self):
        for adopt in (False, True):
            with self.subTest(adopt=adopt):
                connection, issuer = OrdinaryEntryClientTests.pair(self)
                wrong, wrong_peer = socket.socketpair(socket.AF_UNIX, socket.SOCK_DGRAM)
                self.addCleanup(wrong.close)
                self.addCleanup(wrong_peer.close)
                wrong.setblocking(False)
                native, custody = acquisition._ControlNative(), acquisition._ReceiveCustody()
                issuer.sendmsg([self.grant_wire], [(socket.SOL_SOCKET, socket.SCM_RIGHTS, array("i", [wrong.fileno()]))])
                record = native.receive_record(connection.fileno(), custody, frozenset(), grant=True)
                self.assertIs(record, custody.record)
                with patch.object(acquisition, "_verify_closed_fd", wraps=acquisition._verify_closed_fd) as verified:
                    if adopt:
                        self.assertIsNone(record.adopt())
                    record.close_unclaimed()
                    record.close_unclaimed()
                verified.assert_called_once()
                self.assertIsNone(custody.record)
                self.assertFalse(custody.quarantined)
                self.assertGreaterEqual(wrong.fileno(), 0)

    def test_native_receive_accepts_maximum_and_fails_closed_on_unknown_custody(self):
        connection, issuer = OrdinaryEntryClientTests.pair(self)
        native, custody = acquisition._ControlNative(), acquisition._ReceiveCustody()
        self.assertIsNone(native.receive_record(connection.fileno(), custody, frozenset(), grant=False))
        self.assertFalse(custody.quarantined)
        for length in (2047, 2048, 2049):
            with self.subTest(length=length):
                payload = b"x" * length
                issuer.send(payload)
                record = native.receive_record(connection.fileno(), custody, frozenset(), grant=False)
                if length > 2048:
                    self.assertIsNone(record)
                else:
                    self.assertEqual(record.payload, payload)
                self.assertFalse(custody.quarantined)
        interruption = KeyboardInterrupt("private interrupted receive")
        with patch.object(native, "_recvmsg", side_effect=interruption) as receive:
            with self.assertRaises(KeyboardInterrupt) as raised:
                native.receive_record(connection.fileno(), custody, frozenset(), grant=False)
            self.assertIs(raised.exception, interruption)
            self.assertTrue(custody.quarantined)
            self.assertIsNone(native.receive_record(connection.fileno(), custody, frozenset(), grant=False))
            receive.assert_called_once()

    def test_known_number_alias_is_never_closed(self):
        connection, _ = OrdinaryEntryClientTests.pair(self)
        custody = acquisition._ReceiveCustody()
        fd = connection.fileno()
        acquisition._retire_exposed([fd], frozenset({fd}), custody)
        self.assertTrue(custody.quarantined)
        self.assertGreater(os.fstat(fd).st_ino, 0)

    def test_wake_is_one_counter_event_and_never_control_confirmation(self):
        native = acquisition._ControlNative()
        fd = native.open_wake()
        self.assertIs(type(fd), int)
        self.addCleanup(os.close, fd)
        self.assertFalse(os.get_inheritable(fd))
        self.assertFalse(os.get_blocking(fd))
        self.assertFalse(native.drain_wake(fd))
        self.assertTrue(native.wake_once(fd))
        self.assertEqual(native.poll_once(((fd, select.POLLIN),), 0), (select.POLLIN,))
        self.assertTrue(native.drain_wake(fd))
        self.assertFalse(native.drain_wake(fd))
        self.assertTrue(native.wake_once(fd))
        self.assertTrue(native.wake_once(fd))
        self.assertFalse(native.drain_wake(fd))

    def test_bootstrap_wake_distinguishes_missing_blocking_and_aliased_descriptors(self):
        custody = acquisition._ReceiveCustody()
        unavailable = SimpleNamespace(open_wake=Mock(return_value=None))
        self.assertIsNone(acquisition._bootstrap_wake(unavailable, frozenset(), custody))
        unavailable.open_wake.assert_called_once_with()
        self.assertFalse(custody.quarantined)
        for aliased in (False, True):
            with self.subTest(aliased=aliased):
                read_fd, write_fd = os.pipe()
                self.addCleanup(os.close, write_fd)
                pin = acquisition._DescriptorPin.capture(read_fd)
                self.addCleanup(lambda owned=pin: os.close(owned.number) if owned.live() else None)
                custody = acquisition._ReceiveCustody()
                supplied = SimpleNamespace(open_wake=Mock(return_value=read_fd))
                protected = frozenset({read_fd}) if aliased else frozenset()
                self.assertIsNone(acquisition._bootstrap_wake(supplied, protected, custody))
                supplied.open_wake.assert_called_once_with()
                self.assertIs(custody.quarantined, aliased)
                self.assertIs(pin.live(), aliased)
                if aliased:
                    self.assertIsNone(acquisition._bootstrap_wake(supplied, protected, custody))
                    supplied.open_wake.assert_called_once_with()

    def test_bootstrap_wake_interruption_retires_known_descriptor_once(self):
        native = acquisition._ControlNative()
        fd = native.open_wake()
        pin = acquisition._DescriptorPin.capture(fd)
        self.addCleanup(lambda: os.close(fd) if pin.live() else None)
        supplied = SimpleNamespace(open_wake=Mock(return_value=fd))
        custody = acquisition._ReceiveCustody()
        interrupt = KeyboardInterrupt()
        with patch.object(acquisition.os, "get_blocking", side_effect=interrupt):
            with self.assertRaises(KeyboardInterrupt) as caught:
                acquisition._bootstrap_wake(supplied, frozenset(), custody)
        self.assertIs(caught.exception, interrupt)
        self.assertTrue(caught.exception.__suppress_context__)
        self.assertTrue(custody.quarantined)
        self.assertTrue(acquisition._closed_fd(fd))
        self.assertIsNone(acquisition._bootstrap_wake(supplied, frozenset(), custody))
        supplied.open_wake.assert_called_once_with()

    def test_bootstrap_wake_unavailable_inspection_retires_known_descriptor(self):
        native = acquisition._ControlNative()
        fd = native.open_wake()
        pin = acquisition._DescriptorPin.capture(fd)
        self.addCleanup(lambda: os.close(fd) if pin.live() else None)
        custody = acquisition._ReceiveCustody()
        supplied = SimpleNamespace(open_wake=Mock(return_value=fd))
        with patch.object(acquisition.os, "get_blocking", side_effect=OSError):
            self.assertIsNone(acquisition._bootstrap_wake(supplied, frozenset(), custody))
        self.assertTrue(acquisition._closed_fd(fd))
        self.assertFalse(custody.quarantined)
        supplied.open_wake.assert_called_once_with()

    def _filesystem_pin(self, native, path):
        fd = os.open(path, os.O_PATH | os.O_CLOEXEC)
        try:
            info = os.fstat(fd)
            mount_id = native.mount_id(fd)
            self.assertIs(type(mount_id), int)
            return acquisition._FilesystemPin(info.st_dev, info.st_ino, mount_id, info.st_mode, info.st_uid, info.st_gid)
        finally:
            os.close(fd)

    def _self_issuer_policy(self, native):
        proc = self._filesystem_pin(native, "/proc")
        executable = self._filesystem_pin(native, "/proc/self/exe")
        namespaces = []
        for name in ("pid", "user"):
            info = os.stat(f"/proc/self/ns/{name}")
            namespaces.append((info.st_dev, info.st_ino))
        inert_paths = acquisition._IssuerPathPolicy((proc, proc, proc), proc, frozenset())
        return acquisition._IssuerExpectation(
            inert_paths, proc, executable, *namespaces, os.getuid(), os.getgid(), "11" * 32, "22" * 32, None,
        )

    def test_issuer_peer_binds_exact_pidfd_process_and_executable(self):
        connection, _ = OrdinaryEntryClientTests.pair(self)
        native = acquisition._ControlNative()
        expectation = self._self_issuer_policy(native)
        for crossed in (False, True):
            with self.subTest(crossed=crossed):
                received = os.pidfd_open(os.getpid())
                good = acquisition._NativePeerPidfdReceipt(acquisition._PidfdState.INSTALLED, received, 4)
                owner = Mock(return_value=good)
                policy = replace(expectation, executable=expectation.proc) if crossed else expectation
                custody = acquisition._ReceiveCustody()
                result = acquisition._authenticate_issuer_peer(native, connection, owner, policy, frozenset(), custody)
                owner.assert_called_once_with(connection.fileno())
                if crossed:
                    self.assertIsNone(result)
                else:
                    self.assertEqual(result.credentials, (os.getpid(), os.getuid(), os.getgid()))
                    self.assertEqual(result.process_pin.number, received)
                    self.assertEqual(result.issuer_identity_sha256, expectation.issuer_identity_sha256)
                    self.assertTrue(result.process_pin.live())
                    acquisition._close_raw(received, custody)
                self.assertTrue(acquisition._closed_fd(received))
                self.assertFalse(custody.quarantined)
        owner = Mock()
        self.assertIsNone(acquisition._authenticate_issuer_peer(
            native, connection, owner, replace(expectation, uid=expectation.uid + 1), frozenset(),
            acquisition._ReceiveCustody(),
        ))
        owner.assert_not_called()

    def test_peer_receipt_clean_failure_and_unknown_alias_have_distinct_custody(self):
        connection, _ = OrdinaryEntryClientTests.pair(self)
        fd = connection.fileno()
        for state, value, length, uncertain in (
            (acquisition._PidfdState.FAILED, -1, 0, False),
            (acquisition._PidfdState.PENDING, -1, 0, True),
            (acquisition._PidfdState.INSTALLED, fd, 4, True),
        ):
            with self.subTest(state=state):
                custody = acquisition._ReceiveCustody()
                own = Mock(return_value=acquisition._NativePeerPidfdReceipt(state, value, length))
                self.assertIsNone(acquisition._acquire_peer_pidfd(fd, own, frozenset({fd}), custody))
                self.assertIs(custody.quarantined, uncertain)
                self.assertGreater(os.fstat(fd).st_ino, 0)
        received = os.pidfd_open(os.getpid())
        custody = acquisition._ReceiveCustody()
        own = Mock(return_value=acquisition._NativePeerPidfdReceipt(acquisition._PidfdState.INSTALLED, received, 8))
        self.assertIsNone(acquisition._acquire_peer_pidfd(fd, own, frozenset({fd}), custody))
        self.assertTrue(acquisition._closed_fd(received))
        self.assertFalse(custody.quarantined)

    def owned_peer_pidfd(self):
        fd = os.pidfd_open(os.getpid())
        pin = acquisition._DescriptorPin.capture(fd)
        self.addCleanup(lambda: os.close(fd) if pin.live() else None)
        return fd

    def test_peer_credentials_require_exact_kernel_tuple_and_optional_label(self):
        expected = replace(self._self_issuer_policy(acquisition._ControlNative()), peer_security=b"synthetic-issuer")
        credentials = (os.getpid(), expected.uid, expected.gid)
        packed = acquisition._PEER_CREDENTIALS.pack(*credentials)
        for raw in (
            packed[:-1],
            acquisition._PEER_CREDENTIALS.pack(0, expected.uid, expected.gid),
            acquisition._PEER_CREDENTIALS.pack(os.getpid(), expected.uid, expected.gid ^ 1),
        ):
            with self.subTest(raw=raw):
                connection = Mock(spec=socket.socket)
                connection.getsockopt.return_value = raw
                self.assertIsNone(acquisition._peer_credentials(connection, expected))
                connection.getsockopt.assert_called_once_with(socket.SOL_SOCKET, socket.SO_PEERCRED, len(packed))
        connection = Mock(spec=socket.socket)
        connection.getsockopt.side_effect = (packed, b"crossed-domain", packed, expected.peer_security)
        self.assertIsNone(acquisition._peer_credentials(connection, expected))
        self.assertEqual(acquisition._peer_credentials(connection, expected), credentials)
        self.assertEqual([entry.args for entry in connection.getsockopt.call_args_list], [
            (socket.SOL_SOCKET, socket.SO_PEERCRED, len(packed)), (socket.SOL_SOCKET, acquisition._SO_PEERSEC, 4096),
            (socket.SOL_SOCKET, socket.SO_PEERCRED, len(packed)), (socket.SOL_SOCKET, acquisition._SO_PEERSEC, 4096),
        ])

    def test_pidfd_receipt_refuses_unknown_completion_without_closing_numeric_slots(self):
        connection, _ = OrdinaryEntryClientTests.pair(self)
        fd = connection.fileno()
        for result in (
            None,
            acquisition._NativePeerPidfdReceipt(acquisition._PidfdState.INSTALLED, fd, True),
            RuntimeError("synthetic native receipt failure"),
        ):
            with self.subTest(result_type=type(result).__name__):
                owner = Mock(side_effect=result) if isinstance(result, Exception) else Mock(return_value=result)
                custody = acquisition._ReceiveCustody()
                with patch.object(acquisition, "_close_raw", wraps=acquisition._close_raw) as closed:
                    self.assertIsNone(acquisition._acquire_peer_pidfd(fd, owner, frozenset(), custody))
                    self.assertIsNone(acquisition._acquire_peer_pidfd(fd, owner, frozenset(), custody))
                owner.assert_called_once_with(fd)
                closed.assert_not_called()
                self.assertTrue(custody.quarantined)
                self.assertFalse(acquisition._closed_fd(fd))

    def test_definitive_pidfd_install_preserves_one_cleanup_if_pinning_fails(self):
        connection, _ = OrdinaryEntryClientTests.pair(self)
        interruption = KeyboardInterrupt("synthetic interruption after definite install")
        for failure in (acquisition.OrdinaryInstalledClientRefused(), interruption):
            with self.subTest(failure=type(failure).__name__):
                fd = self.owned_peer_pidfd()
                own = Mock(return_value=acquisition._NativePeerPidfdReceipt(acquisition._PidfdState.INSTALLED, fd, 4))
                custody = acquisition._ReceiveCustody()
                with (
                    patch.object(acquisition._DescriptorPin, "capture", side_effect=failure) as capture,
                    patch.object(acquisition, "_verify_closed_fd", wraps=acquisition._verify_closed_fd) as closed,
                ):
                    if failure is interruption:
                        with self.assertRaises(KeyboardInterrupt) as raised:
                            acquisition._acquire_peer_pidfd(connection.fileno(), own, frozenset(), custody)
                        self.assertIs(raised.exception, interruption)
                        self.assertTrue(raised.exception.__suppress_context__)
                    else:
                        self.assertIsNone(acquisition._acquire_peer_pidfd(connection.fileno(), own, frozenset(), custody))
                own.assert_called_once_with(connection.fileno())
                capture.assert_called_once_with(fd)
                closed.assert_called_once_with(fd, custody)
                self.assertTrue(acquisition._closed_fd(fd))
                self.assertIs(custody.quarantined, failure is interruption)

    def test_peer_refuses_unpinned_closed_endpoint_before_acquiring_pidfd(self):
        wrong_transport, _ = OrdinaryEntryTransportTests.pair(self, kind=socket.SOCK_DGRAM)
        closed, _ = OrdinaryEntryClientTests.pair(self)
        clean, _ = OrdinaryEntryClientTests.pair(self)
        closed.close()
        native = acquisition._ControlNative()
        expected = self._self_issuer_policy(native)
        for connection, policy in (
            (wrong_transport, expected), (closed, expected),
            (clean, replace(expected, issuer_identity_sha256="")), (clean, replace(expected, policy_sha256="")),
        ):
            with self.subTest(connection=connection.fileno(), valid_policy=policy is expected):
                own = Mock()
                self.assertIsNone(acquisition._authenticate_issuer_peer(
                    native, connection, own, policy, frozenset(), acquisition._ReceiveCustody(),
                ))
                own.assert_not_called()
        own = Mock(return_value=acquisition._NativePeerPidfdReceipt(acquisition._PidfdState.FAILED, -1, 0))
        custody = acquisition._ReceiveCustody()
        with patch.object(acquisition, "_verify_bound_peer", wraps=acquisition._verify_bound_peer) as verify:
            self.assertIsNone(acquisition._authenticate_issuer_peer(
                native, clean, own, expected, frozenset(), custody,
            ))
        own.assert_called_once_with(clean.fileno())
        verify.assert_not_called()
        self.assertFalse(custody.quarantined)

    def test_proc_pid_fields_reject_missing_ambiguous_or_mismatched_namespace(self):
        for raw in (
            b"Pid:\t42\n", b"Pid:\t42\nNSpid:\t42\nNSpid:\t42\n",
            b"Pid:\t42\nNSpid:\t41\n", b"Pid:\t42\nNSpid:\t42\t42\n",
        ):
            with self.subTest(raw=raw):
                self.assertFalse(acquisition._pid_lines(raw, 42))
        self.assertTrue(acquisition._pid_lines(b"Pid:\t42\nNSpid:\t42\n", 42))

    def test_peer_proc_readback_refuses_each_missing_owned_path(self):
        connection, _ = OrdinaryEntryClientTests.pair(self)
        native = acquisition._ControlNative()
        expected = self._self_issuer_policy(native)
        opened = acquisition._open_owned_path
        for missing in range(8):
            with self.subTest(missing=missing):
                fd = self.owned_peer_pidfd()
                own = Mock(return_value=acquisition._NativePeerPidfdReceipt(acquisition._PidfdState.INSTALLED, fd, 4))
                attempts = []
                acquired = []

                def open_except_missing(name, flags, parent, held, custody):
                    attempts.append(name)
                    if len(attempts) == missing + 1:
                        return False
                    if not opened(name, flags, parent, held, custody):
                        return False
                    acquired.append(held[-1])
                    return True

                custody = acquisition._ReceiveCustody()
                with patch.object(acquisition, "_open_owned_path", side_effect=open_except_missing):
                    self.assertIsNone(acquisition._authenticate_issuer_peer(
                        native, connection, own, expected, frozenset(), custody,
                    ))
                pid = str(os.getpid())
                expected_path = ("/proc", pid, "status", "fdinfo", str(fd), pid, "status", "exe")
                self.assertEqual(tuple(attempts), expected_path[:missing + 1])
                self.assertTrue(all(acquisition._closed_fd(item) for item in [*acquired, fd]))
                self.assertFalse(custody.quarantined)

    def test_peer_proc_readback_refuses_changed_mount_or_namespace(self):
        connection, _ = OrdinaryEntryClientTests.pair(self)
        native = acquisition._ControlNative()
        expected = self._self_issuer_policy(native)
        pid_dev, pid_inode = expected.pid_namespace
        user_dev, user_inode = expected.user_namespace
        for policy in (
            replace(expected, proc=replace(expected.proc, mode=expected.proc.mode | 0o020)),
            replace(expected, proc=replace(expected.proc, mount_id=expected.proc.mount_id + 1)),
            replace(expected, pid_namespace=(pid_dev, pid_inode + 1)),
            replace(expected, user_namespace=(user_dev, user_inode + 1)),
        ):
            with self.subTest(policy=policy):
                fd = self.owned_peer_pidfd()
                own = Mock(return_value=acquisition._NativePeerPidfdReceipt(acquisition._PidfdState.INSTALLED, fd, 4))
                custody = acquisition._ReceiveCustody()
                self.assertIsNone(acquisition._authenticate_issuer_peer(
                    native, connection, own, policy, frozenset(), custody,
                ))
                self.assertTrue(acquisition._closed_fd(fd))
                self.assertFalse(custody.quarantined)

    def test_peer_proc_readback_failure_retires_temporary_and_pidfd_handles(self):
        connection, _ = OrdinaryEntryClientTests.pair(self)
        native = acquisition._ControlNative()
        expected = self._self_issuer_policy(native)
        interruption = KeyboardInterrupt("synthetic interrupted process readback")
        for failure in (OSError(errno.EIO, "synthetic proc readback failed"), interruption):
            with self.subTest(failure=type(failure).__name__):
                fd = self.owned_peer_pidfd()
                own = Mock(return_value=acquisition._NativePeerPidfdReceipt(acquisition._PidfdState.INSTALLED, fd, 4))
                custody = acquisition._ReceiveCustody()
                exposed = []

                def fail_after_owned_open(_native, _expected, _pid, _pidfd, owned, receipt_custody):
                    self.assertTrue(acquisition._open_owned_path(
                        "/proc", acquisition._DIRECTORY_FLAGS, None, owned, receipt_custody,
                    ))
                    exposed.append(owned[-1])
                    raise failure

                def authenticate():
                    return acquisition._authenticate_issuer_peer(
                        native, connection, own, expected, frozenset(), custody,
                    )

                with patch.object(acquisition, "_issuer_process_matches", side_effect=fail_after_owned_open):
                    if failure is interruption:
                        with self.assertRaises(KeyboardInterrupt) as raised:
                            authenticate()
                        self.assertIs(raised.exception, interruption)
                        self.assertTrue(raised.exception.__suppress_context__)
                    else:
                        self.assertIsNone(authenticate())
                self.assertEqual(len(exposed), 1)
                self.assertTrue(acquisition._closed_fd(exposed[0]))
                self.assertTrue(acquisition._closed_fd(fd))
                self.assertFalse(acquisition._closed_fd(connection.fileno()))

    def test_kernel_mount_pin_and_single_connect_use_exact_socket_name(self):
        native = acquisition._ControlNative()
        root = self._filesystem_pin(native, "/")
        self.assertEqual(root.mount_id, native.mount_id(acquisition._AT_FDCWD, "/"))
        self.assertTrue(acquisition._protected_path(root, stat.S_IFDIR, frozenset()))
        self.assertFalse(acquisition._protected_path(root, stat.S_IFDIR, frozenset({(root.device, root.inode)})))
        self.assertFalse(acquisition._protected_path(replace(root, mode=root.mode | 0o020), stat.S_IFDIR, frozenset()))
        with TemporaryDirectory(prefix=".issuer-") as fixture, socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as listener:
            path = os.path.join(fixture, "issuer.sock")
            listener.bind(path)
            listener.listen(1)
            with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET | socket.SOCK_NONBLOCK) as connection:
                with patch.object(acquisition, "_ISSUER_ENDPOINT", path):
                    self.assertTrue(native.connect_issuer(connection, acquisition._boottime() + 1_000_000_000))
                peer, _ = listener.accept()
                peer.close()
                self.assertEqual(connection.getpeername(), path)

    def test_protected_connect_checks_mount_identity_before_connecting(self):
        native = acquisition._ControlNative()
        with TemporaryDirectory(prefix=".issuer-path-") as fixture, socket.socket(
            socket.AF_UNIX, socket.SOCK_SEQPACKET | socket.SOCK_NONBLOCK,
        ) as listener:
            runtime = os.path.join(fixture, "run")
            issuer_directory = os.path.join(runtime, "oc-sandbox")
            os.makedirs(issuer_directory, mode=0o700)
            path = os.path.join(issuer_directory, "issuer.sock")
            listener.bind(path)
            os.chmod(path, 0o600)
            listener.listen(1)
            directories = tuple(self._filesystem_pin(native, item) for item in (fixture, runtime, issuer_directory))
            endpoint = self._filesystem_pin(native, path)
            policy = acquisition._IssuerPathPolicy(directories, endpoint, frozenset())
            fixture_identities = {(pin.device, pin.inode) for pin in (*directories, endpoint)}
            protected_path = acquisition._protected_path

            def allow_fixture_owner(pin, kind, excluded):
                # Simulate root ownership only for this test's private paths.
                if (pin.device, pin.inode) in fixture_identities:
                    pin = replace(pin, uid=0)
                return protected_path(pin, kind, excluded)

            connect_issuer = acquisition._ControlNative.connect_issuer
            with patch.object(acquisition, "_ISSUER_DIRECTORIES", (fixture, "run", "oc-sandbox")), patch.object(
                acquisition, "_ISSUER_ENDPOINT", path,
            ), patch.object(acquisition, "_protected_path", side_effect=allow_fixture_owner), patch.object(
                acquisition._ControlNative, "connect_issuer", autospec=True, side_effect=connect_issuer,
            ) as connect:
                altered_root = replace(directories[0], mount_id=directories[0].mount_id + 1)
                for altered_policy in (
                    replace(policy, endpoint=replace(endpoint, mount_id=endpoint.mount_id + 1)),
                    replace(policy, directories=(altered_root, *directories[1:])),
                ):
                    custody = acquisition._ReceiveCustody()
                    self.assertIsNone(acquisition._connect_protected_issuer(
                        native, altered_policy, custody, acquisition._boottime() + 1_000_000_000,
                    ))
                    self.assertFalse(custody.quarantined)
                connect.assert_not_called()
                with self.assertRaises(BlockingIOError):
                    listener.accept()

                custody = acquisition._ReceiveCustody()
                connection = acquisition._connect_protected_issuer(
                    native, policy, custody, acquisition._boottime() + 1_000_000_000,
                )
                self.assertIsNotNone(connection)
                with connection:
                    self.assertFalse(connection.getblocking())
                    self.assertFalse(connection.get_inheritable())
                    self.assertEqual(connection.getpeername(), path)
                server, _ = listener.accept()
                server.close()
                connect.assert_called_once()
                self.assertFalse(custody.quarantined)

                def connect_before_fixture_mode_changes(platform, owned_connection, deadline):
                    connected = connect_issuer(platform, owned_connection, deadline)
                    os.chmod(path, 0o640)
                    return connected

                connect.side_effect = connect_before_fixture_mode_changes
                custody = acquisition._ReceiveCustody()
                self.assertIsNone(acquisition._connect_protected_issuer(
                    native, policy, custody, acquisition._boottime() + 1_000_000_000,
                ))
                server, _ = listener.accept()
                with server:
                    server.settimeout(2)
                    self.assertEqual(server.recv(1), b"")
                self.assertEqual(connect.call_count, 2)
                self.assertFalse(custody.quarantined)

    def test_issuer_path_open_requires_custody_and_settles_definite_failure(self):
        custody = acquisition._ReceiveCustody()
        self.assertTrue(custody.arm())
        owned = []
        opening = Mock(side_effect=PermissionError)
        with patch.object(acquisition, "os", SimpleNamespace(open=opening)):
            self.assertFalse(acquisition._open_owned_path("run", acquisition._DIRECTORY_FLAGS, 41, owned, custody))
            opening.assert_not_called()
            custody.settled()
            self.assertFalse(acquisition._open_owned_path("run", acquisition._DIRECTORY_FLAGS, 41, owned, custody))
            opening.assert_called_once_with("run", acquisition._DIRECTORY_FLAGS, dir_fd=41)
        self.assertEqual(owned, [])
        self.assertFalse(custody.quarantined)

    def test_issuer_ancestry_refuses_unprotected_pins_and_missing_directories(self):
        directories = tuple(acquisition._FilesystemPin(7, inode, 9, stat.S_IFDIR | 0o700, 0, 0)
                            for inode in (1, 2, 3))
        endpoint = acquisition._FilesystemPin(7, 4, 9, stat.S_IFSOCK | 0o600, 0, 0)
        policy = acquisition._IssuerPathPolicy(directories, endpoint, frozenset())
        native = Mock(spec=acquisition._ControlNative)
        owned = []
        custody = acquisition._ReceiveCustody()
        opening = Mock(side_effect=FileNotFoundError)
        with patch.object(acquisition, "os", SimpleNamespace(open=opening)):
            for unprotected in (
                replace(policy, directories=(replace(directories[0], uid=99), *directories[1:])),
                replace(policy, directories=(replace(directories[0], mode=stat.S_IFDIR | 0o720), *directories[1:])),
                replace(policy, excluded_identities=frozenset({(directories[0].device, directories[0].inode)})),
            ):
                self.assertFalse(acquisition._hold_issuer_path(native, unprotected, owned, custody))
            opening.assert_not_called()
            self.assertFalse(acquisition._hold_issuer_path(native, policy, owned, custody))
        opening.assert_called_once_with(acquisition._ISSUER_DIRECTORIES[0], acquisition._DIRECTORY_FLAGS, dir_fd=None)
        native.mount_id.assert_not_called()
        self.assertEqual(owned, [])
        self.assertFalse(custody.quarantined)

    def test_issuer_path_requires_single_link_for_both_socket_observations(self):
        pins = tuple(acquisition._FilesystemPin(7, inode, 9, stat.S_IFDIR | 0o700, 0, 0)
                     for inode in (1, 2, 3))
        endpoint = acquisition._FilesystemPin(7, 4, 9, stat.S_IFSOCK | 0o600, 0, 0)
        policy = acquisition._IssuerPathPolicy(pins, endpoint, frozenset())
        names = (*acquisition._ISSUER_DIRECTORIES, acquisition._ISSUER_NAME)
        owned = [41, 42, 43, 44]
        for anchored_links, named_links in ((2, 1), (1, 2)):
            with self.subTest(anchored=anchored_links, named=named_links):
                native = Mock(spec=acquisition._ControlNative)
                native.mount_id.return_value = 9
                def observe(pin, links=1):
                    return SimpleNamespace(st_dev=pin.device, st_ino=pin.inode, st_mode=pin.mode,
                                           st_uid=pin.uid, st_gid=pin.gid, st_nlink=links)
                stat_by_name = {name: observe(pin) for name, pin in zip(names[:-1], pins, strict=True)}
                stat_by_name[names[-1]] = observe(endpoint, named_links)
                fstat_by_fd = {fd: observe(pin) for fd, pin in zip(owned[:-1], pins, strict=True)}
                fstat_by_fd[owned[-1]] = observe(endpoint, anchored_links)
                os_calls = SimpleNamespace(
                    fstat=lambda fd: fstat_by_fd[fd],
                    stat=lambda name, *, dir_fd, follow_symlinks: stat_by_name[name],
                )
                with patch.object(acquisition, "os", os_calls):
                    self.assertFalse(acquisition._issuer_path_current(native, policy, owned))

    def test_socket_creation_never_runs_without_known_custody(self):
        socket_creation = Mock(side_effect=OSError)
        custody = acquisition._ReceiveCustody()
        with patch.object(acquisition.socket, "socket", socket_creation):
            self.assertTrue(custody.arm())
            self.assertIsNone(acquisition._open_issuer_socket(custody))
            socket_creation.assert_not_called()
            custody.settled()
            self.assertIsNone(acquisition._open_issuer_socket(custody))
        socket_creation.assert_called_once_with(socket.AF_UNIX,
                                               socket.SOCK_SEQPACKET | socket.SOCK_NONBLOCK | socket.SOCK_CLOEXEC)
        self.assertFalse(custody.quarantined)

    def test_issuer_connect_faults_retire_owned_handles_once(self):
        handles = [41, 42, 43, 44]
        for fault in ("unavailable", "io_error", "interrupt_before_socket", "interrupt_after_socket"):
            with self.subTest(fault=fault):
                custody = acquisition._ReceiveCustody()
                native = Mock(spec=acquisition._ControlNative)
                connection = Mock(spec=socket.socket)
                connection.fileno.return_value = 71
                primary = KeyboardInterrupt()
                def hold_paths(_native, _policy, owned, _custody):
                    owned.extend(handles)
                    if fault == "interrupt_before_socket":
                        raise primary
                    return True

                supplied = None if fault == "unavailable" else connection
                native.connect_issuer.side_effect = {
                    "io_error": OSError(), "interrupt_after_socket": primary,
                }.get(fault)
                with patch.object(acquisition, "_hold_issuer_path", side_effect=hold_paths), patch.object(
                    acquisition, "_open_issuer_socket", return_value=supplied,
                ) as opening, patch.object(acquisition, "_close_raw") as close, patch.object(
                    acquisition, "_close_adopted",
                ) as retire:
                    if fault.startswith("interrupt"):
                        with self.assertRaises(KeyboardInterrupt) as stopped:
                            acquisition._connect_protected_issuer(native, object(), custody, 1000)
                        self.assertIs(stopped.exception, primary)
                        self.assertTrue(stopped.exception.__suppress_context__)
                        self.assertTrue(custody.quarantined)
                    else:
                        self.assertIsNone(acquisition._connect_protected_issuer(native, object(), custody, 1000))
                        self.assertFalse(custody.quarantined)
                self.assertEqual([arguments.args for arguments in close.call_args_list],
                                 [(fd, custody) for fd in reversed(handles)])
                if fault in ("io_error", "interrupt_after_socket"):
                    native.connect_issuer.assert_called_once_with(connection, 1000)
                    retire.assert_called_once_with(connection, 71, custody)
                else:
                    native.connect_issuer.assert_not_called()
                    retire.assert_not_called()
                self.assertEqual(opening.call_count, int(fault != "interrupt_before_socket"))

    def test_issuer_connect_cleanup_keeps_the_original_wrapper_number(self):
        for failure in (None, KeyboardInterrupt("fixture connect interruption")):
            with self.subTest(interrupted=failure is not None):
                connection = Mock(spec=socket.socket)
                connection.fileno.return_value = 71
                custody = acquisition._ReceiveCustody()
                native = Mock(spec=acquisition._ControlNative)
                def lose_wrapper_identity(*_args):
                    connection.fileno.return_value = 72
                    if failure is not None:
                        raise failure
                    return False

                native.connect_issuer.side_effect = lose_wrapper_identity
                with patch.object(acquisition, "_hold_issuer_path", return_value=True), patch.object(
                    acquisition, "_open_issuer_socket", return_value=connection,
                ):
                    if failure is None:
                        self.assertIsNone(acquisition._connect_protected_issuer(native, object(), custody, 1000))
                    else:
                        with self.assertRaises(KeyboardInterrupt) as raised:
                            acquisition._connect_protected_issuer(native, object(), custody, 1000)
                        self.assertIs(raised.exception, failure)
                native.connect_issuer.assert_called_once_with(connection, 1000)
                self.assertTrue(custody.quarantined)
                connection.close.assert_not_called()

    def send_bootstrap_grant(self, issuer, offered, policy, deadline, *, crossed):
        raw = issuer.recv(1025)
        request = acquisition._decode_wire(acquisition._BOOTSTRAP_REQUEST, raw)
        self.assertIsNotNone(request)
        self.assertEqual(request["intent_record"], self.intent_bytes.decode("ascii"))
        data_pin = acquisition._DescriptorPin.capture(offered.fileno())
        approval = replace(self.approval, deadline_boottime_ns=deadline, device=data_pin.device, inode=data_pin.inode)
        scope = installed_client._InstalledEntryScope(
            offered, approval, approval.attempt_id, Event(), "workspace-fixture", "seat-fixture",
            "foreground-fixture", "boot-fixture", "resume-fixture", "0" * 64,
        )
        fields = {
            **self.grant_fields,
            "request_nonce": request["request_nonce"], "request_sha256": request["request_sha256"],
            "issuer_identity_sha256": policy.issuer_identity_sha256,
            "deadline_boottime_ns": deadline, "lease_deadline_boottime_ns": deadline,
            "data_socket_device": data_pin.device, "data_socket_inode": data_pin.inode,
            "invocation_sha256": installed_client._invocation_digest(scope, self.intent_bytes),
        }
        if crossed:
            fields["request_sha256"] = "44" * 32
        grant = self.packet(acquisition._BOOTSTRAP_GRANT, fields)
        issuer.sendmsg([grant], [
            (socket.SOL_SOCKET, socket.SCM_RIGHTS, array("i", [offered.fileno()])),
        ])
        return json.loads(grant)

    def synthetic_bootstrap_peer(self):
        peer = acquisition._VerifiedIssuerPeer(
            acquisition._DescriptorPin(71, 7, 11, stat.S_IFSOCK),
            acquisition._DescriptorPin(72, 7, 12, stat.S_IFREG), (123, 0, 0),
            self.grant["issuer_identity_sha256"], "77" * 32,
        )
        expectation = SimpleNamespace(
            policy_sha256=peer.policy_sha256, issuer_identity_sha256=peer.issuer_identity_sha256,
        )
        return peer, expectation

    def test_bootstrap_request_refuses_a_short_nonce_before_encoding(self):
        with patch.object(acquisition, "os", SimpleNamespace(getrandom=Mock(return_value=bytes(31)))) as system, \
                patch.object(acquisition, "_encode_wire") as encode:
            self.assertIsNone(acquisition._bootstrap_request(()))
        system.getrandom.assert_called_once_with(32, 0)
        encode.assert_not_called()

    def test_bound_peer_rejects_mismatched_policy_and_preserves_inspection_quarantine(self):
        peer, expectation = self.synthetic_bootstrap_peer()
        native = Mock(spec=acquisition._ControlNative)
        connection = Mock(spec=socket.socket)
        custody = acquisition._ReceiveCustody()

        def unconfirmed_inspection(*args):
            inspection = args[-1]
            self.assertIsNot(inspection, custody)
            inspection.quarantine()
            return False

        with patch.object(acquisition, "_verify_bound_peer", side_effect=unconfirmed_inspection) as inspect:
            for foreign in (
                replace(peer, issuer_identity_sha256="88" * 32),
                replace(peer, policy_sha256="88" * 32),
            ):
                self.assertFalse(acquisition._current_bound_peer(native, connection, foreign, expectation, custody))
            inspect.assert_not_called()
            self.assertFalse(acquisition._current_bound_peer(native, connection, peer, expectation, custody))
            self.assertTrue(custody.failed)
            self.assertFalse(acquisition._current_bound_peer(native, connection, peer, expectation, custody))
        inspect.assert_called_once()

    def test_grant_request_stops_at_the_first_unconfirmed_phase(self):
        peer, expectation = self.synthetic_bootstrap_peer()
        connection = Mock(spec=socket.socket)
        modes = (
            ("unparseable request", b"{}", True, (), True, (select.POLLIN, 0), (0, 0, 0)),
            ("stale peer", self.request, False, (), True, (select.POLLIN, 0), (0, 0, 0)),
            ("expired before sending", self.request, True, (1000,), True, (select.POLLIN, 0), (0, 0, 0)),
            ("send refused", self.request, True, (200,), False, (select.POLLIN, 0), (1, 0, 0)),
            ("expired before polling", self.request, True, (200, 1000), True, (select.POLLIN, 0), (1, 0, 0)),
            ("peer no longer live", self.request, True, (200, 201), True, (select.POLLIN, select.POLLIN), (1, 1, 0)),
            ("no grant received", self.request, True, (200, 201), True, (select.POLLIN, 0), (1, 1, 1)),
        )
        watched = ((71, select.POLLIN), (72, select.POLLIN))
        for case, request, current, ticks, sent, events, counts in modes:
            with self.subTest(case=case):
                custody = acquisition._ReceiveCustody()
                native = Mock(spec=acquisition._ControlNative)
                native.send_record.return_value = sent
                native.poll_once.return_value = events
                native.receive_record.return_value = None
                with patch.object(acquisition, "_current_bound_peer", return_value=current), patch.object(
                    acquisition, "_boottime", side_effect=ticks,
                ), patch.object(acquisition, "_validate_bootstrap_grant") as validate:
                    self.assertIsNone(acquisition._request_issuer_grant(
                        native, connection, peer, expectation, request, custody, 1000,
                    ))
                self.assertEqual((native.send_record.call_count, native.poll_once.call_count,
                                  native.receive_record.call_count), counts)
                if counts[0]:
                    native.send_record.assert_called_once_with(71, request)
                if counts[1]:
                    native.poll_once.assert_called_once_with(watched, 1)
                if counts[2]:
                    native.receive_record.assert_called_once_with(71, custody, frozenset({72}), grant=True)
                validate.assert_not_called()

    def test_interrupted_grant_verification_retires_the_unclaimed_record_once(self):
        peer, expectation = self.synthetic_bootstrap_peer()
        native = Mock(spec=acquisition._ControlNative)
        connection = Mock(spec=socket.socket)
        custody = acquisition._ReceiveCustody()
        request = acquisition._decode_wire(acquisition._BOOTSTRAP_REQUEST, self.request)
        observed = Mock(spec=acquisition._ReceivedRecord)
        observed.payload = self.grant_wire
        observed.close_unclaimed.side_effect = RuntimeError("fixture cleanup error")
        primary = KeyboardInterrupt()
        with patch.object(acquisition, "_current_bound_peer", side_effect=primary):
            with self.assertRaises(KeyboardInterrupt) as stopped:
                acquisition._validate_bootstrap_grant(
                    native, connection, peer, expectation, request, observed, custody, (), 1000,
                )
        self.assertIs(stopped.exception, primary)
        self.assertTrue(stopped.exception.__suppress_context__)
        observed.close_unclaimed.assert_called_once_with()
        native.poll_once.assert_not_called()

    def test_grant_readback_rejects_stale_scope_and_retires_only_the_record(self):
        peer, expectation = self.synthetic_bootstrap_peer()
        native = Mock(spec=acquisition._ControlNative)
        native.poll_once.return_value = (0, 0)
        connection = Mock(spec=socket.socket)
        custody = acquisition._ReceiveCustody()
        request = acquisition._decode_wire(acquisition._BOOTSTRAP_REQUEST, self.request)
        watched = ((71, select.POLLIN), (72, select.POLLIN))
        stale = (
            {"request_nonce": "88" * 32}, {"request_sha256": "88" * 32},
            {"issuer_identity_sha256": "88" * 32}, {"lease_deadline_boottime_ns": 200},
            {"state_sequence": acquisition._U64_MAX - 1},
        )
        for differing in stale:
            with self.subTest(fields=tuple(differing)):
                observed = Mock(spec=acquisition._ReceivedRecord)
                observed.payload = self.packet(acquisition._BOOTSTRAP_GRANT, self.grant_fields | differing)
                with patch.object(acquisition, "_current_bound_peer", return_value=True), patch.object(
                    acquisition, "_boottime", return_value=200,
                ):
                    self.assertIsNone(acquisition._validate_bootstrap_grant(
                        native, connection, peer, expectation, request, observed, custody, watched, 1000,
                    ))
                observed.close_unclaimed.assert_called_once_with()
        self.assertEqual(native.poll_once.call_count, len(stale))
        self.assertFalse(custody.quarantined)

    def test_bootstrap_grant_must_match_authenticated_request_and_data_scope(self):
        for crossed in (False, True):
            with self.subTest(crossed=crossed):
                client, issuer = OrdinaryEntryClientTests.pair(self)
                offered, _ = OrdinaryEntryClientTests.pair(self)
                issuer.settimeout(2)
                native, custody = acquisition._ControlNative(), acquisition._ReceiveCustody()
                policy = self._self_issuer_policy(native)
                pidfd = os.pidfd_open(os.getpid())
                receipt = acquisition._NativePeerPidfdReceipt(acquisition._PidfdState.INSTALLED, pidfd, 4)
                peer = acquisition._authenticate_issuer_peer(native, client, Mock(return_value=receipt), policy, frozenset(), custody)
                self.assertIsNotNone(peer)
                try:
                    deadline = acquisition._boottime() + 2_000_000_000
                    with ThreadPoolExecutor(max_workers=1) as pool:
                        sender = pool.submit(self.send_bootstrap_grant, issuer, offered, policy, deadline, crossed=crossed)
                        request = acquisition._bootstrap_request(())
                        result = acquisition._request_issuer_grant(native, client, peer, policy, request, custody, deadline)
                        sender.result(timeout=3)
                    if crossed:
                        self.assertIsNone(result)
                    else:
                        grant, record = result
                        adopted = record.adopt()
                        self.addCleanup(adopted.close)
                        pinned = acquisition._DescriptorPin.capture(adopted.fileno())
                        scope = acquisition._data_scope(grant, adopted, pinned, Event())
                        self.assertIs(scope.connection, adopted)
                        self.assertEqual(scope.approval.intent, parse_ordinary_launch_args(()))
                        self.assertIsNone(acquisition._data_scope({**grant, "invocation_sha256": "00" * 32}, adopted, pinned, Event()))
                        self.assertIsNone(acquisition._data_scope({**grant, "data_socket_inode": pinned.inode + 1}, adopted, pinned, Event()))
                    self.assertIsNone(custody.record)
                    self.assertFalse(custody.quarantined)
                finally:
                    acquisition._close_raw(pidfd, custody)

    def test_acquisition_handoff_uses_one_bootstrap_and_one_parent_record(self):
        client, issuer = OrdinaryEntryClientTests.pair(self)
        offered, data_peer = OrdinaryEntryClientTests.pair(self)
        issuer.settimeout(2)
        data_peer.settimeout(2)
        policy = self._self_issuer_policy(acquisition._ControlNative())
        receipt = Mock(side_effect=lambda _: acquisition._NativePeerPidfdReceipt(
            acquisition._PidfdState.INSTALLED, os.pidfd_open(os.getpid()), 4,
        ))
        bootstrap = acquisition._InstalledAcquisition(policy, receipt)

        def issue():
            deadline = acquisition._boottime() + 2_000_000_000
            grant = self.send_bootstrap_grant(issuer, offered, policy, deadline, crossed=False)
            offered.close()
            self.issuer_exchange(issuer, data_peer, grant, stop_after_transfer=False)

        with patch.object(acquisition, "_PROCESS_USED", False), patch.object(
            acquisition, "_connect_protected_issuer", return_value=client,
        ) as connect, ThreadPoolExecutor(max_workers=1) as pool:
            pending = pool.submit(issue)
            handoff = bootstrap.acquire(())
            scope = handoff.entry_scope()
            self.assertIs(scope.stop, handoff.currentness.stop)
            self.assertIs(scope.data_retirement, handoff.currentness)
            self.assertIs(acquisition._PROCESS_OWNED.bridge, handoff.currentness)
            self.assertEqual(repr(bootstrap), "_InstalledAcquisition(<redacted>)")
            self.assertEqual(repr(handoff), "_BootstrapHandoff(<redacted>)")
            self.assertEqual(repr(handoff.currentness), "_RemoteEntryCurrentness(<redacted>)")
            with self.assertRaises(installed_client.OrdinaryInstalledClientRefused):
                replace(handoff, stop=Event()).entry_scope()
            owner = SimpleNamespace(
                require_current=handoff.currentness.require_current, confirm_transfer=handoff.currentness.confirm_transfer,
                observe_terminal=Mock(side_effect=lambda *args, **kwargs: self.observe_live_terminal(scope, *args, **kwargs)),
                confirm_terminal=Mock(return_value=None),
            )
            try:
                driver = installed_client._InstalledOrdinaryClient(scope, owner)
                self.assertIs(driver.run(()), installed_client._InstalledOutcome.COMPLETED)
                pending.result(timeout=3)
                self.assertEqual(data_peer.recv(129), b"")
                owner.observe_terminal.assert_called_once()
                owner.confirm_terminal.assert_called_once()
                with self.assertRaises(installed_client.OrdinaryInstalledClientRefused):
                    bootstrap.acquire(())
                connect.assert_called_once()
                self.assertEqual(receipt.call_count, 2)
            finally:
                self.assertTrue(handoff.currentness.close())
            self.assertIsNone(acquisition._PROCESS_OWNED)
        self.assertTrue(all(acquisition._closed_fd(fd) for fd in handoff.currentness._resources.numbers()))

    def test_acquisition_refuses_a_crossed_grant_and_retires_both_connections(self):
        client, issuer = OrdinaryEntryClientTests.pair(self)
        offered, data_peer = OrdinaryEntryClientTests.pair(self)
        issuer.settimeout(2)
        data_peer.settimeout(2)
        policy = self._self_issuer_policy(acquisition._ControlNative())
        pidfd = os.pidfd_open(os.getpid())
        process_pin = acquisition._DescriptorPin.capture(pidfd)
        self.addCleanup(lambda: os.close(pidfd) if process_pin.live() else None)
        receipt = Mock(return_value=acquisition._NativePeerPidfdReceipt(acquisition._PidfdState.INSTALLED, pidfd, 4))
        bootstrap = acquisition._InstalledAcquisition(policy, receipt)

        def issue():
            deadline = acquisition._boottime() + 2_000_000_000
            self.send_bootstrap_grant(issuer, offered, policy, deadline, crossed=True)
            offered.close()

        with patch.object(acquisition, "_PROCESS_USED", False), patch.object(
            acquisition, "_connect_protected_issuer", return_value=client,
        ) as connect, ThreadPoolExecutor(max_workers=1) as pool:
            pending = pool.submit(issue)
            with self.assertRaises(installed_client.OrdinaryInstalledClientRefused):
                bootstrap.acquire(())
            pending.result(timeout=3)
            with self.assertRaises(installed_client.OrdinaryInstalledClientRefused):
                bootstrap.acquire(())
            connect.assert_called_once()
            self.assertEqual(receipt.call_count, 1)

        self.assertEqual(client.fileno(), -1)
        self.assertTrue(acquisition._closed_fd(pidfd))
        self.assertEqual(issuer.recv(1), b"")
        self.assertEqual(data_peer.recv(1), b"")

    def test_acquisition_foreign_thread_cannot_claim_the_creator_attempt(self):
        policy = self._self_issuer_policy(acquisition._ControlNative())
        native_receipt = Mock()
        bootstrap = acquisition._InstalledAcquisition(policy, native_receipt)
        with patch.object(acquisition, "_PROCESS_USED", False), patch.object(
            acquisition, "_connect_protected_issuer", return_value=None,
        ) as connect, ThreadPoolExecutor(max_workers=1) as pool:
            with self.assertRaises(installed_client.OrdinaryInstalledClientRefused):
                pool.submit(bootstrap.acquire, ()).result(timeout=2)
            connect.assert_not_called()
            self.assertFalse(acquisition._PROCESS_USED)
            with self.assertRaises(installed_client.OrdinaryInstalledClientRefused):
                bootstrap.acquire(())
            with self.assertRaises(installed_client.OrdinaryInstalledClientRefused):
                bootstrap.acquire(())
            connect.assert_called_once()
            native_receipt.assert_not_called()

    def test_acquisition_interrupted_peer_acquisition_closes_control_without_retry(self):
        client, issuer = OrdinaryEntryClientTests.pair(self)
        issuer.settimeout(2)
        policy = self._self_issuer_policy(acquisition._ControlNative())
        original_interrupt = KeyboardInterrupt()
        native_receipt = Mock(side_effect=original_interrupt)
        bootstrap = acquisition._InstalledAcquisition(policy, native_receipt)
        with patch.object(acquisition, "_PROCESS_USED", False), patch.object(
            acquisition, "_connect_protected_issuer", return_value=client,
        ) as connect:
            with self.assertRaises(KeyboardInterrupt) as caught:
                bootstrap.acquire(())
            self.assertIs(caught.exception, original_interrupt)
            self.assertTrue(caught.exception.__suppress_context__)
            with self.assertRaises(installed_client.OrdinaryInstalledClientRefused):
                bootstrap.acquire(())
            connect.assert_called_once()
            native_receipt.assert_called_once()
        self.assertEqual(client.fileno(), -1)
        self.assertEqual(issuer.recv(1), b"")

    def test_reentrant_acquisition_poison_prevents_outer_request(self):
        client, issuer = OrdinaryEntryClientTests.pair(self)
        issuer.settimeout(2)
        policy = self._self_issuer_policy(acquisition._ControlNative())
        native_receipt = Mock()
        bootstrap = acquisition._InstalledAcquisition(policy, native_receipt)

        def connect_and_reenter(*_):
            with self.assertRaises(installed_client.OrdinaryInstalledClientRefused):
                bootstrap.acquire(())
            return client

        with patch.object(acquisition, "_PROCESS_USED", False), patch.object(
            acquisition, "_connect_protected_issuer", side_effect=connect_and_reenter,
        ) as connect:
            with self.assertRaises(installed_client.OrdinaryInstalledClientRefused):
                bootstrap.acquire(())
            connect.assert_called_once()
            native_receipt.assert_not_called()
        self.assertTrue(bootstrap._custody.quarantined)
        self.assertEqual(client.fileno(), -1)
        self.assertEqual(issuer.recv(1), b"")

    def test_acquisition_refuses_an_unavailable_initial_clock_before_native_open(self):
        expectation = self._self_issuer_policy(acquisition._ControlNative())
        bootstrap = acquisition._InstalledAcquisition(expectation, Mock())
        for sample in (0, acquisition._U64_MAX):
            with self.subTest(sample=sample), patch.object(acquisition, "_PROCESS_USED", False), patch.object(
                acquisition, "_boottime", return_value=sample,
            ), patch.object(acquisition, "_ControlNative") as native:
                with self.assertRaises(installed_client.OrdinaryInstalledClientRefused):
                    bootstrap.acquire(())
                native.assert_not_called()

    def test_acquisition_constructor_and_intent_require_exact_inputs(self):
        expectation = self._self_issuer_policy(acquisition._ControlNative())
        for policy, native_pidfd in ((object(), Mock()), (expectation, None)):
            with self.assertRaises(installed_client.OrdinaryInstalledClientRefused):
                acquisition._InstalledAcquisition(policy, native_pidfd)
        for argv, entropy in (((), b"short"), (("--fixture-unsupported",), b"x" * 32)):
            with self.subTest(argv=argv):
                bootstrap = acquisition._InstalledAcquisition(expectation, Mock())
                with patch.object(acquisition, "_PROCESS_USED", False), patch.object(
                    acquisition.os, "getrandom", return_value=entropy,
                ), patch.object(acquisition, "_ControlNative") as native:
                    with self.assertRaises(installed_client.OrdinaryInstalledClientRefused):
                        bootstrap.acquire(argv)
                    native.assert_not_called()

    def test_acquisition_refuses_unadoptable_grant_before_second_peer(self):
        bridge, _, grant, resources, issuer, _ = self.make_bridge()
        bootstrap = acquisition._InstalledAcquisition(resources.expectation, Mock())
        record = SimpleNamespace(adopt=Mock(return_value=None), _raw_fd=resources.data_pin.number)
        with patch.object(acquisition, "_PROCESS_USED", False), patch.object(
            acquisition, "_connect_protected_issuer", return_value=resources.control,
        ), patch.object(type(bootstrap), "_authenticate", return_value=resources.control_identity) as authenticate, patch.object(
            acquisition, "_request_issuer_grant", return_value=(grant, record),
        ) as request:
            with self.assertRaises(installed_client.OrdinaryInstalledClientRefused):
                bootstrap.acquire(())
            record.adopt.assert_called_once_with()
            authenticate.assert_called_once()
            request.assert_called_once()
        self.assertEqual(issuer.recv(1), b"")
        self.assertTrue(acquisition._closed_fd(resources.control_peer.number))
        self.assertTrue(resources.data_pin.live())
        self.assertTrue(bridge._resources.data_peer.live())

    def test_acquisition_never_accepts_handoff_after_foreign_return(self):
        expectation = self._self_issuer_policy(acquisition._ControlNative())
        bootstrap = acquisition._InstalledAcquisition(expectation, Mock())
        supposed_handoff = Mock()
        creator_pid = os.getpid()

        def enter_foreign_process(_bootstrap, _argv, _owned):
            pid.return_value = creator_pid + 1
            return supposed_handoff

        with patch.object(acquisition, "_PROCESS_USED", False), patch.object(
            acquisition.os, "getpid", return_value=creator_pid,
        ) as pid, patch.object(type(bootstrap), "_assemble", autospec=True,
                               side_effect=enter_foreign_process) as assemble, patch.object(
            acquisition._BootstrapOwned, "retire",
        ) as retire:
            with self.assertRaises(installed_client.OrdinaryInstalledClientRefused):
                bootstrap.acquire(())
            self.assertTrue(bootstrap._active)
            retire.assert_not_called()
            pid.return_value = creator_pid
            with self.assertRaises(installed_client.OrdinaryInstalledClientRefused):
                bootstrap.acquire(())
            assemble.assert_called_once()
            self.assertTrue(bootstrap._custody.quarantined)

    def test_acquisition_foreign_unwind_cannot_retire_creator_resources(self):
        expectation = self._self_issuer_policy(acquisition._ControlNative())
        bootstrap = acquisition._InstalledAcquisition(expectation, Mock())
        interruption = KeyboardInterrupt()
        creator_pid = os.getpid()

        def interrupt_off_creator(_bootstrap, _argv, _owned):
            pid.return_value = creator_pid + 1
            raise interruption

        with patch.object(acquisition, "_PROCESS_USED", False), patch.object(
            acquisition.os, "getpid", return_value=creator_pid,
        ) as pid, patch.object(type(bootstrap), "_assemble", autospec=True,
                               side_effect=interrupt_off_creator), patch.object(acquisition._BootstrapOwned, "retire") as retire:
            with self.assertRaises(KeyboardInterrupt) as caught:
                bootstrap.acquire(())
            self.assertIs(caught.exception, interruption)
            self.assertTrue(interruption.__suppress_context__)
            self.assertTrue(bootstrap._active)
            self.assertFalse(bootstrap._custody.quarantined)
            retire.assert_not_called()

    def make_bridge(self, *, guarded_data=False):
        client, issuer = OrdinaryEntryClientTests.pair(self)
        data, data_peer = OrdinaryEntryClientTests.pair(self)
        issuer.settimeout(2)
        data_peer.settimeout(2)
        native, custody = acquisition._ControlNative(), acquisition._ReceiveCustody()
        expectation = self._self_issuer_policy(native)
        def receipt(_connection):
            return acquisition._NativePeerPidfdReceipt(acquisition._PidfdState.INSTALLED, os.pidfd_open(os.getpid()), 4)

        control_identity = acquisition._authenticate_issuer_peer(native, client, receipt, expectation, frozenset(), custody)
        self.assertIsNotNone(control_identity)
        protected = frozenset({control_identity.socket_pin.number, control_identity.process_pin.number})
        data_identity = acquisition._authenticate_issuer_peer(native, data, receipt, expectation, protected, custody)
        self.assertIsNotNone(data_identity)
        wake = acquisition._DescriptorPin.capture(native.open_wake())
        pins = (control_identity.process_pin, data_identity.process_pin, wake)
        for pin in pins:
            self.addCleanup(lambda owned=pin: os.close(owned.number) if owned.live() else None)
        resources = acquisition._ControlResources(
            client, data, control_identity, data_identity, expectation, wake,
        )
        now = acquisition._boottime()
        data_pin = resources.data_pin
        approval = replace(self.approval, deadline_boottime_ns=now + 2_000_000_000,
                           device=data_pin.device, inode=data_pin.inode)
        scope = installed_client._InstalledEntryScope(
            data, approval, approval.attempt_id, Event(), "workspace-fixture", "seat-fixture",
            "foreground-fixture", "boot-fixture", "resume-fixture", "0" * 64,
        )
        scope = replace(scope, invocation_sha256=installed_client._invocation_digest(scope, self.intent_bytes))
        grant_fields = {
            **self.grant_fields, "invocation_sha256": scope.invocation_sha256,
            "deadline_boottime_ns": approval.deadline_boottime_ns, "data_socket_device": data_pin.device,
            "data_socket_inode": data_pin.inode, "lease_deadline_boottime_ns": approval.deadline_boottime_ns,
        }
        grant = json.loads(self.packet(acquisition._BOOTSTRAP_GRANT, grant_fields))
        state = acquisition._CurrentnessState(approval, grant, approval.deadline_boottime_ns, now)
        bridge = acquisition._RemoteEntryCurrentness(native, resources, custody, state, guarded_data=guarded_data)
        return (bridge, replace(scope, stop=bridge.stop, data_retirement=bridge if guarded_data else None),
                grant, resources, issuer, data_peer)

    def test_handoff_preconditions_retire_owned_endpoints_before_start(self):
        for failure in ("data-peer", "not-quiet", "scope", "wake", "monitor"):
            with self.subTest(failure=failure):
                bridge, scope, grant, resources, issuer, data_peer = self.make_bridge()
                bootstrap = acquisition._InstalledAcquisition(resources.expectation, Mock())
                owned = acquisition._BootstrapOwned(
                    control=resources.control, control_peer=resources.control_identity, data=resources.data,
                    control_fd=resources.control_pin.number, data_fd=resources.data_pin.number,
                )
                if failure == "not-quiet":
                    data_peer.sendall(b"fixture input")
                if failure == "scope":
                    grant = {**grant, "invocation_sha256": "f" * 64}
                pidfd = resources.data_identity if failure != "data-peer" else None
                native = bridge._native
                open_wake = native.open_wake
                with patch.object(type(bootstrap), "_authenticate", return_value=pidfd) as authenticate, patch.object(
                    acquisition._ControlNative, "open_wake", side_effect=None if failure == "wake" else open_wake,
                    return_value=None,
                ) as wake, patch.object(type(bridge), "start", return_value=False) as start:
                    self.assertIsNone(bootstrap._prepare_handoff(native, owned, grant, scope.approval.deadline_boottime_ns))
                expected = frozenset({resources.control_pin.number, resources.control_peer.number})
                authenticate.assert_called_once_with(native, resources.data, expected)
                self.assertEqual(wake.call_count, int(failure in ("wake", "monitor")))
                self.assertEqual(start.call_count, int(failure == "monitor"))
                owned.retire(bootstrap._custody)
                self.assertEqual(resources.data.fileno(), -1)
                self.assertEqual(resources.control.fileno(), -1)
                self.assertTrue(acquisition._closed_fd(resources.control_peer.number))
                if failure != "data-peer":
                    self.assertTrue(acquisition._closed_fd(resources.data_peer.number))
                if owned.wake is not None:
                    self.assertTrue(acquisition._closed_fd(owned.wake.number))
                self.assertEqual(issuer.recv(1), b"")
                self.assertFalse(bootstrap._custody.quarantined)

    def test_bootstrap_retirement_closes_retained_record_before_bridge(self):
        custody = acquisition._ReceiveCustody()
        record = Mock(spec=acquisition._ReceivedRecord)
        custody.record = record

        with (
            patch.object(acquisition, "_retire_bootstrap_socket") as retire_socket,
            patch.object(acquisition, "_retire_bootstrap_pin") as retire_pin,
            patch.object(acquisition, "_close_raw") as close_raw,
        ):
            acquisition._BootstrapOwned().retire(custody)

        record.close_unclaimed.assert_called_once_with()
        retire_socket.assert_not_called()
        retire_pin.assert_not_called()
        close_raw.assert_not_called()
        self.assertFalse(custody.quarantined)

    def test_handoff_retirement_does_not_guess_lost_descriptor_ownership(self):
        custody = acquisition._ReceiveCustody()
        record = Mock()
        custody.record = record
        bridge = Mock()
        bridge.close.return_value = False
        wake = Mock()
        wake.live.return_value = False
        with patch.object(acquisition, "_close_raw") as close:
            acquisition._BootstrapOwned(bridge=bridge).retire(custody)
            record.close_unclaimed.assert_not_called()
            bridge.close.assert_called_once_with(bootstrap_failed=True)
            self.assertTrue(custody.quarantined)
            uncorroborated = acquisition._ReceiveCustody()
            acquisition._BootstrapOwned(wake=wake).retire(uncorroborated)
            self.assertTrue(uncorroborated.quarantined)
            close.assert_not_called()

    def test_bootstrap_retirement_does_not_close_a_wrapper_with_a_lost_authentication_pin(self):
        bridge, _, _, resources, _, _ = self.make_bridge()
        owned = acquisition._BootstrapOwned(
            control=resources.control, data=resources.data,
            control_peer=resources.control_identity, data_peer=resources.data_identity,
            control_fd=resources.control_pin.number, data_fd=resources.data_pin.number,
        )
        original_pinned_socket = acquisition._pinned_socket
        def check_pin(connection, pin):
            return connection is not resources.data and original_pinned_socket(connection, pin)

        try:
            with patch.object(acquisition, "_pinned_socket", side_effect=check_pin):
                owned.retire(bridge._custody)
            self.assertTrue(bridge._custody.quarantined)
            self.assertEqual(resources.data.fileno(), resources.data_pin.number)
            self.assertTrue(resources.data_pin.live())
            self.assertEqual(resources.control.fileno(), -1)
        finally:
            resources.data.close()

    def test_guarded_bootstrap_failure_joins_reader_before_closing_data(self):
        bridge, _, _, resources, _, _ = self.make_bridge(guarded_data=True)
        self.assertTrue(bridge.start())
        original_close = acquisition._close_adopted

        def close(connection, fd, custody, **options):
            self.assertFalse(bridge._monitor.is_alive())
            original_close(connection, fd, custody, **options)

        with patch.object(acquisition, "_close_adopted", side_effect=close) as closing:
            acquisition._BootstrapOwned(bridge=bridge).retire(bridge._custody)
        self.assertEqual([call.args[0] for call in closing.call_args_list], [resources.data, resources.control])
        self.assertIs(bridge._data_disposition, acquisition._DataDisposition.VOID)
        self.assertFalse(bridge._normal_retirement)

    def test_guarded_bootstrap_failure_excludes_data_before_verified_join(self):
        bridge, _, _, resources, _, _ = self.make_bridge(guarded_data=True)
        with patch.object(bridge._monitor, "start", side_effect=RuntimeError()):
            self.assertFalse(bridge.start())
        with patch.object(acquisition, "_close_adopted") as close, patch.object(acquisition, "_closed_fd") as probe:
            acquisition._BootstrapOwned(bridge=bridge).retire(bridge._custody)
            close.assert_not_called()
            probe.assert_not_called()
        self.assertTrue(resources.data_pin.live())
        self.assertTrue(resources.data_peer.live())

    def test_guarded_sender_failure_drops_retired_socket_before_next_receive(self):
        bridge, scope, _, resources, _, _ = self.make_bridge(guarded_data=True)
        self.assertTrue(bridge.check_connection(scope.connection, scope.approval))
        self.assertFalse(bridge.close_sender(resources.data))
        self.assertTrue(resources.data_pin.live())
        self.assertTrue(bridge.change_sender(resources.data, scope.approval, exported=True))
        self.assertFalse(bridge.change_sender(resources.data, scope.approval, exported=True))
        self.assertFalse(bridge.close_parent(resources.data, scope.approval, None, False))
        self.assertTrue(bridge.close_sender(resources.data))
        self.assertFalse(bridge.close_sender(resources.data))
        self.assertTrue(bridge.socket_closed(resources.data))
        self.assertFalse(bridge.normally_retired(resources.data))
        self.assertIsNone(bridge._endpoint())
        expected = resources.numbers() - {resources.data_pin.number}
        with patch.object(acquisition._ControlNative, "receive_record", return_value=None) as receive:
            self.assertFalse(bridge._monitor_record())
            receive.assert_not_called()
            with patch.object(type(bridge), "_is_monitor", side_effect=(True, False)):
                self.assertFalse(bridge._monitor_record())
            receive.assert_not_called()
            with patch.object(type(bridge), "_is_monitor", return_value=True):
                self.assertFalse(bridge._monitor_record())
        receive.assert_called_once_with(resources.control_pin.number, bridge._custody, expected, grant=False)
        with patch.object(acquisition, "_closed_fd", wraps=acquisition._closed_fd) as probe:
            self.assertTrue(bridge.close())
        self.assertNotIn(resources.data_pin.number, [call.args[0] for call in probe.call_args_list])
        self.assertEqual(bridge._protected_numbers(), expected - {resources.data_peer.number})

    def test_guard_timeout_preserves_data_custody_and_refuses_fallback(self):
        bridge, scope, _, resources, _, _ = self.make_bridge(guarded_data=True)
        self.assertTrue(bridge.change_sender(resources.data, scope.approval, exported=True))
        with bridge._inspection, patch.object(acquisition, "_CALLBACK_NS", 0), patch.object(
            acquisition, "_close_adopted",
        ) as close:
            self.assertFalse(bridge.close_sender(resources.data))
            close.assert_not_called()
        self.assertIs(bridge._data_disposition, acquisition._DataDisposition.UNKNOWN)
        self.assertTrue(bridge.stop.is_set())
        with patch.object(acquisition._ControlNative, "receive_record") as receive, patch.object(
            type(bridge), "_is_monitor", return_value=True,
        ):
            self.assertFalse(bridge._monitor_record())
            receive.assert_not_called()
        with patch.object(acquisition, "_closed_fd", wraps=acquisition._closed_fd) as probe:
            self.assertFalse(bridge.close())
        self.assertTrue(resources.data_pin.live())
        self.assertTrue(resources.data_peer.live())
        self.assertTrue({resources.data_pin.number, resources.data_peer.number}.isdisjoint(
            call.args[0] for call in probe.call_args_list))

    def test_creator_cannot_close_during_monitor_receive(self):
        bridge, scope, _, resources, _, _ = self.make_bridge(guarded_data=True)
        self.assertTrue(bridge.change_sender(resources.data, scope.approval, exported=True))
        entered, release = Event(), Event()
        observed = []

        def receive(_fd, _custody, protected_numbers, *, grant):
            observed.append((protected_numbers, grant))
            entered.set()
            release.wait(2)
            return None

        with patch.object(acquisition._ControlNative, "receive_record", side_effect=receive):
            monitor = Thread(target=bridge._monitor_record)
            bridge._monitor = monitor
            monitor.start()
            try:
                self.assertTrue(entered.wait(2))
                with patch.object(acquisition, "_CALLBACK_NS", 0), patch.object(acquisition, "_close_adopted") as close:
                    self.assertFalse(bridge.close_sender(resources.data))
                    close.assert_not_called()
                self.assertTrue(resources.data_pin.live())
                self.assertTrue(bridge.stop.is_set())
            finally:
                release.set()
                monitor.join(2)
        self.assertFalse(monitor.is_alive())
        self.assertEqual(observed, [(resources.numbers(), False)])
        self.assertIs(bridge._data_disposition, acquisition._DataDisposition.UNKNOWN)

    def test_guard_rechecks_owner_identity_and_expiry_after_inspection(self):
        bridge, scope, _, resources, _, _ = self.make_bridge(guarded_data=True)
        with patch.object(acquisition, "_close_adopted") as close:
            self.assertFalse(bridge.close_parent(resources.data, replace(scope.approval), None, False))
            self.assertTrue(bridge.change_sender(resources.data, scope.approval, exported=True))
            with patch.object(type(bridge), "_is_creator", side_effect=(True, False, False)):
                self.assertFalse(bridge.close_sender(resources.data))
            self.assertFalse(bridge._custody.quarantined)
            # The mocked foreign return takes place in the same process as this test.
            bridge._retiring_data = False
            with patch.object(acquisition, "_boottime", side_effect=(100, 100 + acquisition._CALLBACK_NS)):
                self.assertFalse(bridge.close_sender(resources.data))
            close.assert_not_called()
        self.assertIs(bridge._data_disposition, acquisition._DataDisposition.UNKNOWN)

    def test_guard_quarantines_failed_socket_or_peer_retirement(self):
        for failure in ("pin", "socket", "peer", "existing"):
            with self.subTest(failure=failure):
                bridge, scope, _, resources, _, _ = self.make_bridge(guarded_data=True)
                receipt = acquisition._EntryTransferReceipt(scope.expected_attempt_id, scope.approval.approval_sha256)
                bridge._state._receipt = receipt
                bridge._state.phase = acquisition._ControlPhase.CONFIRMED
                bridge._state._confirmed_reported = True
                close_socket = acquisition._close_adopted
                close_peer = acquisition._close_raw
                if failure == "existing":
                    bridge._custody.quarantine()
                with (
                    patch.object(acquisition, "_pinned_socket", side_effect=None if failure == "pin" else acquisition._pinned_socket,
                                 return_value=False),
                    patch.object(acquisition, "_close_adopted", side_effect=(
                        (lambda *_, **__: bridge._custody.quarantine()) if failure == "socket" else close_socket)),
                    patch.object(acquisition, "_close_raw", side_effect=(
                        (lambda *_, **__: bridge._custody.quarantine()) if failure == "peer" else close_peer)),
                ):
                    self.assertFalse(bridge.close_parent(resources.data, scope.approval, receipt, True))
                self.assertIs(bridge._data_disposition, acquisition._DataDisposition.UNKNOWN)
                self.assertFalse(bridge.normally_retired(resources.data))

    def test_guard_preserves_close_interrupt_and_does_not_try_again(self):
        bridge, scope, _, resources, _, _ = self.make_bridge(guarded_data=True)
        self.assertTrue(bridge.change_sender(resources.data, scope.approval, exported=True))
        interruption = KeyboardInterrupt("fixture close interruption")
        with patch.object(acquisition, "_close_adopted", side_effect=interruption) as close:
            with self.assertRaises(KeyboardInterrupt) as result:
                bridge.close_sender(resources.data)
            self.assertIs(result.exception, interruption)
            self.assertFalse(bridge.close_sender(resources.data))
            close.assert_called_once()
        self.assertIs(bridge._data_disposition, acquisition._DataDisposition.UNKNOWN)

    def test_guard_preserves_first_interrupt_when_refusal_is_interrupted(self):
        bridge, scope, _, resources, _, _ = self.make_bridge(guarded_data=True)
        self.assertTrue(bridge.change_sender(resources.data, scope.approval, exported=True))
        primary = KeyboardInterrupt("fixture retirement interrupt")
        secondary = SystemExit("fixture notification interrupt")
        with (
            patch.object(acquisition, "_close_adopted", side_effect=primary) as close,
            patch.object(type(bridge), "_refuse", side_effect=secondary) as refuse,
        ):
            with self.assertRaises(KeyboardInterrupt) as caught:
                bridge.close_sender(resources.data)
            self.assertIs(caught.exception, primary)
            self.assertFalse(bridge.close_sender(resources.data))
            close.assert_called_once()
            refuse.assert_called_once()
        self.assertIs(bridge._data_disposition, acquisition._DataDisposition.UNKNOWN)
        self.assertTrue(bridge._custody.quarantined)
        self.assertFalse(bridge.close())

    def test_guard_corroborates_local_close_independently_of_lease_expiry(self):
        for expire_before_peer in (False, True):
            with self.subTest(expire_before_peer=expire_before_peer):
                bridge, scope, _, resources, _, _ = self.make_bridge(guarded_data=True)
                receipt = acquisition._EntryTransferReceipt(scope.expected_attempt_id, scope.approval.approval_sha256)
                bridge._state._receipt = receipt
                bridge._state.phase = acquisition._ControlPhase.CONFIRMED
                bridge._state._confirmed_reported = True
                cutoff = bridge._state._lease_deadline()
                try:
                    sampled = cutoff if expire_before_peer else cutoff - 1
                    with patch.object(acquisition, "_boottime", return_value=sampled):
                        self.assertTrue(bridge.close_parent(resources.data, scope.approval, receipt, True))
                        self.assertTrue(bridge.socket_closed(resources.data))
                        self.assertIs(bridge.normally_retired(resources.data), not expire_before_peer)
                    self.assertIs(resources.data_peer.live(), expire_before_peer)
                    with patch.object(acquisition, "_boottime", return_value=cutoff):
                        self.assertTrue(bridge.socket_closed(resources.data))
                        self.assertFalse(bridge.normally_retired(resources.data))
                finally:
                    self.assertTrue(bridge.close())

    def test_close_actor_drift_cannot_publish_data_retirement(self):
        bridge, scope, _, resources, _, _ = self.make_bridge(guarded_data=True)
        self.assertTrue(bridge.change_sender(resources.data, scope.approval, exported=True))
        creator = os.getpid()
        interruption = KeyboardInterrupt("fixture foreign close interruption")

        def interrupt(*_args, **_options):
            process.return_value = creator + 1
            raise interruption

        with patch.object(acquisition.os, "getpid", return_value=creator) as process, patch.object(
            acquisition, "_close_adopted", side_effect=interrupt,
        ):
            with self.assertRaises(KeyboardInterrupt) as caught:
                bridge.close_sender(resources.data)
            self.assertIs(caught.exception, interruption)
            self.assertIs(bridge._data_disposition, acquisition._DataDisposition.LIVE)
            self.assertFalse(bridge._custody.quarantined)

    def test_guarded_control_close_never_guesses_live_data(self):
        for pre_handoff in (True, False):
            with self.subTest(pre_handoff=pre_handoff):
                bridge, _, _, resources, _, _ = self.make_bridge(guarded_data=True)
                real_pin = acquisition._pinned_socket

                def only_control(connection, pin):
                    return connection is not resources.data and real_pin(connection, pin)

                with patch.object(acquisition, "_pinned_socket", side_effect=only_control):
                    self.assertFalse(bridge.close(bootstrap_failed=pre_handoff))
                self.assertIs(bridge._data_disposition, acquisition._DataDisposition.UNKNOWN)
                self.assertTrue(resources.data_pin.live())
                self.assertTrue(resources.data_peer.live())

    def test_process_keeper_never_clears_in_foreign_process(self):
        owned = acquisition._BootstrapOwned()
        with patch.object(acquisition, "_PROCESS_OWNED", owned), patch.object(
            acquisition.os, "getpid", return_value=acquisition._PROCESS_PID + 1,
        ):
            acquisition._release_process_owner(owned)
            self.assertIs(acquisition._PROCESS_OWNED, owned)

    def test_process_keeper_retains_wrapper_on_uncorroborated_connect_or_adoption(self):
        for boundary in ("connect", "adopt"):
            with self.subTest(boundary=boundary), patch.object(acquisition, "_PROCESS_USED", False), patch.object(
                acquisition, "_PROCESS_OWNED", None,
            ):
                socket_wrapper, _ = OrdinaryEntryClientTests.pair(self)
                native = acquisition._ControlNative()
                policy = self._self_issuer_policy(native)
                bootstrap = acquisition._InstalledAcquisition(policy, Mock())
                owned = bootstrap._claim()
                custody = bootstrap._custody

                def fail_close(connection, _fd, observed_custody):
                    self.assertIs(connection, socket_wrapper)
                    observed_custody.quarantine()

                with patch.object(acquisition.socket, "socket", return_value=socket_wrapper), patch.object(
                    acquisition, "_close_adopted", side_effect=fail_close,
                ):
                    if boundary == "connect":
                        with patch.object(acquisition, "_hold_issuer_path", return_value=True), patch.object(
                            acquisition._ControlNative, "connect_issuer", return_value=False,
                        ):
                            self.assertIsNone(acquisition._connect_protected_issuer(native, policy.path, custody, 1000))
                    else:
                        record = acquisition._ReceivedRecord(b"fixture", socket_wrapper.fileno(), custody)
                        custody.record = record
                        with patch.object(acquisition, "_socket_endpoint", return_value=False):
                            self.assertIsNone(record.adopt())
                owned.retire(custody)
                self.assertIs(acquisition._PROCESS_OWNED, owned)
                self.assertIs(owned.custody.pending_connection, socket_wrapper)
                self.assertTrue(custody.quarantined)

    def test_installed_driver_does_not_accept_unproven_data_disposition(self):
        bridge, scope, _, _, _, _ = self.make_bridge(guarded_data=True)
        driver = installed_client._InstalledOrdinaryClient(scope, Mock())
        self.assertFalse(driver._known_closed())
        driver._commit_closed()
        self.assertFalse(driver._known_closed())
        self.assertFalse(bridge.close())

    def test_joined_transport_failure_uses_one_guarded_temporary_close(self):
        bridge, scope, _, resources, _, _ = self.make_bridge(guarded_data=True)
        owner = SimpleNamespace(require_current=Mock(return_value=None), confirm_transfer=Mock(),
                                observe_terminal=Mock(), confirm_terminal=Mock())
        self.assertTrue(bridge.start())
        driver = installed_client._InstalledOrdinaryClient(scope, owner)
        send = Mock(return_value=-1)
        original_close = acquisition._close_adopted

        def close(connection, fd, custody, **options):
            self.assertTrue(bridge._inspection.locked())
            original_close(connection, fd, custody, **options)

        try:
            with patch.object(transport, "_native_calls", return_value=(send, Mock())), patch.object(
                acquisition, "_close_adopted", side_effect=close,
            ) as close_spy:
                with self.assertRaises(installed_client.OrdinaryInstalledClientTransferUncertain):
                    driver.run(())
                close_spy.assert_called_once_with(resources.data, resources.data_pin.number, bridge._custody,
                                                  verify_owner=bridge._require_creator)
            self.assertTrue(bridge.socket_closed(resources.data))
            self.assertFalse(bridge.normally_retired(resources.data))
            self.assertTrue(resources.data_peer.live())
            owner.confirm_transfer.assert_not_called()
            owner.observe_terminal.assert_not_called()
        finally:
            self.assertTrue(bridge.close())

    def test_joined_adopts_returned_socket_after_issuer_liveness_ends(self):
        bridge, scope, _, resources, _, _ = self.make_bridge(guarded_data=True)
        owner = SimpleNamespace(require_current=Mock(return_value=None), confirm_transfer=bridge.confirm_transfer,
                                observe_terminal=Mock(), confirm_terminal=Mock())
        send = Mock(return_value=len(self.intent_bytes))
        original_endpoint = type(bridge)._endpoint

        def endpoint(current):
            if current is bridge and send.called:
                return None
            return original_endpoint(current)

        self.assertTrue(bridge.start())
        try:
            with (
                patch.object(transport, "_native_calls", return_value=(send, Mock())),
                patch.object(type(bridge), "_endpoint", endpoint),
                patch.object(acquisition._ControlNative, "send_record") as control_send,
            ):
                driver = installed_client._InstalledOrdinaryClient(scope, owner)
                with self.assertRaises(installed_client.OrdinaryInstalledClientTransferUncertain):
                    driver.run(())
                send.assert_called_once()
                control_send.assert_not_called()
            self.assertTrue(bridge.socket_closed(resources.data))
            self.assertTrue(resources.data_peer.live())
            self.assertFalse(bridge.normally_retired(resources.data))
            owner.observe_terminal.assert_not_called()
            owner.confirm_terminal.assert_not_called()
        finally:
            closed = bridge.close()
        self.assertTrue(closed)
        self.assertFalse(resources.data_peer.live())

    def test_joined_post_confirmation_interruption_only_retires_data_socket(self):
        bridge, scope, grant, resources, issuer, data_peer = self.make_bridge(guarded_data=True)
        interruption = KeyboardInterrupt("fixture terminal interruption")
        owner = SimpleNamespace(
            require_current=bridge.require_current, confirm_transfer=bridge.confirm_transfer,
            observe_terminal=Mock(side_effect=lambda *args, **kw: self.observe_live_terminal(scope, *args, **kw)),
            confirm_terminal=Mock(side_effect=interruption),
        )
        self.assertTrue(bridge.start())
        try:
            with ThreadPoolExecutor(max_workers=1) as pool:
                exchange = pool.submit(self.issuer_exchange, issuer, data_peer, grant, stop_after_transfer=False)
                driver = installed_client._InstalledOrdinaryClient(scope, owner)
                with self.assertRaises(KeyboardInterrupt) as caught:
                    driver.run(())
                self.assertIs(caught.exception, interruption)
                exchange.result(timeout=3)
            self.assertTrue(bridge._state._confirmed_reported)
            self.assertTrue(bridge.socket_closed(resources.data))
            self.assertFalse(bridge.normally_retired(resources.data))
            self.assertTrue(resources.data_peer.live())
        finally:
            self.assertTrue(bridge.close())

    def issuer_exchange(self, issuer, data_peer, grant, *, stop_after_transfer):
        pre = acquisition._decode_wire(acquisition._PRE_CHALLENGE, issuer.recv(2049))
        self.assertIsNotNone(pre)
        lineage = {key: grant[key] for key in acquisition._LINEAGE}
        evaluated = acquisition._boottime()
        current = {
            "version": 1, "kind": "current", "phase": "pre_transfer", **lineage,
            "challenge_nonce": pre["challenge_nonce"], "state_sequence": 5, "evaluated_boottime_ns": evaluated,
            "lease_deadline_boottime_ns": grant["lease_deadline_boottime_ns"], "send_fence_id": "fence-fixture",
        }
        current["send_fence_sha256"] = acquisition._expected_fence(grant, current)
        issuer.sendall(self.packet(acquisition._CURRENT, current))
        accepted = data_peer.recv(129)
        consumed_at = acquisition._boottime()
        self.assertEqual(accepted, self.intent_bytes)
        post = acquisition._decode_wire(acquisition._POST_CHALLENGE, issuer.recv(2049))
        self.assertIsNotNone(post)
        self.assertEqual(post["consumed_send_fence_sha256"], current["send_fence_sha256"])
        self.assertEqual(post["transfer_receipt_sha256"], acquisition._transfer_commitment(grant, current, self.receipt))
        if stop_after_transfer:
            issuer.sendall(self.packet(acquisition._STOP, {
                "version": 1, "kind": "stop", "phase": "async_stop", **lineage,
                "state_sequence": 6, "stopped_boottime_ns": acquisition._boottime(),
                "reason_code": "approval_revoked", "retired_send_fence_sha256": "0" * 64,
            }))
            return
        info = os.fstat(data_peer.fileno())
        issuer.sendall(self.packet(acquisition._CONSUMED, {
            "version": 1, "kind": "consumed", "phase": "post_transfer", **lineage,
            "challenge_nonce": post["challenge_nonce"], "state_sequence": 6,
            "evaluated_boottime_ns": acquisition._boottime(), "lease_deadline_boottime_ns": current["lease_deadline_boottime_ns"],
            "consumed_send_fence_sha256": current["send_fence_sha256"], "consumed_at_boottime_ns": consumed_at,
            "client_endpoint_device": grant["data_socket_device"], "client_endpoint_inode": grant["data_socket_inode"],
            "issuer_data_peer_device": info.st_dev, "issuer_data_peer_inode": info.st_ino,
            "accepted_request_sha256": sha256(accepted).hexdigest(), "transfer_receipt_sha256": post["transfer_receipt_sha256"],
        }))

    def observe_live_terminal(self, scope, receipt, *, invocation_sha256):
        self.assertEqual(receipt.attempt_id, scope.expected_attempt_id)
        self.assertEqual(invocation_sha256, scope.invocation_sha256)
        completion = installed_client._TerminalCompletion(
            receipt.attempt_id, receipt.approval_sha256, invocation_sha256, scope.workspace_id, scope.seat_id,
            scope.foreground_generation, scope.boot_id, scope.resume_epoch, "completed-fixture", "completed",
            acquisition._boottime(), "0" * 64,
        )
        return replace(completion, terminal_commitment=installed_client._terminal_digest(completion))

    def test_monitor_and_installed_client_share_one_parent_transfer(self):
        for stopped in (False, True):
            with self.subTest(stopped=stopped):
                bridge, scope, grant, resources, issuer, data_peer = self.make_bridge()
                owner = SimpleNamespace(
                    require_current=bridge.require_current, confirm_transfer=bridge.confirm_transfer,
                    observe_terminal=Mock(side_effect=lambda *args, **kw: self.observe_live_terminal(scope, *args, **kw)),
                    confirm_terminal=Mock(return_value=None),
                )
                try:
                    self.assertTrue(bridge.start())
                    with ThreadPoolExecutor(max_workers=1) as pool:
                        reply = pool.submit(self.issuer_exchange, issuer, data_peer, grant, stop_after_transfer=stopped)
                        driver = installed_client._InstalledOrdinaryClient(scope, owner)
                        if stopped:
                            with self.assertRaises(installed_client.OrdinaryInstalledClientTransferUncertain):
                                driver.run(())
                            owner.observe_terminal.assert_not_called()
                            owner.confirm_terminal.assert_not_called()
                        else:
                            self.assertIs(driver.run(()), installed_client._InstalledOutcome.COMPLETED)
                            owner.observe_terminal.assert_called_once()
                            owner.confirm_terminal.assert_called_once()
                        reply.result(timeout=3)
                    self.assertEqual(data_peer.recv(129), b"")
                    self.assertEqual(resources.data.fileno(), -1)
                finally:
                    resources.data.close()
                    self.assertTrue(bridge.close())
                self.assertFalse(bridge._monitor.is_alive())
                self.assertTrue(all(acquisition._closed_fd(fd) for fd in resources.numbers()))

    def test_monitor_accepts_stop_after_normal_guarded_retirement(self):
        bridge, scope, grant, resources, issuer, data_peer = self.make_bridge(guarded_data=True)
        owner = SimpleNamespace(
            require_current=bridge.require_current, confirm_transfer=bridge.confirm_transfer,
            observe_terminal=Mock(side_effect=lambda *args, **kw: self.observe_live_terminal(scope, *args, **kw)),
            confirm_terminal=Mock(return_value=None),
        )
        self.assertTrue(bridge.start())
        retired = {resources.data_pin.number, resources.data_peer.number}
        try:
            with ThreadPoolExecutor(max_workers=1) as pool:
                reply = pool.submit(self.issuer_exchange, issuer, data_peer, grant, stop_after_transfer=False)
                driver = installed_client._InstalledOrdinaryClient(scope, owner)
                self.assertIs(driver.run(()), installed_client._InstalledOutcome.COMPLETED)
                reply.result(timeout=3)
            self.assertIs(bridge._data_disposition, acquisition._DataDisposition.VOID)
            self.assertTrue(bridge.normally_retired(resources.data))
            stop = self.packet(acquisition._STOP, {
                "version": 1, "kind": "stop", "phase": "async_stop",
                **{key: grant[key] for key in acquisition._LINEAGE},
                "state_sequence": 7, "stopped_boottime_ns": acquisition._boottime(),
                "reason_code": "approval_revoked",
                "retired_send_fence_sha256": acquisition._NO_FENCE,
            })
            receive_record = acquisition._ControlNative.receive_record
            with patch.object(acquisition._ControlNative, "receive_record", autospec=True,
                              side_effect=receive_record) as receive:
                issuer.sendall(stop)
                self.assertTrue(scope.stop.wait(1))
                self.assertIs(bridge._state.phase, acquisition._ControlPhase.STOPPED)
                self.assertFalse(bridge.normally_retired(resources.data))
                bridge._monitor.join(timeout=1)
                self.assertFalse(bridge._monitor.is_alive())
            with patch.object(acquisition, "_closed_fd", wraps=acquisition._closed_fd) as probe:
                self.assertTrue(bridge.close())
            receive.assert_called_once_with(
                bridge._native, resources.control_pin.number, bridge._custody, resources.numbers() - retired,
                grant=False,
            )
            self.assertTrue(retired.isdisjoint(call.args[0] for call in probe.call_args_list))
        finally:
            self.assertTrue(bridge.close())

    def test_foreign_monitor_close_and_currentness_do_not_touch_owner(self):
        bridge, scope, _, resources, _, _ = self.make_bridge()
        try:
            self.assertTrue(bridge.start())
            with ThreadPoolExecutor(max_workers=1) as pool:
                for operation, args in ((bridge.close, ()), (bridge.require_current, (scope.approval,))):
                    with self.assertRaises(installed_client.OrdinaryInstalledClientRefused):
                        pool.submit(operation, *args).result(timeout=1)
            self.assertFalse(scope.stop.is_set())
            self.assertTrue(bridge._monitor.is_alive())
        finally:
            resources.data.close()
            self.assertTrue(bridge.close())

    def test_monitor_refuses_restart_and_receipt_from_the_wrong_type(self):
        bridge, scope, _, resources, issuer, _ = self.make_bridge()
        try:
            self.assertTrue(bridge.start())
            self.assertFalse(bridge.start())
            with patch.object(bridge._native, "_send", wraps=bridge._native._send) as send:
                with self.assertRaises(installed_client.OrdinaryInstalledClientRefused):
                    bridge.confirm_transfer(scope.approval, object())
                self.assertTrue(scope.stop.is_set())
                send.assert_not_called()
        finally:
            resources.data.close()
            self.assertTrue(bridge.close())
        self.assertTrue(bridge.close())
        self.assertEqual(issuer.recv(1), b"")
        self.assertTrue(all(acquisition._closed_fd(fd) for fd in resources.numbers()))

    def test_monitor_checks_current_peer_and_deadline_on_both_sides_of_poll(self):
        for pins, remaining, observed, poll_count in (
            ((False,), 10, (0, 0, 0), 0),
            ((True,), None, (0, 0, 0), 0),
            ((True,), 10, None, 1),
            ((True, False), 10, (select.POLLIN, 0, 0), 1),
        ):
            with self.subTest(pins=pins, remaining=remaining, observed=observed):
                bridge, _, _, resources, _, _ = self.make_bridge()
                try:
                    with patch.object(type(bridge), "_monitor_pins_live", side_effect=pins), patch.object(
                        acquisition, "_remaining_poll_ms", return_value=remaining,
                    ), patch.object(acquisition._ControlNative, "poll_once", return_value=observed) as poll, patch.object(
                        type(bridge), "_handle_ready",
                    ) as handle:
                        self.assertFalse(bridge._monitor_step())
                    self.assertEqual(poll.call_count, poll_count)
                    handle.assert_not_called()
                finally:
                    resources.data.close()
                    self.assertTrue(bridge.close())

    def test_control_resources_require_distinct_pins_and_same_issuer(self):
        bridge, scope, _, resources, _, _ = self.make_bridge()
        try:
            for candidate in (
                resources.control_identity,
                replace(resources.data_identity, credentials=tuple(value + 1 for value in resources.data_identity.credentials)),
                replace(resources.data_identity, issuer_identity_sha256="0" * 64),
                replace(resources.data_identity, policy_sha256="0" * 64),
            ):
                with self.assertRaises(installed_client.OrdinaryInstalledClientRefused):
                    replace(resources, data_identity=candidate)
            with patch.object(type(resources.wake), "live", return_value=False):
                self.assertIsNone(bridge._endpoint())
            with patch.object(type(bridge), "_control_current", return_value=False):
                self.assertIsNone(bridge._endpoint())
            with patch.object(acquisition, "_socket_endpoint", side_effect=OSError):
                self.assertFalse(acquisition._pinned_socket(resources.control, resources.control_pin))
            finished = Mock(return_value=True)
            with patch.object(acquisition, "_boottime", return_value=scope.approval.deadline_boottime_ns):
                self.assertFalse(bridge._await(finished, scope.approval.deadline_boottime_ns))
            finished.assert_not_called()
        finally:
            resources.data.close()
            self.assertTrue(bridge.close())

    def test_monitor_challenge_and_close_have_their_own_deadlines(self):
        bridge, scope, _, resources, _, _ = self.make_bridge()
        try:
            self.assertFalse(bridge._monitor_pins_live())
            stamp = acquisition._boottime()
            self.assertEqual(bridge._monitor_deadline(), scope.approval.deadline_boottime_ns)
            self.assertIsNotNone(bridge._state.begin_pre(scope.approval, "37" * 32, stamp))
            self.assertLess(bridge._monitor_deadline(), scope.approval.deadline_boottime_ns)
            self.assertEqual(bridge._monitor_deadline(), bridge._state._cutoff)
            with patch.object(type(bridge), "_is_monitor", return_value=True), patch.object(
                acquisition._ControlNative, "receive_record", return_value=None,
            ) as receive:
                self.assertFalse(bridge._monitor_record())
                receive.assert_called_once()
            bridge._close_deadline = stamp + 1
            bridge._closing = True
            self.assertEqual(bridge._monitor_deadline(), stamp + 1)
            bridge._closing = False
        finally:
            resources.data.close()
            self.assertTrue(bridge.close())

    def test_monitor_owner_checks_precede_startup_and_failure_mutation(self):
        for owner, live, error in (
            ((False,), True, None),
            ((True, True), False, None),
            ((True, True, True), True, RuntimeError()),
            ((True, False, False), True, RuntimeError()),
            ((True, False, False), True, KeyboardInterrupt()),
        ):
            with self.subTest(owner=owner, live=live, error=type(error)):
                bridge, scope, _, resources, _, _ = self.make_bridge()
                try:
                    with patch.object(type(bridge), "_is_monitor", side_effect=owner), patch.object(
                        type(bridge), "_monitor_pins_live", return_value=live,
                    ) as pins, patch.object(type(bridge), "_monitor_step", side_effect=error) as step:
                        bridge._monitor_main()
                    self.assertEqual(pins.call_count, int(owner[0]))
                    self.assertEqual(step.call_count, int(owner[0] and live))
                    self.assertIs(scope.stop.is_set(), owner[-1])
                    self.assertIs(bridge._custody.quarantined, bool(error is not None and owner[-1]))
                finally:
                    resources.data.close()
                    self.assertIs(bridge.close(), not bridge._custody.quarantined)

    def test_monitor_events_only_allow_control_read_from_current_peer(self):
        bridge, _, _, resources, _, _ = self.make_bridge()
        try:
            with patch.object(type(bridge), "_monitor_record", return_value=True) as receive, patch.object(
                acquisition._ControlNative, "drain_wake", return_value=False,
            ) as drain:
                self.assertFalse(bridge._handle_ready((select.POLLIN, select.POLLIN, 0)))
                self.assertFalse(bridge._handle_ready((select.POLLHUP, 0, 0)))
                receive.assert_not_called()
                drain.assert_not_called()
                self.assertFalse(bridge._handle_ready((0, 0, select.POLLIN)))
                drain.assert_called_once_with(resources.wake.number)
                self.assertTrue(bridge._custody.quarantined)
                bridge._closing = True
                try:
                    self.assertTrue(bridge._handle_ready((select.POLLIN, 0, 0)))
                    receive.assert_not_called()
                finally:
                    bridge._closing = False
        finally:
            resources.data.close()
            self.assertFalse(bridge.close())

    def test_monitor_does_not_arm_before_quiet_control_recheck(self):
        for readiness, closing in ((None, False), ((select.POLLIN, 0, 0), False), ((0, 0, 0), True)):
            with self.subTest(readiness=readiness, closing=closing):
                bridge, scope, grant, resources, _, _ = self.make_bridge()
                try:
                    checked_at = acquisition._boottime()
                    armed_nonce = "37" * 32
                    self.assertIsNotNone(bridge._state.begin_pre(scope.approval, armed_nonce, checked_at))
                    fields = {
                        "version": 1, "kind": "current", "phase": "pre_transfer",
                        **{key: grant[key] for key in acquisition._LINEAGE},
                        "challenge_nonce": armed_nonce, "state_sequence": 5, "evaluated_boottime_ns": checked_at,
                        "lease_deadline_boottime_ns": grant["lease_deadline_boottime_ns"], "send_fence_id": "fence-fixture",
                    }
                    fields["send_fence_sha256"] = acquisition._expected_fence(grant, fields)
                    current = SimpleNamespace(payload=self.packet(acquisition._CURRENT, fields))
                    bridge._closing = closing
                    try:
                        with patch.object(type(bridge), "_is_monitor", return_value=True), patch.object(
                            type(bridge), "_monitor_pins_live", return_value=True,
                        ), patch.object(
                            acquisition._ControlNative, "receive_record", return_value=current,
                        ), patch.object(acquisition._ControlNative, "poll_once", return_value=readiness) as quiet, patch.object(
                            type(bridge), "_handle_ready", return_value=False,
                        ) as handle:
                            self.assertIs(bridge._monitor_record(), closing)
                        quiet.assert_called_once_with(bridge._watch(), 0)
                        self.assertEqual(handle.call_count, int(bool(readiness and any(readiness))))
                        self.assertIs(bridge._state.phase, acquisition._ControlPhase.PRE_CHALLENGING)
                    finally:
                        bridge._closing = False
                finally:
                    resources.data.close()
                    self.assertTrue(bridge.close())

    def test_creator_challenge_refuses_missing_nonce_and_uncertain_pinned_send(self):
        bridge, scope, _, resources, issuer, _ = self.make_bridge()
        try:
            with patch.object(bridge._native, "_send", return_value=-1) as send:
                with patch.object(acquisition.os, "getrandom", return_value=b"short"):
                    self.assertFalse(bridge._exchange(scope.approval, None))
                send.assert_not_called()

                self.assertFalse(bridge._exchange(scope.approval, None))
                send.assert_called_once()
                request = acquisition._decode_wire(acquisition._PRE_CHALLENGE, send.call_args.args[1])
                self.assertEqual(request["attempt_id"], scope.expected_attempt_id)
                self.assertFalse(bridge._exchange(scope.approval, None))
                send.assert_called_once()
        finally:
            resources.data.close()
            self.assertTrue(bridge.close())
        self.assertEqual(issuer.recv(1), b"")

    def test_creator_refuses_when_peer_or_control_queue_changes_after_confirmation(self):
        for endpoint_current in (False, True):
            with self.subTest(endpoint_current=endpoint_current):
                bridge, scope, _, resources, _, _ = self.make_bridge()
                try:
                    endpoint = (resources.data_pin.device, resources.data_pin.inode) if endpoint_current else None
                    with patch.object(type(bridge), "_begin_challenge", return_value=b"fixture"), patch.object(
                        bridge._native, "_send", return_value=len(b"fixture"),
                    ) as send, patch.object(type(bridge), "_await", return_value=True), patch.object(
                        type(bridge), "_endpoint", return_value=endpoint,
                    ), patch.object(acquisition._ControlNative, "poll_once", return_value=(select.POLLIN, 0, 0)) as poll:
                        self.assertFalse(bridge._exchange(scope.approval, None))
                        send.assert_called_once()
                        self.assertEqual(poll.call_count, int(endpoint_current))
                finally:
                    resources.data.close()
                    self.assertTrue(bridge.close())

    def test_creator_interrupted_challenge_preserves_signal_and_stops(self):
        for error in (RuntimeError("fixture"), KeyboardInterrupt("fixture")):
            with self.subTest(error_type=type(error)):
                bridge, scope, _, resources, issuer, _ = self.make_bridge()
                try:
                    self.assertTrue(bridge.start())
                    with patch.object(type(bridge), "_exchange", side_effect=error) as exchange:
                        if isinstance(error, KeyboardInterrupt):
                            with self.assertRaises(KeyboardInterrupt) as caught:
                                bridge.require_current(scope.approval)
                            self.assertIs(caught.exception, error)
                            self.assertTrue(error.__suppress_context__)
                        else:
                            with self.assertRaises(installed_client.OrdinaryInstalledClientRefused):
                                bridge.require_current(scope.approval)
                        self.assertTrue(scope.stop.is_set())
                        with self.assertRaises(installed_client.OrdinaryInstalledClientRefused):
                            bridge.require_current(scope.approval)
                        exchange.assert_called_once_with(scope.approval, None)
                finally:
                    resources.data.close()
                    self.assertTrue(bridge.close())
                self.assertEqual(issuer.recv(1), b"")

    def test_creator_challenge_cannot_clear_active_state_after_foreign_return(self):
        bridge, scope, _, resources, _, _ = self.make_bridge()
        creator_pid = os.getpid()

        def complete_off_creator(_bridge, _approval, _receipt):
            pid.return_value = creator_pid + 1
            return True

        try:
            bridge._started = True
            with patch.object(acquisition.os, "getpid", return_value=creator_pid) as pid, patch.object(
                type(bridge), "_exchange", autospec=True, side_effect=complete_off_creator,
            ) as exchange:
                with self.assertRaises(installed_client.OrdinaryInstalledClientRefused):
                    bridge.require_current(scope.approval)
                self.assertTrue(bridge._active)
                self.assertFalse(scope.stop.is_set())
                exchange.assert_called_once_with(bridge, scope.approval, None)
        finally:
            bridge._active = False
            resources.data.close()
            self.assertTrue(bridge.close())

    def test_monitor_start_uncertainty_quarantines_without_closing_known_descriptors(self):
        for error in (RuntimeError(), KeyboardInterrupt()):
            with self.subTest(error_type=type(error)):
                bridge, scope, _, resources, _, _ = self.make_bridge()
                with patch.object(bridge._monitor, "start", side_effect=error) as start:
                    if isinstance(error, KeyboardInterrupt):
                        with self.assertRaises(KeyboardInterrupt) as caught:
                            bridge.start()
                        self.assertIs(caught.exception, error)
                        self.assertTrue(caught.exception.__suppress_context__)
                    else:
                        self.assertFalse(bridge.start())
                    self.assertFalse(bridge.start())
                    start.assert_called_once()
                self.assertFalse(bridge.close())
                self.assertTrue(scope.stop.is_set())
                self.assertTrue(bridge._custody.quarantined)
                self.assertFalse(bridge.close())
                self.assertTrue(all(not acquisition._closed_fd(fd) for fd in resources.numbers()))

    def test_monitor_quarantines_unretired_data_endpoint_after_control_close(self):
        bridge, scope, _, resources, issuer, _ = self.make_bridge()
        self.assertTrue(bridge.start())
        self.assertFalse(bridge.close())
        self.assertTrue(scope.stop.is_set())
        self.assertTrue(bridge._custody.quarantined)
        self.assertEqual(issuer.recv(1), b"")
        self.assertTrue(acquisition._closed_fd(resources.control_pin.number))
        self.assertTrue(acquisition._closed_fd(resources.control_peer.number))
        self.assertTrue(acquisition._closed_fd(resources.wake.number))
        self.assertTrue(resources.data_pin.live())
        self.assertTrue(resources.data_peer.live())
        resources.data.close()
        self.assertFalse(bridge.close())
        self.assertTrue(resources.data_peer.live())

    def test_monitor_close_refuses_active_callback_without_retiring_resources(self):
        bridge, scope, _, resources, _, _ = self.make_bridge()
        try:
            bridge._active = True
            self.assertFalse(bridge.close())
            self.assertTrue(scope.stop.is_set())
            self.assertFalse(bridge._closing)
            self.assertTrue(all(not acquisition._closed_fd(fd) for fd in resources.numbers()))
        finally:
            bridge._active = False
            resources.data.close()
            self.assertTrue(bridge.close())
        self.assertTrue(all(acquisition._closed_fd(fd) for fd in resources.numbers()))

    def test_monitor_close_quarantines_lost_control_socket_or_wake_pin(self):
        for lost in ("control", "wake"):
            with self.subTest(lost=lost):
                bridge, scope, _, resources, _, _ = self.make_bridge()
                resources.data.close()
                if lost == "control":
                    resources.control.close()
                else:
                    os.close(resources.wake.number)
                with patch.object(acquisition, "_close_raw", wraps=acquisition._close_raw) as close_raw:
                    self.assertFalse(bridge.close())
                    self.assertTrue(bridge._custody.quarantined)
                    self.assertTrue(scope.stop.is_set())
                    expected = {resources.control_peer.number, resources.data_peer.number}
                    if lost == "control":
                        expected.add(resources.wake.number)
                    self.assertEqual({call.args[0] for call in close_raw.call_args_list}, expected)
                    self.assertEqual(close_raw.call_count, len(expected))
                    self.assertFalse(bridge.close())
                    self.assertEqual(close_raw.call_count, len(expected))

    def test_monitor_retains_custody_when_wake_confirmation_fails(self):
        for interruption in (None, KeyboardInterrupt("fixture wake interruption")):
            with self.subTest(interrupted=interruption is not None):
                bridge, scope, _, resources, _, _ = self.make_bridge()
                self.assertTrue(bridge.start())
                resources.data.close()
                wake_once = bridge._native.wake_once

                def wake_then_lose_confirmation(_native, fd):
                    self.assertTrue(wake_once(fd))
                    if interruption is not None:
                        raise interruption
                    return False

                with patch.object(acquisition._ControlNative, "wake_once", autospec=True,
                                  side_effect=wake_then_lose_confirmation) as wake_observation:
                    if interruption is None:
                        self.assertFalse(bridge.close())
                        self.assertTrue(all(acquisition._closed_fd(fd) for fd in resources.numbers()))
                    else:
                        with self.assertRaises(KeyboardInterrupt) as caught:
                            bridge.close()
                        self.assertIs(caught.exception, interruption)
                        self.assertTrue(interruption.__suppress_context__)
                        self.assertTrue(resources.control_pin.live())
                        self.assertTrue(resources.wake.live())
                    self.assertFalse(bridge.close())
                    wake_observation.assert_called_once_with(bridge._native, resources.wake.number)
                self.assertTrue(scope.stop.is_set())
                self.assertTrue(bridge._custody.quarantined)
                self.assertFalse(bridge._monitor.is_alive())

    def test_monitor_never_retires_without_verified_join(self):
        bridge, _, _, resources, _, _ = self.make_bridge()
        self.assertTrue(bridge.start())
        resources.data.close()
        with patch.object(bridge._monitor, "is_alive", return_value=True), patch.object(
            type(bridge), "_retire_control",
        ) as retire:
            self.assertFalse(bridge.close())
            self.assertTrue(bridge._custody.quarantined)
            self.assertTrue(resources.control_pin.live())
            self.assertTrue(resources.wake.live())
            retire.assert_not_called()
        self.assertFalse(bridge._monitor.is_alive())

    def test_monitor_foreign_close_unwind_preserves_signal_without_changing_custody(self):
        bridge, _, _, resources, _, _ = self.make_bridge()
        resources.data.close()
        creator_pid = os.getpid()
        interruption = KeyboardInterrupt()

        def interrupt_off_creator(_bridge):
            pid.return_value = creator_pid + 1
            raise interruption

        with patch.object(acquisition.os, "getpid", return_value=creator_pid) as pid, patch.object(
            type(bridge), "_retire_control", autospec=True, side_effect=interrupt_off_creator,
        ) as retire:
            with self.assertRaises(KeyboardInterrupt) as caught:
                bridge.close()
            self.assertIs(caught.exception, interruption)
            self.assertTrue(interruption.__suppress_context__)
            self.assertFalse(bridge._custody.quarantined)
            self.assertTrue(resources.control_pin.live())
            retire.assert_called_once_with(bridge)

    def test_monitor_body_hands_off_exact_interrupt_before_reraising(self):
        for interruption in (KeyboardInterrupt("fixture interrupt"), SystemExit("fixture exit")):
            with self.subTest(signal=type(interruption)):
                bridge, scope, _, resources, _, _ = self.make_bridge()
                try:
                    with patch.object(type(bridge), "_is_monitor", return_value=True), patch.object(
                        type(bridge), "_monitor_pins_live", return_value=True,
                    ), patch.object(type(bridge), "_monitor_step", side_effect=interruption):
                        with self.assertRaises(type(interruption)) as raised:
                            bridge._monitor_body()
                    self.assertIs(raised.exception, interruption)
                    self.assertTrue(scope.stop.is_set())
                    self.assertTrue(bridge._custody.quarantined)
                    with self.assertRaises(type(interruption)) as creator:
                        bridge.require_current(scope.approval)
                    self.assertIs(creator.exception, interruption)
                    with self.assertRaises(installed_client.OrdinaryInstalledClientRefused):
                        bridge.require_current(scope.approval)
                finally:
                    resources.data.close()
                    self.assertFalse(bridge.close())

    def test_monitor_interruption_reaches_creator_once_and_quarantines(self):
        bridge, scope, _, resources, issuer, _ = self.make_bridge()
        interruption = KeyboardInterrupt("private monitor interruption")
        try:
            with patch.object(bridge._native, "_recvmsg", side_effect=interruption) as receive, patch(
                "threading.excepthook",
            ) as unhandled:
                self.assertTrue(bridge.start())
                issuer.sendall(self.stop_packet(5, "0" * 64))
                self.assertTrue(scope.stop.wait(1))
                with self.assertRaises(KeyboardInterrupt) as raised:
                    bridge.require_current(scope.approval)
                self.assertIs(raised.exception, interruption)
                self.assertTrue(interruption.__suppress_context__)
                with self.assertRaises(installed_client.OrdinaryInstalledClientRefused):
                    bridge.require_current(scope.approval)
                receive.assert_called_once()
        finally:
            resources.data.close()
            self.assertFalse(bridge.close())
        self.assertFalse(bridge._monitor.is_alive())
        unhandled.assert_not_called()
        self.assertTrue(all(acquisition._closed_fd(fd) for fd in resources.numbers()))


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
            confirm_transfer=Mock(return_value=None),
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

    def test_confirmation_uses_the_yielded_receipt_in_the_open_parent_context(self):
        driver, owner, scope, completion, peer = self.make_driver()
        actual = parent_entry._ProtectedParentEntryAttempt.transfer
        events = []
        yielded = []

        @contextmanager
        def record_parent(attempt, argv):
            with actual(attempt, argv) as receipt:
                events.append("yielded")
                yielded.append(receipt)
                yield receipt
            events.append("closed")

        def confirm(approval, receipt):
            self.assertIs(approval, scope.approval)
            self.assertIs(receipt, yielded[0])
            self.assertGreaterEqual(scope.connection.fileno(), 0)
            events.append("transfer_confirmed")

        def observe(receipt, *, invocation_sha256):
            self.assertIs(receipt, yielded[0])
            self.assertEqual(invocation_sha256, scope.invocation_sha256)
            self.assertGreaterEqual(scope.connection.fileno(), 0)
            events.append("terminal_observed")
            return completion

        owner.confirm_transfer.side_effect = confirm
        owner.observe_terminal.side_effect = observe
        owner.confirm_terminal.side_effect = lambda _: events.append("terminal_confirmed")
        with patch.object(parent_entry._ProtectedParentEntryAttempt, "transfer", record_parent):
            self.assertIs(self.run_driver(driver), installed_client._InstalledOutcome.COMPLETED)
        self.assertEqual(
            events, ["yielded", "transfer_confirmed", "terminal_observed", "terminal_confirmed", "closed"],
        )
        owner.require_current.assert_called_once_with(scope.approval)
        owner.confirm_transfer.assert_called_once_with(scope.approval, yielded[0])
        owner.confirm_terminal.assert_called_once_with(completion)
        self.assertEqual(scope.connection.fileno(), -1)
        self.assertEqual(peer.recv(128), encode_ordinary_launch_intent(scope.approval.intent))
        self.assertEqual(peer.recv(128), b"")

    def test_confirmation_refusal_after_send_is_transfer_uncertain(self):
        driver, owner, scope, _, peer = self.make_driver()
        owner.confirm_transfer.side_effect = parent_entry.OrdinaryParentEntryRefused()
        self.assert_installed_error(
            installed_client.OrdinaryInstalledClientTransferUncertain, self.run_driver, driver,
        )
        owner.require_current.assert_called_once_with(scope.approval)
        owner.confirm_transfer.assert_called_once()
        owner.observe_terminal.assert_not_called()
        owner.confirm_terminal.assert_not_called()
        self.assertEqual(peer.recv(128), encode_ordinary_launch_intent(scope.approval.intent))
        self.assertEqual(peer.recv(128), b"")
        self.assertEqual(scope.connection.fileno(), -1)
        self.assert_installed_error(installed_client.OrdinaryInstalledClientRefused, driver.run, ())
        owner.confirm_transfer.assert_called_once()

    def test_confirmation_cannot_reenter_pretransfer_currentness(self):
        driver, owner, scope, _, peer = self.make_driver()

        def reenter(approval, _receipt):
            return driver._guarded_require_current(approval)

        owner.confirm_transfer.side_effect = reenter
        self.assert_installed_error(
            installed_client.OrdinaryInstalledClientTransferUncertain, self.run_driver, driver,
        )
        owner.require_current.assert_called_once_with(scope.approval)
        owner.confirm_transfer.assert_called_once()
        owner.observe_terminal.assert_not_called()
        self.assertEqual(peer.recv(128), encode_ordinary_launch_intent(scope.approval.intent))
        self.assertEqual(peer.recv(128), b"")
        self.assertEqual(scope.connection.fileno(), -1)

    def test_stopped_or_crossed_yield_refuses_before_confirmation(self):
        actual = parent_entry._ProtectedParentEntryAttempt.transfer
        for stop_after_yield in (True, False):
            with self.subTest(stop_after_yield=stop_after_yield):
                driver, owner, scope, _, peer = self.make_driver()

                @contextmanager
                def yield_changed(attempt, argv):
                    with actual(attempt, argv) as receipt:
                        if stop_after_yield:
                            scope.stop.set()
                            yield receipt
                        else:
                            yield replace(receipt, approval_sha256="1" * 64)

                with patch.object(parent_entry._ProtectedParentEntryAttempt, "transfer", yield_changed):
                    self.assert_installed_error(
                        installed_client.OrdinaryInstalledClientTransferUncertain, self.run_driver, driver,
                    )
                owner.require_current.assert_called_once_with(scope.approval)
                owner.confirm_transfer.assert_not_called()
                owner.observe_terminal.assert_not_called()
                self.assertEqual(peer.recv(128), encode_ordinary_launch_intent(scope.approval.intent))
                self.assertEqual(peer.recv(128), b"")
                self.assertEqual(scope.connection.fileno(), -1)

    def test_refused_terminal_maps_to_generic_status_without_reopening(self):
        driver, _, _, _, peer = self.make_driver(status="refused")
        outcome = self.run_driver(driver)
        self.assertIs(outcome, installed_client._InstalledOutcome.REFUSED)
        self.assertEqual(installed_client._terminal_exit_status(outcome), 64)
        self.assertEqual(peer.recv(128), encode_ordinary_launch_intent(parse_ordinary_launch_args(())))
        self.assertEqual(peer.recv(128), b"")
        self.assert_installed_error(installed_client.OrdinaryInstalledClientRefused, driver.run, ())

    def test_guarded_final_close_separates_terminal_refusal_from_lost_custody(self):
        for disposition in ("normal", "stop", "expired", "stop_during_readback", "unknown"):
            with self.subTest(disposition=disposition):
                self.clock.return_value = 100
                _, owner, scope, completion, peer = self.make_driver()
                retirement = SimpleNamespace(
                    check_connection=Mock(return_value=True),
                    change_sender=Mock(return_value=True),
                    close_sender=Mock(),
                    close_parent=Mock(),
                    socket_closed=Mock(return_value=disposition != "unknown"),
                    normally_retired=Mock(),
                )
                scope = replace(scope, data_retirement=retirement)
                driver = installed_client._InstalledOrdinaryClient(scope, owner)

                def close_parent(connection, approval, receipt, exited_normally):
                    owner.confirm_terminal.assert_called_once_with(completion)
                    self.assertIs(driver._phase, installed_client._Phase.RETIRING)
                    self.assertIs(connection, scope.connection)
                    self.assertIs(approval, scope.approval)
                    self.assertIs(receipt, owner.observe_terminal.call_args.args[0])
                    self.assertIs(exited_normally, True)
                    if disposition == "stop":
                        scope.stop.set()
                    elif disposition == "expired":
                        self.clock.return_value = self.deadline
                    connection.close()
                    return True

                def normally_retired(_connection):
                    if disposition == "stop_during_readback":
                        scope.stop.set()
                        return True
                    return not scope.stop.is_set() and self.clock.return_value < self.deadline

                retirement.close_parent.side_effect = close_parent
                retirement.normally_retired.side_effect = normally_retired
                if disposition == "normal":
                    self.assertIs(self.run_driver(driver), installed_client._InstalledOutcome.COMPLETED)
                elif disposition == "unknown":
                    self.assert_installed_error(
                        installed_client.OrdinaryInstalledClientCloseUncertain, self.run_driver, driver,
                    )
                    retirement.normally_retired.assert_not_called()
                else:
                    self.assert_installed_error(
                        installed_client.OrdinaryInstalledClientTerminalUncertain, self.run_driver, driver,
                    )

                retirement.close_parent.assert_called_once()
                retirement.close_sender.assert_not_called()
                self.assertEqual(scope.connection.fileno(), -1)
                self.assertEqual(peer.recv(128), encode_ordinary_launch_intent(scope.approval.intent))
                self.assertEqual(peer.recv(128), b"")
                self.assertIs(
                    driver._phase,
                    installed_client._Phase.QUARANTINED if disposition == "unknown" else installed_client._Phase.CLOSED,
                )
                self.assertIs(driver._scope, scope if disposition == "unknown" else None)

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


class _FullTextReturnFixture:
    prompt = "Reply with exactly: ok"

    def clock(self):
        self.tick += 1
        return composer._BootMoment(self.tick, "test-boot", "resume-a")

    @staticmethod
    def native_frames(kind, session, correlation, model, answer, fault):
        if kind == "google":
            delta = {"jsonrpc": "2.0", "method": "session/update", "params": {
                "sessionId": session, "update": {"sessionUpdate": "agent_message_chunk",
                                                 "content": {"type": "text", "text": answer}},
            }}
            terminal = {"jsonrpc": "2.0", "id": 4 if fault == "id" else 3, "result": {
                "stopReason": "end_turn", "usage": {"inputTokens": 2, "outputTokens": 1, "totalTokens": 3},
            }}
        else:
            route = {"session": session, "challenge": correlation, "model": model}
            delta = {"type": "delta", **route, "role": "assistant", "text": answer}
            terminal = {"type": "result", **route, "stop": "end_turn", "tool_calls": int(fault == "tool"),
                        "input_tokens": 2, "output_tokens": 2 if fault == "usage" else 1}
        frames = (delta,) if fault == "incomplete" else (delta, terminal)
        if fault == "extra":
            frames += (delta,)
        return tuple(json.dumps(frame, separators=(",", ":")).encode() + b"\n" for frame in frames)

    def decode_reply(self, kind, answer, fault):
        model = self.held.binding.model
        frames = self.native_frames(kind, self.session, self.correlation, model, answer, fault)
        transcript = b"".join(frames)
        if kind == "google":
            reply = collect_reply(transcript, session_id=self.session, prompt_limit=4, output_limit=4)
            total = json.loads(frames[-1])["result"]["usage"]["totalTokens"]
        else:
            reply = read_native_turn(iter(frames), session=self.session, challenge=self.correlation,
                                     model=model, max_input=4, max_output=4)
            total = None
            self.assertEqual(reply.terminal_digest, sha256(frames[-1]).hexdigest())
        terminal = text_result._TerminalResult(
            "native-terminal", sha256(transcript).hexdigest(), sha256(frames[-1]).hexdigest(),
        )
        usage = text_result._TextUsage("tokens", reply.input_tokens, reply.output_tokens, total)
        observed = text_result._ObservedTextResult(
            self.scope, "native-observer", terminal, self.clock(), True, 1, 0, 0, 0, 0, 0,
            reply.text.encode(), usage,
        )
        return reply, text_result._NativeTextResult(self.session, self.correlation, observed, self.packet)

    def charge_inputs(self, fault=None):
        raw = self.archive.witness_file.read_bytes()
        head = self.archive.witness.readback()
        intent, scope, recorded = self.archive.intent, self.scope, self.recorded
        limits = self.archive.authority.limits
        journal = charged_candidate._ActiveJournalReadback(
            recorded.pool, intent.cohort, sha256(raw).hexdigest(), sha256(raw[len(self.archive.base):]).hexdigest(),
        )
        debit = OutstandingDebit(intent.operation, recorded.pool.epoch, intent.attempts, intent.reserved_usage, True)
        snapshot = replace(self.archive.snapshot, binding=recorded.pool, outstanding=(debit,))
        held = charged_candidate._HeldCharge(
            self.receipt, recorded, intent, head, journal, snapshot, limits, self.archive.authority.rule_limits,
            "charge-observer", "fallback-free-response", "tokens",
        )
        charge_scope = charged_candidate._ChargeScope(
            scope.binding, scope.owner, scope.holder, scope.attempt, scope.endpoint_commitment,
            scope.worker_transfer_commitment, scope.first_write_receipt, scope.application_request_sha256,
            scope.operation, scope.reservation_commit, recorded.pool, journal.file_sha256, journal.frame_sha256,
        )
        # The usage observer's evidence is independent of both reply decoders.
        bill = json.loads(b'{"input":2,"output":1,"attempts":1,"association":"fallback-free-response"}')
        reported = self.app.observed.usage
        self.assertEqual((bill["input"], bill["output"]), (reported.input_count, reported.output_count))
        self.assertEqual(bill["association"], self.app.response_association)
        usage = charged_candidate._ChargedUsage(
            charge_scope, "charge-observer", bill["association"], "tokens", bill["attempts"],
            bill["input"] + bill["output"], self.app.observed.terminal.terminal_sha256,
        )
        if fault == "amount":
            usage = replace(usage, usage=5)
        if fault == "identity":
            usage = replace(usage, scope=replace(charge_scope, attempt="crossed-attempt"))
        if fault == "journal":
            held = replace(held, journal=replace(journal, frame_sha256=sha256(b"prior frame").hexdigest()))
        return held, usage, raw

    def decode_http_sse(self, raw):
        headers, chunks = raw.split(b"\r\n\r\n", 1)
        self.assertTrue(headers.startswith(b"HTTP/1.1 200 OK\r\n"))
        self.assertIn(b"transfer-encoding: chunked", headers.lower())
        payload = b""
        while chunks != b"0\r\n\r\n":
            count, chunks = chunks.split(b"\r\n", 1)
            size = int(count, 16)
            self.assertGreater(size, 0)
            self.assertEqual(chunks[size:size + 2], b"\r\n")
            payload += chunks[:size]
            chunks = chunks[size + 2:]
        self.assertTrue(payload.endswith(b"\n\n"))
        frames = []
        for frame in payload[:-2].split(b"\n\n"):
            event, data = frame.split(b"\n")
            self.assertTrue(event.startswith(b"event: "))
            self.assertTrue(data.startswith(b"data: "))
            value = json.loads(data[6:])
            self.assertEqual(event[7:].decode(), value["type"])
            frames.append(value)
        return frames

    def assert_stock_reply(self, raw):
        frames = self.decode_http_sse(raw)
        self.assertEqual([frame["type"] for frame in frames], [
            "response.created", "response.output_item.added", "response.content_part.added",
            "response.output_text.delta", "response.output_text.done", "response.content_part.done",
            "response.output_item.done", "response.completed",
        ])
        head, added, _, delta, done, part, item, completed = frames
        response = completed["response"]
        message, = response["output"]
        content, = message["content"]
        self.assertEqual(response["id"], head["response"]["id"])
        self.assertEqual(response["model"], self.held.binding.model)
        self.assertEqual(response["status"], "completed")
        self.assertEqual((delta["delta"], done["text"], part["part"]["text"], content["text"]), ("ok",) * 4)
        self.assertEqual({added["item"]["id"], delta["item_id"], done["item_id"], item["item"]["id"]},
                         {message["id"]})
        self.assertEqual((message["role"], message["type"], content["type"]), ("assistant", "message", "output_text"))
        self.assertEqual(response["usage"], {"input_tokens": 2, "output_tokens": 1, "total_tokens": 3})


class OrdinaryFullTextReturnTests(_FullTextReturnFixture, _HandoffFixture, _FirstWriteFixture, unittest.TestCase):
    def open_worker(self, kind):
        _, _, _, approval = self.make_case(kind, DiscoveryUiMode.FULL)
        self.binding = replace(self.binding, scoped_id=approval.binding.scoped_id,
                               worker_incarnation=approval.binding.worker_incarnation)
        self.listener.close()
        port = self.binding.listening_port
        identity = _tcp_identity(self.accepted, port)
        request = self.wire(self.request_body())
        self.worker.sendall(request)
        with ThreadPoolExecutor(max_workers=1) as pool:
            relayed = pool.submit(
                send_original_worker, self.relay, self.accepted, self.binding, self.key, deadline=self.deadline,
            )
            peer = self.enterContext(self.receive())
            relayed.result(timeout=3)
        self.assertEqual(self.accepted.fileno(), -1)
        self.assertFalse(os.get_inheritable(peer.fileno()))
        self.assertEqual(_tcp_identity(peer, port), identity)
        peer.setblocking(False)
        self.original = OriginalWorker(peer, port, identity)
        raw = self.original.read_request(self.deadline, self.original.checkpoint)
        self.assertEqual(raw, request)
        self.assertFalse(select.select([peer], [], [], 0)[0])
        transfer_record = [self.binding.scoped_id, self.binding.worker_incarnation, self.binding.relay_incarnation,
                           "transfer-a", RELAY_PORT_MIN, port, *identity, sha256(raw).hexdigest()]
        self.transfer = self.commitment(b"fixture-original-worker-v1", transfer_record)
        self.identity = identity
        return raw

    @staticmethod
    def commitment(domain, record):
        payload = json.dumps(record, sort_keys=True, ensure_ascii=True, separators=(",", ":")).encode("ascii")
        return sha256(domain + b"\0" + payload + b"\n").hexdigest()

    def write(self, kind):
        self.tick = 320
        raw = self.open_worker(kind)
        operation = sha256(b"fixture Full fixed-ok operation").hexdigest()
        case, held, offer, observed, outer, archive, effects, releases, _ = self.make_write(
            kind, mode=DiscoveryUiMode.FULL, raw=raw, operation=operation,
            transfer_commitment=self.transfer, clock=self.clock, cutoff=2000,
        )
        self.held, self.archive, self.effects = held, archive, effects
        self.committed = None
        self.delivered = False
        records = []
        record_possible_send = reservation.record_possible_send

        def observe_reservation(loan, intent, wire):
            recorded = record_possible_send(loan, intent, wire)
            records.append(recorded)
            return recorded

        with outer, patch.object(reservation, "record_possible_send", observe_reservation):
            self.receipt = case.dispatch.write_first(held, offer, observed)
        self.assertEqual(effects, [offer.packet])
        self.assertEqual(releases, [True])
        self.assertEqual(archive.witness.phases.count("complete"), 1)
        self.recorded, = records
        acceptance = held.ports.observe_acceptance()
        key = active_turn._TurnKey(
            held.binding, held.owner_instance, held.holder, held.attempt, held.grant_commitment,
            held.endpoint_commitment,
        )
        spend = archive.witness.head.commit_id
        first_write = first_dispatch._first_write_acceptance_receipt(acceptance)
        self.accepted = active_turn._AcceptedSpend(key, spend, first_write, sha256(effects[0]).hexdigest(),
                                                   acceptance.accepted_at)
        self.scope = text_result._ResultScope(
            held.binding, held.owner_instance, held.holder, held.attempt, operation, spend, first_write,
            self.accepted.provider_application_sha256, self.transfer, held.endpoint_commitment,
        )
        receipt = self.receipt
        self.assertIs(receipt.recorded_reservation, self.recorded)
        self.assertEqual(
            (receipt.binding, receipt.owner_instance, receipt.holder, receipt.attempt, receipt.operation,
             receipt.grant_commitment, receipt.endpoint_commitment, receipt.original_worker_transfer_commitment,
             receipt.durable_spend_receipt, receipt.first_write_receipt, receipt.provider_application_sha256,
             receipt.accepted_at),
            (key.binding, key.owner, key.holder, key.attempt, operation, key.grant_commitment,
             key.endpoint_commitment, self.transfer, spend, first_write,
             self.accepted.provider_application_sha256, acceptance.accepted_at),
        )
        self.assertEqual(case.composed.selection.context.placement.ui_mode, DiscoveryUiMode.FULL)
        self.assertEqual((receipt.binding.scoped_id, receipt.binding.worker_incarnation),
                         (self.binding.scoped_id, self.binding.worker_incarnation))
        self.assertEqual(held.transfer_commitment, self.transfer)
        self.session, self.correlation = ("session-a", "3") if kind == "google" else ("1" * 32, "2" * 32)
        self.packet = sha256(self.native_wire(kind, b"Reply with exactly: ok")).hexdigest()
        self.assertEqual(held.local_handoffs[-1], self.packet)
        expected = self.commitment(b"ordinary-initial-native-return-v1", [
            kind, key.holder, key.attempt, operation, self.transfer, self.session, self.correlation, self.packet,
        ])
        self.assertEqual(receipt.native_return_sha256, expected)

    def observe_result(self, kind, answer="ok", fault=None):
        # Separate fixture records represent independent producers.
        application_wire = b'{"reply":"ok","input":2,"output":1,"siblings":0,"terminal":"app-terminal"}'
        application = json.loads(application_wire)
        self.assertEqual(application["siblings"], 0)
        app_digest = sha256(application_wire).hexdigest()
        terminal = text_result._TerminalResult(application["terminal"], app_digest, app_digest)
        retired = Event()

        def observe(key, ordinal):
            self.assertEqual(key, self.accepted.key)
            self.assertTrue(self.held.grant_fence.locked())
            state = active_turn._ObservedState
            # This fixture owner has only these two observations and no second child.
            self.assertIn(ordinal, (1, 2))
            if ordinal == 1:
                return active_turn._TurnObservation(self.accepted, ordinal, state.ACTIVE, self.clock(), None)
            self.assertTrue(retired.is_set())
            independently_seen = active_turn._Terminal("app-terminal", sha256(application_wire).hexdigest())
            return active_turn._TurnObservation(self.accepted, ordinal, state.TERMINAL, self.clock(), independently_seen)

        with self.held.grant_fence:
            view = active_turn._open_active_turn(
                self.accepted, cutoff=self.held.cutoff, stop=self.held.stop, clock=self.clock, observe=observe,
            )
        self.addCleanup(view.close)
        require_total = kind == "google"
        observed = text_result._ObservedTextResult(
            self.scope, "app-observer", terminal, self.clock(), True, 1, 0, 0, 0, 0, 0,
            application["reply"].encode(), text_result._TextUsage("tokens", application["input"],
                                                                   application["output"], 3 if require_total else None),
        )
        self.app = text_result._ApplicationTextResult("fallback-free-response", observed)
        self.reply, native = self.decode_reply(kind, answer, fault)
        retired.set()  # Complete native transcript and disposable synthetic holder/peer.
        with self.held.grant_fence:
            terminal_input = "crossed-terminal" if fault == "terminal" else terminal.terminal_id
            view.confirm_terminal(self.accepted.key, active_turn._Terminal(terminal_input, app_digest))
            with self.assertRaisesRegex(ProviderIntegrityError, "^ordinary_active_turn_refused$"):
                view.check(self.accepted.key)
        origin = text_result._HeldTextResultOrigin(
            self.receipt, self.recorded, self.accepted, self.transfer, self.held.cutoff, "app-observer",
            "fallback-free-response", "native-observer", self.session, self.correlation,
            text_result._UsagePolicy("tokens", 4, 4, require_total), self.held.local_handoffs[-1],
        )
        if fault == "crossed":
            claims = {"holder_session": "session-b"} if kind == "google" else {"prompt_correlation": "3" * 32}
            origin, native = replace(origin, **claims), replace(native, **claims)
        return text_result._match_initial_text_result(origin, self.app, native, self.clock())

    def charge(self, fault=None):
        case = _PublicationCase(self, inputs=self.charge_inputs(fault), clock=self.clock)
        self.publication = case
        if fault == "history":
            case.history_observation["terminal_attribution"] = sha256(b"crossed terminal").hexdigest()
        if fault == "sync":
            case.faults[("sync", 44, "recorded")] = False
        if fault == "exchange":
            case.faults[("exchange", "exchange_armed")] = (True, OSError("uncertain exchange"))
        if fault == "committed readback":
            case.faults[("advance", "committed")] = (False, True)
        evidence = case.attempt(cutoff=self.held.cutoff).run()
        readback = case.read()
        pair = case.inspect(case.fds, ("exposure.lock", reservation._JOURNAL, "ordinary-exposure-next-v1.jsonl"),
                            131_073)
        self.assertEqual(case.phase(readback), "committed")
        self.assertEqual(evidence.witness_commit, readback.history[-1].commit)
        self.assertEqual(readback.transition.receipt.operation, self.held.operation)
        self.assertEqual(readback.transition.terminal_attribution, self.app.observed.terminal.terminal_sha256)
        self.assertEqual(evidence.operation, self.held.operation)
        self.assertEqual(evidence.terminal_charge, readback.transition.terminal_charge)
        self.assertEqual(evidence.terminal_charge, case.candidate.terminal_charge_commitment)
        self.assertEqual(evidence.after, case.candidate.after)
        self.assertEqual((evidence.active, evidence.retained), (pair.active, pair.stage))
        self.assertEqual((evidence.active, evidence.retained),
                         (case.transition.new.identity, case.transition.old.identity))
        self.assertEqual(case.exchange_count, 1)
        effects = [entry for entry in case.trace if entry[0] in {"sync", "exchange"}]
        self.assertEqual(effects, [("sync", 44, "recorded"), ("sync", 41, "recorded"), ("exchange", "exchange_armed"),
                                   ("sync", 44, "exchange_armed-inspection"), ("sync", 41, "exchange_armed-inspection")])
        self.assertEqual(sha256(pair.new_bytes).hexdigest(), case.candidate.base_sha256)
        successor = json.loads(pair.new_bytes)
        self.assertEqual(successor["outstanding"], [])
        debit, = successor["settled"]
        self.assertEqual((debit["operation"], debit["outcome"], debit["attempts"], debit["usage"]),
                         (self.held.operation, "verified_charged", 1, 3))
        self.committed = readback

    def require_delivery_current(self, worker):
        moment = self.clock()
        cutoff = self.held.cutoff
        if not (worker is self.original and self.held.transfer_commitment == self.transfer
                and not self.held.stop.is_set() and moment.nanoseconds < cutoff.nanoseconds
                and moment.boot_id == cutoff.boot_id and moment.resume_epoch == cutoff.resume_epoch
                and time.monotonic() < min(self.deadline, self.held.grant._deadline)
                and self.committed is not None and self.publication.read() is self.committed
                and self.publication.active_new):
            raise StreamAborted("fixture_delivery_currentness")
        try:
            self.assertEqual(self.held.fence_current(), self.receipt.binding)
        except ProviderIntegrityError:
            raise StreamAborted("fixture_delivery_currentness") from None

    def require_unspent_delivery(self, worker):
        self.require_delivery_current(worker)
        if self.delivered:
            raise StreamAborted("fixture_delivery_spent")
        worker.checkpoint()
        self.assertFalse(select.select([self.worker], [], [], 0)[0])

    def deliver(self, kind, result, worker=None, *, stop_after_burn=False):
        if worker is None:
            worker = self.original
        with self.held.grant_fence:
            self.require_unspent_delivery(worker)
        self.assertIs(result.receipt, self.receipt)
        self.assertEqual((result.text_size, result.text_sha256, self.reply.text.encode()),
                         (2, sha256(b"ok").hexdigest(), b"ok"))
        model = self.held.binding.model
        if kind == "google":
            encoder = SimpleNamespace(_binding=SimpleNamespace(model=model))
            wire, usage = SyntheticGoogleTurn._encode_reply(encoder, self.reply)
            self.assertEqual(usage, (2, 1, 3))
        else:
            wire = render_stock_reply(self.reply, response_id="3" * 32, model=model)
        self.rendered = wire
        expected = len(wire), sha256(wire).hexdigest()
        with self.held.grant_fence:
            self.require_unspent_delivery(worker)
            self.delivered = True
        if stop_after_burn:
            self.held.stop.set()
        # The submit method acquires the same fence per slice. The inter-slice
        # wait checkpoint also checks the fence, so it needs a separate wrapper.
        fence = self.held.grant_fence
        inside_fence = False

        @contextmanager
        def submission_fence():
            nonlocal inside_fence
            with fence:
                inside_fence = True
                try:
                    yield
                finally:
                    inside_fence = False

        def checkpoint():
            if inside_fence:
                self.require_delivery_current(worker)
            else:
                with fence:
                    self.require_delivery_current(worker)

        sent = worker.submit(wire, deadline=self.deadline, fence=submission_fence, checkpoint=checkpoint)
        with fence:
            self.require_delivery_current(worker)
            worker.verify_submitted_socket()
            self.assertEqual((sent.worker_cookie, sent.worker_peer_port), self.identity)
            self.assertEqual((sent.byte_count, sent.sha256), expected)
        return sent

    def worker_readback(self):
        self.original.close()
        with self.worker.makefile("rb") as output:
            raw = output.read(65_537)
            self.assertLessEqual(len(raw), 65_536)
            self.assertEqual(output.read(1), b"")
        return raw

    def run_full_case(self, kind):
        self.write(kind)
        result = self.observe_result(kind)
        self.charge()
        sent = self.deliver(kind, result)
        raw = self.worker_readback()
        self.assertEqual((len(raw), sha256(raw).hexdigest()), (sent.byte_count, sent.sha256))
        self.assert_stock_reply(raw)
        self.assertEqual(len(self.effects), 1)

    def test_google_full_settles_and_replies_on_original_worker(self):
        self.run_full_case("google")

    def test_claude_full_settles_and_replies_on_original_worker(self):
        self.run_full_case("claude")

    def test_wrong_native_reply_leaves_charge_committed_without_delivery(self):
        self.write("google")
        with self.assertRaisesRegex(ProviderIntegrityError, "^ordinary_text_result_refused$"):
            self.observe_result("google", "no")
        self.charge()
        self.assertEqual(self.worker_readback(), b"")
        self.assertEqual(len(self.effects), 1)

    def assert_crossed_return_withheld(self, kind):
        self.write(kind)
        with self.assertRaisesRegex(ProviderIntegrityError, "^ordinary_text_result_refused$"):
            self.observe_result(kind, fault="crossed")
        self.assertEqual(self.worker_readback(), b"")
        self.assertEqual(len(self.effects), 1)

    def test_crossed_google_session_emits_nothing(self):
        self.assert_crossed_return_withheld("google")

    def test_crossed_claude_challenge_emits_nothing(self):
        self.assert_crossed_return_withheld("claude")

    def test_stale_or_foreign_owner_cannot_render_after_charge(self):
        self.write("google")
        result = self.observe_result("google")
        self.charge()
        with patch.object(first_dispatch, "getpid", return_value=os.getpid() + 1):
            with self.assertRaisesRegex(StreamAborted, "^fixture_delivery_currentness$"):
                self.deliver("google", result)
        self.tick = self.held.cutoff.nanoseconds - 1
        self.assert_delivery_stays_closed("google", result)
        self.assertFalse(hasattr(self, "rendered"))

    def test_stop_after_delivery_burn_writes_nothing_and_cannot_retry(self):
        self.write("claude")
        result = self.observe_result("claude")
        self.charge()
        with patch.object(self.original, "_send", wraps=self.original._send) as send:
            with self.assertRaises(StreamAborted):
                self.deliver("claude", result, stop_after_burn=True)
            self.assertTrue(self.delivered)
            # Even if STOP were incorrectly cleared, the opportunity stays spent.
            self.held.stop.clear()
            with self.assertRaisesRegex(StreamAborted, "^fixture_delivery_spent$"):
                self.deliver("claude", result)
            send.assert_not_called()
        self.assertEqual(self.worker_readback(), b"")
        self.assertEqual(len(self.effects), 1)

    def test_partial_send_and_stop_leave_only_the_prefix(self):
        self.write("google")
        result = self.observe_result("google")
        self.charge()
        send = self.original._send

        def short_send(view):
            count = send(view[:13])
            self.assertEqual(count, 13)
            self.held.stop.set()
            return count

        with patch.object(self.original, "_send", side_effect=short_send) as write_slice:
            with self.assertRaises(StreamAborted):
                self.deliver("google", result)
            write_slice.assert_called_once()
        self.assertEqual(self.worker_readback(), self.rendered[:13])
        self.assertEqual(len(self.effects), 1)

    def test_wrong_worker_receives_no_reply(self):
        self.write("claude")
        result = self.observe_result("claude")
        self.charge()
        sibling = _HandoffFixture()
        sibling.addCleanup = self.addCleanup
        sibling.setUp()
        port = sibling.binding.listening_port
        sibling.accepted.setblocking(False)
        other = OriginalWorker(sibling.accepted, port, _tcp_identity(sibling.accepted, port))
        sibling.worker.sendall(self.wire(self.request_body()))
        self.assertEqual(other.read_request(sibling.deadline, other.checkpoint), self.wire(self.request_body()))
        with self.assertRaisesRegex(StreamAborted, "^fixture_delivery_currentness$"):
            self.deliver("claude", result, other)
        other.close()
        self.assertEqual(sibling.worker.recv(1), b"")
        self.assertEqual(self.worker_readback(), b"")


    def assert_delivery_stays_closed(self, kind, result):
        with patch.object(self.original, "_send", wraps=self.original._send) as send:
            with self.assertRaisesRegex(StreamAborted, "^fixture_delivery_currentness$"):
                self.deliver(kind, result)
            send.assert_not_called()
        self.assertFalse(self.delivered)
        self.assertEqual(self.worker_readback(), b"")
        self.assertEqual(len(self.effects), 1)

    def test_missing_or_invalid_charge_cannot_unlock_delivery(self):
        self.write("google")
        result = self.observe_result("google")
        for fault in ("amount", "identity", "journal"):
            with self.subTest(fault=fault):
                with self.assertRaisesRegex(ProviderIntegrityError, "^ordinary_charged_candidate_refused$"):
                    self.charge(fault)
        self.assert_delivery_stays_closed("google", result)

    def test_ambiguous_publication_cannot_unlock_delivery(self):
        self.write("claude")
        result = self.observe_result("claude")
        for fault, expected_exchanges in (("history", 0), ("sync", 0), ("exchange", 1), ("committed readback", 1)):
            with self.subTest(fault=fault):
                with self.assertRaisesRegex(ProviderIntegrityError, "^ordinary_charge_publication_refused$"):
                    self.charge(fault)
                self.assertEqual(self.publication.exchange_count, expected_exchanges)
                self.assertIsNone(self.committed)
        self.assert_delivery_stays_closed("claude", result)

    def test_failed_final_socket_readback_remains_spent_after_charge_recovery(self):
        self.write("google")
        result = self.observe_result("google")
        self.charge()
        with patch.object(self.original, "verify_submitted_socket", side_effect=StreamAborted("lost readback")):
            with self.assertRaisesRegex(StreamAborted, "lost readback"):
                self.deliver("google", result)
        recovered = self.publication.attempt(cutoff=self.held.cutoff).run()
        self.assertEqual(recovered.witness_commit, self.committed.history[-1].commit)
        self.assertEqual(self.publication.exchange_count, 1)
        with self.assertRaisesRegex(StreamAborted, "^fixture_delivery_spent$"):
            self.deliver("google", result)
        self.assertEqual(self.worker_readback(), self.rendered)
        self.assertEqual(len(self.effects), 1)

    def test_incomplete_extra_and_wrong_id_native_frames_emit_nothing(self):
        self.write("google")
        for fault in ("id", "extra", "incomplete"):
            with self.subTest(fault=fault):
                with self.assertRaisesRegex(StreamAborted, "^google_acp_reply_invalid$"):
                    self.decode_reply("google", "ok", fault)
        self.assertEqual(self.worker_readback(), b"")

    def test_claude_rejects_tool_terminal_and_crossed_terminal_observation(self):
        self.write("claude")
        with self.assertRaises(TextWireError):
            self.decode_reply("claude", "ok", "tool")
        with self.assertRaisesRegex(ProviderIntegrityError, "^ordinary_active_turn_refused$"):
            self.observe_result("claude", fault="terminal")
        self.assertEqual(self.worker_readback(), b"")

    def test_claude_rejects_altered_usage(self):
        self.write("claude")
        with self.assertRaisesRegex(ProviderIntegrityError, "^ordinary_text_result_refused$"):
            self.observe_result("claude", fault="usage")
        self.assertEqual(self.worker_readback(), b"")


class _InitialWorkerDeliveryFixture(_FullTextReturnFixture, _HandoffFixture, _FirstWriteFixture):
    delivery_kind = "google"
    # The SDK slot is held by the protected owner, apart from the prepare port's records.
    claude_sdk_sha256 = sha256(b"original SDK handoff").hexdigest()

    def make_delivery(self, *, request=None, approved_frame=None, shutdown=False,
                      recovery=None, close_worker=False, kind=None):
        kind = self.delivery_kind if kind is None else kind
        raw = self.wire(self.request_body()) if approved_frame is None else approved_frame
        _, _, _, approval = self.make_case(kind, DiscoveryUiMode.FULL)
        cookie, peer_port = self.start_delivery_fixture(
            kind, approval, raw, raw if request is None else request, shutdown, recovery,
        )
        if close_worker:
            self.worker.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
            self.worker.close()
        fixture = self.make_write(
            kind, mode=DiscoveryUiMode.FULL, raw=raw, operation=self.operation, transfer_commitment=self.transfer,
            clock=self.clock, cutoff=4000, capture=False,
        )
        self.delivery_material(fixture, cookie, peer_port, self.complete_delivery)
        self.delivery = text_delivery._InitialWorkerDelivery(
            self.delivery_pins, self.delivery_ports, self.delivery_authority,
        )
        return self.delivery

    def start_delivery_fixture(self, kind, approval, raw, request, shutdown, recovery=None):
        _HandoffFixture.setUp(self)
        self.kind = kind
        self.tick = 260
        self.committed = None
        self.receipt = None
        self.recovery = recovery
        self.publish_attempt = lambda window, attempt: window.publish(attempt)
        self.submission_ordinals = []
        cookie, peer_port = self.borrow_worker(request, shutdown, approval)
        target = self.make_worker_target()
        self.operation = sha256(b"fixture Full fixed-ok operation").hexdigest()
        digest = sha256(raw).hexdigest()
        self.submission_transfer = reservation._commitment("ordinary-initial-worker-stream-v1", [
            self.binding.scoped_id, self.binding.worker_incarnation, self.binding.relay_incarnation,
            approval.request_id, approval.event_id, "transfer-a", target.port, self.binding.listening_port,
            cookie, peer_port, digest,
        ])
        self.transfer = self.submission_transfer
        return cookie, peer_port

    def delivery_material(self, fixture, cookie, peer_port, complete):
        case, held, offer, observed, outer, self.archive, self.effects, self.releases, _ = fixture
        self.bind_prepared_delivery(case, held, offer, observed)
        kind = self.kind
        google = kind == "google"
        approval, operation, target = case.approval, self.operation, case.target
        self.packet = sha256(self.native_wire(kind, self.prompt.encode())).hexdigest()
        # Independently held literals, not values read back from the prepared records.
        self.session, self.correlation = ("session-a", "3") if google else ("1" * 32, "2" * 32)
        claude = None if google else text_delivery._ClaudeNative(self.correlation, self.claude_sdk_sha256)
        self.submission_authority = text_delivery._Authority(
            held.owner_instance, held.holder, held.attempt, operation, approval.binding, held.endpoint_commitment,
            held.credential_generation, "approval-revision-a", "policy-revision-a", "token-revision-a",
            case.grant_deadline, True,
        )
        self.delivery_authority = replace(self.submission_authority)
        self.submission_read = Mock(side_effect=self.observe_submission)
        row = next(row for row in case.composed.collected.catalog.rows if row.target == approval.target)
        approved = ApprovedFirstWorkerTurn(
            approval, case.pins.selection, row, sha256(self.prompt.encode()).hexdigest(),
            case.observed.transfer_id, target,
        )
        self.delivery_pins = text_delivery._Pins(
            case.dispatch, case.pins, approved, case.prepared, target, case.observed.transfer_id, self.binding,
            cookie, peer_port, case.grant, case.grant.reference, case.grant_deadline, self.deadline,
            outer, held.grant_fence, held.canonical_guard, held.fence_current, held.stop, held.ports.clock,
            self.delivery_authority, self.session, self.packet, "app-observer", "native-observer",
            "charge-observer", "disposal-observer", "fallback-free-response",
            text_result._UsagePolicy("tokens", 4, 4, google), self.submission_read, claude,
        )

        self.delivery_ports = text_delivery._Ports(
            Mock(side_effect=self.prepare_delivery), Mock(side_effect=self.accepted_spend),
            Mock(side_effect=self.observe_turn), Mock(side_effect=complete),
        )

    def bind_prepared_delivery(self, case, held, offer, observed):
        self.delivery_case, self.held = case, held
        self.expected_delivery_guard = held.outer_guard
        self.expected_delivery_input = sha256(case.raw).hexdigest(), self.transfer
        native = case.native_pins(self.operation)
        self.delivery_prepared = text_delivery._Prepared(case.observed, native, held, offer, observed)

    def prepare_delivery(self, frame_digest, transfer):
        self.assertFalse(self.expected_delivery_guard.locked())
        self.assertEqual((frame_digest, transfer), self.expected_delivery_input)
        return self.delivery_prepared

    def borrow_worker(self, request, shutdown, approval):
        self.binding = replace(self.binding, scoped_id=approval.binding.scoped_id,
                               worker_incarnation=approval.binding.worker_incarnation)
        self.listener.close()
        identity = _tcp_identity(self.accepted, self.binding.listening_port)
        self.worker.sendall(request)
        if shutdown:
            self.worker.shutdown(socket.SHUT_WR)
        with ThreadPoolExecutor(max_workers=1) as pool:
            relay = pool.submit(
                send_original_worker, self.relay, self.accepted, self.binding, self.key, deadline=self.deadline,
            )
            self.delivery_peer = self.enterContext(self.receive())
            relay.result(timeout=3)
        self.assertEqual(self.accepted.fileno(), -1)
        self.assertEqual(_tcp_identity(self.delivery_peer, self.binding.listening_port), identity)
        return identity

    def accepted_spend(self, receipt):
        self.assertTrue(self.held.outer_guard.locked())
        self.assertTrue(self.held.grant_fence.locked())
        self.receipt = receipt
        self.recorded = receipt.recorded_reservation
        held = self.held
        key = active_turn._TurnKey(
            held.binding, held.owner_instance, held.holder, held.attempt, held.grant_commitment,
            held.endpoint_commitment,
        )
        acceptance = held.ports.observe_acceptance()
        spend = self.archive.witness.head.commit_id
        first_write = first_dispatch._first_write_acceptance_receipt(acceptance)
        application_digest = sha256(self.effects[0]).hexdigest()
        self.accepted = active_turn._AcceptedSpend(key, spend, first_write, application_digest, acceptance.accepted_at)
        self.scope = text_result._ResultScope(
            held.binding, held.owner_instance, held.holder, held.attempt, held.operation, spend, first_write,
            application_digest, self.transfer, held.endpoint_commitment,
        )
        return self.accepted

    def observe_turn(self, key, ordinal):
        self.assertTrue(self.held.outer_guard.locked())
        self.assertTrue(self.held.grant_fence.locked())
        self.assertEqual(key, self.accepted.key)
        state = active_turn._ObservedState
        if ordinal == 1:
            return active_turn._TurnObservation(self.accepted, ordinal, state.ACTIVE, self.clock(), None)
        self.assertEqual(ordinal, 2)
        return active_turn._TurnObservation(self.accepted, ordinal, state.TERMINAL, self.clock(), self.terminal)

    def observe_submission(self, ordinal):
        self.assertTrue(self.held.outer_guard.locked())
        self.assertTrue(self.held.grant_fence.locked())
        self.assertFalse(self.held.canonical_guard.locked())
        self.assertEqual(ordinal, len(self.submission_ordinals) + 1)
        self.submission_ordinals.append(ordinal)
        case = self.publication
        # Read the accounting fixture's memory projection without inspecting descriptors.
        return text_delivery._SubmissionObservation(
            ordinal, self.submission_authority, self.submission_transfer, case.current(case.lease),
            case.state, case.submission_active, case.submission_retained,
            sha256(case.submission_contents).hexdigest(),
        )

    def complete_delivery(self, receipt, window, *, answer="ok"):
        settlement, completion = self.complete_route(receipt, window, answer=answer)
        self.delivery._settle(settlement)
        return completion

    def complete_route(self, receipt, window, *, answer="ok"):
        self.assertIs(receipt, self.receipt)
        for guard in (self.held.outer_guard, self.held.grant_fence, self.held.canonical_guard):
            self.assertFalse(guard.locked())
        application_wire = b'{"reply":"ok","input":2,"output":1,"siblings":0,"terminal":"app-terminal"}'
        application = json.loads(application_wire)
        digest = sha256(application_wire).hexdigest()
        terminal = text_result._TerminalResult(application["terminal"], digest, digest)
        self.terminal = active_turn._Terminal(application["terminal"], digest)
        observed = text_result._ObservedTextResult(
            self.scope, "app-observer", terminal, self.clock(), True, 1, 0, 0, 0, 0, 0,
            application["reply"].encode(), text_result._TextUsage(
                "tokens", application["input"], application["output"], 3 if self.kind == "google" else None,
            ),
        )
        self.app = text_result._ApplicationTextResult("fallback-free-response", observed)
        _, native = self.decode_reply(self.kind, answer, None)
        disposal = text_delivery._Disposal(
            "disposal-observer", self.accepted, self.held.operation, self.transfer, self.terminal,
            self.clock(), True, True, application["siblings"],
        )
        settlement, charge = self.publish_charge(window)
        return settlement, text_delivery._Completion(self.app, native, disposal, charge)

    def publish_charge(self, window):
        inputs = self.charge_inputs()
        case = _PublicationCase(self, inputs=inputs, clock=self.clock)
        self.publication = case
        self.start_recovery(case)
        self.publication_initial = case.state
        attempt = case.attempt(cutoff=self.held.cutoff)
        evidence = self.publish_attempt(window, attempt)
        record = case.read()
        pair = case.inspect(case.fds, ("exposure.lock", reservation._JOURNAL, "ordinary-exposure-next-v1.jsonl"),
                            131_073)
        self.assertEqual(case.phase(record), "committed")
        self.assertEqual(case.exchange_count, 1)
        self.assertEqual(len(record.history), 5)
        self.assertEqual(record.history[-1].commit, evidence.witness_commit)
        self.committed = record
        self.assertEqual((pair.active, pair.stage), (case.transition.new.identity, case.transition.old.identity))
        self.assertEqual(pair.new_bytes, case.candidate.base)
        case.submission_active = pair.active
        case.submission_retained = pair.stage
        case.submission_contents = pair.new_bytes
        settlement = text_delivery._Settlement(
            self.receipt, self.accepted, self.transfer, self.terminal, evidence,
            sha256(pair.new_bytes).hexdigest(), case.lease, case.fds,
        )
        return settlement, text_delivery._Charge(inputs[0], inputs[1], 2, 1, case.transition, evidence, record, pair)

    def start_recovery(self, case):
        if self.recovery is None:
            return
        interrupted = case.attempt(cutoff=self.held.cutoff)
        if self.recovery == "prepared":
            case.faults[("advance", "prepared")] = (True, OSError("interrupted after prepare"))
            with self.assertRaises(ProviderIntegrityError):
                interrupted.run()
        else:
            self.assertEqual(self.recovery, "committed")
            interrupted.run()

    def delivery_readback(self):
        self.assertNotEqual(self.delivery_peer.fileno(), -1)
        self.delivery_peer.close()
        with self.worker.makefile("rb") as output:
            raw = output.read(65_537)
            self.assertLessEqual(len(raw), 65_536)
            self.assertEqual(output.read(1), b"")
        return raw

    def assert_initial_effects(self):
        self.assertEqual(len(self.effects), 1)
        self.assertEqual(self.releases, [True])
        self.assertEqual(self.archive.witness.phases.count("complete"), 1)


class OrdinaryRouteLifetimeTests(unittest.TestCase):
    def test_close_failure_after_success_propagates(self):
        for failure in (ValueError(), KeyboardInterrupt()):
            with self.subTest(failure=type(failure)):
                close = Mock(side_effect=failure)
                with self.assertRaises(type(failure)) as raised, text_delivery._route_lifetime(close):
                    close.assert_not_called()
                close.assert_called_once_with()
                self.assertIs(raised.exception, failure)

    def test_primary_interruption_and_uncertain_write_survive_cleanup(self):
        for primary, cleanup, preserve_first in (
            (KeyboardInterrupt(), SystemExit(), True),
            (SystemExit(), ValueError(), True),
            (first_dispatch._FirstWriteUncertain(), ValueError(), True),
            (ValueError(), KeyboardInterrupt(), False),
        ):
            with self.subTest(primary=type(primary), cleanup=type(cleanup)):
                close = Mock(side_effect=cleanup)
                expected = primary if preserve_first else cleanup
                with self.assertRaises(type(expected)) as raised, text_delivery._route_lifetime(close):
                    raise primary
                close.assert_called_once_with()
                self.assertIs(raised.exception, expected)


class OrdinaryInitialWorkerDeliveryTests(_InitialWorkerDeliveryFixture, unittest.TestCase):
    def test_headroom_poll_timeout_does_not_consume_the_request(self):
        self.make_delivery()
        peer = self.delivery_peer
        before = peer.recv(8, socket.MSG_PEEK)
        poll = Mock()
        poll.poll.side_effect = [[], [(peer.fileno(), select.POLLIN)]]
        stream = text_delivery._Socket(peer, self.delivery_pins)
        with patch.object(select, "poll", return_value=poll):
            stream._wait(select.POLLIN, self.delivery._checkpoint)
        self.assertEqual(poll.poll.call_count, 2)
        self.assertEqual(peer.recv(8, socket.MSG_PEEK), before)
        self.assertEqual(self.effects, [])

    def test_owner_and_pins_do_not_render_private_data(self):
        self.make_delivery()
        self.assertEqual(repr(self.delivery_pins), "Delivery(<redacted>)")
        self.assertEqual(repr(self.delivery), "_InitialWorkerDelivery(<redacted>)")
        self.delivery._update_current(replace(self.delivery_authority))
        self.assertFalse(self.delivery._state.retired)
        bad = replace(self.delivery_authority, authorized=1)
        with self.assertRaises(ProviderIntegrityError):
            self.delivery._update_current(bad)
        self.assertTrue(self.delivery._state.retired)
        self.assertTrue(self.held.stop.is_set())
        self.assertFalse(self.held.scope_cell.state.active)
        self.assert_delivery_refused()

    def test_foreign_actor_cannot_finish_a_clock_completion_or_submission_read(self):
        for phase in ("clock", "complete", "submission"):
            with self.subTest(phase=phase):
                self.check_owner_cleanup(phase)

    def check_owner_cleanup(self, phase):
        sample = self.clock
        with patch.object(self, "clock", wraps=sample) as clock:
            self.make_delivery()
        process = Mock(wraps=os)

        def moved(*_args):
            process.getpid.return_value = self.delivery._pid + 1
            return sample()

        def moved_during_submission(ordinal):
            observed = self.observe_submission(ordinal)
            process.getpid.return_value = self.delivery._pid + 1
            return observed

        if phase == "clock":
            clock.side_effect = moved
        elif phase == "complete":
            self.delivery_ports.complete.side_effect = moved
        else:
            self.submission_read.side_effect = moved_during_submission
        send = text_delivery._Socket.send
        with (patch.object(text_delivery, "os", process),
              patch.object(text_delivery._Socket, "send", autospec=True, side_effect=send) as write,
              self.assertRaises(ProviderIntegrityError)):
            self.delivery.run(self.delivery_peer)
        write.assert_not_called()
        self.assertFalse(self.delivery._state.retired)
        self.assertFalse(self.delivery._state.consumed)
        self.assertTrue(self.delivery._running)
        self.assertEqual(len(self.effects), int(phase != "clock"))
        if phase == "submission":
            self.assertEqual(self.submission_ordinals, [1])
            self.assertIsNotNone(self.committed)
            self.assertTrue(self.delivery._observing)
            self.assertTrue(self.delivery._locked)
            self.assertFalse(self.held.stop.is_set())
            self.assertTrue(self.held.outer_guard.locked())
            self.assertTrue(self.held.grant_fence.locked())
            # The test's simulated PID change has ended. Restore the creator's fixture state.
            self.held.grant_fence.release()
            self.held.outer_guard.release()
            self.delivery._observing = self.delivery._locked = False
            self.assertEqual(self.delivery_readback(), b"")
        self.delivery._cleanup(False, interrupted=False)
        if phase == "submission":
            self.assertTrue(self.delivery._state.retired)

    def test_foreign_actor_cannot_release_guard_or_retire_owner(self):
        self.make_delivery()
        process = Mock(wraps=os)
        outer = self.delivery_pins.outer_guard
        with patch.object(text_delivery, "os", process):
            with self.delivery._guards(grant=False, retiring=True):
                process.getpid.return_value = self.delivery._pid + 1
        self.assertTrue(outer.locked())
        self.assertTrue(self.delivery._locked)
        outer.release()
        self.assertEqual(self.effects, [])

    def test_interrupted_guard_does_not_clear_cancellation(self):
        for stage in ("acquire", "release"):
            with self.subTest(stage=stage):
                self.make_delivery()
                guard = Mock()
                getattr(guard, stage).side_effect = InterruptedError
                lock = self.delivery._own_lock(guard)
                with self.assertRaises(InterruptedError):
                    with lock:
                        self.assertEqual(stage, "release")
                self.assertTrue(self.held.stop.is_set())
                self.assert_delivery_refused()
                self.assertEqual(self.effects, [])

    def test_nested_invalidation_poison_does_not_deadlock(self):
        self.make_delivery()
        with self.delivery._guards(retiring=True):
            with self.assertRaises(ProviderIntegrityError):
                self.delivery._invalidate()
        self.assertTrue(self.held.stop.is_set())
        self.assert_delivery_refused()
        self.assertEqual(self.effects, [])

    def test_original_loan_quarantine_is_preserved(self):
        self.make_delivery()
        prepare = self.delivery_ports.prepare.side_effect
        acquire = Mock(side_effect=RuntimeError("unknown loan"))

        def supply(*args):
            prepared = prepare(*args)
            ports = replace(prepared.held.ports, acquire_loan=acquire)
            return replace(prepared, held=replace(prepared.held, ports=ports))

        self.delivery_ports.prepare.side_effect = supply
        with self.assertRaises(first_dispatch._FirstWriteUncertain):
            self.delivery.run(self.delivery_peer)
        acquire.assert_called_once()
        self.assertIs(self.delivery_pins.dispatch._state, first_dispatch._Status.QUARANTINED)
        self.assertTrue(self.delivery._state.retired)
        self.assertEqual((self.effects, self.releases), ([], []))
        self.delivery_ports.complete.assert_not_called()

    def test_held_canonical_guard_blocks_capture_and_unsafe_close(self):
        self.make_delivery()
        with self.held.canonical_guard, self.assertRaises(ProviderIntegrityError):
            self.delivery.run(self.delivery_peer)
        self.assertTrue(self.held.stop.is_set())
        self.assertEqual(self.effects, [])
        self.assertTrue(self.delivery._state.retired)
        self.assertIsInstance(self.delivery_pins.dispatch._state, first_dispatch._Ready)
        self.delivery._close_dispatch()

    def test_lost_actor_while_invalidating_leaves_parent_unmodified(self):
        self.make_delivery()
        process = Mock(wraps=os)

        def lose_actor(**_):
            process.getpid.return_value = self.delivery._pid + 1
            raise InterruptedError

        with patch.object(text_delivery, "os", process), patch.object(
            self.delivery, "_guards", side_effect=lose_actor,
        ), self.assertRaises(InterruptedError):
            self.delivery._invalidate()
        self.assertFalse(self.held.stop.is_set())
        self.assertFalse(self.delivery._state.retired)

    def test_failed_retirement_cannot_reopen_submitted_attempt(self):
        self.make_delivery()
        with patch.object(self.delivery, "_finish", side_effect=InterruptedError):
            with self.assertRaises(InterruptedError):
                self.delivery.run(self.delivery_peer)
        self.assertTrue(self.delivery._state.consumed)
        self.assertTrue(self.held.stop.is_set())
        self.assertIs(self.delivery._state.disposition, text_delivery._Disposition.SUBMITTED)
        with self.assertRaises(ProviderIntegrityError):
            self.delivery.run(self.delivery_peer)
        self.delivery._invalidate()
        self.assert_stock_reply(self.delivery_readback())
        self.assert_initial_effects()

    def test_prepared_owner_requires_plain_identity_before_comparison(self):
        class Owner(str):
            pass

        self.make_delivery()
        prepare = self.delivery_ports.prepare.side_effect

        def changed(*args):
            prepared = prepare(*args)
            held = prepared.held
            return replace(prepared, held=replace(held, owner_instance=Owner(held.owner_instance)))

        self.delivery_ports.prepare.side_effect = changed
        self.assert_delivery_refused()
        self.assertEqual(self.effects, [])

    def test_nested_settlement_and_disposal_evidence_requires_plain_fields(self):
        class Identifier(str):
            pass

        def altered(record, field):
            if field == "accepted":
                spend = record.accepted
                digest = Identifier(spend.first_write_receipt)
                return replace(record, accepted=replace(spend, first_write_receipt=digest))
            terminal = record.terminal
            return replace(record, terminal=replace(terminal, terminal_id=Identifier(terminal.terminal_id)))

        for source in ("disposal", "settlement"):
            for field in ("accepted", "terminal"):
                with self.subTest(source=source, field=field):
                    self.check_nested_evidence(source, field, altered)

    def check_nested_evidence(self, source, field, altered):
        self.make_delivery()
        settle = self.delivery._settle

        def complete(receipt, window):
            completion = self.complete_delivery(receipt, window)
            if source == "disposal":
                return replace(completion, disposal=altered(completion.disposal, field))
            return completion

        def record(_owner, decision):
            settle(altered(decision, field) if source == "settlement" else decision)

        self.delivery_ports.complete.side_effect = complete
        with patch.object(text_delivery._InitialWorkerDelivery, "_settle", record):
            self.assert_delivery_refused()
        self.assert_initial_effects()

    def test_initial_google_reply_is_settled_and_submitted_once(self):
        delivery = self.make_delivery(shutdown=True)
        sent = delivery.run(self.delivery_peer)
        with self.assertRaises(ProviderIntegrityError):
            delivery.run(self.delivery_peer)
        raw = self.delivery_readback()
        self.assert_stock_reply(raw)
        self.assertEqual(sent, text_delivery._Submitted(
            self.held.operation, self.transfer, self.committed.history[-1].commit,
            self.delivery_pins.cookie, self.delivery_pins.peer_port, len(raw), sha256(raw).hexdigest(),
        ))
        self.assertTrue(delivery._state.claimed)
        self.assertTrue(delivery._state.consumed)
        self.assertTrue(delivery._state.retired)
        self.assertIs(delivery._state.disposition, text_delivery._Disposition.SUBMITTED)
        self.assert_initial_effects()
        self.delivery_ports.prepare.assert_called_once()
        self.delivery_ports.accepted_spend.assert_called_once()
        self.assertEqual(self.delivery_ports.observe_turn.call_count, 2)
        self.delivery_ports.complete.assert_called_once()
        self.assertEqual(self.submission_ordinals, [1, 2, 3])
        self.assertIs(self.publication_initial, self.publication.transition.prior)
        self.assertEqual(self.committed.history[1].inspection, self.publication.lease.invocation)
        self.assertEqual(self.committed.history[3].inspection, self.publication.lease.invocation)

    def test_recovered_publication_cannot_promote_offered_settlement(self):
        for initial, invocation in (("prepared", "invocation-2"), ("committed", "invocation-1")):
            with self.subTest(initial=initial):
                delivery = self.make_delivery(recovery=initial)
                with patch.object(delivery, "_settle", wraps=delivery._settle) as offer:
                    self.assert_delivery_refused()
                offer.assert_called_once()
                self.assertEqual(self.publication.phase(self.publication_initial), initial)
                self.assertEqual(self.publication.exchange_count, 1)
                self.assertEqual(self.committed.history[1].inspection, invocation)
                self.assertEqual(self.committed.history[3].inspection, invocation)
                self.assertIsNone(delivery._state.settlement)
                self.assertEqual(self.delivery_readback(), b"")
                self.submission_read.assert_not_called()
                self.assert_initial_effects()

    def test_accounting_without_this_window_cannot_submit(self):
        for fault in ("bypass", "wrong window", "spent attempt"):
            with self.subTest(fault=fault):
                self.make_delivery()

                def publish(window, attempt):
                    if fault == "wrong window":
                        other = charge_publication._PublicationWindow(self.receipt)
                        try:
                            return other.publish(attempt)
                        finally:
                            other.close()
                    evidence = attempt.run()
                    return window.publish(attempt) if fault == "spent attempt" else evidence

                self.publish_attempt = publish
                self.assert_delivery_refused()
                self.assertEqual(self.publication.phase(self.publication.state), "committed")
                self.assertEqual(self.publication.exchange_count, 1)
                self.submission_read.assert_not_called()
                self.assertEqual(self.delivery_readback(), b"")
                self.assert_initial_effects()

    def test_interrupted_completion_retires_without_discarding_a_confirmed_charge(self):
        self.make_delivery()
        windows = []

        def interrupted(receipt, window):
            windows.append(window)
            self.complete_delivery(receipt, window)
            raise KeyboardInterrupt

        self.delivery_ports.complete.side_effect = interrupted
        with self.assertRaises(KeyboardInterrupt):
            self.delivery.run(self.delivery_peer)
        self.assertTrue(windows[0]._closed)
        self.assertTrue(self.delivery._state.retired)
        self.assertFalse(self.delivery._state.consumed)
        self.assertIsNone(self.delivery._state.settlement)
        self.assertFalse(self.delivery._running)
        self.assertEqual(self.publication.phase(self.publication.state), "committed")
        self.assertEqual(self.publication.exchange_count, 1)
        self.assert_delivery_refused()
        self.submission_read.assert_not_called()
        self.assertEqual(self.delivery_readback(), b"")
        self.assert_initial_effects()

    def test_rejects_invalid_usage_policy_before_claim_or_effects(self):
        class Unit(str):
            pass

        self.make_delivery()
        policy = self.delivery_pins.usage_policy
        for invalid in (
            None, replace(policy, units=Unit("tokens")), replace(policy, units="seconds"),
            # Google requires a reported total and Claude forbids one; the other provider's value refuses.
            replace(policy, require_total=not policy.require_total), replace(policy, require_total=1),
            replace(policy, require_total=int(policy.require_total)),
            replace(policy, max_input=True), replace(policy, max_input=0),
            replace(policy, max_output=False), replace(policy, max_output=-1),
        ):
            with self.subTest(invalid=invalid), self.assertRaises(ProviderIntegrityError):
                self.build_delivery(usage_policy=invalid)
        self.assertFalse(self.delivery._state.claimed)
        self.delivery_ports.prepare.assert_not_called()
        self.delivery_ports.accepted_spend.assert_not_called()
        self.delivery_ports.complete.assert_not_called()
        self.assertEqual(self.effects, [])

    def build_delivery(self, **pin_changes):
        return text_delivery._InitialWorkerDelivery(
            replace(self.delivery_pins, **pin_changes), self.delivery_ports, self.delivery_authority,
        )

    def test_observer_must_be_present_and_distinct_from_existing_ports(self):
        self.make_delivery()
        ports = self.delivery_ports
        for observer in (
            None, self.delivery_pins.clock, ports.prepare, ports.accepted_spend, ports.observe_turn, ports.complete,
        ):
            with self.subTest(observer=observer), self.assertRaises(ProviderIntegrityError):
                self.build_delivery(observe_submission=observer)
        self.assertEqual(self.effects, [])

    def test_nested_publication_inputs_refuse_before_submission(self):
        class Identifier(str):
            pass

        class Revision(int):
            pass

        def wrong_identity(identity):
            altered = replace(identity)
            object.__setattr__(altered, "inode", Revision(identity.inode))
            return altered

        mutations = (
            lambda e: replace(e, operation=Identifier(e.operation)),
            lambda e: replace(e, terminal_charge=Identifier(e.terminal_charge)),
            lambda e: replace(e, witness_commit=Identifier(e.witness_commit)),
            lambda e: replace(e, after=replace(e.after, revision=Revision(e.after.revision))),
            lambda e: replace(e, active=wrong_identity(e.active)),
            lambda e: replace(e, retained=wrong_identity(e.retained)),
        )
        for source in ("settlement", "completion"):
            for index, alter in enumerate(mutations):
                with self.subTest(source=source, mutation=index):
                    self.check_publication_input(source, alter)
        self.check_publication_input("accounting", lambda e: Identifier(e.witness_commit))
        self.check_publication_input(
            "transition", lambda t: replace(t, after=replace(t.after, revision=Revision(t.after.revision))),
        )
        self.check_publication_input(
            "record", lambda t: replace(t, terminal_charge=Identifier(t.terminal_charge)),
        )

    def check_publication_input(self, source, alter):
        self.make_delivery()
        settle = self.delivery._settle

        def record(_owner, decision):
            settle(replace(decision, evidence=alter(decision.evidence)) if source == "settlement" else decision)

        def complete(receipt, window):
            completed = self.complete_delivery(receipt, window)
            measured = completed.charge
            if source == "completion":
                measured = replace(measured, evidence=alter(measured.evidence))
            if source == "accounting":
                # Preserve object identity while corrupting the accounting evidence's concrete field.
                object.__setattr__(measured.evidence, "witness_commit", alter(measured.evidence))
            if source == "transition":
                measured = replace(measured, transition=alter(measured.transition))
            if source == "record":
                record_transition = alter(measured.record.transition)
                measured = replace(measured, record=replace(measured.record, transition=record_transition))
            return replace(completed, charge=measured)

        self.delivery_ports.complete.side_effect = complete
        with patch.object(text_delivery._InitialWorkerDelivery, "_settle", record):
            self.assert_delivery_refused()
        self.assertIsNotNone(self.committed)
        self.assertEqual(self.publication.exchange_count, 1)
        self.submission_read.assert_not_called()
        self.assert_initial_effects()

    def test_route_and_fence_require_plain_pinned_values(self):
        class Text(str):
            pass

        class Number(int):
            pass

        self.make_delivery()
        pins = self.delivery_pins
        target, approval, fence = pins.target, pins.approval, pins.fence_current
        with self.assertRaises((ProviderIntegrityError, ValueError)):
            self.build_delivery(approval=replace(approval, target=replace(target, port=Number(target.port))))
        for changes in (
            {"approval": replace(approval, transfer_id=Text(approval.transfer_id))},
            {"fence_current": replace(fence, operation=Text(fence.operation))},
            {"fence_current": replace(fence, binding=replace(fence.binding, model="crossed-model"))},
            {"fence_current": replace(fence, cell=None)},
            {"fence_current": replace(fence, cell=first_dispatch._FirstWriteScopeCell(None))},
            {"fence_current": replace(fence, stop=Event())},
        ):
            with self.subTest(pin=tuple(changes)), self.assertRaises(ProviderIntegrityError):
                self.build_delivery(**changes)
        self.assertEqual(self.effects, [])

    def test_scope_corruption_does_not_prevent_local_retirement(self):
        self.make_delivery()
        self.held.scope_cell.state = None
        with self.assertRaises(ProviderIntegrityError):
            self.delivery._invalidate()
        self.assert_delivery_refused()
        self.assertTrue(self.held.stop.is_set())
        self.assertIsNone(self.delivery._state.settlement)
        self.assertEqual(self.effects, [])

    def test_retirement_interruption_takes_precedence_over_ordinary_failure(self):
        for primary, expected in (
            (None, KeyboardInterrupt), (ValueError, KeyboardInterrupt), (SystemExit, SystemExit),
        ):
            with self.subTest(primary=primary):
                self.make_delivery()
                with (patch.object(self.delivery, "_run", side_effect=primary),
                      patch.object(self.delivery, "_finish", side_effect=KeyboardInterrupt),
                      self.assertRaises(expected)):
                    self.delivery.run(self.delivery_peer)
                self.assertTrue(self.held.stop.is_set())
                self.assertFalse(self.delivery._running)
                self.assertEqual(self.effects, [])


    def assert_delivery_refused(self, *, disposition=None, consumed=False, no_bytes=True):
        delivery = self.delivery
        with self.assertRaisesRegex(ProviderIntegrityError, "^" + text_delivery._REFUSAL + "$"):
            delivery.run(self.delivery_peer)
        self.assertTrue(delivery._state.retired)
        self.assertIs(delivery._state.consumed, consumed)
        self.assertIs(delivery._state.disposition, disposition or text_delivery._Disposition.UNAVAILABLE)
        with self.assertRaises(ProviderIntegrityError):
            delivery.run(self.delivery_peer)
        if no_bytes:
            self.assertEqual(select.select([self.worker], [], [], 0)[0], [])

    def test_invalid_frames_retire_without_prepare(self):
        raw = self.wire(self.request_body())
        head, body = raw.split(b"\r\n\r\n", 1)
        length = f"Content-Length: {len(body)}".encode()
        for request in (
            raw[:-1], raw + b"x", raw.replace(b"POST", b"GET", 1), raw.replace(length, b""),
            raw.replace(length, b"Content-Length: 0"), raw.replace(length, b"Content-Length: invalid"),
            raw.replace(length, length + b"\r\n" + length),
            raw.replace(length, f"Content-Length: {MAX_HTTP_BODY + 1}".encode()),
            head + b"\r\nX-Pad: " + b"x" * MAX_INTERACTIVE_HEADER + b"\r\n\r\n" + body,
        ):
            with self.subTest(request_bytes=len(request)):
                self.make_delivery(request=request, shutdown=True)
                self.assert_delivery_refused()
                self.delivery_ports.prepare.assert_not_called()
                self.assertEqual(self.effects, [])
                self.assertIsNone(self.receipt)

    def test_hard_close_and_same_bytes_on_wrong_stream_refuse_before_prepare(self):
        self.make_delivery(close_worker=True)
        self.assert_delivery_refused(no_bytes=False)
        self.delivery_ports.prepare.assert_not_called()

        self.make_delivery()
        sibling = _HandoffFixture()
        sibling.addCleanup = self.addCleanup
        sibling.setUp()
        sibling.accepted.setblocking(False)
        sibling.worker.sendall(self.wire(self.request_body()))
        with self.assertRaises(ProviderIntegrityError):
            self.delivery.run(sibling.accepted)
        self.delivery_ports.prepare.assert_not_called()
        self.assertEqual(self.effects, [])
        self.assertTrue(self.delivery._state.retired)

    def test_later_input_and_crossed_prepare_values_retire_original_dispatch(self):
        def extra_input(prepared):
            self.worker.sendall(b"additional input")
            return prepared

        for alter in (
            extra_input,
            lambda p: replace(p, observed=replace(p.observed, request_id="crossed-request")),
            lambda p: replace(p, observed=replace(p.observed, binding=replace(p.observed.binding, turn="other-turn"))),
            lambda p: replace(p, native_prompt=replace(p.native_prompt, session="crossed-session")),
            lambda p: replace(p, held=replace(p.held, transfer_commitment="a" * 64)),
            lambda p: replace(p, held=replace(p.held, local_handoffs=("a" * 64,))),
        ):
            with self.subTest(alter=alter):
                self.make_delivery()
                prepare = self.delivery_ports.prepare.side_effect
                self.delivery_ports.prepare.side_effect = lambda *args: alter(prepare(*args))
                self.assert_delivery_refused()
                self.delivery_ports.accepted_spend.assert_not_called()
                self.assertEqual(self.effects, [])
                self.assertIs(self.delivery_pins.dispatch._state, first_dispatch._Status.CLOSED)

    def test_wrong_reply_keeps_the_charge_and_withholds_the_stream(self):
        self.make_delivery()
        self.delivery_ports.complete.side_effect = lambda receipt, window: self.complete_delivery(
            receipt, window, answer="no",
        )
        self.assert_delivery_refused()
        self.assertIsNotNone(self.committed)
        self.assertEqual(self.publication.exchange_count, 1)
        self.assert_initial_effects()

    def test_crossed_terminal_and_incomplete_disposal_withhold_reply_after_commit(self):
        for alter in (
            lambda c: replace(c, disposal=None),
            lambda c: replace(c, disposal=replace(c.disposal, sibling_request_count=1)),
            lambda c: replace(c, disposal=replace(c.disposal, provider_peer_disposed=False)),
            lambda c: replace(c, disposal=replace(c.disposal, transfer_commitment="a" * 64)),
            lambda c: replace(c, application=replace(c.application, observed=replace(
                c.application.observed, terminal=replace(c.application.observed.terminal, terminal_id="wrong-end"),
            ))),
            lambda c: replace(c, charge=replace(c.charge, input_count=1, output_count=2)),
            lambda c: replace(c, charge=replace(c.charge, usage=replace(c.charge.usage, usage=4))),
            lambda c: replace(c, charge=replace(c.charge, usage=replace(c.charge.usage, observer="other-observer"))),
            lambda c: replace(c, charge=replace(c.charge, usage=replace(
                c.charge.usage, terminal_association="different-terminal",
            ))),
            lambda c: replace(c, charge=replace(c.charge, usage=replace(
                c.charge.usage, terminal_evidence_sha256="a" * 64,
            ))),
            lambda c: replace(c, charge=replace(c.charge, record=replace(c.charge.record, history=()))),
            lambda c: replace(c, charge=replace(c.charge, pair=replace(c.charge.pair, new_bytes=b"{}"))),
            lambda c: replace(c, charge=replace(c.charge, pair=replace(c.charge.pair, old_bytes=b"{}"))),
            lambda c: replace(c, charge=replace(c.charge, pair=replace(c.charge.pair, no_follow=False))),
            lambda c: replace(c, charge=replace(c.charge, pair=replace(
                c.charge.pair, new=replace(c.charge.pair.new, cloexec=False),
            ))),
        ):
            with self.subTest(alter=alter):
                self.make_delivery()
                self.delivery_ports.complete.side_effect = lambda receipt, window: alter(
                    self.complete_delivery(receipt, window),
                )
                self.assert_delivery_refused()
                self.assertIsNotNone(self.committed)
                self.assert_initial_effects()

    def test_lost_active_and_crossed_spend_refuse_before_completion(self):
        for lost_active in (True, False):
            with self.subTest(lost_active=lost_active):
                self.make_delivery()
                if lost_active:
                    self.delivery_ports.observe_turn.side_effect = None
                    self.delivery_ports.observe_turn.return_value = None
                else:
                    self.delivery_ports.accepted_spend.side_effect = lambda receipt: replace(
                        self.accepted_spend(receipt), first_write_receipt="a" * 64,
                    )
                self.assert_delivery_refused()
                self.delivery_ports.complete.assert_not_called()
                self.assert_initial_effects()


    def test_independent_revision_and_settlement_changes_refuse_before_reply(self):
        for revision in ("credential_generation", "approval_revision", "policy_revision", "token_revision", None):
            with self.subTest(revision=revision):
                self.make_delivery()

                def revoke(receipt, window):
                    completion = self.complete_delivery(receipt, window)
                    if revision is None:
                        self.delivery._invalidate()
                    else:
                        self.delivery._update_current(replace(self.delivery_authority, **{revision: "changed"}))
                    return completion

                self.delivery_ports.complete.side_effect = revoke
                self.assert_delivery_refused()
                self.assertIsNotNone(self.committed)
                self.assertIsNone(self.delivery._state.settlement)
                self.assertTrue(self.held.stop.is_set())
                self.assert_initial_effects()

    def test_stops_after_burn_and_after_short_send_never_replay(self):
        for prefix in (0, 13):
            with self.subTest(prefix=prefix):
                self.make_delivery()
                send = text_delivery._Socket.send

                def partial(stream, wire):
                    count = send(stream, wire[:prefix])
                    self.held.stop.set()
                    return count

                def wait(_stream, checkpoint):
                    self.held.stop.set()
                    checkpoint()

                with patch.object(text_delivery._Socket, "send", autospec=True, side_effect=partial) as write:
                    if prefix:
                        self.assert_delivery_refused(
                            disposition=text_delivery._Disposition.POSSIBLE_PREFIX, consumed=True, no_bytes=False,
                        )
                    else:
                        with patch.object(text_delivery._Socket, "wait_write", autospec=True, side_effect=wait):
                            self.assert_delivery_refused(consumed=True, no_bytes=False)
                    self.assertEqual(write.call_count, int(bool(prefix)))
                self.assertEqual(self.delivery_readback(), b"HTTP/1.1 200 "[:prefix])
                self.assert_initial_effects()

    def test_pull_refuses_independent_drift_after_one_short_send(self):
        def authority(field):
            return lambda: setattr(self, "submission_authority", replace(
                self.submission_authority, **{field: "revision-b"},
            ))

        for drift, change in (
            ("credential generation", authority("credential_generation")),
            ("token", authority("token_revision")),
            ("policy", authority("policy_revision")),
            ("approval", authority("approval_revision")),
            ("lease", lambda: setattr(self.publication, "live", False)),
            ("record", lambda: setattr(self.publication, "state", self.publication_initial)),
            ("active", lambda: setattr(self.publication, "submission_active", self.publication.transition.lock)),
            ("retained", lambda: setattr(self.publication, "submission_retained", self.publication.transition.lock)),
            ("contents", lambda: setattr(self.publication, "submission_contents", b"changed")),
            ("transfer", lambda: setattr(self, "submission_transfer", "a" * 64)),
        ):
            with self.subTest(drift=drift):
                self.check_pull_after_send(change, prefix=13)

    def test_pull_after_last_byte_or_would_block_withholds_success(self):
        for prefix in (None, 0):
            with self.subTest(prefix=prefix):
                self.check_pull_after_send(lambda: setattr(self.publication, "live", False), prefix=prefix)

    def check_pull_after_send(self, change, *, prefix):
        self.make_delivery(shutdown=True)
        send = text_delivery._Socket.send
        trace_at_send = []

        def changed(stream, wire):
            if trace_at_send:
                return send(stream, wire)
            self.assertFalse(self.held.stop.is_set())
            trace_at_send.extend(self.publication.trace)
            if prefix == 0:
                change()
                raise BlockingIOError()
            count = send(stream, wire[:prefix])
            self.assertEqual(count, len(wire[:prefix]))
            change()
            return count

        with patch.object(text_delivery._Socket, "send", autospec=True, side_effect=changed) as write:
            self.assert_delivery_refused(
                disposition=text_delivery._Disposition.POSSIBLE_PREFIX, consumed=True, no_bytes=False,
            )
        write.assert_called_once()
        self.assertEqual(self.submission_ordinals, [1, 2, 3])
        self.assertEqual(self.publication.trace, trace_at_send)
        self.assertFalse(self.held.scope_cell.state.active)
        self.assertIsNone(self.delivery._state.settlement)
        raw = self.delivery_readback()
        if prefix is None:
            self.assert_stock_reply(raw)
        else:
            self.assertEqual(raw, b"HTTP/1.1 200 "[:prefix])
        self.assert_initial_effects()

    def test_pull_refuses_before_burn_without_worker_bytes(self):
        def stale(observed):
            return replace(observed, live=replace(observed.live, moment=replace(
                observed.live.moment, nanoseconds=1,
            )))

        for field, change in (
            ("missing", lambda _: None),
            ("ordinal", lambda o: replace(o, ordinal=True)),
            ("clock", stale),
            ("future sample", lambda o: replace(o, live=replace(o.live, moment=replace(
                o.live.moment, nanoseconds=3500,
            )))),
            ("resume epoch", lambda o: replace(o, live=replace(o.live, moment=replace(
                o.live.moment, resume_epoch="unrelated-resume",
            )))),
            ("lease", lambda o: replace(o, live=replace(o.live, lease=replace(o.live.lease)))),
            ("authority", lambda o: replace(o, authority=replace(o.authority, authorized=1))),
            ("record", lambda o: replace(o, record=None)),
            ("active", lambda o: replace(o, active=None)),
            ("retained", lambda o: replace(o, retained=None)),
            ("digest", lambda o: replace(o, active_sha256=None)),
            ("transfer", lambda o: replace(o, transfer=None)),
        ):
            with self.subTest(field=field):
                self.make_delivery()
                self.submission_read.side_effect = lambda ordinal: change(self.observe_submission(ordinal))
                with patch.object(text_delivery._Socket, "send", autospec=True) as write:
                    self.assert_delivery_refused()
                write.assert_not_called()
                self.assertEqual(self.submission_ordinals, [1])
                self.assertIsNotNone(self.committed)
                self.assert_initial_effects()

    def test_pull_replayed_ordinal_and_throwing_read_refuse_without_retry(self):
        for fault in ("ordinal", "throw"):
            with self.subTest(fault=fault):
                self.make_delivery()

                def changed(ordinal):
                    observed = self.observe_submission(ordinal)
                    if ordinal == 1:
                        return observed
                    if fault == "throw":
                        raise OSError("protected read unavailable")
                    return replace(observed, ordinal=1)

                self.submission_read.side_effect = changed
                with patch.object(text_delivery._Socket, "send", autospec=True) as write:
                    self.assert_delivery_refused(consumed=True)
                write.assert_not_called()
                self.assertEqual(self.submission_ordinals, [1, 2])
                self.assert_initial_effects()

    def test_pull_reentry_poisons_even_if_the_producer_catches_refusal(self):
        for entry in ("run", "_settle", "_check_live", "_check_submission"):
            with self.subTest(entry=entry):
                self.check_pull_reentry(entry)

    def check_pull_reentry(self, entry):
        self.make_delivery()
        reenter = {
            "run": lambda: self.delivery.run(self.delivery_peer),
            "_settle": lambda: self.delivery._settle(None),
            "_check_live": lambda: self.delivery._check_live(),
            "_check_submission": lambda: self.delivery._check_submission(None, None, consumed=False),
        }[entry]
        calls = []

        def reentrant(ordinal):
            observed = self.observe_submission(ordinal)
            try:
                reenter()
            except ProviderIntegrityError:
                calls.append(self.held.stop.is_set())
            return observed

        self.submission_read.side_effect = reentrant
        self.assert_delivery_refused()
        self.assertEqual(calls, [True])
        self.assertEqual(self.submission_ordinals, [1])
        self.assert_initial_effects()

    def test_definite_would_block_retries_and_final_verification_controls_disposition(self):
        for fail_final in (False, True):
            with self.subTest(fail_final=fail_final):
                self.check_final_verification(fail_final)

    def check_final_verification(self, fail_final):
        self.make_delivery(shutdown=True)
        send = text_delivery._Socket.send
        check = text_delivery._Socket.check
        blocked = False

        def send_once(stream, wire):
            nonlocal blocked
            if not blocked:
                blocked = True
                raise BlockingIOError()
            return send(stream, wire)

        def final_check(stream, *, final=False):
            if final and fail_final:
                raise ProviderIntegrityError("unavailable")
            return check(stream, final=final)

        with (patch.object(text_delivery._Socket, "send", autospec=True, side_effect=send_once) as write,
              patch.object(text_delivery._Socket, "check", autospec=True, side_effect=final_check)):
            if fail_final:
                self.assert_delivery_refused(
                    disposition=text_delivery._Disposition.POSSIBLE_PREFIX, consumed=True, no_bytes=False,
                )
            else:
                self.delivery.run(self.delivery_peer)
            self.assertEqual(write.call_count, 2)
        self.assert_stock_reply(self.delivery_readback())
        self.assert_initial_effects()

    def test_render_interrupt_propagates_before_any_worker_byte(self):
        self.make_delivery()
        renderer = "_render_google" if self.kind == "google" else "render_stock_reply"
        with patch.object(text_delivery, renderer, side_effect=KeyboardInterrupt), self.assertRaises(KeyboardInterrupt):
            self.delivery.run(self.delivery_peer)
        state = self.delivery._state
        self.assertTrue(state.retired)
        self.assertFalse(state.consumed)
        self.assertIs(state.disposition, text_delivery._Disposition.UNAVAILABLE)
        self.assertIsNone(state.settlement)
        self.assertFalse(self.delivery._running)
        self.assertEqual(select.select([self.worker], [], [], 0)[0], [])
        self.submission_read.assert_not_called()
        self.assert_initial_effects()

    def test_failed_render_retires_without_consuming_settlement(self):
        self.make_delivery()
        renderer = "_render_google" if self.kind == "google" else "render_stock_reply"
        with patch.object(text_delivery, renderer, side_effect=ValueError("render failed")):
            self.assert_delivery_refused()
        self.assertIsNotNone(self.committed)
        self.assert_initial_effects()

    def test_foreign_thread_refuses_without_claim_and_nested_run_poison_is_sticky(self):
        self.make_delivery()
        with ThreadPoolExecutor(max_workers=1) as worker:
            call_result = worker.submit(self.delivery.run, self.delivery_peer)
            with self.assertRaises(ProviderIntegrityError):
                call_result.result(timeout=2)
        self.assertFalse(self.delivery._state.claimed)
        self.assertFalse(self.delivery._state.retired)

        def reenter(*_args):
            with self.assertRaises(ProviderIntegrityError):
                self.delivery.run(self.delivery_peer)
            self.assertTrue(self.held.stop.is_set())

        self.delivery_ports.prepare.side_effect = reenter
        self.assert_delivery_refused()
        self.assertEqual(self.effects, [])


    def test_exact_header_and_body_caps_are_accepted(self):
        body = json.dumps(self.request_body()).encode().ljust(MAX_HTTP_BODY, b" ")
        raw = self.wire(body, header=b"\r\nUser-Agent: ")
        header, _, original_body = raw.partition(b"\r\n\r\n")
        frame = header.ljust(MAX_INTERACTIVE_HEADER, b"x") + b"\r\n\r\n" + original_body
        self.make_delivery(approved_frame=frame, shutdown=True)
        self.delivery.run(self.delivery_peer)
        self.assert_stock_reply(self.delivery_readback())
        self.assert_initial_effects()

    def test_orderly_close_after_terminal_chunk_still_proves_submission(self):
        self.make_delivery(shutdown=True)
        seen_terminal = Event()
        check = text_delivery._Socket.check

        def checked(stream, *, final=False):
            if final:
                self.assertTrue(seen_terminal.wait(timeout=2))
            return check(stream, final=final)

        def read_and_close():
            output = bytearray()
            while not output.endswith(b"0\r\n\r\n"):
                chunk = self.worker.recv(4096)
                self.assertTrue(chunk)
                output.extend(chunk)
            self.worker.close()
            seen_terminal.set()
            return bytes(output)

        with ThreadPoolExecutor(max_workers=1) as reader:
            pending = reader.submit(read_and_close)
            with patch.object(text_delivery._Socket, "check", autospec=True, side_effect=checked):
                submitted = self.delivery.run(self.delivery_peer)
            raw = pending.result(timeout=2)
        self.assertEqual((submitted.byte_count, submitted.sha256), (len(raw), sha256(raw).hexdigest()))
        self.assert_stock_reply(raw)
        self.assert_initial_effects()

    def test_a_boot_resume_change_or_cutoff_expires_before_prepare(self):
        original_clock = self.clock
        for changes in (
            {"boot_id": "other-boot"}, {"resume_epoch": "other-resume"}, {"nanoseconds": 4000},
        ):
            with self.subTest(changes=changes):
                self.clock = lambda: replace(original_clock(), **changes)
                self.make_delivery()
                self.assert_delivery_refused()
                self.delivery_ports.prepare.assert_not_called()
                self.assertFalse(self.delivery._state.claimed)
                self.assertEqual(self.effects, [])

    def test_monotonic_expiry_and_contended_retirement_are_one_shot(self):
        for deadline in ("io_deadline", "grant_deadline"):
            with self.subTest(deadline=deadline):
                self.make_delivery()
                now = getattr(self.delivery_pins, deadline)
                with patch.object(text_delivery.time, "monotonic", return_value=now):
                    self.assert_delivery_refused()
                self.delivery_ports.prepare.assert_not_called()
                self.assertEqual(self.effects, [])
        self.make_delivery()
        with self.held.outer_guard:
            with self.assertRaises(ProviderIntegrityError):
                self.delivery.run(self.delivery_peer)
        self.assertTrue(self.held.stop.is_set())
        self.assertFalse(self.delivery._state.claimed)
        self.assertFalse(self.delivery._state.retired)
        self.delivery_ports.prepare.assert_not_called()
        with self.assertRaises(ProviderIntegrityError):
            self.delivery.run(self.delivery_peer)
        self.delivery._invalidate()
        self.assertTrue(self.delivery._state.retired)


class OrdinaryInitialClaudeDeliveryTests(OrdinaryInitialWorkerDeliveryTests):
    """Run every shared delivery control again on the approved Claude Full binding."""

    delivery_kind = "claude"

    def claude_frame(self, size):
        body = json.dumps(self.request_body()).encode()
        pad = 0
        for _ in range(4):
            # Trailing JSON whitespace keeps the strict stock body valid; Content-Length may change width.
            raw = self.wire(body + b" " * pad)
            if len(raw) == size:
                return raw
            pad += size - len(raw)
            self.assertGreaterEqual(pad, 0)
        self.fail("no exact Claude frame size")

    def test_exact_header_and_body_caps_are_accepted(self):
        # Claude bounds the whole frame, separator included, rather than header and body separately.
        frame = self.claude_frame(_WIRE_BYTES)
        self.make_delivery(approved_frame=frame, shutdown=True)
        self.delivery.run(self.delivery_peer)
        self.assert_stock_reply(self.delivery_readback())
        self.assert_initial_effects()

    def test_one_byte_over_the_whole_frame_cap_refuses_before_prepare(self):
        frame = self.claude_frame(_WIRE_BYTES + 1)
        self.assertLessEqual(len(frame.partition(b"\r\n\r\n")[2]), MAX_HTTP_BODY)
        self.make_delivery(approved_frame=frame)
        self.assert_delivery_refused()
        self.delivery_ports.prepare.assert_not_called()
        self.assertEqual(self.effects, [])

    def test_claude_reply_uses_a_fresh_host_response_id(self):
        identifiers = []
        for _ in range(2):
            self.make_delivery(shutdown=True)
            self.delivery.run(self.delivery_peer)
            raw = self.delivery_readback()
            self.assert_stock_reply(raw)
            response = self.decode_http_sse(raw)[-1]["response"]
            self.assertRegex(response["id"], r"\Aresp_[0-9a-f]{32}\Z")
            self.assertEqual(response["output"][0]["id"], "msg_" + response["id"][5:])
            identifiers.append(response["id"])
            self.assert_initial_effects()
        self.assertNotEqual(*identifiers)

    def test_claude_pins_require_plain_independent_native_evidence(self):
        class Text(str):
            pass

        @dataclass(frozen=True)
        class Lookalike:
            challenge: str
            sdk_sha256: str

        self.make_delivery()
        pins = self.delivery_pins
        claude = pins.claude

        def native(session=pins.session, challenge=claude.challenge):
            # Re-seal the packet for the changed identifiers so only the check under test can refuse.
            packet = sha256(json.dumps(
                {"type": "user", "session": session, "challenge": challenge, "role": "user", "text": self.prompt},
                ensure_ascii=False, separators=(",", ":"),
            ).encode() + b"\n").hexdigest()
            return {"session": session, "claude": replace(claude, challenge=challenge), "packet_sha256": packet}

        self.assertEqual(native()["packet_sha256"], pins.packet_sha256)
        selection = pins.first_pins.selection
        for changes in (
            {"claude": None},
            {"claude": (claude.challenge, claude.sdk_sha256)},
            {"claude": Lookalike(claude.challenge, claude.sdk_sha256)},
            native(challenge=Text(claude.challenge)),
            native(challenge="A" * 32),
            native(challenge=pins.session),
            native(session=Text(pins.session)),
            native(session="session-a"),
            {"claude": replace(claude, challenge="3" * 32)},
            {"claude": replace(claude, sdk_sha256=Text(claude.sdk_sha256))},
            {"claude": replace(claude, sdk_sha256=pins.packet_sha256)},
            {"packet_sha256": sha256(self.native_wire("google", self.prompt.encode())).hexdigest()},
            {"packet_sha256": Text(pins.packet_sha256)},
            {"first_pins": replace(pins.first_pins, selection=replace(
                selection, target=replace(selection.target, kind="google")))},
        ):
            with self.subTest(pin=tuple(changes)), self.assertRaises(ProviderIntegrityError):
                self.build_delivery(**changes)
        self.assertFalse(self.delivery._state.claimed)
        self.delivery_ports.prepare.assert_not_called()
        self.assertEqual(self.effects, [])

    def test_packet_codec_failure_refuses_and_interrupt_propagates(self):
        self.make_delivery()
        with patch.object(text_delivery, "native_packet", side_effect=ValueError("codec")):
            with self.assertRaises(ProviderIntegrityError) as raised:
                self.build_delivery()
        self.assertIsNone(raised.exception.__cause__)
        self.assertTrue(raised.exception.__suppress_context__)
        with patch.object(text_delivery, "native_packet", side_effect=KeyboardInterrupt), \
                self.assertRaises(KeyboardInterrupt):
            self.build_delivery()
        self.assertEqual(self.effects, [])

    def test_google_binding_refuses_a_claude_record(self):
        self.make_delivery(kind="google")
        with self.assertRaises(ProviderIntegrityError):
            self.build_delivery(claude=text_delivery._ClaudeNative("2" * 32, self.claude_sdk_sha256))
        self.assertEqual(self.effects, [])

    def test_prepare_check_refuses_crossed_native_values_on_its_own(self):
        class Text(str):
            pass

        self.make_delivery()
        prepared = self.delivery_prepared
        def check(value, transfer):
            text_delivery._check_prepared(self.delivery_pins, self.delivery._profile, value, transfer)

        check(prepared, self.transfer)
        native = prepared.native_prompt
        sdk, packet = self.claude_sdk_sha256, self.delivery_pins.packet_sha256
        for alter in (
            {"native_prompt": replace(native, challenge="3" * 32)},
            {"native_prompt": replace(native, challenge=Text(native.challenge))},
            {"native_prompt": replace(native, session=Text(native.session))},
            {"native_prompt": replace(native, challenge=None)},
            {"native_prompt": replace(native, session="session-a")},
        ) + tuple(
            {"held": replace(prepared.held, local_handoffs=value),
             "observed_application": replace(prepared.observed_application, local_handoffs=value)}
            for value in ((packet, sdk), (packet,), (sha256(b"changed SDK slot").hexdigest(), packet))
        ):
            with self.subTest(alter=tuple(alter)), self.assertRaises(ProviderIntegrityError):
                check(replace(prepared, **alter), self.transfer)

    def test_crossed_challenge_and_handoffs_refuse_before_capture(self):
        class Text(str):
            pass

        sdk, packet = self.claude_sdk_sha256, sha256(self.native_wire("claude", self.prompt.encode())).hexdigest()

        def handoffs(value):
            return lambda p: replace(p, held=replace(p.held, local_handoffs=value),
                                     observed_application=replace(p.observed_application, local_handoffs=value))

        for alter in (
            lambda p: replace(p, native_prompt=replace(p.native_prompt, challenge="3" * 32)),
            lambda p: replace(p, native_prompt=replace(p.native_prompt, challenge=Text("2" * 32))),
            lambda p: replace(p, native_prompt=replace(p.native_prompt, session=Text("1" * 32))),
            lambda p: replace(p, native_prompt=replace(p.native_prompt, challenge=None)),
            handoffs((packet, sdk)),
            handoffs((packet,)),
            handoffs((sha256(b"changed SDK slot").hexdigest(), packet)),
            handoffs((Text(sdk), packet)),
        ):
            with self.subTest(alter=alter):
                self.make_delivery()
                prepare = self.delivery_ports.prepare.side_effect
                self.delivery_ports.prepare.side_effect = lambda *args: alter(prepare(*args))
                self.assert_delivery_refused()
                self.delivery_ports.accepted_spend.assert_not_called()
                self.assertEqual(self.effects, [])
                self.assertIs(self.delivery_pins.dispatch._state, first_dispatch._Status.CLOSED)

    def test_a_supplied_total_refuses_after_the_charge_is_kept(self):
        def with_total(observed):
            return replace(observed, usage=replace(observed.usage, total_count=3))

        for sides in (("application", "native"), ("application",), ("native",)):
            with self.subTest(sides=sides):
                self.make_delivery()
                complete = self.delivery_ports.complete.side_effect

                def totals(receipt, window, sides=sides):
                    completion = complete(receipt, window)
                    application, native = completion.application, completion.native
                    if "application" in sides:
                        application = replace(application, observed=with_total(application.observed))
                    if "native" in sides:
                        native = replace(native, observed=with_total(native.observed))
                    return replace(completion, application=application, native=native)

                self.delivery_ports.complete.side_effect = totals
                self.assert_delivery_refused()
                self.assertIsNotNone(self.committed)
                self.assertEqual(self.publication.exchange_count, 1)
                self.submission_read.assert_not_called()
                self.assertEqual(self.delivery_readback(), b"")
                self.assert_initial_effects()


class _InitialTextRouteFixture(_InitialWorkerDeliveryFixture):
    def route_inputs(self, kind="google"):
        collected, held, selection, self.approval = self.make_case(kind)
        composed = self.composed = _ComposerCase(collected, held, selection)
        row = next(row for row in collected.catalog.rows if row.target is selection.target)
        epoch = composed.pins.proposal_epoch
        first_pins = first_dispatch._FirstWritePins(
            "synthetic-owner", "synthetic-workspace", selection, composed.pins,
            replace(composed.now, nanoseconds=4000),
        )
        self.job = self.delivery_peer = self.delivery_case = None
        self.events = []
        self.start_sample = 100
        self.ready_samples = 0
        self.kind = kind
        self.prompt_input = text_delivery._PROMPT
        self.alter_loan = lambda loan: loan
        self.alter_outcome = lambda pair: pair
        instances = {
            "google": DiscoveryInstance("google", "home", True, "subscription"),
            "claude": DiscoveryInstance("claude", "work", True, "subscription"),
            "openai": DiscoveryInstance("openai", "probe", True, "subscription"),
        }
        self.route_ports = text_delivery._RoutePorts(
            Mock(side_effect=self.display_route), Mock(side_effect=self.edit_route),
            Mock(side_effect=self.show_route_draft), Mock(side_effect=self.enter_route),
            Mock(side_effect=self.cutover_route),
        )
        self.route_currentness = Mock(side_effect=self.route_current)
        return dict(
            collected=collected, held=held,
            proposal=ordinary_selected_route._PickerProposal(
                row.scoped_provider_id, row.target.model, epoch, selection.event_id, selection.context,
            ),
            approved=ordinary_selected_route._ApprovedPick(held, row, epoch, selection.event_id),
            owner=composed.owner, opening=composed.opening, first_pins=first_pins, instance=instances[kind],
            require_current=self.route_currentness, ports=self.route_ports,
        )

    def display_route(self, rendered):
        self.events.append("display")
        self.assertIs(rendered.selection, self.composed.selection)
        self.assertIs(rendered.row.target, self.composed.selection.target)
        self.render_generation = rendered.render_generation
        self.visible = rendered.draft
        return composer._DisplayAck(self.composed.observe(), self.render_generation, self.visible.digest)

    def edit_route(self):
        self.events.append("edit")
        return composer._Replace(self.composed.observe(), self.visible.revision, self.prompt_input)

    def show_route_draft(self, rendered):
        self.events.append("show")
        self.assertEqual(rendered.prompt, self.prompt_input)
        self.visible = rendered
        self.render_generation += 1
        return composer._DraftAck(
            self.composed.observe(), self.render_generation, rendered.revision, rendered.digest,
        )

    def enter_route(self):
        self.events.append("enter")
        return composer._Enter(
            self.composed.observe(), self.render_generation, self.visible.revision, self.visible.digest,
        )

    def route_current(self, pins, phase, prepared):
        if phase == "start":
            self.events.append("start")
            self.assertIsNone(prepared)
            return replace(pins.cutoff, nanoseconds=self.start_sample)
        if phase == "ready":
            self.events.append("ready-current")
            self.ready_samples += 1
            self.assertIs(prepared, self.delivery_case.prepared)
            return replace(pins.cutoff, nanoseconds=260)
        return self.clock()

    def cutover_route(self, job):
        self.events.append("cutover")
        self.job = job
        started = job._state
        self.assertIs(type(started), first_dispatch._Started)
        self.assertIs(started.submission.selection, self.composed.selection)
        self.assertEqual(started.submission.draft.prompt, text_delivery._PROMPT)
        raw = self.wire(self.request_body())
        cookie, peer_port = self.start_delivery_fixture(self.kind, self.approval, raw, raw, True)
        case = _FirstDispatchCase(
            self.composed, self.approval, started.submission.submitted_at, self.make_worker_target(), raw,
            dispatch=job, pins=started.pins,
        )
        guards = self.prepare_write_grant(case, self.operation)
        fixture = self.write_evidence(
            case, self.kind, self.prompt, guards, self.operation, self.transfer, self.clock, capture=False,
        )
        self.delivery_material(fixture, cookie, peer_port, self.complete_route_pair)
        loan = text_delivery._RouteLoan(self.delivery_pins, self.delivery_ports, self.delivery_authority,
                                        self.delivery_peer)
        self.assertEqual(repr(loan), "Delivery(<redacted>)")
        return self.alter_loan(loan)

    def complete_route_pair(self, receipt, window):
        return self.alter_outcome(self.complete_route(receipt, window))

    @contextmanager
    def observe_route(self):
        with ExitStack() as stack:
            yield SimpleNamespace(**{
                name: stack.enter_context(patch.object(cls, attr, autospec=True, side_effect=getattr(cls, attr)))
                for name, cls, attr in (
                    ("take", composer._Composer, "take_submission"),
                    ("close_composer", composer._Composer, "close"),
                    ("start", first_dispatch._FirstDispatch, "start"),
                    ("ready", first_dispatch._FirstDispatch, "ready"),
                    ("close_job", first_dispatch._FirstDispatch, "close"),
                    ("construct", text_delivery._InitialWorkerDelivery, "__init__"),
                    ("run", text_delivery._InitialWorkerDelivery, "run"),
                    ("settle", text_delivery._InitialWorkerDelivery, "_settle"),
                    ("cleanup", text_delivery._InitialWorkerDelivery, "_cleanup"),
                    ("retire", PreparedRouteGrant, "retire"),
                )
            })

    def assert_route_refused(self, arguments):
        with self.assertRaisesRegex(ProviderIntegrityError, "^ordinary_text_delivery_refused$") as caught:
            text_delivery._run_initial_text_route(**arguments)
        self.assertIsNone(caught.exception.__cause__)
        self.assertIsNone(caught.exception.__context__)

    def parent_close(self):
        if self.delivery_case is not None and not self.delivery_case.grant._spent:
            self.delivery_case.grant.retire()
        if self.delivery_peer is not None:
            self.delivery_peer.close()

    def assert_no_route_write(self):
        self.assertEqual(self.effects, [])
        self.assertIsNone(self.committed)
        self.delivery_ports.prepare.assert_not_called()
        self.delivery_ports.complete.assert_not_called()
        self.submission_read.assert_not_called()
        self.assertGreaterEqual(self.delivery_peer.fileno(), 0)
        self.assertEqual(select.select([self.worker], [], [], 0)[0], [])


class _InitialCutoverFixture(_InitialTextRouteFixture):
    def cutover_inputs(self, kind="google", *, admission_digest="a" * 64):
        args = self.route_inputs(kind)
        self.cutover_stages = []
        self.effects = []
        self.committed = self.receipt = self.recovery = None
        self.publish_attempt = lambda window, attempt: window.publish(attempt)
        self.submission_ordinals = []
        self.grants = []
        self.stop = Event()
        self.acquisition = initial_cutover._Acquisition()
        self.issued = self.launch = self.relay_task = self.prepared = None
        self.ready_sample = None
        self.tick = self.current_floor = 99
        self.deadline = time.monotonic() + 10
        self.operation = sha256(b"fixture Full fixed-ok operation").hexdigest()
        self.transfer_id = "transfer-a"
        approval = self.approval
        self.listener = self.reserve_listener()
        port = self.listener.getsockname()[1]
        self.target = replace(self.make_worker_target(), port=port)
        self.binding = WorkerHandoffBinding(
            approval.binding.scoped_id, approval.binding.worker_incarnation, "relay-a", port,
        )
        self.receiver, self.relay = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        self.addCleanup(self.receiver.close)
        self.addCleanup(self.relay.close)
        self.key = b"f" * 32
        self.peer = (os.getpid(), os.getuid(), os.getgid())
        self.control = os.fstat(self.receiver.fileno())
        self.namespace = sha256(b"synthetic worker namespace").hexdigest()
        self.cutover_adapter = Mock(spec=_ConfigAdapter, wraps=_ConfigAdapter())
        self.cutover_clock = self.clock
        self.cutover_ports = text_delivery._Ports(
            Mock(side_effect=self.prepare_cutover_delivery),
            Mock(side_effect=self.accepted_spend), Mock(side_effect=self.observe_turn),
            Mock(side_effect=self.complete_route_pair),
        )
        self.cutover_submission = Mock(side_effect=self.observe_submission)
        self.services = initial_cutover._Services(
            retire=Mock(side_effect=self.retire_discovery), prepare=Mock(side_effect=self.prepare_worker),
            authorize=Mock(side_effect=self.authorize_worker), publish=Mock(side_effect=self.publish_worker),
            launch_record=Mock(side_effect=self.lookup_launch), attach=Mock(side_effect=self.attach_worker),
            submit=Mock(side_effect=self.submit_worker), observe_stream=Mock(side_effect=self.observe_worker),
            current=Mock(side_effect=self.cutover_current), read_authority=Mock(side_effect=self.read_cutover_authority),
            adapters={kind: self.cutover_adapter}, acquisition=self.acquisition, admission_digest=admission_digest,
        )
        self.cutover = initial_cutover._InitialCutover(
            args["first_pins"], args["collected"], args["held"], self.services, self.stop, self.deadline,
        )
        self.addCleanup(self.close_grant_and_peer, self.grants, self.acquisition)
        return args

    def reserve_listener(self):
        listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.addCleanup(listener.close)
        for port in range(RELAY_PORT_MIN, RELAY_PORT_MAX + 1):
            try:
                listener.bind(("127.0.0.1", port))
            except OSError as exc:
                if exc.errno != errno.EADDRINUSE:
                    raise
            else:
                listener.settimeout(2)
                return listener
        self.fail("No free approved loopback port for the disposable listener")

    def observe_current_moment(self, sample=None):
        moment = self.clock() if sample is None else replace(self.composed.now, nanoseconds=sample)
        if moment.nanoseconds < self.current_floor:
            raise ValueError("fixture BOOTTIME regression")
        self.current_floor = moment.nanoseconds
        return moment

    def route_current(self, pins, phase, prepared):
        if phase == "start":
            self.assertIsNone(prepared)
        else:
            self.assertIs(prepared, self.prepared)
        self.events.append(phase)
        return self.observe_current_moment(self.ready_sample if phase == "ready" else None)

    def cutover_current(self, scope, stage, prepared):
        self.assertIs(scope.selection, self.composed.selection)
        if prepared is not None:
            if self.prepared is None:
                self.prepared = prepared
            self.assertIs(prepared, self.prepared)
        self.events.append(stage + "-current")
        return self.observe_current_moment()

    def cutover_route(self, job):
        self.events.append("cutover")
        self.job = job
        self.cutover_started = job._state
        return self.cutover(job)

    def record_cutover_effect(self, stage):
        self.cutover_stages.append(stage)
        self.events.append(stage)
        self.assertIs(type(self.cutover_started), first_dispatch._Started)
        self.assertIs(self.job._state, self.cutover_started)
        self.assertTrue(all(not grant._spent for grant in self.grants))
        self.assertEqual(self.effects, [])
        self.assertIsNone(self.committed)

    def retire_discovery(self, scope):
        self.record_cutover_effect("retire")
        return initial_cutover._Retired(
            scope, "synthetic-discovery-retirement", "e" * 64, self.clock(), True,
        )

    def prepare_worker(self, scope, retired):
        self.record_cutover_effect("prepare")
        binding = self.approval.binding
        return initial_cutover._Released(
            scope, retired, binding.placement_digest, binding.worker_incarnation,
            "f" * 64, self.clock(), "c" * 64, True,
        )

    def authorize_worker(self, scope, released):
        self.record_cutover_effect("authorize")
        started = self.cutover_started
        self.raw = self.wire(self.request_body(), port=self.target.port)
        case = self.delivery_case = _FirstDispatchCase(
            self.composed, self.approval, started.submission.submitted_at, self.target, self.raw,
            dispatch=self.job, pins=started.pins, standalone=False,
        )
        self.guards = self.prepare_write_grant(case, self.operation, stop=self.stop)
        grant_fence, outer_guard, canonical_guard, checker, _, _ = self.guards
        self.grants.append(case.grant)
        google = self.kind == "google"
        self.session, self.correlation = ("session-a", "3") if google else ("1" * 32, "2" * 32)
        native = None if google else text_delivery._ClaudeNative(self.correlation, self.claude_sdk_sha256)
        self.packet = sha256(self.native_wire(self.kind, self.prompt.encode())).hexdigest()
        self.cutover_authority = text_delivery._Authority(
            scope.owner_instance, "holder-a", "attempt-a", self.operation, self.approval.binding,
            sha256(b"owned endpoint").hexdigest(), self.approval.binding.registration.generation,
            "approval-revision-a", "policy-revision-a", "token-revision-a", case.grant_deadline, True,
        )
        context = initial_cutover._JustIssued(
            self.cutover_authority, outer_guard, grant_fence, canonical_guard, checker, self.session, self.packet,
            "app-observer", "native-observer", "charge-observer", "disposal-observer", "fallback-free-response",
            text_result._UsagePolicy("tokens", 4, 4, google), self.cutover_submission, self.cutover_clock,
            native, self.cutover_ports,
        )
        self.issued = initial_cutover._Issued(
            scope, released, self.approval, case.grant, self.target, self.transfer_id, context,
        )
        self.launch = initial_cutover._Launch(
            scope, released, self.transfer_id, self.binding, self.receiver, self.control.st_dev, self.control.st_ino,
            self.key, self.peer, self.namespace, self.approval.binding.placement_digest, self.target, True,
        )
        return self.issued

    def read_cutover_authority(self, scope, issued):
        self.assertIs(scope, self.issued.scope)
        return replace(self.cutover_authority)

    def publish_worker(self, scope, released, ref, raw):
        self.record_cutover_effect("publish")
        self.published_config = raw
        return initial_cutover._Published(scope, released, ref, sha256(self.published_config).hexdigest(), True)

    def lookup_launch(self, scope, released, transfer_id):
        self.record_cutover_effect("launch_record")
        self.assertIs(scope, self.launch.scope)
        self.assertIs(released, self.launch.released)
        self.assertEqual(transfer_id, self.transfer_id)
        return self.launch

    def attach_worker(self, scope, published):
        self.record_cutover_effect("attach")
        self.listener.listen(1)
        return initial_cutover._ReadyWorker(
            scope, published, self.binding, self.control.st_dev, self.control.st_ino,
            self.peer, self.namespace, self.approval.binding.placement_digest, True,
        )

    def submit_worker(self, scope, ready_worker, transfer_id, prompt):
        self.record_cutover_effect("submit")
        self.assertEqual(prompt, self.prompt.encode())
        self.worker = socket.create_connection(self.listener.getsockname(), timeout=2)
        self.addCleanup(self.worker.close)
        self.worker.sendall(self.wire(self.request_body(prompt.decode()), port=self.target.port))
        self.worker.shutdown(socket.SHUT_WR)
        return initial_cutover._SubmittedInput(scope, ready_worker, transfer_id, sha256(prompt).hexdigest(), True)

    def observe_worker(self, scope, handoff, transfer_id):
        self.record_cutover_effect("observe_stream")
        self.relay_accepted, _ = self.listener.accept()
        self.addCleanup(self.relay_accepted.close)
        self.stream_cookie, self.stream_port = _tcp_identity(self.relay_accepted, self.binding.listening_port)
        self.submission_transfer = reservation._commitment("ordinary-initial-worker-stream-v1", [
            self.binding.scoped_id, self.binding.worker_incarnation, self.binding.relay_incarnation,
            self.approval.request_id, self.approval.event_id, self.transfer_id, self.target.port,
            self.binding.listening_port, self.stream_cookie, self.stream_port, sha256(self.raw).hexdigest(),
        ])
        self.transfer = self.submission_transfer
        pool = self.enterContext(ThreadPoolExecutor(max_workers=1))
        self.relay_task = pool.submit(
            send_original_worker, self.relay, self.relay_accepted, self.binding, self.key,
            deadline=min(time.monotonic() + 2, self.deadline),
        )
        return initial_cutover._Stream(scope, handoff, transfer_id, self.stream_port, self.stream_cookie)

    def prepare_cutover_delivery(self, frame_digest, transfer):
        case, held, offer, observed, _, self.archive, self.effects, self.releases, _ = self.write_evidence(
            self.delivery_case, self.kind, self.prompt, self.guards, self.operation, self.transfer, self.cutover_clock,
            capture=False,
        )
        self.bind_prepared_delivery(case, held, offer, observed)
        self.submission_authority = replace(self.cutover_authority)
        return self.prepare_delivery(frame_digest, transfer)

    def parent_close(self):
        self.listener.close()
        self.receiver.close()
        try:
            if self.relay_task is not None:
                self.relay_task.result(timeout=3)
        except (WorkerHandoffError, ConnectionResetError):
            pass  # The parent may abandon the relay before the receive challenge.
        finally:
            self.relay.close()
            self.close_grant_and_peer(self.grants, self.acquisition)

    @staticmethod
    def close_grant_and_peer(grants, acquisition):
        try:
            for grant in grants:
                if not grant._spent:
                    grant.retire()
        finally:
            if acquisition.peer is not None:
                acquisition.peer.close()


class OrdinaryInitialCutoverTests(_InitialCutoverFixture, unittest.TestCase):
    def test_google_uses_the_real_cutover_to_deliver_on_its_original_worker(self):
        self.assert_complete_cutover("google")

    def test_claude_uses_the_real_cutover_to_deliver_on_its_original_worker(self):
        self.assert_complete_cutover("claude")

    def assert_complete_cutover(self, kind):
        args = self.cutover_inputs(kind)
        self.assertEqual(
            [(row.target.kind, row.target.model) for row in args["collected"].catalog.rows],
            [("google", "shared"), ("claude", "shared")],
        )
        self.assertNotEqual(args["collected"].catalog.suggestion.kind, kind)
        with self.observe_route() as observed, ExitStack() as stack:
            for name in ("__init__", "project_launch", "for_open_slot", "dispatch_once"):
                method = getattr(PreparedRouteGrant, name)
                stack.enter_context(patch.object(PreparedRouteGrant, name, autospec=True, side_effect=method))
            result = text_delivery._run_initial_text_route(**args)
            self.relay_task.result(timeout=3)
            for method in (PreparedRouteGrant.__init__, PreparedRouteGrant.project_launch,
                           PreparedRouteGrant.dispatch_once, observed.take, observed.start, observed.ready,
                           observed.construct, observed.run, observed.settle, observed.cleanup):
                method.assert_called_once()
            self.assertEqual(PreparedRouteGrant.for_open_slot.call_count, 2)
            observed.retire.assert_not_called()
            self.assertIs(observed.ready.call_args.args[0], self.job)
            self.assertIs(observed.run.call_args.args[1], self.acquisition.peer)
        for held in (self.cutover, self.services, self.acquisition, self.launch, self.issued):
            self.assertEqual(repr(held), "InitialCutover(<redacted>)")
        self.assertEqual(self.cutover_stages, [
            "retire", "prepare", "authorize", "publish", "launch_record", "attach", "launch_record",
            "submit", "observe_stream", "launch_record",
        ])
        self.assertEqual(self.events[:6], ["display", "edit", "show", "enter", "start", "cutover"])
        self.assertLess(self.events.index("return-current"), self.events.index("ready"))
        self.assertEqual(self.composed.consume_calls, 1)
        self.assertEqual(len(self.grants), 1)
        self.assertTrue(self.grants[0]._spent)
        self.cutover_adapter.provider_config_entry.assert_called_once()
        config = json.loads(self.published_config)
        scoped_id = self.approval.binding.scoped_id
        self.assertEqual(config["model"], scoped_id + "/shared")
        self.assertEqual(list(config["providers"]), [scoped_id])
        selected = config["providers"][scoped_id]
        self.assertEqual(list(selected["models"]), ["shared"])
        self.assertEqual(selected["models"]["shared"]["capabilities"],
                         {"tools": False, "input": ["text"], "output": ["text"]})
        self.assertEqual(selected["settings"], {
            "baseURL": f"http://127.0.0.1:{self.target.port}/v1", "apiKey": self.target.worker_token,
        })
        self.assertEqual((config["snapshots"], config["plugins"], "mcp" in config),
                         (False, ["-opencode.tool.*"], False))
        self.assertIs(self.acquisition.state, initial_cutover._AcquisitionState.HELD)
        self.assertEqual(self.relay_accepted.fileno(), -1)
        stream = self.acquisition.peer
        self.assertEqual(_tcp_identity(stream, self.target.port), (self.stream_cookie, self.stream_port))
        response = bytearray()
        while len(response) < result.byte_count:
            chunk = self.worker.recv(result.byte_count - len(response))
            self.assertTrue(chunk)
            response.extend(chunk)
        self.assert_stock_reply(bytes(response))
        self.assertEqual(select.select([self.worker], [], [], 0)[0], [])
        self.assertEqual(result, text_delivery._Submitted(
            self.held.operation, self.transfer, self.committed.history[-1].commit,
            self.stream_cookie, self.stream_port, len(response), sha256(response).hexdigest(),
        ))
        self.assertEqual(json.loads(self.effects[0]), {"provider": kind, "model": "shared", "text": self.prompt})
        self.assert_initial_effects()
        self.assertEqual(self.publication.exchange_count, 1)
        self.assertEqual(self.submission_ordinals, [1, 2, 3])
        self.assertFalse(self.held.scope_cell.state.active)
        self.parent_close()
        self.assertEqual(stream.fileno(), -1)
        self.assertEqual(self.worker.recv(1), b"")


class OrdinaryInitialTextRouteTests(_InitialTextRouteFixture, unittest.TestCase):
    def test_unfiltered_full_picks_each_subscription_and_replies_on_the_original_socket(self):
        for kind in ("google", "claude"):
            with self.subTest(kind=kind):
                arguments = self.route_inputs(kind)
                self.assertEqual(
                    [(row.target.kind, row.target.model) for row in arguments["collected"].catalog.rows],
                    [("google", "shared"), ("claude", "shared")],
                )
                self.assertNotEqual(arguments["collected"].catalog.suggestion.kind, kind)
                with self.observe_route() as observed:
                    sent = text_delivery._run_initial_text_route(**arguments)
                    for once in (observed.take, observed.close_composer, observed.start, observed.ready,
                                 observed.construct, observed.run, observed.settle, observed.cleanup):
                        once.assert_called_once()
                    observed.retire.assert_not_called()  # The accepted grant has spent itself.
                    self.assertIs(observed.ready.call_args.args[0], self.job)
                    self.assertIs(observed.run.call_args.args[1], self.delivery_peer)
                    self.assertEqual(self.events, [
                        "display", "edit", "show", "enter", "start", "cutover", "ready-current", "ready-current",
                    ])
                    self.assertEqual(self.composed.consume_calls, 1)
                    self.assertGreaterEqual(self.delivery_peer.fileno(), 0)
                    raw = bytearray()
                    while len(raw) < sent.byte_count:
                        chunk = self.worker.recv(sent.byte_count - len(raw))
                        self.assertTrue(chunk)
                        raw.extend(chunk)
                    raw = bytes(raw)
                    self.assertGreaterEqual(self.delivery_peer.fileno(), 0)
                    self.assertEqual(select.select([self.worker], [], [], 0)[0], [])
                    self.assert_stock_reply(raw)
                    self.assertEqual(sent, text_delivery._Submitted(
                        self.held.operation, self.transfer, self.committed.history[-1].commit,
                        self.delivery_pins.cookie, self.delivery_pins.peer_port, len(raw), sha256(raw).hexdigest(),
                    ))
                    self.assertEqual(self.held.binding.registration.provider, kind)
                    self.assertEqual(json.loads(self.effects[0]), {
                        "provider": kind, "model": "shared", "text": self.prompt,
                    })
                    self.assert_initial_effects()
                    self.assertEqual(self.publication.exchange_count, 1)
                    self.assertEqual(self.submission_ordinals, [1, 2, 3])
                    self.assertFalse(self.held.scope_cell.state.active)
                    self.assertTrue(self.delivery_case.grant._spent)
                    self.assertEqual(repr(sent), "Delivery(<redacted>)")
                    self.parent_close()
                    self.assertEqual(self.delivery_peer.fileno(), -1)
                    self.assertEqual(self.worker.recv(1), b"")

    def assert_before_opening(self, arguments):
        with self.observe_route() as observed:
            self.assert_route_refused(arguments)
            observed.start.assert_not_called()
            observed.construct.assert_not_called()
        self.assertEqual(self.composed.consume_calls, 0)
        for name in ("display", "edit", "show_draft", "enter", "cutover"):
            getattr(self.route_ports, name).assert_not_called()

    def test_crossed_picker_evidence_and_unsupported_instance_refuse_before_opening(self):
        args = self.route_inputs()
        proposal, approved, pins = args["proposal"], args["approved"], args["first_pins"]
        other = args["collected"].catalog.rows[1]
        changes = (
            {"proposal": replace(proposal, scoped_provider_id=other.scoped_provider_id)},
            {"proposal": replace(proposal, event_id="another-event")},
            {"proposal": replace(proposal, proposal_epoch="another-epoch")},
            {"proposal": replace(proposal, context=replace(proposal.context, request_id="another-request"))},
            {"approved": replace(approved, row=replace(approved.row))},
            {"first_pins": replace(pins, selection=replace(pins.selection, target=other.target))},
            {"first_pins": replace(pins, cutoff=replace(pins.cutoff, resume_epoch="other-resume"))},
            {"instance": replace(args["instance"], label="other")},
            {"instance": replace(args["instance"], kind="claude")},
            {"instance": replace(args["instance"], enabled=False)},
        )
        for change in changes:
            with self.subTest(change=tuple(change)):
                self.assert_before_opening({**args, **change})
        for kind in ("google", "claude"):
            with self.subTest(kind=kind):
                args = self.route_inputs(kind)
                self.assert_before_opening({**args, "instance": replace(args["instance"], auth_mode="api_key")})
        self.assert_before_opening(self.route_inputs("openai"))

    def test_busy_or_foreign_composer_owner_cannot_consume_an_opening(self):
        args = self.route_inputs()
        with self.composed.owner._operation():
            self.assert_before_opening(args)
            self.assertTrue(self.composed.owner._active)
            self.assertFalse(self.composed.owner._reentered)
        with ThreadPoolExecutor(max_workers=1) as pool:
            pool.submit(self.assert_before_opening, args).result(timeout=2)

    def test_wrong_render_other_prompt_stale_start_and_replayed_opening_never_cut_over(self):
        for fault in ("render", "prompt", "stale start"):
            with self.subTest(fault=fault):
                args = self.route_inputs()
                if fault == "render":
                    self.route_ports.show_draft.side_effect = lambda rendered: replace(
                        self.show_route_draft(rendered), digest=sha256(b"different draft").hexdigest(),
                    )
                elif fault == "prompt":
                    self.prompt_input = b"Different prompt"
                else:
                    self.start_sample = 1
                with self.observe_route() as observed:
                    self.assert_route_refused(args)
                    observed.close_composer.assert_called_once()
                    observed.ready.assert_not_called()
                    observed.construct.assert_not_called()
                    self.assertEqual(self.composed.consume_calls, 1)
                    self.assert_route_refused(args)
                    observed.close_composer.assert_called_once()
                self.assertTrue(self.composed.consumed)
                self.assertEqual(self.composed.consume_calls, 1)
                self.route_ports.cutover.assert_not_called()

    def test_each_busy_loan_guard_refuses_without_construction_or_scope_cleanup(self):
        for field in ("outer_guard", "grant_fence", "canonical_guard"):
            with self.subTest(field=field), ExitStack() as locks:
                args = self.route_inputs()

                def retain_lock(loan):
                    locks.enter_context(getattr(loan.pins, field))
                    return loan

                self.alter_loan = retain_lock
                with self.observe_route() as observed:
                    observed.construct.side_effect = AssertionError("busy guard reached delivery construction")
                    observed.ready.side_effect = AssertionError("busy guard reached ready")
                    self.assert_route_refused(args)
                    observed.close_job.assert_called_once_with(self.job)
                    for skipped in (observed.construct, observed.ready, observed.run, observed.cleanup,
                                    observed.retire):
                        skipped.assert_not_called()
                    self.assertIs(self.job._state, first_dispatch._Status.CLOSED)
                    self.assertTrue(getattr(self.delivery_pins, field).locked())
                    self.assertTrue(self.held.scope_cell.state.active)
                    self.assertFalse(self.held.stop.is_set())
                    self.assertFalse(self.delivery_case.grant._spent)
                    self.assert_no_route_write()
                    locks.close()
                    self.parent_close()
                    observed.retire.assert_called_once_with(self.delivery_case.grant)

    def test_crossed_or_malformed_loans_leave_disposal_to_the_parent(self):
        for fault in ("loan", "peer", "dispatch", "pins", "transfer", "approval", "port alias", "changed job"):
            with self.subTest(fault=fault):
                args = self.route_inputs()

                def crossed(loan):
                    pins = loan.pins
                    if fault == "loan":
                        return (loan.pins, loan.ports, loan.current, loan.peer)
                    if fault == "peer":
                        return replace(loan, peer=object())
                    if fault == "dispatch":
                        pins = replace(pins, dispatch=first_dispatch._FirstDispatch(require_current=Mock()))
                    elif fault == "pins":
                        pins = replace(pins, first_pins=replace(pins.first_pins))
                    elif fault == "transfer":
                        pins = replace(pins, transfer_id="transfer-b")
                    elif fault == "approval":
                        pins = replace(pins, approval=replace(pins.approval, prompt_sha256="a" * 64))
                    elif fault == "port alias":
                        pins = replace(pins, observe_submission=loan.ports.complete)
                    else:
                        self.job.close()
                    return replace(loan, pins=pins)

                self.alter_loan = crossed
                with self.observe_route() as observed:
                    self.assert_route_refused(args)
                    observed.construct.assert_not_called()
                    observed.ready.assert_not_called()
                    observed.cleanup.assert_not_called()
                    observed.close_job.assert_called_once_with(self.job)
                    observed.retire.assert_not_called()
                    self.assert_no_route_write()
                    self.parent_close()
                    observed.retire.assert_called_once_with(self.delivery_case.grant)

    def test_interrupted_loan_return_closes_only_the_local_started_job(self):
        args = self.route_inputs()
        interrupt = KeyboardInterrupt("interrupted transfer")
        self.alter_loan = Mock(side_effect=interrupt)
        with self.observe_route() as observed, self.assertRaises(KeyboardInterrupt) as caught:
            try:
                text_delivery._run_initial_text_route(**args)
            finally:
                observed.close_job.assert_called_once_with(self.job)
                observed.construct.assert_not_called()
                observed.cleanup.assert_not_called()
                observed.retire.assert_not_called()
                self.assert_no_route_write()
                self.parent_close()
                observed.retire.assert_called_once_with(self.delivery_case.grant)
        self.assertIs(caught.exception, interrupt)

    def test_ready_refusal_invalidates_delivery_but_parent_retires_unaccepted_grant(self):
        args = self.route_inputs()

        def crossed_ready(loan):
            prepared = replace(loan.pins.prepared, event_id="different-event")
            return replace(loan, pins=replace(loan.pins, prepared=prepared))

        self.alter_loan = crossed_ready
        with self.observe_route() as observed:
            self.assert_route_refused(args)
            observed.construct.assert_called_once()
            observed.ready.assert_called_once()
            observed.run.assert_not_called()
            observed.cleanup.assert_called_once()
            observed.retire.assert_not_called()
            self.assertIs(self.job._state, first_dispatch._Status.CLOSED)
            self.assertFalse(self.held.scope_cell.state.active)
            self.assert_no_route_write()
            self.parent_close()
            observed.retire.assert_called_once_with(self.delivery_case.grant)

    def test_expired_grant_self_retires_before_delivery_starts(self):
        args = self.route_inputs()

        def expire(loan):
            loan.pins.grant._deadline = time.monotonic() - 1
            return loan

        self.alter_loan = expire
        with self.observe_route() as observed:
            self.assert_route_refused(args)
            observed.ready.assert_called_once()
            observed.run.assert_not_called()
            observed.cleanup.assert_called_once()
            observed.retire.assert_not_called()
            self.assertTrue(self.delivery_case.grant._spent)
            self.assertFalse(self.held.scope_cell.state.active)
            self.assert_no_route_write()
            self.parent_close()

    def test_actor_change_after_display_does_not_close_the_composer_from_the_wrong_actor(self):
        args = self.route_inputs()
        with self.observe_route() as observed, ExitStack() as drift:
            def foreign_display(rendered):
                ack = self.display_route(rendered)
                for module in (composer, first_dispatch):
                    drift.enter_context(patch.object(module, "getpid", return_value=os.getpid() + 1))
                return ack

            self.route_ports.display.side_effect = foreign_display
            self.assert_route_refused(args)
            observed.close_composer.assert_not_called()
            observed.close_job.assert_not_called()
            observed.start.assert_not_called()
            self.route_ports.edit.assert_not_called()
            self.route_ports.cutover.assert_not_called()
            self.assertTrue(self.composed.consumed)

    def test_actor_change_during_cutover_leaves_started_job_and_loan_to_owner(self):
        args = self.route_inputs()
        with ExitStack() as moved, self.observe_route() as observed:
            def child_return(loan):
                moved.enter_context(patch.object(first_dispatch, "getpid", return_value=os.getpid() + 1))
                return loan

            self.alter_loan = child_return
            self.assert_route_refused(args)
            observed.close_job.assert_not_called()
            observed.construct.assert_not_called()
            observed.ready.assert_not_called()
            self.assertIs(type(self.job._state), first_dispatch._Started)
            self.assertTrue(self.held.scope_cell.state.active)
            self.assertFalse(self.held.stop.is_set())
            self.assert_no_route_write()
            moved.close()
            self.job.close()
            self.parent_close()
            observed.retire.assert_called_once_with(self.delivery_case.grant)

    def test_interrupt_after_ready_or_begin_retires_the_accepted_grant_once(self):
        for phase in ("ready", "begin"):
            with self.subTest(phase=phase):
                args = self.route_inputs()
                interrupt = KeyboardInterrupt(phase)
                begin = text_delivery._InitialWorkerDelivery._begin
                ready = first_dispatch._FirstDispatch.ready

                def interrupt_ready(job, **kwargs):
                    ready(job, **kwargs)
                    self.assertIs(type(job._state), first_dispatch._Ready)
                    raise interrupt

                def interrupt_begin(delivery):
                    begin(delivery)
                    self.assertTrue(delivery._used)
                    self.assertTrue(delivery._running)
                    raise interrupt

                with self.observe_route() as observed:
                    if phase == "ready":
                        observed.ready.side_effect = interrupt_ready
                        gap = ExitStack()
                    else:
                        gap = patch.object(text_delivery._InitialWorkerDelivery, "_begin", autospec=True,
                                           side_effect=interrupt_begin)
                    with gap, self.assertRaises(KeyboardInterrupt) as caught:
                        text_delivery._run_initial_text_route(**args)
                    self.assertIs(caught.exception, interrupt)
                    observed.ready.assert_called_once()
                    self.assertEqual(observed.run.call_count, int(phase == "begin"))
                    observed.cleanup.assert_called_once()
                    self.assertEqual(observed.cleanup.call_args.kwargs, {"interrupted": True})
                    observed.retire.assert_called_once_with(self.delivery_case.grant)
                    self.assertIs(self.job._state, first_dispatch._Status.CLOSED)
                    self.assertFalse(self.held.scope_cell.state.active)
                    self.assert_no_route_write()
                    self.parent_close()
                    observed.retire.assert_called_once_with(self.delivery_case.grant)


    def test_malformed_completion_pair_never_deposits_or_submits_after_real_charge(self):
        class Pair(tuple):
            pass

        for alter in (list, Pair, lambda pair: (pair[0],), lambda pair: (*pair, None),
                      lambda pair: (None, pair[1]), lambda pair: (pair[0], None), reversed):
            with self.subTest(alter=alter):
                args = self.route_inputs()
                self.alter_outcome = alter
                with self.observe_route() as observed:
                    self.assert_route_refused(args)
                    observed.settle.assert_not_called()
                    observed.cleanup.assert_called_once()
                self.assert_initial_effects()
                self.assertEqual(self.publication.exchange_count, 1)
                self.submission_read.assert_not_called()
                self.assertEqual(self.delivery_readback(), b"")

    def test_crossed_settlement_and_drift_in_protected_authority_withhold_the_reply(self):
        for fault in ("settlement", "authority"):
            with self.subTest(fault=fault):
                args = self.route_inputs("claude")

                def change(pair):
                    decision, completion = pair
                    if fault == "settlement":
                        decision = replace(decision, transfer_commitment="a" * 64)
                    else:
                        self.submission_authority = replace(self.submission_authority, token_revision="new-token")
                    return decision, completion

                self.alter_outcome = change
                with self.observe_route() as observed:
                    self.assert_route_refused(args)
                    observed.settle.assert_called_once()
                    observed.cleanup.assert_called_once()
                self.assertEqual(self.submission_ordinals, [1] if fault == "authority" else [])
                self.assert_initial_effects()
                self.assertEqual(self.publication.exchange_count, 1)
                self.assertEqual(self.delivery_readback(), b"")

    def test_uncertain_provider_acceptance_preserves_terminal_uncertainty(self):
        args = self.route_inputs()

        def lose_acceptance(loan):
            lost = Mock(side_effect=OSError("synthetic lost acceptance"))
            held = replace(self.held, ports=replace(self.held.ports, observe_acceptance=lost))
            self.delivery_prepared = replace(self.delivery_prepared, held=held)
            return loan

        self.alter_loan = lose_acceptance
        with self.observe_route() as observed:
            with self.assertRaises(first_dispatch._FirstWriteUncertain):
                text_delivery._run_initial_text_route(**args)
            observed.ready.assert_called_once()
            observed.run.assert_called_once()
            observed.cleanup.assert_called_once()
            observed.settle.assert_not_called()
            observed.retire.assert_called_once_with(self.delivery_case.grant)
        self.assertEqual(len(self.effects), 1)
        self.assertEqual(self.releases, [True])
        self.assertIs(self.job._state, first_dispatch._Status.QUARANTINED)
        self.assertTrue(self.delivery_case.grant._spent)
        self.delivery_ports.complete.assert_not_called()
        self.submission_read.assert_not_called()
        self.assertEqual(self.delivery_readback(), b"")

    def test_uncertain_socket_submission_keeps_charge_and_never_retries(self):
        args = self.route_inputs("claude")
        prefix = b"HTTP/1.1 200 "
        send = text_delivery._Socket.send

        def stop_after_prefix(stream, wire):
            count = send(stream, wire[:len(prefix)])
            self.held.stop.set()
            return count

        with self.observe_route() as observed, patch.object(
            text_delivery._Socket, "send", autospec=True, side_effect=stop_after_prefix,
        ) as write:
            self.assert_route_refused(args)
            write.assert_called_once()
            observed.ready.assert_called_once()
            observed.run.assert_called_once()
            observed.cleanup.assert_called_once()
            delivery = observed.run.call_args.args[0]
            self.assertIs(delivery._state.disposition, text_delivery._Disposition.POSSIBLE_PREFIX)
        self.assert_initial_effects()
        self.assertEqual(self.publication.exchange_count, 1)
        self.assertEqual(self.submission_ordinals, [1, 2])
        self.assertEqual(self.delivery_readback(), prefix)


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


class _SuccessorRetentionFixture(_FirstWorkerFixture):
    def make_successor(self, kind="claude"):
        collected, held, selection, approval = self.make_case(kind)
        replacement = _SwitchCase(collected, held, selection, approval)
        replacement.begin()
        return self.make_replacement(replacement, approval, replacement.finish())

    def make_replacement(self, replacement, approval, release, *, offset=0, original=None, grant_factory=None):
        collected = replacement.composer.collected
        held = replacement.composer.held
        selection = replacement.composer.selection
        submission = replacement.consumed.submission
        pins = first_dispatch._FirstWritePins(
            "successor-owner", replacement.pins.workspace, selection, submission.pins,
            replace(submission.submitted_at, nanoseconds=100 + offset if grant_factory is None else 650),
        )
        replacement_pins = first_dispatch._ReplacementPins(
            "successor-handoff", release.transaction, replacement.pins.foreground,
            replacement.pins.workspace, replacement.pins.attempt, replacement.pins,
        )
        claimed = first_dispatch._ClaimedReplacement(
            replacement_pins.handoff_id, pins.owner_instance, replacement_pins.foreground,
            replacement_pins.workspace, replacement_pins.attempt, replacement.consumed,
            release, replace(submission.submitted_at, nanoseconds=20 + offset),
            replace(submission.submitted_at, nanoseconds=30 + offset),
        )
        samples = iter(sample + offset for sample in (40, 70, 80, 90, 95))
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
            release.switcher.custody_released, replace(submission.submitted_at, nanoseconds=60 + offset),
        )
        if original is None:
            raw = self.wire(self.request_body("private prompt"))
            target = self.make_worker_target()
            transfer_id = "transfer-a"
        else:
            raw, target, transfer_id = original
        case = SimpleNamespace(
            collected=collected, held=held, selection=selection, approval=approval,
            replacement=replacement, release=release, submission=submission, pins=pins,
            replacement_pins=replacement_pins, claimed=claimed, claim=claim, current=current,
            dispatch=dispatch, prepared=prepared, target=target, raw=raw, transfer_id=transfer_id,
            moment=lambda sample: replace(submission.submitted_at, nanoseconds=sample),
        )
        if grant_factory is None:
            case.grant = PreparedRouteGrant(
                approval.binding, fence=Lock(), pending_stop=Event(),
                current_binding=Mock(return_value=approval.binding), deadline=time.monotonic() + 30,
            )
            case.grant.retire = Mock(wraps=case.grant.retire)
            case.observed = ObservedFirstWorkerRequest(
                approval.request_id, approval.event_id, approval.binding, transfer_id, sha256(raw).hexdigest(),
            )
        else:
            unclaimed = [case.claimed]

            def claim(pins, replacement):
                if pins is case.pins and replacement is case.replacement_pins and unclaimed:
                    return unclaimed.pop()
                return None

            case.claim.side_effect = claim
        return case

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
            transfer_id=case.transfer_id, grant=case.grant, ref=case.grant.reference,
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

    retention_vectors = (
        ("google--personal", "claude--work",
         "4900f78c34603c097ea56ffcde8ff81b55527782e1ca50e414de1c6aa0fc99af",
         "5885a108ce5e9ec1e7d3e5da4b61f200d9e5c19f33db0c5b908ccefb73a6fc83"),
        ("claude--work", "google--work",
         "d2c28e48132ec3368dd5944b89568f6b7c606e84c21295a5ab7b3e6903b21eac",
         "070b2a1a6f5b8067f2e865016d659ae708d89afa3a078f844b9ca9b64b65f53d"),
        ("google--personal", "google--work",
         "e43fbd101bce9190b76507dbcb314d442a82e70af636df65d61b4a8eb8b77c5d",
         "0aa1e783590efa94207f99bead93022c975623ad660642135bb48464db53ca03"),
        ("google--work", "google--personal",
         "a180f226ca4f449ddeba0e16c5c4c5f7dcce4eac178d2eb89ac89987af14d515",
         "3aac34010166131c6a9fd22d366c6e2725e050a274743524ec84e38e247da1b9"),
    )
    witness_slots = (
        "observation_id", "observer_id", "worker_transfer_commitment", "advance_request_id",
        "selection_event_id", "transfer_id", "frame_sha256", "body_start", "body_end", "body_sha256",
    )
    registration_slots = ("provider", "registration_id", "generation", "label", "selection_epoch")
    prepared_slots = (
        "auth_mode", "model", "route_policy", "worker_incarnation", "turn", "config_digest",
        "placement_digest", "exposure_digest",
    )

    def retention_selection(self, scope, stage, placement, worker_placement):
        kind, label = scope.split("--")
        preflights = (ready("google", "personal", ("shared",)), ready("google", "work", ("shared",)),
                      ready("claude", "work", ("shared",)))
        targets = tuple(DiscoveryTarget(row.spec.kind, row.spec.label, "shared") for row in preflights)
        target = DiscoveryTarget(kind, label, "shared")
        catalog = DiscoveryCatalog(
            tuple(DiscoveryRow(row, scoped_provider_id(row.kind, row.label), f"shared - {row.kind}/{row.label}",
                               DiscoveryBilling.NO_CHARGE, DiscoveryBilling.NO_CHARGE) for row in targets),
            (), None, DiscoverySuggestionStatus.ABSENT,
        )
        collected = StockDiscoveryConfig(_encode_config(catalog), catalog)
        context = OrdinarySelectionContext(
            f"request-{stage}", sha256(collected.config_bytes).hexdigest(),
            DiscoveryPlacement(DiscoveryUiMode.FULL, "foreground"), placement,
        )
        held = HeldOrdinaryDiscovery(context, collected, catalog)
        selection = OrdinarySelection(context, f"event-{stage}", target)
        binding = PreparedRouteBinding(
            ActiveBinding(kind, f"fixture-{scope}", f"generation-{scope}", label, f"epoch-{stage}"),
            "subscription", "shared", "synthetic", f"worker-{stage}", f"turn-{stage}",
            "a" * 64, worker_placement, None,
        )
        plan = ResolvedLaunchPlan(preflights, (), {}, scope, "shared", "full", "fixture")
        approval = PreparedSelectionApproval(context.request_id, selection.event_id, target, worker_placement,
                                             plan, binding)
        return collected, held, selection, approval

    @contextmanager
    def expect_retention_decoder(self, scope):
        with (
            patch.object(ordinary_first_request, "lower_text_request",
                         wraps=ordinary_first_request.lower_text_request) as google,
            patch.object(ordinary_first_request, "lower_stock_request",
                         wraps=ordinary_first_request.lower_stock_request) as claude,
        ):
            yield
        expected, other = (google, claude) if scope.startswith("google--") else (claude, google)
        expected.assert_called_once()
        other.assert_not_called()

    def stage_retention(self, vector=None, *, grant_factory=None):
        predecessor, successor, frame_digest, commitment = self.retention_vectors[0] if vector is None else vector
        collected, held, selection, approval = self.retention_selection(predecessor, "initial", "b" * 64, "c" * 64)
        composed = _ComposerCase(collected, held, selection)
        composed.arm()
        composed.replace_prompt(self.prompt.encode())
        entered = composed.enter_event()
        composed.session.enter(composed.owner, entered)
        original = _FirstDispatchCase(composed, approval, entered.observation.moment, self.make_worker_target(),
                                      self.wire(self.request_body()))
        original.pins = replace(original.pins, workspace="workspace")
        self.addCleanup(original.dispatch.close)
        original.start()
        original.ready()
        with self.expect_retention_decoder(predecessor):
            original.capture()
        parked = original.dispatch._state
        self.assertIs(type(parked), first_dispatch._Sealed)
        self.assertEqual(parked.verified.binding.scoped_id, predecessor)
        original.dispatch.close()
        original.grant.retire.assert_called_once_with()

        selected = self.retention_selection(successor, "switch", "d" * 64, "e" * 64)
        replacement = _SwitchCase(*selected, submit=False)
        _, _, selection, approval = selected
        switcher = replacement.composer
        switcher.now = replace(switcher.now, nanoseconds=410)
        switcher_cutoff = replace(switcher.now, nanoseconds=600 if grant_factory is None else 750)
        switcher.pins = replace(switcher.pins, cutoff=switcher_cutoff)
        switcher.opening = composer._Opening(composer._Observation(selection, switcher.pins, switcher.now))
        switcher.arm()
        switcher.replace_prompt(b"second inert text")
        switcher.session.enter(switcher.owner, switcher.enter_event())
        submission = switcher.session.take_submission(switcher.owner)
        replacement.consumed = switch._Consumed("owner-consumed-transaction", submission)
        self.assertLess(parked.sample, submission.submitted_at.nanoseconds)
        replacement.now = replace(switcher.now, nanoseconds=420)
        replacement.pins = replace(
            replacement.pins, cutoff=replace(replacement.now, nanoseconds=500 if grant_factory is None else 700),
            parked=replace(replacement.pins.parked, process=parked.verified.binding.worker_incarnation,
                           placement_digest=parked.verified.binding.placement_digest),
        )
        replacement.barrier = replacement.new_barrier()
        replacement.barrier.begin_replacement(replacement.owner, replacement.consumed)
        replacement.parked = replacement.retirement(replacement.pins.parked, 425)
        replacement.discovery = replacement.retirement(replacement.pins.switcher, 421)
        replacement.now = replace(replacement.now, nanoseconds=430)
        replacement.ledger.remap_alias(predecessor, "8" * 64)
        replacement.ledger.remap_alias(successor, "9" * 64)
        replacement.ledger.hold_for_alias(predecessor)
        release = replacement.finish()
        self.assertIs(release.parked, replacement.parked)
        self.assertIs(release.switcher, replacement.discovery)
        self.assertEqual(release.parked.generation.placement_digest, parked.verified.binding.placement_digest)
        self.assertEqual(release.parked.generation.process, parked.verified.binding.worker_incarnation)
        self.assertEqual(release.switcher.generation.placement_digest, selection.context.placement_digest)
        self.assertNotEqual(release.parked.release_id, release.switcher.release_id)
        self.assertEqual(release.pins.workspace, original.pins.workspace)
        self.assertEqual(release.successor.generation.placement_digest, approval.binding.placement_digest)
        self.assertEqual(release.successor.binding.scoped_id, successor)
        self.assertEqual(release.successor.binding.model, parked.verified.binding.model)
        self.assertNotEqual(release.successor.binding.registration, parked.verified.binding.registration)

        # Test-owned original frame and transfer. Establish these before verifier or capture reads.
        direction = f"{predecessor}-to-{successor}"
        transfer_id = f"transfer-{direction}"
        target = replace(self.make_worker_target(), worker_token=f"fixture-{direction}")
        raw = self.wire(self.request_body("second inert text"), token=target.worker_token.encode("ascii"))
        body_start = raw.index(b"\r\n\r\n") + 4
        self.assertEqual(sha256(raw).hexdigest(), frame_digest)
        self.assertEqual(sha256(b"r3-test-only-transfer-v1\0" + transfer_id.encode("ascii") + b"\0" + raw).hexdigest(),
                         commitment)
        body_digest = "626c416229dc54c860b8ad1e4cc0344e66112829ec6795766de68e6fb2ba6a9f"
        self.assertEqual(sha256(raw[body_start:]).hexdigest(), body_digest)
        case = self.make_replacement(
            replacement, approval, release, offset=400, original=(raw, target, transfer_id),
            grant_factory=grant_factory,
        )
        case.parked_binding = parked.verified.binding
        kind, label = successor.split("--")
        case.expected_binding = (
            kind, f"fixture-{successor}", f"generation-{successor}", label, "epoch-switch",
            "subscription", "shared", "synthetic", "worker-switch", "turn-switch", "a" * 64, "e" * 64, None,
        )
        case.expected_witness = (
            f"body-{transfer_id}", "inert-independent-fixture", commitment, "request-switch", "event-switch",
            transfer_id, frame_digest, body_start, len(raw), body_digest,
        )
        if grant_factory is None:
            self.addCleanup(case.dispatch.close)
        else:
            self.addCleanup(self.close_successor_write, case)
        self.start(case)
        if grant_factory is not None:
            grant_factory(case)
            case.grant.retire = Mock(wraps=case.grant.retire)
        self.ready(case)
        ready_state = case.dispatch._state
        if grant_factory is not None:
            case.observed = ObservedFirstWorkerRequest(
                approval.request_id, approval.event_id, approval.binding, transfer_id, sha256(raw).hexdigest(),
            )
        witness_binding = replace(approval.binding, registration=replace(approval.binding.registration))
        witness = first_dispatch._OriginalWorkerBodyReadback(
            f"body-{transfer_id}", "inert-independent-fixture", commitment, "request-switch", "event-switch",
            transfer_id, witness_binding, frame_digest, body_start, len(raw), body_digest,
        )
        case.witness = witness
        with self.expect_retention_decoder(successor):
            case.verified = verify_ordinary_first_request(
                raw, submission=ready_state.submission, approved=ready_state.approved, observed=case.observed,
            )
        self.assertIs(case.verified.binding, approval.binding)
        first_dispatch._validate_original_body(raw, case.verified, witness)
        case.current.reset_mock()
        return case

    @staticmethod
    def capture_retention(case, witness):
        case.dispatch.capture(case.raw, observed=case.observed, body_readback=witness)
        return case.dispatch._state

    def assert_retained_witness(self, case, sealed):
        self.assertIs(type(sealed), first_dispatch._ReplacementSealed)
        self.assertIs(sealed.provenance.release, case.release)
        snapshot = sealed.body_readback
        self.assertIsNot(snapshot, case.witness)
        self.assertIs(type(snapshot.binding), tuple)
        self.assertEqual(snapshot.binding, case.expected_binding)
        self.assertEqual(tuple(getattr(snapshot, field) for field in self.witness_slots), case.expected_witness)
        self.assertEqual(set(snapshot.__slots__), {*self.witness_slots, "binding"})
        self.assertEqual(repr(snapshot), "_ReplacementBodyReadback(<redacted>)")
        with self.assertRaises(AttributeError):
            snapshot.body_start = 0

    def assert_no_replacement_write(self, case, sealed):
        with (
            patch.object(first_dispatch, "_validate_first_write_scope") as writer_entry,
            patch.object(first_dispatch._FirstDispatch, "_record_first_write") as reservation_write,
            patch.object(first_dispatch._FirstDispatch, "_sink_first_write") as sink,
            patch.object(PreparedRouteGrant, "dispatch_once") as provider,
        ):
            self.assert_fixed_refusal(case.dispatch.write_first, None, None, None)
        for effect in (writer_entry, reservation_write, sink, provider):
            effect.assert_not_called()
        self.assertIs(case.dispatch._state, sealed)
        case.dispatch.close()
        case.dispatch.close()
        case.grant.retire.assert_called_once_with()

class OrdinarySuccessorFirstDispatchTests(_SuccessorRetentionFixture, unittest.TestCase):
    def test_r3_retains_valid_witness_for_all_four_exact_directions(self):
        for vector in self.retention_vectors:
            with self.subTest(predecessor=vector[0], successor=vector[1]):
                case = self.stage_retention(vector)
                sealed = self.capture_retention(case, case.witness)
                self.assert_retained_witness(case, sealed)
                self.assertEqual([record.args[1] for record in case.current.call_args_list],
                                 ["replacement_capture", "replacement_capture"])
                self.assert_no_replacement_write(case, sealed)

    def test_r3_preserves_no_witness_capture_for_all_four_exact_directions(self):
        for vector in self.retention_vectors:
            with self.subTest(predecessor=vector[0], successor=vector[1]):
                case = self.stage_retention(vector)
                sealed = self.capture_retention(case, None)
                self.assertIs(type(sealed), first_dispatch._ReplacementSealed)
                self.assertIsNone(sealed.body_readback)
                self.assertEqual([record.args[1] for record in case.current.call_args_list],
                                 ["replacement_capture", "replacement_capture"])
                self.assert_no_replacement_write(case, sealed)

    def assert_pre_callback_refusal(self, case, witness):
        with patch.object(case.grant, "require_prepared", wraps=case.grant.require_prepared) as prepared:
            self.assert_fixed_refusal(self.capture_retention, case, witness)
        case.current.assert_not_called()
        prepared.assert_not_called()
        self.assertIs(case.dispatch._state, first_dispatch._Status.CLOSED)
        case.dispatch.close()
        case.grant.retire.assert_called_once_with()

    def test_replacement_refuses_initial_native_pins_before_callbacks(self):
        case = self.stage_retention()
        observed = case.observed
        pins = first_dispatch._NativePrompt(
            case.verified.binding, observed.request_id, observed.event_id, observed.transfer_id,
            "holder-a", "attempt-a", "a" * 64, "1" * 32, "2" * 32,
        )
        with patch.object(case.grant, "require_prepared") as prepared:
            self.assert_fixed_refusal(
                case.dispatch.capture, case.raw, observed=observed, body_readback=case.witness, native_prompt=pins,
            )
        prepared.assert_not_called()
        case.current.assert_not_called()
        self.assertIs(case.dispatch._state, first_dispatch._Status.CLOSED)
        case.grant.retire.assert_called_once_with()

    def test_r3_rejects_only_the_retiring_google_registration_in_both_directions(self):
        for vector in self.retention_vectors[2:]:
            with self.subTest(predecessor=vector[0], successor=vector[1]):
                case = self.stage_retention(vector)
                crossed = replace(case.witness, binding=replace(case.witness.binding,
                                                               registration=case.parked_binding.registration))
                self.assertEqual(replace(crossed.binding, registration=case.witness.binding.registration),
                                 case.witness.binding)
                self.assertEqual(replace(crossed, binding=case.witness.binding), case.witness)
                control = self.stage_retention(vector)
                self.assert_retained_witness(control, self.capture_retention(control, control.witness))
                self.assert_pre_callback_refusal(case, crossed)

    @contextmanager
    def track_retention_reads(self, tracked):
        # Track only the selected physical evidence objects, not traffic from the existing verifier or grant.
        entries = {id(value): (tuple(names), {}) for value, names in tracked}
        with ExitStack() as stack:
            for cls in {type(value) for value, _ in tracked}:
                attribute = cls.__getattribute__
                equal = cls.__eq__

                def get(instance, name, original=attribute):
                    entry = entries.get(id(instance))
                    if entry is not None:
                        names, counts = entry
                        if name in {"__dict__", "private_fixture_value"}:
                            self.fail(f"read unapproved evidence attribute {name}")
                        if name in names:
                            counts[name] = counts.get(name, 0) + 1
                            if counts[name] != 1:
                                self.fail(f"re-read evidence attribute {name}")
                    return original(instance, name)

                def reject_equality(instance, other, original=equal):
                    if id(instance) in entries or id(other) in entries:
                        self.fail("whole evidence object equality")
                    return original(instance, other)

                stack.enter_context(patch.object(cls, "__getattribute__", get))
                stack.enter_context(patch.object(cls, "__eq__", reject_equality))
            yield
        for names, counts in entries.values():
            self.assertEqual(counts, dict.fromkeys(names, 1))

    def test_r3_reads_witness_and_nested_slots_only_once_during_real_capture(self):
        case = self.stage_retention()
        witness = case.witness
        binding = witness.binding
        registration = binding.registration
        object.__setattr__(registration, "private_fixture_value", object())
        with self.track_retention_reads((
            (witness, (*self.witness_slots, "binding")),
            (binding, (*self.prepared_slots, "registration")),
            (registration, self.registration_slots),
        )):
            sealed = self.capture_retention(case, witness)
        self.assert_retained_witness(case, sealed)

    def test_r3_projects_each_physical_authority_slot_once_per_checkpoint(self):
        case = self.stage_retention()
        binding = case.verified.binding
        registration = binding.registration
        entries = ((binding, (*self.prepared_slots, "registration")), (registration, self.registration_slots))
        project = first_dispatch._replacement_binding_projections
        for shared in (False, True):
            with self.subTest(shared_registration=shared):
                other_registration = registration if shared else replace(registration)
                other = replace(binding, registration=other_registration)
                bindings = (*entries, (other, (*self.prepared_slots, "registration")),
                            (other_registration, self.registration_slots))
                with self.track_retention_reads(bindings):
                    length, projections = project(binding, other)
                self.assertEqual(length, len("synthetic"))
                self.assertEqual(projections, (case.expected_binding, case.expected_binding))

        checkpoints = []

        def project_live(*refs, **keywords):
            self.assertIs(refs[0], binding)
            self.assertIs(refs[1], binding)
            checkpoints.append(len(refs))
            with self.track_retention_reads(entries):
                return project(*refs, **keywords)

        with patch.object(first_dispatch, "_replacement_binding_projections", side_effect=project_live):
            sealed = self.capture_retention(case, case.witness)
        self.assertEqual(checkpoints, [3, 2, 2, 2])
        self.assert_retained_witness(case, sealed)

    def test_r3_retained_witness_isolated_from_final_callback_and_later_source_mutation(self):
        case = self.stage_retention()
        observed = case.witness
        registration = observed.binding.registration
        current = case.current.side_effect

        def mutate_on_final_currentness(*args):
            returned = current(*args)
            if case.current.call_count == 2:
                object.__setattr__(observed, "body_sha256", "6" * 64)
                object.__setattr__(registration, "selection_epoch", "changed-at-final-currentness")
            return returned

        case.current.side_effect = mutate_on_final_currentness
        sealed = self.capture_retention(case, observed)
        self.assertEqual(observed.body_sha256, "6" * 64)
        self.assertEqual(registration.selection_epoch, "changed-at-final-currentness")
        self.assert_retained_witness(case, sealed)
        object.__setattr__(observed, "body_sha256", "7" * 64)
        object.__setattr__(registration, "selection_epoch", "changed-after-return")
        self.assert_retained_witness(case, sealed)

    def test_r3_checks_authority_drift_after_each_capture_callback(self):
        for boundary, calls, grant_calls in (("first", 1, 0), ("grant", 1, 1), ("last", 2, 1)):
            for target in ("shared binding", "shared registration", "verifier only", "approval only"):
                with self.subTest(boundary=boundary, target=target):
                    case = self.stage_retention()
                    approved = case.dispatch._state.approved.approval
                    held_binding = approved.binding
                    registration = held_binding.registration
                    current = case.current.side_effect
                    require = case.grant.require_prepared
                    witness = case.witness
                    if target == "shared binding":
                        witness = replace(witness, binding=held_binding)
                    elif target == "shared registration":
                        witness = replace(witness, binding=replace(held_binding))
                    isolated = target in ("verifier only", "approval only")
                    verified = None

                    def verify_capture(*args, **kwargs):
                        nonlocal verified
                        verified = verify_ordinary_first_request(*args, **kwargs)
                        self.assertIs(verified.binding, held_binding)
                        if isolated:
                            independent = replace(held_binding, registration=replace(registration))
                            verified = replace(verified, binding=independent)
                            self.assertEqual(verified.binding, approved.binding)
                            self.assertIsNot(verified.binding, approved.binding)
                            self.assertIsNot(verified.binding.registration, approved.binding.registration)
                        return verified

                    def drift():
                        if not isolated:
                            object.__setattr__(registration, "selection_epoch", "shared-drift")
                            return
                        owner = verified if target == "verifier only" else approved
                        unaffected = approved if target == "verifier only" else verified
                        unchanged = unaffected.binding
                        changed = replace(owner.binding, registration=replace(
                            owner.binding.registration, selection_epoch="isolated-drift",
                        ))
                        object.__setattr__(owner, "binding", changed)
                        self.assertIs(unaffected.binding, unchanged)
                        self.assertEqual(unchanged.registration.selection_epoch, "epoch-switch")

                    def current_with_drift(*args):
                        result = current(*args)
                        if boundary == "first" and case.current.call_count == 1 or (
                            boundary == "last" and case.current.call_count == 2
                        ):
                            drift()
                        return result

                    def grant_with_drift(*args):
                        result = require(*args)
                        if boundary == "grant":
                            drift()
                        return result

                    case.current.side_effect = current_with_drift
                    with (
                        patch.object(first_dispatch, "verify_ordinary_first_request", side_effect=verify_capture),
                        patch.object(case.grant, "require_prepared", side_effect=grant_with_drift) as checked,
                    ):
                        self.assert_fixed_refusal(self.capture_retention, case, witness)
                    self.assertEqual(case.current.call_count, calls)
                    self.assertEqual(checked.call_count, grant_calls)
                    self.assertIs(case.dispatch._state, first_dispatch._Status.CLOSED)
                    case.dispatch.close()
                    case.grant.retire.assert_called_once_with()

    def test_r3_final_currentness_refusal_does_not_publish_snapshot(self):
        case = self.stage_retention()
        current = case.current.side_effect

        def stop_last(*args):
            result = current(*args)
            return replace(result, stopped=True) if case.current.call_count == 2 else result

        case.current.side_effect = stop_last
        with patch.object(case.grant, "require_prepared", wraps=case.grant.require_prepared) as prepared:
            self.assert_fixed_refusal(self.capture_retention, case, case.witness)
        self.assertEqual(case.current.call_count, 2)
        prepared.assert_called_once()
        self.assertIs(case.dispatch._state, first_dispatch._Status.CLOSED)
        case.dispatch.close()
        case.grant.retire.assert_called_once_with()

    def test_r3_rejects_independently_crossed_correspondence_before_callbacks(self):
        for name, change in (
            ("request", lambda w: replace(w, advance_request_id="other-request")),
            ("event", lambda w: replace(w, selection_event_id="other-event")),
            ("transfer", lambda w: replace(w, transfer_id="other-transfer")),
            ("frame", lambda w: replace(w, frame_sha256="0" * 64)),
            ("body", lambda w: replace(w, body_sha256="1" * 64)),
        ):
            with self.subTest(field=name):
                case = self.stage_retention()
                self.assert_pre_callback_refusal(case, change(case.witness))
        for name, replacement in (
            ("provider", "google"), ("registration_id", "other-registration"),
            ("generation", "other-generation"), ("label", "other"),
            ("selection_epoch", "other-epoch"), ("auth_mode", "api_key"), ("model", "other"),
            ("route_policy", "different"), ("worker_incarnation", "other-worker"), ("turn", "other-turn"),
            ("config_digest", "2" * 64), ("placement_digest", "3" * 64), ("exposure_digest", "4" * 64),
        ):
            with self.subTest(binding_field=name):
                case = self.stage_retention()
                binding = case.witness.binding
                if name in self.registration_slots:
                    binding = replace(binding, registration=replace(binding.registration, **{name: replacement}))
                else:
                    binding = replace(binding, **{name: replacement})
                self.assert_pre_callback_refusal(case, replace(case.witness, binding=binding))

    def test_r3_rejects_wrong_body_bounds_even_with_digest_of_that_span(self):
        for start_offset, end_offset in ((1, 0), (0, -1)):
            with self.subTest(start_offset=start_offset, end_offset=end_offset):
                case = self.stage_retention()
                witness = case.witness
                body_start = witness.body_start + start_offset
                body_end = witness.body_end + end_offset
                body_sha256 = sha256(case.raw[body_start:body_end]).hexdigest()
                self.assertLess(body_start, body_end)
                self.assertNotEqual(body_sha256, witness.body_sha256)
                crossed = replace(witness, body_start=body_start, body_end=body_end, body_sha256=body_sha256)
                self.assert_pre_callback_refusal(case, crossed)

    def test_r3_rejects_malformed_evidence_before_object_comparison(self):
        def missing(value, name):
            object.__delattr__(value, name)
            return value

        def missing_registration_type(binding):
            object.__setattr__(binding, "registration", object())
            return binding

        def missing_registration_slot(value):
            missing(value.binding.registration, "selection_epoch")
            return value

        def copy_with_bad_policy(value, policy):
            binding = replace(value.binding)
            object.__setattr__(binding, "route_policy", policy)
            return replace(value, binding=binding)

        class Malformed:
            __eq__ = Mock(side_effect=AssertionError("compared malformed primitive"))

        invalid = Malformed()
        for label, change in (
            ("wrong witness DTO", lambda w: SimpleNamespace(binding=w.binding)),
            ("wrong binding DTO", lambda w: replace(w, binding=object())),
            ("wrong nested DTO", lambda w: replace(w, binding=missing_registration_type(w.binding))),
            ("missing witness slot", lambda w: missing(w, "observer_id")),
            ("missing binding slot", lambda w: replace(w, binding=missing(w.binding, "turn"))),
            ("missing registration slot", lambda w: missing_registration_slot(w)),
            ("malformed ID", lambda w: replace(w, observation_id="invalid id")),
            ("malformed transfer commitment", lambda w: replace(w, worker_transfer_commitment="not-digest")),
            ("malformed digest", lambda w: replace(w, frame_sha256="not-digest")),
            ("bool body start", lambda w: replace(w, body_start=True)),
            ("bool body end", lambda w: replace(w, body_end=False)),
            ("custom request", lambda w: replace(w, advance_request_id=invalid)),
            ("custom policy", lambda w: copy_with_bad_policy(w, invalid)),
        ):
            with self.subTest(evidence=label):
                case = self.stage_retention()
                self.assert_pre_callback_refusal(case, change(case.witness))
        Malformed.__eq__.assert_not_called()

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
            "pins", "prepared", "provenance", "verified", "sample", "grant", "ref", "body_readback",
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


class _SuccessorWriteFixture(_SuccessorRetentionFixture, _FirstWriteFixture):
    @staticmethod
    def close_successor_write(case):
        if case.dispatch._state is not first_dispatch._Status.QUARANTINED:
            case.dispatch.close()

    @staticmethod
    def successor_write_readback(permit, provenance, prepared, phase, *, sample=None, **changes):
        if sample is None:
            sample = 496 if phase == "successor_preflight" else 550
        values = dict(
            permit=permit, provenance=provenance, prepared=prepared, phase=phase,
            moment=replace(provenance.switch_started_at, nanoseconds=sample),
            scopes=permit.lease.release.scopes, foreground_current=True, custody_current=True,
            continuous=True, stopped=False,
        )
        values.update(changes)
        return first_dispatch._SuccessorCurrentReadback(**values)

    @staticmethod
    def expected_commitment(domain, fields):
        canonical = json.dumps(fields, ensure_ascii=True, sort_keys=True, separators=(",", ":")).encode("ascii")
        return sha256(domain.encode("ascii") + b"\0" + canonical + b"\n").hexdigest()

    def successor_intent(self, case, permit, prompt_digest):
        release, lease = case.release, permit.lease
        epoch = release.scopes.epoch
        pins = case.replacement_pins
        submission_pins = case.submission.pins
        return {
            "submission_commitment": self.expected_commitment("ordinary-replacement-submit-v1", [
                pins.handoff_id, pins.transaction, pins.foreground, pins.workspace, pins.attempt,
                submission_pins.input_epoch, submission_pins.proposal_epoch,
                case.approval.request_id, case.approval.event_id, prompt_digest, lease.operation,
            ]),
            "retirement_commitment": self.expected_commitment("ordinary-replacement-retire-v1", [
                pins.handoff_id, release.parked.release_id, release.parked.receipt_digest,
                release.switcher.release_id, release.switcher.receipt_digest,
            ]),
            "custody_commitment": self.expected_commitment("ordinary-replacement-custody-v1", [
                pins.handoff_id, release.successor.generation.generation, release.successor.generation.custody_digest,
                case.approval.binding.worker_incarnation, case.approval.binding.placement_digest,
                permit.empty_generation_sha256, permit.grant_commitment, permit.transfer_commitment,
                permit.endpoint_commitment, epoch.authority, epoch.incarnation, epoch.revision, lease.canonical_scope,
            ]),
        }

    def make_successor_write(self, vector=None, *, capture=True, change_lease=None):
        archive = _ReservationCase(self.enterContext(ExitStack()))
        operation = sha256(b"successor operation").hexdigest()

        def install_grant(case):
            # Independently owned pool lineage and canonical hold scope are different coordinates.
            case.lease = first_dispatch._SuccessorLease(
                case.release, case.replacement_pins.handoff_id, case.pins.owner_instance,
                case.replacement_pins.attempt, operation, archive.binding, "9" * 64,
            )
            if change_lease is not None:
                case.lease = change_lease(case.lease)
            case.guards = self.prepare_write_grant(case, operation, lease=case.lease)

        case = self.stage_retention(vector, grant_factory=install_grant)
        binding = case.approval.binding
        kind = binding.registration.provider
        session, challenge = ("session-a", None) if kind == "google" else ("1" * 32, "2" * 32)
        prior_session = "prior-session" if case.parked_binding.registration.provider == "google" else "3" * 32
        permit = first_dispatch._SuccessorPermit(
            case.lease, case.parked_binding, sha256(b"parked operation").hexdigest(),
            sha256(b"parked original transfer").hexdigest(), prior_session, "successor-holder", session, challenge,
            case.observed.transfer_id, case.witness.worker_transfer_commitment,
            sha256(b"ordinary-first-write-grant-v1\0" + case.grant.reference.value.encode("ascii")).hexdigest(),
            binding.registration.generation, sha256(b"successor owned endpoint").hexdigest(), "f" * 64,
        )
        native_prompt = first_dispatch._NativePrompt(
            binding, case.approval.request_id, case.approval.event_id, permit.transfer_id,
            permit.holder, case.lease.attempt, operation, session, challenge,
        )

        def observe_write(permit, provenance, prepared, phase):
            self.assertTrue(case.guards[1].locked())
            self.assertFalse(case.guards[0].locked())
            scopes = case.replacement.ledger.proof(case.release.successor)
            return self.successor_write_readback(permit, provenance, prepared, phase, scopes=scopes)

        # Both native frames and application packets are fixed inert byte vectors.
        packet = (b'{"provider":"google","model":"shared","text":"second inert text"}' if kind == "google"
                  else b'{"model":"shared","messages":[{"role":"user","content":"second inert text"}]}')
        fixture = SimpleNamespace(
            case=case, lease=case.lease, permit=permit, native_prompt=native_prompt, write_current=Mock(
                side_effect=observe_write,
            ), archive=archive, packet=packet, cell=case.guards[4],
            intent_commitments=self.successor_intent(case, permit, sha256(b"second inert text").hexdigest()),
        )
        _, fixture.held, fixture.offer, fixture.observed, fixture.outer_guard, _, fixture.effects, \
            fixture.release_count, fixture.phase_calls = self.write_evidence(
                case, kind, "second inert text", case.guards, operation, permit.transfer_commitment, None,
                capture=False, successor=fixture,
            )
        if capture:
            self.capture_successor_write(fixture)
        return fixture

    @staticmethod
    def capture_successor_write(fixture, **changes):
        case = fixture.case
        arguments = dict(
            observed=case.observed, body_readback=case.witness, native_prompt=fixture.native_prompt,
            permit=fixture.permit, write_current=fixture.write_current,
        )
        arguments.update(changes)
        return case.dispatch.capture_for_replacement_write(case.raw, **arguments)


class OrdinarySuccessorProviderWriteTests(_SuccessorWriteFixture, unittest.TestCase):
    @staticmethod
    def result_evidence(fixture, receipt):
        held = fixture.held
        key = active_turn._TurnKey(
            held.binding, held.owner_instance, held.holder, held.attempt, held.grant_commitment,
            held.endpoint_commitment,
        )
        spend = active_turn._AcceptedSpend(
            key, receipt.durable_spend_receipt, receipt.first_write_receipt,
            receipt.provider_application_sha256, receipt.accepted_at,
        )
        scope = text_result._ResultScope(
            held.binding, held.owner_instance, held.holder, held.attempt, held.operation, receipt.durable_spend_receipt,
            receipt.first_write_receipt, receipt.provider_application_sha256, held.transfer_commitment,
            held.endpoint_commitment,
        )
        native = fixture.native_prompt
        correlation = "3" if native.challenge is None else native.challenge
        native_digest = held.local_handoffs[-1]
        policy = text_result._UsagePolicy("synthetic_tokens", 20, 20, True)
        origin = text_result._HeldTextResultOrigin(
            receipt, receipt.recorded_reservation, spend, held.transfer_commitment, held.cutoff,
            "application-reader", "response-association", "native-reader", native.session, correlation,
            policy, native_digest,
        )

        def observation(observer, label):
            frame = sha256(label.encode("ascii")).hexdigest()
            return text_result._ObservedTextResult(
                scope, observer, text_result._TerminalResult(label, frame, frame),
                fixture.case.moment(560), True, 1, 0, 0, 0, 0, 0, b"fixed inert reply",
                text_result._TextUsage("synthetic_tokens", 3, 2, 5),
            )

        application = text_result._ApplicationTextResult(
            origin.response_association, observation(origin.application_observer, "application-terminal"),
        )
        native_result = text_result._NativeTextResult(
            native.session, correlation, observation(origin.native_observer, "native-terminal"), native_digest,
        )
        return origin, application, native_result, fixture.case.moment(570)

    def assert_distinct_native_domains(self, fixture, receipt):
        native = fixture.native_prompt
        digest = fixture.held.local_handoffs[-1]
        fields = [
            native.binding.registration.provider, native.holder, native.attempt, native.operation,
            fixture.permit.transfer_commitment, native.session, native.challenge or "3", digest,
        ]
        initial = self.expected_commitment("ordinary-initial-native-return-v1", fields)
        expected = self.expected_commitment("ordinary-replacement-native-return-v1", fields)
        self.assertEqual(receipt.native_return_sha256, expected)
        self.assertNotEqual(expected, initial)
        origin, app, holder, moment = self.result_evidence(fixture, receipt)
        matched = text_result._match_initial_text_result(
            replace(origin, receipt=replace(receipt, native_return_sha256=initial)), app, holder, moment,
        )
        self.assertEqual(matched.receipt.native_return_sha256, initial)
        with self.assertRaises(ProviderIntegrityError):
            text_result._match_initial_text_result(origin, app, holder, moment)

    def test_successor_grant_precedes_both_observations_and_their_permit(self):
        created = []

        def track(record):
            initialize = record.__init__

            def observed(instance, *args, **kwargs):
                initialize(instance, *args, **kwargs)
                created.append(instance)

            return patch.object(record, "__init__", observed)

        with (track(first_dispatch._SuccessorLease), track(PreparedRouteGrant),
              track(ObservedFirstWorkerRequest), track(first_dispatch._OriginalWorkerBodyReadback),
              track(first_dispatch._SuccessorPermit)):
            fixture = self.make_successor_write(capture=False)
        case = fixture.case
        creation = {id(record): index for index, record in enumerate(created)}
        self.assertLess(creation[id(fixture.lease)], creation[id(case.grant)])
        for observation in (case.observed, case.witness):
            self.assertLess(creation[id(case.grant)], creation[id(observation)])
            self.assertLess(creation[id(observation)], creation[id(fixture.permit)])

    def test_successor_writes_only_one_fixed_request_for_each_exact_subscription_pair(self):
        for vector in self.retention_vectors:
            with self.subTest(prior=vector[0], successor=vector[1]):
                fixture = self.make_successor_write(vector)
                case, archive = fixture.case, fixture.archive
                seal = case.dispatch._state
                self.assertIs(type(seal), first_dispatch._ReplacementWriteSeal)
                self.assertIs(seal.permit, fixture.permit)
                self.assertIsNot(seal.body_readback, case.witness)
                self.assertEqual(seal.body_readback.binding, case.expected_binding)
                self.assertEqual(tuple(getattr(seal.body_readback, slot) for slot in self.witness_slots),
                                 case.expected_witness)
                self.assertEqual(repr(seal), "_ReplacementWriteSeal(<redacted>)")
                self.assertEqual(repr(fixture.lease), "_SuccessorLease(<redacted>)")
                self.assertEqual(repr(fixture.permit), "_SuccessorPermit(<redacted>)")
                case.claim.assert_called_once_with(case.pins, case.replacement_pins)
                self.assertIsNone(case.claim(case.pins, case.replacement_pins))
                self.assertEqual(archive.witness_file.read_bytes(), archive.base)
                self.assertEqual(fixture.effects, [])
                fixture.write_current.assert_not_called()
                with fixture.outer_guard:
                    result = case.dispatch.write_replacement(fixture.held, fixture.offer, fixture.observed)
                self.assertIs(type(result), first_dispatch._SuccessorWriteReceipt)
                self.assertEqual(repr(result), "_SuccessorWriteReceipt(<redacted>)")
                self.assertIs(result.permit, fixture.permit)
                self.assertIs(result.provenance, seal.provenance)
                receipt = result.receipt
                self.assertIs(type(receipt), first_dispatch._FirstWriteReceipt)
                self.assertEqual(receipt.binding, fixture.held.binding)
                self.assertEqual(receipt.operation, fixture.lease.operation)
                self.assertEqual(receipt.durable_spend_receipt, archive.witness.head.commit_id)
                self.assertEqual(receipt.original_worker_transfer_commitment, fixture.permit.transfer_commitment)
                self.assertEqual(receipt.provider_application_sha256, sha256(fixture.packet).hexdigest())
                acceptance = fixture.held.ports.observe_acceptance()
                self.assertEqual(receipt.first_write_receipt,
                                 first_dispatch._first_write_acceptance_receipt(acceptance))
                self.assertEqual(receipt.accepted_at, acceptance.accepted_at)
                self.assertEqual(receipt.recorded_reservation.pool.revision, archive.binding.revision + 1)
                self.assertEqual(receipt.recorded_reservation.pool.epoch, archive.binding.epoch)
                self.assertEqual(fixture.effects, [fixture.packet])
                self.assertEqual(fixture.release_count, [True])
                self.assertFalse(fixture.held.canonical_guard.locked())
                self.assertIs(archive.witness.head.phase, reservation._Phase.RECORDED_UNRESOLVED)
                self.assertEqual(archive.witness.phases.count("prepare"), 1)
                self.assertEqual(archive.witness.phases.count("complete"), 1)
                journal = archive.witness_file.read_bytes()
                self.assertTrue(journal.startswith(archive.base))
                frame_bytes = journal[len(archive.base):]
                self.assertEqual(len(frame_bytes.splitlines()), 1)
                frame = json.loads(frame_bytes)
                self.assertEqual(frame["kind"], "possible_send")
                self.assertEqual(frame["operation"], fixture.lease.operation)
                self.assertEqual(frame["attempts"], 1)
                self.assertEqual(frame["worker_transfer_commitment"], fixture.permit.transfer_commitment)
                self.assertEqual(frame["provider_application_request_sha256"], receipt.provider_application_sha256)
                self.assertEqual(sha256(journal).hexdigest(), receipt.recorded_reservation.file_sha256)
                self.assertEqual(sha256(frame_bytes).hexdigest(), receipt.recorded_reservation.frame_sha256)
                self.assertEqual(fixture.write_current.call_args_list, [
                    call(fixture.permit, seal.provenance, seal.prepared, "successor_preflight"),
                    call(fixture.permit, seal.provenance, seal.prepared, "successor_return"),
                ])
                case.dispatch._require_current.assert_not_called()
                self.assertIs(case.dispatch._state, first_dispatch._Status.CLOSED)
                self.assert_distinct_native_domains(fixture, receipt)
                with fixture.outer_guard:
                    self.assert_fixed_refusal(case.dispatch.write_replacement, fixture.held,
                                              fixture.offer, fixture.observed)
                self.assertEqual(fixture.effects, [fixture.packet])
                self.assertEqual(archive.witness_file.read_bytes(), journal)

    def test_closes_unspent_successor_write_seal_without_reading_or_writing(self):
        fixture = self.make_successor_write()
        case = fixture.case
        seal = case.dispatch._state
        observed = self.successor_write_readback(fixture.permit, seal.provenance, seal.prepared, "successor_preflight")
        self.assertEqual(repr(observed), "_SuccessorCurrentReadback(<redacted>)")
        case.dispatch.close()
        case.dispatch.close()
        case.grant.retire.assert_called_once_with()
        fixture.write_current.assert_not_called()
        self.assertEqual(fixture.effects, [])
        self.assertEqual(fixture.release_count, [])
        self.assertEqual(fixture.archive.witness_file.read_bytes(), fixture.archive.base)


class OrdinaryInitialCutoverRefusalTests(_InitialCutoverFixture, unittest.TestCase):
    def amend_cutover_result(self, name, alter):
        port = getattr(self.services, name)
        effect = port.side_effect
        port.side_effect = lambda *args: alter(effect(*args))

    def assert_cutover_refusal(self, arguments, *, submitted=False):
        with self.observe_route() as observed:
            self.assert_route_refused(arguments)
            observed.ready.assert_not_called()
            observed.run.assert_not_called()
            observed.settle.assert_not_called()
            observed.retire.assert_not_called()
        self.assertEqual(self.services.submit.call_count, int(submitted))
        self.assertLessEqual(self.services.authorize.call_count, 1)
        self.assertEqual(self.effects, [])

    def test_independent_cutover_receipts_refuse_before_the_next_effect(self):
        for port, next_port, changes in (
            ("retire", "prepare", {"complete": False}),
            ("retire", "prepare", {"scope": None}),
            ("prepare", "authorize", {"guards_released": False}),
            ("prepare", "authorize", {"retired": None}),
            ("publish", "launch_record", {"installed_sha256": "0" * 64}),
            ("publish", "launch_record", {"readback_verified": False}),
            ("attach", "submit", {"control_ino": 0}),
            ("attach", "submit", {"namespace": "0" * 64}),
            ("attach", "submit", {"placement_digest": "0" * 64}),
            ("attach", "submit", {"relay_credentials": (1, 2, 3)}),
            ("submit", "observe_stream", {"transfer_id": "crossed-transfer"}),
            ("submit", "observe_stream", {"prompt_sha256": "0" * 64}),
        ):
            with self.subTest(stage=port, change=tuple(changes)):
                arguments = self.cutover_inputs()
                self.amend_cutover_result(port, lambda receipt: replace(receipt, **changes))
                try:
                    self.assert_cutover_refusal(arguments, submitted=port == "submit")
                    getattr(self.services, next_port).assert_not_called()
                    self.assertIs(self.acquisition.state, initial_cutover._AcquisitionState.EMPTY)
                finally:
                    self.parent_close()

    def check_before_publication(self, arguments, stages, *, spent=False):
        self.assert_cutover_refusal(arguments)
        self.assertEqual(self.cutover_stages, stages)
        self.services.publish.assert_not_called()
        self.services.launch_record.assert_not_called()
        self.services.attach.assert_not_called()
        self.assertIs(self.acquisition.state, initial_cutover._AcquisitionState.EMPTY)
        self.assertIsNone(self.acquisition.peer)
        self.assertEqual(os.fstat(self.receiver.fileno()).st_ino, self.control.st_ino)
        self.assertEqual(len(self.grants), int("authorize" in stages))
        for grant in self.grants:
            self.assertIs(grant._spent, spent)

    def test_preparation_requires_fresh_generation_placement_workspace_and_epoch(self):
        for fault in ("generation", "incumbent", "workspace", "epoch"):
            with self.subTest(fault=fault):
                arguments = self.cutover_inputs()
                changed = []

                def cross(receipt, fault=fault):
                    scope = receipt.scope
                    if fault == "generation":
                        result = replace(receipt, empty_generation_sha256=None)
                    elif fault == "incumbent":
                        result = replace(receipt, placement_digest=scope.selection.context.placement_digest)
                    elif fault == "workspace":
                        result = replace(receipt, scope=replace(scope, workspace="other-workspace"))
                    else:
                        result = replace(receipt, scope=replace(scope, proposal_epoch="stale-epoch"))
                    changed.append(result != receipt)
                    return result

                self.amend_cutover_result("prepare", cross)
                try:
                    self.check_before_publication(arguments, ["retire", "prepare"])
                    self.assertEqual(changed, [True])
                    self.services.authorize.assert_not_called()
                finally:
                    self.parent_close()
                self.assertEqual(self.receiver.fileno(), -1)

    def test_wrong_approval_fence_or_spent_grant_stops_before_projection(self):
        retire = PreparedRouteGrant.retire
        for fault in ("approval", "fence", "spent"):
            with self.subTest(fault=fault):
                arguments = self.cutover_inputs()
                changed = []

                def cross(issued, fault=fault):
                    if fault == "approval":
                        approval = replace(issued.approval, event_id="different-event")
                        result = replace(issued, approval=approval)
                    elif fault == "fence":
                        result = replace(issued, context=replace(issued.context, grant_fence=Lock()))
                    else:
                        retire(issued.grant)
                        result = issued
                    changed.append(result is not issued or issued.grant._spent)
                    return result

                self.amend_cutover_result("authorize", cross)
                with patch.object(PreparedRouteGrant, "project_launch", autospec=True) as project:
                    try:
                        self.check_before_publication(
                            arguments, ["retire", "prepare", "authorize"], spent=fault == "spent",
                        )
                        self.assertEqual(changed, [True])
                        project.assert_not_called()
                    finally:
                        self.parent_close()
                self.assertTrue(self.grants[0]._spent)
                self.assertEqual(self.receiver.fileno(), -1)

    def test_producer_rejects_regressing_clock_before_authorization(self):
        arguments = self.cutover_inputs()
        current = self.services.current.side_effect
        samples = []

        def regress(scope, stage, prepared):
            sample = current(scope, stage, prepared)
            if stage == "authorize":
                sample = replace(sample, nanoseconds=samples[-1] - 1)
            samples.append(sample.nanoseconds)
            return sample

        self.services.current.side_effect = regress
        try:
            self.check_before_publication(arguments, ["retire", "prepare"])
            self.assertLess(samples[-1], samples[-2])
            self.services.authorize.assert_not_called()
        finally:
            self.parent_close()
        self.assertEqual(self.receiver.fileno(), -1)

    def test_extra_projected_model_refuses_before_config_build(self):
        arguments = self.cutover_inputs()
        project = PreparedRouteGrant.project_launch
        models = []

        def extra(grant, plan):
            projection = project(grant, plan)
            worker = projection.worker_plan
            (entry,) = worker.admitted
            expanded = replace(entry, models=(*entry.models, "extra-model"))
            result = replace(projection, worker_plan=replace(worker, admitted=(expanded,)))
            models.extend(expanded.models)
            return result

        with patch.object(PreparedRouteGrant, "project_launch", autospec=True, side_effect=extra), patch.object(
            initial_cutover, "build_prepared_worker_config", autospec=True,
        ) as build:
            try:
                self.check_before_publication(arguments, ["retire", "prepare", "authorize"])
                self.assertEqual(models, [self.approval.binding.model, "extra-model"])
                build.assert_not_called()
            finally:
                self.parent_close()
        self.assertTrue(self.grants[0]._spent)
        self.assertEqual(self.receiver.fileno(), -1)

    def test_config_digest_is_independent_of_a_consistent_grant_and_approval(self):
        admission_digest = "0" * 64
        arguments = self.cutover_inputs(admission_digest=admission_digest)
        check = PreparedRouteGrant.require_config_digest
        with patch.object(PreparedRouteGrant, "require_config_digest", autospec=True, side_effect=check) as call:
            try:
                self.assert_cutover_refusal(arguments)
                grant = self.grants[0]
                self.assertNotEqual(grant._binding.config_digest, admission_digest)
                call.assert_called_once_with(grant, admission_digest)
                self.services.publish.assert_not_called()
            finally:
                self.parent_close()

    def test_launch_and_kernel_identity_must_agree_before_submission(self):
        for fault in ("target", "installation", "socket", "credentials", "queued", "fresh record"):
            with self.subTest(fault=fault):
                arguments = self.cutover_inputs()
                queued = []
                if fault == "target":
                    self.amend_cutover_result("launch_record", lambda record: replace(
                        record, target=replace(record.target, worker_token="other-token"),
                    ))
                elif fault == "installation":
                    self.amend_cutover_result("launch_record", lambda record: replace(
                        record, installation_verified=False,
                    ))
                elif fault == "socket":
                    self.amend_cutover_result("launch_record", lambda record: replace(record, control=self.relay))
                elif fault == "credentials":
                    self.amend_cutover_result("launch_record", lambda record: replace(
                        record, relay_credentials=(record.relay_credentials[0] + 1, *record.relay_credentials[1:]),
                    ))
                elif fault == "queued":
                    attach = self.services.attach.side_effect

                    def queue_before_submit(*args):
                        result = attach(*args)
                        queued.append(self.relay.send(b"unexpected"))
                        return result

                    self.services.attach.side_effect = queue_before_submit
                else:
                    launch = self.services.launch_record.side_effect

                    def replace_on_second_read(*args):
                        result = launch(*args)
                        return replace(result) if self.services.launch_record.call_count > 1 else result

                    self.services.launch_record.side_effect = replace_on_second_read
                try:
                    self.assert_cutover_refusal(arguments)
                    if fault in ("queued", "fresh record"):
                        self.services.attach.assert_called_once()
                    else:
                        self.services.attach.assert_not_called()
                    self.assertEqual(queued, [10] if fault == "queued" else [])
                    self.assertIs(self.acquisition.state, initial_cutover._AcquisitionState.EMPTY)
                finally:
                    self.parent_close()

    def test_nonfinite_generated_configuration_refuses_before_publish(self):
        arguments = self.cutover_inputs()
        build = initial_cutover.build_prepared_worker_config

        def nonfinite(*args, **kwargs):
            return {**build(*args, **kwargs), "unavailable": float("nan")}

        with patch.object(initial_cutover, "build_prepared_worker_config", side_effect=nonfinite):
            try:
                self.assert_cutover_refusal(arguments)
                self.services.publish.assert_not_called()
            finally:
                self.parent_close()

    def test_foreign_projected_handle_refuses_without_comparing_opaque_values(self):
        class OpaqueHandle:
            def __eq__(self, other):
                self.equal = True
                return True

        arguments = self.cutover_inputs()
        foreign = OpaqueHandle()
        foreign.equal = False
        project = PreparedRouteGrant.project_launch

        def crossed(grant, plan):
            projection = project(grant, plan)
            worker_plan = projection.worker_plan
            (entry,) = worker_plan.admitted
            return replace(projection, worker_plan=replace(worker_plan, admitted=(replace(entry, handle=foreign),)))

        with patch.object(PreparedRouteGrant, "project_launch", autospec=True, side_effect=crossed) as call:
            try:
                self.assert_cutover_refusal(arguments)
                call.assert_called_once()
                self.assertFalse(foreign.equal)
                self.services.publish.assert_not_called()
            finally:
                self.parent_close()

    def test_caught_reentry_poison_and_late_stop_prevent_input(self):
        for fault in ("recursion", "stop"):
            with self.subTest(fault=fault):
                arguments = self.cutover_inputs()
                refusals = []

                def disrupt(receipt):
                    if fault == "recursion":
                        try:
                            self.cutover(self.job)
                        except ProviderIntegrityError as error:
                            refusals.append(str(error))
                    else:
                        self.stop.set()
                    return receipt

                self.amend_cutover_result("attach", disrupt)
                try:
                    self.assert_cutover_refusal(arguments)
                    self.services.attach.assert_called_once()
                    self.assertEqual(refusals, ["ordinary_initial_cutover_refused"] if fault == "recursion" else [])
                    with self.assertRaisesRegex(ProviderIntegrityError, "^ordinary_initial_cutover_refused$"):
                        self.cutover(self.job)
                    self.services.authorize.assert_called_once()
                finally:
                    self.parent_close()

    def test_stream_transfer_is_checked_before_an_acquisition_is_armed(self):
        for changes in ({"transfer_id": "crossed-transfer"}, {"peer_port": True}, {"cookie": 0}):
            with self.subTest(change=tuple(changes)):
                arguments = self.cutover_inputs()
                self.amend_cutover_result("observe_stream", lambda stream: replace(stream, **changes))
                with patch.object(worker_handoff, "receive_original_worker", autospec=True) as receive:
                    try:
                        self.assert_cutover_refusal(arguments, submitted=True)
                        self.services.observe_stream.assert_called_once()
                        receive.assert_not_called()
                        self.assertIs(self.acquisition.state, initial_cutover._AcquisitionState.EMPTY)
                        self.assertIsNone(self.acquisition.peer)
                    finally:
                        self.parent_close()

    def test_interrupted_receive_leaves_parent_owned_receiving_state(self):
        arguments = self.cutover_inputs()
        interrupted = KeyboardInterrupt("synthetic interrupted return")

        def interrupt(control, binding, key, *, relay_credentials, deadline):
            acquisition = self.acquisition
            self.assertIs(acquisition.state, initial_cutover._AcquisitionState.RECEIVING)
            self.assertIs(acquisition.control, control)
            self.assertIs(acquisition.handoff, binding)
            self.assertIsNone(acquisition.peer)
            self.assertEqual(key, self.launch.key)
            self.assertEqual(relay_credentials, self.launch.relay_credentials)
            now = time.monotonic()
            self.assertLess(now, deadline)
            self.assertLessEqual(deadline, now + 1.0)
            self.assertLessEqual(deadline, self.grants[0]._deadline)
            raise interrupted

        with (patch.object(worker_handoff, "receive_original_worker", autospec=True, side_effect=interrupt) as receive,
              self.observe_route() as observed):
            try:
                with self.assertRaises(KeyboardInterrupt) as caught:
                    text_delivery._run_initial_text_route(**arguments)
                self.assertIs(caught.exception, interrupted)
                receive.assert_called_once()
                observed.retire.assert_not_called()
                observed.ready.assert_not_called()
                observed.run.assert_not_called()
                self.assertIs(self.acquisition.state, initial_cutover._AcquisitionState.RECEIVING)
                self.assertIsNone(self.acquisition.peer)
                self.assertGreaterEqual(self.receiver.fileno(), 0)
                self.assertEqual(self.effects, [])
            finally:
                self.parent_close()
            self.assertEqual(self.receiver.fileno(), -1)
            observed.retire.assert_called_once_with(self.grants[0])

    def test_kernel_peer_identity_mismatch_stays_held_until_parent_disposes(self):
        for field in ("peer_port", "cookie"):
            with self.subTest(field=field):
                arguments = self.cutover_inputs()

                def cross(stream):
                    actual = getattr(stream, field)
                    return replace(stream, **{field: 1 if actual != 1 else 2})

                self.amend_cutover_result("observe_stream", cross)
                try:
                    self.assert_cutover_refusal(arguments, submitted=True)
                    self.assertIs(self.acquisition.state, initial_cutover._AcquisitionState.HELD)
                    peer = self.acquisition.peer
                    self.assertIs(type(peer), socket.socket)
                    self.assertGreaterEqual(peer.fileno(), 0)
                    self.assertFalse(self.grants[0]._spent)
                finally:
                    self.parent_close()
                self.assertEqual(peer.fileno(), -1)
                self.assertTrue(self.grants[0]._spent)

    def test_ready_cannot_regress_from_cutover_to_a_sample_after_prepare(self):
        arguments = self.cutover_inputs()

        def regress(receipt):
            self.ready_sample = receipt.prepared_at.nanoseconds + 1
            return receipt

        self.amend_cutover_result("prepare", regress)
        with self.observe_route() as observed:
            try:
                self.assert_route_refused(arguments)
                observed.ready.assert_called_once()
                observed.run.assert_not_called()
                self.assertEqual(self.effects, [])
                self.assertIs(self.acquisition.state, initial_cutover._AcquisitionState.HELD)
            finally:
                self.parent_close()

    def test_lost_effect_return_never_advances_or_retries_the_stage(self):
        for port, next_port in (
            ("retire", "prepare"),
            ("prepare", "authorize"),
            ("authorize", "publish"),
            ("publish", "launch_record"),
            ("launch_record", "attach"),
            ("attach", "submit"),
            ("submit", "observe_stream"),
        ):
            with self.subTest(stage=port):
                arguments = self.cutover_inputs()

                def lost_return(_receipt):
                    raise ValueError("synthetic private callback failure")

                self.amend_cutover_result(port, lost_return)
                try:
                    self.assert_cutover_refusal(arguments, submitted=port == "submit")
                    getattr(self.services, port).assert_called_once()
                    getattr(self.services, next_port).assert_not_called()
                    self.assertIs(self.acquisition.state, initial_cutover._AcquisitionState.EMPTY)
                    with self.assertRaisesRegex(ProviderIntegrityError, "^ordinary_initial_cutover_refused$"):
                        self.cutover(self.job)
                    getattr(self.services, port).assert_called_once()
                finally:
                    self.parent_close()

    def test_lost_stream_observation_retires_the_sender_without_taking_the_peer(self):
        arguments = self.cutover_inputs()
        observed = []

        def lose_stream(stream):
            observed.append(stream)
            raise ValueError("lost stream observation")

        self.amend_cutover_result("observe_stream", lose_stream)
        with patch.object(worker_handoff, "receive_original_worker", autospec=True) as receive:
            try:
                self.assert_cutover_refusal(arguments, submitted=True)
                self.services.observe_stream.assert_called_once()
                self.assertEqual(len(observed), 1)
                self.assertIs(self.acquisition.state, initial_cutover._AcquisitionState.EMPTY)
                self.assertIsNone(self.acquisition.peer)
                receive.assert_not_called()
            finally:
                self.parent_close()
        self.assertTrue(self.relay_task.done())
        self.assertEqual(self.relay_accepted.fileno(), -1)
        self.assertEqual(self.receiver.fileno(), -1)

    def test_authority_changed_during_publication_prevents_launch_and_submission(self):
        arguments = self.cutover_inputs()
        publish = self.services.publish.side_effect
        authority = self.services.read_authority.side_effect

        def publish_then_cross(*args):
            result = publish(*args)
            self.services.read_authority.side_effect = lambda *args: replace(
                authority(*args), owner_instance="foreign-owner",
            )
            return result

        self.services.publish.side_effect = publish_then_cross
        try:
            self.assert_cutover_refusal(arguments)
            self.services.publish.assert_called_once()
            self.services.launch_record.assert_not_called()
        finally:
            self.parent_close()

    def test_second_kernel_control_check_refuses_queued_data_after_input(self):
        arguments = self.cutover_inputs()
        queued = []

        def queue_before_receive(stream):
            queued.append(self.relay.send(b"late"))
            return stream

        self.amend_cutover_result("observe_stream", queue_before_receive)
        with patch.object(worker_handoff, "receive_original_worker", autospec=True) as receive:
            try:
                self.assert_cutover_refusal(arguments, submitted=True)
                self.services.observe_stream.assert_called_once()
                self.assertEqual(queued, [4])
                receive.assert_not_called()
                self.assertIs(self.acquisition.state, initial_cutover._AcquisitionState.EMPTY)
            finally:
                self.parent_close()

    def test_stop_on_peer_return_leaves_a_known_peer_for_parent_disposal(self):
        arguments = self.cutover_inputs()
        receive_original = worker_handoff.receive_original_worker

        def settle_then_stop(*args, **kwargs):
            peer = receive_original(*args, **kwargs)
            self.stop.set()
            return peer

        with patch.object(worker_handoff, "receive_original_worker", autospec=True, side_effect=settle_then_stop):
            try:
                self.assert_cutover_refusal(arguments, submitted=True)
                self.assertIs(self.acquisition.state, initial_cutover._AcquisitionState.HELD)
                peer = self.acquisition.peer
                self.assertGreaterEqual(peer.fileno(), 0)
            finally:
                self.parent_close()
        self.assertEqual(peer.fileno(), -1)

    def test_shared_validator_refuses_pins_subclasses_on_both_paths(self):
        arguments = self.cutover_inputs()
        validate = text_delivery._validate_route_inputs
        observed_types = set()

        def validate_with_subclass_control(pins, ports, current):
            profile = validate(pins, ports, current)
            if type(pins) not in observed_types:
                class Lookalike(type(pins)):
                    pass

                values = {name: getattr(pins, name) for name in pins.__dataclass_fields__}
                with self.assertRaises(ProviderIntegrityError):
                    validate(Lookalike(**values), ports, current)
                observed_types.add(type(pins))
            return profile

        with patch.object(text_delivery, "_validate_route_inputs", side_effect=validate_with_subclass_control):
            try:
                text_delivery._run_initial_text_route(**arguments)
            finally:
                self.parent_close()
        self.assertEqual(observed_types, {text_delivery._Pins, initial_cutover._BeforeHandoff})

    def test_foreign_thread_does_not_claim_the_parent_transaction(self):
        arguments = self.cutover_inputs()
        original = self.services.retire.side_effect
        self.services.retire.side_effect = lambda scope: replace(original(scope), complete=False)
        refusals = []

        def attempt():
            try:
                self.cutover(None)
            except ProviderIntegrityError as error:
                refusals.append(str(error))

        try:
            thread = Thread(target=attempt, daemon=True)
            thread.start()
            thread.join(timeout=2)
            self.assertFalse(thread.is_alive())
            self.assertEqual(refusals, ["ordinary_initial_cutover_refused"])
            self.services.retire.assert_not_called()
            self.assert_cutover_refusal(arguments)
            self.services.retire.assert_called_once()
        finally:
            self.parent_close()

    def test_post_build_plan_drift_refuses_before_publish(self):
        arguments = self.cutover_inputs()
        real_build = initial_cutover.build_prepared_worker_config

        def change_after_build(projection, *args, **kwargs):
            payload = real_build(projection, *args, **kwargs)
            projection.worker_plan.acknowledged_digests["crossed-scope"] = "0" * 64
            return payload

        with patch.object(initial_cutover, "build_prepared_worker_config", side_effect=change_after_build) as build:
            try:
                self.assert_cutover_refusal(arguments)
                build.assert_called_once()
                self.services.publish.assert_not_called()
            finally:
                self.parent_close()

    def test_interrupt_after_assignment_retains_peer_and_clears_transient_references(self):
        arguments = self.cutover_inputs()
        current = self.services.current.side_effect
        interrupted = KeyboardInterrupt("synthetic interruption after assignment")

        def interrupt_final_receive(scope, stage, prepared):
            if stage == "receive" and self.acquisition.state is initial_cutover._AcquisitionState.HELD:
                raise interrupted
            return current(scope, stage, prepared)

        self.services.current.side_effect = interrupt_final_receive
        try:
            with self.assertRaises(KeyboardInterrupt) as caught:
                text_delivery._run_initial_text_route(**arguments)
            self.assertIs(caught.exception, interrupted)
            self.assertEqual(self.effects, [])
            self.assertIs(self.acquisition.state, initial_cutover._AcquisitionState.HELD)
            peer = self.acquisition.peer
            self.assertGreaterEqual(peer.fileno(), 0)
            self.assertIsNone(self.cutover._issued)
            self.assertIsNone(self.cutover._pins)
            self.assertIsNone(self.cutover._projection)
            self.assertIsNone(self.cutover._current)
        finally:
            self.parent_close()
        self.assertEqual(peer.fileno(), -1)

    def test_interrupt_between_peer_assignment_and_held_leaves_known_receiving_peer(self):
        arguments = self.cutover_inputs()
        assign = initial_cutover._Acquisition.__setattr__
        interrupted = KeyboardInterrupt("synthetic interruption during assignment")

        def interrupted_assignment(acquisition, name, value):
            assign(acquisition, name, value)
            if name == "peer" and type(value) is socket.socket:
                raise interrupted

        try:
            with patch.object(initial_cutover._Acquisition, "__setattr__", interrupted_assignment):
                with self.assertRaises(KeyboardInterrupt) as caught:
                    text_delivery._run_initial_text_route(**arguments)
            self.assertIs(caught.exception, interrupted)
            self.assertEqual(self.effects, [])
            self.assertIs(self.acquisition.state, initial_cutover._AcquisitionState.RECEIVING)
            peer = self.acquisition.peer
            self.assertIs(type(peer), socket.socket)
            self.assertGreaterEqual(peer.fileno(), 0)
        finally:
            self.parent_close()
        self.assertEqual(peer.fileno(), -1)


class OrdinarySuccessorWriteRefusalTests(_SuccessorWriteFixture, unittest.TestCase):
    @staticmethod
    def _other_digest(field):
        return sha256(("unrelated successor fixture " + field).encode()).hexdigest()

    def assert_successor_refused(self, fixture, **changes):
        owner = fixture.case.dispatch
        sealed = owner._state
        args = [changes.get(name, getattr(fixture, name)) for name in ("held", "offer", "observed")]
        with fixture.outer_guard, self.assertRaisesRegex(
            ProviderIntegrityError, "^ordinary_first_dispatch_refused$",
        ) as caught:
            owner.write_replacement(*args)
        self.assertIs(type(caught.exception), ProviderIntegrityError)
        self.assertTrue(caught.exception.__suppress_context__)
        self.assertIsNone(caught.exception.__cause__)
        self.assertIs(owner._state, sealed)
        self.assertFalse(fixture.case.grant._spent)
        fixture.write_current.assert_not_called()
        self.assertEqual(fixture.phase_calls, [])
        self.assert_no_successor_effects(fixture)
        owner.close()
        self.assertIs(owner._state, first_dispatch._Status.CLOSED)
        self.assertTrue(fixture.case.grant._spent)

    def assert_no_successor_effects(self, fixture, *, releases=0):
        self.assertEqual(fixture.effects, [])
        self.assertEqual(len(fixture.release_count), releases)
        self.assertEqual(fixture.archive.witness_file.read_bytes(), fixture.archive.base)

    def assert_uncertain_successor(self, fixture, *, held=None, persisted, sent):
        owner = fixture.case.dispatch
        with fixture.outer_guard, self.assertRaises(first_dispatch._FirstWriteUncertain):
            owner.write_replacement(fixture.held if held is None else held,
                                    fixture.offer, fixture.observed)
        self.assertIs(owner._state, first_dispatch._Status.QUARANTINED)
        quarantine = owner._quarantine
        self.assertTrue(quarantine.reservation_may_have_begun)
        self.assertIs(quarantine.sink_may_have_begun, sent)
        self.assertIs(quarantine.loan_custody, first_dispatch._LoanCustody.RELEASED)
        self.assertEqual(len(fixture.release_count), 1)
        self.assertEqual(fixture.effects, [fixture.offer.packet] if sent else [])
        archive = fixture.archive
        journal = archive.witness_file.read_bytes()
        if persisted:
            self.assertIs(archive.witness.head.phase, reservation._Phase.RECORDED_UNRESOLVED)
            self.assertEqual(quarantine.durable_spend_receipt, archive.witness.head.commit_id)
            self.assertTrue(journal.startswith(archive.base))
            records = journal[len(archive.base):].splitlines()
            self.assertEqual(len(records), 1)
            frame = json.loads(records[0])
            self.assertEqual(frame["kind"], "possible_send")
            self.assertEqual(frame["operation"], fixture.lease.operation)
            self.assertEqual(frame["attempts"], 1)
            self.assertEqual(frame["worker_transfer_commitment"], fixture.permit.transfer_commitment)
            self.assertEqual(frame["provider_application_request_sha256"], sha256(fixture.packet).hexdigest())
        else:
            self.assertIsNone(quarantine.durable_spend_receipt)
            self.assertEqual(journal, archive.base)

        def snapshot():
            return archive.witness_file.read_bytes(), tuple(fixture.effects), tuple(fixture.release_count)

        prefix = snapshot()
        with fixture.outer_guard, self.assertRaises(first_dispatch._FirstWriteUncertain):
            owner.write_replacement(fixture.held, fixture.offer, fixture.observed)
        self.assertEqual(snapshot(), prefix)
        with self.assertRaises(first_dispatch._FirstWriteUncertain):
            owner.close()
        self.assertEqual(snapshot(), prefix)

    def assert_successor_capture_refused(self, fixture, **changes):
        owner = fixture.case.dispatch
        with self.assertRaisesRegex(ProviderIntegrityError, "^ordinary_first_dispatch_refused$"):
            self.capture_successor_write(fixture, **changes)
        self.assertIs(owner._state, first_dispatch._Status.CLOSED)
        self.assertTrue(fixture.case.grant._spent)
        fixture.write_current.assert_not_called()
        self.assert_no_successor_effects(fixture)

    def test_successor_capture_refuses_independent_witness_native_and_currentness_inputs(self):
        for name, mutation in (
            ("body_readback", lambda _: None),
            ("body_readback", lambda f: replace(
                f.held.body_readback, worker_transfer_commitment=self._other_digest("body transfer"),
            )),
            ("native_prompt", lambda _: None),
            ("native_prompt", lambda f: replace(f.native_prompt, transfer_id="foreign-transfer")),
            ("native_prompt", lambda f: replace(f.native_prompt, holder="foreign-holder")),
            ("native_prompt", lambda f: replace(f.native_prompt, attempt="foreign-attempt")),
            ("native_prompt", lambda f: replace(f.native_prompt, operation=self._other_digest("native op"))),
            ("native_prompt", lambda f: replace(f.native_prompt, session="3" * 32)),
            ("native_prompt", lambda f: replace(f.native_prompt, challenge="3" * 32)),
            ("write_current", lambda _: None),
            ("write_current", lambda f: f.case.dispatch._require_current),
            ("write_current", lambda f: f.case.current),
            ("observed", lambda f: replace(f.case.observed, request_sha256=self._other_digest("frame"))),
        ):
            with self.subTest(field=name, change=mutation):
                fixture = self.make_successor_write(capture=False)
                self.assert_successor_capture_refused(fixture, **{name: mutation(fixture)})

    def test_successor_capture_refuses_fresh_witness_for_different_text(self):
        fixture = self.make_successor_write(capture=False)
        case = fixture.case
        raw = case.raw.replace(b"second inert text", b"first  inert text")
        self.assertNotEqual(raw, case.raw)
        digest = sha256(raw).hexdigest()
        case.raw = raw
        witness = fixture.held.body_readback
        self.assert_successor_capture_refused(
            fixture, observed=replace(case.observed, request_sha256=digest),
            body_readback=replace(witness, frame_sha256=digest,
                                  body_sha256=sha256(raw[witness.body_start:]).hexdigest()),
        )

    def test_successor_capture_refuses_independent_lease_and_permit_disagreements(self):
        for field, change in (
            ("release", lambda lease: replace(lease.release)),
            ("handoff_id", lambda _: "foreign-handoff"),
            ("owner_instance", lambda _: "foreign-owner"),
            ("attempt", lambda _: "foreign-attempt"),
            ("operation", lambda _: self._other_digest("lease operation")),
            ("prior_pool", lambda lease: replace(lease.prior_pool, revision=True)),
            ("canonical_scope", lambda _: self._other_digest("lease scope")),
        ):
            with self.subTest(lease=field):
                # Install the same lease in the fence so an identity mismatch
                # cannot mask a missing field check in the permit validator.
                fixture = self.make_successor_write(
                    capture=False, change_lease=lambda lease: replace(lease, **{field: change(lease)}),
                )
                self.assertIs(fixture.cell.state.lease, fixture.permit.lease)
                self.assert_successor_capture_refused(fixture)

        for field, change in (
            ("prior_binding", lambda f: replace(f.permit.prior_binding, worker_incarnation="foreign-worker")),
            ("prior_operation", lambda f: f.lease.operation),
            ("prior_transfer_commitment", lambda f: f.permit.transfer_commitment),
            ("prior_native_session", lambda f: f.permit.native_session),
            ("native_challenge", lambda f: f.permit.prior_native_session),
            ("transfer_id", lambda _: "foreign-transfer"),
            ("grant_commitment", lambda _: self._other_digest("grant")),
            ("credential_generation", lambda _: "foreign-generation"),
            ("empty_generation_sha256", lambda _: self._other_digest("empty generation")),
        ):
            with self.subTest(permit=field):
                fixture = self.make_successor_write(capture=False)
                self.assert_successor_capture_refused(
                    fixture, permit=replace(fixture.permit, **{field: change(fixture)}),
                )

    def test_successor_challenge_cannot_repeat_a_well_formed_prior_session(self):
        fixture = self.make_successor_write(capture=False)
        challenge = fixture.permit.native_challenge
        self.assertRegex(challenge, "^[0-9a-f]{32}$")
        self.assertNotEqual(challenge, fixture.permit.native_session)
        permit = replace(fixture.permit, prior_native_session=challenge)
        self.assert_successor_capture_refused(fixture, permit=permit)

    def test_successor_lease_requires_the_exact_prior_pool_revision(self):
        def change_revision(lease):
            prior = lease.prior_pool
            return replace(lease, prior_pool=replace(prior, revision=prior.revision + 1))

        fixture = self.make_successor_write(change_lease=change_revision)
        self.assertTrue(first_dispatch._valid_binding(fixture.lease.prior_pool))
        self.assertEqual(fixture.held.prior_pool, fixture.held.intent.pool)
        self.assertNotEqual(fixture.lease.prior_pool, fixture.held.prior_pool)
        self.assert_successor_refused(fixture)

    def test_successor_prior_operation_cannot_equal_the_fresh_endpoint_commitment(self):
        fixture = self.make_successor_write(capture=False)
        fixture.permit = replace(fixture.permit, prior_operation=fixture.permit.endpoint_commitment)
        self.capture_successor_write(fixture)
        self.assertIs(fixture.case.dispatch._state.permit, fixture.permit)
        self.assert_successor_refused(fixture)

    def test_successor_prior_binding_is_a_supported_subscription(self):
        for fault in ("api_key", "openai"):
            with self.subTest(fault=fault):
                fixture = self.make_successor_write(capture=False)
                prior = fixture.permit.prior_binding
                if fault == "api_key":
                    prior = replace(prior, auth_mode="api_key")
                else:
                    prior = replace(prior, registration=replace(prior.registration, provider="openai"))
                self.assert_successor_capture_refused(fixture, permit=replace(fixture.permit, prior_binding=prior))

    def test_successor_permit_requires_full_placement(self):
        fixture = self.make_successor_write()
        seal = fixture.case.dispatch._state
        selection = seal.pins.selection
        placement = replace(selection.context.placement, ui_mode=DiscoveryUiMode.MINI)
        mini = replace(selection, context=replace(selection.context, placement=placement))
        self.assert_refused(
            first_dispatch._validate_successor_permit, seal.permit, seal.provenance,
            replace(seal.pins, selection=mini), seal.prepared, seal.verified, seal.ref,
        )
        self.assert_no_successor_effects(fixture)

    def test_initial_writer_rejects_a_grant_carrying_a_successor_lease(self):
        successor = self.make_successor_write()
        case, _, text = self.compose_write("google", None, None, None, None, 500)
        guards = self.prepare_write_grant(case, "a" * 64, lease=successor.lease)
        case.start()
        case.ready()
        _, held, offer, observed, outer, archive, effects, releases, _ = self.write_evidence(
            case, "google", text, guards, "a" * 64, None, None, capture=True,
        )
        self.addCleanup(case.dispatch.close)
        with outer:
            self.assert_fixed_refusal(case.dispatch.write_first, held, offer, observed)
        self.assertFalse(case.grant._spent)
        self.assertEqual(archive.witness_file.read_bytes(), archive.base)
        self.assertEqual((effects, releases), ([], []))

    def test_successor_capture_requires_a_distinct_subscription_registration_and_epoch(self):
        for field in ("label", "registration_id", "selection_epoch"):
            with self.subTest(same_as_selected=field):
                fixture = self.make_successor_write(self.retention_vectors[2], capture=False)
                prior = fixture.permit.prior_binding
                fresh = fixture.case.approval.binding
                self.assertEqual(prior.registration.provider, fresh.registration.provider)
                self.assertEqual(prior.model, fresh.model)
                self.assertNotEqual(getattr(prior.registration, field), getattr(fresh.registration, field))
                crossed = replace(prior.registration, **{field: getattr(fresh.registration, field)})
                permit = replace(fixture.permit, prior_binding=replace(prior, registration=crossed))
                self.assert_successor_capture_refused(fixture, permit=permit)

    def test_successor_capture_rechecks_lease_after_last_read(self):
        fixture = self.make_successor_write(capture=False)
        current = fixture.case.current
        original = current.side_effect

        def retire_after_last_capture(*args):
            result = original(*args)
            if current.call_count == 2:
                fixture.cell.state = replace(fixture.cell.state, active=False)
            return result

        current.side_effect = retire_after_last_capture
        self.assert_successor_capture_refused(fixture)
        self.assertEqual(current.call_count, 2)

    def test_successor_preflight_and_return_validate_both_clock_scopes(self):
        fixture = self.make_successor_write()
        dispatch = fixture.case.dispatch
        seal = dispatch._state
        samples = []
        read = fixture.write_current.side_effect

        def retain_sample(*args):
            result = read(*args)
            samples.append(result.moment)
            return result

        # Dispatch expires first, so a valid switch cannot isolate the second
        # deadline by expiring it earlier. Observe both checks on each sample.
        fixture.write_current.side_effect = retain_sample
        with patch.object(first_dispatch, "_time_in_scope", wraps=first_dispatch._time_in_scope) as check:
            with fixture.outer_guard:
                dispatch.write_replacement(fixture.held, fixture.offer, fixture.observed)
        self.assertEqual(len(samples), 2)
        for sample in samples:
            limits = [event.args[1] for event in check.call_args_list if event.args[0] is sample]
            self.assertIn(seal.pins.cutoff, limits)
            self.assertIn(seal.provenance.switch_pins.cutoff, limits)

    def test_successor_capture_refuses_equal_distinct_lease_and_inactive_cell(self):
        for fault in ("permit lease", "cell lease", "inactive cell"):
            with self.subTest(fault=fault):
                fixture = self.make_successor_write(capture=False)
                permit = fixture.permit
                if fault == "permit lease":
                    permit = replace(permit, lease=replace(permit.lease))
                elif fault == "cell lease":
                    fixture.cell.state = replace(fixture.cell.state, lease=replace(permit.lease))
                else:
                    fixture.cell.state = replace(fixture.cell.state, active=False)
                self.assert_successor_capture_refused(fixture, permit=permit)

    def test_successor_capture_and_writers_are_disjoint_from_legacy_entries(self):
        fixture = self.make_successor_write()
        owner = fixture.case.dispatch
        sealed = owner._state
        with fixture.outer_guard, self.assertRaisesRegex(
            ProviderIntegrityError, "^ordinary_first_dispatch_refused$",
        ):
            owner.write_first(fixture.held, fixture.offer, fixture.observed)
        self.assertIs(owner._state, sealed)
        self.assertFalse(fixture.case.grant._spent)
        self.assert_no_successor_effects(fixture)
        owner.close()

        fixture = self.make_successor_write(capture=False)
        fixture.case.dispatch.capture(
            fixture.case.raw, observed=fixture.case.observed, body_readback=fixture.held.body_readback,
        )
        self.assertIs(type(fixture.case.dispatch._state), first_dispatch._ReplacementSealed)
        self.assert_successor_refused(fixture)

        fixture = self.make_successor_write(capture=False)
        with self.assertRaisesRegex(ProviderIntegrityError, "^ordinary_first_dispatch_refused$"):
            fixture.case.dispatch.capture(
                fixture.case.raw, observed=fixture.case.observed,
                body_readback=fixture.held.body_readback, native_prompt=fixture.native_prompt,
            )
        self.assertTrue(fixture.case.grant._spent)
        self.assert_no_successor_effects(fixture)

        fixture = self.make_successor_write(capture=False)
        fixture.case.dispatch.capture(fixture.case.raw, observed=fixture.case.observed)
        self.assert_successor_capture_refused(fixture)

        case, held, offer, observed, outer, archive, effects, releases, phases = self.make_write()
        with outer, self.assertRaisesRegex(ProviderIntegrityError, "^ordinary_first_dispatch_refused$"):
            case.dispatch.write_replacement(held, offer, observed)
        self.assertIs(type(case.dispatch._state), first_dispatch._Sealed)
        self.assertFalse(case.grant._spent)
        self.assertEqual((effects, releases, phases), ([], [], []))
        self.assertEqual(archive.witness_file.read_bytes(), archive.base)
        case.dispatch.close()

    def test_successor_admission_refuses_each_independent_intent_identity(self):
        for field, value in (
            ("submission_commitment", self._other_digest("submission")),
            ("retirement_commitment", self._other_digest("retirement")),
            ("custody_commitment", self._other_digest("custody")),
            ("generation", "foreign-generation"),
            ("attempts", True),
            ("attempts", 2),
        ):
            with self.subTest(field=field, value=value):
                fixture = self.make_successor_write()
                held = fixture.held
                # Keep the reservation leaf and held context joined to the same modified intent.
                intent = replace(held.intent, **{field: value})
                leaf = held.ports.expected_held
                leaf._authority = replace(leaf._authority, intent=intent)
                self.assert_successor_refused(fixture, held=replace(held, intent=intent))

    def test_successor_admission_refuses_each_crossed_original_witness_field(self):
        for field, value in (
            ("observation_id", "other-observation"),
            ("observer_id", "other-observer"),
            ("worker_transfer_commitment", self._other_digest("other transfer")),
            ("advance_request_id", "other-request"),
            ("selection_event_id", "other-event"),
            ("transfer_id", "other-transfer"),
            ("frame_sha256", self._other_digest("other frame")),
            ("body_start", True),
            ("body_end", -1),
            ("body_sha256", self._other_digest("other body")),
        ):
            with self.subTest(field=field):
                fixture = self.make_successor_write()
                held = fixture.held
                self.assert_successor_refused(
                    fixture, held=replace(held, body_readback=replace(held.body_readback, **{field: value})),
                )
        fixture = self.make_successor_write()
        held = fixture.held
        binding = replace(held.body_readback.binding, route_policy="unrelated")
        self.assert_successor_refused(
            fixture, held=replace(held, body_readback=replace(held.body_readback, binding=binding)),
        )

    def test_successor_admission_refuses_crossed_application_evidence(self):
        for component, field, value in (
            ("held", "credential_generation", "foreign-generation"),
            ("held", "endpoint_commitment", self._other_digest("other endpoint")),
            ("held", "grant_commitment", self._other_digest("other grant")),
            ("held", "transfer_commitment", self._other_digest("other held transfer")),
            ("observed", "operation", self._other_digest("other operation")),
            ("observed", "worker_body_sha256", self._other_digest("other observed body")),
            ("observed", "prior_history_count", 1),
            ("observed", "extra_provider_request_count", 1),
            ("observed", "tool_free", False),
            ("offer", "packet_sha256", self._other_digest("other packet")),
        ):
            with self.subTest(component=component, field=field):
                fixture = self.make_successor_write()
                changed = replace(getattr(fixture, component), **{field: value})
                self.assert_successor_refused(fixture, **{component: changed})

    def test_successor_admission_rejects_binding_equality_hooks(self):
        touches = []

        class ForeignBinding(PreparedRouteBinding):
            def __eq__(self, other):
                touches.append(other)
                return True

        for location in ("observed", "intent", "witness"):
            with self.subTest(location=location):
                fixture = self.make_successor_write()
                held = fixture.held
                foreign = ForeignBinding(**vars(held.binding))
                if location == "observed":
                    self.assert_successor_refused(fixture, observed=replace(fixture.observed, binding=foreign))
                elif location == "witness":
                    self.assert_successor_refused(
                        fixture, held=replace(held, body_readback=replace(held.body_readback, binding=foreign)),
                    )
                else:
                    intent = replace(held.intent, route=foreign)
                    leaf = held.ports.expected_held
                    leaf._authority = replace(leaf._authority, intent=intent)
                    self.assert_successor_refused(fixture, held=replace(held, intent=intent))
                self.assertEqual(touches, [])

    def test_successor_currentness_refuses_each_independent_preflight_change(self):
        changes = (
            ("legacy type", lambda r: first_dispatch._ReplacementReadback(
                r.provenance, "replacement_capture", r.prepared, r.moment, True, True, False, True,
            )),
            ("permit", lambda r: replace(r, permit=replace(r.permit))),
            ("provenance", lambda r: replace(r, provenance=replace(r.provenance))),
            ("prepared", lambda r: replace(r, prepared=replace(r.prepared))),
            ("phase", lambda r: replace(r, phase="successor_return")),
            ("foreground", lambda r: replace(r, foreground_current=1)),
            ("custody", lambda r: replace(r, custody_current=False)),
            ("continuous", lambda r: replace(r, continuous=False)),
            ("stopped", lambda r: replace(r, stopped=True)),
            ("successor", lambda r: replace(r, scopes=replace(r.scopes, successor=replace(r.scopes.successor)))),
            ("eligible", lambda r: replace(r, scopes=replace(r.scopes, eligible=False))),
            ("overlap only", lambda r: replace(r, scopes=replace(r.scopes, disjoint=False))),
            ("epoch only", lambda r: replace(r, scopes=replace(
                r.scopes, epoch=replace(r.scopes.epoch, revision="changed-hold-epoch"),
            ))),
            ("scope tuple", lambda r: replace(r, scopes=replace(
                r.scopes, canonical_scopes=(*r.scopes.canonical_scopes, self._other_digest("extra scope")),
            ))),
            ("preflight floor", lambda r: replace(r, moment=replace(r.moment, nanoseconds=1))),
        )
        for fault, change in changes:
            with self.subTest(fault=fault):
                fixture = self.make_successor_write()
                original = fixture.write_current.side_effect
                fixture.write_current.side_effect = lambda *args: change(original(*args))
                with fixture.outer_guard, self.assertRaises(first_dispatch._FirstWriteRefused):
                    fixture.case.dispatch.write_replacement(fixture.held, fixture.offer, fixture.observed)
                fixture.write_current.assert_called_once()
                self.assertIs(fixture.case.dispatch._state, first_dispatch._Status.CLOSED)
                self.assertTrue(fixture.case.grant._spent)
                self.assert_no_successor_effects(fixture)

    def test_successor_fence_refuses_before_and_after_independent_preflight_read(self):
        for change_after_observation in (False, True):
            with self.subTest(after_observation=change_after_observation):
                fixture = self.make_successor_write()
                held = fixture.held
                if change_after_observation:
                    original = fixture.write_current.side_effect

                    def current(*args):
                        result = original(*args)
                        fixture.cell.state = replace(fixture.cell.state, lease=replace(fixture.lease))
                        return result

                    fixture.write_current.side_effect = current
                else:
                    check_phase = held.ports.check_phase

                    def phase_changed(phase):
                        check_phase(phase)
                        if phase == "preflight":
                            fixture.cell.state = replace(fixture.cell.state, lease=replace(fixture.lease))

                    held = replace(held, ports=replace(held.ports, check_phase=phase_changed))
                with fixture.outer_guard, self.assertRaises(first_dispatch._FirstWriteRefused):
                    fixture.case.dispatch.write_replacement(held, fixture.offer, fixture.observed)
                self.assertEqual(fixture.write_current.call_count, int(change_after_observation))
                self.assertIs(fixture.case.dispatch._state, first_dispatch._Status.CLOSED)
                self.assert_no_successor_effects(fixture)

    def test_successor_fence_rechecks_at_reservation_and_clock_boundaries(self):
        for fault in ("before loan", "after loan clock", "before sink clock", "after final clock"):
            with self.subTest(fault=fault):
                fixture = self.make_successor_write()
                held = fixture.held
                phase = held.ports.check_phase
                clock = held.ports.clock

                def invalidate():
                    fixture.cell.state = replace(fixture.cell.state, active=False)

                def phase_hook(name):
                    phase(name)
                    if name == "reservation_entry" and fault == "before loan":
                        invalidate()

                def drift_clock():
                    moment = clock()
                    latest = fixture.phase_calls[-1]
                    if ((fault == "after loan clock" and latest == "known_loan")
                            or (fault == "before sink clock" and latest == "sink_entry")
                            or (fault == "after final clock" and fixture.write_current.call_count == 2)):
                        invalidate()
                    return moment

                held = replace(held, ports=replace(held.ports, check_phase=phase_hook, clock=drift_clock))
                if fault == "before loan":
                    with fixture.outer_guard, self.assertRaises(first_dispatch._FirstWriteRefused):
                        fixture.case.dispatch.write_replacement(held, fixture.offer, fixture.observed)
                    self.assertIs(fixture.case.dispatch._state, first_dispatch._Status.CLOSED)
                    self.assert_no_successor_effects(fixture)
                else:
                    self.assert_uncertain_successor(
                        fixture, held=held, persisted=fault != "after loan clock", sent=fault == "after final clock",
                    )
                    self.assertFalse(held.canonical_guard.locked())

    def test_successor_return_refusals_keep_single_durable_prefix(self):
        for fault in ("crossed return", "stop", "return floor", "return expiry", "bad acceptance",
                      "late witness drift"):
            with self.subTest(fault=fault):
                fixture = self.make_successor_write()
                held = fixture.held
                original_current = fixture.write_current.side_effect
                original_acceptance = held.ports.observe_acceptance

                def current(*args):
                    result = original_current(*args)
                    if args[-1] != "successor_return":
                        return result
                    if fault == "crossed return":
                        return replace(result, permit=replace(fixture.permit))
                    if fault == "stop":
                        held.stop.set()
                    if fault == "return floor":
                        return replace(result, moment=replace(result.moment, nanoseconds=1))
                    if fault == "return expiry":
                        return replace(result, moment=held.cutoff)
                    return result

                def acceptance():
                    result = original_acceptance()
                    if fault == "late witness drift":
                        attempt = fixture.case.dispatch._state
                        attempt.sealed = replace(attempt.sealed, body_readback=replace(
                            attempt.sealed.body_readback, observer_id="unexpected-observer",
                        ))
                    if fault == "bad acceptance":
                        return replace(result, accepted_count=True)
                    return result

                fixture.write_current.side_effect = current
                held = replace(held, ports=replace(held.ports, observe_acceptance=acceptance))
                self.assert_uncertain_successor(fixture, held=held, persisted=True, sent=True)
                expected_calls = 1 if fault in ("bad acceptance", "late witness drift") else 2
                self.assertEqual(fixture.write_current.call_count, expected_calls)

    def test_successor_return_reentry_is_sticky_even_if_callback_swallows_refusal(self):
        fixture = self.make_successor_write()
        owner = fixture.case.dispatch
        original = fixture.write_current.side_effect

        def current(*args):
            result = original(*args)
            if args[-1] == "successor_return":
                with self.assertRaisesRegex(ProviderIntegrityError, "^ordinary_first_dispatch_refused$"):
                    owner.close()
            return result

        fixture.write_current.side_effect = current
        self.assert_uncertain_successor(fixture, persisted=True, sent=True)
        self.assertEqual(owner._violations, 1)

    def test_successor_control_interruption_keeps_first_error_and_attempt_prefix(self):
        fixture = self.make_successor_write()
        held = fixture.held
        primary = KeyboardInterrupt()
        secondary = SystemExit()
        acquire = held.ports.acquire_loan

        def interrupted_acquire():
            loan = acquire()

            def interrupted_release():
                loan.release()
                raise secondary

            return replace(loan, release=interrupted_release)

        held = replace(held, ports=replace(held.ports, acquire_loan=interrupted_acquire))
        with (
            fixture.outer_guard,
            patch.object(reservation, "record_possible_send", side_effect=primary) as record,
            patch.object(fixture.case.grant, "retire") as retire,
            self.assertRaises(KeyboardInterrupt) as caught,
        ):
            fixture.case.dispatch.write_replacement(held, fixture.offer, fixture.observed)
        self.assertIs(caught.exception, primary)
        self.assertTrue(caught.exception.__suppress_context__)
        record.assert_called_once()
        retire.assert_not_called()
        self.assertIs(fixture.case.dispatch._state, first_dispatch._Status.QUARANTINED)
        quarantine = fixture.case.dispatch._quarantine
        self.assertTrue(quarantine.reservation_may_have_begun)
        self.assertFalse(quarantine.sink_may_have_begun)
        self.assertIs(quarantine.loan_custody, first_dispatch._LoanCustody.UNKNOWN)
        self.assert_no_successor_effects(fixture, releases=1)


if __name__ == "__main__":
    unittest.main()
