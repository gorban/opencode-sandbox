"""Offline proofs for the rehearsal's admission and publication boundaries."""

from dataclasses import replace
import json
import os
from pathlib import Path
from threading import Event, Thread
import unittest
from unittest.mock import patch

from oc_providers.catalog import DiscoveryCatalog, DiscoverySuggestionStatus
from oc_providers.ordinary_discovery_config import StockDiscoveryConfig
from oc_providers.ordinary_entry_codec import parse_ordinary_launch_args
from tests import test_openai_session_admission as existing_admission

from fixture_admission import collect_discovery
from fixture_case import DiscoveryCase, FixtureRefused, LaunchAttestation, RetirementObservation, approved_intent


class DiscoveryCaseTests(unittest.TestCase):
    def setUp(self):
        self.intent = parse_ordinary_launch_args(())
        self.witness = LaunchAttestation(
            "attempt-a", "socket-a", "seat-a", "workspace-a", "continuity-a", "full", self.intent, 200,
        )
        self.result = StockDiscoveryConfig(
            b"{}", DiscoveryCatalog((), (), None, DiscoverySuggestionStatus.ABSENT),
        )
        self.clock = self.enterContext(patch("fixture_case.time.clock_gettime_ns", return_value=100))

    def retired(self):
        case = DiscoveryCase(self.witness)
        case.claim(self.intent, self.witness, attended=True, continuous=True)
        case.begin_retirement(last_peer_check=True)
        case.record_retirement(RetirementObservation(self.witness, True, True, True, True, True))
        return case

    def test_publishes_exact_result_once_after_full_retirement(self):
        case = self.retired()
        self.assertIsNone(case.private_result)
        case.publish(self.result, self.witness)
        self.assertIs(case.private_result, self.result)
        with self.assertRaises(FixtureRefused):
            case.publish(self.result, self.witness)

    def test_crossed_attempt_or_scope_refuse_even_with_same_seat_and_placement(self):
        for witnessed, received in (
            (replace(self.witness, attempt="attempt-b"), self.intent),
            (self.witness, parse_ordinary_launch_args(("--provider", "google/personal"))),
        ):
            with self.subTest(witnessed=witnessed, received=received):
                case = DiscoveryCase(self.witness)
                with self.assertRaises(FixtureRefused):
                    case.claim(received, witnessed, attended=True, continuous=True)
                with self.assertRaises(FixtureRefused):
                    case.claim(self.intent, self.witness, attended=True, continuous=True)
                self.assertIsNone(case.private_result)

    def test_unattended_or_lost_continuity_refuses_before_loan(self):
        for attendance, continuity in ((False, True), (True, False)):
            with self.subTest(attendance=attendance, continuity=continuity):
                case = DiscoveryCase(self.witness)
                with self.assertRaises(FixtureRefused):
                    case.claim(self.intent, self.witness, attended=attendance, continuous=continuity)
                with self.assertRaises(FixtureRefused):
                    case.begin_retirement(last_peer_check=True)

    def test_peer_loss_or_uncertain_retirement_keeps_sink_empty(self):
        for live in (False, True):
            with self.subTest(live=live):
                case = DiscoveryCase(self.witness)
                case.claim(self.intent, self.witness, attended=True, continuous=True)
                if live:
                    case.begin_retirement(last_peer_check=True)
                    proof = RetirementObservation(self.witness, True, True, True, True, False)
                    with self.assertRaises(FixtureRefused):
                        case.record_retirement(proof)
                else:
                    with self.assertRaises(FixtureRefused):
                        case.begin_retirement(last_peer_check=False)
                with self.assertRaises(FixtureRefused):
                    case.publish(self.result, self.witness)
                self.assertIsNone(case.private_result)

    def test_retired_read_loses_to_cancellation_before_publication(self):
        case = self.retired()
        release = Event()
        cancelled = Event()

        def cancel():
            if release.wait(2):
                case.invalidate()
                cancelled.set()

        watcher = Thread(target=cancel)
        watcher.start()
        try:
            release.set()
            self.assertTrue(cancelled.wait(2))
            with self.assertRaises(FixtureRefused):
                case.publish(self.result, self.witness)
            self.assertIsNone(case.private_result)
        finally:
            watcher.join(timeout=2)
        self.assertFalse(watcher.is_alive())

    def test_expired_publication_is_terminal(self):
        case = self.retired()
        self.clock.return_value = self.witness.cutoff_ns
        with self.assertRaises(FixtureRefused):
            case.publish(self.result, self.witness)
        self.clock.return_value = 100
        with self.assertRaises(FixtureRefused):
            case.publish(self.result, self.witness)
        self.assertIsNone(case.private_result)

    def test_busy_publication_refuses_without_retry(self):
        case = self.retired()
        with case._fence:
            with self.assertRaises(FixtureRefused):
                case.publish(self.result, self.witness)
        with self.assertRaises(FixtureRefused):
            case.publish(self.result, self.witness)
        self.assertIsNone(case.private_result)


class RealAdmissionTests(unittest.TestCase):
    def setUp(self):
        evidence = existing_admission.OrdinaryAdmissionTests()
        evidence.setUp()
        self.addCleanup(evidence.doCleanups)
        self.evidence = evidence

    def test_exact_fixture_intent_reaches_real_admission_with_scoped_keyless_rows(self):
        fixture = self.evidence.fixture
        _, internal = approved_intent((), mode="full", directory=Path(fixture.root))
        self.evidence.intent = internal
        binding = self.evidence._binding()
        with existing_admission.make_channel() as (channel, upstream, down):
            existing_admission.send_frame(upstream, internal)
            result = collect_discovery(binding, channel, controller_pid=os.getppid())
            self.assertIsNone(channel._watcher)
            os.set_blocking(down, False)
            with self.assertRaises(BlockingIOError):
                os.read(down, 1)
        providers = json.loads(result.config_bytes)["providers"]
        self.assertIn("google--personal", providers)
        self.assertIn("claude--work", providers)
        self.assertNotIn(b"private-", result.config_bytes)
        self.assertNotIn(b"apiKey", result.config_bytes)
        self.assertEqual(fixture.local.calls[-1], ("exit", None))

    def test_wrong_parent_refuses_without_touching_channel(self):
        with existing_admission.make_channel() as (channel, _, _):
            binding = self.evidence._binding()
            wrong_parent = os.getppid() + 1
            with self.assertRaises(FixtureRefused):
                collect_discovery(binding, channel, controller_pid=wrong_parent)
        self.assertEqual(self.evidence.fixture.local.calls, [])
