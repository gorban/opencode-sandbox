"""Compose the real command, owned transport, loan and private result fence."""

from dataclasses import replace
import json
import os
from pathlib import Path
import socket

from fixture_case import CaseInputs, DiscoveryCase, FixtureRefused, RetirementObservation, ScenarioRefused, approved_intent
from fixture_client import MISMATCH_STATUS
from fixture_loan import run_loan
from fixture_peer import live_and_empty, start_client, wait_readable
from fixture_scope import ScopePins, require_command_scope
from oc_providers.catalog import (
    DiscoveryBilling, DiscoveryCatalog, DiscoveryExclusion, DiscoveryExclusionReason, DiscoveryPlacement,
    DiscoveryRow, DiscoverySuggestionStatus, DiscoveryTarget, DiscoveryUiMode,
)
from oc_providers.ordinary_discovery_config import StockDiscoveryConfig, _encode_config
from oc_providers.ordinary_entry_transport import receive_ordinary_request
from tests.test_openai_session_admission import OrdinaryAdmissionTests, discovery_fixture


ENTRY = Path("/fixture/bin/oc-sandbox")
WORK = Path("/work")


def _receive(endpoint, peer, cutoff_ns):
    peer.resume()
    wait_readable(endpoint, peer.pidfd, cutoff_ns)
    same_endpoint, received = receive_ordinary_request(endpoint, deadline_boottime_ns=cutoff_ns)
    peer.wait_for_stop()
    peer.require_client_view()
    if same_endpoint is not endpoint or not live_and_empty(endpoint, peer.pidfd):
        raise FixtureRefused()
    return received


def _prove_mismatch(receiver, peer):
    peer.resume()
    peer.wait_for_stop()
    peer.require_client_view()
    if not live_and_empty(receiver, peer.pidfd):
        raise FixtureRefused()
    peer.finish(MISMATCH_STATUS)
    raise ScenarioRefused()


def _binding(test, expected, approved_argv):
    requested, raw = approved_intent(approved_argv, mode=expected.mode, directory=WORK)
    if requested != expected.intent:
        raise FixtureRefused()
    placement = DiscoveryPlacement(DiscoveryUiMode(expected.mode), discovery_fixture.PLACEMENT.topology)
    fixture = test._protected_fixture(placement=placement)
    raw = {**raw, "sandbox": str(fixture.sandbox), "lifecycle_dir": str(fixture.root / "unused-state")}
    test.intent = raw
    binding = test._binding(fixture=fixture, placement=placement)
    return replace(binding, saved_row=None), raw


def _no_charge_row(kind, label, model, display_scope):
    return DiscoveryRow(DiscoveryTarget(kind, label, model), f"{kind}--{label}", f"{model} - {display_scope}",
                        DiscoveryBilling.NO_CHARGE, DiscoveryBilling.NO_CHARGE)


_UNFILTERED_CATALOG = DiscoveryCatalog(
    (
        _no_charge_row("openai", "personal", "Model-common", "openai/personal"),
        _no_charge_row("claude", "work", "model-common", "claude/work"),
        _no_charge_row("google", "personal", "model-common", "google/personal"),
        _no_charge_row("openai", "personal", "model-common", "openai/personal"),
    ),
    (
        DiscoveryExclusion("openai", "disabled", DiscoveryExclusionReason.DISABLED),
        DiscoveryExclusion("openai", "machine", DiscoveryExclusionReason.API_KEY),
        DiscoveryExclusion("openai", "work", DiscoveryExclusionReason.UNQUALIFIED),
    ),
    None,
    DiscoverySuggestionStatus.ABSENT,
)
_GEMINI_CATALOG = DiscoveryCatalog(
    (_no_charge_row("google", "personal", "model-common", "personal"),),
    (),
    None,
    DiscoverySuggestionStatus.ABSENT,
)


def _assert_result(result, inputs):
    expected = _GEMINI_CATALOG if inputs.approved_argv == ("--provider", "google/personal") else _UNFILTERED_CATALOG
    if (type(result) is not StockDiscoveryConfig or type(result.catalog) is not DiscoveryCatalog
            or type(result.config_bytes) is not bytes or result.catalog != expected
            or result.config_bytes != _encode_config(expected)):
        raise FixtureRefused()
    for worker in json.loads(result.config_bytes)["providers"].values():
        if worker["settings"] != {"baseURL": "http://127.0.0.1:8421/v1"}:
            raise FixtureRefused()
        for model in worker["models"].values():
            if model["capabilities"] != {"tools": False, "input": ["text"], "output": ["text"]}:
                raise FixtureRefused()


class _ProtectedFixture(OrdinaryAdmissionTests):
    def addCleanup(self, cleanup, *args, **kwargs):
        def checked():
            if cleanup(*args, **kwargs) is not True:
                raise FixtureRefused()

        # The reused setup registers the source fixture's doCleanups.
        # unittest normally ignores a cleanup callback's false return value.
        super().addCleanup(checked)


def _retire_case(inputs, case):
    cutoff = inputs.expected.cutoff_ns
    test = _ProtectedFixture()
    try:
        receiver, sender = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        try:
            receiver.setblocking(False)
            with start_client(ENTRY, inputs.invoked_argv, WORK, sender, cutoff) as peer:
                if inputs.invoked_argv != inputs.approved_argv:
                    _prove_mismatch(receiver, peer)
                received = _receive(receiver, peer, cutoff)
                try:
                    case.claim(received, inputs.witness, attended=inputs.attended, continuous=inputs.continuous)
                except ScenarioRefused:
                    if not live_and_empty(receiver, peer.pidfd):
                        raise FixtureRefused() from None
                    peer.finish()
                    raise
                binding, frame = _binding(test, inputs.expected, inputs.approved_argv)
                result = run_loan(
                    binding, frame, case=case, endpoint=receiver, peer_pidfd=peer.pidfd, cutoff_ns=cutoff,
                )
                case.begin_retirement(last_peer_check=live_and_empty(receiver, peer.pidfd))
                peer.finish()
        finally:
            try:
                if sender.fileno() != -1:
                    sender.close()
            finally:
                receiver.close()
    finally:
        if not test.doCleanups():
            raise FixtureRefused()
    if receiver.fileno() != -1 or sender.fileno() != -1:
        raise FixtureRefused()
    return result


def run_case(inputs: CaseInputs, scope: ScopePins):
    """Run only as owned PID 1, after the outside and inside preflight gates."""
    if os.getpid() != 1 or type(inputs) is not CaseInputs or type(inputs.cancel_before_publication) is not bool:
        raise FixtureRefused()

    require_command_scope(scope)
    expected = inputs.expected
    case = DiscoveryCase(expected)
    try:
        result = _retire_case(inputs, case)
        _assert_result(result, inputs)
        case.record_retirement(RetirementObservation(expected, True, True, True, True, True))
        if inputs.cancel_before_publication:
            case.invalidate()
            try:
                case.publish(result, inputs.witness)
            except FixtureRefused:
                if case.private_result is None:
                    raise ScenarioRefused() from None
                raise
            raise FixtureRefused()
        case.publish(result, inputs.witness)
        return case.private_result
    except BaseException:
        case.invalidate()
        raise
