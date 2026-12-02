"""Tests for the shared metadata-only oc_providers contract and openai verify."""

from dataclasses import FrozenInstanceError
import inspect
import unittest

from oc_openai.cli import Reason, RouteUnavailable, run
from oc_providers import (
    ActiveBinding,
    ConnectionStatus,
    PROVIDERS,
    ReadinessState,
    SavedProfile,
    VerifyResult,
)
from oc_providers.contracts import ProviderSessionAdapter, sanitize_display_text, scoped_provider_id


class _Terminal:
    def __init__(self, attended=True):
        self._attended = attended
        self.out = []
        self.err = []

    def attended(self):
        return self._attended

    def write(self, message):
        self.out.append(message)

    def error(self, message):
        self.err.append(message)

    def confirm(self, message):
        return False


class _VerifyBackend:
    def __init__(self, result=None, error=None):
        self._result = result
        self._error = error

    def verify(self):
        if self._error is not None:
            raise self._error
        return self._result


class ProviderContractsTests(unittest.TestCase):
    def test_canonical_provider_ids_and_frozen_dtos(self):
        self.assertEqual(PROVIDERS, frozenset({"openai", "claude", "google"}))
        profile = SavedProfile("openai", "personal", True, False, True, ReadinessState.READY)
        status = ConnectionStatus("openai", (profile,), "personal")
        binding = ActiveBinding("openai", "reg-1", "gen-1", "personal", "epoch-1")
        verified = VerifyResult("openai", "personal", ReadinessState.READY, ("gpt-6.2-sol",))
        self.assertEqual(status.active, "personal")
        self.assertEqual(binding.provider, "openai")
        self.assertEqual(verified.models, ("gpt-6.2-sol",))
        with self.assertRaises(FrozenInstanceError):
            verified.models = ()

    def test_display_text_limit_and_scoped_ids_refuse_invalid_arguments(self):
        for max_len in (0, -1, True, 1.5):
            with self.subTest(max_len=max_len), self.assertRaisesRegex(ValueError, "max_len"):
                sanitize_display_text("label", max_len=max_len)
        self.assertEqual(scoped_provider_id("claude", "work"), "claude--work")
        for kind, label in (("mistral", "work"), ("claude", "Work"), ("claude", "")):
            with self.subTest(kind=kind, label=label), self.assertRaisesRegex(ValueError, "identifier"):
                scoped_provider_id(kind, label)

    def test_cli_verify_prints_redacted_models_and_fails_closed_on_invalid_result(self):
        terminal = _Terminal()
        ok_backend = _VerifyBackend(
            VerifyResult("openai", "work", ReadinessState.READY, ("gpt-6.2-sol", "gpt-6.2-mini"))
        )
        rc = run(["verify"], terminal=terminal, backend_factory=lambda: ok_backend)
        self.assertEqual(rc, 0)
        self.assertEqual(terminal.err, [])
        self.assertIn("Verified ChatGPT registration work (ready): gpt-6.2-sol, gpt-6.2-mini", terminal.out[0])

        bad_terminal = _Terminal()
        bad_backend = _VerifyBackend(VerifyResult("openai", "work", ReadinessState.READY, ()))
        self.assertEqual(run(["verify"], terminal=bad_terminal, backend_factory=lambda: bad_backend), 1)
        self.assertTrue(bad_terminal.err)

        unavail_terminal = _Terminal()
        unavail_backend = _VerifyBackend(error=RouteUnavailable(Reason.CONNECTION_CHANGED))
        self.assertEqual(run(["verify"], terminal=unavail_terminal, backend_factory=lambda: unavail_backend), 1)
        self.assertTrue(unavail_terminal.err)

    def test_provider_session_adapter_protocol_includes_optional_display_label(self):
        params = inspect.signature(ProviderSessionAdapter.provider_config_entry).parameters
        self.assertIn("display_label", params)
        self.assertEqual(params["display_label"].kind, inspect.Parameter.KEYWORD_ONLY)
        self.assertIsNone(params["display_label"].default)

    def test_session_broker_annotations_evaluate_eagerly_for_python_312(self):
        from oc_openai import session_broker

        annotations = inspect.get_annotations(session_broker._relay_create_name, eval_str=True)
        self.assertIn("args", annotations)
        self.assertIs(annotations["return"], str)


if __name__ == "__main__":
    unittest.main()
