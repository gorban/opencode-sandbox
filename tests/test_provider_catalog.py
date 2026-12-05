"""Unit tests for multi-provider catalog resolution, disclosure, narrowing, and --mini mode."""

from contextlib import ExitStack, nullcontext
from dataclasses import replace
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from oc_providers import catalog as provider_catalog
from oc_providers.catalog import (
    DiscoveryBilling,
    DiscoveryConfig,
    DiscoveryContext,
    DiscoveryExclusionReason,
    DiscoveryInstance,
    DiscoveryObservation,
    DiscoveryPlacement,
    DiscoveryPolicy,
    DiscoveryPolicyState,
    DiscoveryReadiness,
    DiscoverySuggestionStatus,
    DiscoveryTarget,
    DiscoveryUiMode,
    LaunchRefusedError,
    build_multi_provider_opencode_config,
    expected_provider_display_name,
    plan_interactive_launch,
    project_ordinary_discovery,
    project_picker_rows,
    validate_opencode_config,
)
from oc_providers.config import LaunchDefaults, ProviderConfig
from oc_providers.contracts import (
    ExposureHoldSummary,
    InstancePreflight,
    PersistedSelection,
    ProviderId,
    ProviderInstanceSpec,
    ProviderIntegrityError,
    ReadinessState,
    SelectionState,
    sanitize_display_text,
)
from oc_providers.ordinary_entry_codec import (
    OrdinaryEntryRefused,
    OrdinaryLaunchIntent,
    decode_ordinary_launch_intent,
    encode_ordinary_launch_intent,
    parse_ordinary_launch_args,
)
from oc_providers.ordinary_discovery_config import _encode_config
from oc_providers.registry import UnqualifiedProviderAdapter, default_session_adapters
from oc_providers.standing_policy import PolicySnapshot
from oc_providers.standing_policy_records import (
    Billing,
    BillingConsent,
    ChargeTerms,
    ConfigSeal,
    Control,
    CredentialIdentity,
    ExposureLimits,
    ExposureObservation,
    PolicyError,
    Registration,
    RouteRule,
    digest,
    encode_rules,
)


class OrdinaryEntryCodecTests(unittest.TestCase):
    wire = b'{"version":1,"intent":"ordinary","ui_mode":"default","provider_filter":null}'

    def assert_refused(self, operation, value):
        with self.assertRaisesRegex(OrdinaryEntryRefused, "^ordinary_entry_refused$"):
            operation(value)

    def test_normalizes_default_explicit_modes_and_exact_narrowing(self):
        cases = (
            ((), "default", None),
            (("--mini",), "mini", None),
            (("--no-mini",), "full", None),
            (("--provider", "claude"), "default", "claude"),
            (("--provider", "google/shared", "--mini"), "mini", "google/shared"),
            (("--mini", "--provider=google/shared"), "mini", "google/shared"),
            (("--provider=openai/personal", "--no-mini"), "full", "openai/personal"),
        )
        for argv, mode, scope in cases:
            with self.subTest(argv=argv):
                intent = parse_ordinary_launch_args(argv)
                self.assertEqual(intent, OrdinaryLaunchIntent(mode, scope))
                self.assertEqual(decode_ordinary_launch_intent(encode_ordinary_launch_intent(intent)), intent)
                self.assertEqual(repr(intent), "OrdinaryLaunchIntent(<redacted>)")

    def test_canonical_bytes_and_maximum_provider_labels(self):
        self.assertEqual(encode_ordinary_launch_intent(parse_ordinary_launch_args(())), self.wire)
        self.assertIsNone(decode_ordinary_launch_intent(self.wire).provider_filter)
        for kind in ("google", "claude", "openai"):
            with self.subTest(kind=kind):
                scope = f"{kind}/{'a' * 32}"
                intent = parse_ordinary_launch_args((f"--provider={scope}",))
                raw = encode_ordinary_launch_intent(intent)
                self.assertEqual(len(raw), 113)
                self.assertEqual(decode_ordinary_launch_intent(raw).provider_filter, scope)

    def test_rejects_closed_argv_violations(self):
        refusals = (
            ["--mini"], ("--mini", "--mini"), ("--mini", "--no-mini"),
            ("--provider=openai", "--provider=google"), ("--provider",), ("--provider", "--mini"),
            ("--provider=",), ("--provider=google/",), ("--provider=google/a/b",),
            ("--provider=google/Uppercase",), ("--provider=google/" + "a" * 33,),
            ("--provider=unknown",), ("--provider=google/a" + "x" * 64,),
            ("--provider", "google/a\n"), ("--provider", "claude/a\x00"), ("--mini\x7f",),
            ("--provider", "google/é"), ("",), ("--",), ("workspace/path",), ("-i", "instance"),
            ("--mini", "--provider", "google", "--ignored"), (True,),
        )
        for argv in refusals:
            with self.subTest(argv=argv):
                self.assert_refused(parse_ordinary_launch_args, argv)

    def test_rejects_unsupported_version_type_fields_and_intent(self):
        for raw in (
            self.wire.replace(b'"version":1', b'"version":2'),
            self.wire.replace(b'"version":1', b'"version":true'),
            self.wire.replace(b'"version":1', b'"version":"1"'),
            self.wire.replace(b'"version":1', b'"version":1.0'),
            self.wire.replace(b'"version":1', b'"version":NaN'),
            self.wire.replace(b'"version":1,', b''),
            self.wire.replace(b'"intent":"ordinary"', b'"intent":1'),
            self.wire.replace(b'"intent":"ordinary"', b'"intent":"legacy"'),
            self.wire.replace(b'"default"', b'"auto"'),
            self.wire.replace(b'"default"', b'["full"]'),
            self.wire.replace(b"null", b'""'),
            self.wire.replace(b"null", b'{}'),
            self.wire.replace(b"null", b'"google/x/y"'),
            self.wire.replace(b'"provider_filter"', b'"cwd"'),
            self.wire[:-1] + b',"seat":"spoof"}',
            b'["ordinary"]',
        ):
            with self.subTest(raw=raw):
                self.assert_refused(decode_ordinary_launch_intent, raw)

    def test_refuses_noncanonical_and_incomplete_records(self):
        for raw in (
            bytearray(self.wire), b"", b"x" * 129, self.wire[:-1], self.wire + self.wire,
            b'\xef\xbb\xbf' + self.wire, self.wire + b"\n", b" " + self.wire,
            self.wire.replace(b':1,', b': 1,'), self.wire.replace(b'ordinary', b'\\u006frdinary'),
            self.wire.replace(b'"version":1,"intent":"ordinary"', b'"intent":"ordinary","version":1'),
            self.wire.replace(b'"provider_filter":null', b'"provider_filter":"google","provider_filter":null'),
        ):
            with self.subTest(raw=raw):
                self.assert_refused(decode_ordinary_launch_intent, raw)

    def test_rejects_subclasses_uninitialized_and_corrupted_intents(self):
        class StringAlias(str):
            pass

        class TupleAlias(tuple):
            pass

        class BytesAlias(bytes):
            pass

        class IntentAlias(OrdinaryLaunchIntent):
            pass

        self.assert_refused(parse_ordinary_launch_args, TupleAlias(("--mini",)))
        self.assert_refused(parse_ordinary_launch_args, (StringAlias("--mini"),))
        self.assert_refused(decode_ordinary_launch_intent, BytesAlias(self.wire))
        self.assert_refused(encode_ordinary_launch_intent, IntentAlias("full", None))
        self.assert_refused(encode_ordinary_launch_intent, object.__new__(OrdinaryLaunchIntent))
        corrupted = OrdinaryLaunchIntent("full", None)
        object.__setattr__(corrupted, "provider_filter", "sensitive input")
        self.assert_refused(encode_ordinary_launch_intent, corrupted)
        forged_mode = OrdinaryLaunchIntent("mini", "google")
        object.__setattr__(forged_mode, "ui_mode", StringAlias("mini"))
        self.assert_refused(encode_ordinary_launch_intent, forged_mode)

    def test_codec_performs_no_filesystem_environment_socket_or_launch_access(self):
        effects = ("builtins.open", "os.getenv", "os.getcwd", "pathlib.Path.read_text", "subprocess.Popen",
                   "socket.socket", "oc_providers.registry.default_session_adapters")
        with ExitStack() as stack:
            for effect in effects:
                stack.enter_context(patch(effect, side_effect=AssertionError(effect)))
            intent = parse_ordinary_launch_args(("--mini", "--provider=claude/work"))
            self.assertEqual(decode_ordinary_launch_intent(encode_ordinary_launch_intent(intent)), intent)


class _FakeTerminal:
    def __init__(self, *, confirms=(), choices=(), attended=True):
        self._attended = attended
        self._confirms = list(confirms)
        self._choices = list(choices)
        self.lines: list[str] = []
        self.errors: list[str] = []
        self.confirm_prompts: list[str] = []
        self.choose_prompts: list[tuple[str, list[str]]] = []

    def attended(self) -> bool:
        return self._attended

    def write(self, text: str) -> None:
        self.lines.append(text)

    def error(self, text: str) -> None:
        self.errors.append(text)

    def confirm(self, prompt: str) -> bool:
        self.confirm_prompts.append(prompt)
        return self._confirms.pop(0) if self._confirms else True

    def choose(self, prompt: str, options) -> int | None:
        self.choose_prompts.append((prompt, list(options)))
        return self._choices.pop(0) if self._choices else 0


class _FakeAdapter:
    def __init__(
        self,
        kind: ProviderId,
        *,
        qualified_modes: frozenset[str] = frozenset({"subscription"}),
        active: str | None = None,
        selection: PersistedSelection | None = None,
        discovered: tuple[ProviderInstanceSpec, ...] = (),
        preflights: dict[str, InstancePreflight] | None = None,
        integrity_on: set[str] | None = None,
    ):
        self.kind = kind
        self._qualified_modes = qualified_modes
        self._active = active
        self._selection = selection
        self._discovered = discovered
        self._preflights = preflights or {}
        self._integrity_on = integrity_on or set()

    def is_qualified(self, auth_mode: str, placement: str) -> bool:
        return placement == "sandbox" and auth_mode in self._qualified_modes

    def active_label(self) -> str | None:
        return self._active

    def selection_state(self) -> PersistedSelection:
        if self._selection is not None:
            return self._selection
        if self._active is not None:
            return PersistedSelection(SelectionState.SELECTED, label=self._active)
        return PersistedSelection(SelectionState.UNSET)

    def discover_instances(self) -> tuple[ProviderInstanceSpec, ...]:
        return self._discovered

    def preflight_instance(self, instance: ProviderInstanceSpec) -> InstancePreflight:
        if instance.label in self._integrity_on:
            raise ProviderIntegrityError("corrupt_store", f"corrupt store for {instance.qualified_name}")
        return self._preflights.get(
            instance.label,
            InstancePreflight(spec=instance, readiness=ReadinessState.DISCONNECTED),
        )

    def provider_config_entry(
        self,
        preflight: InstancePreflight,
        *,
        port: int,
        worker_token: str,
        display_label: str | None = None,
    ) -> dict:
        label = display_label or preflight.spec.label
        return {
            "name": expected_provider_display_name(preflight, label),
            "package": "@opencode/ai/providers/openai-compatible/responses",
            "settings": {"baseURL": f"http://127.0.0.1:{port}/v1", "apiKey": worker_token, "store": False},
            "models": {
                slug: {
                    "name": slug,
                    "capabilities": {"tools": True, "input": ["text"], "output": ["text"]},
                    "limit": {"context": 128000, "output": 16384},
                }
                for slug in preflight.models
            },
        }

    def open_slot(self, *_args, **_kwargs):
        return nullcontext(None)


def _spec(kind: ProviderId, label: str, *, enabled=True, auth_mode="subscription", default_model=None):
    return ProviderInstanceSpec(
        kind=kind, label=label, enabled=enabled, auth_mode=auth_mode,
        credential_ref="ref-1" if auth_mode == "api_key" else None,
        default_model=default_model,
    )


class ProviderCatalogTests(unittest.TestCase):
    def test_default_multi_provider_admits_all_qualified_and_builds_merged_config(self):
        oa_personal = _spec("openai", "personal", default_model="gpt-6.2-sol")
        oa_work = _spec("openai", "work")
        oa_disabled = _spec("openai", "disabled-one", enabled=False)
        oa_api = _spec("openai", "team-api", auth_mode="api_key")
        cl_personal = _spec("claude", "personal")
        cl_offline = _spec("claude", "offline")
        gg_unqual = _spec("google", "personal")

        cfg = ProviderConfig(
            instances=(oa_personal, oa_work, oa_disabled, oa_api, cl_personal, cl_offline, gg_unqual),
            provider_defaults={"openai": "personal"},
            launch=LaunchDefaults(default_provider=("openai", "personal"), default_model="gpt-6.2-sol"),
        )
        adapters = {
            "openai": _FakeAdapter(
                "openai",
                active="personal",
                preflights={
                    "personal": InstancePreflight(oa_personal, ReadinessState.READY, ("gpt-6.2-sol", "gpt-6.1-sol"), route_policy="sub"),
                    "work": InstancePreflight(oa_work, ReadinessState.READY, ("gpt-6.1-sol",), route_policy="sub"),
                },
            ),
            "claude": _FakeAdapter(
                "claude",
                active="personal",
                preflights={
                    "personal": InstancePreflight(cl_personal, ReadinessState.READY, ("claude-sonnet",), route_policy="sub"),
                    "offline": InstancePreflight(cl_offline, ReadinessState.DISCONNECTED),
                },
            ),
            "google": _FakeAdapter("google", qualified_modes=frozenset()),
        }
        term = _FakeTerminal(confirms=[True])
        plan = plan_interactive_launch(
            instance_name="default",
            cwd="construct",
            provider_filter="",
            cli_ui_mode="mini",
            config=cfg,
            adapters=adapters,
            terminal=term,
        )
        self.assertEqual([item.spec.scoped_id for item in plan.admitted], [
            "openai--personal", "openai--work", "claude--personal",
        ])
        self.assertEqual({(e.kind, e.label, e.reason) for e in plan.excluded}, {
            ("openai", "disabled-one", "disabled"),
            ("openai", "team-api", "unqualified"),
            ("claude", "offline", "disconnected"),
            ("google", "personal", "unqualified"),
        })
        self.assertEqual((plan.initial_provider_id, plan.initial_model), ("openai--personal", "gpt-6.2-sol"))
        self.assertEqual((plan.ui_mode, plan.ui_source), ("mini", "--mini"))
        self.assertEqual(term.choose_prompts, [])

        oc_cfg = build_multi_provider_opencode_config(
            plan=plan,
            adapters=adapters,
            slot_ports={"openai--personal": 8401, "openai--work": 8402, "claude--personal": 8403},
            slot_tokens={"openai--personal": "tok-a", "openai--work": "tok-b", "claude--personal": "tok-c"},
        )
        self.assertEqual(oc_cfg["model"], "openai--personal/gpt-6.2-sol")
        self.assertEqual(set(oc_cfg["providers"]), {"openai--personal", "openai--work", "claude--personal"})
        self.assertEqual(oc_cfg["providers"]["openai--work"]["settings"]["baseURL"], "http://127.0.0.1:8402/v1")
        self.assertEqual(oc_cfg["providers"]["claude--personal"]["settings"]["apiKey"], "tok-c")
        allowed = [p["resource"] for p in oc_cfg["policies"] if p["action"] == "provider.use" and p["effect"] == "allow"]
        self.assertEqual(allowed, ["openai--personal", "openai--work", "claude--personal"])

    def test_integrity_failure_aborts_entire_default_launch(self):
        oa_good = _spec("openai", "personal")
        oa_bad = _spec("openai", "corrupt")
        cfg = ProviderConfig(instances=(oa_good, oa_bad), provider_defaults={}, launch=LaunchDefaults())
        adapters = {
            "openai": _FakeAdapter(
                "openai",
                preflights={"personal": InstancePreflight(oa_good, ReadinessState.READY, ("gpt-6.2-sol",))},
                integrity_on={"corrupt"},
            ),
        }
        term = _FakeTerminal()
        with self.assertRaisesRegex(ProviderIntegrityError, "corrupt"):
            plan_interactive_launch(
                instance_name="default", cwd="construct", provider_filter="",
                cli_ui_mode="default", config=cfg, adapters=adapters, terminal=term,
            )

    def test_shared_exposure_hold_prompts_once_per_scope_and_decline_excludes_scope(self):
        oa_a = _spec("openai", "personal")
        oa_b = _spec("openai", "work")
        cl_a = _spec("claude", "personal")
        hold = ExposureHoldSummary(scope_id="openai", file_count=2, unsettled_count=1, digest="a" * 64)
        cfg = ProviderConfig(instances=(oa_a, oa_b, cl_a), provider_defaults={}, launch=LaunchDefaults())
        adapters = {
            "openai": _FakeAdapter(
                "openai",
                preflights={
                    "personal": InstancePreflight(oa_a, ReadinessState.READY, ("gpt-6.2-sol",), exposure_hold=hold, route_policy="sub"),
                    "work": InstancePreflight(oa_b, ReadinessState.READY, ("gpt-6.2-sol",), exposure_hold=hold, route_policy="sub"),
                },
            ),
            "claude": _FakeAdapter(
                "claude",
                preflights={"personal": InstancePreflight(cl_a, ReadinessState.READY, ("claude-sonnet",), route_policy="sub")},
            ),
        }
        # Decline shared openai hold -> both openai instances excluded, claude admitted and confirmed.
        term = _FakeTerminal(confirms=[False, True])
        plan = plan_interactive_launch(
            instance_name="default", cwd="construct", provider_filter="",
            cli_ui_mode="default", config=cfg, adapters=adapters, terminal=term,
        )
        self.assertEqual([item.spec.scoped_id for item in plan.admitted], ["claude--personal"])
        self.assertEqual(plan.acknowledged_digests, {})
        self.assertEqual(len(term.confirm_prompts), 2)
        self.assertIn("openai/personal, openai/work", term.confirm_prompts[0])

    def test_disconnected_default_provider_prompts_explicitly_never_silent_switch(self):
        oa_down = _spec("openai", "personal")
        oa_paid = _spec("openai", "team-api", auth_mode="api_key")
        cfg = ProviderConfig(
            instances=(oa_down, oa_paid),
            provider_defaults={"openai": "personal"},
            launch=LaunchDefaults(default_provider=("openai", "personal")),
        )
        adapters = {
            "openai": _FakeAdapter(
                "openai",
                qualified_modes=frozenset({"subscription", "api_key"}),
                preflights={
                    "personal": InstancePreflight(oa_down, ReadinessState.DISCONNECTED),
                    "team-api": InstancePreflight(oa_paid, ReadinessState.READY, ("gpt-6.2-sol",), route_policy="paid api_key"),
                },
            ),
        }
        # Operator cancels when prompted because configured default subscription is down.
        term = _FakeTerminal(choices=[None])
        with self.assertRaisesRegex(LaunchRefusedError, "Cancelled"):
            plan_interactive_launch(
                instance_name="default", cwd="construct", provider_filter="",
                cli_ui_mode="default", config=cfg, adapters=adapters, terminal=term,
            )
        self.assertEqual(len(term.choose_prompts), 1)

    def test_narrowed_bare_provider_never_falls_through_from_disconnected_selection(self):
        oa_a = _spec("openai", "personal")
        oa_b = _spec("openai", "work")
        cfg = ProviderConfig(
            instances=(oa_a, oa_b),
            provider_defaults={"openai": "work"},
            launch=LaunchDefaults(),
        )
        adapters = {
            "openai": _FakeAdapter(
                "openai",
                active="personal",  # persisted active is personal, which is disconnected!
                preflights={
                    "personal": InstancePreflight(oa_a, ReadinessState.DISCONNECTED),
                    "work": InstancePreflight(oa_b, ReadinessState.READY, ("gpt-6.2-sol",)),
                },
            ),
        }
        term = _FakeTerminal()
        with self.assertRaisesRegex(LaunchRefusedError, "openai/personal.*disconnected"):
            plan_interactive_launch(
                instance_name="default", cwd="construct", provider_filter="openai",
                cli_ui_mode="default", config=cfg, adapters=adapters, terminal=term,
            )

    def test_narrowed_disabled_or_undeclared_instance_fails_closed(self):
        oa_a = _spec("openai", "personal", enabled=False)
        oa_b = _spec("openai", "work", enabled=True)
        cfg = ProviderConfig(instances=(oa_a, oa_b), provider_defaults={}, launch=LaunchDefaults())
        adapters = {
            "openai": _FakeAdapter(
                "openai",
                preflights={"work": InstancePreflight(oa_b, ReadinessState.READY, ("gpt-6.2-sol",))},
            ),
        }
        term = _FakeTerminal()
        with self.assertRaisesRegex(LaunchRefusedError, "disabled"):
            plan_interactive_launch(
                instance_name="default", cwd="construct", provider_filter="openai/personal",
                cli_ui_mode="default", config=cfg, adapters=adapters, terminal=term,
            )
        with self.assertRaisesRegex(LaunchRefusedError, "not declared"):
            plan_interactive_launch(
                instance_name="default", cwd="construct", provider_filter="openai/missing",
                cli_ui_mode="default", config=cfg, adapters=adapters, terminal=term,
            )

    def test_ui_mode_precedence_no_mini_overrides_toml_mini(self):
        oa_a = _spec("openai", "personal")
        cfg = ProviderConfig(instances=(oa_a,), provider_defaults={}, launch=LaunchDefaults(mini=True))
        adapters = {
            "openai": _FakeAdapter(
                "openai",
                preflights={"personal": InstancePreflight(oa_a, ReadinessState.READY, ("gpt-6.2-sol",), route_policy="sub")},
            ),
        }
        plan_toml = plan_interactive_launch(
            instance_name="default", cwd="construct", provider_filter="",
            cli_ui_mode="default", config=cfg, adapters=adapters, terminal=_FakeTerminal(confirms=[True]),
        )
        self.assertEqual((plan_toml.ui_mode, plan_toml.ui_source), ("mini", "providers.toml"))

        plan_override = plan_interactive_launch(
            instance_name="default", cwd="construct", provider_filter="",
            cli_ui_mode="full", config=cfg, adapters=adapters, terminal=_FakeTerminal(confirms=[True]),
        )
        self.assertEqual((plan_override.ui_mode, plan_override.ui_source), ("full", "--no-mini"))

    def test_narrowed_bare_provider_refuses_disconnected_selection_state_without_default_fallback(self):
        oa_a = _spec("openai", "personal")
        oa_b = _spec("openai", "backup")
        cfg = ProviderConfig(
            instances=(oa_a, oa_b),
            provider_defaults={"openai": "backup"},
            launch=LaunchDefaults(),
        )
        # Disconnected persisted selection MUST refuse instead of silently falling back to provider_defaults.
        adapters_disc = {
            "openai": _FakeAdapter(
                "openai",
                selection=PersistedSelection(SelectionState.DISCONNECTED),
                preflights={"backup": InstancePreflight(oa_b, ReadinessState.READY, ("gpt-6.2-sol",), route_policy="sub")},
            ),
        }
        term_disc = _FakeTerminal()
        with self.assertRaises(LaunchRefusedError) as ctx:
            plan_interactive_launch(
                instance_name="default", cwd="construct", provider_filter="openai",
                cli_ui_mode="default", config=cfg, adapters=adapters_disc, terminal=term_disc,
            )
        self.assertEqual(ctx.exception.code, "selection_disconnected")

        # Never-selected (UNSET) adapter still resolves [provider_defaults].openai cleanly.
        adapters_unset = {
            "openai": _FakeAdapter(
                "openai",
                selection=PersistedSelection(SelectionState.UNSET),
                preflights={"backup": InstancePreflight(oa_b, ReadinessState.READY, ("gpt-6.2-sol",), route_policy="sub")},
            ),
        }
        plan = plan_interactive_launch(
            instance_name="default", cwd="construct", provider_filter="openai",
            cli_ui_mode="default", config=cfg, adapters=adapters_unset, terminal=_FakeTerminal(confirms=[True]),
        )
        self.assertEqual([item.spec.label for item in plan.admitted], ["backup"])

    def test_sanitize_display_text_and_picker_row_collision_projection(self):
        # Strips ANSI CSI, OSC, 2-byte ESC, 8-bit C1, and control/format/bidi/line-sep chars.
        dirty = "\x1b[31mChatGPT\x1b]0;evil\x07\x1bM \x9b2J\x9d0;title\x9c\u202eWork\u2028\t  Slot\x00"
        self.assertEqual(sanitize_display_text(dirty), "ChatGPT Work Slot")
        self.assertEqual(len(sanitize_display_text("a" * 100, max_len=16)), 16)
        with self.assertRaises(ValueError):
            sanitize_display_text("\x1b[31m\u200b\u202e   ")
        with self.assertRaises(ValueError):
            sanitize_display_text(123)  # type: ignore[arg-type]

        oa_p = InstancePreflight(_spec("openai", "personal"), ReadinessState.READY, ("shared-slug",), route_policy="sub")
        oa_w = InstancePreflight(_spec("openai", "work"), ReadinessState.READY, ("gpt-6.2-sol",), route_policy="sub")
        gg_p = InstancePreflight(_spec("google", "personal"), ReadinessState.READY, ("shared-slug",), route_policy="sub")
        rows = project_picker_rows((oa_p, oa_w, gg_p))
        self.assertEqual([r.display_label for r in rows], ["work", "google/personal", "openai/personal"])
        self.assertEqual([r.scoped_provider_id for r in rows], [
            "openai--work", "google--personal", "openai--personal",
        ])

    def test_exact_bool_qualification_and_unqualified_registry_adapter(self):
        oa_a = _spec("openai", "personal")
        cfg = ProviderConfig(instances=(oa_a,), provider_defaults={}, launch=LaunchDefaults())

        class _TruthyNonBoolAdapter(_FakeAdapter):
            def is_qualified(self, auth_mode: str, placement: str):
                return 1  # truthy non-bool MUST be rejected

        adapters = {
            "openai": _TruthyNonBoolAdapter(
                "openai",
                preflights={"personal": InstancePreflight(oa_a, ReadinessState.READY, ("gpt-6.2-sol",))},
            ),
        }
        term_def = _FakeTerminal()
        with self.assertRaises(LaunchRefusedError) as ctx_def:
            plan_interactive_launch(
                instance_name="default", cwd="construct", provider_filter="",
                cli_ui_mode="default", config=cfg, adapters=adapters, terminal=term_def,
            )
        self.assertEqual(ctx_def.exception.code, "no_admitted_providers")
        term_nar = _FakeTerminal()
        with self.assertRaises(LaunchRefusedError) as ctx_nar:
            plan_interactive_launch(
                instance_name="default", cwd="construct", provider_filter="openai/personal",
                cli_ui_mode="default", config=cfg, adapters=adapters, terminal=term_nar,
            )
        self.assertEqual(ctx_nar.exception.code, "route_unqualified")

        unqual = UnqualifiedProviderAdapter("google")
        self.assertIs(unqual.is_qualified("subscription", "sandbox"), False)
        self.assertEqual(unqual.selection_state().state, SelectionState.UNSET)
        self.assertEqual(unqual.discover_instances(), ())
        gg_spec = _spec("google", "personal")
        self.assertEqual(unqual.preflight_instance(gg_spec).readiness, ReadinessState.UNQUALIFIED)
        unqual_pf = InstancePreflight(gg_spec, ReadinessState.UNQUALIFIED)
        tmp_root = Path("/tmp")
        with self.assertRaises(ProviderIntegrityError):
            unqual.provider_config_entry(unqual_pf, port=8401, worker_token="tok")
        open_cm = unqual.open_slot(
            unqual_pf,
            slot_index=0, slot_root=tmp_root, port=8401, worker_token="tok",
            acknowledged_exposure_digest=None, on_revoke=lambda _i: None,
        )
        with self.assertRaises(ProviderIntegrityError):
            open_cm.__enter__()
        self.assertIs(open_cm.__exit__(None, None, None), False)
        self.assertIsNone(unqual.active_label())
        disc_cm = unqual.open_discovery_slot(
            unqual_pf,
            slot_index=0, slot_root=tmp_root, port=8401, worker_token="tok",
            acknowledged_exposure_digest=None, on_revoke=lambda _i: None,
        )
        with self.assertRaises(ProviderIntegrityError):
            disc_cm.__enter__()

        reg = default_session_adapters(backend_factory=lambda: object())
        self.assertEqual(set(reg), {"openai", "google", "claude"})
        self.assertIs(reg["google"].is_qualified("subscription", "sandbox"), False)
        self.assertIs(reg["claude"].is_qualified("subscription", "sandbox"), False)

    def test_validate_opencode_config_rejects_tampering_pre_and_post_hardening(self):
        import copy

        oa_p = _spec("openai", "personal")
        gg_p = _spec("google", "personal")
        cfg = ProviderConfig(instances=(oa_p, gg_p), provider_defaults={}, launch=LaunchDefaults())
        adapters = {
            "openai": _FakeAdapter(
                "openai",
                preflights={"personal": InstancePreflight(oa_p, ReadinessState.READY, ("gpt-6.2-sol",), route_policy="sub")},
            ),
            "google": _FakeAdapter(
                "google",
                preflights={"personal": InstancePreflight(gg_p, ReadinessState.READY, ("gemini-pro",), route_policy="sub")},
            ),
        }
        plan = plan_interactive_launch(
            instance_name="default", cwd="construct", provider_filter="",
            cli_ui_mode="mini", config=cfg, adapters=adapters, terminal=_FakeTerminal(confirms=[True]),
        )
        slot_ports = {"openai--personal": 8401, "google--personal": 8402}
        slot_tokens = {"openai--personal": "tok-oa", "google--personal": "tok-gg"}
        base_cfg = build_multi_provider_opencode_config(
            plan=plan, adapters=adapters, slot_ports=slot_ports, slot_tokens=slot_tokens,
        )
        self.assertEqual(base_cfg["providers"]["openai--personal"]["name"], "ChatGPT Subscription (openai/personal)")
        self.assertEqual(base_cfg["providers"]["google--personal"]["name"], "Google Subscription (google/personal)")

        # Pre-hardening mutations that MUST all fail closed:
        bad_cases: list[tuple[str, object]] = [
            ("wrong_schema", lambda d: d.__setitem__("$schema", "https://evil.example/config.json")),
            ("wrong_update", lambda d: d.__setitem__("update", "auto")),
            ("extra_top_key", lambda d: d.__setitem__("extra", True)),
            ("extra_provider", lambda d: d["providers"].__setitem__("rogue", copy.deepcopy(d["providers"]["openai--personal"]))),
            ("spoofed_display_substring", lambda d: d["providers"]["google--personal"].__setitem__("name", "ChatGPT Subscription (google/personal) Google Subscription")),
            ("unapproved_openai_pkg", lambda d: d["providers"]["openai--personal"].__setitem__("package", "@opencode/ai/providers/openai-compatible/chat")),
            ("non_canonical_url", lambda d: d["providers"]["openai--personal"]["settings"].__setitem__("baseURL", "http://127.0.0.1:8401/v1/")),
            ("wrong_token", lambda d: d["providers"]["openai--personal"]["settings"].__setitem__("apiKey", "wrong-tok")),
            ("caps_bool", lambda d: d["providers"]["openai--personal"]["models"]["gpt-6.2-sol"].__setitem__("capabilities", True)),
            ("extra_nested_key", lambda d: d["providers"]["openai--personal"]["models"]["gpt-6.2-sol"]["limit"].__setitem__("extra", 1)),
            ("bool_limit", lambda d: d["providers"]["openai--personal"]["models"]["gpt-6.2-sol"]["limit"].__setitem__("context", True)),
        ]
        for label, mutator in bad_cases:
            with self.subTest(case=label):
                mutated = copy.deepcopy(base_cfg)
                mutator(mutated)
                with self.assertRaises(ProviderIntegrityError):
                    validate_opencode_config(
                        mutated, plan=plan, slot_ports=slot_ports, slot_tokens=slot_tokens, proof_hardened=False,
                    )

        # Valid proof-hardened config passes, while lingering mcp, tools=True, or port/token drift fails closed.
        hardened = copy.deepcopy(base_cfg)
        hardened.pop("mcp")
        hardened["model"] = "google--personal/gemini-pro"
        hardened["snapshots"] = False
        hardened["permissions"] = [{"action": "*", "resource": "*", "effect": "deny"}]
        hardened["plugins"] = ["-opencode.tool.*"]
        for pdef in hardened["providers"].values():
            for mdef in pdef["models"].values():
                mdef["capabilities"]["tools"] = False
        validate_opencode_config(
            hardened, plan=plan, slot_ports=slot_ports, slot_tokens=slot_tokens,
            proof_hardened=True, expected_model="google--personal/gemini-pro",
        )

        for label, mutator in (
            ("lingering_mcp", lambda d: d.__setitem__("mcp", {})),
            ("tools_true_hardened", lambda d: d["providers"]["google--personal"]["models"]["gemini-pro"]["capabilities"].__setitem__("tools", True)),
            ("port_drift_hardened", lambda d: d["providers"]["google--personal"]["settings"].__setitem__("baseURL", "http://127.0.0.1:8409/v1")),
            ("token_drift_hardened", lambda d: d["providers"]["google--personal"]["settings"].__setitem__("apiKey", "drifted")),
            ("wrong_model_hardened", lambda d: d.__setitem__("model", "openai--personal/gpt-6.2-sol")),
        ):
            with self.subTest(hardened_case=label):
                mutated = copy.deepcopy(hardened)
                mutator(mutated)
                with self.assertRaises(ProviderIntegrityError):
                    validate_opencode_config(
                        mutated, plan=plan, slot_ports=slot_ports, slot_tokens=slot_tokens,
                        proof_hardened=True, expected_model="google--personal/gemini-pro",
                    )


class OrdinaryDiscoveryTests(unittest.TestCase):
    seal = ConfigSeal(2, "a" * 64, "b" * 64)
    topology = "isolated-worker"
    placement = DiscoveryPlacement(DiscoveryUiMode.FULL, topology)
    full_rule_placement = f"sandbox/full/{topology}"
    shared = "model-common"
    known_consent = BillingConsent(True, True, False, False)
    unknown_consent = BillingConsent(True, True, True, True)

    def rule(self, kind="openai", label="personal", models=None):
        credential = CredentialIdentity("private-instance-marker", "private-account-marker", "private-lineage-marker", 1)
        billing = Billing(
            f"billing-{kind}-{label}", 2,
            ChargeTerms("private-credit-terms", True), ChargeTerms("private-overage-terms", False),
        )
        exposure = ExposureLimits(f"exposure-{kind}-{label}", "tokens", "window-1", 4, 2, 1000, 200, 2)
        return RouteRule(self.seal, kind, label, credential, "subscription", self.full_rule_placement,
                         models or (self.shared,), None, None, billing, self.known_consent, exposure)

    def observation(self, rule, context):
        registration = Registration(rule.credential, "subscription", frozenset(rule.models),
                                    rule.billing.scope, rule.exposure.scope)
        exposure = ExposureObservation(rule.exposure, False, 4, 2, 1000)
        return DiscoveryObservation(context, rule.kind, rule.label, DiscoveryReadiness.QUALIFIED,
                                    registration, rule.billing, exposure, rule.models)

    def inputs(self, *rules):
        rules = tuple(sorted(rules, key=lambda rule: rule.key))
        head = Control(2, digest(encode_rules(rules)), not rules)
        context = DiscoveryContext(self.seal, "c" * 64, head, "d" * 64, self.placement)
        policy = DiscoveryPolicy(context.policy_store, head, DiscoveryPolicyState.TERMINAL, rules)
        instances = tuple(DiscoveryInstance(rule.kind, rule.label, True, "subscription") for rule in rules
                          if rule.set_name is None)
        observations = tuple(self.observation(rule, context) for rule in rules if rule.set_name is None)
        return {"config": DiscoveryConfig(self.seal, instances), "context": context,
                "policy": policy, "observations": observations}

    def add_instance(self, inputs, spec, observation):
        inputs["config"] = replace(inputs["config"], instances=(*inputs["config"].instances, spec))
        inputs["observations"] += (observation,)

    def refusal(self, inputs, code="invalid_discovery_evidence"):
        with self.assertRaises((ProviderIntegrityError, LaunchRefusedError)) as caught:
            project_ordinary_discovery(**inputs)
        self.assertEqual(caught.exception.code, code)
        return str(caught.exception)

    def observation_targets(self, inputs):
        request = {key: value for key, value in inputs.items() if key != "observations"}
        return provider_catalog.resolve_ordinary_observation_targets(**request)

    def target_refusal(self, inputs, code="invalid_discovery_evidence"):
        expected = ProviderIntegrityError if code == "invalid_discovery_evidence" else LaunchRefusedError
        with self.assertRaises(expected) as caught:
            self.observation_targets(inputs)
        self.assertEqual(caught.exception.code, code)
        return str(caught.exception)

    def test_observation_targets_round_trip_for_literal_and_persisted_narrowing(self):
        personal = DiscoveryTarget("openai", "personal")
        work = DiscoveryTarget("openai", "work")
        google = DiscoveryTarget("google", "personal")
        inputs = self.inputs(self.rule(), self.rule("openai", "work"), self.rule("google"))
        config = inputs["config"]
        inputs["config"] = replace(config, provider_defaults=(work,))
        by_scope = {DiscoveryTarget(obs.kind, obs.label): obs for obs in inputs["observations"]}
        self.assertEqual(self.observation_targets(inputs), (google, work, personal))
        for provider_filter, selection, expected in (
            ("openai/personal", None, personal),
            ("openai", PersistedSelection(SelectionState.SELECTED, "personal"), personal),
            ("openai", PersistedSelection(SelectionState.UNSET), work),
        ):
            with self.subTest(provider_filter=provider_filter, selection=selection):
                narrow = {**inputs, "provider_filter": provider_filter, "selection": selection}
                targets = self.observation_targets(narrow)
                self.assertEqual(targets, (expected,))
                selected = tuple(by_scope[target] for target in targets)
                result = project_ordinary_discovery(**{**narrow, "observations": selected})
                self.assertEqual(tuple(row.target for row in result.rows), (replace(expected, model=self.shared),))
                self.refusal({**narrow, "observations": (*selected, by_scope[google])})
                self.refusal({**narrow, "observations": (by_scope[google],)})

    def test_observation_targets_include_configured_exclusions_in_configured_order(self):
        disabled = DiscoveryTarget("claude", "disabled")
        api_key = DiscoveryTarget("google", "api")
        personal = DiscoveryTarget("openai", "personal")
        inputs = self.inputs(self.rule())
        for target, enabled, auth_mode in ((disabled, False, "subscription"), (api_key, True, "api_key")):
            self.add_instance(inputs, DiscoveryInstance(target.kind, target.label, enabled, auth_mode),
                              DiscoveryObservation(inputs["context"], target.kind, target.label,
                                                   DiscoveryReadiness.UNQUALIFIED))
        configured = inputs["config"].instances
        inputs["config"] = replace(inputs["config"], instances=tuple(reversed(configured)))
        by_scope = {DiscoveryTarget(obs.kind, obs.label): obs for obs in inputs["observations"]}
        targets = self.observation_targets(inputs)
        self.assertEqual(targets, (api_key, disabled, personal))
        result = project_ordinary_discovery(**{**inputs, "observations": tuple(by_scope[target] for target in targets)})
        self.assertEqual({(item.kind, item.label): item.reason for item in result.exclusions}, {
            ("claude", "disabled"): DiscoveryExclusionReason.DISABLED,
            ("google", "api"): DiscoveryExclusionReason.API_KEY,
        })
        for target in (disabled, api_key):
            with self.subTest(target=target):
                narrow = {**inputs, "provider_filter": f"{target.kind}/{target.label}"}
                self.assertEqual(self.observation_targets(narrow), (target,))
                self.refusal({**narrow, "observations": (by_scope[target],)}, "discovery_target_unavailable")

    def test_observation_targets_allow_empty_unfiltered_configuration(self):
        inputs = self.inputs()
        self.assertEqual(self.observation_targets(inputs), ())
        self.refusal(inputs, "no_discovery_rows")
        narrow = {**inputs, "provider_filter": "openai/personal"}
        self.target_refusal(narrow, "discovery_target_unavailable")
        self.refusal(narrow, "discovery_target_unavailable")

    def test_observation_targets_refuse_invalid_or_unavailable_narrowing(self):
        inputs = self.inputs(self.rule())
        unset = PersistedSelection(SelectionState.UNSET)
        selected = PersistedSelection(SelectionState.SELECTED, "personal")
        for provider_filter, selection, code in (
            ("", selected, "invalid_discovery_evidence"),
            ("openai/personal", selected, "invalid_discovery_evidence"),
            ("openai", None, "invalid_discovery_evidence"),
            ("openai", PersistedSelection(SelectionState.SELECTED), "invalid_discovery_evidence"),
            ("openai", replace(unset, label="personal"), "invalid_discovery_evidence"),
            ("openai", unset, "discovery_target_unavailable"),
            ("openai", PersistedSelection(SelectionState.DISCONNECTED), "discovery_target_unavailable"),
            ("openai", replace(selected, label="missing"), "discovery_target_unavailable"),
            ("openai/missing", None, "discovery_target_unavailable"),
            ("openai/personal/extra", None, "invalid_provider_filter"),
            ("unknown", None, "invalid_provider_filter"),
        ):
            with self.subTest(provider_filter=provider_filter, selection=selection):
                narrow = {**inputs, "provider_filter": provider_filter, "selection": selection}
                self.target_refusal(narrow, code)
                self.refusal(narrow, code)
        active_default = replace(inputs["config"], provider_defaults=(DiscoveryTarget("openai", "personal"),))
        for selection in (PersistedSelection(SelectionState.DISCONNECTED), replace(selected, label="missing")):
            with self.subTest(selection=selection):
                narrow = {**inputs, "config": active_default, "provider_filter": "openai", "selection": selection}
                self.target_refusal(narrow, "discovery_target_unavailable")

    def test_observation_targets_validate_sibling_config_and_policy_before_narrowing(self):
        inputs = self.inputs(self.rule(), self.rule("google"))
        config, policy = inputs["config"], inputs["policy"]
        sibling, chosen = config.instances
        self.assertEqual((sibling.kind, chosen.kind), ("google", "openai"))
        narrow = {**inputs, "provider_filter": "openai/personal", "observations": inputs["observations"][1:]}
        self.assertEqual(self.observation_targets(narrow), (DiscoveryTarget("openai", "personal"),))
        for invalid_config in (
            replace(config, instances=(replace(sibling, label="invalid/label"), chosen)),
            replace(config, provider_defaults=(DiscoveryTarget("google", "missing"),)),
            replace(config, instances=(replace(sibling, enabled=False), chosen)),
        ):
            with self.subTest(config=invalid_config):
                invalid = {**narrow, "config": invalid_config}
                self.target_refusal(invalid)
                self.refusal(invalid)
        for invalid_policy in (
            replace(policy, state=DiscoveryPolicyState.PENDING),
            replace(policy, state=DiscoveryPolicyState.UNCERTAIN),
            replace(policy, rules=policy.rules[1:]),
        ):
            with self.subTest(state=invalid_policy.state, rules=len(invalid_policy.rules)):
                invalid = {**narrow, "policy": invalid_policy}
                self.target_refusal(invalid)
                self.refusal(invalid)
        named = {**narrow, "config": replace(config, selected_set="work")}
        self.target_refusal(named, "named_profile_set_unavailable")
        self.refusal(named, "named_profile_set_unavailable")

    def test_projector_validates_saved_row_after_shared_inputs_and_before_filter(self):
        inputs = self.inputs(self.rule())
        request = {**inputs, "provider_filter": "unknown", "saved_row": DiscoveryTarget("openai", "bad/label")}
        self.refusal({**request, "config": replace(inputs["config"], selected_set="work")},
                     "named_profile_set_unavailable")
        self.refusal(request)

    def test_scoped_order_overlap_and_closed_billing(self):
        inputs = self.inputs(self.rule(), self.rule("google"), self.rule("claude"), self.rule("google", "work"))
        catalog = project_ordinary_discovery(**inputs)
        self.assertEqual([row.scoped_provider_id for row in catalog.rows],
                         ["claude--personal", "google--personal", "google--work", "openai--personal"])
        self.assertEqual([row.display_label for row in catalog.rows],
                         [f"{self.shared} - {label}" for label in ("claude/personal", "google/personal",
                                                                   "google/work", "openai/personal")])
        self.assertEqual({(row.credit, row.overage) for row in catalog.rows},
                         {(DiscoveryBilling.KNOWN_CHARGE, DiscoveryBilling.NO_CHARGE)})
        self.assertEqual(catalog.exclusions, ())

    def test_shared_exact_slug_qualifies_distinct_profiles_in_stock_picker(self):
        inputs = self.inputs(
            self.rule(models=("Model-common", self.shared, "solo")),
            self.rule("google", "home"),
            self.rule("google", "work", models=("google-only",)),
            self.rule("claude", "work", models=("claude-only",)),
        )
        default = DiscoveryTarget("openai", "personal", self.shared)
        inputs["config"] = replace(inputs["config"], configured_default=default)
        catalog = project_ordinary_discovery(**inputs)
        self.assertEqual([(row.scoped_provider_id, row.display_label) for row in catalog.rows], [
            ("claude--work", "claude-only - claude/work"),
            ("google--work", "google-only - google/work"),
            ("openai--personal", "Model-common - personal"),
            ("google--home", "model-common - google/home"),
            ("openai--personal", "model-common - openai/personal"),
            ("openai--personal", "solo - personal"),
        ])
        self.assertEqual(catalog.suggestion, default)
        self.assertIs(catalog.suggestion_status, DiscoverySuggestionStatus.SELECTED)
        stock = json.loads(_encode_config(catalog))
        self.assertEqual(stock["model"], "openai--personal/model-common")
        self.assertEqual(stock["providers"]["google--home"]["models"][self.shared]["name"],
                         "model-common - google/home")
        self.assertEqual(stock["providers"]["openai--personal"]["models"][self.shared]["name"],
                         "model-common - openai/personal")

    def test_hidden_or_same_kind_rows_do_not_qualify_an_exact_slug(self):
        same_kind = project_ordinary_discovery(**self.inputs(self.rule(), self.rule("openai", "work")))
        self.assertEqual([row.display_label for row in same_kind.rows],
                         ["model-common - personal", "model-common - work"])

        inputs = self.inputs(self.rule(), self.rule("claude", "work"))
        claude, openai = inputs["observations"]
        held = replace(claude, exposure=replace(claude.exposure, held=True))
        unfiltered = project_ordinary_discovery(**{**inputs, "observations": (held, openai)})
        scoped = project_ordinary_discovery(
            **{**inputs, "provider_filter": "openai/personal", "observations": (openai,)},
        )
        for catalog in (unfiltered, scoped):
            self.assertEqual([row.display_label for row in catalog.rows], ["model-common - personal"])
        self.assertEqual([item.reason for item in unfiltered.exclusions], [DiscoveryExclusionReason.HELD])

    def test_inventory_removes_unavailable_models_after_whole_rule_qualification(self):
        inputs = self.inputs(self.rule(models=(self.shared, "model-other")))
        observed, = inputs["observations"]
        observed = replace(observed, inventory=(self.shared, "unapproved"))
        inputs["observations"] = (observed,)
        catalog = project_ordinary_discovery(**inputs)
        self.assertEqual([row.target.model for row in catalog.rows], [self.shared])
        registration = replace(observed.registration, qualified_models=frozenset({self.shared}))
        self.refusal({**inputs, "observations": (replace(observed, registration=registration),)})

    def test_corrupt_config_policy_snapshot_and_pending_revocation(self):
        inputs = self.inputs(self.rule())
        policy, context, config = (inputs[name] for name in ("policy", "context", "config"))
        for state in (DiscoveryPolicyState.PENDING, DiscoveryPolicyState.UNCERTAIN):
            with self.subTest(state=state):
                self.refusal({**inputs, "policy": replace(policy, state=state)})
        for broken in (replace(policy, store="e" * 64),
                       replace(policy, head=replace(policy.head, revision=1)),
                       replace(policy, rules=()),
                       # A repeated rule cannot be encoded, so it never matches the head.
                       replace(policy, rules=(self.rule(), self.rule())),
                       PolicySnapshot(policy.head, policy.rules),
                       PolicyError("private-diagnostic-marker")):
            with self.subTest(value=type(broken)):
                self.refusal({**inputs, "policy": broken})
        self.refusal({**inputs, "config": replace(config, seal=replace(self.seal, epoch=1))})
        self.refusal(self.inputs(replace(self.rule(), config=replace(self.seal, epoch=1))))
        self.refusal({**inputs, "config": b"invalid config"})
        self.refusal({**inputs, "context": replace(context, observation="A" * 64)})
        self.refusal({**inputs, "config": replace(config, selected_set="work")},
                     "named_profile_set_unavailable")

    def test_terminal_revocation_and_dormant_set_do_not_admit(self):
        removed = self.rule("claude", "work")
        dormant = replace(removed, set_name="dormant", declaration_digest="a" * 64)
        for rules in ((self.rule(),), (self.rule(), dormant)):
            with self.subTest(dormant=len(rules) > 1):
                inputs = self.inputs(*rules)
                self.add_instance(inputs, DiscoveryInstance("claude", "work", True, "subscription"),
                                  self.observation(removed, inputs["context"]))
                result = project_ordinary_discovery(**inputs)
                self.assertEqual([row.scoped_provider_id for row in result.rows], ["openai--personal"])
                self.assertEqual(result.exclusions[0].reason, DiscoveryExclusionReason.UNAPPROVED)

    def test_binding_requires_current_placement_account_and_lineage(self):
        inputs = self.inputs(self.rule())
        observed, = inputs["observations"]
        owner = observed.registration.credential
        for registration in (
            replace(observed.registration, credential=replace(owner, generation=2)),
            replace(observed.registration, credential=replace(owner, account_id="other-account-marker")),
            replace(observed.registration, credential=replace(owner, lineage_id="other-lineage-marker")),
            replace(observed.registration, auth_mode="api_key"),
        ):
            with self.subTest(registration=registration):
                self.refusal({**inputs, "observations": (replace(observed, registration=registration),)})
        for placement in (replace(self.placement, ui_mode=DiscoveryUiMode.MINI),
                          replace(self.placement, topology="another-worker")):
            with self.subTest(placement=placement):
                other = replace(observed.context, placement=placement)
                self.refusal({**inputs, "observations": (replace(observed, context=other),)})

    def test_coherent_frontend_replay_does_not_qualify(self):
        inputs = self.inputs(self.rule())
        observed, = inputs["observations"]
        full_result = project_ordinary_discovery(**inputs)
        self.assertEqual(len(full_result.rows), 1)
        mini_placement = replace(self.placement, ui_mode=DiscoveryUiMode.MINI)
        copied_context = replace(inputs["context"], placement=mini_placement)
        replay = {**inputs, "context": copied_context, "observations": (replace(observed, context=copied_context),)}
        self.refusal(replay, "no_discovery_rows")

        mini = self.inputs(replace(self.rule(), placement=f"sandbox/mini/{self.topology}"))
        mini_context = replace(mini["context"], placement=mini_placement)
        mini["context"] = mini_context
        mini["observations"] = (replace(mini["observations"][0], context=mini_context),)
        self.assertEqual(project_ordinary_discovery(**mini).rows, full_result.rows)

    def test_rule_placement_requires_canonical_frontend_and_exact_topology(self):
        for rule_placement in ("sandbox-full", "sandbox", "sandbox/full/another-worker"):
            with self.subTest(rule_placement=rule_placement):
                self.refusal(self.inputs(replace(self.rule(), placement=rule_placement)), "no_discovery_rows")
        inputs = self.inputs(self.rule())
        for malformed in ("sandbox-full", replace(self.placement, ui_mode="full"),
                          replace(self.placement, topology="nested/worker"),
                          replace(self.placement, topology="x" * 116)):
            with self.subTest(placement=malformed):
                context = replace(inputs["context"], placement=malformed)
                self.refusal({**inputs, "context": context})
        topology = "x" * 115
        maximal = self.inputs(replace(self.rule(), placement=f"sandbox/full/{topology}"))
        context = replace(maximal["context"], placement=replace(self.placement, topology=topology))
        maximal["context"] = context
        maximal["observations"] = (replace(maximal["observations"][0], context=context),)
        self.assertEqual(len(project_ordinary_discovery(**maximal).rows), 1)

    def test_billing_terms_must_match_even_when_unknown_risk_was_accepted(self):
        rule = replace(self.rule(), consent=self.unknown_consent)
        inputs = self.inputs(rule)
        observed, = inputs["observations"]
        for billing in (replace(rule.billing, credit=None), replace(rule.billing, epoch=3),
                        replace(rule.billing, overage=replace(rule.billing.overage, charges=True)), None):
            with self.subTest(billing=billing):
                self.refusal({**inputs, "observations": (replace(observed, billing=billing),)})
        unknown = replace(rule, billing=replace(rule.billing, credit=None))
        result = project_ordinary_discovery(**self.inputs(unknown))
        self.assertIs(result.rows[0].credit, DiscoveryBilling.UNKNOWN_RISK)
        self.refusal(self.inputs(replace(unknown, consent=self.known_consent)))
        self.refusal(self.inputs(replace(rule, consent=replace(self.known_consent, known_credit=False))))

    def test_google_requires_known_billing_and_no_overage(self):
        rule = self.rule("google")
        for billing in (replace(rule.billing, credit=None), replace(rule.billing, overage=None),
                        replace(rule.billing, overage=replace(rule.billing.overage, charges=True))):
            with self.subTest(billing=billing):
                self.refusal(self.inputs(replace(rule, billing=billing, consent=self.unknown_consent)))

    def test_verified_hold_and_exhaustion_exclude_uncertainty_refuses(self):
        inputs = self.inputs(self.rule(), self.rule("claude"))
        claude = next(obs for obs in inputs["observations"] if obs.kind == "claude")
        others = tuple(obs for obs in inputs["observations"] if obs is not claude)
        for delta, reason in (({"held": True}, DiscoveryExclusionReason.HELD),
                              ({"concurrency_remaining": 0}, DiscoveryExclusionReason.EXHAUSTED),
                              ({"usage_remaining": 199}, DiscoveryExclusionReason.EXHAUSTED),
                              ({"requests_remaining": 1}, DiscoveryExclusionReason.EXHAUSTED)):
            with self.subTest(delta=delta):
                modified = replace(claude, exposure=replace(claude.exposure, **delta))
                result = project_ordinary_discovery(**{**inputs, "observations": (*others, modified)})
                self.assertEqual(result.exclusions[0].reason, reason)
        for modified in (replace(claude, exposure=None), replace(claude, readiness=DiscoveryReadiness.UNCERTAIN),
                         replace(claude, exposure=replace(claude.exposure, held=1)),
                         replace(claude, exposure=replace(claude.exposure, limits=replace(claude.exposure.limits,
                                                                                         window="other")))):
            self.refusal({**inputs, "observations": (*others, modified)})

    def test_shared_scope_observations_must_agree(self):
        first = self.rule()
        second = replace(self.rule("claude"), billing=first.billing, exposure=first.exposure)
        inputs = self.inputs(first, second)
        a, b = inputs["observations"]
        self.assertEqual(len(project_ordinary_discovery(**inputs).rows), 2)
        opposed = replace(b, exposure=replace(b.exposure, held=True))
        self.refusal({**inputs, "observations": (a, opposed)})
        changed = replace(b, billing=replace(b.billing, epoch=b.billing.epoch + 1))
        self.refusal({**inputs, "observations": (a, changed)})

    def test_narrowing_resolves_one_kind_label_without_fallback(self):
        personal, work = self.rule(), self.rule("openai", "work")
        inputs = self.inputs(personal, work)
        inputs["config"] = replace(inputs["config"], provider_defaults=(DiscoveryTarget("openai", "work"),))
        for provider_filter, selection, label in (
            ("openai/personal", None, "personal"),
            ("openai", PersistedSelection(SelectionState.SELECTED, "personal"), "personal"),
            ("openai", PersistedSelection(SelectionState.UNSET), "work"),
        ):
            with self.subTest(provider_filter=provider_filter, selection=selection):
                observed = tuple(obs for obs in inputs["observations"] if obs.label == label)
                result = project_ordinary_discovery(**{**inputs, "observations": observed,
                                                      "provider_filter": provider_filter, "selection": selection})
                self.assertEqual([row.target.label for row in result.rows], [label])
        for selection in (PersistedSelection(SelectionState.DISCONNECTED),
                          PersistedSelection(SelectionState.SELECTED, "missing")):
            self.refusal({**inputs, "provider_filter": "openai", "selection": selection},
                         "discovery_target_unavailable")
        self.refusal({**inputs, "provider_filter": "openai"})
        self.refusal({**inputs, "provider_filter": "openai", "selection": PersistedSelection(SelectionState.UNSET),
                      "config": replace(inputs["config"], provider_defaults=())}, "discovery_target_unavailable")
        observed = tuple(obs for obs in inputs["observations"] if obs.label == "personal")
        held = replace(observed[0], exposure=replace(observed[0].exposure, held=True))
        self.refusal({**inputs, "provider_filter": "openai/personal", "observations": (held,)},
                     "discovery_target_unavailable")

    def test_fixed_exclusions_and_complete_observations(self):
        inputs = self.inputs(self.rule())
        context = inputs["context"]
        for label, enabled, mode, readiness in (
            ("disabled", False, "subscription", DiscoveryReadiness.UNQUALIFIED),
            ("api", True, "api_key", DiscoveryReadiness.UNQUALIFIED),
            ("retired", True, "subscription", DiscoveryReadiness.DISCONNECTED),
            ("unqualified", True, "subscription", DiscoveryReadiness.UNQUALIFIED),
        ):
            self.add_instance(inputs, DiscoveryInstance("claude", label, enabled, mode),
                              DiscoveryObservation(context, "claude", label, readiness))
        result = project_ordinary_discovery(**inputs)
        self.assertEqual({entry.reason for entry in result.exclusions},
                         {DiscoveryExclusionReason.DISABLED, DiscoveryExclusionReason.API_KEY,
                          DiscoveryExclusionReason.UNQUALIFIED, DiscoveryExclusionReason.DISCONNECTED})
        observations = inputs["observations"]
        for incomplete in (observations[:-1], (*observations[:-1], observations[0]), (*observations, observations[0])):
            self.refusal({**inputs, "observations": incomplete})
        config = replace(inputs["config"], instances=inputs["config"].instances[1:])
        self.refusal({**inputs, "config": config, "observations": observations[1:]})
        empty = self.inputs()
        self.refusal(empty, "no_discovery_rows")
        empty_inventory = self.inputs(self.rule())
        observed, = empty_inventory["observations"]
        self.refusal({**empty_inventory, "observations": (replace(observed, inventory=()),)}, "no_discovery_rows")

    def test_suggestions_are_exact_and_have_closed_precedence(self):
        inputs = self.inputs(self.rule(), self.rule("claude"))
        a = DiscoveryTarget("openai", "personal", self.shared)
        b = DiscoveryTarget("claude", "personal", self.shared)
        incomplete = replace(a, model=None)
        missing = replace(a, model="absent")
        for default, saved, status, chosen in (
            (None, None, DiscoverySuggestionStatus.ABSENT, None),
            (a, None, DiscoverySuggestionStatus.SELECTED, a),
            (None, b, DiscoverySuggestionStatus.SELECTED, b),
            (a, a, DiscoverySuggestionStatus.SELECTED, a),
            (a, b, DiscoverySuggestionStatus.CONFLICT, None),
            (b, missing, DiscoverySuggestionStatus.UNAVAILABLE, None),
            (missing, b, DiscoverySuggestionStatus.UNAVAILABLE, None),
            (incomplete, b, DiscoverySuggestionStatus.INCOMPLETE, None),
            (missing, incomplete, DiscoverySuggestionStatus.INCOMPLETE, None),
        ):
            with self.subTest(default=default, saved=saved):
                result = project_ordinary_discovery(**{
                    **inputs, "config": replace(inputs["config"], configured_default=default), "saved_row": saved,
                })
                self.assertEqual((result.suggestion_status, result.suggestion), (status, chosen))
        self.refusal({**inputs, "saved_row": replace(a, model="bad/model")})

    def test_configured_defaults_require_declared_instances_before_narrowing(self):
        inputs = self.inputs(self.rule())
        narrow = {**inputs, "provider_filter": "openai/personal"}
        undeclared = DiscoveryTarget("claude", "vanished")
        for config in (
            replace(inputs["config"], configured_default=replace(undeclared, model=self.shared)),
            replace(inputs["config"], provider_defaults=(undeclared,)),
        ):
            with self.subTest(config=config):
                self.refusal({**narrow, "config": config})
        result = project_ordinary_discovery(**narrow, saved_row=replace(undeclared, model=self.shared))
        self.assertIs(result.suggestion_status, DiscoverySuggestionStatus.UNAVAILABLE)
        self.assertIsNone(result.suggestion)
        self.assertEqual(len(result.rows), 1)

        self.add_instance(inputs, DiscoveryInstance("claude", "disabled", False, "subscription"),
                          DiscoveryObservation(inputs["context"], "claude", "disabled", DiscoveryReadiness.UNQUALIFIED))
        disabled = DiscoveryTarget("claude", "disabled")
        config = replace(inputs["config"], provider_defaults=(disabled,),
                         configured_default=replace(disabled, model=self.shared))
        result = project_ordinary_discovery(**{**inputs, "config": config})
        self.assertIs(result.suggestion_status, DiscoverySuggestionStatus.UNAVAILABLE)
        self.assertIsNone(result.suggestion)
        self.assertEqual(result.exclusions[0].reason, DiscoveryExclusionReason.DISABLED)
        self.refusal({**inputs, "config": config, "observations": inputs["observations"][1:],
                      "provider_filter": "claude", "selection": PersistedSelection(SelectionState.UNSET)},
                     "discovery_target_unavailable")

    def test_bounds_accept_maximum_and_refuse_overflow(self):
        models = tuple(f"model-{index:02}" for index in range(64))
        inputs = self.inputs(*(self.rule(label=f"scope-{index:02}", models=models) for index in range(16)))
        for index in range(48):
            label = f"disabled-{index:02}"
            self.add_instance(inputs, DiscoveryInstance("openai", label, False, "subscription"),
                              DiscoveryObservation(inputs["context"], "openai", label, DiscoveryReadiness.UNQUALIFIED))
        result = project_ordinary_discovery(**inputs)
        self.assertEqual((len(result.rows), len(result.exclusions)), (1024, 48))
        observations = inputs["observations"]
        first = observations[0]
        for observation in (replace(first, inventory=(*models, "extra")),
                            replace(first, inventory=(models[0], models[0])),
                            replace(first, registration=replace(first.registration, qualified_models=frozenset((*models, "extra"))))):
            self.refusal({**inputs, "observations": (observation, *observations[1:])})
        self.refusal({**inputs, "policy": replace(inputs["policy"], rules=(*inputs["policy"].rules, self.rule()))})
        instances = inputs["config"].instances
        self.refusal({**inputs, "config": replace(inputs["config"], instances=(*instances, instances[-1]))})
        self.refusal({**inputs, "config": replace(inputs["config"],
                                                  instances=(*instances[:-1], replace(instances[-1], enabled=True)))})
        with self.assertRaises(PolicyError):
            self.rule(models=(*models, "model-z"))

    def test_maximal_display_identity_has_no_truncation(self):
        label, model = "a" * 32, "M" * 64
        result = project_ordinary_discovery(**self.inputs(
            self.rule("google", label, (model,)), self.rule("claude", label, (model,)),
        ))
        self.assertEqual(result.rows[0].display_label, f"{model} - claude/{label}")
        self.assertEqual(len(result.rows[0].display_label), 106)
        inputs = self.inputs(self.rule())
        observed, = inputs["observations"]
        self.refusal({**inputs, "observations": (replace(observed, inventory=(model + "x",)),)})
        self.refusal({**inputs, "saved_row": DiscoveryTarget("openai", label + "x", model)})

    def test_projection_is_inert(self):
        inputs = self.inputs(self.rule())
        unexpected = AssertionError("unexpected side effect")
        with (
            patch("builtins.open", side_effect=unexpected),
            patch("pathlib.Path.open", side_effect=unexpected),
            patch("socket.socket", side_effect=unexpected),
            patch("subprocess.Popen", side_effect=unexpected),
            patch("oc_providers.catalog.preflight_admission_route", side_effect=unexpected),
        ):
            result = project_ordinary_discovery(**inputs)
            targets = self.observation_targets(inputs)
        self.assertEqual(len(result.rows), 1)
        self.assertEqual(targets, (DiscoveryTarget("openai", "personal"),))

    def test_private_markers_never_reach_outputs_or_errors(self):
        inputs = self.inputs(self.rule())
        rendered = repr(project_ordinary_discovery(**inputs)) + repr(self.observation_targets(inputs))
        private_spec = ProviderInstanceSpec("openai", "personal", True, "subscription",
                                            credential_ref="private-credential-ref")
        adapter_input = InstancePreflight(private_spec, ReadinessState.READY, (self.shared,),
                                          route_policy="private-adapter-policy")
        messages = (
            self.refusal({**inputs, "observations": (adapter_input,)}),
            self.refusal({**inputs, "policy": PolicyError("bad", "private-diagnostic-marker")}),
            self.refusal({**inputs, "provider_filter": "private-credential-ref"}, "invalid_provider_filter"),
            self.target_refusal({**inputs, "policy": PolicyError("bad", "private-diagnostic-marker")}),
            self.target_refusal({**inputs, "provider_filter": "private-credential-ref"}, "invalid_provider_filter"),
        )
        for marker in ("private-instance-marker", "private-account-marker", "private-lineage-marker",
                       "private-credit-terms", "private-overage-terms", "private-credential-ref",
                       "private-adapter-policy", "private-diagnostic-marker"):
            self.assertNotIn(marker, rendered + repr(messages))


if __name__ == "__main__":
    unittest.main()


def _ready(spec, models=("gpt-6.2-sol",), *, hold=None, handle=None, policy="sub"):
    return InstancePreflight(spec, ReadinessState.READY, models, exposure_hold=hold, route_policy=policy, handle=handle)


def _launch(adapters, *, config=None, provider_filter="", terminal=None, **extra):
    return plan_interactive_launch(
        instance_name="default", cwd="construct", provider_filter=provider_filter, cli_ui_mode="default",
        config=config, adapters=adapters, terminal=terminal or _FakeTerminal(), **extra,
    )


def _config(*instances, defaults=None, launch=None):
    return ProviderConfig(instances=instances, provider_defaults=defaults or {}, launch=launch or LaunchDefaults())


class _PreparedAdapter(_FakeAdapter):
    requires_prepared_grant = True


class CatalogRefusalTests(unittest.TestCase):
    """Every refusal in launch planning, and the routes it accepts without providers.toml."""

    def refused(self, code, call, *args, **kwargs):
        with self.assertRaises(LaunchRefusedError) as caught:
            call(*args, **kwargs)
        self.assertEqual(caught.exception.code, code)
        return caught.exception

    def test_provider_filter_refuses_empty_unknown_and_malformed_targets(self):
        parse = provider_catalog.parse_provider_filter
        for raw, code in (("", "invalid_provider_filter"), (None, "invalid_provider_filter"),
                          ("mistral/personal", "unsupported_provider"),
                          ("openai/Not A Label", "invalid_provider_filter")):
            with self.subTest(raw=raw):
                self.refused(code, parse, raw)
        self.assertEqual(parse("claude/work"), ("claude", "work"))

    def test_display_name_and_picker_rows_refuse_unknown_prefix_and_invalid_slug(self):
        item = _ready(_spec("openai", "personal"))
        with patch.dict(provider_catalog.PROVIDER_DISPLAY_PREFIX, clear=True), \
                self.assertRaises(ProviderIntegrityError):
            expected_provider_display_name(item, "personal")
        with self.assertRaises(ProviderIntegrityError) as caught:
            project_picker_rows((_ready(_spec("openai", "personal"), ("bad slug!",)),))
        self.assertEqual(caught.exception.code, "invalid_model_slug")

    def test_bare_narrowing_uses_the_configured_default_or_refuses_without_one(self):
        spec = _spec("openai", "work")
        adapters = {"openai": _FakeAdapter("openai", preflights={"work": _ready(spec)})}
        plan = _launch(adapters, config=_config(spec, defaults={"openai": "work"}), provider_filter="openai")
        self.assertEqual(plan.initial_provider_id, "openai--work")
        for config in (_config(spec), None):
            with self.subTest(config=config):
                self.refused("no_active_selection", _launch, adapters, config=config, provider_filter="openai")

    def test_narrowing_without_an_adapter_or_providers_toml(self):
        self.refused("route_unqualified", _launch, {}, provider_filter="google/personal")
        spec = _spec("openai", "personal")
        adapters = {"openai": _FakeAdapter("openai", active="personal", preflights={"personal": _ready(spec)})}
        plan = _launch(adapters, provider_filter="openai")
        self.assertEqual((plan.admitted[0].spec, plan.initial_model), (spec, "gpt-6.2-sol"))
        saved = _FakeAdapter("openai", selection=PersistedSelection(SelectionState.SELECTED, label="Bad Label"))
        with self.assertRaises(ProviderIntegrityError) as caught:
            _launch({"openai": saved}, provider_filter="openai")
        self.assertEqual(caught.exception.code, "invalid_saved_label")

    def test_default_launch_without_providers_toml_discovers_qualified_adapters_only(self):
        found = _spec("openai", "personal")
        adapters = {
            "openai": _FakeAdapter("openai", discovered=(found,), preflights={"personal": _ready(found)}),
            "google": _FakeAdapter("google", qualified_modes=frozenset(), discovered=(_spec("google", "personal"),)),
        }
        plan = _launch(adapters)
        self.assertEqual([item.spec for item in plan.admitted], [found])
        self.assertEqual(plan.excluded, ())

    def test_more_ready_instances_than_slots_aborts(self):
        specs = tuple(_spec("openai", f"slot-{index}") for index in range(provider_catalog.MAX_PROVIDER_SLOTS + 1))
        adapters = {"openai": _FakeAdapter("openai", preflights={spec.label: _ready(spec) for spec in specs})}
        with self.assertRaises(ProviderIntegrityError) as caught:
            _launch(adapters, config=_config(*specs))
        self.assertEqual(caught.exception.code, "too_many_provider_instances")

    def test_exposure_holds_must_agree_and_a_narrowed_decline_cancels(self):
        personal, work = _spec("openai", "personal"), _spec("openai", "work")
        hold = ExposureHoldSummary("scope-1", 1, 0, "a" * 64)
        adapters = {"openai": _FakeAdapter("openai", preflights={
            "personal": _ready(personal, hold=hold),
            "work": _ready(work, hold=replace(hold, digest="b" * 64)),
        })}
        with self.assertRaises(ProviderIntegrityError) as caught:
            _launch(adapters, config=_config(personal, work))
        self.assertEqual(caught.exception.code, "exposure_hold_changed")
        self.refused("exposure_hold_declined", _launch, adapters, config=_config(personal, work),
                     provider_filter="openai/personal", terminal=_FakeTerminal(confirms=[False]))
        plan = _launch(adapters, config=_config(personal), terminal=_FakeTerminal(confirms=[True, True]))
        self.assertEqual(plan.acknowledged_digests, {"scope-1": "a" * 64})
        # Every candidate declined leaves nothing to launch.
        self.refused("no_admitted_providers", _launch, adapters, config=_config(personal),
                     terminal=_FakeTerminal(confirms=[False]))

    def test_default_models_must_be_offered_by_the_chosen_instance(self):
        spec = _spec("openai", "personal")
        adapters = {"openai": _FakeAdapter("openai", preflights={"personal": _ready(spec, ("gpt-a", "gpt-b"))})}
        launch = LaunchDefaults(default_provider=("openai", "personal"), default_model="gpt-z")
        self.refused("default_model_unavailable", _launch, adapters, config=_config(spec, launch=launch))
        pinned = replace(spec, default_model="gpt-b")
        adapters = {"openai": _FakeAdapter("openai", preflights={"personal": _ready(pinned, ("gpt-a", "gpt-b"))})}
        self.assertEqual(_launch(adapters, config=_config(pinned)).initial_model, "gpt-b")
        missing = replace(spec, default_model="gpt-z")
        adapters = {"openai": _FakeAdapter("openai", preflights={"personal": _ready(missing, ("gpt-a",))})}
        self.refused("default_model_unavailable", _launch, adapters, config=_config(missing))

    def test_one_kind_with_an_active_label_needs_no_prompt(self):
        personal, work = _spec("openai", "personal"), _spec("openai", "work")
        preflights = {"personal": _ready(personal), "work": _ready(work)}
        term = _FakeTerminal()
        plan = _launch({"openai": _FakeAdapter("openai", active="work", preflights=preflights)},
                       config=_config(personal, work), terminal=term)
        self.assertEqual((plan.initial_provider_id, term.choose_prompts), ("openai--work", []))
        term = _FakeTerminal(choices=[0])
        plan = _launch({"openai": _FakeAdapter("openai", preflights=preflights)},
                       config=_config(personal, work), terminal=term)
        self.assertEqual((plan.initial_provider_id, len(term.choose_prompts)), ("openai--personal", 1))

    def test_single_turn_launch_needs_prepared_routes_and_discloses_worker_models(self):
        personal, work = _spec("openai", "personal"), _spec("openai", "work")
        preflights = {"personal": _ready(personal, ("gpt-a", "gpt-b")), "work": _ready(work)}
        self.refused("prepared_slot_authority_mismatch", _launch,
                     {"openai": _FakeAdapter("openai", preflights=preflights)},
                     config=_config(personal), single_turn=True)
        term = _FakeTerminal(choices=[0])
        plan = _launch({"openai": _PreparedAdapter("openai", preflights=preflights)},
                       config=_config(personal, work), terminal=term, single_turn=True)
        self.assertEqual(plan.initial_model, "gpt-a")
        disclosed = [line for line in term.lines if line.startswith("Provider ")]
        self.assertTrue(disclosed[0].endswith("| only gpt-a available in the worker"))
        self.assertTrue(disclosed[1].endswith("| host-only discovery"))

    def test_launch_uses_a_supplied_preflight_and_honours_the_final_cancel(self):
        spec = _spec("openai", "personal")
        seen = []

        def preflight(adapter, checked):
            seen.append(checked)
            return _ready(checked)

        plan = _launch({"openai": _FakeAdapter("openai")}, config=_config(spec), preflight=preflight)
        self.assertEqual((seen, plan.initial_provider_id), ([spec], "openai--personal"))
        self.refused("cancelled", _launch, {"openai": _FakeAdapter("openai", preflights={"personal": _ready(spec)})},
                     config=_config(spec), terminal=_FakeTerminal(confirms=[False]))

    def test_selection_snapshot_covers_the_routes_that_can_affect_the_launch(self):
        openai = _FakeAdapter("openai", active="personal")
        claude = _FakeAdapter("claude")
        adapters = {"openai": openai, "claude": claude}
        snapshot = provider_catalog.snapshot_launch_selections
        self.assertEqual(snapshot("", adapters), {"openai": openai.selection_state(), "claude": claude.selection_state()})
        self.assertEqual(snapshot("openai", adapters), {"openai": openai.selection_state()})
        self.assertEqual(snapshot("openai/work", adapters), {})
        self.assertEqual(snapshot("google", adapters), {})


class CatalogConfigValidationTests(unittest.TestCase):
    """The worker config is checked field by field; each schema refusal has its own case."""

    def setUp(self):
        import copy

        self.copy = copy.deepcopy
        spec = _spec("openai", "personal")
        self.adapters = {"openai": _FakeAdapter("openai", preflights={"personal": _ready(spec)})}
        self.plan = _launch(self.adapters, config=_config(spec))
        self.ports, self.tokens = {"openai--personal": 8401}, {"openai--personal": "tok"}
        self.base = build_multi_provider_opencode_config(
            plan=self.plan, adapters=self.adapters, slot_ports=self.ports, slot_tokens=self.tokens)

    def check(self, payload, *, hardened=False):
        validate_opencode_config(payload, plan=self.plan, slot_ports=self.ports, slot_tokens=self.tokens,
                                 proof_hardened=hardened)

    def test_each_invalid_field_is_refused(self):
        entry = ("providers", "openai--personal")
        model = (*entry, "models", "gpt-6.2-sol")
        cases = (
            ("payload not a dict", (), None),
            ("policy list changed", ("policies",), []),
            ("entry not a dict", entry, []),
            ("model map mismatch", (*entry, "models"), {}),
            ("settings not a dict", (*entry, "settings"), []),
            ("settings without apiKey", (*entry, "settings"), {"baseURL": "http://127.0.0.1:8401/v1"}),
            ("store not a bool", (*entry, "settings", "store"), "no"),
            ("include not a list", (*entry, "settings", "include"), "reasoning"),
            ("include with a bad slug", (*entry, "settings", "include"), ["Bad Slug"]),
            ("model definition not a dict", model, []),
            ("model name not text", (*model, "name"), 7),
            ("model name unsanitized", (*model, "name"), "gpt\x1b[31m"),
            ("input modality unknown", (*model, "capabilities", "input"), ["smell"]),
            ("output modalities empty", (*model, "capabilities", "output"), []),
            ("output modality repeated", (*model, "capabilities", "output"), ["text", "text"]),
        )
        for name, path, value in cases:
            with self.subTest(name), self.assertRaises(ProviderIntegrityError):
                if not path:
                    self.check(value)
                    continue
                payload = self.copy(self.base)
                target = payload
                for key in path[:-1]:
                    target = target[key]
                target[path[-1]] = value
                self.check(payload)

    def test_include_setting_within_its_bounds_is_accepted(self):
        payload = self.copy(self.base)
        payload["providers"]["openai--personal"]["settings"]["include"] = ["reasoning.encrypted_content"]
        self.check(payload)

    def test_hardened_config_refuses_snapshots(self):
        payload = self.copy(self.base)
        payload.pop("mcp")
        payload.update(snapshots=True, permissions=[{"action": "*", "resource": "*", "effect": "deny"}],
                       plugins=["-opencode.tool.*"])
        for model in payload["providers"]["openai--personal"]["models"].values():
            model["capabilities"]["tools"] = False
        with self.assertRaises(ProviderIntegrityError):
            self.check(payload, hardened=True)
        payload["snapshots"] = False
        self.check(payload, hardened=True)

    def test_adapters_without_display_labels_get_the_short_call(self):
        calls = []
        fake = self.adapters["openai"]
        full_entry = fake.provider_config_entry

        def entry(item, *, port, worker_token):
            calls.append((port, worker_token))
            return full_entry(item, port=port, worker_token=worker_token)

        fake.provider_config_entry = entry
        payload = build_multi_provider_opencode_config(
            plan=self.plan, adapters=self.adapters, slot_ports=self.ports, slot_tokens=self.tokens)
        self.assertEqual((calls, payload["providers"]), ([(8401, "tok")], self.base["providers"]))
        fake.provider_config_entry = max  # no introspectable signature
        self.assertFalse(provider_catalog._adapter_accepts_display_label(fake))


class CatalogRevalidationTests(unittest.TestCase):
    """Setup re-checks each approved route and keeps the handle the operator approved."""

    def setUp(self):
        self.spec = _spec("openai", "personal")
        self.approved = _ready(self.spec, handle="handle-1")
        self.plan = provider_catalog.ResolvedLaunchPlan(
            (self.approved,), (), {}, "openai--personal", "gpt-6.2-sol", "full", "default")
        self.checkpoints = 0

    def checkpoint(self):
        self.checkpoints += 1

    def revalidate(self, adapter):
        provider_catalog.revalidate_interactive_launch(
            self.plan, {"openai": adapter}, deadline=5.0, cancelled=lambda: False, checkpoint=self.checkpoint)

    def test_an_unchanged_route_passes_with_a_checkpoint_around_each_route(self):
        self.revalidate(_FakeAdapter("openai", preflights={"personal": self.approved}))
        self.assertEqual(self.checkpoints, 2)

    def test_admission_refresh_and_handle_comparison_hooks_are_used_when_present(self):
        calls = []

        class Refreshing(_FakeAdapter):
            def preflight_for_admission(self, spec, *, deadline, cancelled):
                calls.append(("refresh", spec, deadline, cancelled()))
                return _ready(spec, handle="handle-2")

            def same_admission_target(self, approved, current):
                calls.append(("compare", approved, current))
                return True

        self.revalidate(Refreshing("openai"))
        self.assertEqual(calls, [("refresh", self.spec, 5.0, False), ("compare", "handle-1", "handle-2")])

    def test_any_drift_refuses_the_launch(self):
        for name, current, qualified in (
            ("handle changed", _ready(self.spec, handle="handle-2"), True),
            ("models changed", _ready(self.spec, ("gpt-a",), handle="handle-1"), True),
            ("not ready", InstancePreflight(self.spec, ReadinessState.DISCONNECTED, handle="handle-1"), True),
            ("no longer qualified", self.approved, False),
        ):
            adapter = _FakeAdapter("openai", preflights={"personal": current},
                                   qualified_modes=frozenset({"subscription"}) if qualified else frozenset())
            with self.subTest(name), self.assertRaises(LaunchRefusedError) as caught:
                self.revalidate(adapter)
            self.assertEqual(caught.exception.code, "launch_approval_drift")
