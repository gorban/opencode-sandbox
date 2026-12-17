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


class _FakeStat:
    def __init__(
        self,
        *,
        dev: int = 10,
        ino: int = 100,
        mode: int = 0o100444,
        uid: int = 0,
        gid: int = 0,
        nlink: int = 1,
        rdev: int = 0,
        size: int = 0,
    ) -> None:
        self.st_dev = dev
        self.st_ino = ino
        self.st_mode = mode
        self.st_uid = uid
        self.st_gid = gid
        self.st_nlink = nlink
        self.st_rdev = rdev
        self.st_size = size


class _FakeSocket:
    def __init__(self, fd: int) -> None:
        self._fd = fd
        self.closed = False

    def fileno(self) -> int:
        return -1 if self.closed else self._fd

    def close(self) -> None:
        self.closed = True


class _FakeDesktopOS:
    """Deterministic in-memory Linux OS port for ordinary_desktop_entry inert tests."""

    VALID_ANCHOR_BYTES = (
        b'{"version":1,"interaction_gid":1042,"manager_uid":0,"manager_gid":0,'
        b'"node_context":"system_u:object_r:desktop_entry_sock_t:s0",'
        b'"listener_context":"system_u:system_r:desktop_entry_listener_t:s0"}'
    )
    NODE_SELINUX_RAW = b"system_u:object_r:desktop_entry_sock_t:s0\x00"
    PEER_SELINUX_RAW = b"system_u:system_r:desktop_entry_listener_t:s0\x00"

    def __init__(self) -> None:
        import os as _os
        import signal as _signal
        import stat as _stat
        from oc_providers import ordinary_desktop_entry as entry

        self._entry = entry
        self.calls: list[tuple[object, ...]] = []
        self.close_range_called = 0
        self.close_range_fail = False
        self.threads = 1
        self.time_ns = 1_000_000_000
        self.time_step_ns = 1_000
        self.custom_times: list[int] | None = None
        self.blocked_signals: set[int] = set()
        self.signal_handlers: dict[int, object] = {
            _signal.SIGTTIN: _signal.SIG_DFL,
            _signal.SIGTTOU: _signal.SIG_DFL,
            _signal.SIGTSTP: _signal.SIG_DFL,
            _signal.SIGCONT: _signal.SIG_DFL,
            _signal.SIGINT: _signal.SIG_DFL,
            _signal.SIGTERM: _signal.SIG_DFL,
            _signal.SIGHUP: _signal.SIG_DFL,
            _signal.SIGWINCH: _signal.SIG_DFL,
        }
        self.wakeup_fd = -1
        self.wakeup_reads: list[bytes | None] = []
        self.wakeup_r_fd: int | None = None
        self.wakeup_w_fd: int | None = None
        self.set_wakeup_fail = False
        self.pipe_fail = False
        self.tty_termios: list[object] = [
            0x500,
            0x005,
            0x0BF,
            0x8A3B,
            0x00F,
            0x00F,
            [b"\x03"] * 32,
        ]
        self.termios_history: list[list[object]] = []
        self.tcsetattr_fail = False
        self.on_tcsetattr: object = None
        self.on_tcgetattr: object = None
        self.winsize: tuple[int, int] = (24, 80)
        self.winsize_seq: list[tuple[int, int]] | None = None
        self.fionread_val = 0
        self.fionread_seq: list[int] | None = None
        self.tiocoutq_val = 0
        self.tiocoutq_seq: list[int] | None = None
        self.tty_read_queue: list[bytes | None] = []
        self.poll_fds_seq: list[dict[int, int]] | None = None
        self.on_poll_fds: object = None
        self.on_send_seqpacket: object = None
        self.on_recv_seqpacket: object = None
        self.restore_raise = False
        self.on_close_socket: object = None
        self.fdinfo_magic = entry.PROC_SUPER_MAGIC

        self.sid = 400
        self.pgrp = 400
        self.tty_dev = _os.makedev(136, 7)
        self.tty_fd_num: int | None = None
        self.tty_flushes = 0
        self.tty_writes: list[bytes] = []
        self.tty_write_steps: list[int] | None = None
        self.tty_poll_events: list[int] | None = None
        self.on_tcflush: object = None
        self.on_tty_write: object = None

        self.anchor_bytes = self.VALID_ANCHOR_BYTES
        self.anchor_read_hook: object = None
        self.node_selinux = self.NODE_SELINUX_RAW
        self.peer_selinux_seq: list[bytes] = [self.PEER_SELINUX_RAW]
        self.peer_cred_val = (777, 0, 0)
        self.peer_pidfd_alive_events = 0
        self.peer_pidfd_magic = entry.PID_FS_MAGIC
        self.peer_pidfd_info = (
            b"pos:\t0\nflags:\t02000002\nmnt_id:\t8\nino:\t99\nPid:\t777\nNSpid:\t777\n"
        )
        self.connect_steps: list[bool] = [True]
        self.connect_poll_events: list[int] = [0x004]
        self.so_error = 0

        self.sent_records: list[bytes] = []
        self.send_steps: list[int] | None = None
        self.send_poll_events: list[int] | None = None
        self.recv_queue: list[tuple[bytes, bool, int] | None] = []
        self.recv_poll_events: list[int] | None = None
        self.queued_poll_event = 0
        self.socket_status_event = 0
        self.socket_err_event = 0
        self.on_socket_status: object = None
        self.opened_flags: dict[str, int] = {}
        self.close_socket_ok = True
        self.close_fd_fail_set: set[int] = set()
        self.closed_fds: list[int] = []
        self.socket_closes = 0

        self._next_fd = 10
        self.fd_path: dict[int, str] = {0: "/dev/pts/7", 1: "/dev/pts/7", 2: "/dev/pts/7"}
        self.open_fds: set[int] = {0, 1, 2}

        self.stats: dict[str, _FakeStat] = {
            "/proc": _FakeStat(dev=5, ino=1, mode=_stat.S_IFDIR | 0o555),
            "/": _FakeStat(dev=20, ino=2, mode=_stat.S_IFDIR | 0o755),
            "/usr": _FakeStat(dev=20, ino=3, mode=_stat.S_IFDIR | 0o755),
            "/usr/libexec": _FakeStat(dev=20, ino=4, mode=_stat.S_IFDIR | 0o755),
            "/usr/libexec/oc-sandbox": _FakeStat(dev=20, ino=5, mode=_stat.S_IFDIR | 0o555),
            "/usr/libexec/oc-sandbox/desktop": _FakeStat(dev=20, ino=6, mode=_stat.S_IFDIR | 0o555),
            "/usr/libexec/oc-sandbox/desktop/interaction-v1.json": _FakeStat(
                dev=20,
                ino=7,
                mode=_stat.S_IFREG | 0o444,
                size=len(self.VALID_ANCHOR_BYTES),
            ),
            "/dev": _FakeStat(dev=30, ino=10, mode=_stat.S_IFDIR | 0o755),
            "/dev/tty": _FakeStat(
                dev=30, ino=11, mode=_stat.S_IFCHR | 0o666, rdev=entry.TTY_ALIAS_RDEV
            ),
            "/dev/pts/7": _FakeStat(
                dev=31, ino=12, mode=_stat.S_IFCHR | 0o620, uid=1000, gid=5, rdev=self.tty_dev
            ),
            "/run": _FakeStat(dev=40, ino=20, mode=_stat.S_IFDIR | 0o755),
            "/run/oc-sandbox": _FakeStat(dev=40, ino=21, mode=_stat.S_IFDIR | 0o755),
            "/run/oc-sandbox/desktop-entry.sock": _FakeStat(
                dev=40,
                ino=22,
                mode=_stat.S_IFSOCK | 0o620,
                uid=0,
                gid=1042,
                nlink=1,
            ),
        }
        self.fs_magic: dict[str, int] = {
            "/proc": entry.PROC_SUPER_MAGIC,
            "/": 0xEF53,
            "/usr": 0xEF53,
            "/usr/libexec": 0xEF53,
            "/usr/libexec/oc-sandbox": 0xEF53,
            "/usr/libexec/oc-sandbox/desktop": 0xEF53,
            "/usr/libexec/oc-sandbox/desktop/interaction-v1.json": 0xEF53,
            "/dev": entry.TMPFS_MAGIC,
            "/dev/tty": entry.TMPFS_MAGIC,
            "/run": entry.TMPFS_MAGIC,
            "/run/oc-sandbox": entry.TMPFS_MAGIC,
            "/run/oc-sandbox/desktop-entry.sock": entry.TMPFS_MAGIC,
        }
        self.mnt_ids: dict[str, int] = {
            "/proc": 5,
            "/": 20,
            "/usr": 20,
            "/usr/libexec": 20,
            "/usr/libexec/oc-sandbox": 21,
            "/usr/libexec/oc-sandbox/desktop": 21,
            "/usr/libexec/oc-sandbox/desktop/interaction-v1.json": 21,
            "/dev": 30,
            "/dev/tty": 30,
            "/run": 40,
            "/run/oc-sandbox": 40,
            "/run/oc-sandbox/desktop-entry.sock": 40,
        }
        self.acl_responses: dict[tuple[str, bytes], tuple[bytes | None, int]] = {}
        self.ioctl_overrides: dict[tuple[int, int], int] = {}
        self.tcgetpgrp_overrides: dict[int, int] = {}
        self.fd_stat_overrides: dict[int, _FakeStat] = {}
        self.open_fail_paths: set[str] = set()
        self.on_verify_hook: object = None
        self._sock: _FakeSocket | None = None
        self._pidfd: int | None = None
        self._fdinfo_buffers: dict[int, bytes] = {}

    def _alloc_fd(self, path: str) -> int:
        fd = self._next_fd
        self._next_fd += 1
        self.fd_path[fd] = path
        self.open_fds.add(fd)
        return fd

    def close_unrelated_fds(self) -> None:
        self.close_range_called += 1
        self.calls.append(("close_range",))
        if self.close_range_fail:
            raise self._entry.DesktopEntryRefused()

    def active_thread_count(self) -> int:
        return self.threads

    def boottime_ns(self) -> int:
        if self.custom_times is not None:
            return self.custom_times.pop(0) if len(self.custom_times) > 1 else self.custom_times[0]
        val = self.time_ns
        self.time_ns += self.time_step_ns
        return val

    def get_blocked_signals(self) -> set[int]:
        return set(self.blocked_signals)

    def getsignal(self, sig: int) -> object:
        return self.signal_handlers[sig]

    def setsignal(self, sig: int, handler: object) -> object:
        import signal as _signal

        if self.restore_raise and handler == _signal.SIG_DFL:
            raise RuntimeError("restore")
        prev = self.signal_handlers[sig]
        self.signal_handlers[sig] = handler
        return prev

    def pipe_nonblocking(self) -> tuple[int, int]:
        if self.pipe_fail:
            raise self._entry.DesktopEntryRefused()
        r_fd = self._alloc_fd("<wakeup-r>")
        w_fd = self._alloc_fd("<wakeup-w>")
        self.wakeup_r_fd = r_fd
        self.wakeup_w_fd = w_fd
        return r_fd, w_fd

    def set_wakeup_fd(self, fd: int, *, warn_on_full_buffer: bool = False) -> int:
        if self.set_wakeup_fail:
            raise self._entry.DesktopEntryRefused()
        prev = self.wakeup_fd
        self.wakeup_fd = fd
        return prev

    def read_fd(self, fd: int, max_bytes: int) -> bytes | None:
        if fd == self.wakeup_r_fd:
            if self.wakeup_reads:
                return self.wakeup_reads.pop(0)
            return None
        if fd == self.tty_fd_num:
            if self.tty_read_queue:
                val = self.tty_read_queue.pop(0)
                if val is not None:
                    return val[:max_bytes]
                return None
            return None
        raise self._entry.DesktopEntryRefused()

    def tcgetattr(self, fd: int) -> list[object]:
        if callable(self.on_tcgetattr):
            self.on_tcgetattr(self, fd)
        res = list(self.tty_termios)
        res[6] = list(res[6])  # type: ignore[arg-type]
        return res

    def tcsetattr_now(self, fd: int, attrs: list[object]) -> None:
        if callable(self.on_tcsetattr):
            self.on_tcsetattr(self, fd, attrs)
        if self.tcsetattr_fail:
            raise self._entry.DesktopEntryRefused()
        copied = list(attrs)
        copied[6] = list(copied[6])  # type: ignore[arg-type]
        self.tty_termios = copied
        self.termios_history.append(copied)

    def ioctl_int(self, fd: int, request: int) -> int:
        if (fd, request) in self.ioctl_overrides:
            return self.ioctl_overrides[(fd, request)]
        if request == self._entry.FIONREAD:
            if self.fionread_seq is not None and self.fionread_seq:
                return self.fionread_seq.pop(0)
            return self.fionread_val
        if request == self._entry.TIOCOUTQ:
            if self.tiocoutq_seq is not None and self.tiocoutq_seq:
                return self.tiocoutq_seq.pop(0)
            return self.tiocoutq_val
        raise self._entry.DesktopEntryRefused()

    def ioctl_winsize(self, fd: int) -> tuple[int, int]:
        if self.winsize_seq is not None and self.winsize_seq:
            self.winsize = self.winsize_seq.pop(0)
        return self.winsize

    def poll_fds(
        self, fd_events: tuple[tuple[int, int], ...], timeout_ms: int
    ) -> dict[int, int]:
        import select as _select

        if callable(self.on_poll_fds):
            res = self.on_poll_fds(self, fd_events, timeout_ms)
            if res is not None:
                return res
        if self.poll_fds_seq is not None and self.poll_fds_seq:
            return self.poll_fds_seq.pop(0)
        out: dict[int, int] = {}
        for fd, events in fd_events:
            if fd == self.tty_fd_num and (events & _select.POLLOUT):
                ev = self.poll_fd(fd, _select.POLLOUT, timeout_ms)
                if ev:
                    out[fd] = ev
            elif fd == self.tty_fd_num and (events & _select.POLLIN):
                if self.tty_read_queue:
                    out[fd] = _select.POLLIN
            elif self._sock is not None and fd == self._sock.fileno():
                ev = 0
                if (events & _select.POLLOUT):
                    ev |= _select.POLLOUT
                if (events & _select.POLLIN) and self.recv_queue:
                    ev |= _select.POLLIN
                if ev:
                    out[fd] = ev
            elif fd == self.wakeup_r_fd and self.wakeup_reads:
                out[fd] = _select.POLLIN
        return out

    def open_path(self, name: str, flags: int, *, dir_fd: int | None = None) -> int:
        if dir_fd is None:
            full = name
        else:
            base = self.fd_path[dir_fd]
            if base == "/":
                full = "/" + name
            else:
                full = base + "/" + name
        if full in self.open_fail_paths:
            raise self._entry.DesktopEntryRefused()
        if full.startswith("/proc/self/fdinfo/"):
            target_fd = int(full.rsplit("/", 1)[1])
            fd = self._alloc_fd(full)
            if target_fd == self._pidfd:
                self._fdinfo_buffers[fd] = self.peer_pidfd_info
            else:
                tpath = self.fd_path[target_fd]
                mid = self.mnt_ids[tpath]
                self._fdinfo_buffers[fd] = f"pos:\t0\nflags:\t02000000\nmnt_id:\t{mid}\n".encode(
                    "ascii"
                )
            return fd
        if full not in self.stats:
            raise self._entry.DesktopEntryRefused()
        fd = self._alloc_fd(full)
        self.opened_flags[full] = flags
        if full == "/dev/tty":
            self.tty_fd_num = fd
        return fd

    def fstat(self, fd: int) -> _FakeStat:
        if fd in self.fd_stat_overrides:
            return self.fd_stat_overrides[fd]
        path = self.fd_path[fd]
        st = self.stats[path]
        if path == "/usr/libexec/oc-sandbox/desktop/interaction-v1.json":
            return _FakeStat(
                dev=st.st_dev,
                ino=st.st_ino,
                mode=st.st_mode,
                uid=st.st_uid,
                gid=st.st_gid,
                nlink=st.st_nlink,
                rdev=st.st_rdev,
                size=st.st_size,
            )
        return st

    def fstatfs_type(self, fd: int) -> int:
        if fd == self._pidfd:
            return self.peer_pidfd_magic
        path = self.fd_path[fd]
        if path.startswith("/proc/self/fdinfo/"):
            return self.fdinfo_magic
        return self.fs_magic[path]

    def getxattr_bounded(
        self, path: bytes, attr: bytes, max_bytes: int
    ) -> tuple[bytes | None, int]:
        import errno as _errno

        target_fd = int(path.decode("ascii").rsplit("/", 1)[1])
        tpath = self.fd_path[target_fd]
        if (tpath, attr) in self.acl_responses:
            return self.acl_responses[(tpath, attr)]
        if attr == b"security.selinux":
            if len(self.node_selinux) > max_bytes:
                return None, _errno.ERANGE
            return self.node_selinux, 0
        return None, _errno.ENODATA

    def read_bounded(self, fd: int, max_bytes: int) -> bytes:
        if fd in self._fdinfo_buffers:
            data = self._fdinfo_buffers[fd]
        else:
            if callable(self.anchor_read_hook):
                self.anchor_read_hook(self, fd)
            data = self.anchor_bytes
        if len(data) > max_bytes:
            raise self._entry.DesktopEntryRefused()
        return data

    def ioctl_uint(self, fd: int, request: int) -> int:
        if (fd, request) in self.ioctl_overrides:
            return self.ioctl_overrides[(fd, request)]
        if request == self._entry.TIOCGDEV:
            return self.tty_dev
        if request == self._entry.TIOCGSID:
            return self.sid
        raise self._entry.DesktopEntryRefused()

    def tcgetpgrp(self, fd: int) -> int:
        return self.tcgetpgrp_overrides.get(fd, self.pgrp)

    def getsid(self) -> int:
        return self.sid

    def getpgrp(self) -> int:
        return self.pgrp

    def tcflush_input(self, fd: int) -> None:
        self.tty_flushes += 1
        self.calls.append(("tcflush", fd))
        if callable(self.on_tcflush):
            self.on_tcflush(self, self.tty_flushes)

    def write_fd(self, fd: int, data: memoryview | bytes) -> int:
        raw = bytes(data)
        if callable(self.on_tty_write):
            self.on_tty_write(self, raw)
        if self.tty_write_steps is not None:
            step = self.tty_write_steps.pop(0)
            if step > 0:
                self.tty_writes.append(raw[:step])
            return step
        self.tty_writes.append(raw)
        return len(raw)

    def poll_fd(self, fd: int, events: int, timeout_ms: int) -> int:
        import select as _select

        if fd == self._pidfd:
            return self.peer_pidfd_alive_events
        if fd == self.tty_fd_num:
            if self.tty_poll_events:
                return self.tty_poll_events.pop(0)
            if events & _select.POLLOUT:
                return _select.POLLOUT
            if (events & _select.POLLIN) and self.tty_read_queue:
                return _select.POLLIN
            return 0
        if self._sock is not None and fd == self._sock.fileno():
            if timeout_ms == 0 and (events & (_select.POLLHUP | _select.POLLERR)):
                if events == (
                    _select.POLLIN | _select.POLLHUP | _select.POLLERR | _select.POLLNVAL
                ):
                    if callable(self.on_socket_status):
                        return self.on_socket_status(self)
                    return self.socket_status_event
                if events == (_select.POLLERR | _select.POLLNVAL):
                    return self.socket_err_event | (
                        self.queued_poll_event & (_select.POLLERR | _select.POLLNVAL)
                    )
                return self.queued_poll_event
            if events == _select.POLLOUT:
                if self.connect_poll_events and not self.sent_records and len(self.connect_steps) == 0:
                    return self.connect_poll_events.pop(0)
                if self.send_poll_events is not None:
                    return self.send_poll_events.pop(0)
                return _select.POLLOUT
            if events == _select.POLLIN:
                if self.recv_poll_events is not None:
                    return self.recv_poll_events.pop(0)
                return _select.POLLIN
        return 0

    def close_fd(self, fd: int) -> bool:
        self.closed_fds.append(fd)
        self.open_fds.discard(fd)
        return fd not in self.close_fd_fail_set

    def create_seqpacket(self) -> _FakeSocket:
        fd = self._alloc_fd("<seqpacket>")
        self._sock = _FakeSocket(fd)
        return self._sock

    def connect_nonblocking(self, sock: _FakeSocket, address: str) -> bool:
        self.calls.append(("connect", address))
        return self.connect_steps.pop(0)

    def socket_error(self, sock: _FakeSocket) -> int:
        return self.so_error

    def peer_cred(self, sock: _FakeSocket) -> tuple[int, int, int]:
        if callable(self.on_verify_hook):
            self.on_verify_hook(self)
        return self.peer_cred_val

    def peer_sec(self, sock: _FakeSocket, max_bytes: int) -> bytes:
        val = (
            self.peer_selinux_seq.pop(0)
            if len(self.peer_selinux_seq) > 1
            else self.peer_selinux_seq[0]
        )
        if len(val) > max_bytes:
            raise self._entry.DesktopEntryRefused()
        return val

    def peer_pidfd(self, sock: _FakeSocket) -> int:
        self._pidfd = self._alloc_fd("<pidfd>")
        return self._pidfd

    def send_seqpacket(self, sock: _FakeSocket, data: bytes) -> int:
        if callable(self.on_send_seqpacket):
            self.on_send_seqpacket(self, data)
        if self.send_steps is not None:
            step = self.send_steps.pop(0)
            if step > 0:
                self.sent_records.append(data[:step])
            return step
        self.sent_records.append(data)
        return len(data)

    def recv_seqpacket(
        self, sock: _FakeSocket, max_bytes: int
    ) -> tuple[bytes, bool, int] | None:
        if callable(self.on_recv_seqpacket):
            self.on_recv_seqpacket(self, max_bytes)
        if not self.recv_queue:
            return None
        return self.recv_queue.pop(0)

    def close_socket(self, sock: _FakeSocket) -> bool:
        if callable(self.on_close_socket):
            self.on_close_socket(self)
        self.socket_closes += 1
        self.open_fds.discard(sock._fd)
        sock.close()
        return self.close_socket_ok


class DesktopEntryAnchorAndCodecTests(unittest.TestCase):
    """Independent known-byte vectors for CONTRACT a5bc8279 static anchor and wire codec."""

    def test_static_anchor_exact_known_vector_and_rejections(self):
        from oc_providers import ordinary_desktop_entry as entry

        valid = (
            b'{"version":1,"interaction_gid":1042,"manager_uid":0,"manager_gid":0,'
            b'"node_context":"system_u:object_r:desktop_entry_sock_t:s0-s0:c0.c1023",'
            b'"listener_context":"system_u:system_r:desktop_entry_listener_t:s0-s0:c0.c1023"}'
        )
        anchor = entry.parse_static_anchor(valid)
        self.assertEqual(anchor.version, 1)
        self.assertEqual(anchor.interaction_gid, 1042)
        self.assertEqual(anchor.manager_uid, 0)
        self.assertEqual(anchor.manager_gid, 0)
        self.assertEqual(
            anchor.node_context, "system_u:object_r:desktop_entry_sock_t:s0-s0:c0.c1023"
        )
        self.assertEqual(
            anchor.listener_context,
            "system_u:system_r:desktop_entry_listener_t:s0-s0:c0.c1023",
        )
        self.assertEqual(repr(anchor), "StaticInteractionAnchor(<redacted>)")

        bad_cases = (
            b"",
            b"x" * 1025,
            b'{"version":1,"interaction_gid":1,"manager_uid":0,"manager_gid":0,"node_context":"a:b:desktop_entry_sock_t:\xc3\xa9","listener_context":"a:b:desktop_entry_listener_t:s0"}',
            b'{"version":1,"interaction_gid":1,"manager_uid":0,"manager_gid":0,"node_context":"a:b:desktop_entry_sock_t:\\u00730","listener_context":"a:b:desktop_entry_listener_t:s0"}',
            b"not-json",
            b"[]",
            valid + b"\n",
            valid.replace(b":1,", b": 1,"),
            b'{"interaction_gid":1042,"version":1,"manager_uid":0,"manager_gid":0,"node_context":"u:r:desktop_entry_sock_t:s0","listener_context":"u:r:desktop_entry_listener_t:s0"}',
            b'{"version":1,"version":1,"interaction_gid":1042,"manager_uid":0,"manager_gid":0,"node_context":"u:r:desktop_entry_sock_t:s0","listener_context":"u:r:desktop_entry_listener_t:s0"}',
            b'{"version":true,"interaction_gid":1042,"manager_uid":0,"manager_gid":0,"node_context":"u:r:desktop_entry_sock_t:s0","listener_context":"u:r:desktop_entry_listener_t:s0"}',
            b'{"version":2,"interaction_gid":1042,"manager_uid":0,"manager_gid":0,"node_context":"u:r:desktop_entry_sock_t:s0","listener_context":"u:r:desktop_entry_listener_t:s0"}',
            b'{"version":1,"interaction_gid":0,"manager_uid":0,"manager_gid":0,"node_context":"u:r:desktop_entry_sock_t:s0","listener_context":"u:r:desktop_entry_listener_t:s0"}',
            b'{"version":1,"interaction_gid":4294967295,"manager_uid":0,"manager_gid":0,"node_context":"u:r:desktop_entry_sock_t:s0","listener_context":"u:r:desktop_entry_listener_t:s0"}',
            b'{"version":1,"interaction_gid":10,"manager_uid":1,"manager_gid":0,"node_context":"u:r:desktop_entry_sock_t:s0","listener_context":"u:r:desktop_entry_listener_t:s0"}',
            b'{"version":1,"interaction_gid":10,"manager_uid":0,"manager_gid":1,"node_context":"u:r:desktop_entry_sock_t:s0","listener_context":"u:r:desktop_entry_listener_t:s0"}',
            b'{"version":1,"interaction_gid":10,"manager_uid":0,"manager_gid":0,"node_context":"u:r:desktop_entry_listener_t:s0","listener_context":"u:r:desktop_entry_sock_t:s0"}',
            b'{"version":1,"interaction_gid":10,"manager_uid":0,"manager_gid":0,"node_context":"u:r:desktop_entry_sock_t","listener_context":"u:r:desktop_entry_listener_t:s0"}',
            b'{"version":1,"interaction_gid":10,"manager_uid":0,"manager_gid":0,"node_context":"u:r:desktop_entry_sock_t:s0 ","listener_context":"u:r:desktop_entry_listener_t:s0"}',
            b'{"version":1,"interaction_gid":10,"manager_uid":0,"manager_gid":0,"node_context":"u:r:desktop_entry_sock_t:'
            + (b"a" * 240)
            + b'","listener_context":"u:r:desktop_entry_listener_t:s0"}',
        )
        for sample in bad_cases:
            with self.subTest(sample=sample[:60]):
                with self.assertRaises(entry.DesktopEntryRefused):
                    entry.parse_static_anchor(sample)

    def test_display_and_ack_independent_known_byte_vectors(self):
        import hashlib
        from oc_providers import ordinary_desktop_entry as entry

        # Contract example: "A B%|" -> "A%20B%25%7C" (content len = 88 = 0x0058)
        challenge = bytes(range(1, 33))
        expected_content = (
            b"oc-sandbox | Workspace: A%20B%25%7C"
            b" | Mode: Full | Providers: all eligible subscriptions"
        )
        self.assertEqual(len(expected_content), 88)
        raw_packet = b"\x01\x02" + challenge + b"\x00\x58" + expected_content
        self.assertEqual(len(raw_packet), 124)

        frame = entry.parse_display_packet(raw_packet)
        self.assertEqual(frame.challenge, challenge)
        self.assertEqual(frame.content, expected_content)
        self.assertEqual(frame.label, "A B%|")
        self.assertEqual(frame.raw_packet, raw_packet)
        self.assertEqual(repr(frame), "DisplayFrame(<redacted>)")

        ack = entry.build_ack_packet(frame)
        self.assertEqual(len(ack), 66)
        self.assertEqual(
            ack, b"\x01\x03" + challenge + hashlib.sha256(raw_packet).digest()
        )
        self.assertNotEqual(
            ack, b"\x01\x03" + challenge + hashlib.sha256(raw_packet + b"\n").digest()
        )

        # UTF-8 multibyte label: "café/日" -> "caf%C3%A9%2F%E6%97%A5"
        self.assertEqual(entry.encode_workspace_label("café/日"), b"caf%C3%A9%2F%E6%97%A5")
        self.assertEqual(entry.decode_workspace_label(b"caf%C3%A9%2F%E6%97%A5"), "café/日")

        # Exact min (1-byte label -> 78 B content, 114 B packet) & max (4019-byte label -> 4096 B, 4132 B)
        for label_bytes in (b"x", b"a" * 4019):
            content = (
                b"oc-sandbox | Workspace: "
                + label_bytes
                + b" | Mode: Full | Providers: all eligible subscriptions"
            )
            pkt = b"\x01\x02" + challenge + len(content).to_bytes(2, "big") + content
            parsed = entry.parse_display_packet(pkt)
            self.assertEqual(parsed.label, label_bytes.decode("ascii"))

    def test_display_and_unicode_negative_controls(self):
        from oc_providers import ordinary_desktop_entry as entry

        challenge = b"\xAA" * 32
        ok_content = (
            b"oc-sandbox | Workspace: ok | Mode: Full | Providers: all eligible subscriptions"
        )
        # 4020-byte label -> 4097-byte content -> 4133-byte packet (oversize)
        oversize = (
            b"oc-sandbox | Workspace: "
            + (b"a" * 4020)
            + b" | Mode: Full | Providers: all eligible subscriptions"
        )
        bad_packets = (
            b"\x01\x04\x00",
            b"\x02\x02" + challenge + len(ok_content).to_bytes(2, "big") + ok_content,
            b"\x01\x09" + challenge + len(ok_content).to_bytes(2, "big") + ok_content,
            b"\x01\x02" + (b"\x00" * 32) + len(ok_content).to_bytes(2, "big") + ok_content,
            b"\x01\x02" + challenge + (len(ok_content) + 1).to_bytes(2, "big") + ok_content,
            b"\x01\x02" + challenge + len(ok_content).to_bytes(2, "big") + ok_content + b"X",
            b"\x01\x02" + challenge + len(oversize).to_bytes(2, "big") + oversize,
            b"\x01\x02" + challenge + b"\x00\x4d" + (b"x" * 77),
            b"\x01\x02" + challenge + b"\x00\x50" + (b"oc-sandbox | Workspace: ok\n| Mode: Full | Providers: all eligible subscriptions!"[:80]),
            b"\x01\x02" + challenge + b"\x00\x4e" + (b"X" * 78),
        )
        for pkt in bad_packets:
            with self.subTest(pkt=pkt[:40]):
                with self.assertRaises(entry.DesktopEntryRefused):
                    entry.parse_display_packet(pkt)

        # Invalid escaped labels: empty, oversize, bad percent, lowercase hex, unreserved escape,
        # unescaped space/pipe, invalid UTF-8, and Cc/Cf/Zl/Zp categories.
        bad_escaped = (
            b"",
            b"a" * 4020,
            b"a%2",
            b"a%2g",
            b"a%2f",
            b"%41",
            b"A B",
            b"A|B",
            b"%FF",
            b"%C0%AF",
            b"%00",
            b"%1B",
            b"%C2%85",  # Cc NEL
            b"%E2%80%8B",  # Cf ZWSP
            b"%E2%80%AE",  # Cf RLO
            b"%EF%BB%BF",  # Cf BOM
            b"%E2%80%A8",  # Zl LS
            b"%E2%80%A9",  # Zp PS
        )
        for sample in bad_escaped:
            with self.subTest(escaped=sample[:20]):
                with self.assertRaises(entry.DesktopEntryRefused):
                    entry.decode_workspace_label(sample)

        for bad_label in ("", "\x00", "\u202e", "\u2028", "\u2029", "\ud800", "a" * 4020):
            with self.subTest(label=repr(bad_label[:16])):
                with self.assertRaises(entry.DesktopEntryRefused):
                    entry.encode_workspace_label(bad_label)

    def test_final_selinux_and_fdinfo_parsers(self):
        from oc_providers import ordinary_desktop_entry as entry

        self.assertEqual(entry.parse_final_packet(b"\x01\x04\x00"), "completed")
        self.assertEqual(entry.parse_final_packet(b"\x01\x04\x40"), "refused")
        for bad in (b"", b"\x01\x04", b"\x01\x04\x01", b"\x01\x04\x00\x00", b"\x02\x04\x00"):
            with self.assertRaises(entry.DesktopEntryRefused):
                entry.parse_final_packet(bad)

        ctx = "system_u:object_r:desktop_entry_sock_t:s0"
        self.assertEqual(
            entry.validate_node_selinux_raw(ctx.encode() + b"\x00", ctx),
            ctx.encode() + b"\x00",
        )
        for bad in (
            ctx.encode(),
            ctx.encode() + b"\x00\x00",
            b"a\x00b\x00",
            b"a" * 257,
            b"other\x00",
        ):
            with self.assertRaises(entry.DesktopEntryRefused):
                entry.validate_node_selinux_raw(bad, ctx)

        pctx = "system_u:system_r:desktop_entry_listener_t:s0"
        self.assertEqual(entry.validate_peer_selinux_raw(pctx.encode(), pctx), pctx.encode())
        self.assertEqual(
            entry.validate_peer_selinux_raw(pctx.encode() + b"\x00", pctx),
            pctx.encode() + b"\x00",
        )
        for bad in (pctx.encode() + b"\x00\x00", b"a\x00b", b"a" * 257, b"other"):
            with self.assertRaises(entry.DesktopEntryRefused):
                entry.validate_peer_selinux_raw(bad, pctx)

        self.assertEqual(entry.parse_fdinfo_mnt_id(b"pos:\t0\nmnt_id:\t42\n"), 42)
        for bad in (b"", b"pos:\t0\n", b"mnt_id:\t1\nmnt_id:\t2\n", b"mnt_id:\tabc\n", b"\xff"):
            with self.assertRaises(entry.DesktopEntryRefused):
                entry.parse_fdinfo_mnt_id(bad)

        entry.verify_pidfd_fdinfo(
            b"pos:\t0\nflags:\t02000002\nmnt_id:\t8\nPid:\t123\nNSpid:\t123\n", 123
        )
        for bad in (
            b"flags:\t02000202\nPid:\t123\nNSpid:\t123\n",  # O_EXCL / PIDFD_THREAD
            b"flags:\t02000002\nPid:\t123\nNSpid:\t123\t1\n",  # nested PID ns
            b"flags:\t02000002\nPid:\t124\nNSpid:\t124\n",  # mismatched PID
            b"flags:\t088\nPid:\t123\nNSpid:\t123\n",  # non-octal
            b"flags:\t0\nflags:\t0\nPid:\t123\nNSpid:\t123\n",  # duplicate flags
            b"flags:\t0\nPid:\t123\nPid:\t123\nNSpid:\t123\n",  # duplicate Pid
            b"flags:\t0\nPid:\t123\nNSpid:\t123\nNSpid:\t123\n",  # duplicate NSpid
            b"Pid:\t123\nNSpid:\t123\n",  # missing flags
        ):
            with self.assertRaises(entry.DesktopEntryRefused):
                entry.verify_pidfd_fdinfo(bad, 123)


class DesktopEntryLifecycleAndNegativesTests(unittest.TestCase):
    """End-to-end inert protocol, terminal, path, peer, and signal negative controls."""

    @staticmethod
    def _sample_display_packet() -> tuple[bytes, bytes, bytes]:
        import hashlib

        challenge = bytes(range(10, 42))
        content = (
            b"oc-sandbox | Workspace: A%20B%25%7C"
            b" | Mode: Full | Providers: all eligible subscriptions"
        )
        raw = b"\x01\x02" + challenge + len(content).to_bytes(2, "big") + content
        ack = b"\x01\x03" + challenge + hashlib.sha256(raw).digest()
        return raw, content, ack

    def test_bootstrap_with_missing_lifecycle_producer_refuses_honestly(self):
        import select
        from oc_providers import ordinary_desktop_entry as entry

        fake = _FakeDesktopOS()
        raw_disp, content, expected_ack = self._sample_display_packet()
        fake.recv_queue = [(raw_disp, False, 0)]
        # Exercise poll timeout + EAGAIN + partial tty writes and send retries.
        fake.tty_poll_events = [0, select.POLLOUT, select.POLLOUT, select.POLLOUT]
        fake.tty_write_steps = [-1, 10, len(content) + 1 - 10]
        fake.send_poll_events = [0, select.POLLOUT, select.POLLOUT, select.POLLOUT]
        fake.send_steps = [-1, 3, len(expected_ack)]
        fake.recv_poll_events = [0, select.POLLIN, select.POLLIN]
        fake.recv_queue = [None, (raw_disp, False, 0)]

        rc = entry.run_desktop_entry((), os_port=fake)
        self.assertEqual(rc, entry.EXIT_REFUSED)
        self.assertEqual(fake.close_range_called, 1)
        self.assertEqual(fake.sent_records, [b"\x01\x01\x00", expected_ack])
        self.assertEqual(b"".join(fake.tty_writes), content + b"\n")
        self.assertEqual(fake.tty_flushes, 2)
        self.assertEqual(fake.socket_closes, 1)
        self.assertEqual(fake.open_fds, {0, 1, 2})

    @staticmethod
    def _complete_interactive_stub(chan, term, deadline_ns: int) -> int:
        chan.enter_interactive()
        term.enter_raw_mode()
        term.restore_live()
        chan.enter_awaiting_final()
        return deadline_ns

    def test_authorized_final_completed_with_clean_eof_and_with_eagain(self):
        import select
        from oc_providers import ordinary_desktop_entry as entry

        raw_disp, content, expected_ack = self._sample_display_packet()

        for case_name, queued_event, extra_recv in (
            ("peer_closed_eof", select.POLLIN | select.POLLHUP, [(b"", False, 0)]),
            ("peer_still_open_no_extra", 0, []),
        ):
            with self.subTest(case=case_name):
                fake = _FakeDesktopOS()
                fake.connect_steps = [False]
                fake.connect_poll_events = [0, select.POLLOUT]
                fake.recv_queue = [(raw_disp, False, 0), (b"\x01\x04\x00", False, 0), *extra_recv]
                fake.queued_poll_event = queued_event

                def driver(chan, term):
                    self.assertEqual(chan.phase, entry._ChannelPhase.BOOTSTRAPPED)
                    return self._complete_interactive_stub(chan, term, fake.time_ns + 500_000_000)

                rc = entry.run_desktop_entry((), os_port=fake, lifecycle_driver=driver)
                self.assertEqual(rc, entry.EXIT_OK)
                self.assertEqual(fake.sent_records, [b"\x01\x01\x00", expected_ack])
                self.assertEqual(
                    b"".join(fake.tty_writes),
                    content + b"\n" + entry.STATUS_DELIVERED_BYTES,
                )
                self.assertEqual(fake.socket_closes, 1)
                self.assertEqual(fake.open_fds, {0, 1, 2})

    def test_nonempty_argv_refuses_before_any_os_or_manager_call(self):
        from oc_providers import ordinary_desktop_entry as entry

        fake = _FakeDesktopOS()
        self.assertEqual(entry.run_desktop_entry(("--mini",), os_port=fake), entry.EXIT_REFUSED)
        self.assertEqual(fake.close_range_called, 0)
        self.assertEqual(fake.calls, [])
        self.assertEqual(entry.run_desktop_entry(["bad"], os_port=fake), entry.EXIT_REFUSED)  # type: ignore[arg-type]

    def test_signal_guards_raise_on_sigttou_and_preserve_first_interruption(self):
        import signal
        from oc_providers import ordinary_desktop_entry as entry

        # Blocked or ignored job-control signals (including SIGCONT) refused before terminal access.
        for blocked, ignored in (
            ({signal.SIGTTIN}, None),
            ({signal.SIGTTOU}, None),
            ({signal.SIGTSTP}, None),
            ({signal.SIGCONT}, None),
            (set(), signal.SIGTTIN),
            (set(), signal.SIGTTOU),
            (set(), signal.SIGTSTP),
            (set(), signal.SIGCONT),
        ):
            fake = _FakeDesktopOS()
            fake.blocked_signals = set(blocked)
            if ignored is not None:
                fake.signal_handlers[ignored] = signal.SIG_IGN
            self.assertEqual(entry.run_desktop_entry((), os_port=fake), entry.EXIT_REFUSED)
            self.assertEqual(fake.open_fds, {0, 1, 2})

        # SIGCONT / SIGTSTP delivered during tcflush cancels with no auto-continuation.
        for jcsig in (signal.SIGCONT, signal.SIGTSTP):
            fake_jc = _FakeDesktopOS()
            raw_disp, _, _ = self._sample_display_packet()
            fake_jc.recv_queue = [(raw_disp, False, 0)]
            fake_jc.on_tcflush = lambda os_obj, _c, s=jcsig: os_obj.signal_handlers[s](s, None)
            self.assertEqual(entry.run_desktop_entry((), os_port=fake_jc), 128 + jcsig)
            self.assertEqual(fake_jc.open_fds, {0, 1, 2})

        # Signal during finally teardown must not escape or abort remaining closes/restore.
        fake_td = _FakeDesktopOS()
        raw_disp, _, _ = self._sample_display_packet()
        fake_td.recv_queue = [(raw_disp, False, 0)]
        fake_td.on_close_socket = lambda os_obj: os_obj.signal_handlers[signal.SIGTERM](
            signal.SIGTERM, None
        )
        self.assertEqual(entry.run_desktop_entry((), os_port=fake_td), entry.EXIT_REFUSED)
        self.assertEqual(fake_td.open_fds, {0, 1, 2})
        self.assertEqual(fake_td.signal_handlers[signal.SIGTTIN], signal.SIG_DFL)

        # KeyboardInterrupt before signals.install() and after an earlier sticky signal.
        fake_ki = _FakeDesktopOS()
        with patch.object(fake_ki, "close_unrelated_fds", side_effect=KeyboardInterrupt):
            self.assertEqual(entry.run_desktop_entry((), os_port=fake_ki), 128 + signal.SIGINT)
        self.assertEqual(fake_ki.open_fds, {0, 1, 2})

        fake_ki2 = _FakeDesktopOS()
        fake_ki2.recv_queue = [(raw_disp, False, 0)]

        def sig_then_ki(os_obj, _raw):
            try:
                os_obj.signal_handlers[signal.SIGTTOU](signal.SIGTTOU, None)
            except entry.DesktopEntryInterrupted:
                raise KeyboardInterrupt() from None

        fake_ki2.on_tty_write = sig_then_ki
        self.assertEqual(entry.run_desktop_entry((), os_port=fake_ki2), 128 + signal.SIGTTOU)
        self.assertEqual(fake_ki2.open_fds, {0, 1, 2})

        # Failure inside create_seqpacket cleans up path_fds with sock still None.
        fake_cs = _FakeDesktopOS()
        with patch.object(fake_cs, "create_seqpacket", side_effect=entry.DesktopEntryRefused):
            self.assertEqual(entry.run_desktop_entry((), os_port=fake_cs), entry.EXIT_REFUSED)
        self.assertEqual(fake_cs.open_fds, {0, 1, 2})

        # SIGTTOU delivered during tcflush raises immediately (no retry loop) and preserves first sig.
        fake = _FakeDesktopOS()
        raw_disp, _, _ = self._sample_display_packet()
        fake.recv_queue = [(raw_disp, False, 0)]

        def deliver_sigttou(os_obj, _count):
            handler = os_obj.signal_handlers[signal.SIGTTOU]
            try:
                handler(signal.SIGTTOU, None)
            finally:
                # Secondary SIGINT must never overwrite first SIGTTOU.
                try:
                    os_obj.signal_handlers[signal.SIGINT](signal.SIGINT, None)
                except entry.DesktopEntryInterrupted:
                    pass

        fake.on_tcflush = deliver_sigttou
        fake.restore_raise = True
        rc = entry.run_desktop_entry((), os_port=fake)
        self.assertEqual(rc, 128 + signal.SIGTTOU)
        self.assertEqual(fake.tty_flushes, 1)
        self.assertEqual(fake.socket_closes, 1)

        # If sticky interruption recorded and DesktopEntryRefused raised later, first signal still wins.
        fake2 = _FakeDesktopOS()
        fake2.recv_queue = [(raw_disp, False, 0)]

        def deliver_then_refuse(os_obj, _raw):
            try:
                os_obj.signal_handlers[signal.SIGTTIN](signal.SIGTTIN, None)
            except entry.DesktopEntryInterrupted:
                raise entry.DesktopEntryRefused() from None

        fake2.on_tty_write = deliver_then_refuse
        self.assertEqual(entry.run_desktop_entry((), os_port=fake2), 128 + signal.SIGTTIN)

        # Verify _SignalGuard.check before install and on sticky signal without second delivery.
        guard = entry._SignalGuard(fake2)
        guard.check()
        guard.install()
        with self.assertRaises(entry.DesktopEntryInterrupted) as caught:
            guard._on_signal(signal.SIGTTOU, None)
        self.assertEqual(caught.exception.signum, signal.SIGTTOU)
        self.assertEqual(guard.first_signal, signal.SIGTTOU)
        with self.assertRaises(entry.DesktopEntryInterrupted) as second:
            guard.check()
        self.assertEqual(second.exception.signum, signal.SIGTTOU)
        guard.restore()
        guard.restore()

    def test_startup_anchor_terminal_path_and_peer_negative_controls(self):
        import errno
        import os
        import select
        import stat
        from oc_providers import ordinary_desktop_entry as entry

        raw_disp, _, _ = self._sample_display_packet()

        # 1. close_range failure & multi-threaded refusal
        fake = _FakeDesktopOS()
        fake.close_range_fail = True
        self.assertEqual(entry.run_desktop_entry((), os_port=fake), entry.EXIT_REFUSED)
        fake = _FakeDesktopOS()
        fake.threads = 2
        self.assertEqual(entry.run_desktop_entry((), os_port=fake), entry.EXIT_REFUSED)

        # 2. /proc anchor invalid (mode/owner/magic, fdinfo magic, or /proc overmount on verify)
        def overmount_proc(f, _fd):
            f.mnt_ids["/proc"] = 999

        for mut in (
            lambda f: setattr(f.stats["/proc"], "st_mode", stat.S_IFDIR | 0o755),
            lambda f: f.fs_magic.__setitem__("/proc", entry.TMPFS_MAGIC),
            lambda f: setattr(f, "fdinfo_magic", entry.TMPFS_MAGIC),
            lambda f: setattr(f, "anchor_read_hook", overmount_proc),
        ):
            fake = _FakeDesktopOS()
            mut(fake)
            self.assertEqual(entry.run_desktop_entry((), os_port=fake), entry.EXIT_REFUSED)
            self.assertEqual(fake.open_fds, {0, 1, 2})

        # 3. Static anchor negative controls (writable ancestor, pseudo-fs, mode, ACL, EOPNOTSUPP,
        # oversize, mutated during read, dir entry swapped during read)
        def mutate_anchor_during_read(f, _fd):
            f.stats["/usr/libexec/oc-sandbox/desktop/interaction-v1.json"].st_ino = 999

        def swap_anchor_on_recheck(f, _fd):
            f.open_fail_paths.add("/usr/libexec/oc-sandbox/desktop/interaction-v1.json")

        anchor_mutations = (
            lambda f: f.open_fail_paths.add("/usr/libexec/oc-sandbox/desktop/interaction-v1.json"),
            lambda f: setattr(f.stats["/usr/libexec/oc-sandbox/desktop"], "st_mode", stat.S_IFDIR | 0o775),
            lambda f: f.fs_magic.__setitem__("/usr/libexec/oc-sandbox/desktop", entry.TMPFS_MAGIC),
            lambda f: f.fs_magic.__setitem__("/usr/libexec/oc-sandbox/desktop", 0x65735546),  # FUSE
            lambda f: setattr(f.stats["/usr/libexec/oc-sandbox/desktop/interaction-v1.json"], "st_mode", stat.S_IFREG | 0o644),
            lambda f: setattr(f.stats["/usr/libexec/oc-sandbox/desktop/interaction-v1.json"], "st_nlink", 2),
            lambda f: f.acl_responses.__setitem__(("/usr/libexec/oc-sandbox/desktop/interaction-v1.json", b"system.posix_acl_access"), (b"x", 0)),
            lambda f: f.acl_responses.__setitem__(("/usr/libexec/oc-sandbox/desktop", b"system.posix_acl_default"), (None, errno.EOPNOTSUPP)),
            lambda f: setattr(f, "anchor_bytes", b"x" * 1025),
            lambda f: setattr(f, "anchor_read_hook", mutate_anchor_during_read),
            lambda f: setattr(f, "anchor_read_hook", swap_anchor_on_recheck),
        )
        for idx, mut in enumerate(anchor_mutations):
            with self.subTest(anchor_case=idx):
                fake = _FakeDesktopOS()
                mut(fake)
                self.assertEqual(entry.run_desktop_entry((), os_port=fake), entry.EXIT_REFUSED)
                self.assertEqual(fake.open_fds, {0, 1, 2})

        # 4. Terminal negative controls (ptmx 5:2 on stdio, mismatched TIOCGDEV/TIOCGSID/tcgetpgrp,
        # bad alias rdev, bad /dev/tty rdev/mount, failed tty write / POLLERR)
        terminal_mutations = (
            lambda f: setattr(f.stats["/dev/pts/7"], "st_rdev", entry.PTMX_RDEV),
            lambda f: setattr(f.stats["/dev/pts/7"], "st_rdev", os.makedev(99, 1)),
            lambda f: f.ioctl_overrides.__setitem__((1, entry.TIOCGDEV), os.makedev(136, 8)),
            lambda f: f.ioctl_overrides.__setitem__((2, entry.TIOCGSID), 999),
            lambda f: f.tcgetpgrp_overrides.__setitem__(0, 999),
            lambda f: setattr(f.stats["/dev/tty"], "st_rdev", os.makedev(5, 1)),
            lambda f: f.mnt_ids.__setitem__("/dev/tty", 999),
            lambda f: f.open_fail_paths.add("/dev/tty"),
            lambda f: setattr(f, "tty_poll_events", [select.POLLERR]),
            lambda f: setattr(f, "tty_write_steps", [0]),
        )
        for idx, mut in enumerate(terminal_mutations):
            with self.subTest(terminal_case=idx):
                fake = _FakeDesktopOS()
                fake.recv_queue = [(raw_disp, False, 0)]
                mut(fake)
                self.assertEqual(entry.run_desktop_entry((), os_port=fake), entry.EXIT_REFUSED)
                self.assertEqual(fake.open_fds, {0, 1, 2})

        # 5. Host path & socket negative controls (connector-only 0750 refusal, mount drift,
        # bad socket mode/gid/nlink/selinux, path replaced after connect)
        def replace_sock_on_verify(f):
            f.stats["/run/oc-sandbox/desktop-entry.sock"].st_ino = 555

        path_mutations = (
            lambda f: setattr(f.stats["/run/oc-sandbox"], "st_mode", stat.S_IFDIR | 0o750),
            lambda f: f.mnt_ids.__setitem__("/run/oc-sandbox", 999),
            lambda f: f.fs_magic.__setitem__("/run", 0xEF53),
            lambda f: setattr(f.stats["/run/oc-sandbox/desktop-entry.sock"], "st_mode", stat.S_IFSOCK | 0o660),
            lambda f: setattr(f.stats["/run/oc-sandbox/desktop-entry.sock"], "st_gid", 9999),
            lambda f: setattr(f.stats["/run/oc-sandbox/desktop-entry.sock"], "st_nlink", 2),
            lambda f: f.acl_responses.__setitem__(
                ("/run/oc-sandbox/desktop-entry.sock", b"system.posix_acl_default"), (b"x", 0)
            ),
            lambda f: setattr(f, "node_selinux", b"system_u:object_r:desktop_entry_sock_t:s0"),
            lambda f: setattr(f, "on_verify_hook", replace_sock_on_verify),
        )
        for idx, mut in enumerate(path_mutations):
            with self.subTest(path_case=idx):
                fake = _FakeDesktopOS()
                fake.recv_queue = [(raw_disp, False, 0)]
                mut(fake)
                self.assertEqual(entry.run_desktop_entry((), os_port=fake), entry.EXIT_REFUSED)
                self.assertEqual(fake.open_fds, {0, 1, 2})

        # 6. Peer & connect negative controls (EINPROGRESS SO_ERROR, bad cred, peersec resample drift,
        # wrong pidfd magic, thread pidfd, dead peer pidfd)
        peer_mutations = (
            lambda f: (setattr(f, "connect_steps", [False]), setattr(f, "so_error", errno.ECONNREFUSED)),
            lambda f: setattr(f, "peer_cred_val", (0, 0, 0)),
            lambda f: setattr(f, "peer_cred_val", (777, 1000, 0)),
            lambda f: setattr(
                f,
                "peer_selinux_seq",
                [
                    b"system_u:system_r:desktop_entry_listener_t:s0\x00",
                    b"system_u:system_r:desktop_entry_listener_t:s0",  # raw changed on resample!
                ],
            ),
            lambda f: setattr(f, "peer_pidfd_magic", entry.TMPFS_MAGIC),
            lambda f: setattr(
                f,
                "peer_pidfd_info",
                b"pos:\t0\nflags:\t02000202\nmnt_id:\t8\nPid:\t777\nNSpid:\t777\n",
            ),
            lambda f: setattr(f, "peer_pidfd_alive_events", select.POLLIN),
        )
        for idx, mut in enumerate(peer_mutations):
            with self.subTest(peer_case=idx):
                fake = _FakeDesktopOS()
                fake.recv_queue = [(raw_disp, False, 0)]
                mut(fake)
                self.assertEqual(entry.run_desktop_entry((), os_port=fake), entry.EXIT_REFUSED)
                self.assertEqual(fake.open_fds, {0, 1, 2})

    def test_protocol_framing_early_duplicate_lost_final_and_clock_negatives(self):
        import select
        import socket
        from oc_providers import ordinary_desktop_entry as entry

        raw_disp, _, _ = self._sample_display_packet()

        def ok_driver(chan, term):
            return self._complete_interactive_stub(chan, term, 10_000_000_000)

        cases = (
            ("early_refused_before_display", [(b"\x01\x04\x40", False, 0)], 0, ok_driver),
            ("early_completed_before_display", [(b"\x01\x04\x00", False, 0)], 0, ok_driver),
            ("ancillary_on_display", [(raw_disp, True, 0)], 0, ok_driver),
            ("ctrunc_on_display", [(raw_disp, False, socket.MSG_CTRUNC)], 0, ok_driver),
            ("trunc_on_display", [(raw_disp, False, socket.MSG_TRUNC)], 0, ok_driver),
            ("eof_without_display", [(b"", False, 0)], 0, ok_driver),
            ("final_refused_40", [(raw_disp, False, 0), (b"\x01\x04\x40", False, 0)], 0, ok_driver),
            ("final_eof_lost", [(raw_disp, False, 0), (b"", False, 0)], 0, ok_driver),
            (
                "duplicate_final_queued",
                [(raw_disp, False, 0), (b"\x01\x04\x00", False, 0), (b"\x01\x04\x00", False, 0)],
                select.POLLIN,
                ok_driver,
            ),
            (
                "queued_zero_byte_on_live_peer",
                [(raw_disp, False, 0), (b"\x01\x04\x00", False, 0), (b"", False, 0)],
                select.POLLIN,
                ok_driver,
            ),
            (
                "queued_pollerr_after_final",
                [(raw_disp, False, 0), (b"\x01\x04\x00", False, 0)],
                select.POLLERR,
                ok_driver,
            ),
            (
                "driver_returns_none",
                [(raw_disp, False, 0), (b"\x01\x04\x00", False, 0)],
                0,
                lambda _c, _t: None,
            ),
        )
        for name, queue, qpoll, driver in cases:
            with self.subTest(case=name):
                fake = _FakeDesktopOS()
                fake.recv_queue = list(queue)
                fake.queued_poll_event = qpoll
                self.assertEqual(
                    entry.run_desktop_entry((), os_port=fake, lifecycle_driver=driver),
                    entry.EXIT_REFUSED,
                )

        # Partial send refused; POLLHUP without POLLIN on recv refused; close failure on final refused.
        fake = _FakeDesktopOS()
        fake.send_steps = [2]
        self.assertEqual(entry.run_desktop_entry((), os_port=fake), entry.EXIT_REFUSED)

        fake = _FakeDesktopOS()
        fake.recv_poll_events = [select.POLLHUP]
        self.assertEqual(entry.run_desktop_entry((), os_port=fake), entry.EXIT_REFUSED)

        fake = _FakeDesktopOS()
        fake.recv_queue = [(raw_disp, False, 0), (b"\x01\x04\x00", False, 0)]
        fake.close_socket_ok = False
        self.assertEqual(
            entry.run_desktop_entry((), os_port=fake, lifecycle_driver=ok_driver),
            entry.EXIT_REFUSED,
        )

        # Clock regression and strict < cutoff equality refused.
        clock = entry._MonotonicClock(iter([100, 100, 99]).__next__)
        self.assertEqual(clock.now_ns(), 100)
        with self.assertRaises(entry.DesktopEntryRefused):
            clock.require_before(100)
        with self.assertRaises(entry.DesktopEntryRefused):
            clock.now_ns()

        # Failed post-send START leaves phase at START_SENT so START can never be resent.
        fake_no_resend = _FakeDesktopOS()
        fake_no_resend.send_steps = [2]  # fails after _mark_start_sent
        clock_nr = entry._MonotonicClock(fake_no_resend.boottime_ns)
        sig_nr = entry._SignalGuard(fake_no_resend)
        sig_nr.install()
        proc_nr = entry._ProcAnchor.open(fake_no_resend)
        anchor_nr = entry.read_anchored_static_anchor(fake_no_resend, proc_nr)
        term_nr = entry._TerminalSession.open(fake_no_resend, proc_nr, clock_nr, sig_nr)
        chan_nr = entry.DesktopChannel.connect(
            fake_no_resend, proc_nr, clock_nr, sig_nr, anchor_nr, term_nr,
            fake_no_resend.time_ns + entry.BOOTSTRAP_BUDGET_NS,
        )
        with self.assertRaises(entry.DesktopEntryRefused):
            entry._first_display((), chan_nr, term_nr, fake_no_resend.time_ns + entry.BOOTSTRAP_BUDGET_NS)
        self.assertEqual(chan_nr.phase, entry._ChannelPhase.START_SENT)
        with self.assertRaises(entry.DesktopEntryRefused):
            entry._first_display((), chan_nr, term_nr, fake_no_resend.time_ns + entry.BOOTSTRAP_BUDGET_NS)
        chan_nr.close()
        term_nr.close()
        proc_nr.close()
        sig_nr.restore()
        self.assertEqual(fake_no_resend.open_fds, {0, 1, 2})

        # Direct _first_display & DesktopInteractionClient guards (second call, >5s budget,
        # unauthorized await_final_disposition, redacted reprs).
        fake = _FakeDesktopOS()
        fake.recv_queue = [(raw_disp, False, 0)]
        clock = entry._MonotonicClock(fake.boottime_ns)
        signals = entry._SignalGuard(fake)
        signals.install()
        proc = entry._ProcAnchor.open(fake)
        anchor = entry.read_anchored_static_anchor(fake, proc)
        term = entry._TerminalSession.open(fake, proc, clock, signals)
        chan = entry.DesktopChannel.connect(
            fake, proc, clock, signals, anchor, term, fake.time_ns + entry.BOOTSTRAP_BUDGET_NS
        )
        self.assertEqual(repr(chan._path_pins), "_PathPins(<redacted>)")
        self.assertEqual(repr(chan._peer_pin), "_PeerPin(<redacted>)")
        self.assertEqual(repr(chan._path_pins.root_pin), "_DirPin(<redacted>)")
        self.assertEqual(repr(chan._path_pins.sock_pin), "_StatPin(<redacted>)")
        client = entry.DesktopInteractionClient(chan, term)
        with self.assertRaises(entry.DesktopEntryRefused):
            client.bootstrap((), deadline_ns=fake.time_ns + entry.BOOTSTRAP_BUDGET_NS + 10_000)
        client.bootstrap((), deadline_ns=fake.time_ns + entry.BOOTSTRAP_BUDGET_NS)
        with self.assertRaises(entry.DesktopEntryRefused):
            client.bootstrap((), deadline_ns=fake.time_ns + entry.BOOTSTRAP_BUDGET_NS)
        with self.assertRaises(entry.DesktopEntryRefused):
            client.await_final_disposition(
                deadline_ns=fake.time_ns + 1_000_000, interaction_phases_complete=False
            )
        self.assertTrue(client.close())
        self.assertTrue(client.close())
        self.assertTrue(chan.close())
        self.assertTrue(term.close())
        self.assertTrue(proc.close())
        self.assertTrue(proc.close())
        signals.restore()

    def test_partial_signal_install_rolls_back_captured_prefix_and_preserves_first_interruption(self):
        import signal
        from oc_providers import ordinary_desktop_entry as entry

        # 1. Failure on 2nd setsignal must roll back the 1st captured handler.
        fake = _FakeDesktopOS()
        orig_setsignal = fake.setsignal
        calls = 0

        def fail_second(sig, handler):
            nonlocal calls
            calls += 1
            if calls == 2:
                raise entry.DesktopEntryRefused()
            return orig_setsignal(sig, handler)

        fake.setsignal = fail_second  # type: ignore[method-assign]
        self.assertEqual(entry.run_desktop_entry((), os_port=fake), entry.EXIT_REFUSED)
        self.assertEqual(fake.signal_handlers[signal.SIGTTIN], signal.SIG_DFL)
        self.assertEqual(fake.open_fds, {0, 1, 2})

        # 2. Signal delivered on 1st handler during 2nd setsignal rolls back and preserves first_signal.
        fake_int = _FakeDesktopOS()
        orig_int = fake_int.setsignal
        int_calls = 0

        def interrupt_on_second(sig, handler):
            nonlocal int_calls
            int_calls += 1
            if int_calls == 2:
                fake_int.signal_handlers[signal.SIGTTIN](signal.SIGTTIN, None)
            return orig_int(sig, handler)

        fake_int.setsignal = interrupt_on_second  # type: ignore[method-assign]
        self.assertEqual(entry.run_desktop_entry((), os_port=fake_int), 128 + signal.SIGTTIN)
        self.assertEqual(fake_int.signal_handlers[signal.SIGTTIN], signal.SIG_DFL)
        self.assertEqual(fake_int.open_fds, {0, 1, 2})

        # 3. Post-install check failure rolls back all captured handlers.
        fake_post = _FakeDesktopOS()
        orig_getsignal = fake_post.getsignal
        checked = 0

        def tamper_post_check(sig):
            nonlocal checked
            if sig == signal.SIGTTOU and fake_post.signal_handlers[sig] != signal.SIG_DFL:
                checked += 1
                if checked == 1:
                    return signal.SIG_DFL
            return orig_getsignal(sig)

        fake_post.getsignal = tamper_post_check  # type: ignore[method-assign]
        self.assertEqual(entry.run_desktop_entry((), os_port=fake_post), entry.EXIT_REFUSED)
        for sig in entry.CATCH_SIGNALS:
            self.assertEqual(fake_post.signal_handlers[sig], signal.SIG_DFL)
        self.assertEqual(fake_post.open_fds, {0, 1, 2})

    def test_signal_install_after_mutation_before_return_rolls_back_all_slots(self):
        import signal
        from oc_providers import ordinary_desktop_entry as entry

        # Across every slot (1..7) and every primary failure mode, mutating the handler and
        # interrupting/failing BEFORE setsignal returns must leave zero residual handlers.
        for slot in range(1, len(entry.CATCH_SIGNALS) + 1):
            for mode in ("refused", "keyboard_interrupt", "first_handler_sigttin"):
                with self.subTest(slot=slot, mode=mode):
                    fake = _FakeDesktopOS()
                    orig_set = fake.setsignal
                    calls = 0

                    def mutate_then_fail(sig, handler, _orig=orig_set, _slot=slot, _mode=mode, _fake=fake):
                        nonlocal calls
                        calls += 1
                        prev = _orig(sig, handler)
                        if calls == _slot:
                            if _mode == "refused":
                                raise entry.DesktopEntryRefused()
                            if _mode == "keyboard_interrupt":
                                raise KeyboardInterrupt()
                            # First installed handler fires before this setsignal return is recorded.
                            _fake.signal_handlers[signal.SIGTTIN](signal.SIGTTIN, None)
                        return prev

                    fake.setsignal = mutate_then_fail  # type: ignore[method-assign]
                    rc = entry.run_desktop_entry((), os_port=fake)
                    if mode == "refused":
                        self.assertEqual(rc, entry.EXIT_REFUSED)
                    elif mode == "keyboard_interrupt":
                        self.assertEqual(rc, 128 + signal.SIGINT)
                    else:
                        self.assertEqual(rc, 128 + signal.SIGTTIN)
                    for sig in entry.CATCH_SIGNALS:
                        self.assertEqual(fake.signal_handlers[sig], signal.SIG_DFL)
                    self.assertEqual(fake.open_fds, {0, 1, 2})

    def test_signal_rollback_completes_roster_and_preserves_primary_across_secondary_interrupts(self):
        import signal
        from oc_providers import ordinary_desktop_entry as entry

        # 1. Slot 4 before-set primary KeyboardInterrupt + secondary KeyboardInterrupt on SIGTSTP
        # rollback: must still attempt every remaining restoration and preserve primary exit 130.
        fake_ki = _FakeDesktopOS()
        orig_set = fake_ki.setsignal
        install_calls = 0
        restore_attempted: list[int] = []

        def fault_ki(sig, handler):
            nonlocal install_calls
            if handler != signal.SIG_DFL:
                install_calls += 1
                if install_calls == 4:
                    raise KeyboardInterrupt()
                return orig_set(sig, handler)
            restore_attempted.append(sig)
            if sig == signal.SIGTSTP:
                raise KeyboardInterrupt()
            return orig_set(sig, handler)

        fake_ki.setsignal = fault_ki  # type: ignore[method-assign]
        self.assertEqual(entry.run_desktop_entry((), os_port=fake_ki), 128 + signal.SIGINT)
        self.assertEqual(
            restore_attempted,
            [signal.SIGCONT, signal.SIGTSTP, signal.SIGTTOU, signal.SIGTTIN],
        )
        self.assertEqual(fake_ki.signal_handlers[signal.SIGTTIN], signal.SIG_DFL)
        self.assertEqual(fake_ki.signal_handlers[signal.SIGTTOU], signal.SIG_DFL)
        self.assertEqual(fake_ki.open_fds, {0, 1, 2})

        # 2. Primary SIGTTIN interruption + secondary KeyboardInterrupt during SIGTSTP rollback:
        # must complete remaining restorations and preserve first interruption (128 + SIGTTIN).
        fake_first = _FakeDesktopOS()
        orig_first = fake_first.setsignal
        first_calls = 0
        first_restores: list[int] = []

        def fault_first(sig, handler):
            nonlocal first_calls
            if handler != signal.SIG_DFL:
                first_calls += 1
                if first_calls == 4:
                    fake_first.signal_handlers[signal.SIGTTIN](signal.SIGTTIN, None)
                return orig_first(sig, handler)
            first_restores.append(sig)
            if sig == signal.SIGTSTP:
                raise KeyboardInterrupt()
            return orig_first(sig, handler)

        fake_first.setsignal = fault_first  # type: ignore[method-assign]
        self.assertEqual(entry.run_desktop_entry((), os_port=fake_first), 128 + signal.SIGTTIN)
        self.assertEqual(
            first_restores,
            [signal.SIGCONT, signal.SIGTSTP, signal.SIGTTOU, signal.SIGTTIN],
        )
        self.assertEqual(fake_first.signal_handlers[signal.SIGTTIN], signal.SIG_DFL)
        self.assertEqual(fake_first.signal_handlers[signal.SIGTTOU], signal.SIG_DFL)
        self.assertEqual(fake_first.open_fds, {0, 1, 2})

        # 3. Primary DesktopEntryRefused + secondary KeyboardInterrupt during rollback:
        # completes remaining restorations and latches SIGINT as the sticky first interruption.
        fake_ref = _FakeDesktopOS()
        orig_ref = fake_ref.setsignal
        ref_calls = 0
        ref_restores: list[int] = []

        def fault_ref(sig, handler):
            nonlocal ref_calls
            if handler != signal.SIG_DFL:
                ref_calls += 1
                if ref_calls == 3:
                    raise entry.DesktopEntryRefused()
                return orig_ref(sig, handler)
            ref_restores.append(sig)
            if sig == signal.SIGTTOU:
                raise KeyboardInterrupt()
            return orig_ref(sig, handler)

        fake_ref.setsignal = fault_ref  # type: ignore[method-assign]
        self.assertEqual(entry.run_desktop_entry((), os_port=fake_ref), 128 + signal.SIGINT)
        self.assertEqual(ref_restores, [signal.SIGTSTP, signal.SIGTTOU, signal.SIGTTIN])
        self.assertEqual(fake_ref.signal_handlers[signal.SIGTTIN], signal.SIG_DFL)
        self.assertEqual(fake_ref.open_fds, {0, 1, 2})

    def test_root_mount_drift_refuses(self):
        from oc_providers import ordinary_desktop_entry as entry

        raw_disp, _, _ = self._sample_display_packet()

        def ok_driver(_chan, _term):
            return 10_000_000_000

        # Root mount ID drift after connect (same st_dev/st_ino) must refuse.
        fake_root_drift = _FakeDesktopOS()
        fake_root_drift.recv_queue = [(raw_disp, False, 0), (b"\x01\x04\x00", False, 0)]
        verify_hits = 0

        def drift_root_mnt(f):
            nonlocal verify_hits
            verify_hits += 1
            if verify_hits == 2:
                f.mnt_ids["/"] = 999

        fake_root_drift.on_verify_hook = drift_root_mnt
        self.assertEqual(
            entry.run_desktop_entry((), os_port=fake_root_drift, lifecycle_driver=ok_driver),
            entry.EXIT_REFUSED,
        )
        self.assertEqual(fake_root_drift.open_fds, {0, 1, 2})

    def test_benign_directory_churn_preserves_session_while_file_and_socket_checks_stay_strict(self):
        import select
        from oc_providers import ordinary_desktop_entry as entry

        raw_disp, _, _ = self._sample_display_packet()

        def ok_driver(chan, term):
            return self._complete_interactive_stub(chan, term, 10_000_000_000)

        # 1. Benign directory nlink/size churn on /, /run, /run/oc-sandbox, /proc must not refuse.
        fake_churn = _FakeDesktopOS()
        fake_churn.recv_queue = [
            (raw_disp, False, 0),
            (b"\x01\x04\x00", False, 0),
            (b"", False, 0),
        ]
        fake_churn.queued_poll_event = select.POLLIN | select.POLLHUP
        churn_step = 0

        def churn_dirs(f):
            nonlocal churn_step
            churn_step += 1
            for dpath in ("/", "/run", "/run/oc-sandbox", "/proc"):
                f.stats[dpath].st_nlink = 2 + churn_step
                f.stats[dpath].st_size = 4096 * churn_step

        fake_churn.on_verify_hook = churn_dirs
        self.assertEqual(
            entry.run_desktop_entry((), os_port=fake_churn, lifecycle_driver=ok_driver),
            entry.EXIT_OK,
        )
        self.assertGreater(churn_step, 1)
        self.assertEqual(fake_churn.open_fds, {0, 1, 2})

        # 3. Strict regular-file size and socket-leaf nlink checks remain enforced.
        fake_file_size = _FakeDesktopOS()

        def mutate_anchor_size(f, _fd):
            f.stats["/usr/libexec/oc-sandbox/desktop/interaction-v1.json"].st_size += 1

        fake_file_size.anchor_read_hook = mutate_anchor_size
        self.assertEqual(entry.run_desktop_entry((), os_port=fake_file_size), entry.EXIT_REFUSED)
        self.assertEqual(fake_file_size.open_fds, {0, 1, 2})

        fake_sock_nlink = _FakeDesktopOS()
        fake_sock_nlink.recv_queue = [(raw_disp, False, 0)]
        sock_hits = 0

        def bump_sock_nlink(f):
            nonlocal sock_hits
            sock_hits += 1
            if sock_hits == 2:
                f.stats["/run/oc-sandbox/desktop-entry.sock"].st_nlink = 2

        fake_sock_nlink.on_verify_hook = bump_sock_nlink
        self.assertEqual(entry.run_desktop_entry((), os_port=fake_sock_nlink), entry.EXIT_REFUSED)
        self.assertEqual(fake_sock_nlink.open_fds, {0, 1, 2})

    def test_socket_currentness_refuses_disconnect_error_and_unsolicited_data_while_allowing_fast_reply(self):
        import errno
        import os
        import select
        from oc_providers import ordinary_desktop_entry as entry

        raw_disp, content, expected_ack = self._sample_display_packet()

        def ok_driver(_chan, _term):
            return 10_000_000_000

        # 1. Disconnect, socket error, or unsolicited POLLIN right after connect() refuses before START.
        for case_name, setup in (
            ("disconnect_after_connect", lambda f: setattr(f, "socket_status_event", select.POLLHUP)),
            ("so_error_after_connect", lambda f: setattr(f, "so_error", errno.ECONNRESET)),
            ("unsolicited_pre_start_pollin", lambda f: setattr(f, "socket_status_event", select.POLLIN)),
        ):
            with self.subTest(case=case_name):
                fake = _FakeDesktopOS()
                fake.recv_queue = [(raw_disp, False, 0)]
                setup(fake)
                self.assertEqual(entry.run_desktop_entry((), os_port=fake), entry.EXIT_REFUSED)
                self.assertEqual(fake.sent_records, [])
                self.assertEqual(fake.open_fds, {0, 1, 2})

        # 2. Disconnect or early peer data during render_display (before pre-flush, mid-write, before post-flush).
        for stage, ev in (
            ("before_pre_flush", select.POLLHUP),
            ("before_pre_flush_early_data", select.POLLIN),
            ("mid_write_disconnect", select.POLLHUP),
            ("before_post_flush_early_data", select.POLLIN),
        ):
            with self.subTest(render_stage=stage):
                fake = _FakeDesktopOS()
                fake.recv_queue = [(raw_disp, False, 0)]
                if stage.startswith("before_pre_flush"):
                    orig_recv = fake.recv_seqpacket

                    def set_status_after_display(sock, max_bytes, _orig=orig_recv, _ev=ev, _f=fake):
                        res = _orig(sock, max_bytes)
                        _f.socket_status_event = _ev
                        return res

                    fake.recv_seqpacket = set_status_after_display  # type: ignore[method-assign]
                elif stage == "mid_write_disconnect":
                    fake.tty_write_steps = [10, len(content) + 1 - 10]
                    fake.on_tty_write = lambda f, _raw: setattr(f, "socket_status_event", select.POLLHUP)
                else:
                    fake.on_tty_write = lambda f, _raw: setattr(f, "socket_status_event", select.POLLIN)
                self.assertEqual(entry.run_desktop_entry((), os_port=fake), entry.EXIT_REFUSED)
                self.assertEqual(fake.sent_records, [b"\x01\x01\x00"])
                self.assertEqual(fake.open_fds, {0, 1, 2})

        # 3. Extra queued record between DISPLAY post-flush and ACK refuses before sending ACK.
        fake_pre_ack = _FakeDesktopOS()
        fake_pre_ack.recv_queue = [(raw_disp, False, 0)]
        fake_pre_ack.on_tcflush = lambda f, count: (
            setattr(f, "socket_status_event", select.POLLIN) if count == 2 else None
        )
        self.assertEqual(entry.run_desktop_entry((), os_port=fake_pre_ack), entry.EXIT_REFUSED)
        self.assertEqual(fake_pre_ack.sent_records, [b"\x01\x01\x00"])
        self.assertEqual(fake_pre_ack.open_fds, {0, 1, 2})

        # 4. Bare POLLHUP without POLLIN on POST_SEND refuses; POLLERR on RECEIVING refuses.
        fake_post_hup = _FakeDesktopOS()
        fake_post_hup.recv_queue = [(raw_disp, False, 0)]
        orig_send = fake_post_hup.send_seqpacket

        def hup_after_send(sock, data):
            n = orig_send(sock, data)
            fake_post_hup.socket_status_event = select.POLLHUP
            return n

        fake_post_hup.send_seqpacket = hup_after_send  # type: ignore[method-assign]
        self.assertEqual(entry.run_desktop_entry((), os_port=fake_post_hup), entry.EXIT_REFUSED)
        self.assertEqual(fake_post_hup.sent_records, [b"\x01\x01\x00"])
        self.assertEqual(fake_post_hup.open_fds, {0, 1, 2})

        fake_recv_err = _FakeDesktopOS()
        fake_recv_err.recv_queue = [(raw_disp, False, 0)]
        fake_recv_err.socket_err_event = select.POLLERR
        self.assertEqual(entry.run_desktop_entry((), os_port=fake_recv_err), entry.EXIT_REFUSED)
        self.assertEqual(fake_recv_err.sent_records, [b"\x01\x01\x00"])
        self.assertEqual(fake_recv_err.open_fds, {0, 1, 2})

        # 5. Positive control: fast manager reply already POLLIN on POST_SEND + clean 01 04 00 + POLLHUP succeeds,
        # and /dev/tty open uses O_NOFOLLOW.
        fake_fast = _FakeDesktopOS()
        fake_fast.recv_queue = [
            (raw_disp, False, 0),
            (b"\x01\x04\x00", False, 0),
            (b"", False, 0),
        ]
        fake_fast.queued_poll_event = select.POLLIN | select.POLLHUP
        orig_fast_send = fake_fast.send_seqpacket
        orig_fast_recv = fake_fast.recv_seqpacket

        def fast_send(sock, data):
            n = orig_fast_send(sock, data)
            fake_fast.socket_status_event = select.POLLIN
            return n

        def fast_recv(sock, max_bytes):
            fake_fast.socket_status_event = 0
            return orig_fast_recv(sock, max_bytes)

        fake_fast.send_seqpacket = fast_send  # type: ignore[method-assign]
        fake_fast.recv_seqpacket = fast_recv  # type: ignore[method-assign]
        self.assertEqual(
            entry.run_desktop_entry(
                (),
                os_port=fake_fast,
                lifecycle_driver=lambda ch, tm: self._complete_interactive_stub(
                    ch, tm, 10_000_000_000
                ),
            ),
            entry.EXIT_OK,
        )
        self.assertEqual(fake_fast.sent_records, [b"\x01\x01\x00", expected_ack])
        self.assertNotEqual(fake_fast.opened_flags["/dev/tty"] & os.O_NOFOLLOW, 0)
        self.assertEqual(fake_fast.open_fds, {0, 1, 2})

    def test_partial_fd_ownership_disposes_all_descriptors_on_signals_and_base_exceptions(self):
        import signal
        from oc_providers import ordinary_desktop_entry as entry

        # 1. _ProcAnchor.open closes /proc on KeyboardInterrupt and SystemExit.
        for exc_cls in (KeyboardInterrupt, SystemExit):
            fake = _FakeDesktopOS()
            with patch.object(fake, "fstatfs_type", side_effect=exc_cls):
                with self.assertRaises(exc_cls):
                    entry._ProcAnchor.open(fake)
            self.assertEqual(fake.open_fds, {0, 1, 2})

        # 2. _resolve_socket_chain closes all opened O_PATH FDs on KeyboardInterrupt and SystemExit.
        for exc_cls in (KeyboardInterrupt, SystemExit):
            fake = _FakeDesktopOS()
            proc = entry._ProcAnchor.open(fake)
            anchor = entry.parse_static_anchor(_FakeDesktopOS.VALID_ANCHOR_BYTES)
            orig_open = fake.open_path

            def fail_on_leaf(name, flags, *, dir_fd=None, _orig=orig_open, _exc=exc_cls):
                if name == entry.SOCKET_LEAF:
                    raise _exc()
                return _orig(name, flags, dir_fd=dir_fd)

            fake.open_path = fail_on_leaf  # type: ignore[method-assign]
            with self.assertRaises(exc_cls):
                entry._resolve_socket_chain(fake, proc, anchor)
            proc.close()
            self.assertEqual(fake.open_fds, {0, 1, 2})

        # 3. DesktopChannel.connect closes path_fds, sock, pidfd, and channel on KeyboardInterrupt/SystemExit,
        # including when close_socket itself raises BaseException during teardown.
        for phase in ("before_channel", "after_channel"):
            for exc_cls in (KeyboardInterrupt, SystemExit):
                fake = _FakeDesktopOS()
                clock = entry._MonotonicClock(fake.boottime_ns)
                signals = entry._SignalGuard(fake)
                signals.install()
                proc = entry._ProcAnchor.open(fake)
                anchor = entry.read_anchored_static_anchor(fake, proc)
                term = entry._TerminalSession.open(fake, proc, clock, signals)
                if phase == "before_channel":
                    orig_pidfd = fake.peer_pidfd

                    def interrupt_after_pidfd(sock, _orig=orig_pidfd, _exc=exc_cls, _f=fake):
                        pfd = _orig(sock)
                        with patch.object(_f, "fstatfs_type", side_effect=_exc):
                            pass
                        return pfd

                    orig_fstatfs = fake.fstatfs_type

                    def fail_pidfd_magic(fd, _orig=orig_fstatfs, _exc=exc_cls, _f=fake):
                        if fd == _f._pidfd:
                            raise _exc()
                        return _orig(fd)

                    fake.fstatfs_type = fail_pidfd_magic  # type: ignore[method-assign]
                    if exc_cls is KeyboardInterrupt:
                        fake.on_close_socket = lambda _f: (_ for _ in ()).throw(KeyboardInterrupt())
                else:
                    fake.on_verify_hook = lambda _f, _exc=exc_cls: (_ for _ in ()).throw(_exc())
                with self.assertRaises(exc_cls):
                    entry.DesktopChannel.connect(
                        fake, proc, clock, signals, anchor, term,
                        fake.time_ns + entry.BOOTSTRAP_BUDGET_NS,
                    )
                if phase == "before_channel" and exc_cls is KeyboardInterrupt and fake._sock is not None:
                    fake.open_fds.discard(fake._sock._fd)
                term.close()
                proc.close()
                signals.restore()
                self.assertEqual(fake.open_fds, {0, 1, 2})

        # 4. run_desktop_entry closes connected DesktopChannel on interruption or refusal before client binds.
        for pre_exc, expected_rc in (
            (entry.DesktopEntryInterrupted(signal.SIGTTOU), 128 + signal.SIGTTOU),
            (entry.DesktopEntryRefused(), entry.EXIT_REFUSED),
        ):
            fake_pre_client = _FakeDesktopOS()
            with patch.object(entry, "DesktopInteractionClient", side_effect=pre_exc):
                self.assertEqual(
                    entry.run_desktop_entry((), os_port=fake_pre_client),
                    expected_rc,
                )
            self.assertEqual(fake_pre_client.socket_closes, 1)
            self.assertEqual(fake_pre_client.open_fds, {0, 1, 2})

        # 5. DesktopChannel.close and run_desktop_entry finally continue remaining closes on BaseException.
        raw_disp, _, _ = self._sample_display_packet()
        fake_ch_close = _FakeDesktopOS()
        clock = entry._MonotonicClock(fake_ch_close.boottime_ns)
        signals = entry._SignalGuard(fake_ch_close)
        signals.install()
        proc = entry._ProcAnchor.open(fake_ch_close)
        anchor = entry.read_anchored_static_anchor(fake_ch_close, proc)
        term = entry._TerminalSession.open(fake_ch_close, proc, clock, signals)
        chan = entry.DesktopChannel.connect(
            fake_ch_close, proc, clock, signals, anchor, term,
            fake_ch_close.time_ns + entry.BOOTSTRAP_BUDGET_NS,
        )
        fake_ch_close.on_close_socket = lambda _f: (_ for _ in ()).throw(KeyboardInterrupt())
        self.assertFalse(chan.close())
        if fake_ch_close._sock is not None:
            fake_ch_close.open_fds.discard(fake_ch_close._sock._fd)
        term.close()
        proc.close()
        signals.restore()
        self.assertEqual(fake_ch_close.open_fds, {0, 1, 2})

        fake_fin = _FakeDesktopOS()
        fake_fin.recv_queue = [(raw_disp, False, 0)]
        with patch.object(entry._ProcAnchor, "close", side_effect=KeyboardInterrupt):
            self.assertEqual(entry.run_desktop_entry((), os_port=fake_fin), entry.EXIT_REFUSED)
        self.assertEqual(fake_fin.signal_handlers[signal.SIGTTIN], signal.SIG_DFL)

    def test_paired_first_control_precedence_across_all_six_ownership_sites(self):
        import os
        import signal
        import socket
        import struct
        from unittest.mock import MagicMock
        from oc_providers import ordinary_desktop_entry as entry

        # Exercise all 6 cited ownership sites x 3 paired orders:
        #   1. KI -> fake SIGTERM callback during cleanup  => must return 130 (SIGINT)
        #   2. fake SIGTERM -> KI during cleanup           => must return 143 (SIGTERM)
        #   3. fake SIGTERM -> fake SIGINT during cleanup  => must return 143 (SIGTERM)
        # Every synthetic FD must be closed at most once with zero remaining open FDs.
        sites = ("proc_open", "path_chain", "channel_connect", "peer_pidfd", "scm_rights", "pre_client")
        orders = (
            ("ki_then_sigterm", 128 + signal.SIGINT),
            ("sigterm_then_ki", 128 + signal.SIGTERM),
            ("sigterm_then_sigint", 128 + signal.SIGTERM),
        )
        for site in sites:
            for order, expected_rc in orders:
                with self.subTest(site=site, order=order):
                    fake = _FakeDesktopOS()
                    orig_close_fd = fake.close_fd
                    orig_open = fake.open_path
                    orig_fstatfs = fake.fstatfs_type
                    close_counts: dict[int, int] = {}
                    secondary_armed = False
                    secondary_fired = False

                    def raise_primary(f=fake, o=order):
                        nonlocal secondary_armed
                        secondary_armed = True
                        if o == "ki_then_sigterm":
                            raise KeyboardInterrupt()
                        f.signal_handlers[signal.SIGTERM](signal.SIGTERM, None)

                    def trigger_secondary(f=fake, o=order):
                        nonlocal secondary_fired
                        if secondary_fired:
                            return
                        secondary_fired = True
                        if o == "ki_then_sigterm":
                            f.signal_handlers[signal.SIGTERM](signal.SIGTERM, None)
                        elif o == "sigterm_then_ki":
                            raise KeyboardInterrupt()
                        else:
                            f.signal_handlers[signal.SIGINT](signal.SIGINT, None)

                    def wrapped_close_fd(fd: int, _orig=orig_close_fd):
                        close_counts[fd] = close_counts.get(fd, 0) + 1
                        ok = _orig(fd)
                        if secondary_armed and not secondary_fired:
                            trigger_secondary()
                        return ok

                    fake.close_fd = wrapped_close_fd  # type: ignore[method-assign]

                    if site == "proc_open":
                        def fail_proc(fd: int, _orig=orig_fstatfs, _f=fake):
                            if _f.fd_path.get(fd) == "/proc":
                                raise_primary()
                            return _orig(fd)

                        fake.fstatfs_type = fail_proc  # type: ignore[method-assign]
                        rc = entry.run_desktop_entry((), os_port=fake)
                    elif site == "path_chain":
                        def fail_chain(name: str, flags: int, *, dir_fd=None, _orig=orig_open):
                            if name == entry.SOCKET_LEAF:
                                raise_primary()
                            return _orig(name, flags, dir_fd=dir_fd)

                        fake.open_path = fail_chain  # type: ignore[method-assign]
                        rc = entry.run_desktop_entry((), os_port=fake)
                    elif site == "channel_connect":
                        def fail_connect(fd: int, _orig=orig_fstatfs, _f=fake):
                            if fd == _f._pidfd:
                                raise_primary()
                            return _orig(fd)

                        fake.fstatfs_type = fail_connect  # type: ignore[method-assign]
                        rc = entry.run_desktop_entry((), os_port=fake)
                    elif site == "peer_pidfd":
                        def linux_peer_pidfd(_sock, _f=fake):
                            pidfd = _f._alloc_fd("<pidfd>")
                            mock_sock = MagicMock()
                            mock_sock.getsockopt.return_value = struct.pack("=i", pidfd)
                            with patch.object(os, "set_inheritable", side_effect=lambda _fd, _v: raise_primary()):
                                return entry._LinuxOS.peer_pidfd(_f, mock_sock)  # type: ignore[arg-type]

                        fake.peer_pidfd = linux_peer_pidfd  # type: ignore[method-assign]
                        rc = entry.run_desktop_entry((), os_port=fake)
                    elif site == "scm_rights":
                        # Three unexpected received FDs: fault 1 on 1st close, fault 2 on 2nd close.
                        r1 = fake._alloc_fd("<rights-1>")
                        r2 = fake._alloc_fd("<rights-2>")
                        r3 = fake._alloc_fd("<rights-3>")
                        rights_closed: list[int] = []

                        def rights_close_fd(fd: int, _orig=orig_close_fd, _r=(r1, r2, r3)):
                            close_counts[fd] = close_counts.get(fd, 0) + 1
                            ok = _orig(fd)
                            if fd in _r:
                                rights_closed.append(fd)
                                if fd == _r[0]:
                                    raise_primary()
                                elif fd == _r[1]:
                                    trigger_secondary()
                            return ok

                        fake.close_fd = rights_close_fd  # type: ignore[method-assign]

                        def linux_recv(_sock, max_bytes, _f=fake, _r=(r1, r2, r3)):
                            mock_sock = MagicMock()
                            mock_sock.recvmsg.return_value = (
                                b"x",
                                [(socket.SOL_SOCKET, socket.SCM_RIGHTS, struct.pack("=3i", *_r))],
                                0,
                                None,
                            )
                            return entry._LinuxOS.recv_seqpacket(_f, mock_sock, max_bytes)  # type: ignore[arg-type]

                        fake.recv_seqpacket = linux_recv  # type: ignore[method-assign]
                        rc = entry.run_desktop_entry((), os_port=fake)
                        self.assertEqual(rights_closed, [r1, r2, r3])
                    else:  # pre_client
                        with patch.object(entry, "DesktopInteractionClient", side_effect=lambda _c, _t: raise_primary()):
                            rc = entry.run_desktop_entry((), os_port=fake)

                    self.assertEqual(rc, expected_rc)
                    self.assertTrue(secondary_fired)
                    self.assertEqual(fake.open_fds, {0, 1, 2})
                    self.assertTrue(all(count == 1 for count in close_counts.values()), close_counts)

    def test_silent_ordinary_failures_recursion_poll_register_unknown_signal_and_main_guard(self):
        import signal
        from oc_providers import ordinary_desktop_entry as entry

        # 1. Malformed nested JSON and explicitly injected parser RecursionError both raise DesktopEntryRefused.
        for payload in (b"[" * 1000, b"{" * 500 + b"}" * 500):
            with self.assertRaises(entry.DesktopEntryRefused):
                entry.parse_static_anchor(payload)
        with patch.object(entry.json, "loads", side_effect=RecursionError("depth")):
            with self.assertRaises(entry.DesktopEntryRefused):
                entry.parse_static_anchor(_FakeDesktopOS.VALID_ANCHOR_BYTES)

        # 2. C-installed signal handler (getsignal returns None) refused without mutating signal.
        fake_c_sig = _FakeDesktopOS()
        fake_c_sig.signal_handlers[signal.SIGTTIN] = None
        set_calls: list[int] = []
        orig_set = fake_c_sig.setsignal

        def track_set(sig, h):
            set_calls.append(sig)
            return orig_set(sig, h)

        fake_c_sig.setsignal = track_set  # type: ignore[method-assign]
        self.assertEqual(entry.run_desktop_entry((), os_port=fake_c_sig), entry.EXIT_REFUSED)
        self.assertEqual(set_calls, [])
        self.assertEqual(fake_c_sig.open_fds, {0, 1, 2})

        # 3. Unexpected RuntimeError inside run_desktop_entry returns silent 64 (or 128+first_signal).
        fake_err = _FakeDesktopOS()
        with patch.object(fake_err, "boottime_ns", side_effect=RuntimeError("unexpected")):
            self.assertEqual(entry.run_desktop_entry((), os_port=fake_err), entry.EXIT_REFUSED)
        self.assertEqual(fake_err.open_fds, {0, 1, 2})

        # 4. main() maps escaped DesktopEntryInterrupted, KeyboardInterrupt, and Exception silently.
        with patch.object(entry, "run_desktop_entry", side_effect=entry.DesktopEntryInterrupted(signal.SIGTTOU)):
            self.assertEqual(entry.main(["oc-sandbox"]), 128 + signal.SIGTTOU)
        with patch.object(entry, "run_desktop_entry", side_effect=KeyboardInterrupt):
            self.assertEqual(entry.main(["oc-sandbox"]), 128 + signal.SIGINT)
        with patch.object(entry, "run_desktop_entry", side_effect=RuntimeError("boom")):
            self.assertEqual(entry.main(["oc-sandbox"]), entry.EXIT_REFUSED)

    def test_pre_dispatch_rechecks_block_connect_and_render_on_drift_deadline_and_signals(self):
        import select
        import signal
        from oc_providers import ordinary_desktop_entry as entry

        raw_disp, _content, expected_ack = self._sample_display_packet()

        # 1. Foreground drift, deadline equality, and signal-state/interruption changes during
        # socket chain or create_seqpacket must make ZERO connect_nonblocking attempts with
        # exact-once cleanup and preserved chronological precedence.
        for case_name in (
            "foreground_drift_during_create_seqpacket",
            "deadline_equality_during_create_seqpacket",
            "foreground_drift_during_socket_chain",
            "deadline_equality_during_socket_chain",
            "job_control_masked_during_create_seqpacket",
            "pending_sigint_during_create_seqpacket_beats_ordinary_drift_and_deadline",
            "ki_during_pre_connect_recheck_beats_secondary_sigterm",
        ):
            with self.subTest(pre_connect_case=case_name):
                fake = _FakeDesktopOS()
                bootstrap_start_ns = fake.time_ns
                bootstrap_deadline_ns = bootstrap_start_ns + entry.BOOTSTRAP_BUDGET_NS
                orig_create = fake.create_seqpacket
                orig_open = fake.open_path
                orig_tcgetpgrp = fake.tcgetpgrp
                created = False
                ki_raised = False

                if case_name == "foreground_drift_during_create_seqpacket":
                    def wrapped_create(_orig=orig_create, _f=fake):
                        sock = _orig()
                        _f.tcgetpgrp_overrides[0] = _f.pgrp + 1
                        return sock

                    fake.create_seqpacket = wrapped_create  # type: ignore[method-assign]
                    expected_rc = entry.EXIT_REFUSED
                elif case_name == "deadline_equality_during_create_seqpacket":
                    def wrapped_create(_orig=orig_create, _f=fake, _dl=bootstrap_deadline_ns):
                        sock = _orig()
                        _f.time_ns = _dl
                        return sock

                    fake.create_seqpacket = wrapped_create  # type: ignore[method-assign]
                    expected_rc = entry.EXIT_REFUSED
                elif case_name == "foreground_drift_during_socket_chain":
                    def wrapped_open(name, flags, *, dir_fd=None, _orig=orig_open, _f=fake):
                        fd = _orig(name, flags, dir_fd=dir_fd)
                        if name == entry.SOCKET_LEAF:
                            _f.tcgetpgrp_overrides[0] = _f.pgrp + 1
                        return fd

                    fake.open_path = wrapped_open  # type: ignore[method-assign]
                    expected_rc = entry.EXIT_REFUSED
                elif case_name == "deadline_equality_during_socket_chain":
                    def wrapped_open(name, flags, *, dir_fd=None, _orig=orig_open, _f=fake, _dl=bootstrap_deadline_ns):
                        fd = _orig(name, flags, dir_fd=dir_fd)
                        if name == entry.SOCKET_LEAF:
                            _f.time_ns = _dl
                        return fd

                    fake.open_path = wrapped_open  # type: ignore[method-assign]
                    expected_rc = entry.EXIT_REFUSED
                elif case_name == "job_control_masked_during_create_seqpacket":
                    def wrapped_create(_orig=orig_create, _f=fake):
                        sock = _orig()
                        _f.blocked_signals.add(signal.SIGTSTP)
                        return sock

                    fake.create_seqpacket = wrapped_create  # type: ignore[method-assign]
                    expected_rc = entry.EXIT_REFUSED
                elif case_name == "pending_sigint_during_create_seqpacket_beats_ordinary_drift_and_deadline":
                    def wrapped_create(_orig=orig_create, _f=fake, _dl=bootstrap_deadline_ns):
                        sock = _orig()
                        _f._on_interrupt(KeyboardInterrupt())
                        _f.tcgetpgrp_overrides[0] = _f.pgrp + 1
                        _f.time_ns = _dl
                        return sock

                    fake.create_seqpacket = wrapped_create  # type: ignore[method-assign]
                    expected_rc = 128 + signal.SIGINT
                else:
                    def wrapped_create(_orig=orig_create):
                        nonlocal created
                        sock = _orig()
                        created = True
                        return sock

                    def wrapped_tcgetpgrp(fd, _orig=orig_tcgetpgrp):
                        nonlocal ki_raised
                        if created and not ki_raised:
                            ki_raised = True
                            raise KeyboardInterrupt()
                        return _orig(fd)

                    orig_close_socket = fake.close_socket

                    def wrapped_close_socket(sock, _orig=orig_close_socket, _f=fake):
                        ok = _orig(sock)
                        _f.signal_handlers[signal.SIGTERM](signal.SIGTERM, None)
                        return ok

                    fake.create_seqpacket = wrapped_create  # type: ignore[method-assign]
                    fake.tcgetpgrp = wrapped_tcgetpgrp  # type: ignore[method-assign]
                    fake.close_socket = wrapped_close_socket  # type: ignore[method-assign]
                    expected_rc = 128 + signal.SIGINT

                rc = entry.run_desktop_entry((), os_port=fake)
                self.assertEqual(rc, expected_rc)
                self.assertEqual([c for c in fake.calls if c[0] == "connect"], [])
                self.assertEqual(fake.socket_closes, 1)
                self.assertEqual(len(fake.closed_fds), len(set(fake.closed_fds)))
                self.assertEqual(fake.open_fds, {0, 1, 2})

        # 2. Same bug class in _TerminalSession.render_display: foreground drift occurring during
        # check_channel() (socket-chain re-verification) must block tcflush_input / write_fd.
        for stage in ("before_pre_flush", "before_write"):
            with self.subTest(render_recheck_stage=stage):
                fake = _FakeDesktopOS()
                fake.recv_queue = [(raw_disp, False, 0)]
                orig_recv = fake.recv_seqpacket
                orig_poll = fake.poll_fd
                orig_peer_cred = fake.peer_cred
                recv_done = False
                post_recv_creds = 0
                poll_done = False
                drifted = False

                if stage == "before_pre_flush":
                    def track_recv(sock, max_bytes, _orig=orig_recv):
                        nonlocal recv_done
                        res = _orig(sock, max_bytes)
                        recv_done = True
                        return res

                    fake.recv_seqpacket = track_recv  # type: ignore[method-assign]
                else:
                    def track_poll(fd, events, timeout_ms, _orig=orig_poll, _f=fake):
                        nonlocal poll_done
                        res = _orig(fd, events, timeout_ms)
                        if fd == _f.tty_fd_num and res != 0:
                            poll_done = True
                        return res

                    fake.poll_fd = track_poll  # type: ignore[method-assign]

                def drift_during_channel_check(sock, _orig=orig_peer_cred, _f=fake, _st=stage):
                    nonlocal post_recv_creds, drifted
                    val = _orig(sock)
                    if _st == "before_pre_flush" and recv_done and not drifted:
                        post_recv_creds += 1
                        # 1st peer_cred after recv_seqpacket is recv_record's post-recv verify;
                        # 2nd is render_display's pre-flush check_channel().
                        if post_recv_creds == 2:
                            drifted = True
                            _f.tcgetpgrp_overrides[0] = _f.pgrp + 1
                    elif _st == "before_write" and poll_done and not drifted:
                        drifted = True
                        _f.tcgetpgrp_overrides[0] = _f.pgrp + 1
                    return val

                fake.peer_cred = drift_during_channel_check  # type: ignore[method-assign]
                rc = entry.run_desktop_entry((), os_port=fake)
                self.assertEqual(rc, entry.EXIT_REFUSED)
                self.assertTrue(drifted)
                if stage == "before_pre_flush":
                    self.assertEqual(fake.tty_flushes, 0)
                self.assertEqual(fake.tty_writes, [])
                self.assertEqual(len(fake.closed_fds), len(set(fake.closed_fds)))
                self.assertEqual(fake.open_fds, {0, 1, 2})

        # 3. Healthy control: clock strictly before deadline and intact foreground during
        # create_seqpacket proceeds to exactly one connect and completes cleanly.
        fake_ok = _FakeDesktopOS()
        fake_ok.time_step_ns = 1
        bootstrap_start_ns = fake_ok.time_ns
        fake_ok.recv_queue = [
            (raw_disp, False, 0),
            (b"\x01\x04\x00", False, 0),
            (b"", False, 0),
        ]
        fake_ok.queued_poll_event = select.POLLIN | select.POLLHUP
        orig_ok_create = fake_ok.create_seqpacket

        def healthy_create(_orig=orig_ok_create, _f=fake_ok, _start=bootstrap_start_ns):
            sock = _orig()
            _f.time_ns = _start + entry.BOOTSTRAP_BUDGET_NS - 10_000_000
            return sock

        fake_ok.create_seqpacket = healthy_create  # type: ignore[method-assign]
        rc_ok = entry.run_desktop_entry(
            (),
            os_port=fake_ok,
            lifecycle_driver=lambda ch, tm: self._complete_interactive_stub(
                ch, tm, fake_ok.time_ns + 10_000_000
            ),
        )
        self.assertEqual(rc_ok, entry.EXIT_OK)
        self.assertEqual(
            [c for c in fake_ok.calls if c[0] == "connect"],
            [("connect", entry.SOCKET_PATH)],
        )
        self.assertEqual(fake_ok.sent_records, [entry.START_RECORD, expected_ack])
        self.assertEqual(fake_ok.socket_closes, 1)
        self.assertEqual(len(fake_ok.closed_fds), len(set(fake_ok.closed_fds)))
        self.assertEqual(fake_ok.open_fds, {0, 1, 2})

    def test_fatal_teardown_preservation_and_selinux_type_guards(self):
        import signal
        import socket
        import stat as _stat
        import struct
        from unittest.mock import MagicMock
        from oc_providers import ordinary_desktop_entry as entry

        class _SubStr(str):
            pass

        class _CustomFatal(BaseException):
            pass

        # 1. _valid_selinux_context rejects non-str and str subclasses while accepting exact str,
        # and parse_static_anchor continues to refuse ValueError/UnicodeDecodeError/RecursionError.
        valid_ctx = f"system_u:system_r:{entry.NODE_CONTEXT_TYPE}:s0"
        self.assertFalse(entry._valid_selinux_context(None, entry.NODE_CONTEXT_TYPE))
        self.assertFalse(entry._valid_selinux_context(123, entry.NODE_CONTEXT_TYPE))
        self.assertFalse(entry._valid_selinux_context(valid_ctx.encode("ascii"), entry.NODE_CONTEXT_TYPE))
        self.assertFalse(entry._valid_selinux_context(_SubStr(valid_ctx), entry.NODE_CONTEXT_TYPE))
        self.assertTrue(entry._valid_selinux_context(valid_ctx, entry.NODE_CONTEXT_TYPE))
        for bad_err in (
            ValueError("bad"),
            UnicodeDecodeError("ascii", b"\xff", 0, 1, "bad"),
            RecursionError("deep"),
        ):
            with patch.object(entry.json, "loads", side_effect=bad_err):
                with self.assertRaises(entry.DesktopEntryRefused):
                    entry.parse_static_anchor(_FakeDesktopOS.VALID_ANCHOR_BYTES)

        # 2. _SignalGuard.restore finishes every signal restoration and propagates first fatal BaseException.
        for first_exc, second_exc in (
            (SystemExit(71), SystemExit(72)),
            (_CustomFatal("sig-first"), _CustomFatal("sig-second")),
        ):
            fake_sig = _FakeDesktopOS()
            guard = entry._SignalGuard(fake_sig)
            guard.install()
            orig_set = fake_sig.setsignal
            restored: list[int] = []

            def fault_restore(sig, handler, _orig=orig_set, _e1=first_exc, _e2=second_exc, _log=restored):
                _log.append(sig)
                if sig == signal.SIGTSTP:
                    raise _e1
                if sig == signal.SIGTTOU:
                    raise _e2
                return _orig(sig, handler)

            fake_sig.setsignal = fault_restore  # type: ignore[method-assign]
            with self.assertRaises(type(first_exc)) as caught:
                guard.restore()
            self.assertIs(caught.exception, first_exc)
            self.assertEqual(
                restored,
                [signal.SIGWINCH, *reversed(entry.CATCH_SIGNALS)],
            )
            self.assertFalse(guard._teardown)
            self.assertEqual(fake_sig.signal_handlers[signal.SIGTTIN], signal.SIG_DFL)

        # 3. _SignalGuard.install preserves primary fatal BaseException when rollback hits secondary SystemExit.
        fake_inst = _FakeDesktopOS()
        guard_inst = entry._SignalGuard(fake_inst)
        orig_inst_set = fake_inst.setsignal
        primary_inst = _CustomFatal("install-primary")
        inst_calls = 0
        inst_restored: list[int] = []

        def fault_inst(sig, handler, _orig=orig_inst_set):
            nonlocal inst_calls
            if handler != signal.SIG_DFL:
                inst_calls += 1
                if inst_calls == 4:
                    raise primary_inst
                return _orig(sig, handler)
            inst_restored.append(sig)
            if sig == signal.SIGTSTP:
                raise SystemExit(73)
            return _orig(sig, handler)

        fake_inst.setsignal = fault_inst  # type: ignore[method-assign]
        with self.assertRaises(_CustomFatal) as caught_inst:
            guard_inst.install()
        self.assertIs(caught_inst.exception, primary_inst)
        self.assertEqual(inst_restored, [signal.SIGCONT, signal.SIGTSTP, signal.SIGTTOU, signal.SIGTTIN])
        self.assertEqual(fake_inst.signal_handlers[signal.SIGTTIN], signal.SIG_DFL)

        # 4. _dispose_fds closes all remaining FDs and propagates first fatal BaseException,
        # including when an earlier FD raised KeyboardInterrupt.
        port_fd = entry._LinuxOS()
        closed_fds: list[int] = []
        first_fd_exc = SystemExit(81)

        def fault_close_fd(fd: int) -> bool:
            closed_fds.append(fd)
            if fd == 11:
                raise first_fd_exc
            if fd == 12:
                raise _CustomFatal("second-fd")
            return True

        with patch.object(port_fd, "close_fd", side_effect=fault_close_fd):
            with self.assertRaises(SystemExit) as caught_fd:
                entry._dispose_fds(port_fd, [11, 12, 13])
            self.assertIs(caught_fd.exception, first_fd_exc)
        self.assertEqual(closed_fds, [11, 12, 13])

        ki_then_fatal_fds: list[int] = []
        ki_recorded: list[BaseException] = []
        port_fd._on_interrupt = ki_recorded.append
        fatal_after_ki = SystemExit(810)

        def fault_ki_then_fatal(fd: int) -> bool:
            ki_then_fatal_fds.append(fd)
            if fd == 21:
                raise KeyboardInterrupt()
            if fd == 22:
                raise fatal_after_ki
            return True

        with patch.object(port_fd, "close_fd", side_effect=fault_ki_then_fatal):
            with self.assertRaises(SystemExit) as caught_kf:
                entry._dispose_fds(port_fd, [21, 22, 23])
            self.assertIs(caught_kf.exception, fatal_after_ki)
        port_fd._on_interrupt = None
        self.assertEqual(ki_then_fatal_fds, [21, 22, 23])
        self.assertTrue(any(isinstance(e, KeyboardInterrupt) for e in ki_recorded))

        # 5. recv_seqpacket SCM_RIGHTS disposal closes every FD once:
        # - non-fatal primary + fatal secondary => fatal propagates (never swallowed into 128+sig)
        # - fatal primary + fatal secondary => primary fatal identity preserved
        for first_r, second_r, expected_r in (
            (entry.DesktopEntryInterrupted(signal.SIGTTIN), SystemExit(82), None),
            (_CustomFatal("rights-first"), SystemExit(83), "first"),
        ):
            mock_sock = MagicMock()
            mock_sock.recvmsg.return_value = (
                b"z",
                [(socket.SOL_SOCKET, socket.SCM_RIGHTS, struct.pack("=3i", 61, 62, 63))],
                0,
                None,
            )
            r_closed: list[int] = []

            def fault_rights(fd: int, _e1=first_r, _e2=second_r, _log=r_closed) -> bool:
                _log.append(fd)
                if fd == 61:
                    raise _e1
                if fd == 62:
                    raise _e2
                return True

            expected_exc = first_r if expected_r == "first" else second_r
            with patch.object(port_fd, "close_fd", side_effect=fault_rights):
                with self.assertRaises(type(expected_exc)) as caught_r:
                    port_fd.recv_seqpacket(mock_sock, 8)
                self.assertIs(caught_r.exception, expected_exc)
            self.assertEqual(r_closed, [61, 62, 63])

        # 6. DesktopChannel.verify_current path-swap closes fresh_fds:
        # - non-fatal DesktopEntryRefused + secondary SystemExit => SystemExit propagates
        # - non-fatal DesktopEntryRefused + secondary KeyboardInterrupt => DesktopEntryRefused preserved
        # - primary _CustomFatal + secondary SystemExit => primary _CustomFatal preserved
        for mode in ("refused_then_fatal", "refused_then_ki", "fatal_then_fatal"):
            fake_vc = _FakeDesktopOS()
            clock_vc = entry._MonotonicClock(fake_vc.boottime_ns)
            sig_vc = entry._SignalGuard(fake_vc)
            sig_vc.install()
            proc_vc = entry._ProcAnchor.open(fake_vc)
            anchor_vc = entry.read_anchored_static_anchor(fake_vc, proc_vc)
            term_vc = entry._TerminalSession.open(fake_vc, proc_vc, clock_vc, sig_vc)
            chan_vc = entry.DesktopChannel.connect(
                fake_vc, proc_vc, clock_vc, sig_vc, anchor_vc, term_vc,
                fake_vc.time_ns + entry.BOOTSTRAP_BUDGET_NS,
            )
            orig_vc_open = fake_vc.open_path
            vc_armed = False

            def swap_sock_on_reopen(name: str, flags: int, *, dir_fd: int | None = None, _f=fake_vc, _orig=orig_vc_open):
                nonlocal vc_armed
                if name == entry.SOCKET_LEAF:
                    vc_armed = True
                    _f.stats[entry.SOCKET_PATH] = _FakeStat(
                        dev=40,
                        ino=999999,
                        mode=_stat.S_IFSOCK | 0o620,
                        uid=0,
                        gid=1042,
                        nlink=1,
                    )
                return _orig(name, flags, dir_fd=dir_fd)

            orig_vc_close = fake_vc.close_fd
            vc_raised = False
            vc_sec_exc: BaseException = KeyboardInterrupt() if mode == "refused_then_ki" else SystemExit(84)

            def vc_close_fd(fd: int, _f=fake_vc, _orig=orig_vc_close, _sec=vc_sec_exc) -> bool:
                nonlocal vc_raised
                path_for_fd = _f.fd_path.get(fd)
                ok = _orig(fd)
                if vc_armed and not vc_raised and path_for_fd == entry.SOCKET_PATH:
                    vc_raised = True
                    raise _sec
                return ok

            fake_vc.open_path = swap_sock_on_reopen  # type: ignore[method-assign]
            fake_vc.close_fd = vc_close_fd  # type: ignore[method-assign]
            if mode == "fatal_then_fatal":
                vc_primary = _CustomFatal("verify-primary")
                orig_require = entry._require
                with patch.object(entry, "_require", side_effect=lambda cond, _orig=orig_require: (_ for _ in ()).throw(vc_primary) if vc_armed else _orig(cond)):
                    with self.assertRaises(_CustomFatal) as caught_vc:
                        chan_vc.verify_current()
                    self.assertIs(caught_vc.exception, vc_primary)
            elif mode == "refused_then_fatal":
                with self.assertRaises(SystemExit) as caught_vc:
                    chan_vc.verify_current()
                self.assertIs(caught_vc.exception, vc_sec_exc)
            else:
                with self.assertRaises(entry.DesktopEntryRefused):
                    chan_vc.verify_current()
            self.assertTrue(vc_raised)
            fake_vc.open_path = orig_vc_open  # type: ignore[method-assign]
            fake_vc.close_fd = orig_vc_close  # type: ignore[method-assign]
            chan_vc.close()
            term_vc.close()
            proc_vc.close()
            sig_vc.restore()
            self.assertEqual(fake_vc.open_fds, {0, 1, 2})

        # 6b. Partial connect rollback:
        # - primary _CustomFatal + secondary SystemExit in close_socket => preserves primary & closes all FDs
        # - non-fatal refusal + fatal pidfd/sock/channel disposal => closes all remaining FDs & propagates fatal
        # - non-fatal refusal + KeyboardInterrupt in close_socket => records sticky SIGINT (exit 130)
        fake_pc = _FakeDesktopOS()
        clock_pc = entry._MonotonicClock(fake_pc.boottime_ns)
        sig_pc = entry._SignalGuard(fake_pc)
        sig_pc.install()
        proc_pc = entry._ProcAnchor.open(fake_pc)
        anchor_pc = entry.read_anchored_static_anchor(fake_pc, proc_pc)
        term_pc = entry._TerminalSession.open(fake_pc, proc_pc, clock_pc, sig_pc)
        pc_primary = _CustomFatal("connect-primary")
        orig_pc_fstatfs = fake_pc.fstatfs_type
        pc_sock_hook_ran = False

        def fail_pc_pidfd(fd: int, _orig=orig_pc_fstatfs, _f=fake_pc):
            if fd == _f._pidfd:
                raise pc_primary
            return _orig(fd)

        def pc_close_sock(_f):
            nonlocal pc_sock_hook_ran
            pc_sock_hook_ran = True
            raise SystemExit(840)

        fake_pc.fstatfs_type = fail_pc_pidfd  # type: ignore[method-assign]
        fake_pc.on_close_socket = pc_close_sock
        with self.assertRaises(_CustomFatal) as caught_pc:
            entry.DesktopChannel.connect(
                fake_pc, proc_pc, clock_pc, sig_pc, anchor_pc, term_pc,
                fake_pc.time_ns + entry.BOOTSTRAP_BUDGET_NS,
            )
        self.assertIs(caught_pc.exception, pc_primary)
        self.assertTrue(pc_sock_hook_ran)
        if fake_pc._sock is not None:
            fake_pc.open_fds.discard(fake_pc._sock._fd)
        term_pc.close()
        proc_pc.close()
        sig_pc.restore()
        self.assertEqual(fake_pc.open_fds, {0, 1, 2})

        # Also cover primary fatal before socket creation (sock is None) and after channel creation (channel is not None).
        for fatal_stage in ("before_sock", "after_channel"):
            fake_ps = _FakeDesktopOS()
            clock_ps = entry._MonotonicClock(fake_ps.boottime_ns)
            sig_ps = entry._SignalGuard(fake_ps)
            sig_ps.install()
            proc_ps = entry._ProcAnchor.open(fake_ps)
            anchor_ps = entry.read_anchored_static_anchor(fake_ps, proc_ps)
            term_ps = entry._TerminalSession.open(fake_ps, proc_ps, clock_ps, sig_ps)
            ps_primary = _CustomFatal(f"connect-{fatal_stage}")
            if fatal_stage == "before_sock":
                fake_ps.create_seqpacket = lambda _e=ps_primary: (_ for _ in ()).throw(_e)  # type: ignore[method-assign]
            else:
                ps_hits = 0

                def fail_after_channel(_f, _e=ps_primary):
                    nonlocal ps_hits
                    ps_hits += 1
                    if ps_hits == 2:
                        raise _e

                fake_ps.on_verify_hook = fail_after_channel
                fake_ps.on_close_socket = lambda _f: (_ for _ in ()).throw(SystemExit(845))
            with self.assertRaises(_CustomFatal) as caught_ps:
                entry.DesktopChannel.connect(
                    fake_ps, proc_ps, clock_ps, sig_ps, anchor_ps, term_ps,
                    fake_ps.time_ns + entry.BOOTSTRAP_BUDGET_NS,
                )
            self.assertIs(caught_ps.exception, ps_primary)
            if fatal_stage == "after_channel" and fake_ps._sock is not None:
                fake_ps.open_fds.discard(fake_ps._sock._fd)
            term_ps.close()
            proc_ps.close()
            sig_ps.restore()
            self.assertEqual(fake_ps.open_fds, {0, 1, 2})

        for pc_fault_target in ("pidfd", "sock", "channel"):
            fake_pn = _FakeDesktopOS()
            clock_pn = entry._MonotonicClock(fake_pn.boottime_ns)
            sig_pn = entry._SignalGuard(fake_pn)
            sig_pn.install()
            proc_pn = entry._ProcAnchor.open(fake_pn)
            anchor_pn = entry.read_anchored_static_anchor(fake_pn, proc_pn)
            term_pn = entry._TerminalSession.open(fake_pn, proc_pn, clock_pn, sig_pn)
            pn_fatal = SystemExit(841)
            if pc_fault_target == "channel":
                pn_hits = 0

                def fail_pn_channel(_f):
                    nonlocal pn_hits
                    pn_hits += 1
                    if pn_hits == 2:
                        raise entry.DesktopEntryRefused()

                fake_pn.on_verify_hook = fail_pn_channel
                fake_pn.on_close_socket = lambda _f, _e=pn_fatal: (_ for _ in ()).throw(_e)
            else:
                orig_pn_fstatfs = fake_pn.fstatfs_type
                fake_pn.fstatfs_type = lambda fd, _o=orig_pn_fstatfs, _f=fake_pn: (  # type: ignore[method-assign]
                    (_ for _ in ()).throw(entry.DesktopEntryRefused()) if fd == _f._pidfd else _o(fd)
                )
                if pc_fault_target == "pidfd":
                    orig_pn_close = fake_pn.close_fd
                    fake_pn.close_fd = lambda fd, _o=orig_pn_close, _f=fake_pn, _e=pn_fatal: (  # type: ignore[method-assign]
                        (_o(fd), (_ for _ in ()).throw(_e))[1] if fd == _f._pidfd else _o(fd)
                    )
                else:
                    fake_pn.on_close_socket = lambda _f, _e=pn_fatal: (_ for _ in ()).throw(_e)
            with self.assertRaises(SystemExit) as caught_pn:
                entry.DesktopChannel.connect(
                    fake_pn, proc_pn, clock_pn, sig_pn, anchor_pn, term_pn,
                    fake_pn.time_ns + entry.BOOTSTRAP_BUDGET_NS,
                )
            self.assertIs(caught_pn.exception, pn_fatal)
            if pc_fault_target in ("sock", "channel") and fake_pn._sock is not None:
                fake_pn.open_fds.discard(fake_pn._sock._fd)
            term_pn.close()
            proc_pn.close()
            sig_pn.restore()
            self.assertEqual(fake_pn.open_fds, {0, 1, 2})

        # Partial connect non-fatal refusal + KeyboardInterrupt in close_socket latches sticky SIGINT (130).
        fake_pki = _FakeDesktopOS()
        orig_pki_fstatfs = fake_pki.fstatfs_type
        fake_pki.fstatfs_type = lambda fd, _o=orig_pki_fstatfs, _f=fake_pki: (  # type: ignore[method-assign]
            (_ for _ in ()).throw(entry.DesktopEntryRefused()) if fd == _f._pidfd else _o(fd)
        )
        fake_pki.on_close_socket = lambda _f: (_ for _ in ()).throw(KeyboardInterrupt())
        self.assertEqual(entry.run_desktop_entry((), os_port=fake_pki), 128 + signal.SIGINT)
        if fake_pki._sock is not None:
            fake_pki.open_fds.discard(fake_pki._sock._fd)
        self.assertEqual(fake_pki.open_fds, {0, 1, 2})

        # await_final_disposition close_socket KeyboardInterrupt latches sticky SIGINT (130), not 64.
        raw_disp_ki, _, _ = self._sample_display_packet()
        fake_final_ki = _FakeDesktopOS()
        fake_final_ki.recv_queue = [(raw_disp_ki, False, 0), (entry.FINAL_COMPLETED, False, 0)]
        fake_final_ki.queued_poll_event = 0x001
        fake_final_ki.on_close_socket = lambda _f: (_ for _ in ()).throw(KeyboardInterrupt())
        rc_final_ki = entry.run_desktop_entry(
            (),
            os_port=fake_final_ki,
            lifecycle_driver=lambda ch, tm: self._complete_interactive_stub(
                ch, tm, fake_final_ki.time_ns + 10_000_000
            ),
        )
        self.assertEqual(rc_final_ki, 128 + signal.SIGINT)
        if fake_final_ki._sock is not None:
            fake_final_ki.open_fds.discard(fake_final_ki._sock._fd)
        self.assertEqual(fake_final_ki.open_fds, {0, 1, 2})

        # 6c. Raw-FD helpers (_read_fdinfo_from, _ProcAnchor.verify, read_anchored_static_anchor recheck_fd)
        # preserve primary fatal BaseException and KI->SIGTERM precedence when close_fd faults.
        fake_raw = _FakeDesktopOS()
        proc_raw = entry._ProcAnchor.open(fake_raw)
        raw_fatal = _CustomFatal("fdinfo-primary")
        orig_raw_close = fake_raw.close_fd
        raw_closed_faulted = False

        def raw_close_fault(fd: int) -> bool:
            nonlocal raw_closed_faulted
            ok = orig_raw_close(fd)
            if not raw_closed_faulted:
                raw_closed_faulted = True
                raise SystemExit(842)
            return ok

        fake_raw.close_fd = raw_close_fault  # type: ignore[method-assign]
        with patch.object(fake_raw, "read_bounded", side_effect=raw_fatal):
            with self.assertRaises(_CustomFatal) as caught_raw:
                entry._ProcAnchor._read_fdinfo_from(fake_raw, proc_raw._fd, proc_raw._fd)  # type: ignore[arg-type]
            self.assertIs(caught_raw.exception, raw_fatal)
        self.assertTrue(raw_closed_faulted)
        fake_raw.close_fd = orig_raw_close  # type: ignore[method-assign]

        # _ProcAnchor.verify: primary fatal preserved when reopen close_fd raises secondary SystemExit.
        verify_fatal = _CustomFatal("verify-reopen-primary")
        verify_reopen_closed = False

        def verify_close_fault(fd: int) -> bool:
            nonlocal verify_reopen_closed
            path_for_fd = fake_raw.fd_path.get(fd)
            ok = orig_raw_close(fd)
            if path_for_fd == "/proc" and not verify_reopen_closed:
                verify_reopen_closed = True
                raise SystemExit(843)
            return ok

        fake_raw.close_fd = verify_close_fault  # type: ignore[method-assign]
        with patch.object(entry._ProcAnchor, "_read_fdinfo_from", side_effect=verify_fatal):
            with self.assertRaises(_CustomFatal) as caught_vrf:
                proc_raw.verify()
            self.assertIs(caught_vrf.exception, verify_fatal)
        self.assertTrue(verify_reopen_closed)
        fake_raw.close_fd = orig_raw_close  # type: ignore[method-assign]

        # read_anchored_static_anchor recheck_fd: KI->SIGTERM during recheck_fd close_fd preserves SIGINT (130).
        fake_rk = _FakeDesktopOS()
        orig_rk_open = fake_rk.open_path
        orig_rk_close = fake_rk.close_fd
        rk_recheck_fd: int | None = None
        rk_sigterm_fired = False

        def rk_open(name: str, flags: int, *, dir_fd: int | None = None):
            nonlocal rk_recheck_fd
            fd = orig_rk_open(name, flags, dir_fd=dir_fd)
            if name == "interaction-v1.json" and (flags & entry.os.O_PATH):
                rk_recheck_fd = fd
            return fd

        orig_rk_fstat = fake_rk.fstat

        def rk_fstat(fd: int):
            if rk_recheck_fd is not None and fd == rk_recheck_fd:
                raise KeyboardInterrupt()
            return orig_rk_fstat(fd)

        def rk_close(fd: int) -> bool:
            nonlocal rk_sigterm_fired
            ok = orig_rk_close(fd)
            if rk_recheck_fd is not None and fd == rk_recheck_fd and not rk_sigterm_fired:
                rk_sigterm_fired = True
                fake_rk.signal_handlers[signal.SIGTERM](signal.SIGTERM, None)
            return ok

        fake_rk.open_path = rk_open  # type: ignore[method-assign]
        fake_rk.fstat = rk_fstat  # type: ignore[method-assign]
        fake_rk.close_fd = rk_close  # type: ignore[method-assign]
        self.assertEqual(entry.run_desktop_entry((), os_port=fake_rk), 128 + signal.SIGINT)
        self.assertTrue(rk_sigterm_fired)
        self.assertEqual(fake_rk.open_fds, {0, 1, 2})

        proc_raw.close()
        self.assertEqual(fake_raw.open_fds, {0, 1, 2})

        # 7. DesktopChannel.close and DesktopInteractionClient.close finish remaining disposals,
        # propagate fatal BaseException, and stay idempotent on second close() / restore().
        fake_ch = _FakeDesktopOS()
        clock_ch = entry._MonotonicClock(fake_ch.boottime_ns)
        sig_ch = entry._SignalGuard(fake_ch)
        sig_ch.install()
        proc_ch = entry._ProcAnchor.open(fake_ch)
        anchor_ch = entry.read_anchored_static_anchor(fake_ch, proc_ch)
        term_ch = entry._TerminalSession.open(fake_ch, proc_ch, clock_ch, sig_ch)
        chan_ch = entry.DesktopChannel.connect(
            fake_ch, proc_ch, clock_ch, sig_ch, anchor_ch, term_ch,
            fake_ch.time_ns + entry.BOOTSTRAP_BUDGET_NS,
        )
        chan_exc = SystemExit(85)
        fake_ch.on_close_socket = lambda _f: (_ for _ in ()).throw(chan_exc)
        with self.assertRaises(SystemExit) as caught_ch:
            chan_ch.close()
        self.assertIs(caught_ch.exception, chan_exc)
        closed_after_first = list(fake_ch.closed_fds)
        self.assertTrue(chan_ch.close())
        self.assertEqual(fake_ch.closed_fds, closed_after_first)
        if fake_ch._sock is not None:
            fake_ch.open_fds.discard(fake_ch._sock._fd)
        term_ch.close()
        proc_ch.close()
        sig_ch.restore()
        sig_ch.restore()
        self.assertEqual(fake_ch.open_fds, {0, 1, 2})

        fake_cl = _FakeDesktopOS()
        clock_cl = entry._MonotonicClock(fake_cl.boottime_ns)
        sig_cl = entry._SignalGuard(fake_cl)
        sig_cl.install()
        proc_cl = entry._ProcAnchor.open(fake_cl)
        anchor_cl = entry.read_anchored_static_anchor(fake_cl, proc_cl)
        term_cl = entry._TerminalSession.open(fake_cl, proc_cl, clock_cl, sig_cl)
        chan_cl = entry.DesktopChannel.connect(
            fake_cl, proc_cl, clock_cl, sig_cl, anchor_cl, term_cl,
            fake_cl.time_ns + entry.BOOTSTRAP_BUDGET_NS,
        )
        client_cl = entry.DesktopInteractionClient(chan_cl, term_cl)
        cl_exc1 = SystemExit(86)
        cl_exc2 = SystemExit(87)
        term_closed_flag = False
        orig_term_close = term_cl.close

        def fault_term_close():
            nonlocal term_closed_flag
            term_closed_flag = True
            orig_term_close()
            raise cl_exc2

        fake_cl.on_close_socket = lambda _f: (_ for _ in ()).throw(cl_exc1)
        term_cl.close = fault_term_close  # type: ignore[method-assign]
        with self.assertRaises(SystemExit) as caught_cl:
            client_cl.close()
        self.assertIs(caught_cl.exception, cl_exc1)
        self.assertTrue(term_closed_flag)
        if fake_cl._sock is not None:
            fake_cl.open_fds.discard(fake_cl._sock._fd)
        proc_cl.close()
        sig_cl.restore()
        self.assertEqual(fake_cl.open_fds, {0, 1, 2})

        # DesktopInteractionClient.close: non-fatal channel close error re-raises when terminal close
        # succeeds, and lets fatal terminal close propagate when terminal close raises SystemExit.
        for tm_raises_fatal in (False, True):
            fake_cl2 = _FakeDesktopOS()
            clock_cl2 = entry._MonotonicClock(fake_cl2.boottime_ns)
            sig_cl2 = entry._SignalGuard(fake_cl2)
            sig_cl2.install()
            proc_cl2 = entry._ProcAnchor.open(fake_cl2)
            anchor_cl2 = entry.read_anchored_static_anchor(fake_cl2, proc_cl2)
            term_cl2 = entry._TerminalSession.open(fake_cl2, proc_cl2, clock_cl2, sig_cl2)
            chan_cl2 = entry.DesktopChannel.connect(
                fake_cl2, proc_cl2, clock_cl2, sig_cl2, anchor_cl2, term_cl2,
                fake_cl2.time_ns + entry.BOOTSTRAP_BUDGET_NS,
            )
            client_cl2 = entry.DesktopInteractionClient(chan_cl2, term_cl2)
            orig_ch2_close = chan_cl2.close
            orig_tm2_close = term_cl2.close
            ch2_err = RuntimeError("channel-nonfatal")
            tm2_fatal = SystemExit(870)

            def ch2_nonfatal(_o=orig_ch2_close, _e=ch2_err):
                _o()
                raise _e

            def tm2_raise_fatal(_o=orig_tm2_close, _e=tm2_fatal):
                _o()
                raise _e

            chan_cl2.close = ch2_nonfatal  # type: ignore[method-assign]
            if tm_raises_fatal:
                term_cl2.close = tm2_raise_fatal  # type: ignore[method-assign]
                with self.assertRaises(SystemExit) as caught_cl2:
                    client_cl2.close()
                self.assertIs(caught_cl2.exception, tm2_fatal)
            else:
                with self.assertRaises(RuntimeError) as caught_cl2:
                    client_cl2.close()
                self.assertIs(caught_cl2.exception, ch2_err)
            proc_cl2.close()
            sig_cl2.restore()
            self.assertEqual(fake_cl2.open_fds, {0, 1, 2})

        # 8. run_desktop_entry finally:
        # - propagates fatal teardown BaseException on non-fatal exit (return / interrupted / KI / Exception)
        #   with zero leaked FDs and zero double-closes
        # - propagates fatal signals.restore() BaseException when resource disposal succeeds
        # - preserves primary fatal BaseException when secondary fatal BaseExceptions occur during teardown
        raw_disp, _, _ = self._sample_display_packet()
        for nonfatal_exc in (
            None,
            entry.DesktopEntryInterrupted(signal.SIGTTOU),
            KeyboardInterrupt(),
            RuntimeError("boom"),
        ):
            teardown_exc = SystemExit(88)
            fake_td = _FakeDesktopOS()
            fake_td.recv_queue = [(raw_disp, False, 0)]
            orig_td_client_close = entry.DesktopInteractionClient.close
            orig_proc_close = entry._ProcAnchor.close
            proc_closed_td = False

            def td_client_close(self_cl, _orig=orig_td_client_close, _e=teardown_exc):
                _orig(self_cl)
                raise _e

            def track_proc_close(self_proc, _orig=orig_proc_close):
                nonlocal proc_closed_td
                proc_closed_td = True
                return _orig(self_proc)

            orig_sig_restore = entry._SignalGuard.restore
            sig_restore_calls = 0

            def td_sig_restore(self_sig, _orig=orig_sig_restore):
                nonlocal sig_restore_calls
                sig_restore_calls += 1
                _orig(self_sig)
                raise SystemExit(89)

            boot_ctx = (
                patch.object(entry.DesktopInteractionClient, "bootstrap", side_effect=nonfatal_exc)
                if nonfatal_exc is not None
                else patch.object(entry.DesktopInteractionClient, "bootstrap", entry.DesktopInteractionClient.bootstrap)
            )
            with boot_ctx, \
                    patch.object(entry.DesktopInteractionClient, "close", td_client_close), \
                    patch.object(entry._ProcAnchor, "close", track_proc_close), \
                    patch.object(entry._SignalGuard, "restore", td_sig_restore):
                with self.assertRaises(SystemExit) as caught_td:
                    entry.run_desktop_entry((), os_port=fake_td)
                self.assertIs(caught_td.exception, teardown_exc)
            self.assertTrue(proc_closed_td)
            self.assertEqual(sig_restore_calls, 1)
            self.assertEqual(fake_td.open_fds, {0, 1, 2})
            self.assertEqual(len(fake_td.closed_fds), len(set(fake_td.closed_fds)))

        # Resource disposal succeeds, signals.restore() raises fatal SystemExit => propagates cleanly.
        fake_rs = _FakeDesktopOS()
        fake_rs.recv_queue = [(raw_disp, False, 0)]
        restore_fatal = SystemExit(890)
        orig_rs_restore = entry._SignalGuard.restore
        rs_calls = 0

        def rs_sig_restore(self_sig, _orig=orig_rs_restore):
            nonlocal rs_calls
            rs_calls += 1
            _orig(self_sig)
            raise restore_fatal

        with patch.object(entry._SignalGuard, "restore", rs_sig_restore):
            with self.assertRaises(SystemExit) as caught_rs:
                entry.run_desktop_entry((), os_port=fake_rs)
            self.assertIs(caught_rs.exception, restore_fatal)
        self.assertEqual(rs_calls, 1)
        self.assertEqual(fake_rs.open_fds, {0, 1, 2})

        for primary_fatal in (SystemExit(90), _CustomFatal("main-primary")):
            fake_pf = _FakeDesktopOS()
            fake_pf.recv_queue = [(raw_disp, False, 0)]
            orig_pf_client_close = entry.DesktopInteractionClient.close
            orig_pf_proc_close = entry._ProcAnchor.close
            orig_pf_sig_restore = entry._SignalGuard.restore
            pf_proc_closed = False
            pf_restore_calls = 0

            def pf_client_close(self_cl):
                orig_pf_client_close(self_cl)
                raise SystemExit(91)

            def pf_proc_close(self_pr):
                nonlocal pf_proc_closed
                pf_proc_closed = True
                return orig_pf_proc_close(self_pr)

            def pf_sig_restore(self_sig, _orig=orig_pf_sig_restore):
                nonlocal pf_restore_calls
                pf_restore_calls += 1
                _orig(self_sig)
                raise SystemExit(92)

            with patch.object(entry.DesktopInteractionClient, "bootstrap", side_effect=primary_fatal), \
                    patch.object(entry.DesktopInteractionClient, "close", pf_client_close), \
                    patch.object(entry._ProcAnchor, "close", pf_proc_close), \
                    patch.object(entry._SignalGuard, "restore", pf_sig_restore):
                with self.assertRaises(type(primary_fatal)) as caught_pf:
                    entry.run_desktop_entry((), os_port=fake_pf)
                self.assertIs(caught_pf.exception, primary_fatal)
            self.assertTrue(pf_proc_closed)
            self.assertEqual(pf_restore_calls, 1)
            self.assertEqual(fake_pf.open_fds, {0, 1, 2})
            self.assertEqual(len(fake_pf.closed_fds), len(set(fake_pf.closed_fds)))


class DesktopEntryLinuxOSAdapterTests(unittest.TestCase):
    """Purely doubled inert unit tests for the concrete _LinuxOS adapter."""

    def test_linux_os_methods_and_error_paths(self):
        import ctypes
        import errno
        import fcntl
        import os
        import runpy
        import select
        import signal
        import socket
        import struct
        import sys
        import termios
        import threading
        from unittest.mock import MagicMock

        from oc_providers import ordinary_desktop_entry as entry

        port = entry._LinuxOS()

        # Thread count, clock, signal masks/handlers, getsid/getpgrp — all doubled.
        with patch.object(threading, "active_count", return_value=1):
            self.assertEqual(port.active_thread_count(), 1)
        with patch.object(entry.time, "clock_gettime_ns", return_value=123456789):
            self.assertEqual(port.boottime_ns(), 123456789)
        with patch.object(entry.time, "clock_gettime_ns", side_effect=OSError):
            with self.assertRaises(entry.DesktopEntryRefused):
                port.boottime_ns()
        with patch.object(signal, "pthread_sigmask", return_value={signal.SIGUSR1}):
            self.assertEqual(port.get_blocked_signals(), {signal.SIGUSR1})
        with patch.object(signal, "pthread_sigmask", side_effect=OSError):
            with self.assertRaises(entry.DesktopEntryRefused):
                port.get_blocked_signals()
        with patch.object(signal, "getsignal", return_value=signal.SIG_DFL):
            self.assertEqual(port.getsignal(signal.SIGTTIN), signal.SIG_DFL)
        with patch.object(signal, "getsignal", side_effect=ValueError):
            with self.assertRaises(entry.DesktopEntryRefused):
                port.getsignal(signal.SIGTTIN)
        with patch.object(signal, "signal", return_value=signal.SIG_DFL):
            self.assertEqual(port.setsignal(signal.SIGTTIN, signal.SIG_DFL), signal.SIG_DFL)
        with patch.object(signal, "signal", side_effect=ValueError):
            with self.assertRaises(entry.DesktopEntryRefused):
                port.setsignal(signal.SIGTTIN, signal.SIG_DFL)
        with patch.object(os, "getsid", return_value=400):
            self.assertEqual(port.getsid(), 400)
        with patch.object(os, "getsid", side_effect=OSError):
            with self.assertRaises(entry.DesktopEntryRefused):
                port.getsid()
        with patch.object(os, "getpgrp", return_value=400):
            self.assertEqual(port.getpgrp(), 400)

        # Doubled libc loader, close_range, fstatfs, and getxattr_bounded.
        fake_libc = MagicMock()
        fake_libc.close_range.return_value = 0

        def fake_fstatfs(_fd, buf):
            buf[:8] = struct.pack("=q", entry.PROC_SUPER_MAGIC)
            return 0

        def fake_getxattr(_path, _attr, buf, _max_len):
            buf[:4] = b"val\x00"
            return 4

        fake_libc.fstatfs.side_effect = fake_fstatfs
        fake_libc.getxattr.side_effect = fake_getxattr
        with patch.object(ctypes, "CDLL", return_value=fake_libc) as mock_cdll:
            port.close_unrelated_fds()
            mock_cdll.assert_called_once_with("libc.so.6", use_errno=True)
            fake_libc.close_range.assert_called_once_with(
                3, entry.UINT_MAX, entry.CLOSE_RANGE_UNSHARE
            )
            self.assertEqual(port.fstatfs_type(10), entry.PROC_SUPER_MAGIC)
            self.assertEqual(port.getxattr_bounded(b"/p", b"a", 16), (b"val\x00", 0))

            fake_libc.close_range.return_value = -1
            with self.assertRaises(entry.DesktopEntryRefused):
                port.close_unrelated_fds()

            fake_libc.getxattr.side_effect = None
            fake_libc.getxattr.return_value = -1
            with patch.object(ctypes, "get_errno", return_value=errno.ENODATA):
                self.assertEqual(port.getxattr_bounded(b"/p", b"a", 16), (None, errno.ENODATA))

        broken_port = entry._LinuxOS()
        with patch.object(ctypes, "CDLL", side_effect=OSError):
            with self.assertRaises(entry.DesktopEntryRefused):
                broken_port._load_libc()

        # Doubled open_path, fstat, read_bounded, ioctl_uint, tcgetpgrp, tcflush, write, poll, close.
        with patch.object(os, "open", side_effect=[11, 12, OSError]) as mock_open:
            self.assertEqual(port.open_path("/dir", os.O_RDONLY), 11)
            self.assertEqual(port.open_path("leaf", os.O_RDONLY, dir_fd=11), 12)
            self.assertEqual(mock_open.call_count, 2)
            with self.assertRaises(entry.DesktopEntryRefused):
                port.open_path("/missing", os.O_RDONLY)

        fake_st = _FakeStat(ino=42)
        with patch.object(os, "fstat", return_value=fake_st):
            self.assertIs(port.fstat(11), fake_st)
        with patch.object(os, "fstat", side_effect=OSError):
            with self.assertRaises(entry.DesktopEntryRefused):
                port.fstat(11)

        with patch.object(os, "read", side_effect=[b"hel", b"lo", b""]):
            self.assertEqual(port.read_bounded(12, 10), b"hello")
        with patch.object(os, "read", side_effect=[b"12345"]):
            with self.assertRaises(entry.DesktopEntryRefused):
                port.read_bounded(12, 4)
        with patch.object(os, "read", side_effect=OSError):
            with self.assertRaises(entry.DesktopEntryRefused):
                port.read_bounded(12, 8)

        with patch.object(
            fcntl,
            "ioctl",
            side_effect=lambda _fd, _req, buf, _m: buf.__setitem__(
                slice(0, 4), struct.pack("=I", 77)
            ),
        ):
            self.assertEqual(port.ioctl_uint(12, entry.TIOCGDEV), 77)
        with patch.object(fcntl, "ioctl", side_effect=OSError):
            with self.assertRaises(entry.DesktopEntryRefused):
                port.ioctl_uint(12, entry.TIOCGDEV)

        with patch.object(os, "tcgetpgrp", return_value=55):
            self.assertEqual(port.tcgetpgrp(12), 55)
        with patch.object(os, "tcgetpgrp", side_effect=OSError):
            with self.assertRaises(entry.DesktopEntryRefused):
                port.tcgetpgrp(12)

        with patch.object(termios, "tcflush", return_value=None):
            port.tcflush_input(12)
        with patch.object(termios, "tcflush", side_effect=termios.error(25, "enotty")):
            with self.assertRaises(entry.DesktopEntryRefused):
                port.tcflush_input(12)

        with patch.object(os, "write", return_value=3):
            self.assertEqual(port.write_fd(12, b"abc"), 3)
        with patch.object(os, "write", side_effect=BlockingIOError):
            self.assertEqual(port.write_fd(12, b"x"), -1)
        with patch.object(os, "write", side_effect=OSError):
            with self.assertRaises(entry.DesktopEntryRefused):
                port.write_fd(12, b"x")

        with patch.object(select, "poll") as mock_poll:
            mock_poll.return_value.poll.return_value = [(12, select.POLLIN)]
            self.assertEqual(port.poll_fd(12, select.POLLIN, 10), select.POLLIN)
            mock_poll.return_value.poll.return_value = []
            self.assertEqual(port.poll_fd(12, select.POLLIN, 0), 0)
            mock_poll.return_value.poll.side_effect = OSError
            with self.assertRaises(entry.DesktopEntryRefused):
                port.poll_fd(12, select.POLLIN, 0)
            mock_poll.return_value.register.side_effect = ValueError
            with self.assertRaises(entry.DesktopEntryRefused):
                port.poll_fd(12, select.POLLIN, 0)
            mock_poll.return_value.register.side_effect = OverflowError
            with self.assertRaises(entry.DesktopEntryRefused):
                port.poll_fd(12, select.POLLIN, 0)

        with patch.object(os, "close", return_value=None):
            self.assertTrue(port.close_fd(12))
        with patch.object(os, "close", side_effect=OSError):
            self.assertFalse(port.close_fd(12))

        # Doubled socket creation, connect, send, recvmsg (incl. SCM_RIGHTS disposal), peer sockopts, close.
        mock_sock = MagicMock()
        mock_sock.fileno.return_value = -1
        with patch.object(socket, "socket", return_value=mock_sock) as mock_ctor:
            created = port.create_seqpacket()
            self.assertIs(created, mock_sock)
            mock_ctor.assert_called_once_with(
                socket.AF_UNIX,
                socket.SOCK_SEQPACKET | socket.SOCK_NONBLOCK | socket.SOCK_CLOEXEC,
            )
        with patch.object(socket, "socket", side_effect=OSError):
            with self.assertRaises(entry.DesktopEntryRefused):
                port.create_seqpacket()

        mock_sock.connect.return_value = None
        self.assertTrue(port.connect_nonblocking(mock_sock, "/x"))
        mock_sock.connect.side_effect = BlockingIOError(errno.EAGAIN, "eagain")
        with self.assertRaises(entry.DesktopEntryRefused):
            port.connect_nonblocking(mock_sock, "/x")
        mock_sock.connect.side_effect = OSError(errno.EINPROGRESS, "inprog")
        self.assertFalse(port.connect_nonblocking(mock_sock, "/x"))
        mock_sock.connect.side_effect = OSError(errno.ENOENT, "noent")
        with self.assertRaises(entry.DesktopEntryRefused):
            port.connect_nonblocking(mock_sock, "/x")

        mock_sock.send.side_effect = None
        mock_sock.send.return_value = 3
        self.assertEqual(port.send_seqpacket(mock_sock, b"\x01\x01\x00"), 3)
        mock_sock.send.side_effect = BlockingIOError
        self.assertEqual(port.send_seqpacket(mock_sock, b"x"), -1)
        mock_sock.send.side_effect = OSError
        with self.assertRaises(entry.DesktopEntryRefused):
            port.send_seqpacket(mock_sock, b"x")

        mock_sock.recvmsg.side_effect = None
        mock_sock.recvmsg.return_value = (b"\x01\x01\x00", [], socket.MSG_CMSG_CLOEXEC, None)
        self.assertEqual(
            port.recv_seqpacket(mock_sock, 16),
            (b"\x01\x01\x00", False, socket.MSG_CMSG_CLOEXEC),
        )
        mock_sock.recvmsg.side_effect = BlockingIOError
        self.assertIsNone(port.recv_seqpacket(mock_sock, 16))
        mock_sock.recvmsg.side_effect = None
        mock_sock.recvmsg.return_value = (
            b"z",
            [
                (socket.SOL_SOCKET, socket.SCM_RIGHTS, struct.pack("=2i", 41, 42)),
                (socket.SOL_SOCKET, socket.SCM_CREDENTIALS, b"1234"),
                (0, 0, b""),
            ],
            0,
            None,
        )
        with patch.object(port, "close_fd", return_value=True) as mock_close:
            self.assertEqual(port.recv_seqpacket(mock_sock, 8), (b"z", True, 0))
            self.assertEqual([c.args for c in mock_close.call_args_list], [(41,), (42,)])

        # Multi-FD SCM_RIGHTS disposal finishes all FDs even on interruption and preserves first_exc.
        mock_sock.recvmsg.return_value = (
            b"z",
            [(socket.SOL_SOCKET, socket.SCM_RIGHTS, struct.pack("=3i", 51, 52, 53))],
            0,
            None,
        )
        disposed: list[int] = []

        def interrupt_disposal(fd: int) -> bool:
            disposed.append(fd)
            if fd == 51:
                raise entry.DesktopEntryInterrupted(signal.SIGTTIN)
            if fd == 52:
                raise KeyboardInterrupt()
            return True

        with patch.object(port, "close_fd", side_effect=interrupt_disposal):
            with self.assertRaises(entry.DesktopEntryInterrupted) as caught:
                port.recv_seqpacket(mock_sock, 8)
            self.assertEqual(caught.exception.signum, signal.SIGTTIN)
        self.assertEqual(disposed, [51, 52, 53])
        mock_sock.recvmsg.side_effect = OSError
        with self.assertRaises(entry.DesktopEntryRefused):
            port.recv_seqpacket(mock_sock, 8)

        mock_sock.getsockopt.side_effect = None
        mock_sock.getsockopt.return_value = 0
        self.assertEqual(port.socket_error(mock_sock), 0)
        mock_sock.getsockopt.return_value = struct.pack("=iII", 777, 0, 0)
        self.assertEqual(port.peer_cred(mock_sock), (777, 0, 0))
        mock_sock.getsockopt.return_value = b"system_u:system_r:desktop_entry_listener_t:s0\x00"
        self.assertEqual(
            port.peer_sec(mock_sock, 64),
            b"system_u:system_r:desktop_entry_listener_t:s0\x00",
        )
        mock_sock.getsockopt.return_value = struct.pack("=i", 99)
        with patch.object(os, "set_inheritable", return_value=None) as mock_inh:
            self.assertEqual(port.peer_pidfd(mock_sock), 99)
            mock_inh.assert_called_once_with(99, False)
        with patch.object(os, "set_inheritable", side_effect=OSError), \
                patch.object(port, "close_fd", return_value=True) as mock_close:
            with self.assertRaises(entry.DesktopEntryRefused):
                port.peer_pidfd(mock_sock)
            mock_close.assert_called_once_with(99)
        for exc_cls in (entry.DesktopEntryInterrupted(signal.SIGTTOU), KeyboardInterrupt()):
            with patch.object(os, "set_inheritable", side_effect=exc_cls), \
                    patch.object(port, "close_fd", return_value=True) as mock_close:
                with self.assertRaises(type(exc_cls)):
                    port.peer_pidfd(mock_sock)
                mock_close.assert_called_once_with(99)
        # Secondary close_fd exception during peer_pidfd cleanup must not replace primary exception.
        for primary, expected in (
            (OSError("inh"), entry.DesktopEntryRefused),
            (KeyboardInterrupt(), KeyboardInterrupt),
            (entry.DesktopEntryInterrupted(signal.SIGTERM), entry.DesktopEntryInterrupted),
        ):
            with patch.object(os, "set_inheritable", side_effect=primary), \
                    patch.object(port, "close_fd", side_effect=RuntimeError("close_boom")) as mock_close:
                with self.assertRaises(expected):
                    port.peer_pidfd(mock_sock)
                mock_close.assert_called_once_with(99)

        mock_sock.getsockopt.side_effect = OSError
        for call in (
            lambda: port.socket_error(mock_sock),
            lambda: port.peer_cred(mock_sock),
            lambda: port.peer_sec(mock_sock, 16),
            lambda: port.peer_pidfd(mock_sock),
        ):
            with self.assertRaises(entry.DesktopEntryRefused):
                call()

        mock_sock.close.side_effect = None
        self.assertTrue(port.close_socket(mock_sock))
        mock_sock.close.side_effect = OSError
        self.assertFalse(port.close_socket(mock_sock))

        # Doubled interactive _LinuxOS methods and error paths (pipe2, set_wakeup_fd, read_fd,
        # tcgetattr, tcsetattr_now, ioctl_int, ioctl_winsize, poll_fds).
        with patch.object(os, "pipe2", return_value=(21, 22)) as mock_pipe2:
            self.assertEqual(port.pipe_nonblocking(), (21, 22))
            mock_pipe2.assert_called_once_with(os.O_NONBLOCK | os.O_CLOEXEC)
        with patch.object(os, "pipe2", side_effect=OSError):
            with self.assertRaises(entry.DesktopEntryRefused):
                port.pipe_nonblocking()

        with patch.object(signal, "set_wakeup_fd", return_value=-1) as mock_wfd:
            self.assertEqual(port.set_wakeup_fd(22, warn_on_full_buffer=False), -1)
            mock_wfd.assert_called_once_with(22, warn_on_full_buffer=False)
        with patch.object(signal, "set_wakeup_fd", side_effect=ValueError):
            with self.assertRaises(entry.DesktopEntryRefused):
                port.set_wakeup_fd(22)

        with patch.object(os, "read", return_value=b"k"):
            self.assertEqual(port.read_fd(21, 16), b"k")
        with patch.object(os, "read", side_effect=BlockingIOError):
            self.assertIsNone(port.read_fd(21, 16))
        with patch.object(os, "read", side_effect=OSError):
            with self.assertRaises(entry.DesktopEntryRefused):
                port.read_fd(21, 16)

        sample_attrs = [0, 0, 0, 0, 0, 0, [b"\x00"] * 32]
        with patch.object(termios, "tcgetattr", return_value=sample_attrs):
            self.assertEqual(port.tcgetattr(12), sample_attrs)
        with patch.object(termios, "tcgetattr", side_effect=termios.error(25, "enotty")):
            with self.assertRaises(entry.DesktopEntryRefused):
                port.tcgetattr(12)

        with patch.object(termios, "tcsetattr", return_value=None) as mock_set:
            port.tcsetattr_now(12, sample_attrs)
            mock_set.assert_called_once_with(12, termios.TCSANOW, sample_attrs)
        with patch.object(termios, "tcsetattr", side_effect=termios.error(25, "enotty")):
            with self.assertRaises(entry.DesktopEntryRefused):
                port.tcsetattr_now(12, sample_attrs)

        with patch.object(
            fcntl,
            "ioctl",
            side_effect=lambda _fd, _req, buf, _m: buf.__setitem__(
                slice(0, 4), struct.pack("=i", 13)
            ),
        ):
            self.assertEqual(port.ioctl_int(12, entry.FIONREAD), 13)
        with patch.object(fcntl, "ioctl", side_effect=OSError):
            with self.assertRaises(entry.DesktopEntryRefused):
                port.ioctl_int(12, entry.FIONREAD)

        with patch.object(
            fcntl,
            "ioctl",
            side_effect=lambda _fd, _req, buf, _m: buf.__setitem__(
                slice(0, 8), struct.pack("=HHHH", 30, 100, 0, 0)
            ),
        ):
            self.assertEqual(port.ioctl_winsize(12), (30, 100))
        with patch.object(fcntl, "ioctl", side_effect=OSError):
            with self.assertRaises(entry.DesktopEntryRefused):
                port.ioctl_winsize(12)

        with patch.object(select, "poll") as mock_polls:
            mock_polls.return_value.poll.return_value = [(12, select.POLLIN), (13, select.POLLOUT)]
            self.assertEqual(
                port.poll_fds(((12, select.POLLIN), (13, select.POLLOUT)), 15),
                {12: select.POLLIN, 13: select.POLLOUT},
            )
            mock_polls.return_value.poll.side_effect = OSError
            with self.assertRaises(entry.DesktopEntryRefused):
                port.poll_fds(((12, select.POLLIN),), 0)

        # Default _LinuxOS instantiation path in run_desktop_entry (doubled close_range).
        with patch.object(entry._LinuxOS, "close_unrelated_fds", side_effect=entry.DesktopEntryRefused):
            self.assertEqual(entry.run_desktop_entry(()), entry.EXIT_REFUSED)

        # main() & __main__ entrypoint with nonempty argv exits 64 without touching host state.
        self.assertEqual(entry.main(["oc-sandbox", "--unexpected"]), entry.EXIT_REFUSED)
        with patch.object(sys, "argv", ["ordinary_desktop_entry.py", "--unexpected"]):
            with self.assertRaises(SystemExit) as exited:
                runpy.run_path(str(Path(entry.__file__)), run_name="__main__")
            self.assertEqual(exited.exception.code, entry.EXIT_REFUSED)


class DesktopEntrySuccessCloseInterruptionTests(unittest.TestCase):
    """A signal delivered while a SUCCESSFUL temporary descriptor closes must stop the entry before its next effect."""

    @staticmethod
    def _run(fire_at: int | None = None):
        import signal as _signal
        from oc_providers import ordinary_desktop_entry as entry

        fake = _FakeDesktopOS()
        raw_disp, _content, ack = DesktopEntryLifecycleAndNegativesTests._sample_display_packet()
        fake.recv_queue = [(raw_disp, False, 0)]
        closes: list[int] = []  # Records sent when each fdinfo descriptor closed
        original = fake.close_fd

        def close(fd: int) -> bool:
            path = fake.fd_path.get(fd, "")
            ok = original(fd)
            if path.startswith("/proc/self/fdinfo/"):
                closes.append(len(fake.sent_records))
                if fire_at == len(closes) - 1:
                    fake.signal_handlers[_signal.SIGTERM](_signal.SIGTERM, None)
            return ok

        fake.close_fd = close  # type: ignore[method-assign]
        rc = entry.run_desktop_entry((), os_port=fake)
        return rc, closes, list(fake.sent_records), fake, ack

    def test_an_interrupted_close_before_each_send_stops_that_send(self):
        import signal as _signal

        rc, closes, sent, _fake, ack = self._run()
        self.assertEqual((rc, sent), (64, [b"\x01\x01\x00", ack]))
        for already_sent in (0, 1):  # The last fdinfo close before START, then before the ACK
            with self.subTest(already_sent=already_sent):
                last = max(i for i, count in enumerate(closes) if count == already_sent)
                rc, _closes, sent, fake, _ack = self._run(last)
                self.assertEqual(rc, 128 + _signal.SIGTERM)
                self.assertEqual(sent, [b"\x01\x01\x00", ack][:already_sent])
                self.assertEqual(fake.open_fds, {0, 1, 2})

    def test_an_interrupted_close_after_the_ack_exits_with_the_signal(self):
        import signal as _signal

        _rc, closes, _sent, _fake, ack = self._run()
        last = max(i for i, count in enumerate(closes) if count == 2)  # No signal check follows it
        rc, _closes, sent, fake, _ack = self._run(last)
        self.assertEqual((rc, sent), (128 + _signal.SIGTERM, [b"\x01\x01\x00", ack]))
        self.assertEqual(fake.open_fds, {0, 1, 2})

    def test_each_successful_temporary_close_propagates_its_interruption(self):
        import signal as _signal
        from oc_providers import ordinary_desktop_entry as entry

        def interrupting(fake, wanted):
            original = fake.close_fd

            def close(fd: int) -> bool:
                ok = original(fd)
                if wanted(fake.fd_path.get(fd, ""), fd):
                    fake.close_fd = original  # type: ignore[method-assign]
                    raise entry.DesktopEntryInterrupted(_signal.SIGTERM)
                return ok
            fake.close_fd = close  # type: ignore[method-assign]

        fake = _FakeDesktopOS()
        proc = entry._ProcAnchor.open(fake)
        interrupting(fake, lambda path, _fd: path.startswith("/proc/self/fdinfo/"))
        with self.assertRaises(entry.DesktopEntryInterrupted):
            entry._ProcAnchor._read_fdinfo_from(fake, proc._fd, proc._fd)  # type: ignore[arg-type]
        reopened = []
        interrupting(fake, lambda path, fd: path == "/proc" and fd != proc._fd and not reopened.append(fd))
        with self.assertRaises(entry.DesktopEntryInterrupted):
            proc.verify()
        self.assertEqual(len(reopened), 1)
        interrupting(fake, lambda path, fd: path.endswith("interaction-v1.json") and fd in rechecks)
        rechecks = set()
        original_open = fake.open_path

        def open_path(name: str, flags: int, *, dir_fd: int | None = None) -> int:
            fd = original_open(name, flags, dir_fd=dir_fd)
            if name == "interaction-v1.json" and flags & entry.os.O_PATH:
                rechecks.add(fd)
            return fd
        fake.open_path = open_path  # type: ignore[method-assign]
        with self.assertRaises(entry.DesktopEntryInterrupted):
            entry.read_anchored_static_anchor(fake, proc)
        self.assertEqual(len(rechecks), 1)
        proc.close()
        self.assertEqual(fake.open_fds, {0, 1, 2})


def _pack_phase(phase: int, epoch: int, rem_ns: int = 10_000_000_000) -> bytes:
    import struct
    from oc_providers import ordinary_desktop_entry as entry

    return struct.pack(">BBBBIQ", entry.PROTOCOL_VERSION, entry.MSG_PHASE, phase, 0, epoch, rem_ns)


def _pack_output(epoch: int, data: bytes) -> bytes:
    import struct
    from oc_providers import ordinary_desktop_entry as entry

    return struct.pack(">BBBBIH", entry.PROTOCOL_VERSION, entry.MSG_OUTPUT, 0, 0, epoch, len(data)) + data


def _pack_render(op: int, epoch: int, seq: int, data: bytes = b"") -> bytes:
    import struct
    from oc_providers import ordinary_desktop_entry as entry

    return (
        struct.pack(">BBBBIIH", entry.PROTOCOL_VERSION, entry.MSG_RENDER, op, 0, epoch, seq, len(data))
        + data
    )


def _build_trusted_frame(
    route: bytes = b"google \xc2\xb7 work \xc2\xb7 gemini-2.5 | credit: included",
    ws: bytes = b"A%20B%25%7C",
    prompt: bytes = b"",
    *,
    tag: bytes | None = None,
) -> bytes:
    out = (
        b"\x1b[H\x1b[2J\x1b[1m"
        + route
        + b"\x1b[0m\r\nWorkspace: "
        + ws
        + b"\r\nDraft: "
        + prompt
        + b"\r\n"
    )
    if tag is not None:
        out += tag + b"\r\n"
    out += b"Ctrl-C or Esc to cancel\r\n"
    return out


class DesktopEntryInteractiveCodecAndRendererTests(unittest.TestCase):
    """Exact R4f v1 BE wire codec, trusted AGY renderer grammar, and conservative fit tests."""

    def test_interactive_wire_codec_vectors_and_rejections(self):
        import struct
        from oc_providers import ordinary_desktop_entry as entry

        phase = entry.parse_interactive_record(_pack_phase(entry.PHASE_PICKER, 1, 5_000))
        self.assertEqual((phase.phase, phase.epoch, phase.rem_ns), (1, 1, 5_000))
        self.assertEqual(repr(phase), "_PhaseRecord(<redacted>)")

        out = entry.parse_interactive_record(_pack_output(1, b"picker-row"))
        self.assertEqual((out.epoch, out.data), (1, b"picker-row"))
        self.assertEqual(repr(out), "_OutputRecord(<redacted>)")

        rend = entry.parse_interactive_record(_pack_render(entry.RENDER_ENTER_RAW_RESET, 0, 1))
        self.assertEqual((rend.op, rend.epoch, rend.seq, rend.data), (1, 0, 1, b""))
        self.assertEqual(repr(rend), "_RenderRecord(<redacted>)")

        tframe = _build_trusted_frame()
        trend = entry.parse_interactive_record(_pack_render(entry.RENDER_TRUSTED, 2, 3, tframe))
        self.assertEqual(trend.data, tframe)

        # Outbound builders + repr redaction.
        self.assertEqual(
            entry.build_render_ack_record(1, 2, 24, 80),
            struct.pack(">BBBBIIHH", 1, 0x13, 0, 0, 1, 2, 24, 80),
        )
        self.assertEqual(
            entry.build_input_record(1, entry.INPUT_FLAG_NONE, b"\x03"),
            struct.pack(">BBBBIH", 1, 0x14, 0, 0, 1, 1) + b"\x03",
        )
        self.assertEqual(
            entry.build_input_record(1, entry.INPUT_FLAG_SOLO_CR_QUIESCENT, b"\r"),
            struct.pack(">BBBBIH", 1, 0x14, 1, 0, 1, 1) + b"\r",
        )
        self.assertEqual(
            entry.build_resize_record(1, 30, 100),
            struct.pack(">BBBBIHH", 1, 0x15, 0, 0, 1, 30, 100),
        )
        self.assertEqual(entry.build_cancel_record(entry.CANCEL_USER), b"\x01\x16\x01")
        self.assertEqual(repr(entry._PendingOutbound("input", b"x")), "_PendingOutbound(<redacted>)")

        # Strict rejections on inbound records.
        bad_inbound = [
            b"",
            b"\x01\x10\x01",
            b"\x02\x10\x01\x00" + b"\x00" * 12,
            b"\x01\x10\x01\x01" + b"\x00" * 12,  # reserved != 0
            struct.pack(">BBBBIQ", 1, 0x10, 9, 0, 1, 10),  # bad phase
            struct.pack(">BBBBIQ", 1, 0x10, 1, 0, 0, 10),  # epoch 0 on PHASE
            struct.pack(">BBBBIQ", 1, 0x10, 1, 0, 1, 0),  # rem_ns 0
            _pack_phase(1, 1, 10) + b"\x00",  # oversize PHASE
            struct.pack(">BBBBIH", 1, 0x11, 1, 0, 1, 1) + b"a",  # OUTPUT flags != 0
            struct.pack(">BBBBIH", 1, 0x11, 0, 0, 1, 0),  # OUTPUT empty
            struct.pack(">BBBBIH", 1, 0x11, 0, 0, 1, 2) + b"a",  # OUTPUT truncated
            struct.pack(">BBBBIIH", 1, 0x12, 9, 0, 1, 1, 0),  # bad RENDER op
            struct.pack(">BBBBIIH", 1, 0x12, 1, 0, 0, 0, 0),  # seq 0
            struct.pack(">BBBBIIH", 1, 0x12, 1, 0, 0, 1, 1) + b"x",  # non-empty reset
            struct.pack(">BBBBIIH", 1, 0x12, 3, 0, 1, 1, 0),  # empty RENDER_TRUSTED
            struct.pack(">BBBBIIH", 1, 0x12, 3, 0, 1, 1, 5) + b"ab",  # truncated RENDER
            b"\x01\x19\x00\x00\x00\x00",  # unknown opcode
        ]
        for pkt in bad_inbound:
            with self.assertRaises(entry.DesktopEntryRefused):
                entry.parse_interactive_record(pkt)

        # Strict rejections on outbound builders (including reserved flag 0x02!).
        with self.assertRaises(entry.DesktopEntryRefused):
            entry.build_input_record(1, entry.INPUT_FLAG_RESERVED, b"\x1b")
        with self.assertRaises(entry.DesktopEntryRefused):
            entry.build_input_record(1, entry.INPUT_FLAG_SOLO_CR_QUIESCENT, b"a")
        with self.assertRaises(entry.DesktopEntryRefused):
            entry.build_input_record(1, entry.INPUT_FLAG_NONE, b"")
        with self.assertRaises(entry.DesktopEntryRefused):
            entry.build_render_ack_record(1, 0, 24, 80)
        with self.assertRaises(entry.DesktopEntryRefused):
            entry.build_render_ack_record(1, 1, 201, 80)
        with self.assertRaises(entry.DesktopEntryRefused):
            entry.build_resize_record(1, 24, 513)
        with self.assertRaises(entry.DesktopEntryRefused):
            entry.build_cancel_record(9)

    def test_trusted_frame_grammar_and_conservative_fit(self):
        from oc_providers import ordinary_desktop_entry as entry

        # Min 66 B display frame.
        min_frame = _build_trusted_frame(route=b"a", ws=b"w", prompt=b"")
        self.assertEqual(len(min_frame), entry.TRUSTED_DISPLAY_MIN_BYTES)
        parsed_min = entry.parse_trusted_frame(min_frame)
        self.assertFalse(parsed_min.is_tagged)
        self.assertEqual(repr(parsed_min), "ParsedTrustedFrame(<redacted>)")
        self.assertTrue(entry.trusted_frame_fits(parsed_min, 5, 80))
        self.assertFalse(entry.trusted_frame_fits(parsed_min, 4, 80))  # 4 lines + 1 cursor = 5 > 4

        # Max 4795 B untagged display frame & max 4896 B tagged show_draft frame.
        max_route = b"r" * entry.TRUSTED_MAX_ROUTE_BYTES
        max_ws = b"w" * entry.MAX_ESCAPED_LABEL_BYTES
        max_prompt = b"p" * entry.TRUSTED_MAX_PROMPT_BYTES
        max_disp = _build_trusted_frame(route=max_route, ws=max_ws, prompt=max_prompt)
        self.assertEqual(len(max_disp), entry.TRUSTED_DISPLAY_MAX_BYTES)
        parsed_max_disp = entry.parse_trusted_frame(max_disp)
        self.assertFalse(entry.trusted_frame_fits(parsed_max_disp, 24, 80))
        self.assertTrue(entry.trusted_frame_fits(parsed_max_disp, 200, 512))

        max_tag = f"[r={entry.UINT_MAX} g={entry.UINT_MAX} sha256={'a' * 64}]".encode("ascii")
        max_draft = _build_trusted_frame(route=max_route, ws=max_ws, prompt=max_prompt, tag=max_tag)
        self.assertEqual(len(max_draft), entry.TRUSTED_DRAFT_MAX_BYTES)
        parsed_max_draft = entry.parse_trusted_frame(max_draft)
        self.assertTrue(parsed_max_draft.is_tagged)
        self.assertEqual(parsed_max_draft.revision, entry.UINT_MAX)

        # Exact-width autowrap and non-ASCII 2-column width.
        exact_80 = _build_trusted_frame(route=b"x" * 80, ws=b"w", prompt=b"")
        parsed_80 = entry.parse_trusted_frame(exact_80)
        # route: (80//80)+1 = 2, ws: 1, draft: 1, hint: 1, cursor: 1 => 6 rows.
        self.assertFalse(entry.trusted_frame_fits(parsed_80, 5, 80))
        self.assertTrue(entry.trusted_frame_fits(parsed_80, 6, 80))

        # Non-ASCII scalar counts as 2 cols: 40 x '·' (U+00B7) = 80 cols -> wraps to 2 rows at 80 cols.
        wide_route = _build_trusted_frame(route=("\u00b7" * 40).encode("utf-8"), ws=b"w", prompt=b"")
        parsed_wide = entry.parse_trusted_frame(wide_route)
        self.assertFalse(entry.trusted_frame_fits(parsed_wide, 5, 80))
        self.assertTrue(entry.trusted_frame_fits(parsed_wide, 6, 80))

        # Grammar rejections.
        valid_tag = b"[r=1 g=1 sha256=" + (b"0" * 64) + b"]"
        bad_frames = [
            b"short",
            _build_trusted_frame(route=b""),
            _build_trusted_frame(route=b"r" * 201),
            _build_trusted_frame(route=b"\xff"),  # invalid UTF-8
            _build_trusted_frame(route=b"bad\x1broute"),  # ESC inside route
            _build_trusted_frame(route=b"bad\x7froute"),  # DEL
            _build_trusted_frame(route="bad\u0085route".encode("utf-8")),  # C1
            _build_trusted_frame(route="bad\u202eroute".encode("utf-8")),  # Bidi
            _build_trusted_frame(ws=b"bad space"),  # non-canonical ws
            _build_trusted_frame(prompt=b"p" * 513),
            _build_trusted_frame(tag=b"[r=01 g=1 sha256=" + (b"0" * 64) + b"]"),  # leading zero
            _build_trusted_frame(tag=b"[r=1 g=1 sha256=" + (b"A" * 64) + b"]"),  # uppercase hex
            _build_trusted_frame(tag=b"[r=1 g=4294967296 sha256=" + (b"0" * 64) + b"]"),  # > u32
            _build_trusted_frame(tag=b"bad-tag"),
            _build_trusted_frame(tag=valid_tag) + b"extra",
            _build_trusted_frame(route=b"r" * 200, ws=b"w" * 4019, prompt=b"p" * 512)
            .replace(b"Draft: ", b"Draft: extra"),
        ]
        for raw in bad_frames:
            with self.assertRaises(entry.DesktopEntryRefused):
                entry.parse_trusted_frame(raw)
        # Untagged frame exceeding TRUSTED_DISPLAY_MAX_BYTES (4795) is rejected even though <= 4896.
        with self.assertRaises(entry.DesktopEntryRefused):
            entry.parse_trusted_frame(
                _build_trusted_frame(route=b"a", ws=b"w", prompt=b"p") + b"\r\n\r\n"
            )


class DesktopEntryR4fProof1AndInteractiveFlowTests(unittest.TestCase):
    """Inert fake-OS R4f Proof 1 scenarios (a, b, c) and full interactive client flow."""

    @staticmethod
    def _setup_bootstrap_fake():
        raw_disp, content, ack = DesktopEntryLifecycleAndNegativesTests._sample_display_packet()
        fake = _FakeDesktopOS()
        return fake, raw_disp, content, ack

    def test_proof1_a_controlled_ctrl_c_refusal_status_and_single_restore(self):
        import select
        from oc_providers import ordinary_desktop_entry as entry

        fake, raw_disp, content, ack = self._setup_bootstrap_fake()
        fake.recv_queue = [
            (raw_disp, False, 0),
            (_pack_render(entry.RENDER_ENTER_RAW_RESET, 0, 1), False, 0),
            (_pack_phase(entry.PHASE_PICKER, 1, 120_000_000_000), False, 0),
            (_pack_output(1, b"unfiltered-picker-rows\r\n"), False, 0),
            (_pack_render(entry.RENDER_EXIT_RESET, 1, 2), False, 0),
            (_pack_phase(entry.PHASE_DONE, 2, 5_000_000_000), False, 0),
            (entry.FINAL_REFUSED, False, 0),
            (b"", False, 0),
        ]
        fake.queued_poll_event = select.POLLIN | select.POLLHUP
        # Advance clock past the 100 ms ENTER_RAW_RESET settle window cleanly.
        fake.time_step_ns = 30_000_000
        # Inject Ctrl-C right after picker output is written.
        orig_write = fake.write_fd
        ctrl_c_injected = False

        def inject_ctrl_c(fd, data):
            nonlocal ctrl_c_injected
            n = orig_write(fd, data)
            if not ctrl_c_injected and b"unfiltered-picker-rows" in bytes(data):
                ctrl_c_injected = True
                fake.tty_read_queue.append(b"\x03")
            return n

        fake.write_fd = inject_ctrl_c  # type: ignore[method-assign]
        # Hold EXIT_RESET until Ctrl-C INPUT is sent by the client.
        deferred_exit = [fake.recv_queue.pop(4), fake.recv_queue.pop(4), fake.recv_queue.pop(4), fake.recv_queue.pop(4)]
        orig_send = fake.send_seqpacket

        def on_send(sock, data):
            n = orig_send(sock, data)
            if data == entry.build_input_record(1, entry.INPUT_FLAG_NONE, b"\x03"):
                fake.recv_queue.extend(deferred_exit)
            return n

        fake.send_seqpacket = on_send  # type: ignore[method-assign]
        outcome = entry.DesktopEntryOutcome()
        rc = entry.run_desktop_entry(
            (),
            os_port=fake,
            lifecycle_driver=entry.run_interactive_client_session,
            outcome=outcome,
        )
        self.assertEqual(rc, entry.EXIT_REFUSED)
        self.assertEqual(outcome.locked_exit_code, entry.EXIT_REFUSED)
        self.assertEqual(outcome.restore_outcome, "done")
        self.assertFalse(outcome.close_failed)
        self.assertFalse(outcome.status_write_failed)
        self.assertFalse(outcome.terminal_close_failed)
        # Sent: START, ACK, RENDER_ACK(0,1), INPUT(1,0,\x03), RENDER_ACK(1,2).
        self.assertEqual(
            fake.sent_records,
            [
                entry.START_RECORD,
                ack,
                entry.build_render_ack_record(0, 1, 24, 80),
                entry.build_input_record(1, entry.INPUT_FLAG_NONE, b"\x03"),
                entry.build_render_ack_record(1, 2, 24, 80),
            ],
        )
        # Exactly 2 tcsetattr calls: raw entry + single live restore; 3 tcflushes total (2 bootstrap + 1 ENTER_RAW).
        self.assertEqual(len(fake.termios_history), 2)
        self.assertEqual(fake.tty_flushes, 3)
        written = b"".join(fake.tty_writes)
        self.assertTrue(written.startswith(content + b"\n" + entry.ENTRY_RESET_BYTES))
        self.assertIn(b"unfiltered-picker-rows\r\n", written)
        self.assertTrue(written.endswith(entry.EXIT_RESET_BYTES + entry.STATUS_REFUSED_BYTES))
        self.assertEqual(fake.open_fds, {0, 1, 2})
        self.assertEqual(fake.wakeup_fd, -1)

    def test_proof1_b_external_sigtstp_closes_channel_first_resets_restores_no_status(self):
        import signal
        from oc_providers import ordinary_desktop_entry as entry

        fake, raw_disp, _content, ack = self._setup_bootstrap_fake()
        fake.time_step_ns = 30_000_000
        fake.recv_queue = [
            (raw_disp, False, 0),
            (_pack_render(entry.RENDER_ENTER_RAW_RESET, 0, 1), False, 0),
            (_pack_phase(entry.PHASE_PICKER, 1, 120_000_000_000), False, 0),
            (_pack_output(1, b"picker-live"), False, 0),
        ]
        order: list[str] = []
        orig_close_sock = fake.close_socket
        orig_write = fake.write_fd
        orig_set = fake.tcsetattr_now
        sigtstp_fired = False

        def track_close_sock(sock):
            order.append("close_socket")
            return orig_close_sock(sock)

        def track_write(fd, data):
            nonlocal sigtstp_fired
            raw = bytes(data)
            if raw == entry.EXIT_RESET_BYTES:
                order.append("exit_reset_write")
            n = orig_write(fd, data)
            if not sigtstp_fired and b"picker-live" in raw:
                sigtstp_fired = True
                fake.signal_handlers[signal.SIGTSTP](signal.SIGTSTP, None)
            return n

        def track_tcsetattr(fd, attrs):
            if len(fake.termios_history) >= 1:
                order.append("termios_restore")
            orig_set(fd, attrs)

        fake.close_socket = track_close_sock  # type: ignore[method-assign]
        fake.write_fd = track_write  # type: ignore[method-assign]
        fake.tcsetattr_now = track_tcsetattr  # type: ignore[method-assign]
        outcome = entry.DesktopEntryOutcome()
        rc = entry.run_desktop_entry(
            (),
            os_port=fake,
            lifecycle_driver=entry.run_interactive_client_session,
            outcome=outcome,
        )
        self.assertEqual(rc, 128 + signal.SIGTSTP)
        self.assertEqual(outcome.locked_exit_code, 128 + signal.SIGTSTP)
        self.assertEqual(outcome.reset_outcome, "complete")
        self.assertEqual(outcome.restore_outcome, "done")
        # Channel closed FIRST, then exit reset bytes, then single TCSANOW restore!
        self.assertEqual(order, ["close_socket", "exit_reset_write", "termios_restore"])
        # Zero frames sent after SIGTSTP (no CANCEL, no EXIT_RESET ACK, no FINAL).
        self.assertEqual(
            fake.sent_records,
            [entry.START_RECORD, ack, entry.build_render_ack_record(0, 1, 24, 80)],
        )
        written = b"".join(fake.tty_writes)
        self.assertNotIn(entry.STATUS_REFUSED_BYTES, written)
        self.assertNotIn(entry.STATUS_DELIVERED_BYTES, written)
        self.assertEqual(fake.open_fds, {0, 1, 2})

    def test_full_interactive_picker_composer_worker_completed_and_worker_cancel_rules(self):
        import select
        from oc_providers import ordinary_desktop_entry as entry

        fake, raw_disp, _content, ack = self._setup_bootstrap_fake()
        fake.time_step_ns = 30_000_000
        disp_frame = _build_trusted_frame(prompt=b"")
        echo_frame = _build_trusted_frame(prompt=b"Reply with exactly: ok")
        tag = b"[r=1 g=1 sha256=" + (b"a" * 64) + b"]"
        draft_frame = _build_trusted_frame(prompt=b"Reply with exactly: ok", tag=tag)

        # Stage-driven fake manager peer verifying every phase transition and zero tcflush post-raw.
        stage = 0
        fake.recv_queue = [
            (raw_disp, False, 0),
            (_pack_render(entry.RENDER_ENTER_RAW_RESET, 0, 1), False, 0),
            (_pack_phase(entry.PHASE_PICKER, 1, 120_000_000_000), False, 0),
        ]
        fake.queued_poll_event = select.POLLIN | select.POLLHUP
        orig_send = fake.send_seqpacket

        def manager_step(sock, data):
            nonlocal stage
            n = orig_send(sock, data)
            if stage == 0 and data == entry.build_render_ack_record(0, 1, 24, 80):
                stage = 1
                fake.tty_read_queue.append(b"\r")  # quiescent solo CR in PICKER
            elif stage == 1 and data == entry.build_input_record(1, entry.INPUT_FLAG_SOLO_CR_QUIESCENT, b"\r"):
                stage = 2
                fake.recv_queue.extend(
                    [
                        (_pack_render(entry.RENDER_COMPOSER_RESET, 1, 2), False, 0),
                        (_pack_phase(entry.PHASE_COMPOSER, 2, 285_000_000_000), False, 0),
                        (_pack_render(entry.RENDER_TRUSTED, 2, 3, disp_frame), False, 0),
                    ]
                )
            elif stage == 2 and data == entry.build_render_ack_record(2, 3, 24, 80):
                stage = 3
                fake.tty_read_queue.append(b"Reply with exactly: ok")
            elif stage == 3 and data == entry.build_input_record(2, entry.INPUT_FLAG_NONE, b"Reply with exactly: ok"):
                stage = 4
                fake.recv_queue.extend(
                    [
                        (_pack_render(entry.RENDER_TRUSTED, 2, 4, echo_frame), False, 0),
                        (_pack_render(entry.RENDER_TRUSTED, 2, 5, draft_frame), False, 0),
                    ]
                )
            elif stage == 4 and data == entry.build_render_ack_record(2, 5, 24, 80):
                stage = 5
                fake.tty_read_queue.append(b"\r")  # qualifying solo CR after tagged ACK
            elif stage == 5 and data == entry.build_input_record(2, entry.INPUT_FLAG_SOLO_CR_QUIESCENT, b"\r"):
                stage = 6
                fake.recv_queue.extend(
                    [
                        (_pack_render(entry.RENDER_WORKER_RESET, 2, 6), False, 0),
                        (_pack_phase(entry.PHASE_WORKER_VIEW, 3, 60_000_000_000), False, 0),
                        (_pack_output(3, b"ok\r\n"), False, 0),
                    ]
                )
                # Lone ESC in WORKER_VIEW must be discarded (NEVER sends CANCEL(USER)!).
                fake.tty_read_queue.extend([b"\x1b", b"x"])
            elif stage == 6 and data == entry.build_render_ack_record(2, 6, 24, 80):
                stage = 7
                # SIGWINCH in WORKER_VIEW must send zero RESIZE.
                import signal as _sig

                fake.signal_handlers[_sig.SIGWINCH](_sig.SIGWINCH, None)
                fake.recv_queue.extend(
                    [
                        (_pack_render(entry.RENDER_EXIT_RESET, 3, 7), False, 0),
                        (_pack_phase(entry.PHASE_DONE, 4, 5_000_000_000), False, 0),
                        (entry.FINAL_COMPLETED, False, 0),
                        (b"", False, 0),
                    ]
                )
            return n

        fake.send_seqpacket = manager_step  # type: ignore[method-assign]
        outcome = entry.DesktopEntryOutcome()
        rc = entry.run_desktop_entry(
            (),
            os_port=fake,
            lifecycle_driver=entry.run_interactive_client_session,
            outcome=outcome,
        )
        self.assertEqual(rc, entry.EXIT_OK)
        self.assertEqual(outcome.restore_outcome, "done")
        self.assertEqual(fake.tty_flushes, 3)  # Zero tcflush after ENTER_RAW_RESET!
        # No CANCEL(USER) and no RESIZE sent during WORKER_VIEW!
        self.assertFalse(any(r[:2] == b"\x01\x16" for r in fake.sent_records))
        self.assertFalse(any(r[:2] == b"\x01\x15" for r in fake.sent_records))
        self.assertTrue(b"".join(fake.tty_writes).endswith(entry.STATUS_DELIVERED_BYTES))
        self.assertEqual(fake.open_fds, {0, 1, 2})

        # WORKER_VIEW Ctrl-C sends CANCEL(USER) (both immediate send and EAGAIN retry path).
        for use_eagain in (False, True):
            fake_wc, raw_disp2, _, _ = self._setup_bootstrap_fake()
            fake_wc.time_step_ns = 30_000_000
            fake_wc.recv_queue = [
                (raw_disp2, False, 0),
                (_pack_render(entry.RENDER_ENTER_RAW_RESET, 0, 1), False, 0),
                (_pack_phase(entry.PHASE_PICKER, 1, 120_000_000_000), False, 0),
                (_pack_render(entry.RENDER_COMPOSER_RESET, 1, 2), False, 0),
                (_pack_phase(entry.PHASE_COMPOSER, 2, 285_000_000_000), False, 0),
                (_pack_render(entry.RENDER_WORKER_RESET, 2, 3), False, 0),
                (_pack_phase(entry.PHASE_WORKER_VIEW, 3, 60_000_000_000), False, 0),
            ]
            cancel_eagain = use_eagain
            orig_wc_send = fake_wc.send_seqpacket

            def wc_send(sock, data, _f=fake_wc, _orig=orig_wc_send):
                nonlocal cancel_eagain
                if data == entry.build_cancel_record(entry.CANCEL_USER) and cancel_eagain:
                    cancel_eagain = False
                    return -1
                n = _orig(sock, data)
                if data == entry.build_render_ack_record(2, 3, 24, 80):
                    _f.tty_read_queue.append(b"\x03")
                elif data == entry.build_cancel_record(entry.CANCEL_USER):
                    _f.recv_queue.extend(
                        [
                            (_pack_render(entry.RENDER_EXIT_RESET, 3, 4), False, 0),
                            (_pack_phase(entry.PHASE_DONE, 4, 5_000_000_000), False, 0),
                            (entry.FINAL_REFUSED, False, 0),
                        ]
                    )
                return n

            fake_wc.send_seqpacket = wc_send  # type: ignore[method-assign]
            self.assertEqual(
                entry.run_desktop_entry(
                    (), os_port=fake_wc, lifecycle_driver=entry.run_interactive_client_session
                ),
                entry.EXIT_REFUSED,
            )
            self.assertIn(entry.build_cancel_record(entry.CANCEL_USER), fake_wc.sent_records)
            self.assertEqual(fake_wc.open_fds, {0, 1, 2})


class DesktopEntryR4fControlsTests(unittest.TestCase):
    """R4f §5 local exit, input barrier, frame binding, resize priority, status, and edge controls."""

    @staticmethod
    def _base_fake():
        raw_disp, content, ack = DesktopEntryLifecycleAndNegativesTests._sample_display_packet()
        fake = _FakeDesktopOS()
        fake.time_step_ns = 30_000_000
        return fake, raw_disp, content, ack

    def test_local_exit_background_unusable_stalled_failed_tcsetattr_and_signal_brackets(self):
        import select
        import signal
        from oc_providers import ordinary_desktop_entry as entry

        # 1. Backgrounded TTY on local refusal: zero reset bytes, no tcsetattr, exit 64, skipped_background.
        fake_bg, raw_disp, _, _ = self._base_fake()
        fake_bg.recv_queue = [(raw_disp, False, 0)]

        def driver_bg(chan, term):
            chan.enter_interactive()
            term.enter_raw_mode()
            fake_bg.tcgetpgrp_overrides[fake_bg.tty_fd_num] = 999  # backgrounded!
            raise entry.DesktopEntryRefused()

        out_bg = entry.DesktopEntryOutcome()
        self.assertEqual(
            entry.run_desktop_entry((), os_port=fake_bg, lifecycle_driver=driver_bg, outcome=out_bg),
            entry.EXIT_REFUSED,
        )
        self.assertEqual(out_bg.reset_outcome, "skipped_background")
        self.assertEqual(out_bg.restore_outcome, "skipped_background")
        self.assertEqual(len(fake_bg.termios_history), 1)  # raw entry only, NO restore tcsetattr
        self.assertNotIn(entry.EXIT_RESET_BYTES, fake_bg.tty_writes)

        # 2. Unusable TTY variants: pin mismatch, POLLHUP, fstat error, tty_fd None.
        for kind in ("pin_mismatch", "pollhup", "fstat_err"):
            fake_u, raw_disp, _, _ = self._base_fake()
            fake_u.recv_queue = [(raw_disp, False, 0)]

            def driver_u(chan, term, _k=kind, _f=fake_u):
                chan.enter_interactive()
                term.enter_raw_mode()
                if _k == "pin_mismatch":
                    _f.ioctl_overrides[(_f.tty_fd_num, entry.TIOCGSID)] = 9999
                elif _k == "pollhup":
                    _f.tty_poll_events = [select.POLLHUP, select.POLLHUP]
                else:
                    orig_fstat = _f.fstat
                    _f.fstat = lambda fd: (_ for _ in ()).throw(entry.DesktopEntryRefused()) if fd == _f.tty_fd_num else orig_fstat(fd)  # type: ignore[method-assign]
                raise entry.DesktopEntryRefused()

            out_u = entry.DesktopEntryOutcome()
            self.assertEqual(
                entry.run_desktop_entry((), os_port=fake_u, lifecycle_driver=driver_u, outcome=out_u),
                entry.EXIT_REFUSED,
            )
            self.assertEqual(out_u.reset_outcome, "skipped_unusable")
            self.assertEqual(out_u.restore_outcome, "skipped_unusable")
            self.assertEqual(len(fake_u.termios_history), 1)

        # 3. Stalled TTY on SIGTSTP (250 ms expiry -> partial reset, restore still reached) + write error + EAGAIN + failed tcsetattr.
        for stall_mode in ("timeout", "poll_err", "poll_no_out", "bad_step", "write_exc", "tcsetattr_fail"):
            fake_s, raw_disp, _, _ = self._base_fake()
            fake_s.recv_queue = [(raw_disp, False, 0)]

            def driver_s(chan, term, _m=stall_mode, _f=fake_s):
                chan.enter_interactive()
                term.enter_raw_mode()
                if _m == "timeout":
                    _f.time_step_ns = 200_000_000
                    _f.tty_poll_events = [select.POLLOUT, 0, 0, 0]
                elif _m == "poll_err":
                    _f.tty_poll_events = [select.POLLOUT, select.POLLERR]
                elif _m == "poll_no_out":
                    _f.tty_poll_events = [select.POLLOUT, select.POLLIN]
                elif _m == "bad_step":
                    _f.tty_write_steps = [-1, 0]
                elif _m == "write_exc":
                    _f.on_tty_write = lambda _o, _r: (_ for _ in ()).throw(entry.DesktopEntryRefused())
                elif _m == "tcsetattr_fail":
                    _f.tcsetattr_fail = True
                _f.signal_handlers[signal.SIGTSTP](signal.SIGTSTP, None)

            out_s = entry.DesktopEntryOutcome()
            rc_s = entry.run_desktop_entry(
                (), os_port=fake_s, lifecycle_driver=driver_s, outcome=out_s
            )
            self.assertEqual(rc_s, 128 + signal.SIGTSTP)
            if stall_mode == "tcsetattr_fail":
                self.assertEqual(out_s.reset_outcome, "complete")
                self.assertEqual(out_s.restore_outcome, "failed")
            else:
                self.assertEqual(out_s.reset_outcome, "partial")
                self.assertEqual(out_s.restore_outcome, "done")
            self.assertEqual(fake_s.open_fds, {0, 1, 2})

        # 4. Signal injected immediately BEFORE and AFTER tcsetattr in raw entry, restore_live, and restore_teardown.
        for phase_case in ("before_raw", "after_raw", "before_live_restore", "after_live_restore", "during_teardown_restore"):
            fake_i, raw_disp, _, _ = self._base_fake()
            fake_i.recv_queue = [(raw_disp, False, 0)]
            tc_calls = 0

            def on_tc(os_obj, _fd, _attrs, _pc=phase_case):
                nonlocal tc_calls
                tc_calls += 1
                if _pc == "before_raw" and tc_calls == 1:
                    os_obj.signal_handlers[signal.SIGTERM](signal.SIGTERM, None)
                elif _pc == "before_live_restore" and tc_calls == 2:
                    os_obj.signal_handlers[signal.SIGTERM](signal.SIGTERM, None)
                elif _pc == "during_teardown_restore" and tc_calls == 2:
                    # Signal after freeze_exit must NEVER change locked exit code!
                    os_obj.signal_handlers[signal.SIGTTOU](signal.SIGTTOU, None)

            fake_i.on_tcsetattr = on_tc

            def driver_i(chan, term, _pc=phase_case, _f=fake_i):
                chan.enter_interactive()
                term.enter_raw_mode()
                if _pc == "after_raw":
                    _f.signal_handlers[signal.SIGTERM](signal.SIGTERM, None)
                if _pc == "during_teardown_restore":
                    raise entry.DesktopEntryRefused()
                if _pc == "before_live_restore":
                    term.restore_live()
                if _pc == "after_live_restore":
                    term.restore_live()
                    _f.signal_handlers[signal.SIGTERM](signal.SIGTERM, None)
                return None

            out_i = entry.DesktopEntryOutcome()
            rc_i = entry.run_desktop_entry(
                (), os_port=fake_i, lifecycle_driver=driver_i, outcome=out_i
            )
            if phase_case == "during_teardown_restore":
                self.assertEqual(rc_i, entry.EXIT_REFUSED)
                self.assertEqual(out_i.locked_exit_code, entry.EXIT_REFUSED)
            else:
                self.assertEqual(rc_i, 128 + signal.SIGTERM)
            # Exactly one restore attempt (total 2 tcsetattr calls: raw + restore)!
            self.assertEqual(len(fake_i.termios_history), 2)
            self.assertEqual(out_i.restore_outcome, "done")
            self.assertEqual(fake_i.open_fds, {0, 1, 2})

        # 5. Stalled TIOCOUTQ drain refuses at deadline and teardown restores; healthy multi-step drain succeeds.
        fake_dr, raw_disp, _, _ = self._base_fake()
        fake_dr.tiocoutq_val = 64  # never drains!
        orig_dr_ioctl = fake_dr.ioctl_int

        def stall_drain_ioctl(fd, req):
            val = orig_dr_ioctl(fd, req)
            if req == entry.TIOCOUTQ:
                fake_dr.time_ns += 2_000_000_000
            return val

        fake_dr.ioctl_int = stall_drain_ioctl  # type: ignore[method-assign]
        fake_dr.recv_queue = [
            (raw_disp, False, 0),
            (_pack_render(entry.RENDER_ENTER_RAW_RESET, 0, 1), False, 0),
        ]
        out_dr = entry.DesktopEntryOutcome()
        self.assertEqual(
            entry.run_desktop_entry(
                (), os_port=fake_dr, lifecycle_driver=entry.run_interactive_client_session, outcome=out_dr
            ),
            entry.EXIT_REFUSED,
        )
        self.assertEqual(out_dr.restore_outcome, "done")

        # 6. _TerminalSession edge guards (tty_fd=None on _write_local_bounded / _classify_tty_teardown / _restore_termios_once).
        fake_edge, raw_disp, _, _ = self._base_fake()
        clock = entry._MonotonicClock(fake_edge.boottime_ns)
        sig = entry._SignalGuard(fake_edge)
        sig.install()
        proc = entry._ProcAnchor.open(fake_edge)
        term = entry._TerminalSession.open(fake_edge, proc, clock, sig)
        self.assertEqual(term._restore_termios_once(), "clean")
        term._term_state = entry._TermState.RESTORE_REQUIRED
        term._orig_termios = None
        self.assertEqual(term._restore_termios_once(), "failed")
        term.close()
        self.assertEqual(term._classify_tty_teardown(), "skipped_unusable")
        self.assertFalse(term._write_local_bounded(b"x", 1000))
        # Check _TerminalSession.term_state transitions and wakeup drain before install + 64-byte burst.
        self.assertEqual(term.term_state, entry._TermState.RESTORE_ATTEMPTED)
        guard_pre = entry._SignalGuard(fake_edge)
        guard_pre.drain_wakeup()  # wakeup_r is None before install
        guard_pre.install()
        fake_edge.wakeup_reads = [b"x"] * 64
        guard_pre.drain_wakeup()  # hits full 64-read cap
        guard_pre.restore()
        proc.close()
        sig.restore()
        self.assertEqual(fake_edge.open_fds, {0, 1, 2})

    def test_input_barrier_frame_binding_and_fit_controls(self):
        import select
        from oc_providers import ordinary_desktop_entry as entry

        disp_frame = _build_trusted_frame(prompt=b"")
        tag = b"[r=1 g=1 sha256=" + (b"b" * 64) + b"]"
        draft_frame = _build_trusted_frame(prompt=b"Reply with exactly: ok", tag=tag)

        # 1. Pending outbound INPUT (\x1b[) blocked on EAGAIN when tagged show_draft arrives:
        #    sent first (NEVER discarded!), plus unread FIONREAD>0 / POLLIN refuses locally without tcflush.
        for barrier_case in ("flush_pending_then_ack", "unread_fionread", "unread_pollin", "composer_reset_unread"):
            fake, raw_disp, _, _ = self._base_fake()
            fake.recv_queue = [
                (raw_disp, False, 0),
                (_pack_render(entry.RENDER_ENTER_RAW_RESET, 0, 1), False, 0),
                (_pack_phase(entry.PHASE_PICKER, 1, 120_000_000_000), False, 0),
            ]
            if barrier_case == "composer_reset_unread":
                fake.recv_queue.append((_pack_render(entry.RENDER_COMPOSER_RESET, 1, 2), False, 0))
                fake.fionread_val = 1
                self.assertEqual(
                    entry.run_desktop_entry(
                        (), os_port=fake, lifecycle_driver=entry.run_interactive_client_session
                    ),
                    entry.EXIT_REFUSED,
                )
                self.assertEqual(fake.tty_flushes, 3)  # zero tcflush at COMPOSER_RESET!
                self.assertNotIn(entry.build_render_ack_record(1, 2, 24, 80), fake.sent_records)
                continue

            fake.recv_queue.extend(
                [
                    (_pack_render(entry.RENDER_COMPOSER_RESET, 1, 2), False, 0),
                    (_pack_phase(entry.PHASE_COMPOSER, 2, 285_000_000_000), False, 0),
                    (_pack_render(entry.RENDER_TRUSTED, 2, 3, disp_frame), False, 0),
                ]
            )
            eagain_input_once = True
            sent_order: list[bytes] = []
            orig_send = fake.send_seqpacket

            def barrier_send(sock, data, _bc=barrier_case, _f=fake):
                nonlocal eagain_input_once
                if data == entry.build_input_record(2, entry.INPUT_FLAG_NONE, b"\x1b[") and eagain_input_once:
                    eagain_input_once = False
                    # Queue tagged show_draft while INPUT is still pending!
                    _f.recv_queue.append((_pack_render(entry.RENDER_TRUSTED, 2, 4, draft_frame), False, 0))
                    if _bc == "unread_fionread":
                        _f.fionread_seq = [1]
                    elif _bc == "unread_pollin":
                        _f.tty_poll_events = [select.POLLOUT, select.POLLOUT, select.POLLOUT, select.POLLOUT, select.POLLIN]
                    return -1
                n = orig_send(sock, data)
                sent_order.append(data)
                if data == entry.build_render_ack_record(2, 3, 24, 80):
                    _f.tty_read_queue.append(b"\x1b[")
                elif _bc == "flush_pending_then_ack" and data == entry.build_render_ack_record(2, 4, 24, 80):
                    _f.recv_queue.extend(
                        [
                            (_pack_render(entry.RENDER_EXIT_RESET, 2, 5), False, 0),
                            (_pack_phase(entry.PHASE_DONE, 3, 5_000_000_000), False, 0),
                            (entry.FINAL_REFUSED, False, 0),
                        ]
                    )
                return n

            fake.send_seqpacket = barrier_send  # type: ignore[method-assign]
            rc = entry.run_desktop_entry(
                (), os_port=fake, lifecycle_driver=entry.run_interactive_client_session
            )
            self.assertEqual(rc, entry.EXIT_REFUSED)
            self.assertEqual(fake.tty_flushes, 3)  # never tcflush after ENTER_RAW_RESET
            input_pkt = entry.build_input_record(2, entry.INPUT_FLAG_NONE, b"\x1b[")
            ack4 = entry.build_render_ack_record(2, 4, 24, 80)
            self.assertIn(input_pkt, sent_order)
            if barrier_case == "flush_pending_then_ack":
                self.assertLess(sent_order.index(input_pkt), sent_order.index(ack4))
            else:
                self.assertNotIn(ack4, sent_order)

        # 2. Frame binding & fit negatives: changed route, changed workspace, tagged first frame, small terminal.
        bad_composer_frames = [
            ("tagged_first", [draft_frame], (24, 80)),
            ("bad_workspace", [_build_trusted_frame(ws=b"other")], (24, 80)),
            ("changed_route", [disp_frame, _build_trusted_frame(route=b"different-route")], (24, 80)),
            ("small_terminal", [disp_frame], (4, 80)),
        ]
        for name, frames, sz in bad_composer_frames:
            with self.subTest(case=name):
                fake_f, raw_disp, _, _ = self._base_fake()
                fake_f.winsize = sz
                fake_f.recv_queue = [
                    (raw_disp, False, 0),
                    (_pack_render(entry.RENDER_ENTER_RAW_RESET, 0, 1), False, 0),
                    (_pack_phase(entry.PHASE_PICKER, 1, 120_000_000_000), False, 0),
                    (_pack_render(entry.RENDER_COMPOSER_RESET, 1, 2), False, 0),
                    (_pack_phase(entry.PHASE_COMPOSER, 2, 285_000_000_000), False, 0),
                    *[(_pack_render(entry.RENDER_TRUSTED, 2, 3 + idx, fr), False, 0) for idx, fr in enumerate(frames)],
                ]
                self.assertEqual(
                    entry.run_desktop_entry(
                        (), os_port=fake_f, lifecycle_driver=entry.run_interactive_client_session
                    ),
                    entry.EXIT_REFUSED,
                )

    def test_pending_input_precedes_every_render_ack_and_is_never_replaced(self):
        import select
        from oc_providers import ordinary_desktop_entry as entry

        disp_frame = _build_trusted_frame(prompt=b"")
        input_pkt = entry.build_input_record(2, entry.INPUT_FLAG_NONE, b"\x1b[")
        ack3 = entry.build_render_ack_record(2, 3, 24, 80)
        ack4 = entry.build_render_ack_record(2, 4, 24, 80)
        barriers = {
            "untagged_ack_eagain": _pack_render(entry.RENDER_TRUSTED, 2, 4, disp_frame),
            "untagged_ack_sent": _pack_render(entry.RENDER_TRUSTED, 2, 4, disp_frame),
            "worker_reset": _pack_render(entry.RENDER_WORKER_RESET, 2, 4),
            "exit_reset": _pack_render(entry.RENDER_EXIT_RESET, 2, 4),
        }
        done = _pack_phase(entry.PHASE_DONE, 3, 5_000_000_000)
        exit_then_done = [_pack_render(entry.RENDER_EXIT_RESET, 2, 5), done]
        endings = {
            "untagged_ack_eagain": exit_then_done,
            "untagged_ack_sent": exit_then_done,
            "worker_reset": exit_then_done,
            "exit_reset": [done],
        }
        for case, barrier in barriers.items():
            with self.subTest(case=case):
                fake, raw_disp, _, _ = self._base_fake()
                fake.recv_queue = [
                    (raw_disp, False, 0),
                    (_pack_render(entry.RENDER_ENTER_RAW_RESET, 0, 1), False, 0),
                    (_pack_phase(entry.PHASE_PICKER, 1, 120_000_000_000), False, 0),
                    (_pack_render(entry.RENDER_COMPOSER_RESET, 1, 2), False, 0),
                    (_pack_phase(entry.PHASE_COMPOSER, 2, 285_000_000_000), False, 0),
                    (_pack_render(entry.RENDER_TRUSTED, 2, 3, disp_frame), False, 0),
                ]
                state = {"input": True, "ack": case == "untagged_ack_eagain", "full": False}
                sent: list[bytes] = []
                orig_send = fake.send_seqpacket

                def send(sock, data, _f=fake, _s=state, _b=barrier, _e=endings[case]):
                    if data == input_pkt and _s["input"]:
                        # The INPUT blocks while the next frame becomes readable.
                        _s["input"], _s["full"] = False, True
                        _f.recv_queue.append((_b, False, 0))
                        return -1
                    if data == ack4 and _s["ack"]:
                        _s["ack"] = False
                        return -1
                    n = orig_send(sock, data)
                    sent.append(data)
                    if data == ack3:
                        _f.tty_read_queue.append(b"\x1b[")
                    elif data == ack4:
                        _f.recv_queue.extend([(r, False, 0) for r in _e] + [(entry.FINAL_REFUSED, False, 0)])
                    return n

                def poll(_f, fd_events, timeout_ms, _s=state):
                    # One wakeup with the frame readable and the send buffer still full.
                    if _s["full"] and _f._sock is not None:
                        _s["full"] = False
                        return {_f._sock.fileno(): select.POLLIN}
                    return None

                fake.send_seqpacket = send  # type: ignore[method-assign]
                fake.on_poll_fds = poll
                rc = entry.run_desktop_entry((), os_port=fake, lifecycle_driver=entry.run_interactive_client_session)
                self.assertEqual(rc, entry.EXIT_REFUSED)
                # Never discarded, and always sent before the following frame's ACK.
                self.assertIn(input_pkt, sent)
                self.assertIn(ack4, sent)
                self.assertLess(sent.index(input_pkt), sent.index(ack4))
                self.assertEqual(sent.count(input_pkt), 1)

    def test_a_picker_cr_held_behind_a_resize_precedes_every_reset_ack(self):
        import select
        import signal
        from oc_providers import ordinary_desktop_entry as entry

        cr_pkt = entry.build_input_record(1, entry.INPUT_FLAG_SOLO_CR_QUIESCENT, b"\r")
        res_pkt = entry.build_resize_record(1, 30, 100)
        ack_raw = entry.build_render_ack_record(0, 1, 24, 80)
        ack_reset = entry.build_render_ack_record(1, 2, 30, 100)
        done = _pack_phase(entry.PHASE_DONE, 2, 5_000_000_000)
        # The reset that becomes readable while the CR waits behind its RESIZE, and what follows its ACK.
        resets = {
            "exit_reset": (_pack_render(entry.RENDER_EXIT_RESET, 1, 2), [done]),
            "composer_reset": (
                _pack_render(entry.RENDER_COMPOSER_RESET, 1, 2),
                [
                    _pack_phase(entry.PHASE_COMPOSER, 2, 285_000_000_000),
                    _pack_render(entry.RENDER_EXIT_RESET, 2, 3),
                    _pack_phase(entry.PHASE_DONE, 3, 5_000_000_000),
                ],
            ),
        }
        for case, (reset, after) in resets.items():
            with self.subTest(case=case):
                fake, raw_disp, _, _ = self._base_fake()
                fake.recv_queue = [
                    (raw_disp, False, 0),
                    (_pack_render(entry.RENDER_ENTER_RAW_RESET, 0, 1), False, 0),
                    (_pack_phase(entry.PHASE_PICKER, 1, 120_000_000_000), False, 0),
                ]
                state = {"cr": True, "resize": True, "full": False}
                sent: list[bytes] = []
                orig_send = fake.send_seqpacket

                def send(sock, data, _f=fake, _s=state, _r=reset, _a=after):
                    if data == cr_pkt and _s["cr"]:
                        # The qualifying CR blocks while the terminal grows, so it is held behind a RESIZE.
                        _s["cr"] = False
                        _f.winsize = (30, 100)
                        _f.signal_handlers[signal.SIGWINCH](signal.SIGWINCH, None)
                        return -1
                    if data == res_pkt and _s["resize"]:
                        # The RESIZE blocks too, and the reset becomes readable at the same moment.
                        _s["resize"], _s["full"] = False, True
                        _f.recv_queue.append((_r, False, 0))
                        return -1
                    n = orig_send(sock, data)
                    sent.append(data)
                    if data == ack_raw:
                        _f.tty_read_queue.append(b"\r")
                    elif data == ack_reset:
                        _f.recv_queue.extend([(r, False, 0) for r in _a] + [(entry.FINAL_REFUSED, False, 0)])
                    return n

                def poll(_f, fd_events, timeout_ms, _s=state):
                    # One wakeup with the reset readable and the send buffer still full.
                    if _s["full"] and _f._sock is not None:
                        _s["full"] = False
                        return {_f._sock.fileno(): select.POLLIN}
                    return None

                fake.send_seqpacket = send  # type: ignore[method-assign]
                fake.on_poll_fds = poll
                rc = entry.run_desktop_entry((), os_port=fake, lifecycle_driver=entry.run_interactive_client_session)
                self.assertEqual(rc, entry.EXIT_REFUSED)
                # The RESIZE keeps its priority, the held CR follows exactly once, and only then the reset ACK.
                ordered = [r for r in sent if r in (res_pkt, cr_pkt, ack_reset)]
                self.assertEqual(ordered, [res_pkt, cr_pkt, ack_reset])
                # Nothing is stranded: the next PHASE is accepted and the FINAL record is consumed.
                self.assertEqual(fake.recv_queue, [])

    def test_a_picker_barrier_reports_the_newest_size_before_its_cr(self):
        import select
        import signal
        from oc_providers import ordinary_desktop_entry as entry

        cr_pkt = entry.build_input_record(1, entry.INPUT_FLAG_SOLO_CR_QUIESCENT, b"\r")
        res_30 = entry.build_resize_record(1, 30, 100)
        res_35 = entry.build_resize_record(1, 35, 110)
        ack_raw = entry.build_render_ack_record(0, 1, 24, 80)
        ack_reset = entry.build_render_ack_record(1, 2, 35, 110)
        # A fitting composer display after the composer reset must be accepted, not refused.
        ack_display = entry.build_render_ack_record(2, 3, 35, 110)
        resets = {
            "exit_reset": (_pack_render(entry.RENDER_EXIT_RESET, 1, 2), [_pack_phase(entry.PHASE_DONE, 2, 5_000_000_000)]),
            "composer_reset": (
                _pack_render(entry.RENDER_COMPOSER_RESET, 1, 2),
                [
                    _pack_phase(entry.PHASE_COMPOSER, 2, 285_000_000_000),
                    _pack_render(entry.RENDER_TRUSTED, 2, 3, _build_trusted_frame(prompt=b"")),
                    _pack_render(entry.RENDER_EXIT_RESET, 2, 4),
                    _pack_phase(entry.PHASE_DONE, 3, 5_000_000_000),
                ],
            ),
        }
        # Where the newest size arrives inside the barrier drain, and the exact picker wire order it requires.
        schedules = {
            # A second SIGWINCH while the RESIZE is blocked: the stale 30x100 is never sent.
            "second_resize_while_resize_blocked": [res_35, cr_pkt, ack_reset],
            # The size changes while the CR's own retry is blocked inside the drain.
            "resize_while_cr_retry_blocked": [res_30, res_35, cr_pkt, ack_reset],
            # The same, with no SIGWINCH: the live size alone requires the newer RESIZE.
            "size_change_without_signal_on_cr_retry": [res_30, res_35, cr_pkt, ack_reset],
        }

        def grow(f, size, signalled=True):
            f.winsize = size
            if signalled:
                f.signal_handlers[signal.SIGWINCH](signal.SIGWINCH, None)

        for case, (reset, after) in resets.items():
            for schedule, expected in schedules.items():
                with self.subTest(case=case, schedule=schedule):
                    fake, raw_disp, _, _ = self._base_fake()
                    fake.recv_queue = [
                        (raw_disp, False, 0),
                        (_pack_render(entry.RENDER_ENTER_RAW_RESET, 0, 1), False, 0),
                        (_pack_phase(entry.PHASE_PICKER, 1, 120_000_000_000), False, 0),
                    ]
                    state = {"cr": 0, "resize": True, "full": False}
                    sent: list[bytes] = []
                    orig_send = fake.send_seqpacket

                    def send(sock, data, _f=fake, _s=state, _r=reset, _a=after, _k=schedule):
                        if data == cr_pkt and _s["cr"] == 0:
                            # The qualifying CR blocks while the terminal grows to 30x100.
                            _s["cr"] = 1
                            grow(_f, (30, 100))
                            return -1
                        if data == res_30 and _s["resize"]:
                            # The RESIZE blocks and the reset becomes readable (POLLIN alone).
                            _s["resize"], _s["full"] = False, True
                            _f.recv_queue.append((_r, False, 0))
                            if _k == "second_resize_while_resize_blocked":
                                grow(_f, (35, 110))
                            return -1
                        if data == cr_pkt and _s["cr"] == 1 and _k != "second_resize_while_resize_blocked":
                            # Inside the drain the CR blocks again, and the terminal grows meanwhile.
                            _s["cr"] = 2
                            grow(_f, (35, 110), signalled=_k == "resize_while_cr_retry_blocked")
                            return -1
                        n = orig_send(sock, data)
                        sent.append(data)
                        if data == cr_pkt:
                            _s["tty_at_cr"] = b"".join(_f.tty_writes)
                        if data == ack_raw:
                            _f.tty_read_queue.append(b"\r")
                        elif data == ack_reset:
                            _f.recv_queue.extend([(r, False, 0) for r in _a] + [(entry.FINAL_REFUSED, False, 0)])
                        return n

                    def poll(_f, fd_events, timeout_ms, _s=state):
                        # One wakeup with the reset readable and the send buffer still full.
                        if _s["full"] and _f._sock is not None:
                            _s["full"] = False
                            return {_f._sock.fileno(): select.POLLIN}
                        return None

                    fake.send_seqpacket = send  # type: ignore[method-assign]
                    fake.on_poll_fds = poll
                    rc = entry.run_desktop_entry((), os_port=fake, lifecycle_driver=entry.run_interactive_client_session)
                    self.assertEqual(rc, entry.EXIT_REFUSED)
                    # Every picker RESIZE is listed: the newest size precedes exactly one CR, the ACK is last,
                    # and no stale or duplicate RESIZE is sent.
                    picker = [r for r in sent if r[:2] == b"\x01\x15" or r in (cr_pkt, ack_reset)]
                    self.assertEqual(picker, expected)
                    # The CR is sent at the reset boundary, before this reset's bytes reach the terminal.
                    reset_bytes = entry.EXIT_RESET_BYTES if case == "exit_reset" else entry.ENTRY_RESET_BYTES
                    earlier = 0 if case == "exit_reset" else 1  # ENTER_RAW_RESET wrote the entry bytes once.
                    self.assertEqual(state["tty_at_cr"].count(reset_bytes), earlier)
                    self.assertEqual(b"".join(fake.tty_writes).count(reset_bytes), earlier + 1)
                    if case == "composer_reset":
                        # The surviving latch no longer refuses the first fitting composer display.
                        self.assertIn(ack_display, sent)
                        self.assertFalse(any(r[:2] == b"\x01\x15" and r[4:8] == b"\x00\x00\x00\x02" for r in sent))
                    # Nothing is stranded: every later record and the FINAL record are consumed.
                    self.assertEqual(fake.recv_queue, [])

    def test_a_composer_cr_held_at_a_decided_reset_gets_no_picker_resize(self):
        import select
        import signal
        from oc_providers import ordinary_desktop_entry as entry

        disp_frame = _build_trusted_frame(prompt=b"")
        cr_pkt = entry.build_input_record(2, entry.INPUT_FLAG_SOLO_CR_QUIESCENT, b"\r")
        ack3 = entry.build_render_ack_record(2, 3, 24, 80)
        ack4 = entry.build_render_ack_record(2, 4, 30, 100)
        resets = {
            "worker_reset": (
                _pack_render(entry.RENDER_WORKER_RESET, 2, 4),
                [
                    _pack_phase(entry.PHASE_WORKER_VIEW, 3, 60_000_000_000),
                    _pack_render(entry.RENDER_EXIT_RESET, 3, 5),
                    _pack_phase(entry.PHASE_DONE, 4, 5_000_000_000),
                ],
            ),
            "exit_reset": (_pack_render(entry.RENDER_EXIT_RESET, 2, 4), [_pack_phase(entry.PHASE_DONE, 3, 5_000_000_000)]),
        }
        for case, (reset, after) in resets.items():
            with self.subTest(case=case):
                fake, raw_disp, _, _ = self._base_fake()
                fake.recv_queue = [
                    (raw_disp, False, 0),
                    (_pack_render(entry.RENDER_ENTER_RAW_RESET, 0, 1), False, 0),
                    (_pack_phase(entry.PHASE_PICKER, 1, 120_000_000_000), False, 0),
                    (_pack_render(entry.RENDER_COMPOSER_RESET, 1, 2), False, 0),
                    (_pack_phase(entry.PHASE_COMPOSER, 2, 285_000_000_000), False, 0),
                    (_pack_render(entry.RENDER_TRUSTED, 2, 3, disp_frame), False, 0),
                ]
                state = {"cr": 2, "full": False}
                sent: list[bytes] = []
                orig_send = fake.send_seqpacket

                def send(sock, data, _f=fake, _s=state, _r=reset, _a=after):
                    if data == cr_pkt and _s["cr"]:
                        _s["cr"] -= 1
                        if _s["cr"]:
                            # The composer's qualifying CR blocks while the reset becomes readable.
                            _s["full"] = True
                            _f.recv_queue.append((_r, False, 0))
                        else:
                            # It blocks again inside the decided reset's drain, as the terminal grows.
                            _f.winsize = (30, 100)
                            _f.signal_handlers[signal.SIGWINCH](signal.SIGWINCH, None)
                        return -1
                    n = orig_send(sock, data)
                    sent.append(data)
                    if data == ack3:
                        _f.tty_read_queue.append(b"\r")
                    elif data == ack4:
                        _f.recv_queue.extend([(r, False, 0) for r in _a] + [(entry.FINAL_REFUSED, False, 0)])
                    return n

                def poll(_f, fd_events, timeout_ms, _s=state):
                    if _s["full"] and _f._sock is not None:
                        _s["full"] = False
                        return {_f._sock.fileno(): select.POLLIN}
                    return None

                fake.send_seqpacket = send  # type: ignore[method-assign]
                fake.on_poll_fds = poll
                rc = entry.run_desktop_entry((), os_port=fake, lifecycle_driver=entry.run_interactive_client_session)
                self.assertEqual(rc, entry.EXIT_REFUSED)
                # The picker rule does not apply here: the CR goes first, the resize is reported only by the
                # reset's ACK, and no RESIZE is sent.
                self.assertEqual([r for r in sent if r[:2] == b"\x01\x15" or r in (cr_pkt, ack4)], [cr_pkt, ack4])
                self.assertEqual(fake.recv_queue, [])

    def test_composer_input_held_at_a_reset_precedes_it_through_a_resize(self):
        import select
        import signal
        from oc_providers import ordinary_desktop_entry as entry

        disp_frame = _build_trusted_frame(prompt=b"")
        input_pkt = entry.build_input_record(2, entry.INPUT_FLAG_NONE, b"\x1b[")
        ack3 = entry.build_render_ack_record(2, 3, 24, 80)
        ack4 = entry.build_render_ack_record(2, 4, 30, 100)
        done3 = _pack_phase(entry.PHASE_DONE, 3, 5_000_000_000)
        resets = {
            "worker_reset": (
                _pack_render(entry.RENDER_WORKER_RESET, 2, 4),
                [
                    _pack_phase(entry.PHASE_WORKER_VIEW, 3, 60_000_000_000),
                    _pack_render(entry.RENDER_EXIT_RESET, 3, 5),
                    _pack_phase(entry.PHASE_DONE, 4, 5_000_000_000),
                ],
            ),
            "exit_reset": (_pack_render(entry.RENDER_EXIT_RESET, 2, 4), [done3]),
        }
        # Where the terminal grows: while the held INPUT is still blocked at the reset boundary, while
        # the reset bytes are written, while the output drains, and (EXIT_RESET only) while restored.
        moments = {
            "worker_reset": ("boundary", "reset", "drain"),
            "exit_reset": ("boundary", "reset", "drain", "restore"),
        }
        for case, (reset, after) in resets.items():
            for moment in moments[case]:
                with self.subTest(case=case, moment=moment):
                    fake, raw_disp, _, _ = self._base_fake()
                    fake.recv_queue = [
                        (raw_disp, False, 0),
                        (_pack_render(entry.RENDER_ENTER_RAW_RESET, 0, 1), False, 0),
                        (_pack_phase(entry.PHASE_PICKER, 1, 120_000_000_000), False, 0),
                        (_pack_render(entry.RENDER_COMPOSER_RESET, 1, 2), False, 0),
                        (_pack_phase(entry.PHASE_COMPOSER, 2, 285_000_000_000), False, 0),
                        (_pack_render(entry.RENDER_TRUSTED, 2, 3, disp_frame), False, 0),
                    ]
                    state = {
                        "input": 2 if moment == "boundary" else 1,
                        "full": False,
                        "armed": False,
                        "reset": False,
                        "grown": False,
                    }
                    sent: list[bytes] = []
                    orig_send = fake.send_seqpacket
                    orig_ioctl = fake.ioctl_int

                    def grow(_f, _s=state):
                        if _s["reset"] and not _s["grown"]:
                            _s["grown"] = True
                            _f.winsize = (30, 100)
                            _f.signal_handlers[signal.SIGWINCH](signal.SIGWINCH, None)

                    def send(sock, data, _f=fake, _s=state, _r=reset, _a=after):
                        if data == input_pkt and _s["input"]:
                            _s["input"] -= 1
                            if not _s["full"] and not _s["reset"]:
                                # The INPUT blocks while the reset becomes readable.
                                _s["full"], _s["reset"] = True, True
                                _f.recv_queue.append((_r, False, 0))
                            else:
                                # It blocks again inside the reset's own drain, as the terminal grows.
                                grow(_f)
                            return -1
                        n = orig_send(sock, data)
                        sent.append(data)
                        if data == ack3:
                            _s["armed"] = True
                            _f.tty_read_queue.append(b"\x1b[")
                        elif data == ack4:
                            _f.recv_queue.extend([(r, False, 0) for r in _a] + [(entry.FINAL_REFUSED, False, 0)])
                        return n

                    def tty_write(_f, raw, _s=state, _m=moment):
                        # Only the reset under test: the earlier COMPOSER_RESET writes the same bytes.
                        if _s["armed"] and _m == "reset" and raw in (entry.ENTRY_RESET_BYTES, entry.EXIT_RESET_BYTES):
                            grow(_f)

                    def ioctl(fd, request, _f=fake, _m=moment):
                        if _m == "drain" and request == entry.TIOCOUTQ:
                            grow(_f)
                        return orig_ioctl(fd, request)

                    def tcsetattr(_f, _fd, _attrs, _m=moment):
                        if _m == "restore":
                            grow(_f)

                    def poll(_f, fd_events, timeout_ms, _s=state):
                        # One wakeup with the reset readable and the send buffer still full.
                        if _s["full"] and _f._sock is not None:
                            _s["full"] = False
                            return {_f._sock.fileno(): select.POLLIN}
                        return None

                    fake.send_seqpacket = send  # type: ignore[method-assign]
                    fake.ioctl_int = ioctl  # type: ignore[method-assign]
                    fake.on_tty_write = tty_write
                    fake.on_tcsetattr = tcsetattr
                    fake.on_poll_fds = poll
                    rc = entry.run_desktop_entry(
                        (), os_port=fake, lifecycle_driver=entry.run_interactive_client_session
                    )
                    self.assertEqual(rc, entry.EXIT_REFUSED)
                    self.assertTrue(state["grown"])
                    # The held INPUT is sent once, before the reset ACK, which reports the new size.
                    ordered = [r for r in sent if r in (input_pkt, ack4) or r[:2] == b"\x01\x15"]
                    self.assertEqual(ordered, [input_pkt, ack4])
                    # No RESIZE after the reset, nothing discarded, and the next phase is accepted.
                    self.assertFalse(any(r[:2] == b"\x01\x15" for r in sent))
                    self.assertEqual(fake.recv_queue, [])

    def test_composer_frame_drain_still_refuses_a_resize_before_held_input(self):
        """Control for the default drain: before a COMPOSER frame, a resize discards held INPUT."""
        import select
        import signal
        from oc_providers import ordinary_desktop_entry as entry

        disp_frame = _build_trusted_frame(prompt=b"")
        input_pkt = entry.build_input_record(2, entry.INPUT_FLAG_NONE, b"\x1b[")
        ack3 = entry.build_render_ack_record(2, 3, 24, 80)
        fake, raw_disp, _, _ = self._base_fake()
        fake.recv_queue = [
            (raw_disp, False, 0),
            (_pack_render(entry.RENDER_ENTER_RAW_RESET, 0, 1), False, 0),
            (_pack_phase(entry.PHASE_PICKER, 1, 120_000_000_000), False, 0),
            (_pack_render(entry.RENDER_COMPOSER_RESET, 1, 2), False, 0),
            (_pack_phase(entry.PHASE_COMPOSER, 2, 285_000_000_000), False, 0),
            (_pack_render(entry.RENDER_TRUSTED, 2, 3, disp_frame), False, 0),
        ]
        state = {"blocks": 0, "full": False}
        sent: list[bytes] = []
        orig_send = fake.send_seqpacket

        def send(sock, data, _f=fake, _s=state):
            if data == input_pkt and _s["blocks"] < 2:
                _s["blocks"] += 1
                if _s["blocks"] == 1:
                    # The INPUT blocks while the next frame becomes readable.
                    _s["full"] = True
                    _f.recv_queue.append((_pack_render(entry.RENDER_TRUSTED, 2, 4, disp_frame), False, 0))
                else:
                    # It blocks again inside that frame's drain, as the terminal grows.
                    _f.winsize = (30, 100)
                    _f.signal_handlers[signal.SIGWINCH](signal.SIGWINCH, None)
                return -1
            n = orig_send(sock, data)
            sent.append(data)
            if data == ack3:
                _f.tty_read_queue.append(b"\x1b[")
            return n

        def poll(_f, fd_events, timeout_ms, _s=state):
            if _s["full"] and _f._sock is not None:
                _s["full"] = False
                return {_f._sock.fileno(): select.POLLIN}
            return None

        fake.send_seqpacket = send  # type: ignore[method-assign]
        fake.on_poll_fds = poll
        rc = entry.run_desktop_entry((), os_port=fake, lifecycle_driver=entry.run_interactive_client_session)
        self.assertEqual(rc, entry.EXIT_REFUSED)
        self.assertEqual(state["blocks"], 2)
        # One newest-size RESIZE, then the local refusal. The held INPUT is never sent.
        self.assertNotIn(input_pkt, sent)
        self.assertEqual(sent[-1], entry.build_resize_record(2, 30, 100))
        self.assertEqual(sum(1 for r in sent if r[:2] == b"\x01\x15"), 1)

    def test_resize_priority_picker_composer_and_sigwinch_guard_controls(self):
        import signal
        from oc_providers import ordinary_desktop_entry as entry

        disp_frame = _build_trusted_frame(prompt=b"")
        tag = b"[r=1 g=1 sha256=" + (b"c" * 64) + b"]"
        draft_frame = _build_trusted_frame(prompt=b"Reply with exactly: ok", tag=tag)

        # 1. Blocked, ignored, or replaced SIGWINCH handler refused.
        for bad_winch in ("blocked", "ignored", "replaced"):
            fake_w, raw_disp, _, _ = self._base_fake()
            fake_w.recv_queue = [(raw_disp, False, 0)]
            if bad_winch == "blocked":
                fake_w.blocked_signals = {signal.SIGWINCH}
                self.assertEqual(entry.run_desktop_entry((), os_port=fake_w), entry.EXIT_REFUSED)
            elif bad_winch == "ignored":
                fake_w.signal_handlers[signal.SIGWINCH] = signal.SIG_IGN
                self.assertEqual(entry.run_desktop_entry((), os_port=fake_w), entry.EXIT_REFUSED)
            else:
                def hijack_winch(chan, _term, _f=fake_w):
                    _f.signal_handlers[signal.SIGWINCH] = lambda _s, _fr: None
                    chan.signals.check()
                    return None
                self.assertEqual(
                    entry.run_desktop_entry((), os_port=fake_w, lifecycle_driver=hijack_winch),
                    entry.EXIT_REFUSED,
                )

        # 2. PICKER 24x80 -> 30x100 with qualifying CR blocked on EAGAIN, plus newer SIGWINCH
        #    while RESIZE is blocked on EAGAIN (30x100 -> 35x110): newest RESIZE sent first,
        #    then qualifying CR sent EXACTLY ONCE with zero duplicate RESIZE.
        fake_p, raw_disp, _, _ = self._base_fake()
        fake_p.recv_queue = [
            (raw_disp, False, 0),
            (_pack_render(entry.RENDER_ENTER_RAW_RESET, 0, 1), False, 0),
            (_pack_phase(entry.PHASE_PICKER, 1, 120_000_000_000), False, 0),
        ]
        cr_pkt = entry.build_input_record(1, entry.INPUT_FLAG_SOLO_CR_QUIESCENT, b"\r")
        res1 = entry.build_resize_record(1, 30, 100)
        res2 = entry.build_resize_record(1, 35, 110)
        cr_blocked_once = True
        res_blocked_once = True
        orig_p_send = fake_p.send_seqpacket

        def picker_send(sock, data):
            nonlocal cr_blocked_once, res_blocked_once
            if data == cr_pkt and cr_blocked_once:
                cr_blocked_once = False
                # Size changes to 30x100 while CR is blocked on EAGAIN!
                fake_p.winsize = (30, 100)
                fake_p.signal_handlers[signal.SIGWINCH](signal.SIGWINCH, None)
                return -1
            if data == res1 and res_blocked_once:
                res_blocked_once = False
                # Newer SIGWINCH arrives while RESIZE(30,100) is blocked on EAGAIN!
                fake_p.winsize = (35, 110)
                fake_p.signal_handlers[signal.SIGWINCH](signal.SIGWINCH, None)
                return -1
            n = orig_p_send(sock, data)
            if data == entry.build_render_ack_record(0, 1, 24, 80):
                fake_p.tty_read_queue.append(b"\r")
            elif data == cr_pkt:
                fake_p.recv_queue.extend(
                    [
                        (_pack_render(entry.RENDER_EXIT_RESET, 1, 2), False, 0),
                        (_pack_phase(entry.PHASE_DONE, 2, 5_000_000_000), False, 0),
                        (entry.FINAL_REFUSED, False, 0),
                    ]
                )
            return n

        fake_p.send_seqpacket = picker_send  # type: ignore[method-assign]
        self.assertEqual(
            entry.run_desktop_entry(
                (), os_port=fake_p, lifecycle_driver=entry.run_interactive_client_session
            ),
            entry.EXIT_REFUSED,
        )
        resizes = [r for r in fake_p.sent_records if r[:2] == b"\x01\x15"]
        crs = [r for r in fake_p.sent_records if r == cr_pkt]
        self.assertEqual(resizes, [res2])
        self.assertEqual(len(crs), 1)
        self.assertLess(fake_p.sent_records.index(res2), fake_p.sent_records.index(cr_pkt))

        # 3. COMPOSER resize cases:
        #    (a) latched SIGWINCH with CR ready (even back to identical 24x80!) -> 1 RESIZE, no CR, local refusal;
        #    (b) tagged RENDER_ACK blocked on EAGAIN when SIGWINCH latches -> stale ACK abandoned, 1 RESIZE, local refusal;
        #    (c) size change between write and ACK -> 1 RESIZE, no ACK, local refusal;
        #    (d) COMPOSER RESIZE blocked on EAGAIN until deadline -> local refusal, zero RESIZE sent.
        for comp_case in (
            "same_size_latch",
            "blocked_tagged_ack",
            "post_write_shrink",
            "post_write_sigwinch_same_size",
            "pre_display_sigwinch",
            "resize_eagain_timeout",
        ):
            with self.subTest(case=comp_case):
                fake_c, raw_disp, _, _ = self._base_fake()
                fake_c.recv_queue = [
                    (raw_disp, False, 0),
                    (_pack_render(entry.RENDER_ENTER_RAW_RESET, 0, 1), False, 0),
                    (_pack_phase(entry.PHASE_PICKER, 1, 120_000_000_000), False, 0),
                    (_pack_render(entry.RENDER_COMPOSER_RESET, 1, 2), False, 0),
                    (_pack_phase(entry.PHASE_COMPOSER, 2, 5_000_000_000), False, 0),
                    (_pack_render(entry.RENDER_TRUSTED, 2, 3, disp_frame), False, 0),
                ]
                orig_c_send = fake_c.send_seqpacket
                orig_c_write = fake_c.write_fd
                ack_blocked = True

                def comp_send(sock, data, _cc=comp_case, _f=fake_c, _orig=orig_c_send):
                    nonlocal ack_blocked
                    if _cc == "blocked_tagged_ack" and data == entry.build_render_ack_record(2, 4, 24, 80) and ack_blocked:
                        ack_blocked = False
                        _f.winsize = (20, 70)
                        _f.signal_handlers[signal.SIGWINCH](signal.SIGWINCH, None)
                        return -1
                    if _cc == "resize_eagain_timeout" and data[:2] == b"\x01\x15":
                        _f.time_step_ns = 3_000_000_000
                        return -1
                    n = _orig(sock, data)
                    if _cc == "pre_display_sigwinch" and data == entry.build_render_ack_record(1, 2, 24, 80):
                        _f.signal_handlers[signal.SIGWINCH](signal.SIGWINCH, None)
                    if data == entry.build_render_ack_record(2, 3, 24, 80):
                        if _cc == "same_size_latch":
                            # Resize and back to identical (24, 80) + CR ready in same step!
                            _f.signal_handlers[signal.SIGWINCH](signal.SIGWINCH, None)
                            _f.tty_read_queue.append(b"\r")
                        elif _cc in ("blocked_tagged_ack", "post_write_shrink", "post_write_sigwinch_same_size"):
                            _f.recv_queue.append((_pack_render(entry.RENDER_TRUSTED, 2, 4, draft_frame), False, 0))
                        elif _cc == "resize_eagain_timeout":
                            _f.signal_handlers[signal.SIGWINCH](signal.SIGWINCH, None)
                    return n

                def comp_write(fd, data, _cc=comp_case, _f=fake_c, _orig=orig_c_write):
                    n = _orig(fd, data)
                    if _cc == "post_write_shrink" and bytes(data) == draft_frame:
                        _f.winsize = (20, 70)
                    elif _cc == "post_write_sigwinch_same_size" and bytes(data) == draft_frame:
                        _f.signal_handlers[signal.SIGWINCH](signal.SIGWINCH, None)
                    return n

                fake_c.send_seqpacket = comp_send  # type: ignore[method-assign]
                fake_c.write_fd = comp_write  # type: ignore[method-assign]
                out_c = entry.DesktopEntryOutcome()
                self.assertEqual(
                    entry.run_desktop_entry(
                        (),
                        os_port=fake_c,
                        lifecycle_driver=entry.run_interactive_client_session,
                        outcome=out_c,
                    ),
                    entry.EXIT_REFUSED,
                )
                res_list = [r for r in fake_c.sent_records if r[:2] == b"\x01\x15"]
                if comp_case == "resize_eagain_timeout":
                    self.assertEqual(res_list, [])
                else:
                    # EXACTLY ONE RESIZE sent, then local refusal (channel closed first, no repeat, no CR/ACK)!
                    self.assertEqual(len(res_list), 1)
                self.assertNotIn(entry.build_render_ack_record(2, 4, 24, 80), fake_c.sent_records)
                self.assertNotIn(
                    entry.build_input_record(2, entry.INPUT_FLAG_SOLO_CR_QUIESCENT, b"\r"),
                    fake_c.sent_records,
                )
                self.assertEqual(out_c.restore_outcome, "done")
                self.assertEqual(fake_c.open_fds, {0, 1, 2})

    def test_post_final_status_defer_raise_closes_and_irreversible_boundary(self):
        import select
        import signal
        from oc_providers import ordinary_desktop_entry as entry

        # 1. Interruption inside channel.close() and inside proc.close(), for BOTH FINAL_COMPLETED and FINAL_REFUSED:
        #    each close completes once inside defer_raise(), latched signal fails step -> 128+sig, NO status, no leak.
        for final_pkt in (entry.FINAL_COMPLETED, entry.FINAL_REFUSED):
            for where in ("chan_close_sig", "proc_close_sig", "chan_close_false", "proc_close_false"):
                with self.subTest(final=final_pkt, where=where):
                    fake, raw_disp, _, _ = self._base_fake()
                    fake.recv_queue = [(raw_disp, False, 0), (final_pkt, False, 0), (b"", False, 0)]
                    fake.queued_poll_event = select.POLLIN | select.POLLHUP
                    if where == "chan_close_sig":
                        fake.on_close_socket = lambda os_obj: os_obj.signal_handlers[signal.SIGTERM](
                            signal.SIGTERM, None
                        )
                    elif where == "chan_close_false":
                        fake.close_socket_ok = False
                    elif where == "proc_close_sig":
                        orig_open_s = fake.open_path
                        primary_proc_fd: list[int] = []

                        def track_proc_fd(name, flags, *, dir_fd=None, _orig=orig_open_s, _p=primary_proc_fd):
                            fd = _orig(name, flags, dir_fd=dir_fd)
                            if name == "/proc" and dir_fd is None and not (flags & entry.os.O_PATH):
                                _p.append(fd)
                            return fd

                        orig_close_fd = fake.close_fd

                        def sig_on_proc_close(fd, _orig=orig_close_fd, _f=fake, _p=primary_proc_fd):
                            ok = _orig(fd)
                            if _p and fd == _p[0]:
                                _f.signal_handlers[signal.SIGTERM](signal.SIGTERM, None)
                            return ok

                        fake.open_path = track_proc_fd  # type: ignore[method-assign]
                        fake.close_fd = sig_on_proc_close  # type: ignore[method-assign]
                    elif where == "proc_close_false":
                        orig_open = fake.open_path

                        def mark_proc_fail(name, flags, *, dir_fd=None, _orig=orig_open, _f=fake):
                            fd = _orig(name, flags, dir_fd=dir_fd)
                            if name == "/proc" and dir_fd is None and not (flags & entry.os.O_PATH):
                                _f.close_fd_fail_set.add(fd)
                            return fd

                        fake.open_path = mark_proc_fail  # type: ignore[method-assign]

                    out = entry.DesktopEntryOutcome()
                    rc = entry.run_desktop_entry(
                        (),
                        os_port=fake,
                        lifecycle_driver=lambda ch, tm, _f=fake: DesktopEntryLifecycleAndNegativesTests._complete_interactive_stub(
                            ch, tm, _f.time_ns + 1_000_000_000
                        ),
                        outcome=out,
                    )
                    if where.endswith("_sig"):
                        self.assertEqual(rc, 128 + signal.SIGTERM)
                    else:
                        self.assertEqual(rc, entry.EXIT_REFUSED)
                        self.assertTrue(out.close_failed)
                    written = b"".join(fake.tty_writes)
                    self.assertNotIn(entry.STATUS_DELIVERED_BYTES, written)
                    self.assertNotIn(entry.STATUS_REFUSED_BYTES, written)
                    self.assertEqual(fake.socket_closes, 1)
                    self.assertEqual(fake.open_fds, {0, 1, 2})

        # 2. Signal latched right BEFORE freeze_exit (inside defer_raise) -> 128+sig, NO status;
        #    signal AFTER freeze_exit (during status write) -> locked code unchanged, status written!
        fake_pre, raw_disp, _, _ = self._base_fake()
        fake_pre.recv_queue = [(raw_disp, False, 0), (entry.FINAL_COMPLETED, False, 0)]
        orig_freeze = entry._SignalGuard.freeze_exit

        def latch_just_before_lock(self_sig, rc):
            with self_sig.defer_raise():
                self_sig._on_signal(signal.SIGHUP, None)
            return orig_freeze(self_sig, rc)

        out_pre = entry.DesktopEntryOutcome()
        with patch.object(entry._SignalGuard, "freeze_exit", latch_just_before_lock):
            rc_pre = entry.run_desktop_entry(
                (),
                os_port=fake_pre,
                lifecycle_driver=lambda ch, tm: DesktopEntryLifecycleAndNegativesTests._complete_interactive_stub(
                    ch, tm, fake_pre.time_ns + 1_000_000_000
                ),
                outcome=out_pre,
            )
        self.assertEqual(rc_pre, 128 + signal.SIGHUP)
        self.assertNotIn(entry.STATUS_DELIVERED_BYTES, b"".join(fake_pre.tty_writes))

        # 3. Failed status write and failed terminal close AFTER freeze_exit: recorded, locked code unchanged (0).
        fake_post, raw_disp, _, _ = self._base_fake()
        fake_post.recv_queue = [(raw_disp, False, 0), (entry.FINAL_COMPLETED, False, 0)]

        def fail_status_write(os_obj, raw):
            if raw == entry.STATUS_DELIVERED_BYTES:
                os_obj.signal_handlers[signal.SIGTERM](signal.SIGTERM, None)
                raise entry.DesktopEntryRefused()

        fake_post.on_tty_write = fail_status_write
        orig_open_p = fake_post.open_path

        def mark_tty_close_fail(name, flags, *, dir_fd=None):
            fd = orig_open_p(name, flags, dir_fd=dir_fd)
            if name == "tty":
                fake_post.close_fd_fail_set.add(fd)
            return fd

        fake_post.open_path = mark_tty_close_fail  # type: ignore[method-assign]
        out_post = entry.DesktopEntryOutcome()
        rc_post = entry.run_desktop_entry(
            (),
            os_port=fake_post,
            lifecycle_driver=lambda ch, tm: DesktopEntryLifecycleAndNegativesTests._complete_interactive_stub(
                ch, tm, fake_post.time_ns + 1_000_000_000
            ),
            outcome=out_post,
        )
        self.assertEqual(rc_post, entry.EXIT_OK)
        self.assertTrue(out_post.status_write_failed)
        self.assertTrue(out_post.terminal_close_failed)
        self.assertEqual(fake_post.open_fds, {0, 1, 2})

    def test_interactive_negative_protocol_wakeup_and_close_edge_coverage(self):
        import select
        import signal
        from oc_providers import ordinary_desktop_entry as entry

        # 1. Wakeup pipe install/restore edge paths (pipe_fail, set_wakeup_fail, fatal BaseException in _close_wakeup_pipe).
        fake_wp, raw_disp, _, _ = self._base_fake()
        fake_wp.pipe_fail = True
        self.assertEqual(entry.run_desktop_entry((), os_port=fake_wp), entry.EXIT_REFUSED)
        self.assertEqual(fake_wp.open_fds, {0, 1, 2})

        fake_ws, _, _, _ = self._base_fake()
        fake_ws.set_wakeup_fail = True
        self.assertEqual(entry.run_desktop_entry((), os_port=fake_ws), entry.EXIT_REFUSED)
        self.assertEqual(fake_ws.open_fds, {0, 1, 2})

        fake_wf, _, _, _ = self._base_fake()
        guard_wf = entry._SignalGuard(fake_wf)
        guard_wf.install()
        fake_wf.wakeup_reads = [b"\x1c", None]
        guard_wf.drain_wakeup()
        with patch.object(fake_wf, "set_wakeup_fd", side_effect=KeyboardInterrupt):
            guard_wf.restore()
        self.assertEqual(guard_wf.first_signal, signal.SIGINT)
        self.assertEqual(fake_wf.open_fds, {0, 1, 2})

        fake_wf2, _, _, _ = self._base_fake()
        guard_wf2 = entry._SignalGuard(fake_wf2)
        guard_wf2.install()
        with patch.object(fake_wf2, "set_wakeup_fd", side_effect=SystemExit(77)):
            with self.assertRaises(SystemExit) as caught_wf2:
                guard_wf2.restore()
            self.assertEqual(caught_wf2.exception.code, 77)
        self.assertEqual(fake_wf2.signal_handlers[signal.SIGWINCH], signal.SIG_DFL)

        # 2. Stalled first PHASE (startup 5s expiry), wrong seq, POLLHUP without POLLIN,
        #    settle discard + EOF, deferred CR flushed at COMPOSER_RESET, and DesktopInteractionClient fatal close paths.
        fake_st, raw_disp, _, _ = self._base_fake()
        fake_st.time_step_ns = 3_000_000_000
        fake_st.recv_queue = [(raw_disp, False, 0)]
        self.assertEqual(
            entry.run_desktop_entry(
                (), os_port=fake_st, lifecycle_driver=entry.run_interactive_client_session
            ),
            entry.EXIT_REFUSED,
        )

        # Settle window reads cooked bytes and discards them; then POLLHUP without POLLIN refuses.
        fake_settle, raw_disp, _, _ = self._base_fake()
        fake_settle.recv_queue = [
            (raw_disp, False, 0),
            (_pack_render(entry.RENDER_ENTER_RAW_RESET, 0, 1), False, 0),
            (_pack_phase(entry.PHASE_PICKER, 1, 120_000_000_000), False, 0),
        ]
        fake_settle.tiocoutq_seq = [4, 0]  # exercises multi-step TIOCOUTQ drain!
        fake_settle.tty_read_queue = [b"cooked-noise", None]
        fake_settle.send_steps = [3, 66, -1, 16]  # exercises EAGAIN retry on _send_ack_blocking!
        poll_hits = 0

        def poll_then_hup(os_obj, fd_events, timeout_ms):
            nonlocal poll_hits
            if os_obj._sock is not None and any(fd == os_obj._sock.fileno() and (ev & select.POLLIN) for fd, ev in fd_events):
                if not os_obj.recv_queue:
                    poll_hits += 1
                    if poll_hits == 1:
                        return {os_obj._sock.fileno(): select.POLLIN}  # EAGAIN None recv branch
                    return {os_obj._sock.fileno(): select.POLLHUP}  # HUP without POLLIN -> refuse
            return None

        fake_settle.on_poll_fds = poll_then_hup
        self.assertEqual(
            entry.run_desktop_entry(
                (), os_port=fake_settle, lifecycle_driver=entry.run_interactive_client_session
            ),
            entry.EXIT_REFUSED,
        )
        self.assertEqual(fake_settle.open_fds, {0, 1, 2})

        # Interactive TTY read EAGAIN (None), write_all_bounded EAGAIN + empty poll, and DesktopInteractionClient close error branches.
        fake_cl, raw_disp, _, _ = self._base_fake()
        fake_cl.recv_queue = [(raw_disp, False, 0)]
        clock = entry._MonotonicClock(fake_cl.boottime_ns)
        sig = entry._SignalGuard(fake_cl)
        sig.install()
        proc = entry._ProcAnchor.open(fake_cl)
        anchor = entry.read_anchored_static_anchor(fake_cl, proc)
        term = entry._TerminalSession.open(fake_cl, proc, clock, sig)
        chan = entry.DesktopChannel.connect(
            fake_cl, proc, clock, sig, anchor, term, fake_cl.time_ns + entry.BOOTSTRAP_BUDGET_NS
        )
        cl = entry.DesktopInteractionClient(chan, term)
        with patch.object(term, "restore_teardown", side_effect=RuntimeError("td")):
            with self.assertRaises(RuntimeError):
                cl.close()
        proc.close()
        sig.restore()
        self.assertEqual(fake_cl.open_fds, {0, 1, 2})

        fake_cl2, raw_disp, _, _ = self._base_fake()
        fake_cl2.recv_queue = [(raw_disp, False, 0)]
        clock2 = entry._MonotonicClock(fake_cl2.boottime_ns)
        sig2 = entry._SignalGuard(fake_cl2)
        sig2.install()
        proc2 = entry._ProcAnchor.open(fake_cl2)
        anchor2 = entry.read_anchored_static_anchor(fake_cl2, proc2)
        term2 = entry._TerminalSession.open(fake_cl2, proc2, clock2, sig2)
        chan2 = entry.DesktopChannel.connect(
            fake_cl2, proc2, clock2, sig2, anchor2, term2, fake_cl2.time_ns + entry.BOOTSTRAP_BUDGET_NS
        )
        cl2 = entry.DesktopInteractionClient(chan2, term2)
        with patch.object(term2, "restore_teardown", side_effect=SystemExit(99)):
            with self.assertRaises(SystemExit):
                cl2.close()
        proc2.close()
        sig2.restore()
        self.assertEqual(fake_cl2.open_fds, {0, 1, 2})

        # 3. Remaining interactive edge branches:
        #    - write_all_bounded ready==0 & step==-1;
        #    - outcome sync when failing before terminal open;
        #    - PICKER immediate resize, deferred CR at COMPOSER_RESET + EAGAIN in _flush_pending_input_before_barrier,
        #      PICKER CR arriving while resize needed, PICKER deferred CR EAGAIN, RESIZE POLLOUT EAGAIN without new SIGWINCH,
        #      non-CR pending input in PICKER, tty read_fd returning None, non-POLLIN tty event.
        fake_early = _FakeDesktopOS()
        fake_early.close_range_fail = True
        out_early = entry.DesktopEntryOutcome()
        self.assertEqual(entry.run_desktop_entry((), os_port=fake_early, outcome=out_early), entry.EXIT_REFUSED)
        self.assertIsNone(out_early.restore_outcome)

        fake_wb, raw_disp, _, _ = self._base_fake()
        fake_wb.recv_queue = [
            (raw_disp, False, 0),
            (_pack_render(entry.RENDER_ENTER_RAW_RESET, 0, 1), False, 0),
            (_pack_phase(entry.PHASE_PICKER, 1, 120_000_000_000), False, 0),
        ]
        wb_ready_zero_done = False
        orig_wb_write = fake_wb.write_fd
        wb_eagain_done = False

        def wb_poll(os_obj, fd_events, timeout_ms):
            nonlocal wb_ready_zero_done
            if (
                not wb_ready_zero_done
                and os_obj.tty_fd_num is not None
                and any(fd == os_obj.tty_fd_num and (ev & select.POLLOUT) for fd, ev in fd_events)
            ):
                wb_ready_zero_done = True
                return {}  # ready == 0 branch in write_all_bounded
            return None

        def wb_write(fd, data):
            nonlocal wb_eagain_done
            if not wb_eagain_done and bytes(data) == entry.ENTRY_RESET_BYTES:
                wb_eagain_done = True
                return -1  # step == -1 branch in write_all_bounded
            return orig_wb_write(fd, data)

        fake_wb.on_poll_fds = wb_poll
        fake_wb.write_fd = wb_write  # type: ignore[method-assign]
        # After PHASE(PICKER): immediate resize (24x80 -> 26x90), then CR while resize needed (26x90 -> 28x92),
        # RESIZE hits EAGAIN once (stays EAGAIN without new SIGWINCH on POLLOUT once, then sends),
        # deferred CR hits EAGAIN once, then sends, then non-CR pending input in PICKER hits EAGAIN
        # right before COMPOSER_RESET, then COMPOSER_RESET flushes pending input across EAGAIN!
        wb_step = 0
        res_28_eagain = 2
        cr_eagain_after_res = True
        noncr_eagain = 2
        orig_wb_send = fake_wb.send_seqpacket

        def wb_send(sock, data):
            nonlocal wb_step, res_28_eagain, cr_eagain_after_res, noncr_eagain
            if data == entry.build_resize_record(1, 28, 92) and res_28_eagain > 0:
                res_28_eagain -= 1
                return -1
            if data == entry.build_input_record(1, entry.INPUT_FLAG_SOLO_CR_QUIESCENT, b"\r") and cr_eagain_after_res:
                cr_eagain_after_res = False
                return -1
            if data == entry.build_input_record(1, entry.INPUT_FLAG_NONE, b"a") and noncr_eagain > 0:
                noncr_eagain -= 1
                if noncr_eagain == 1:
                    fake_wb.recv_queue.append((_pack_render(entry.RENDER_COMPOSER_RESET, 1, 2), False, 0))
                return -1
            n = orig_wb_send(sock, data)
            if wb_step == 0 and data == entry.build_render_ack_record(0, 1, 24, 80):
                wb_step = 1
                fake_wb.winsize = (26, 90)
                fake_wb.signal_handlers[signal.SIGWINCH](signal.SIGWINCH, None)
            elif wb_step == 1 and data == entry.build_resize_record(1, 26, 90):
                wb_step = 2
                # Queue None (EAGAIN read) then CR with changed winsize so _handle_tty_input hits deferred CR path!
                fake_wb.tty_read_queue.extend([None, b"\r"])
                orig_read_wb = fake_wb.read_fd

                def read_and_resize(fd, max_b):
                    res = orig_read_wb(fd, max_b)
                    if res == b"\r":
                        fake_wb.winsize = (28, 92)
                    return res

                fake_wb.read_fd = read_and_resize  # type: ignore[method-assign]
            elif wb_step == 2 and data == entry.build_input_record(1, entry.INPUT_FLAG_SOLO_CR_QUIESCENT, b"\r"):
                wb_step = 3
                fake_wb.tty_read_queue.append(b"a")
            elif wb_step == 3 and data == entry.build_render_ack_record(1, 2, 28, 92):
                wb_step = 4
                fake_wb.recv_queue.extend(
                    [
                        (_pack_phase(entry.PHASE_COMPOSER, 2, 285_000_000_000), False, 0),
                        (_pack_render(entry.RENDER_EXIT_RESET, 2, 3), False, 0),
                        (_pack_phase(entry.PHASE_DONE, 3, 5_000_000_000), False, 0),
                        (entry.FINAL_REFUSED, False, 0),
                    ]
                )
            return n

        fake_wb.send_seqpacket = wb_send  # type: ignore[method-assign]
        self.assertEqual(
            entry.run_desktop_entry(
                (), os_port=fake_wb, lifecycle_driver=entry.run_interactive_client_session
            ),
            entry.EXIT_REFUSED,
        )
        self.assertIn(entry.build_input_record(1, entry.INPUT_FLAG_NONE, b"a"), fake_wb.sent_records)

        # Also exercise deferred CR + pending RESIZE flushed at COMPOSER_RESET, and tty_ev == 0 on _dispatch_tty_event.
        fake_def, raw_disp, _, _ = self._base_fake()
        fake_def.recv_queue = [
            (raw_disp, False, 0),
            (_pack_render(entry.RENDER_ENTER_RAW_RESET, 0, 1), False, 0),
            (_pack_phase(entry.PHASE_PICKER, 1, 120_000_000_000), False, 0),
        ]
        orig_def_send = fake_def.send_seqpacket
        def_res_eagain = 3
        def_tty_ev0_done = False

        def def_poll(os_obj, fd_events, timeout_ms):
            nonlocal def_tty_ev0_done
            if (
                not def_tty_ev0_done
                and entry.build_render_ack_record(0, 1, 24, 80) in os_obj.sent_records
                and os_obj.tty_fd_num is not None
                and any(fd == os_obj.tty_fd_num and (ev & select.POLLIN) for fd, ev in fd_events)
            ):
                def_tty_ev0_done = True
                return {os_obj.tty_fd_num: 0}  # tty_ev == 0 branch in _dispatch_tty_event
            return None

        def def_send(sock, data):
            nonlocal def_res_eagain
            if data == entry.build_resize_record(1, 31, 95) and def_res_eagain > 0:
                def_res_eagain -= 1
                if def_res_eagain == 2:
                    fake_def.recv_queue.append((_pack_render(entry.RENDER_COMPOSER_RESET, 1, 2), False, 0))
                return -1
            n = orig_def_send(sock, data)
            if data == entry.build_render_ack_record(0, 1, 24, 80):
                fake_def.tty_read_queue.append(b"\r")
                orig_r = fake_def.read_fd

                def r_shift(fd, mb):
                    res = orig_r(fd, mb)
                    if res == b"\r":
                        fake_def.winsize = (31, 95)
                    return res

                fake_def.read_fd = r_shift  # type: ignore[method-assign]
            elif data == entry.build_render_ack_record(1, 2, 31, 95):
                fake_def.recv_queue.extend(
                    [
                        (_pack_phase(entry.PHASE_COMPOSER, 2, 285_000_000_000), False, 0),
                        (_pack_render(entry.RENDER_EXIT_RESET, 2, 3), False, 0),
                        (_pack_phase(entry.PHASE_DONE, 3, 5_000_000_000), False, 0),
                        (entry.FINAL_REFUSED, False, 0),
                    ]
                )
            return n

        fake_def.on_poll_fds = def_poll
        fake_def.send_seqpacket = def_send  # type: ignore[method-assign]
        self.assertEqual(
            entry.run_desktop_entry(
                (), os_port=fake_def, lifecycle_driver=entry.run_interactive_client_session
            ),
            entry.EXIT_REFUSED,
        )
        self.assertIn(entry.build_resize_record(1, 31, 95), fake_def.sent_records)
        self.assertIn(entry.build_input_record(1, entry.INPUT_FLAG_SOLO_CR_QUIESCENT, b"\r"), fake_def.sent_records)
