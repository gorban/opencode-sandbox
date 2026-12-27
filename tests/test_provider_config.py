"""Unit tests for trusted operator providers.toml loading and strict schema validation."""

import errno
import json
import os
from pathlib import Path
import stat
import tempfile
import threading
from types import SimpleNamespace
import unittest

from unittest.mock import patch

from oc_providers import config as provider_config
from oc_providers.config import (
    CONFIG_FILENAME,
    MAX_CONFIG_BYTES,
    ProviderConfigError,
    default_config_dir,
    load_provider_config,
)


def _write_toml(config_dir: Path, text: str, *, mode: int = 0o600) -> Path:
    path = config_dir / CONFIG_FILENAME
    path.write_text(text, encoding="utf-8")
    os.chmod(path, mode)
    return path


class ProviderConfigTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(self.enterContext(tempfile.TemporaryDirectory(prefix="oc-cfg-test-")))
        self.cfg_dir = self.tmp / "config"
        self.cfg_dir.mkdir(mode=0o700)
        self.sandbox = self.tmp / "opencode-sandbox"
        self.sandbox.mkdir(mode=0o700)

    def _load(self):
        return load_provider_config(config_dir=self.cfg_dir, sandbox_dir=self.sandbox)

    def test_missing_directory_or_file_returns_none(self):
        self.assertIsNone(self._load())
        self.assertIsNone(
            load_provider_config(config_dir=self.tmp / "does-not-exist", sandbox_dir=self.sandbox)
        )

    def test_parser_nesting_limit_is_reported_as_invalid_config(self):
        _write_toml(self.cfg_dir, "[providers]\n")
        with patch("oc_providers.config.tomllib.loads", side_effect=RecursionError):
            with self.assertRaisesRegex(ProviderConfigError, "malformed providers.toml"):
                self._load()

    def test_valid_multi_provider_toml_and_launch_defaults(self):
        _write_toml(
            self.cfg_dir,
            """
            [provider_defaults]
            openai = "personal"
            claude = "work-main"

            [launch]
            default_provider = "openai/personal"
            default_model = "gpt-6.2-sol"
            mini = true

            [providers.openai.personal]
            enabled = true
            auth_mode = "subscription"
            default_model = "gpt-6.2-sol"

            [providers.openai.team-api]
            enabled = false
            auth_mode = "api_key"
            credential_ref = "openai-team-prod"

            [providers.claude.work-main]
            enabled = true
            auth_mode = "subscription"
            cli_path = "/usr/local/bin/claude"

            [providers.google.personal]
            enabled = true
            auth_mode = "subscription"
            cli_path = "/opt/bin/agy"
            """,
        )
        cfg = self._load()
        self.assertIsNotNone(cfg)
        self.assertEqual(len(cfg.instances), 4)
        self.assertEqual(cfg.provider_defaults, {"openai": "personal", "claude": "work-main"})
        self.assertEqual(cfg.launch.default_provider, ("openai", "personal"))
        self.assertEqual(cfg.launch.default_model, "gpt-6.2-sol")
        self.assertIs(cfg.launch.mini, True)
        self.assertEqual(cfg.get("openai", "team-api").credential_ref, "openai-team-prod")
        self.assertEqual(cfg.get("claude", "work-main").cli_path, "/usr/local/bin/claude")

    def test_untrusted_file_permissions_symlinks_hardlinks_fifo_and_sandbox_rejected(self):
        cfg_file = _write_toml(self.cfg_dir, "[providers]\n", mode=0o664)
        with self.assertRaisesRegex(ProviderConfigError, "permissions"):
            self._load()
        os.chmod(cfg_file, 0o600)

        hardlink = self.cfg_dir / "other.toml"
        os.link(cfg_file, hardlink)
        try:
            with self.assertRaisesRegex(ProviderConfigError, "permissions|links"):
                self._load()
        finally:
            hardlink.unlink()

        cfg_file.unlink()
        target = self.tmp / "real.toml"
        target.write_text("[providers]\n", encoding="utf-8")
        os.chmod(target, 0o600)
        cfg_file.symlink_to(target)
        with self.assertRaises(ProviderConfigError):
            self._load()
        cfg_file.unlink()

        os.mkfifo(cfg_file, 0o600)
        try:
            with self.assertRaises(ProviderConfigError):
                self._load()
        finally:
            cfg_file.unlink()

        inside_sb = self.sandbox / "cfg"
        inside_sb.mkdir(mode=0o700)
        _write_toml(inside_sb, "[providers]\n")
        with self.assertRaisesRegex(ProviderConfigError, "sandbox"):
            load_provider_config(config_dir=inside_sb, sandbox_dir=self.sandbox)

        _write_toml(self.cfg_dir, "#" * (MAX_CONFIG_BYTES + 10))
        with self.assertRaisesRegex(ProviderConfigError, "size"):
            self._load()

    def test_schema_rejects_unknown_sections_raw_secrets_bad_labels_and_unsafe_cli_paths(self):
        bad_cases = (
            ("unknown_top_level", "[bogus]\nx = 1\n"),
            ("unknown_instance_field", '[providers.openai.personal]\nenabled = true\nauth_mode = "subscription"\napi_key = "nope"\n'),
            ("missing_enabled", '[providers.openai.personal]\nauth_mode = "subscription"\n'),
            ("non_bool_enabled", '[providers.openai.personal]\nenabled = "true"\nauth_mode = "subscription"\n'),
            ("bad_label_uppercase", '[providers.openai.Work]\nenabled = true\nauth_mode = "subscription"\n'),
            ("bad_label_underscore", '[providers.openai.work_1]\nenabled = true\nauth_mode = "subscription"\n'),
            ("bad_label_double_hyphen", '[providers.openai.work--1]\nenabled = true\nauth_mode = "subscription"\n'),
            ("cred_ref_on_subscription", '[providers.openai.personal]\nenabled = true\nauth_mode = "subscription"\ncredential_ref = "ref"\n'),
            ("missing_cred_ref_on_api_key", '[providers.openai.team]\nenabled = true\nauth_mode = "api_key"\n'),
            ("raw_sk_secret_in_cred_ref", '[providers.openai.team]\nenabled = true\nauth_mode = "api_key"\ncredential_ref = "sk-live12345"\n'),
            ("raw_ghp_secret_in_cred_ref", '[providers.openai.team]\nenabled = true\nauth_mode = "api_key"\ncredential_ref = "ghp_abc123"\n'),
            ("cli_path_on_openai", '[providers.openai.personal]\nenabled = true\nauth_mode = "subscription"\ncli_path = "/usr/bin/openai"\n'),
            ("cli_path_relative", '[providers.claude.personal]\nenabled = true\nauth_mode = "subscription"\ncli_path = "bin/claude"\n'),
            ("cli_path_dotdot", '[providers.claude.personal]\nenabled = true\nauth_mode = "subscription"\ncli_path = "/usr/../bin/claude"\n'),
            ("cli_path_double_slash", '[providers.claude.personal]\nenabled = true\nauth_mode = "subscription"\ncli_path = "/usr//bin/claude"\n'),
            ("cli_path_ansi_escape", '[providers.claude.personal]\nenabled = true\nauth_mode = "subscription"\ncli_path = "/usr/bin/\\u001b[31mclaude"\n'),
            ("cli_path_inside_sandbox", f'[providers.claude.personal]\nenabled = true\nauth_mode = "subscription"\ncli_path = "{self.sandbox}/claude"\n'),
            ("undeclared_provider_default", '[provider_defaults]\nopenai = "missing"\n'),
            ("launch_model_without_provider", '[launch]\ndefault_model = "gpt-6.2-sol"\n'),
            ("launch_undeclared_provider", '[launch]\ndefault_provider = "openai/missing"\n'),
            ("launch_non_bool_mini", '[launch]\nmini = "yes"\n'),
        )
        for name, body in bad_cases:
            with self.subTest(case=name):
                _write_toml(self.cfg_dir, body)
                with self.assertRaises(ProviderConfigError):
                    self._load()

    def test_more_than_16_enabled_instances_rejected(self):
        blocks = [
            f'[providers.openai.acc-{idx}]\nenabled = true\nauth_mode = "subscription"\n'
            for idx in range(17)
        ]
        _write_toml(self.cfg_dir, "\n".join(blocks))
        with self.assertRaisesRegex(ProviderConfigError, "at most 16"):
            self._load()

    def test_default_config_dir_rejects_unset_empty_or_relative_home(self):
        for bad_env in ({}, {"HOME": ""}, {"HOME": "relative/home"}):
            with self.subTest(env=bad_env):
                with patch.dict(os.environ, bad_env, clear=True):
                    with self.assertRaises(ProviderConfigError):
                        default_config_dir()

    def test_schema_rejects_every_other_malformed_table_and_value(self):
        instance = '[providers.claude.personal]\nenabled = true\nauth_mode = "subscription"\n'
        cases = (
            ("providers not a table", "providers = 1\n", r"\[providers\] must be a table"),
            ("unknown provider kind", '[providers.mistral.personal]\nenabled = true\nauth_mode = "subscription"\n',
             "unsupported provider table 'mistral'"),
            ("kind not a table", "[providers]\nopenai = 1\n", "unsupported provider table 'openai'"),
            ("unsupported auth_mode", '[providers.openai.personal]\nenabled = true\nauth_mode = "oauth"\n',
             "unsupported auth_mode"),
            ("cli_path not a string", instance + "cli_path = 5\n", "cli_path must be a clean absolute path"),
            ("invalid instance default_model", instance + 'default_model = "Bad Model"\n',
             r"invalid default_model in \[providers.claude.personal\]"),
            ("provider_defaults not a table", "provider_defaults = 1\n" + instance,
             r"\[provider_defaults\] must be a table"),
            ("provider_defaults unknown kind", instance + '[provider_defaults]\nmistral = "personal"\n',
             r"invalid \[provider_defaults\] entry"),
            ("invalid launch default_model", instance + '[launch]\ndefault_provider = "claude/personal"\n'
                                              'default_model = "Bad Model"\n', r"invalid \[launch\].default_model"),
        )
        for name, body, message in cases:
            with self.subTest(case=name):
                _write_toml(self.cfg_dir, body)
                with self.assertRaisesRegex(ProviderConfigError, message):
                    self._load()

    def test_a_clean_cli_path_and_instance_default_model_are_kept(self):
        _write_toml(self.cfg_dir, '[providers.claude.personal]\nenabled = true\nauth_mode = "subscription"\n'
                                  'cli_path = "/usr/local/bin/claude"\ndefault_model = "claude-model-id"\n')
        (spec,) = self._load().instances
        self.assertEqual((spec.cli_path, spec.default_model), ("/usr/local/bin/claude", "claude-model-id"))

    def test_config_directory_walk_refuses_relative_unnormalized_and_linked_paths(self):
        for target in (Path("relative/config"), self.cfg_dir / ".." / "config"):
            with self.subTest(target=target), self.assertRaisesRegex(ProviderConfigError, "absolute|normalized"):
                provider_config._open_trusted_dir(target, sandbox=self.sandbox)
        linked = self.tmp / "linked"
        linked.symlink_to(self.cfg_dir)
        with self.assertRaisesRegex(ProviderConfigError, "unsafe provider config directory"):
            provider_config._open_trusted_dir(linked / "inner", sandbox=self.sandbox)

    def test_directory_status_must_be_a_protected_directory_owned_by_the_user(self):
        def info(mode, uid):
            return os.stat_result((mode, 0, 0, 1, uid, 0, 0, 0, 0, 0))

        check = provider_config._check_dir_stat
        directory = stat.S_IFDIR | 0o700
        here = Path("/somewhere")
        for name, status, is_target, message in (
            ("not a directory", info(stat.S_IFREG | 0o600, 1000), False, "not a directory"),
            ("group writable", info(directory | 0o020, 1000), False, "not protected"),
            ("another owner", info(directory, 1001), False, "not protected"),
            ("target owned by root", info(directory, 0), True, "not owned by user"),
        ):
            with self.subTest(name), self.assertRaisesRegex(ProviderConfigError, message):
                check(status, current=here, is_target=is_target, uid=1000)
        check(info(directory, 0), current=here, is_target=False, uid=1000)
        shared = stat.S_IFDIR | stat.S_ISVTX | 0o777
        check(info(shared, 65534), current=Path("/tmp"), is_target=False, uid=1000)
        check(info(shared, 0), current=Path("/tmp"), is_target=False, uid=1000)
        # The world-writable exception needs every condition: exactly /tmp, as an ancestor, owned by
        # root or nobody, with the sticky bit (PR #248 review, ).
        for name, status, current, is_target in (
            ("another owner", info(shared, 1001), Path("/tmp"), False),
            ("no sticky bit", info(stat.S_IFDIR | 0o777, 0), Path("/tmp"), False),
            ("another path", info(shared, 0), Path("/var/tmp"), False),
            ("the target itself", info(shared, 0), Path("/tmp"), True),
        ):
            with self.subTest(name), self.assertRaisesRegex(ProviderConfigError, "not protected"):
                check(status, current=current, is_target=is_target, uid=1000)

    def test_default_config_dir_requires_home_to_be_the_account_home(self):
        home = self.tmp / "home"
        home.mkdir()
        other = self.tmp / "other"
        other.mkdir()
        account = SimpleNamespace(pw_dir=str(home))
        with patch.object(provider_config.pwd, "getpwuid", return_value=account):
            with patch.dict(os.environ, {"HOME": str(home)}, clear=True):
                self.assertEqual(default_config_dir(), home.resolve() / ".config" / "oc-sandbox")
            for env_home, message in ((self.tmp / "missing", "untrusted HOME"), (other, "does not match")):
                with self.subTest(home=env_home), patch.dict(os.environ, {"HOME": str(env_home)}, clear=True), \
                        self.assertRaisesRegex(ProviderConfigError, message):
                    default_config_dir()
        with patch.object(provider_config.pwd, "getpwuid", return_value=SimpleNamespace(pw_dir="relative")), \
                self.assertRaisesRegex(ProviderConfigError, "not absolute"):
            default_config_dir()


class _FakeClockL1:
    def __init__(self, now: float = 1_000.0) -> None:
        self.now = now

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


class _AutoTerminalL1:
    def __init__(self) -> None:
        self.lines: list[str] = []

    def attended(self) -> bool:
        return True

    def write(self, text: str) -> None:
        self.lines.append(text)

    def error(self, text: str) -> None:
        self.lines.append(f"ERR: {text}")

    def confirm(self, prompt: str) -> bool:
        self.lines.append(prompt)
        return True

    def choose(self, prompt: str, options: list[str]) -> int:
        return 0


class LaunchLimitsCoreAndConfigTests(unittest.TestCase):
    def test_require_int_range_effective_limits_and_worst_case_bounds(self):
        from oc_providers.config import LaunchDefaults
        from oc_providers.contracts import ProviderInstanceSpec
        from oc_providers.launch_limits import (
            OPENAI_UPSTREAM_INPUT_LIMIT,
            OPENAI_UPSTREAM_OUTPUT_LIMIT,
            SERVER_OVERHEAD_TOKENS,
            compute_worst_case_turn_tokens,
            has_replayed_reasoning_items,
            require_int_range,
            resolve_effective_instance_limits,
        )

        self.assertEqual(require_int_range("x", 5, 1, 10), 5)
        for bad in (True, False, 0, -1, 11, "5", 5.0):
            with self.assertRaises(ValueError):
                require_int_range("x", bad, 1, 10)

        spec_ovr = ProviderInstanceSpec(
            kind="openai", label="home", enabled=True, auth_mode="subscription",
            max_requests_per_instance=50_000, max_concurrent_requests=8,
            max_usage_tokens_per_instance=2_000_000_000,
        )
        self.assertEqual(
            resolve_effective_instance_limits(LaunchDefaults(), spec_ovr),
            (50_000, 8, 2_000_000_000),
        )
        spec_small = ProviderInstanceSpec(
            kind="openai", label="small", enabled=True, auth_mode="subscription",
            max_requests_per_instance=2,
        )
        self.assertEqual(
            resolve_effective_instance_limits(LaunchDefaults(), spec_small),
            (2, 2, LaunchDefaults().max_usage_tokens_per_instance),
        )

        self.assertFalse(has_replayed_reasoning_items({"input": "not-a-list"}))
        self.assertFalse(has_replayed_reasoning_items({"input": [{"type": "message"}]}))
        self.assertTrue(has_replayed_reasoning_items({"input": [{"type": "reasoning"}]}))
        self.assertTrue(has_replayed_reasoning_items({"input": [{"type": "other", "encrypted_content": "abc"}]}))

        wc_in, wc_out, wc_tot = compute_worst_case_turn_tokens(1_000, has_replayed_encrypted_reasoning=False)
        self.assertEqual(
            (wc_in, wc_out, wc_tot),
            (1_000 + SERVER_OVERHEAD_TOKENS, OPENAI_UPSTREAM_OUTPUT_LIMIT,
             1_000 + SERVER_OVERHEAD_TOKENS + OPENAI_UPSTREAM_OUTPUT_LIMIT),
        )
        wc_in_big, _, _ = compute_worst_case_turn_tokens(2_000_000, has_replayed_encrypted_reasoning=False)
        self.assertEqual(wc_in_big, OPENAI_UPSTREAM_INPUT_LIMIT)

        wc_in_r, wc_out_r, wc_tot_r = compute_worst_case_turn_tokens(
            500, has_replayed_encrypted_reasoning=True, max_delegated_attempts=2,
        )
        self.assertEqual(
            (wc_in_r, wc_out_r, wc_tot_r),
            (OPENAI_UPSTREAM_INPUT_LIMIT, OPENAI_UPSTREAM_OUTPUT_LIMIT,
             2 * (OPENAI_UPSTREAM_INPUT_LIMIT + OPENAI_UPSTREAM_OUTPUT_LIMIT)),
        )

    def test_coordinator_reuse_and_drift_refusal(self):
        from oc_providers.contracts import ProviderIntegrityError
        from oc_providers.launch_limits import LaunchBudgetCoordinator

        coord = LaunchBudgetCoordinator(max_total_requests=10, max_total_usage_tokens=20_000_000)
        with self.assertRaises(ValueError):
            coord.budget_for("", "openai/work")
        with self.assertRaises(ValueError):
            coord.budget_for("openai--work", "")

        b1 = coord.budget_for("openai--work", "openai/work", max_requests=5, max_concurrent=2, max_usage_tokens=5_000_000)
        with b1.attempt(worst_case_units=200_000) as st:
            claim = b1.claim_before_write(st, worst_case_input=100_000, worst_case_output=100_000)
            b1.record_completed_usage(claim, actual_usage=(500, 100), upstream_completed=True)

        b2 = coord.budget_for("openai--work", "openai/work", max_requests=5, max_concurrent=2, max_usage_tokens=5_000_000)
        self.assertIs(b1, b2)
        self.assertEqual(b2._used, 1)

        with self.assertRaises(ProviderIntegrityError) as err_name:
            coord.budget_for("openai--work", "openai/other", max_requests=5, max_concurrent=2, max_usage_tokens=5_000_000)
        self.assertEqual(err_name.exception.code, "budget_limit_mismatch")
        with self.assertRaises(ProviderIntegrityError) as err_lim:
            coord.budget_for("openai--work", "openai/work", max_requests=6, max_concurrent=2, max_usage_tokens=5_000_000)
        self.assertEqual(err_lim.exception.code, "budget_limit_mismatch")

    def test_request_and_token_caps_warnings_and_redacted_messages(self):
        from oc_providers.launch_limits import BudgetExceededError, LaunchBudgetCoordinator

        coord = LaunchBudgetCoordinator(max_total_requests=6, max_total_usage_tokens=3_000_000)
        work = coord.budget_for("openai--work", "openai/work", max_requests=5, max_concurrent=2, max_usage_tokens=2_000_000)
        pers = coord.budget_for("openai--personal", "openai/personal", max_requests=5, max_concurrent=2, max_usage_tokens=2_000_000)
        self.assertEqual(coord.post_exit_summary_lines(), [])

        seen_warnings: list[str] = []
        for _ in range(5):
            with work.attempt(worst_case_units=200_000) as st:
                claim = work.claim_before_write(st, worst_case_input=100_000, worst_case_output=100_000)
                seen_warnings.extend(claim.warnings)
                self.assertEqual(work.record_completed_usage(claim, actual_usage=(100, 50), upstream_completed=True), "ok")
        self.assertIn("instance:80", seen_warnings)
        self.assertIn("launch_total:80", seen_warnings)

        with self.assertRaises(BudgetExceededError) as e_inst:
            with work.attempt(worst_case_units=200_000):
                pass
        self.assertEqual((e_inst.exception.code, e_inst.exception.http_status), ("instance_request_limit_reached", 400))
        self.assertIn("openai/work", e_inst.exception.user_message())
        self.assertNotIn("personal", e_inst.exception.user_message())

        with pers.attempt(worst_case_units=200_000) as st:
            claim = pers.claim_before_write(st, worst_case_input=100_000, worst_case_output=100_000)
            pers.record_completed_usage(claim, actual_usage=(100, 50), upstream_completed=True)

        with self.assertRaises(BudgetExceededError) as e_tot:
            with pers.attempt(worst_case_units=200_000):
                pass
        self.assertEqual((e_tot.exception.code, e_tot.exception.http_status), ("launch_total_request_limit_reached", 400))
        self.assertNotIn("openai/work", e_tot.exception.user_message())

        coord2 = LaunchBudgetCoordinator(max_total_requests=20, max_total_usage_tokens=1_500_000)
        a = coord2.budget_for("openai--a", "openai/a", max_requests=10, max_concurrent=2, max_usage_tokens=1_100_000)
        b = coord2.budget_for("openai--b", "openai/b", max_requests=10, max_concurrent=2, max_usage_tokens=1_100_000)
        with a.attempt(worst_case_units=1_050_000) as st:
            claim = a.claim_before_write(st, worst_case_input=922_000, worst_case_output=128_000)
            self.assertIn("usage_instance:80", claim.warnings)
            self.assertEqual(a.record_completed_usage(claim, actual_usage=None, upstream_completed=False), "uncertain_charged")
        with self.assertRaises(BudgetExceededError) as e_tok_i:
            with a.attempt(worst_case_units=200_000):
                pass
        self.assertEqual((e_tok_i.exception.code, e_tok_i.exception.http_status), ("instance_usage_limit_reached", 400))
        self.assertIn("1 uncertain charge(s)", e_tok_i.exception.user_message())
        with self.assertRaises(BudgetExceededError) as e_tok_t:
            with b.attempt(worst_case_units=500_000):
                pass
        self.assertEqual((e_tok_t.exception.code, e_tok_t.exception.http_status), ("launch_total_usage_limit_reached", 400))

        self.assertTrue(coord.post_exit_summary_lines())
        self.assertTrue(coord2.post_exit_summary_lines())
        unknown = BudgetExceededError("custom_unknown", http_status=400, scope_label="openai/a", used=1, limit=1)
        self.assertIn("custom_unknown", unknown.user_message())

    def test_growing_prewrite_backoff_all_five_invariants(self):
        from oc_providers.launch_limits import BudgetExceededError, LaunchBudgetCoordinator

        clock = _FakeClockL1(100.0)
        coord = LaunchBudgetCoordinator(clock=clock)
        b = coord.budget_for("openai--work", "openai/work", max_requests=20, max_concurrent=4)

        for expected in (1, 2, 4, 8, 16, 32, 60, 60):
            with self.assertRaises(RuntimeError):
                with b.attempt(worst_case_units=200_000):
                    raise RuntimeError("abort_before_write")
            with self.assertRaises(BudgetExceededError) as err:
                with b.attempt(worst_case_units=200_000):
                    pass
            self.assertEqual(
                (err.exception.code, err.exception.http_status, err.exception.retry_after),
                ("instance_prewrite_backoff", 429, expected),
            )
            self.assertIn("Retry in", err.exception.user_message())
            prev_streak = b._consecutive_prewrite_aborts
            prev_until = b._prewrite_backoff_until
            with self.assertRaises(BudgetExceededError):
                with b.attempt(worst_case_units=200_000):
                    pass
            self.assertEqual(b._consecutive_prewrite_aborts, prev_streak)
            self.assertEqual(b._prewrite_backoff_until, prev_until)
            clock.advance(expected + 0.1)

        with b.attempt(worst_case_units=200_000) as st:
            with self.assertRaises(BudgetExceededError) as conc_err:
                with b.attempt(worst_case_units=200_000):
                    pass
            self.assertEqual(
                (conc_err.exception.code, conc_err.exception.http_status, conc_err.exception.retry_after),
                ("instance_concurrency_limit_reached", 429, 2),
            )
            claim = b.claim_before_write(st, worst_case_input=100_000, worst_case_output=100_000)
            self.assertEqual(b.record_completed_usage(claim, actual_usage=None, upstream_completed=False), "uncertain_charged")
        self.assertGreater(b._consecutive_prewrite_aborts, 0)

        with b.attempt(worst_case_units=200_000) as st2:
            claim2 = b.claim_before_write(st2, worst_case_input=100_000, worst_case_output=100_000)
            self.assertIn("uncertain_charge", claim2.warnings)
            self.assertEqual(b.record_completed_usage(claim2, actual_usage=(500, 50), upstream_completed=True), "ok")
        self.assertEqual(b._consecutive_prewrite_aborts, 0)
        self.assertEqual(b._prewrite_backoff_until, 0.0)

        with self.assertRaises(BudgetExceededError):
            with b.attempt(worst_case_units=200_000):
                raise BudgetExceededError("instance_request_limit_reached", http_status=400, scope_label="openai/work", used=1, limit=1)
        self.assertEqual(b._consecutive_prewrite_aborts, 0)

    def test_settlement_overage_missing_usage_hold_and_duplicate_latch(self):
        from oc_providers.contracts import ProviderIntegrityError
        from oc_providers.launch_limits import BudgetExceededError, LaunchBudgetCoordinator

        coord = LaunchBudgetCoordinator()
        b1 = coord.budget_for("openai--m", "openai/m", max_requests=20, max_concurrent=4)

        for i in range(2):
            with b1.attempt(worst_case_units=200_000) as st:
                claim = b1.claim_before_write(st, worst_case_input=100_000, worst_case_output=100_000)
                if i == 1:
                    self.assertIn("telemetry_missing", claim.warnings)
                self.assertEqual(b1.record_completed_usage(claim, actual_usage=None, upstream_completed=True), "telemetry_missing_warn")
        with b1.attempt(worst_case_units=200_000) as st_esc:
            claim_esc = b1.claim_before_write(st_esc, worst_case_input=100_000, worst_case_output=100_000)
            self.assertEqual(b1.record_completed_usage(claim_esc, actual_usage=None, upstream_completed=False), "uncertain_charged")
        self.assertEqual(b1._consecutive_missing_usage, 2)

        with b1.attempt(worst_case_units=200_000) as st3:
            claim3 = b1.claim_before_write(st3, worst_case_input=100_000, worst_case_output=100_000)
            self.assertEqual(b1.record_completed_usage(claim3, actual_usage=None, upstream_completed=True), "telemetry_missing_hold")
            with self.assertRaises(ProviderIntegrityError) as dup_err:
                b1.record_completed_usage(claim3, actual_usage=(1, 1), upstream_completed=True)
            self.assertEqual(dup_err.exception.code, "duplicate_or_unknown_budget_settlement")

        with self.assertRaises(BudgetExceededError) as held_err:
            with b1.attempt(worst_case_units=200_000):
                pass
        self.assertEqual((held_err.exception.code, held_err.exception.http_status), ("telemetry_missing_hold", 400))
        self.assertIn("closed for the rest of this launch", held_err.exception.user_message())
        self.assertTrue(any("closed (telemetry_missing_hold)" in line for line in coord.post_exit_summary_lines()))

        b2 = coord.budget_for("openai--ov1", "openai/ov1", max_requests=20, max_concurrent=4)
        with b2.attempt(worst_case_units=200_000) as st:
            claim = b2.claim_before_write(st, worst_case_input=50_000, worst_case_output=150_000)
            self.assertEqual(b2.record_completed_usage(claim, actual_usage=(60_000, 10_000), upstream_completed=True), "overage_hold")
        with self.assertRaises(BudgetExceededError) as ov_err:
            b2.check_claimable(worst_case_units=200_000)
        self.assertEqual((ov_err.exception.code, ov_err.exception.http_status), ("overage_hold", 400))
        self.assertIn("reserved worst-case bound", ov_err.exception.user_message())

        b3 = coord.budget_for("openai--ov2", "openai/ov2", max_requests=20, max_concurrent=4)
        with b3.attempt(worst_case_units=200_000) as st:
            claim = b3.claim_before_write(st, worst_case_input=100_000, worst_case_output=100_000)
            self.assertEqual(b3.record_completed_usage(claim, actual_usage=(150_000, 100_000), upstream_completed=True), "overage_hold")
        self.assertEqual(b3._usage_used, 250_000)

        for bad_usage in ((True, 10), (1,), [1, 2], "bad"):
            b_inv = coord.budget_for(f"openai--inv-{type(bad_usage).__name__}-{len(str(bad_usage))}", "openai/inv", max_requests=20, max_concurrent=4)
            with b_inv.attempt(worst_case_units=200_000) as st:
                claim = b_inv.claim_before_write(st, worst_case_input=100_000, worst_case_output=100_000)
                with self.assertRaises(ProviderIntegrityError) as inv_err:
                    b_inv.record_completed_usage(claim, actual_usage=bad_usage, upstream_completed=True)  # type: ignore[arg-type]
                self.assertEqual(inv_err.exception.code, "invalid_usage_tuple")

    def test_completed_claim_cannot_authorize_a_write_or_fund_a_replacement(self):
        from oc_providers.contracts import ProviderIntegrityError
        from oc_providers.launch_limits import LaunchBudgetCoordinator

        budget = LaunchBudgetCoordinator().budget_for("claude--work", "claude/work")
        claim = budget.claim_before_write({}, worst_case_input=1_000, worst_case_output=1_000, attempts=2)
        with self.assertRaises(ProviderIntegrityError) as invalid:
            budget.record_completed_usage(claim, actual_usage=(10, 20), upstream_completed=True, observed_attempts=-1)
        self.assertEqual(invalid.exception.code, "invalid_observed_attempts")
        budget.recheck_reserved_claim(claim)
        self.assertEqual(
            budget.record_completed_usage(claim, actual_usage=(10, 20), upstream_completed=True, observed_attempts=1), "ok",
        )

        with self.assertRaises(ProviderIntegrityError) as recheck:
            budget.recheck_reserved_claim(claim)
        self.assertEqual(recheck.exception.code, "unknown_budget_claim")
        with self.assertRaises(ProviderIntegrityError) as renewal:
            budget.claim_before_write(
                {}, worst_case_input=1_000, worst_case_output=1_000, attempts=2, replacing=(claim, 30, 1),
            )
        self.assertEqual(renewal.exception.code, "unknown_budget_claim")
        self.assertEqual((budget._used, budget._usage_used), (1, 30))

    def test_free_requests_are_booked_without_a_token_overage_hold(self):
        from oc_providers.launch_limits import BudgetExceededError, LaunchBudgetCoordinator

        for paid_calls, outcome in ((2, "ok"), (3, "overage_hold")):
            with self.subTest(paid_calls=paid_calls):
                coord = LaunchBudgetCoordinator(max_total_requests=2)
                budget = coord.budget_for("claude--work", "claude/work", max_requests=2, max_concurrent=2)
                claim = budget.claim_before_write({}, worst_case_input=1_000, worst_case_output=1_000, attempts=2)
                result = budget.record_completed_usage(
                    claim, actual_usage=(10, 20), upstream_completed=True, observed_attempts=paid_calls, free_requests=3,
                )
                self.assertEqual(result, outcome)
                self.assertEqual((budget._used, coord._total_used), (paid_calls + 3,) * 2)
                self.assertEqual((budget._usage_used, coord._total_usage_used), ((30,) * 2) if paid_calls == 2 else ((4_000,) * 2))
                with self.assertRaises(BudgetExceededError) as refused:
                    budget.check_claimable(worst_case_units=4_000, attempts=2)
                self.assertEqual(refused.exception.code, "instance_request_limit_reached" if paid_calls == 2 else outcome)

    def test_providers_toml_limit_parsing_and_validation(self):
        from oc_providers.config import _parse_provider_config_bytes

        sandbox = Path("/tmp/sandbox-unused")
        raw = b"""
[launch]
max_requests_per_instance = 500
max_total_requests_per_launch = 900
max_concurrent_requests = 3
max_usage_tokens_per_instance = 80000000
max_total_usage_tokens_per_launch = 160000000

[providers.openai.work]
enabled = true
auth_mode = "subscription"
max_requests_per_instance = 300
max_concurrent_requests = 2
max_usage_tokens_per_instance = 50000000
"""
        cfg = _parse_provider_config_bytes(raw, sandbox=sandbox)
        self.assertEqual(cfg.launch.max_requests_per_instance, 500)
        self.assertEqual(cfg.launch.max_total_requests_per_launch, 900)
        self.assertEqual(cfg.launch.max_concurrent_requests, 3)
        self.assertEqual(cfg.launch.max_usage_tokens_per_instance, 80_000_000)
        self.assertEqual(cfg.launch.max_total_usage_tokens_per_launch, 160_000_000)
        work = cfg.get("openai", "work")
        assert work is not None
        self.assertEqual(
            (work.max_requests_per_instance, work.max_concurrent_requests, work.max_usage_tokens_per_instance),
            (300, 2, 50_000_000),
        )

        for bad_toml in (
            b"[launch]\nmax_requests_per_instance = 0\n",
            b"[launch]\nmax_concurrent_requests = true\n",
            b"[launch]\nmax_requests_per_instance = 2\nmax_concurrent_requests = 3\n",
            b"[launch]\nmax_total_requests_per_launch = 2\nmax_concurrent_requests = 3\n",
            b"[providers.openai.w]\nenabled = true\nauth_mode = \"subscription\"\nmax_requests_per_instance = 1\nmax_concurrent_requests = 2\n",
        ):
            with self.assertRaises(ProviderConfigError):
                _parse_provider_config_bytes(bad_toml, sandbox=sandbox)

    def test_catalog_disclosure_defaults_and_per_instance_overrides(self):
        from oc_providers.catalog import plan_interactive_launch
        from oc_providers.config import LaunchDefaults, ProviderConfig
        from oc_providers.contracts import InstancePreflight, ProviderInstanceSpec, ReadinessState

        spec_default = ProviderInstanceSpec(kind="openai", label="work", enabled=True, auth_mode="subscription")
        spec_override = ProviderInstanceSpec(
            kind="openai", label="home", enabled=True, auth_mode="subscription",
            max_requests_per_instance=50_000, max_concurrent_requests=8,
            max_usage_tokens_per_instance=2_000_000_000,
        )

        class _StubAdapter:
            kind = "openai"
            def is_qualified(self, auth_mode, placement): return True
            def active_label(self): return "work"
            def discover_instances(self): return (spec_default,)
            def preflight_instance(self, inst):
                return InstancePreflight(spec=inst, readiness=ReadinessState.READY, models=("gpt-5.4",), route_policy="subscription")

        term_none = _AutoTerminalL1()
        plan_none = plan_interactive_launch(
            instance_name="default", cwd="proj", provider_filter="", cli_ui_mode="default",
            config=None, adapters={"openai": _StubAdapter()}, terminal=term_none,
        )
        self.assertEqual(plan_none.launch, LaunchDefaults())
        self.assertTrue(any("Per-launch limits (in-memory):" in line for line in term_none.lines))
        self.assertFalse(any("Per-launch limits override" in line for line in term_none.lines))

        term_ovr = _AutoTerminalL1()
        plan_ovr = plan_interactive_launch(
            instance_name="default", cwd="proj", provider_filter="", cli_ui_mode="default",
            config=ProviderConfig(instances=(spec_override,), provider_defaults={}, launch=LaunchDefaults()),
            adapters={"openai": _StubAdapter()}, terminal=term_ovr,
        )
        self.assertEqual(plan_ovr.launch, LaunchDefaults())
        override_lines = [line for line in term_ovr.lines if "Per-launch limits override for openai/home:" in line]
        self.assertEqual(len(override_lines), 1)
        self.assertIn("50000 req", override_lines[0])
        self.assertIn("8 concurrent", override_lines[0])
        self.assertIn("2,000,000,000 tokens", override_lines[0])

        # Claude per-profile concurrency is clamped to CLAUDE_MAX_CONCURRENT_REQUESTS (1)
        from oc_providers.launch_limits import CLAUDE_MAX_CONCURRENT_REQUESTS, resolve_effective_instance_limits
        self.assertEqual(CLAUDE_MAX_CONCURRENT_REQUESTS, 1)
        cl_default = ProviderInstanceSpec(kind="claude", label="work", enabled=True, auth_mode="subscription")
        cl_ovr = ProviderInstanceSpec(
            kind="claude", label="work", enabled=True, auth_mode="subscription",
            max_concurrent_requests=6,
        )
        self.assertEqual(resolve_effective_instance_limits(LaunchDefaults(), cl_default)[1], 1)
        self.assertEqual(resolve_effective_instance_limits(LaunchDefaults(max_concurrent_requests=6), cl_default)[1], 1)
        self.assertEqual(resolve_effective_instance_limits(LaunchDefaults(), cl_ovr)[1], 1)
        self.assertEqual(resolve_effective_instance_limits(LaunchDefaults(max_requests_per_instance=1), cl_default)[1], 1)


class OrdinaryHoldsAndCatalogTests(unittest.TestCase):
    def _make_state(self):
        import pwd
        home = Path(pwd.getpwuid(os.getuid()).pw_dir).resolve(strict=True)
        td = Path(self.enterContext(tempfile.TemporaryDirectory(dir=home)))
        td.chmod(0o700)
        state = td / "openai"
        state.mkdir(mode=0o700)
        return td, state

    def test_key_derivation_scope_key_and_path_trust_edges(self):
        from unittest.mock import patch
        from oc_providers import ordinary_holds as oh
        from oc_providers.ordinary_holds import (
            OrdinaryHoldError,
            OrdinaryHoldStore,
            derive_keyed_account_key,
            derive_openai_account_key,
        )

        # OpenAI & keyed account key derivation.
        k1 = derive_openai_account_key("user-123")
        self.assertEqual(k1, derive_openai_account_key("user-123"))
        self.assertEqual(len(k1), 64)
        self.assertNotEqual(k1, derive_openai_account_key("user-456"))
        for bad in ("", "   ", None, 123):
            with self.assertRaises(ValueError):
                derive_openai_account_key(bad)  # type: ignore[arg-type]

        sk = b"k" * 32
        gk1 = derive_keyed_account_key("google", sk, b"00123456")
        self.assertEqual(len(gk1), 64)
        self.assertNotEqual(gk1, derive_keyed_account_key("google", sk, b"00999999"))
        for bad_args in (
            ("invalid", sk, b"1"), ("google", b"short", b"1"), ("google", "str" * 10, b"1"),
            ("google", sk, b""), ("google", sk, "1"),
        ):
            with self.assertRaises(ValueError):
                derive_keyed_account_key(*bad_args)  # type: ignore[arg-type]

        # Invalid provider in store constructor.
        td, state = self._make_state()
        with self.assertRaises(ValueError):
            OrdinaryHoldStore(state, "bogus")  # type: ignore[arg-type]

        # Scope key creation, reuse, fail-closed missing when non-empty, corrupt/wrong-mode/hardlink, and race.
        g_state = td / "google"
        g_state.mkdir(mode=0o700)
        g_store = OrdinaryHoldStore(g_state, "google")
        key = g_store.load_or_create_scope_key()
        self.assertEqual(len(key), 32)
        self.assertEqual(g_store.load_or_create_scope_key(), key)

        # Missing scope key when account dir exists MUST fail closed (never mint new key!).
        key_path = g_state / "ordinary-holds" / "account-scope.key"
        (g_state / "ordinary-holds" / ("a" * 64)).mkdir(mode=0o700)
        key_path.unlink()
        with self.assertRaises(OrdinaryHoldError) as err:
            g_store.load_or_create_scope_key()
        self.assertEqual(err.exception.code, "scope_key_missing_or_corrupt")
        self.assertFalse(key_path.exists())

        # Corrupt short key, wrong mode, hardlink, symlink all fail closed.
        key_path.write_bytes(b"short")
        key_path.chmod(0o600)
        with self.assertRaises(OrdinaryHoldError) as err:
            g_store.load_or_create_scope_key()
        self.assertEqual(err.exception.code, "scope_key_missing_or_corrupt")

        key_path.write_bytes(b"x" * 32)
        key_path.chmod(0o644)
        with self.assertRaises(OrdinaryHoldError):
            g_store.load_or_create_scope_key()
        key_path.chmod(0o600)
        hardlink = g_state / "ordinary-holds" / "extra-link"
        os.link(key_path, hardlink)
        try:
            with self.assertRaises(OrdinaryHoldError):
                g_store.load_or_create_scope_key()
        finally:
            hardlink.unlink()

        key_path.unlink()
        os.symlink("/dev/null", key_path)
        with self.assertRaises(OrdinaryHoldError):
            g_store.load_or_create_scope_key()
        key_path.unlink()

        # Concurrent os.link FileExistsError race resolves by reading winner's key.
        g_state2 = td / "google2"
        g_state2.mkdir(mode=0o700)
        g_store2 = OrdinaryHoldStore(g_state2, "google")
        real_link = os.link
        winner_key = b"w" * 32

        def _racing_link(src, dst, *, src_dir_fd=None, dst_dir_fd=None):
            if dst == oh._SCOPE_KEY:
                fd_w = os.open(dst, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600, dir_fd=dst_dir_fd)
                try:
                    os.write(fd_w, winner_key)
                finally:
                    os.close(fd_w)
                raise FileExistsError("race")
            return real_link(src, dst, src_dir_fd=src_dir_fd, dst_dir_fd=dst_dir_fd)

        with patch("os.link", side_effect=_racing_link):
            self.assertEqual(g_store2.load_or_create_scope_key(), winner_key)

        # Path trust checks: relative, .., sandbox overlap, unsafe ancestor, Silverblue /home->/var/home.
        with self.assertRaises(OrdinaryHoldError):
            oh._open_trusted_dir(Path("relative/path"), create=False)
        with self.assertRaises(OrdinaryHoldError):
            oh._open_trusted_dir(Path("/"), create=False)
        sandbox_dir = td / "opencode-sandbox"
        sandbox_dir.mkdir(mode=0o700)
        with self.assertRaises(OrdinaryHoldError):
            oh._open_trusted_dir(sandbox_dir / "inside", create=False, sandbox_root=sandbox_dir)
        # World-writable non-/tmp ancestor fails closed.
        unsafe_anc = td / "unsafe"
        unsafe_anc.mkdir(mode=0o777)
        unsafe_anc.chmod(0o777)
        leaf = unsafe_anc / "state"
        leaf.mkdir(mode=0o700)
        with self.assertRaises(OrdinaryHoldError):
            oh._open_trusted_dir(leaf, create=False)
        # Non-0700 leaf fails closed.
        bad_leaf = td / "bad_leaf"
        bad_leaf.mkdir(mode=0o755)
        bad_leaf.chmod(0o755)
        with self.assertRaises(OrdinaryHoldError):
            oh._open_trusted_dir(bad_leaf, create=False)

        # Silverblue /home -> /var/home normalization (simulated via lstat + resolve).
        fake_lnk = os.stat_result((0o120777, 1, 1, 1, 0, 0, 0, 0, 0, 0))
        fake_dir = os.stat_result((0o040755, 2, 1, 2, 0, 0, 0, 0, 0, 0))
        with patch("os.lstat", side_effect=[fake_lnk, fake_dir]), \
             patch.object(Path, "resolve", return_value=Path("/var/home")):
            self.assertEqual(oh._normalize_var_home(Path("/home/user/cfg")), Path("/var/home/user/cfg"))
        with patch("os.lstat", side_effect=OSError("bad lstat")):
            with self.assertRaises(OrdinaryHoldError):
                oh._normalize_var_home(Path("/home/user/cfg"))

    def test_inspect_isolation_cloexec_crash_promotion_and_settle_contract(self):
        import subprocess
        import sys
        from unittest.mock import patch
        from oc_providers import ordinary_holds as oh
        from oc_providers.ordinary_holds import (
            MAX_PENDING_ENTRIES,
            OrdinaryHoldActiveError,
            OrdinaryHoldError,
            OrdinaryHoldLockBusyError,
            OrdinaryHoldRecord,
            OrdinaryHoldStore,
            PendingSendEntry,
            PendingWriteDirSyncError,
            derive_openai_account_key,
        )

        td, state = self._make_state()
        store = OrdinaryHoldStore(state, "openai")
        acct_a = derive_openai_account_key("sub-a")
        acct_b = derive_openai_account_key("sub-b")

        # 1. Read-only inspect creates ZERO directories when absent.
        insp0 = store.inspect_account(acct_a)
        self.assertFalse(insp0.held)
        self.assertFalse((state / "ordinary-holds").exists())

        # 2. Missing ordinary-hold.lock while state files exist -> untrusted_hold_store (never skips lock!).
        acct_dir = state / "ordinary-holds" / acct_a
        (state / "ordinary-holds").mkdir(mode=0o700)
        acct_dir.mkdir(mode=0o700)
        (acct_dir / "ordinary-hold.json").write_text("{}", encoding="ascii")
        (acct_dir / "ordinary-hold.json").chmod(0o600)
        insp_nolock = store.inspect_account(acct_a)
        self.assertTrue(insp_nolock.held)
        self.assertEqual(insp_nolock.reason, "untrusted_hold_store")
        # Account B remains completely unaffected (per-account isolation!).
        self.assertFalse(store.inspect_account(acct_b).held)
        (acct_dir / "ordinary-hold.json").unlink()

        # 3. Corrupt hold variants isolate Account A from Account B.
        live_b = store.acquire_live_slot(acct_b, slot_live_id="b" * 32)
        store.release_live_slot_clean(live_b)
        live_a = store.acquire_live_slot(acct_a, slot_live_id="a" * 32)
        store.release_live_slot_clean(live_a)

        for label, content, mode in (
            ("bad_json", b"{not-json", 0o600),
            ("dup_key", b'{"version":1,"version":1}', 0o600),
            ("nan", b'{"version":NaN}', 0o600),
            ("wrong_mode", b"{}", 0o644),
            ("oversized", b" " * (oh.MAX_HOLD_BYTES + 1), 0o600),
            ("wrong_schema", json.dumps({"version": 99}).encode(), 0o600),
        ):
            with self.subTest(corrupt=label):
                hp = acct_dir / "ordinary-hold.json"
                hp.write_bytes(content)
                hp.chmod(mode)
                insp_bad = store.inspect_account(acct_a)
                self.assertTrue(insp_bad.held)
                self.assertEqual(insp_bad.reason, "ordinary_hold_corrupt")
                self.assertFalse(store.inspect_account(acct_b).held)
                hp.unlink()

        # 4. O_CLOEXEC child subprocess outliving parent live lock MUST NOT keep live lock alive!
        slot_id = "1" * 32
        live = store.acquire_live_slot(acct_a, slot_live_id=slot_id)
        entry = PendingSendEntry(
            operation_id="2" * 32, launch_id="7" * 32, slot_live_id=slot_id,
            model="gpt-5.4", worst_case_input=25, worst_case_output=25,
            worst_case_units=50, created_at_unix=1_700_000_000,
        )
        with store.write_fence(acct_a) as acct:
            store.check_dispatch_allowed_locked(acct, own_slot_live_id=slot_id)
            store.record_pending_send_locked(acct, entry)
            # Duplicate operation_id rejected; write_fence preserves inner exception!
            with self.assertRaises(OrdinaryHoldError):
                store.record_pending_send_locked(acct, entry)

        # While live slot is held + pending exists: inspect sees NOT held (live entry).
        insp_live = store.inspect_account(acct_a)
        self.assertFalse(insp_live.held)
        child = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(10)"], close_fds=False)
        try:
            # Close live lock fd without unlinking (simulates parent SIGKILL while child stays alive!).
            live.release_without_unlink()
            insp_dead = store.inspect_account(acct_a)
            self.assertTrue(insp_dead.held)
            self.assertEqual(insp_dead.reason, "unsettled_crash_hold")
            # Read-only inspect did NOT write ordinary-hold.json yet!
            self.assertFalse((acct_dir / "ordinary-hold.json").exists())
        finally:
            child.kill()
            child.wait(timeout=5)

        # write_fence passes on the very error raised inside it, and its lock is free again afterwards.
        for error in (KeyboardInterrupt(), ValueError("inside")):
            with self.assertRaises(type(error)) as inside, store.write_fence(acct_b):
                raise error
            self.assertIs(inside.exception, error)
            with store.write_fence(acct_b, wait=0.0) as free:
                self.assertIsNotNone(free)

        # Next broker write_fence promotes dead pending to durable ordinary-hold.json and sweeps dead idle locks.
        dead_idle = store.acquire_live_slot(acct_a, slot_live_id="9" * 32)
        dead_idle.release_without_unlink()
        with self.assertRaises(OrdinaryHoldActiveError) as active_err:
            with store.write_fence(acct_a) as acct:
                store.check_dispatch_allowed_locked(acct, own_slot_live_id="8" * 32)
        self.assertEqual(active_err.exception.code, "unsettled_crash_hold")
        self.assertTrue((acct_dir / "ordinary-hold.json").is_file())
        self.assertFalse((acct_dir / ("live-" + "9" * 32 + ".lock")).exists())

        # 5. settle_pending_send explicit hold_on_ambiguity contract & never overwrites existing hold!
        with self.assertRaises(TypeError):
            store.settle_pending_send(  # type: ignore[call-arg]
                acct_b, operation_id="3" * 32, settlement_outcome="uncertain_charged",
            )
        with self.assertRaises(TypeError):
            store.settle_pending_send(
                acct_b, operation_id="3" * 32, settlement_outcome="uncertain_charged",
                hold_on_ambiguity="yes",  # type: ignore[arg-type]
            )

        # OpenAI hold_on_ambiguity=False clears ambiguous pending without writing hold.
        live_b2 = store.acquire_live_slot(acct_b, slot_live_id="c" * 32)
        try:
            e_b = PendingSendEntry(
                operation_id="3" * 32, launch_id="6" * 32, slot_live_id="c" * 32,
                model="gpt-5.4", worst_case_input=5, worst_case_output=5,
                worst_case_units=10, created_at_unix=1_700_000_000,
            )
            with store.write_fence(acct_b) as acct:
                store.record_pending_send_locked(acct, e_b)
            # Refuses unlink while pending entry references this slot!
            live_b_clone = oh.LiveSlotLock(acct_b, "c" * 32, os.dup(live_b2._fd))
            store.release_live_slot_clean(live_b_clone)
            self.assertTrue((state / "ordinary-holds" / acct_b / ("live-" + "c" * 32 + ".lock")).exists())
            res_none = store.settle_pending_send(
                acct_b, operation_id="3" * 32, settlement_outcome="uncertain_charged",
                hold_on_ambiguity=False,
            )
            self.assertIsNone(res_none)
            self.assertFalse(store.inspect_account(acct_b).held)

            # PendingWriteDirSyncError when os.replace succeeds but dir fsync fails!
            e_b2 = PendingSendEntry(
                operation_id="4" * 32, launch_id="6" * 32, slot_live_id="c" * 32,
                model="gpt-5.4", worst_case_input=5, worst_case_output=5,
                worst_case_units=10, created_at_unix=1_700_000_000,
            )
            real_fsync = os.fsync
            fsync_calls = [0]

            def _fail_second_fsync(fd):
                fsync_calls[0] += 1
                if fsync_calls[0] == 2:
                    raise OSError(errno.EIO, "dir fsync failed")
                return real_fsync(fd)

            with store.write_fence(acct_b) as acct:
                with patch("os.fsync", side_effect=_fail_second_fsync):
                    with self.assertRaises(PendingWriteDirSyncError):
                        store.record_pending_send_locked(acct, e_b2)
                # Remove the replaced entry cleanly.
                store.remove_pending_send_locked(acct, "4" * 32)
        finally:
            store.release_live_slot_clean(live_b2)

        # Busy ordinary-hold.lock raises OrdinaryHoldLockBusyError.
        with store.write_fence(acct_b):
            with self.assertRaises(OrdinaryHoldLockBusyError):
                store.inspect_account(acct_b)

        # Existing hold on acct_a is NOT overwritten by subsequent settle_pending_send!
        orig_hold_bytes = (acct_dir / "ordinary-hold.json").read_bytes()
        ov_rec = OrdinaryHoldRecord(
            provider="openai", account_key=acct_a, reason="overage_hold",
            created_at_unix=1_700_000_009, launch_id="5" * 32, slot_live_id="1" * 32,
            operation_id="2" * 32, model="gpt-5.4", worst_case_input=10,
            worst_case_output=10, worst_case_units=20, observed_input=950_000,
            observed_output=10_000, consecutive_missing_usage=0,
        )
        store.settle_pending_send(
            acct_a, operation_id="2" * 32, settlement_outcome="overage_hold",
            hold_on_ambiguity=False, hold_record=ov_rec,
        )
        self.assertEqual((acct_dir / "ordinary-hold.json").read_bytes(), orig_hold_bytes)

        # 6. Recovery: active-session refusal, TOCTOU refusal, symlink refusal, archive collision & clean recovery.
        live_act = store.acquire_live_slot(acct_a, slot_live_id="d" * 32)
        try:
            with self.assertRaises(OrdinaryHoldError) as act_e:
                store.prepare_recovery(acct_a, affected_labels=("work",))
            self.assertEqual(act_e.exception.code, "active_session_running")
        finally:
            store.release_live_slot_clean(live_act)

        plan = store.prepare_recovery(acct_a, affected_labels=("work",))
        self.assertIsNotNone(plan)
        assert plan is not None
        # TOCTOU: mutate pending-send.json after prepare -> execute_recovery refuses without unlinking!
        (acct_dir / "pending-send.json").write_bytes(b"mutated")
        (acct_dir / "pending-send.json").chmod(0o600)
        with self.assertRaises(OrdinaryHoldError) as toc_e:
            store.execute_recovery(plan)
        self.assertEqual(toc_e.exception.code, "hold_changed_during_recovery")
        self.assertTrue((acct_dir / "ordinary-hold.json").exists())

        # Re-prepare and execute with simulated same-second O_EXCL collision -> succeeds cleanly!
        plan2 = store.prepare_recovery(acct_a, affected_labels=("work",))
        assert plan2 is not None
        real_open = os.open
        collided = [False]

        def _collide_once(p, flags, mode=0o777, *, dir_fd=None):
            if isinstance(p, str) and p.endswith(".json") and (flags & os.O_EXCL) and not collided[0]:
                collided[0] = True
                raise FileExistsError("same-second collision")
            return real_open(p, flags, mode, dir_fd=dir_fd)

        with patch("os.open", side_effect=_collide_once):
            archive_name = store.execute_recovery(plan2)
        self.assertTrue((acct_dir / "recovered" / archive_name).is_file())
        self.assertFalse(store.inspect_account(acct_a).held)
        self.assertIsNone(store.prepare_recovery(acct_a, affected_labels=("work",)))

        # Symlink hold artifact refused during prepare_recovery.
        os.symlink("/etc/passwd", acct_dir / "ordinary-hold.json")
        with self.assertRaises(OrdinaryHoldError) as sym_e:
            store.prepare_recovery(acct_a, affected_labels=("work",))
        self.assertEqual(sym_e.exception.code, "untrusted_hold_store")
        (acct_dir / "ordinary-hold.json").unlink()

        # Max pending entries cap enforced.
        live_cap = store.acquire_live_slot(acct_b, slot_live_id="e" * 32)
        try:
            with store.write_fence(acct_b) as acct:
                for i in range(MAX_PENDING_ENTRIES):
                    store.record_pending_send_locked(
                        acct,
                        PendingSendEntry(
                            operation_id=f"{i:032x}", launch_id="6" * 32, slot_live_id="e" * 32,
                            model="gpt-5.4", worst_case_input=1, worst_case_output=1,
                            worst_case_units=2, created_at_unix=1_700_000_000,
                        ),
                    )
                with self.assertRaises(OrdinaryHoldError) as cap_e:
                    store.record_pending_send_locked(
                        acct,
                        PendingSendEntry(
                            operation_id="f" * 32, launch_id="6" * 32, slot_live_id="e" * 32,
                            model="gpt-5.4", worst_case_input=1, worst_case_output=1,
                            worst_case_units=2, created_at_unix=1_700_000_000,
                        ),
                    )
                self.assertEqual(cap_e.exception.code, "pending_send_journal_full")
        finally:
            live_cap.release_without_unlink()

    def test_catalog_held_readiness_and_cross_slot_account_latch_and_abort_claim(self):
        from oc_providers.catalog import LaunchRefusedError, plan_interactive_launch
        from oc_providers.config import LaunchDefaults, ProviderConfig
        from oc_providers.contracts import (
            InstancePreflight,
            OrdinaryHoldSummary,
            PersistedSelection,
            ProviderInstanceSpec,
            ReadinessState,
            SelectionState,
        )
        from oc_providers.launch_limits import BudgetExceededError, LaunchBudgetCoordinator

        spec_held = ProviderInstanceSpec(kind="openai", label="work", enabled=True, auth_mode="subscription")
        spec_ready = ProviderInstanceSpec(kind="openai", label="personal", enabled=True, auth_mode="subscription")
        hold_summary = OrdinaryHoldSummary(
            provider="openai", reason="overage_hold", digest="a" * 64,
            recovery_command="oc-sandbox openai recover-hold work",
            detail="Account is held.",
        )

        class _HeldAdapter:
            kind = "openai"
            def is_qualified(self, auth_mode, placement): return True
            def active_label(self): return "work"
            def discover_instances(self): return (spec_held, spec_ready)
            def preflight_instance(self, inst):
                if inst.label == "work":
                    return InstancePreflight(
                        spec=inst, readiness=ReadinessState.HELD,
                        ordinary_hold=hold_summary,
                    )
                return InstancePreflight(spec=inst, readiness=ReadinessState.READY, models=("gpt-5.4",))

        # Default catalog excludes held instance and admits ready instance.
        term = _AutoTerminalL1()
        plan = plan_interactive_launch(
            instance_name="default", cwd="proj", provider_filter="", cli_ui_mode="default",
            config=ProviderConfig(instances=(spec_held, spec_ready), provider_defaults={}, launch=LaunchDefaults()),
            adapters={"openai": _HeldAdapter()}, terminal=term,
        )
        self.assertEqual([a.spec.label for a in plan.admitted], ["personal"])
        self.assertEqual([(e.label, e.reason) for e in plan.excluded], [("work", "held")])
        self.assertIn("recover-hold work", plan.excluded[0].detail)

        # Narrowed --provider openai when all instances are held raises provider_held.
        class _AllHeldAdapter(_HeldAdapter):
            def selection_state(self): return PersistedSelection(SelectionState.SELECTED, "work")
            def discover_instances(self): return (spec_held,)
            def preflight_instance(self, inst):
                return InstancePreflight(spec=inst, readiness=ReadinessState.HELD)

        with self.assertRaises(LaunchRefusedError) as err:
            plan_interactive_launch(
                instance_name="default", cwd="proj", provider_filter="openai", cli_ui_mode="default",
                config=ProviderConfig(instances=(spec_held,), provider_defaults={}, launch=LaunchDefaults()),
                adapters={"openai": _AllHeldAdapter()}, terminal=_AutoTerminalL1(),
            )
        self.assertEqual(err.exception.code, "provider_held")

        # Cross-slot account hold latching + abort_unwritten_claim.
        coord = LaunchBudgetCoordinator()
        b1 = coord.budget_for("openai--work", "openai/work", max_requests=5, max_concurrent=2)
        b2 = coord.budget_for("openai--backup", "openai/backup", max_requests=5, max_concurrent=2)
        b3 = coord.budget_for("openai--other", "openai/other", max_requests=5, max_concurrent=2)
        b1.bind_account_key("a" * 64)
        b2.bind_account_key("a" * 64)
        b3.bind_account_key("b" * 64)

        with b1.attempt(worst_case_units=10) as st:
            claim = b1.claim_before_write(st, worst_case_input=5, worst_case_output=5, claim_id="1" * 32)
            self.assertEqual(claim.claim_id, "1" * 32)
            b1.abort_unwritten_claim(st, claim)
            self.assertFalse(st["claimed"])
            self.assertEqual(b1._used, 0)

        b1.latch_hold("overage_hold")
        # Sibling slot b2 sharing account key is also latched; b3 on different account is NOT!
        with self.assertRaises(BudgetExceededError) as e2:
            b2.check_claimable(worst_case_units=10)
        self.assertEqual(e2.exception.code, "overage_hold")
        b3.check_claimable(worst_case_units=10)

        # Cover remaining launch_limits & catalog branches.
        self.assertEqual(b1.consecutive_missing_usage, 0)
        coord.latch_account_hold("c" * 64, "overage_hold")
        b4 = coord.budget_for("openai--late", "openai/late", max_requests=5, max_concurrent=2)
        b4.bind_account_key("c" * 64)
        self.assertEqual(b4._held_reason, "overage_hold")
        b_unbound = LaunchBudgetCoordinator().budget_for("openai--u", "openai/u", max_requests=5, max_concurrent=2)
        b_unbound.latch_hold("overage_hold")
        b_unbound.latch_hold("telemetry_missing_hold")
        self.assertEqual(b_unbound._held_reason, "overage_hold")
        b1.abort_unwritten_claim(st, claim)

        from oc_providers.catalog import _format_ordinary_hold_detail
        self.assertIn("extra", _format_ordinary_hold_detail(OrdinaryHoldSummary(provider="openai", reason="overage_hold", digest="a" * 64, detail="extra")))
        self.assertIn("overage_hold", _format_ordinary_hold_detail(OrdinaryHoldSummary(provider="openai", reason="overage_hold", digest="a" * 64)))

    def test_account_stop_callbacks_are_once_only_and_independent(self):
        from oc_providers.launch_limits import LaunchBudgetCoordinator

        coordinator = LaunchBudgetCoordinator()
        account = "c" * 64
        release = threading.Event()
        hanging = threading.Event()
        raised = threading.Event()
        healthy = threading.Event()
        concurrent = threading.Event()
        late = threading.Event()
        recorded = []
        lock = threading.Lock()

        def note(name, event):
            with lock:
                recorded.append(name)
            event.set()

        def blocks():
            note("hanging", hanging)
            release.wait(timeout=4)

        def fails():
            note("raising", raised)
            raise RuntimeError("fixture callback failure")

        def republishes():
            coordinator.latch_account_hold(account, "ambiguous_send_hold", origin="healthy")
            note("healthy", healthy)

        coordinator.register_account_stop(account, "hanging", blocks)
        coordinator.register_account_stop(account, "raising", fails)
        coordinator.register_account_stop(account, "healthy", republishes)
        coordinator.register_account_stop(account, "cancelled", lambda: note("cancelled", threading.Event()))()
        barrier = threading.Barrier(3)

        def publish():
            barrier.wait(timeout=2)
            coordinator.latch_account_hold(account, "overage_hold", origin="origin")

        def register():
            barrier.wait(timeout=2)
            coordinator.register_account_stop(account, "concurrent", lambda: note("concurrent", concurrent))

        threads = [threading.Thread(target=action) for action in (publish, publish, register)]
        for thread in threads:
            thread.start()
        try:
            for thread in threads:
                thread.join(timeout=2)
                self.assertFalse(thread.is_alive())
            for event in (hanging, raised, healthy, concurrent):
                self.assertTrue(event.wait(timeout=2))
            coordinator.register_account_stop(account, "late", lambda: note("late", late))
            self.assertTrue(late.wait(timeout=2))
            coordinator.latch_account_hold(account, "overage_hold", origin="origin")
            with lock:
                self.assertCountEqual(recorded, ["hanging", "raising", "healthy", "concurrent", "late"])
        finally:
            release.set()

    def test_ordinary_holds_full_edge_and_branch_coverage(self):
        from oc_providers import ordinary_holds as oh
        from oc_providers.ordinary_holds import (
            OrdinaryHoldActiveError,
            OrdinaryHoldError,
            OrdinaryHoldRecord,
            OrdinaryHoldStore,
            PendingSendEntry,
            derive_openai_account_key,
        )

        td, state = self._make_state()
        store = OrdinaryHoldStore(state, "openai")
        self.assertEqual(store.root, state / "ordinary-holds")
        acct = derive_openai_account_key("edge-sub-1")
        acct_missing = derive_openai_account_key("edge-sub-missing")

        # _validate_account_key, _normalize_var_home, _validate_sandbox_boundary
        with self.assertRaises(ValueError):
            oh._validate_account_key("bad")
        self.assertEqual(oh._normalize_var_home(Path("/tmp/ok")), Path("/tmp/ok"))
        fake_lnk = os.stat_result((0o120777, 1, 1, 1, 0, 0, 0, 0, 0, 0))
        fake_nonroot = os.stat_result((0o040755, 2, 1, 2, 1000, 1000, 0, 0, 0, 0))
        with patch("os.lstat", side_effect=[fake_lnk, fake_nonroot]), \
             patch.object(Path, "resolve", return_value=Path("/var/home")):
            self.assertEqual(oh._normalize_var_home(Path("/home/user/x")), Path("/home/user/x"))
        with patch.object(oh, "_account_home", side_effect=ProviderConfigError("untrusted", "no home")):
            with self.assertRaises(OrdinaryHoldError) as sb_e:
                oh._validate_sandbox_boundary(state, None)
            self.assertEqual(sb_e.exception.code, "hold_store_untrusted")

        # L2G2-missing <provider_state_dir> with create=True raises OrdinaryHoldError (not AssertionError).
        missing_store = OrdinaryHoldStore(td / "no-such-state-dir", "openai")
        with self.assertRaises(OrdinaryHoldError) as ms_e:
            missing_store.acquire_live_slot(acct)
        self.assertEqual(ms_e.exception.code, "hold_store_untrusted")

        # _open_dir_component FileExistsError race, _step_trusted_dir OSError, _open_trusted_child_dir errors
        pfd = os.open(td, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
        try:
            race_name = "race-dir"
            real_mkdir = os.mkdir
            def _racing_mkdir(name, mode=0o777, *, dir_fd=None):
                real_mkdir(name, mode, dir_fd=dir_fd)
                raise FileExistsError("raced")
            with patch("os.mkdir", side_effect=_racing_mkdir):
                rfd = oh._open_dir_component(pfd, race_name, create=True)
                os.close(rfd)
            os.symlink(td / "race-dir", td / "sym-dir")
            with self.assertRaises(OrdinaryHoldError):
                oh._step_trusted_dir(pfd, "sym-dir", current=td / "sym-dir", create=False, is_leaf=True, uid=os.geteuid())
            with self.assertRaises(OrdinaryHoldError):
                oh._open_trusted_child_dir(pfd, "sym-dir", create=False, err_code="untrusted_hold_store")
            bad_sub = td / "bad-sub"
            bad_sub.mkdir(mode=0o755)
            bad_sub.chmod(0o755)
            with self.assertRaises(OrdinaryHoldError):
                oh._open_trusted_child_dir(pfd, "bad-sub", create=False, err_code="untrusted_hold_store")

            # _open_lock_file errors (symlink & wrong mode)
            os.symlink("/dev/null", td / "sym.lock")
            with self.assertRaises(OrdinaryHoldError):
                oh._open_lock_file(pfd, "sym.lock", create=False, wait=0.0, clock=oh.time.monotonic, untrusted_code="u")
            bad_lock = td / "bad.lock"
            bad_lock.write_bytes(b"")
            bad_lock.chmod(0o644)
            with self.assertRaises(OrdinaryHoldError):
                oh._open_lock_file(pfd, "bad.lock", create=False, wait=0.0, clock=oh.time.monotonic, untrusted_code="u")

            # _atomic_write_json oversized & failure before replace wraps OSError as hold_store_io_error (L2G2-)
            with self.assertRaises(OrdinaryHoldError):
                oh._atomic_write_json(pfd, "big.json", {"x": "a" * (oh.MAX_HOLD_BYTES + 10)})
            with patch("os.replace", side_effect=OSError(errno.ENOSPC, "no space")):
                with self.assertRaises(OrdinaryHoldError) as wr_e:
                    oh._atomic_write_json(pfd, "fail.json", {"a": 1})
                self.assertEqual(wr_e.exception.code, "hold_store_io_error")

            # _read_regular_file symlink & hardlink
            os.symlink("/etc/passwd", td / "sym.json")
            with self.assertRaises(OrdinaryHoldError):
                oh._read_regular_file(pfd, "sym.json")
            reg = td / "reg.json"
            reg.write_bytes(b"{}")
            reg.chmod(0o600)
            os.link(reg, td / "reg2.json")
            try:
                with self.assertRaises(OrdinaryHoldError):
                    oh._read_regular_file(pfd, "reg.json")
            finally:
                (td / "reg2.json").unlink()
        finally:
            os.close(pfd)

        # Validation error branches
        with self.assertRaises(OrdinaryHoldError):
            oh._validate_hold_payload({
                "version": 1, "provider": "openai", "account_key": acct, "reason": "bad_reason",
                "created_at_unix": 1, "launch_id": "1" * 32, "slot_live_id": "2" * 32, "operation_id": "3" * 32,
                "model": "gpt-5.4", "worst_case_input": 1, "worst_case_output": 1, "worst_case_units": 2,
                "observed_input": None, "observed_output": None, "consecutive_missing_usage": 0,
            }, expected_provider="openai", expected_account_key=acct)
        with self.assertRaises(OrdinaryHoldError):
            oh._validate_pending_entry("bad", {})
        with self.assertRaises(OrdinaryHoldError):
            oh._validate_pending_entry("1" * 32, {
                "launch_id": "bad", "slot_live_id": "2" * 32, "model": "gpt-5.4",
                "worst_case_input": 1, "worst_case_output": 1, "worst_case_units": 2, "created_at_unix": 1,
            })
        with self.assertRaises(OrdinaryHoldError):
            oh._validate_pending_payload({"bad": 1}, expected_provider="openai", expected_account_key=acct)
        with self.assertRaises(OrdinaryHoldError):
            oh._validate_pending_payload({"version": 9, "provider": "openai", "account_key": acct, "entries": {}},
                                         expected_provider="openai", expected_account_key=acct)

        # L2G2-Google store defaults require_scope_key=True; empty dir OK, missing key with account dir fails closed!
        g_state = td / "g_empty"
        g_state.mkdir(mode=0o700)
        (g_state / "ordinary-holds").mkdir(mode=0o700)
        g_store = OrdinaryHoldStore(g_state, "google")
        self.assertFalse(g_store.inspect_account(acct).held)
        (g_state / "ordinary-holds" / acct).mkdir(mode=0o700)
        insp_g_nokey = g_store.inspect_account(acct)
        self.assertTrue(insp_g_nokey.held)
        self.assertEqual(insp_g_nokey.reason, "scope_key_missing_or_corrupt")

        # Empty account dir without ordinary-hold.lock -> read-only returns held=False
        empty_acct = state / "ordinary-holds" / acct_missing
        (state / "ordinary-holds").mkdir(mode=0o700, exist_ok=True)
        empty_acct.mkdir(mode=0o700)
        self.assertFalse(store.inspect_account(acct_missing).held)
        self.assertIsNone(store.prepare_recovery(acct_missing, affected_labels=("work",)))
        self.assertIsNone(store.settle_pending_send(acct_missing, operation_id="1" * 32, settlement_outcome="completed", hold_on_ambiguity=False))

        # acquire_live_slot invalid slot_live_id & failure cleanup + release_live_slot_clean edge branches
        with self.assertRaises(ValueError):
            store.acquire_live_slot(acct, slot_live_id="not-hex32")
        with patch("os.fchmod", side_effect=OSError(errno.EIO, "fchmod fail")):
            with self.assertRaises(OSError):
                store.acquire_live_slot(acct, slot_live_id="a" * 32)
        live_ok = store.acquire_live_slot(acct, slot_live_id="1" * 32)
        # Active live lock is NOT swept by _sweep_idle_dead_live_locks, and dead 0644 lock raises untrusted!
        acct_dir = state / "ordinary-holds" / acct
        afd = os.open(acct_dir, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
        try:
            self.assertFalse(oh._probe_live_lock_is_alive(afd, "f" * 32))
            oh._sweep_idle_dead_live_locks(afd, set())
            os.symlink("/dev/null", acct_dir / ("live-" + "e" * 32 + ".lock"))
            with self.assertRaises(OrdinaryHoldError):
                oh._probe_live_lock_is_alive(afd, "e" * 32)
            (acct_dir / ("live-" + "e" * 32 + ".lock")).unlink()
            bad_ll = acct_dir / ("live-" + "d" * 32 + ".lock")
            bad_ll.write_bytes(b"")
            bad_ll.chmod(0o644)
            with self.assertRaises(OrdinaryHoldError):
                oh._probe_live_lock_is_alive(afd, "d" * 32)
            with patch.object(oh, "_probe_live_lock_is_alive", return_value=False):
                with self.assertRaises(OrdinaryHoldError):
                    oh._sweep_idle_dead_live_locks(afd, set())
            bad_ll.unlink()
            # _file_recovery_fingerprint: EACCES tolerated, ELOOP & samestat mismatch rejected (L2G2-)
            (acct_dir / "fp-test.json").write_bytes(b"abc")
            (acct_dir / "fp-test.json").chmod(0o600)
            with patch("os.open", side_effect=OSError(errno.EACCES, "no")):
                fp_res = oh._file_recovery_fingerprint(afd, "fp-test.json")
            self.assertEqual(fp_res["status"], "present")
            with patch("os.open", side_effect=OSError(errno.ELOOP, "symlink swap")):
                with self.assertRaises(OrdinaryHoldError) as el_e:
                    oh._file_recovery_fingerprint(afd, "fp-test.json")
                self.assertEqual(el_e.exception.code, "untrusted_hold_store")
            with patch("os.path.samestat", return_value=False):
                with self.assertRaises(OrdinaryHoldError) as ss_e:
                    oh._file_recovery_fingerprint(afd, "fp-test.json")
                self.assertEqual(ss_e.exception.code, "untrusted_hold_store")
            (acct_dir / "fp-test.json").unlink()
            # L2G2-_sweep_idle_dead_live_locks & _write_pending_locked wrap OSError as hold_store_io_error
            dead_sw = acct_dir / ("live-" + "c" * 32 + ".lock")
            dead_sw.write_bytes(b"")
            dead_sw.chmod(0o600)
            with patch("os.unlink", side_effect=OSError(errno.EIO, "unlink fail")):
                with self.assertRaises(OrdinaryHoldError) as sw_e1:
                    oh._sweep_idle_dead_live_locks(afd, set())
                self.assertEqual(sw_e1.exception.code, "hold_store_io_error")
            dead_sw.write_bytes(b"")
            dead_sw.chmod(0o600)
            with patch("os.fsync", side_effect=OSError(errno.EIO, "fsync fail")):
                with self.assertRaises(OrdinaryHoldError) as sw_e2:
                    oh._sweep_idle_dead_live_locks(afd, set())
                self.assertEqual(sw_e2.exception.code, "hold_store_io_error")
            store._write_pending_locked(afd, acct, {})
            with patch("os.unlink", side_effect=OSError(errno.EIO, "unlink fail")):
                with self.assertRaises(OrdinaryHoldError) as wp_e:
                    store._write_pending_locked(afd, acct, {})
                self.assertEqual(wp_e.exception.code, "hold_store_io_error")
            # _verify_recovered_dir_trusted non-0700 recovered dir
            bad_rec = acct_dir / "recovered"
            bad_rec.mkdir(mode=0o755)
            bad_rec.chmod(0o755)
            with self.assertRaises(OrdinaryHoldError):
                oh._verify_recovered_dir_trusted(afd)
            bad_rec.rmdir()
        finally:
            os.close(afd)

        # release_live_slot_clean: missing lock file, wrong mode lock file, already-closed lock, missing account dir
        (acct_dir / ("live-" + "1" * 32 + ".lock")).unlink(missing_ok=True)
        self.assertFalse(store.release_live_slot_clean(live_ok))
        # Second release_without_unlink & release_live_slot_clean on inactive lock
        live_ok.release_without_unlink()
        self.assertFalse(store.release_live_slot_clean(live_ok))

        live_badmode = store.acquire_live_slot(acct, slot_live_id="2" * 32)
        (acct_dir / ("live-" + "2" * 32 + ".lock")).chmod(0o644)
        self.assertFalse(store.release_live_slot_clean(live_badmode))
        (acct_dir / ("live-" + "2" * 32 + ".lock")).unlink()

        fake_missing_live = oh.LiveSlotLock(acct_missing, "3" * 32, os.open("/dev/null", os.O_RDONLY))
        self.assertFalse(store.release_live_slot_clean(fake_missing_live))

        # settle_pending_send: missing hold_record error, fresh ambiguous_send_hold write, valid inspect_account, check_dispatch_allowed_locked on existing hold
        with self.assertRaises(ValueError):
            store.settle_pending_send(acct, operation_id="1" * 32, settlement_outcome="overage_hold", hold_on_ambiguity=False, hold_record=None)
        amb_rec = OrdinaryHoldRecord(
            provider="openai", account_key=acct, reason="ambiguous_send_hold",
            created_at_unix=1_700_000_000, launch_id="1" * 32, slot_live_id="2" * 32,
            operation_id="3" * 32, model="gpt-5.4", worst_case_input=10, worst_case_output=10,
            worst_case_units=20, observed_input=None, observed_output=None, consecutive_missing_usage=0,
        )
        self.assertEqual(
            store.settle_pending_send(acct, operation_id="3" * 32, settlement_outcome="uncertain_charged", hold_on_ambiguity=True, hold_record=amb_rec),
            "ambiguous_send_hold",
        )
        # Valid hold inspect_account & check_dispatch_allowed_locked
        insp_valid = store.inspect_account(acct)
        self.assertTrue(insp_valid.held)
        self.assertEqual(insp_valid.reason, "ambiguous_send_hold")
        with self.assertRaises(OrdinaryHoldActiveError):
            with store.write_fence(acct) as locked:
                store.check_dispatch_allowed_locked(locked, own_slot_live_id="4" * 32)
        # remove_pending_send_locked on nonexistent op_id (FileNotFoundError path when no pending file)
        with store.write_fence(acct) as locked:
            store.remove_pending_send_locked(locked, "9" * 32)

        # Recovery: dead live lock + hold only (no pending-send.json -> hits FileNotFoundError continue in execute_recovery)
        dead_ll = store.acquire_live_slot(acct, slot_live_id="5" * 32)
        dead_ll.release_without_unlink()
        plan_h = store.prepare_recovery(acct, affected_labels=("work",))
        assert plan_h is not None
        # Simulate 4 O_EXCL collisions -> recovery_archive_failed
        real_open = os.open
        def _always_collide(p, flags, mode=0o777, *, dir_fd=None):
            if isinstance(p, str) and p.endswith(".json") and (flags & os.O_EXCL):
                raise FileExistsError("collide")
            return real_open(p, flags, mode, dir_fd=dir_fd)
        with patch("os.open", side_effect=_always_collide):
            with self.assertRaises(OrdinaryHoldError) as col_e:
                store.execute_recovery(plan_h)
            self.assertEqual(col_e.exception.code, "recovery_archive_failed")
        # Simulate untrusted target right before unlink in execute_recovery
        real_stat = os.stat
        stat_hits = [0]
        def _stat_flip(p, *args, **kwargs):
            res = real_stat(p, *args, **kwargs)
            if p == oh._HOLD_FILE:
                stat_hits[0] += 1
                if stat_hits[0] >= 2:
                    return os.stat_result((0o120777, res.st_ino, res.st_dev, 2, res.st_uid, res.st_gid, res.st_size, 0, 0, 0))
            return res
        with patch("os.stat", side_effect=_stat_flip):
            with self.assertRaises(OrdinaryHoldError) as st_e:
                store.execute_recovery(plan_h)
            self.assertEqual(st_e.exception.code, "untrusted_hold_store")
        # L2G2-execute_recovery & _write_unique_archive_locked wrap storage OSError as hold_store_io_error
        rec_tmp = acct_dir / "recovered"
        rec_tmp.mkdir(mode=0o700, exist_ok=True)
        rec_tmp_fd = os.open(rec_tmp, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
        try:
            with patch("os.open", side_effect=OSError(errno.ENOSPC, "no space")):
                with self.assertRaises(OrdinaryHoldError) as arc_o:
                    oh.OrdinaryHoldStore._write_unique_archive_locked(
                        rec_tmp_fd, now_unix=1, hold_id="a" * 12, encoded=b"{}",
                    )
                self.assertEqual(arc_o.exception.code, "hold_store_io_error")
            with patch("os.fsync", side_effect=OSError(errno.ENOSPC, "no space")):
                with self.assertRaises(OrdinaryHoldError) as arc_w:
                    oh.OrdinaryHoldStore._write_unique_archive_locked(
                        rec_tmp_fd, now_unix=2, hold_id="b" * 12, encoded=b"{}",
                    )
                self.assertEqual(arc_w.exception.code, "hold_store_io_error")
            for f in rec_tmp.iterdir():
                f.unlink()
        finally:
            os.close(rec_tmp_fd)
        with patch("os.unlink", side_effect=OSError(errno.EIO, "unlink fail")):
            with self.assertRaises(OrdinaryHoldError) as ex_u:
                store.execute_recovery(plan_h)
            self.assertEqual(ex_u.exception.code, "hold_store_io_error")
        plan_h2 = store.prepare_recovery(acct, affected_labels=("work",))
        assert plan_h2 is not None
        real_fsync2 = os.fsync
        fsync_seen = [0]
        def _fail_final_fsync(fd):
            fsync_seen[0] += 1
            if fsync_seen[0] >= 4:
                raise OSError(errno.EIO, "final fsync fail")
            return real_fsync2(fd)
        with patch("os.fsync", side_effect=_fail_final_fsync):
            with self.assertRaises(OrdinaryHoldError) as ex_f:
                store.execute_recovery(plan_h2)
            self.assertEqual(ex_f.exception.code, "hold_store_io_error")
        # Clean execute_recovery (no pending-send.json + dead live lock)
        plan_h3 = store.prepare_recovery(acct, affected_labels=("work",))
        if plan_h3 is not None:
            store.execute_recovery(plan_h3)
        # execute_recovery on vanished account dir -> hold_changed_during_recovery
        with self.assertRaises(OrdinaryHoldError):
            store.execute_recovery(oh.RecoveryPlan(
                provider="openai", account_key=acct_missing, affected_labels=("work",),
                reason="overage_hold", hold_id="a" * 12, snapshot_digest="b" * 64,
                hold_record=None, dead_pending=(),
            ))

        # Recovery with dead pending-send.json ONLY (no ordinary-hold.json), corrupt regular hold, and untrusted pending
        live_p = store.acquire_live_slot(acct, slot_live_id="6" * 32)
        with store.write_fence(acct) as locked:
            store.record_pending_send_locked(
                locked,
                PendingSendEntry(
                    operation_id="7" * 32, launch_id="8" * 32, slot_live_id="6" * 32,
                    model="gpt-5.4", worst_case_input=10, worst_case_output=10,
                    worst_case_units=20, created_at_unix=1_700_000_000,
                ),
            )
        live_p.release_without_unlink()
        plan_p = store.prepare_recovery(acct, affected_labels=("work",))
        assert plan_p is not None and plan_p.reason == "unsettled_crash_hold" and len(plan_p.dead_pending) == 1
        # Corrupt regular 0600 ordinary-hold.json -> prepare_recovery returns ordinary_hold_corrupt
        (acct_dir / "ordinary-hold.json").write_bytes(b"{corrupt")
        (acct_dir / "ordinary-hold.json").chmod(0o600)
        plan_c = store.prepare_recovery(acct, affected_labels=("work",))
        assert plan_c is not None and plan_c.reason == "ordinary_hold_corrupt"
        store.execute_recovery(plan_c)
        # Symlink pending-send.json -> untrusted_hold_store in prepare_recovery
        os.symlink("/etc/passwd", acct_dir / "pending-send.json")
        with self.assertRaises(OrdinaryHoldError) as sp_e:
            store.prepare_recovery(acct, affected_labels=("work",))
        self.assertEqual(sp_e.exception.code, "untrusted_hold_store")
        (acct_dir / "pending-send.json").unlink()

        # release_live_slot_clean when pending-send.json exists for a DIFFERENT slot -> unlinks idle slot cleanly!
        live_keep = store.acquire_live_slot(acct, slot_live_id="a" * 32)
        live_idle = store.acquire_live_slot(acct, slot_live_id="b" * 32)
        try:
            with store.write_fence(acct) as locked:
                store.record_pending_send_locked(
                    locked,
                    PendingSendEntry(
                        operation_id="c" * 32, launch_id="d" * 32, slot_live_id="a" * 32,
                        model="gpt-5.4", worst_case_input=10, worst_case_output=10,
                        worst_case_units=20, created_at_unix=1_700_000_000,
                    ),
                )
            self.assertTrue(store.release_live_slot_clean(live_idle))
            # _parse_recovery_state_locked re-raises untrusted_hold_store from _read_hold_locked / _read_pending_locked.
            with store.write_fence(acct) as locked:
                with patch.object(store, "_read_hold_locked", side_effect=OrdinaryHoldError("untrusted_hold_store", "u")):
                    with self.assertRaises(OrdinaryHoldError) as uh:
                        store._parse_recovery_state_locked(locked)
                    self.assertEqual(uh.exception.code, "untrusted_hold_store")
                with patch.object(store, "_read_pending_locked", side_effect=OrdinaryHoldError("untrusted_hold_store", "u")):
                    with self.assertRaises(OrdinaryHoldError) as up:
                        store._parse_recovery_state_locked(locked)
                    self.assertEqual(up.exception.code, "untrusted_hold_store")
        finally:
            live_keep.release_without_unlink()

    def test_claude_instance_tools_and_rolling_caps_config_validation(self):
        from oc_providers.config import ProviderConfigError, _parse_provider_config_bytes

        sandbox = Path("/sandbox-none")
        good = _parse_provider_config_bytes(
            b"[providers.claude.work]\nenabled = true\nauth_mode = \"subscription\"\n"
            b"tools = \"on\"\nrolling_5h_tokens = 200000000\nrolling_7d_tokens = 1200000000\n",
            sandbox=sandbox,
        )
        spec = good.get("claude", "work")
        self.assertIsNotNone(spec)
        self.assertEqual((spec.tools, spec.rolling_5h_tokens, spec.rolling_7d_tokens), ("on", 200_000_000, 1_200_000_000))

        default_claude = _parse_provider_config_bytes(
            b"[providers.claude.personal]\nenabled = true\nauth_mode = \"subscription\"\n",
            sandbox=sandbox,
        ).get("claude", "personal")
        self.assertEqual((default_claude.tools, default_claude.rolling_5h_tokens, default_claude.rolling_7d_tokens), ("off", None, None))

        for bad_toml in (
            b"[providers.openai.work]\nenabled = true\nauth_mode = \"subscription\"\ntools = \"on\"\n",
            b"[providers.google.work]\nenabled = true\nauth_mode = \"subscription\"\nrolling_5h_tokens = 2000000\n",
            b"[providers.claude.work]\nenabled = true\nauth_mode = \"subscription\"\ntools = \"maybe\"\n",
            b"[providers.claude.work]\nenabled = true\nauth_mode = \"subscription\"\nrolling_5h_tokens = 100\n",
            b"[providers.claude.work]\nenabled = true\nauth_mode = \"subscription\"\nrolling_5h_tokens = 500000000\nrolling_7d_tokens = 100000000\n",
        ):
            with self.assertRaises(ProviderConfigError):
                _parse_provider_config_bytes(bad_toml, sandbox=sandbox)


if __name__ == "__main__":
    unittest.main()
