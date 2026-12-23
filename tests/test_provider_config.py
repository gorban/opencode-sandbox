"""Unit tests for trusted operator providers.toml loading and strict schema validation."""

import os
from pathlib import Path
import stat
import tempfile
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
        # root or nobody, with the sticky bit (PR #248 review, P3-1).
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


if __name__ == "__main__":
    unittest.main()
