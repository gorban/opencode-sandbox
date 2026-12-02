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


if __name__ == "__main__":
    unittest.main()
