"""Offline contract tests for tests/opencode_launch_smoke.py (mocked Podman)."""

from __future__ import annotations

from contextlib import suppress
import hashlib
import io
import os
from pathlib import Path
import stat
import subprocess
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from oc_openai import session_broker
from oc_providers.seccomp import SeccompProfileError
from tests import opencode_launch_smoke as smoke


_FAKE_SECCOMP_BODY = b'{"defaultAction":"SCMP_ACT_ERRNO","syscalls":[]}'
_FAKE_SECCOMP_DIGEST = hashlib.sha256(_FAKE_SECCOMP_BODY).hexdigest()
_AGENT_IMAGE = "oc-agent"
_TEST_LEVEL = "s0:c7,c9"
_FAKE_CID = "1" * 64
_FAKE_IMAGE_ID = "a" * 64
_DRIFTED_IMAGE_ID = "b" * 64


class _StubProc:
    def __init__(self, writer_fd: int | None = None, *, hang_wait: bool = False):
        self.rc: int | None = None
        self.killed = False
        self.wait_calls = 0
        self._writer_fd = writer_fd
        self._hang_wait = hang_wait

    def _close_writer(self):
        if self._writer_fd is not None:
            fd, self._writer_fd = self._writer_fd, None
            with suppress(OSError):
                os.close(fd)

    def poll(self):
        return self.rc

    def wait(self, timeout=None):
        self.wait_calls += 1
        if self._hang_wait and not self.killed:
            raise subprocess.TimeoutExpired("podman", timeout or 1)
        self._close_writer()
        self.rc = -9 if self.killed else 0
        return self.rc

    def kill(self):
        self.killed = True
        self._close_writer()


class OpencodeLaunchSmokeContractTests(unittest.TestCase):
    def _fixtures(self, root: Path) -> smoke.SmokeFixtures:
        sandbox_dir = root / "sandbox"
        (sandbox_dir / "workspace").mkdir(parents=True)
        cfg_path = root / "opencode.json"
        cfg_path.write_text("{}\n", encoding="ascii")
        xdg_root = root / "xdg"
        xdg_root.mkdir(mode=0o700)
        xdg_dir = session_broker._prepare_session_opencode_xdg(xdg_root)
        seccomp_path = root / f"seccomp-{_FAKE_SECCOMP_DIGEST[:32]}.json"
        seccomp_path.write_bytes(_FAKE_SECCOMP_BODY)
        return smoke.SmokeFixtures(
            sandbox_dir=sandbox_dir,
            cfg_path=cfg_path,
            xdg_dir=xdg_dir,
            seccomp_path=seccomp_path,
            seccomp_digest=_FAKE_SECCOMP_DIGEST,
        )

    def test_default_mode_takes_build_agent_args_verbatim_for_full_and_mini(self):
        with tempfile.TemporaryDirectory() as td:
            fixtures = self._fixtures(Path(td))
            options = smoke.SmokeOptions(image=_AGENT_IMAGE, level=_TEST_LEVEL)
            for mode in smoke.UI_MODES:
                with self.subTest(mode=mode):
                    resources = smoke.make_mode_resources("deadbeef", mode)
                    got = smoke.build_mode_agent_args(resources, fixtures, options)
                    expected_spec = {
                        "instance": resources.instance,
                        "pod": resources.pod_name,
                        "agent": resources.agent_name,
                        "agent_image": _AGENT_IMAGE,
                        "agent_mem": "512m",
                        "level": _TEST_LEVEL,
                        "sandbox": str(fixtures.sandbox_dir),
                        "cwd": "workspace",
                        "home_vol": resources.home_vol,
                        "pg_secret": "",
                        "dind_run": "",
                        "seccomp": str(fixtures.seccomp_path),
                        "hardening": f"seccomp-{_FAKE_SECCOMP_DIGEST[:32]}-core0",
                    }
                    verbatim = session_broker._build_agent_args(
                        expected_spec, fixtures.cfg_path, fixtures.xdg_dir, ui_mode=mode,
                    )
                    self.assertEqual(got, verbatim)
                    self.assertIn("--pull=never", got)
                    self.assertTrue(resources.pod_name.startswith(smoke.RESOURCE_PREFIX))
                    self.assertTrue(resources.infra_name.startswith(smoke.RESOURCE_PREFIX))
                    self.assertTrue(resources.agent_name.startswith(smoke.RESOURCE_PREFIX))
                    self.assertTrue(resources.home_vol.startswith(smoke.RESOURCE_PREFIX))

    def test_no_selinux_and_entrypoint_keep_ro_xdg_env_and_trailing_flags_verbatim(self):
        with tempfile.TemporaryDirectory() as td:
            fixtures = self._fixtures(Path(td))
            image = "ghcr.io/anomalyco/opencode:2.3.0@sha256:" + ("a" * 64)
            options = smoke.SmokeOptions(
                image=image,
                level=_TEST_LEVEL,
                no_selinux=True,
                entrypoint="/usr/local/bin/opencode",
            )
            for mode, expected_tail in (("full", ["--standalone"]), ("mini", ["mini", "--standalone"])):
                with self.subTest(mode=mode):
                    resources = smoke.make_mode_resources("cafebabe", mode)
                    args = smoke.build_mode_agent_args(resources, fixtures, options)
                    self.assertNotIn(f"label=level:{_TEST_LEVEL}", args)
                    self.assertIn(f"{fixtures.xdg_dir}:/etc/opencode-xdg:ro,nosuid,nodev,noexec", args)
                    self.assertIn(f"{fixtures.cfg_path}:/etc/opencode/opencode.json:ro,nosuid,nodev,noexec", args)
                    self.assertIn(f"{resources.home_vol}:/root", args)
                    self.assertIn("XDG_CONFIG_HOME=/etc/opencode-xdg", args)
                    self.assertIn("--pull=never", args)
                    img_idx = args.index(image)
                    self.assertEqual(args[img_idx - 2:img_idx], ["--entrypoint", "/usr/local/bin/opencode"])
                    self.assertEqual(args[img_idx + 1:], expected_tail)

    def test_cleanup_refuses_non_smoke_resource_names(self):
        with self.assertRaisesRegex(smoke.SmokeError, "non-smoke resource"):
            smoke._require_owned_name("oc-default-agent")

    def test_validate_shared_tmp_accepts_devbox_overflow_uid_and_refuses_unsafe_roots(self):
        host_mode = stat.S_IFDIR | 0o1777
        matching_host = subprocess.CompletedProcess([], 0, stdout=f"42:99:0:{host_mode}\n".encode("ascii"), stderr=b"")
        for ok_uid in (0, 65534):
            with self.subTest(ok_uid=ok_uid):
                fake_st = SimpleNamespace(st_mode=host_mode, st_uid=ok_uid, st_dev=42, st_ino=99)
                with (
                    patch.object(Path, "lstat", return_value=fake_st),
                    patch.object(smoke, "_run_host_python", return_value=matching_host),
                ):
                    smoke._validate_shared_tmp(Path("/tmp-fake"))

        refused_cases = (
            ("user_uid_1000", host_mode, 1000, matching_host),
            ("missing_sticky_bit", stat.S_IFDIR | 0o777, 65534, matching_host),
            ("symlink_root", stat.S_IFLNK | 0o1777, 0, matching_host),
            (
                "host_inode_mismatch",
                host_mode,
                65534,
                subprocess.CompletedProcess([], 0, stdout=f"42:100:0:{host_mode}\n".encode("ascii"), stderr=b""),
            ),
        )
        for label, mode, uid, host_res in refused_cases:
            with self.subTest(refused=label):
                fake_st = SimpleNamespace(st_mode=mode, st_uid=uid, st_dev=42, st_ino=99)
                with (
                    patch.object(Path, "lstat", return_value=fake_st),
                    patch.object(smoke, "_run_host_python", return_value=host_res),
                ):
                    with self.assertRaisesRegex(smoke.SmokeError, "Shared temporary root failed safety check"):
                        smoke._validate_shared_tmp(Path("/tmp-fake"))

    def test_podman_bin_uses_fixed_system_path_outside_devbox(self):
        with (
            patch.object(smoke, "_is_devbox", return_value=False),
            patch.object(smoke.shutil, "which", return_value="/usr/bin/podman") as which_mock,
        ):
            self.assertEqual(smoke._podman_bin(), "/usr/bin/podman")
        which_mock.assert_called_once_with("podman", path=smoke._DEFAULT_PATH)

    def test_run_smoke_uses_network_none_pull_never_and_cleans_only_own_resources(self):
        podman_calls: list[tuple[str, ...]] = []

        def fake_run_podman(*args, **_kwargs):
            podman_calls.append(args)
            if args[:2] == ("image", "inspect"):
                return subprocess.CompletedProcess(args, 0, stdout=(_FAKE_IMAGE_ID.encode("ascii") + b"\n"), stderr=b"")
            if args[:2] == ("info", "--format"):
                return subprocess.CompletedProcess(args, 0, stdout=b"/fake/seccomp.json\n", stderr=b"")
            if args[0] == "create":
                return subprocess.CompletedProcess(args, 0, stdout=(_FAKE_CID.encode("ascii") + b"\n"), stderr=b"")
            return subprocess.CompletedProcess(args, 0, stdout=b"", stderr=b"")

        def fake_spawn(_cid):
            r_fd, w_fd = os.pipe()
            os.write(w_fd, f"\x1b[2J{smoke.SMOKE_MODEL_NAME}\n".encode("ascii"))
            return r_fd, _StubProc(w_fd)

        with (
            patch.object(smoke, "_is_devbox", return_value=False),
            patch.object(smoke, "_run_podman", side_effect=fake_run_podman),
            patch.object(smoke, "read_checked_source_file", return_value=_FAKE_SECCOMP_BODY),
            patch.object(smoke, "_label_sandbox_tree"),
            patch.object(smoke, "_spawn_podman_pty", side_effect=fake_spawn),
            patch.object(smoke, "SETTLE_SECONDS", 0.01),
        ):
            timings = smoke.run_smoke(smoke.SmokeOptions(image=_AGENT_IMAGE, startup_timeout=2.0))

        self.assertEqual(set(timings), set(smoke.UI_MODES))
        pod_creates = [c for c in podman_calls if c[:2] == ("pod", "create")]
        self.assertEqual(len(pod_creates), 2)
        for call in pod_creates:
            self.assertIn("--network=none", call)
            pod_name = call[call.index("--name") + 1]
            infra_name = call[call.index("--infra-name") + 1]
            self.assertTrue(pod_name.startswith(smoke.RESOURCE_PREFIX))
            self.assertTrue(infra_name.startswith(smoke.RESOURCE_PREFIX))
        creates = [c for c in podman_calls if c and c[0] == "create"]
        self.assertEqual(len(creates), 2)
        for call in creates:
            self.assertIn("--pull=never", call)
            self.assertEqual(call[-1], "--standalone")
        self.assertEqual(creates[1][-2:], ("mini", "--standalone"))
        rm_targets = [c[-1] for c in podman_calls if c[:2] in (("rm", "-f"), ("pod", "rm"), ("volume", "rm"))]
        self.assertEqual(len(rm_targets), 6)
        self.assertTrue(all(target.startswith(smoke.RESOURCE_PREFIX) for target in rm_targets))

    def test_early_exit_fails_closed_like_missing_standalone_on_read_only_xdg(self):
        podman_calls: list[tuple[str, ...]] = []

        def fake_run_podman(*args, **_kwargs):
            podman_calls.append(args)
            if args[:2] == ("image", "inspect"):
                return subprocess.CompletedProcess(args, 0, stdout=(_FAKE_IMAGE_ID.encode("ascii") + b"\n"), stderr=b"")
            if args[:2] == ("info", "--format"):
                return subprocess.CompletedProcess(args, 0, stdout=b"/fake/seccomp.json\n", stderr=b"")
            if args[0] == "create":
                return subprocess.CompletedProcess(args, 0, stdout=(b"2" * 64 + b"\n"), stderr=b"")
            return subprocess.CompletedProcess(args, 0, stdout=b"", stderr=b"")

        class CrashedProc:
            def poll(self):
                return 1

            def wait(self, timeout=None):
                return 1

            def kill(self):
                pass

        def fake_spawn(_cid):
            r_fd, w_fd = os.pipe()
            os.write(w_fd, b"EROFS: read-only file system, open '/etc/opencode-xdg/opencode/service.json'\n")
            os.close(w_fd)
            return r_fd, CrashedProc()

        with (
            patch.object(smoke, "_is_devbox", return_value=False),
            patch.object(smoke, "_run_podman", side_effect=fake_run_podman),
            patch.object(smoke, "read_checked_source_file", return_value=_FAKE_SECCOMP_BODY),
            patch.object(smoke, "_label_sandbox_tree"),
            patch.object(smoke, "_spawn_podman_pty", side_effect=fake_spawn),
        ):
            with self.assertRaisesRegex(smoke.SmokeError, r"mode=full exited early \(rc=1\).*EROFS"):
                smoke.run_smoke(smoke.SmokeOptions(image=_AGENT_IMAGE, startup_timeout=2.0))
        rm_targets = [c[-1] for c in podman_calls if c[:2] in (("rm", "-f"), ("pod", "rm"), ("volume", "rm"))]
        self.assertEqual(len(rm_targets), 3)
        self.assertTrue(all(target.startswith(smoke.RESOURCE_PREFIX) for target in rm_targets))

    def test_stop_timeout_still_kills_pty_child_and_runs_all_cleanup_steps(self):
        podman_calls: list[tuple[str, ...]] = []
        hanging_proc = _StubProc(hang_wait=True)

        def fake_run_podman(*args, **_kwargs):
            podman_calls.append(args)
            if args[0] == "create":
                return subprocess.CompletedProcess(args, 0, stdout=(_FAKE_CID.encode("ascii") + b"\n"), stderr=b"")
            if args[0] == "stop":
                raise subprocess.TimeoutExpired("podman", 6)
            return subprocess.CompletedProcess(args, 0, stdout=b"", stderr=b"")

        def fake_spawn(_cid):
            r_fd, w_fd = os.pipe()
            os.write(w_fd, f"{smoke.SMOKE_MODEL_NAME}\n".encode("ascii"))
            hanging_proc._writer_fd = w_fd
            return r_fd, hanging_proc

        with tempfile.TemporaryDirectory() as td:
            fixtures = self._fixtures(Path(td))
            with (
                patch.object(smoke, "_run_podman", side_effect=fake_run_podman),
                patch.object(smoke, "_spawn_podman_pty", side_effect=fake_spawn),
                patch.object(smoke, "SETTLE_SECONDS", 0.01),
            ):
                smoke.run_single_mode(
                    smoke.SmokeOptions(image=_AGENT_IMAGE, startup_timeout=2.0),
                    fixtures,
                    run_id="deadbeef",
                    mode="full",
                )
        self.assertTrue(hanging_proc.killed)
        self.assertEqual(hanging_proc.poll(), -9)
        rm_prefixes = [c[:2] for c in podman_calls if c[:2] in (("rm", "-f"), ("pod", "rm"), ("volume", "rm"))]
        self.assertEqual(rm_prefixes, [("rm", "-f"), ("pod", "rm"), ("volume", "rm")])

    def test_cleanup_isolates_per_step_failures_and_cleans_partial_create_on_timeout(self):
        calls: list[tuple[str, ...]] = []

        def flaky_cleanup(*args, **_kwargs):
            calls.append(args)
            if args[:2] == ("rm", "-f"):
                raise subprocess.TimeoutExpired("podman", 8)
            return subprocess.CompletedProcess(args, 0, stdout=b"", stderr=b"")

        resources = smoke.make_mode_resources("deadbeef", "full")
        with patch.object(smoke, "_run_podman", side_effect=flaky_cleanup):
            smoke._cleanup_mode_resources(resources, agent_created=True, pod_created=True, vol_created=True)
        self.assertEqual([c[:2] for c in calls], [("rm", "-f"), ("pod", "rm"), ("volume", "rm")])

        # Timeout during podman create still triggers cleanup of agent, pod, and volume.
        partial_calls: list[tuple[str, ...]] = []

        def create_times_out(*args, **_kwargs):
            partial_calls.append(args)
            if args[0] == "create":
                raise smoke.SmokeError("podman create timed out")
            return subprocess.CompletedProcess(args, 0, stdout=b"", stderr=b"")

        with tempfile.TemporaryDirectory() as td:
            fixtures = self._fixtures(Path(td))
            with patch.object(smoke, "_run_podman", side_effect=create_times_out):
                with self.assertRaisesRegex(smoke.SmokeError, "timed out"):
                    smoke.run_single_mode(
                        smoke.SmokeOptions(image=_AGENT_IMAGE, startup_timeout=2.0),
                        fixtures,
                        run_id="deadbeef",
                        mode="full",
                    )
        self.assertEqual(
            [c[:2] for c in partial_calls if c[:2] in (("rm", "-f"), ("pod", "rm"), ("volume", "rm"))],
            [("rm", "-f"), ("pod", "rm"), ("volume", "rm")],
        )

    def test_cid_validation_and_start_delimiter_and_seccomp_error_wrapping(self):
        for bad_stdout in (b"", b"   \n\n", b"--privileged\n", b"not-a-hex-cid\n"):
            with self.subTest(bad_stdout=bad_stdout):
                with self.assertRaisesRegex(smoke.SmokeError, "invalid container id"):
                    smoke._parse_container_id(bad_stdout, "full")
        self.assertEqual(smoke._parse_container_id(f"warn\n{_FAKE_CID}\n".encode("ascii"), "full"), _FAKE_CID)

        with self.assertRaisesRegex(smoke.SmokeError, "invalid container id"):
            smoke._spawn_podman_pty("--flag-injection")

        captured_cmd: list[list[str]] = []

        def fake_popen(cmd, **_kwargs):
            captured_cmd.append(list(cmd))
            return _StubProc()

        with (
            patch.object(smoke, "_is_devbox", return_value=False),
            patch.object(smoke, "_podman_bin", return_value="/usr/bin/podman"),
            patch.object(smoke.subprocess, "Popen", side_effect=fake_popen),
        ):
            master_fd, _proc = smoke._spawn_podman_pty(_FAKE_CID)
            os.close(master_fd)
        self.assertEqual(captured_cmd[0][-4:], ["start", "-ai", "--", _FAKE_CID])

        with tempfile.TemporaryDirectory() as td:
            info_ok = subprocess.CompletedProcess([], 0, stdout=b"/usr/share/containers/seccomp.json\n", stderr=b"")
            with (
                patch.object(smoke, "_is_devbox", return_value=False),
                patch.object(smoke, "_run_podman", return_value=info_ok),
                patch.object(smoke, "read_checked_source_file", side_effect=SeccompProfileError("bad profile")),
            ):
                with self.assertRaisesRegex(smoke.SmokeError, "Failed to prepare seccomp profile"):
                    smoke._derive_seccomp_into(Path(td))

        stderr_buf = io.StringIO()
        with (
            patch.object(smoke, "run_smoke", side_effect=subprocess.TimeoutExpired("podman", 12)),
            patch.object(smoke.sys, "stderr", stderr_buf),
        ):
            self.assertEqual(smoke.main(["--image", _AGENT_IMAGE]), 1)
        self.assertIn("FAIL opencode launch smoke:", stderr_buf.getvalue())

    def test_image_id_is_pinned_at_start_and_mid_run_drift_stops_cleanly(self):
        inspect_count = 0
        seen_creates: list[tuple[str, ...]] = []

        def fake_run_podman(*args, **_kwargs):
            nonlocal inspect_count
            if args[:2] == ("image", "inspect"):
                inspect_count += 1
                img_id = _FAKE_IMAGE_ID if inspect_count <= 2 else _DRIFTED_IMAGE_ID
                return subprocess.CompletedProcess(args, 0, stdout=(img_id.encode("ascii") + b"\n"), stderr=b"")
            if args[:2] == ("info", "--format"):
                return subprocess.CompletedProcess(args, 0, stdout=b"/fake/seccomp.json\n", stderr=b"")
            if args[0] == "create":
                seen_creates.append(args)
                return subprocess.CompletedProcess(args, 0, stdout=(_FAKE_CID.encode("ascii") + b"\n"), stderr=b"")
            return subprocess.CompletedProcess(args, 0, stdout=b"", stderr=b"")

        def fake_spawn(_cid):
            r_fd, w_fd = os.pipe()
            os.write(w_fd, f"{smoke.SMOKE_MODEL_NAME}\n".encode("ascii"))
            return r_fd, _StubProc(w_fd)

        with (
            patch.object(smoke, "_is_devbox", return_value=False),
            patch.object(smoke, "_run_podman", side_effect=fake_run_podman),
            patch.object(smoke, "read_checked_source_file", return_value=_FAKE_SECCOMP_BODY),
            patch.object(smoke, "_label_sandbox_tree"),
            patch.object(smoke, "_spawn_podman_pty", side_effect=fake_spawn),
            patch.object(smoke, "SETTLE_SECONDS", 0.01),
        ):
            with self.assertRaisesRegex(smoke.SmokeError, r"changed during smoke run"):
                smoke.run_smoke(smoke.SmokeOptions(image=_AGENT_IMAGE, startup_timeout=2.0))
        self.assertEqual(len(seen_creates), 1)
        self.assertIn(_FAKE_IMAGE_ID, seen_creates[0])
        self.assertNotIn(_AGENT_IMAGE, seen_creates[0])


if __name__ == "__main__":
    unittest.main()
