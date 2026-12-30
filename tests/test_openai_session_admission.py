"""Portable coverage for the private managed launch handoff. No Podman or provider traffic."""

from contextlib import contextmanager, ExitStack, nullcontext, suppress
from dataclasses import fields, replace
import dis
import fcntl
from functools import partial
from hashlib import sha256
import io
import json
import os
from pathlib import Path
import runpy
import select
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from fixtures.seccomp_profile import hardening_spec  # noqa: E402
from types import SimpleNamespace
from typing import Any, cast
from unittest.mock import Mock, patch

from oc_claude import fixture as claude_fixture
from oc_claude.session_adapter import ClaudeTextAdapter
from oc_google.text_adapter import SyntheticGoogleTextAdapter
from oc_openai import ordinary_foreground_owner as foreground
from oc_openai import session_admission as admission
from oc_openai import session_attach
from oc_openai import session_broker as broker
from oc_openai.cli import StreamTerminal
from oc_openai.managed import runtime
from oc_openai.session_adapter import OpenAISessionAdapter
from oc_providers import ordinary_composer as composer
from oc_providers import ordinary_selected_route as selected_route
from oc_providers.catalog import (
    DiscoveryBilling, DiscoveryExclusionReason, DiscoveryReadiness, DiscoverySuggestionStatus, DiscoveryUiMode,
    LaunchRefusedError, ResolvedLaunchPlan,
    plan_interactive_launch, revalidate_interactive_launch,
)
from oc_providers import config as provider_config
from oc_providers.config import LaunchDefaults, ProviderConfig
from oc_providers.contracts import (
    ActiveBinding,
    ExposureHoldSummary,
    InstancePreflight,
    PersistedSelection,
    ProviderIntegrityError,
    ProviderInstanceSpec,
    ReadinessState,
    SelectionState,
    RelayMountPaths,
    SlotHandle,
)
from oc_providers.ordinary_discovery_reader import ProfileReadback
from oc_providers.prepared_route import PreparedRouteBinding, PreparedRouteGrant
from oc_providers.registry import UnqualifiedProviderAdapter
from tests import test_ordinary_discovery_reader as discovery_fixture
from tests.test_prepared_provider_route import _ComposerCase
from tests.fixtures.seccomp_profile import guard_real_accounts

setUpModule = guard_real_accounts


def _test_slot_handle(
    slot_root: Path,
    *,
    slot_index: int = 0,
    scoped_id: str = "openai--personal",
    provider_label: str = "personal",
    port: int = 18100,
    build_relay_args=None,
) -> SlotHandle:
    revoked = threading.Event()
    return SlotHandle(
        slot_index=slot_index,
        scoped_id=scoped_id,
        provider_label=provider_label,
        port=port,
        job=SimpleNamespace(revoke=Mock(), lease=SimpleNamespace(active=lambda: True)),
        broker=SimpleNamespace(_revoked=revoked, close=Mock()),
        lease=None,
        build_relay_args=build_relay_args or (lambda spec: ["create", *broker._hardening_args(spec)]),
        mark_relay_created=Mock(),
        confirm_relay_removed=Mock(),
        authorize_lease_release=Mock(),
        deny_lease_release=Mock(),
        bind_release_authority=Mock(),
        lease_release_confirmed=lambda: True,
        relay_paths=RelayMountPaths(
            source_dir=slot_root / "source",
            provider_socket=slot_root / "provider" / "provider.sock",
            grant_dir=slot_root / "grant",
            proof_file=slot_root / "proof" / "relay",
        ),
        revoke_grant=Mock(),
        close_broker=Mock(),
        activate_route=Mock(),
        route_state=lambda: "active",
        is_revoked=revoked.is_set,
        has_active_clients=lambda: False,
    )


POD_ID = "a" * 64
PROFILE_SET_REFUSAL = "The selected provider profile set is not yet qualified"
NAMED_SET = b"""
[providers.openai.personal]
enabled = true
auth_mode = "subscription"

[profile_sets.subscriptions]
default_provider = "openai/personal"
default_model = "choice"

[profile_sets.subscriptions.members]
"openai/personal" = ["choice"]
"""
SELECTED_SET = NAMED_SET + b'\n[launch]\nprofile_set = "subscriptions"\n'


@contextmanager
def make_channel():
    request, send = os.pipe()
    receive, reply = os.pipe()
    channel = admission.AdmissionChannel(request, reply, os.getppid())
    try:
        yield channel, send, receive
    finally:
        channel.finish()
        for fd in (request, send, reply, receive):
            with suppress(OSError):
                os.close(fd)


def valid_spec(sandbox, cwd="construct"):
    return {
        "instance": "default", "pod": "oc", "agent": "oc-agent", "relay": "oc-openai-relay",
        "relay_image": "b" * 64, "agent_image": "c" * 64, "agent_mem": "4g", "level": "s0:c1,c2",
        "sandbox": str(sandbox), "cwd": cwd, "home_vol": "oc-openai-home", "chromium": "oc-chromium",
        "postgres": "", "pg_secret": "", "dind": "", "dind_run": "",
        "provider_filter": "openai/personal", "cli_ui_mode": "mini",
        **hardening_spec(),
    }


def send_frame(fd, frame):
    os.write(fd, json.dumps(frame).encode("ascii") + b"\n")


class AdmissionTests(unittest.TestCase):
    def setUp(self):
        root = self.enterContext(tempfile.TemporaryDirectory())
        self.sandbox = Path(root) / "sandbox"
        self.sandbox.mkdir()
        (self.sandbox / "construct").mkdir()
        self.state = Path(root) / "state"
        self.state.mkdir(mode=0o700)
        self.intent = {
            "instance": "default", "cwd": "construct", "provider_filter": "openai/personal",
            "cli_ui_mode": "mini", "workspace_mode": "automatic", "caller_cwd": "/home/example",
            "lifecycle_dir": str(self.state), "sandbox": str(self.sandbox),
            "worktree_repo": "", "worktree_branch": "",
        }
        self.terminal = StreamTerminal(io.StringIO(), io.StringIO(), io.StringIO())

    def _run_attach_case(self, cli_mode, config_mini, expected_source, *, prepared, outcome=0):
        provider = ProviderInstanceSpec("openai", "personal", True, "subscription")
        ready = InstancePreflight(provider, ReadinessState.READY, ("choice",), route_policy="subscription")
        config = ProviderConfig((provider,), {}, LaunchDefaults(mini=config_mini))
        adapter = SimpleNamespace(is_qualified=lambda _auth, _placement: True)
        with patch.object(self.terminal, "confirm", return_value=True):
            plan = plan_interactive_launch(
                instance_name="default", cwd="construct", provider_filter="openai/personal",
                cli_ui_mode=cli_mode, config=config, adapters={"openai": adapter},
                preflight=lambda _adapter, _spec: ready, terminal=self.terminal,
            )
        self.assertEqual(plan.ui_source, expected_source)
        stop_event = threading.Event()
        home = self.state / "home"
        home.mkdir(exist_ok=True)
        worker = "e" * 64
        receipt = broker._PreparedCreateReceipt(worker, "default", POD_ID, "oc-agent", None, "c" * 64, "marker")
        selector = (
            "--filter", f"id=^{worker}$", "--filter", "label=oc.sandbox=1",
            "--filter", "label=oc.instance=default", "--filter", r"name=^oc\-agent$",
            "--filter", "label=oc.session.create=marker",
        ) if prepared else (worker,)
        guard_released = Mock()
        cleanup_state = {"prepared_pod": POD_ID, "created": guard_released, "checkpoint": Mock()} if prepared else {}
        evidence = SimpleNamespace(
            variables={"CONTAINERS_CONF_OVERRIDE": str(self.state / "worker-attach.conf")},
            options=("--events-backend=file",), verify=Mock(),
        )
        child = Mock(spec=("poll", "wait", "terminate"))
        child.poll.return_value = None if outcome == "cancel" else outcome
        child.wait.return_value = 0

        def create(_spec, _plan, _config, _xdg_dir, coordinator, _proof):
            if prepared:
                coordinator._verified_creates[worker] = receipt
            return worker

        def spawn(*_args, **_kwargs):
            if prepared:
                verified.assert_called_once_with(receipt)
                guard_released.assert_called_once_with()
            if outcome == "cancel":
                stop_event.set()
            return child

        with (
            patch.object(broker, "_verify_pod_with_containers", return_value=(POD_ID, [])),
            patch.object(broker, "build_multi_provider_opencode_config", return_value={}),
            patch.object(broker, "_ensure_containers_idle"),
            patch.object(broker, "_open_single_admitted_slot"),
            patch.object(broker._SessionSlotCoordinator, "any_active", return_value=True),
            patch.object(broker, "_start_session_agent", side_effect=create),
            patch.object(broker, "_verify_prepared_create") as verified,
            patch.object(broker, "filtered_attach_evidence", return_value=nullcontext(evidence)),
            patch.object(broker, "_filtered_container_exists", return_value=True),
            patch.object(broker, "_inspect_prepared_identity"),
            patch.object(broker, "_remove_filtered_container") as remove_prepared,
            patch.object(broker, "_remove_container_verified") as remove_unprepared,
            patch.object(broker, "account_home", return_value=home),
            patch.dict(os.environ, {"TERM": "xterm", "OPENAI_API_KEY": "synthetic-ambient-key"}, clear=True),
            patch.object(broker.subprocess, "Popen", side_effect=spawn) as popen,
            patch.object(broker, "podman", return_value=subprocess.CompletedProcess([], 0)) as podman,
        ):
            run_session = partial(
                broker._run_multi_slot_session, valid_spec(self.sandbox), plan, {},
                self.state, stop_event, self.terminal, cleanup_state,
            )
            if outcome == "cancel":
                with self.assertRaisesRegex(broker.ConnectionError, "connection_retired"):
                    run_session()
            else:
                self.assertEqual(run_session(), outcome)

        self.assertTrue(cleanup_state["clean"])
        if prepared:
            remove_prepared.assert_called_once_with(worker, selector, force=True)
            remove_unprepared.assert_not_called()
        else:
            remove_unprepared.assert_called_once_with(worker)
            remove_prepared.assert_not_called()
        if outcome == 0 and prepared:
            evidence.verify.assert_called_once_with()
        else:
            evidence.verify.assert_not_called()
        if outcome == "cancel":
            podman.assert_called_once_with("stop", "-t", "2", *selector, check=False, timeout=6)
            child.terminate.assert_called_once_with()
            child.wait.assert_called_once_with(timeout=broker._ATTACH_REAP_SECONDS)
        else:
            podman.assert_not_called()
            child.terminate.assert_not_called()
            child.wait.assert_not_called()

        runtime_dir = f"/run/user/{os.getuid()}"
        host_overrides = [f"CONTAINERS_CONF_OVERRIDE={self.state / 'worker-attach.conf'}"] if prepared else []
        event_options = ["--events-backend=file"] if prepared else []
        popen.assert_called_once_with(
            [
                "/usr/bin/host-spawn", "--env=", "/usr/bin/env", "-i",
                "PATH=/usr/bin:/bin", f"HOME={home}", "TERM=xterm", f"XDG_RUNTIME_DIR={runtime_dir}",
                f"DBUS_SESSION_BUS_ADDRESS=unix:path={runtime_dir}/bus", *host_overrides,
                "/usr/bin/podman", "--remote=false", "--default-mounts-file=/dev/null", *event_options,
                "start", "-ai", "--detach-keys=", *selector,
            ],
            env={
                "PATH": "/usr/bin:/bin", "HOME": str(home), "TERM": "xterm",
                "DBUS_SESSION_BUS_ADDRESS": f"unix:path=/run/host{runtime_dir}/bus",
            },
        )

    def test_attach_argv_disables_detach_keys_for_full_and_mini(self):
        for cli, configured_mini, source in (
            ("mini", False, "--mini"),
            ("default", True, "providers.toml"),
            ("full", True, "--no-mini"),
            ("default", False, "default"),
        ):
            for prepared in (False, True):
                with self.subTest(cli=cli, configured_mini=configured_mini, prepared=prepared):
                    self._run_attach_case(cli, configured_mini, source, prepared=prepared)

    def test_attach_argv_option_rejection_tears_down_without_retry(self):
        self._run_attach_case("mini", False, "--mini", prepared=True, outcome=125)

    def test_attach_argv_cancellation_stops_exact_worker_and_reaps_without_retry(self):
        self._run_attach_case("mini", False, "--mini", prepared=True, outcome="cancel")

    def test_bootstrap_requires_launcher_and_does_not_inherit_control_descriptors(self):
        helper = self.state / "oc-openai-session.py"
        shutil.copy(Path(__file__).resolve().parents[1] / helper.name, helper)
        admission_packages = runpy.run_path(str(Path(__file__).resolve().parents[1] / helper.name))["_ADMISSION_PACKAGES"]
        self.assertIn("oc_openai", admission_packages)
        self.assertIn("oc_google", admission_packages)
        for name in admission_packages:
            package = self.state / name
            package.mkdir()
            (package / "__init__.py").touch()
        (self.state / "oc_orchestrator" / "runtime.py").write_text(
            "def configure_host_mode(mode): assert mode in ('local', 'distrobox')\n", encoding="ascii",
        )
        (self.state / "oc_openai" / "cli.py").write_text(
            "def StreamTerminal(*streams): return streams\n", encoding="ascii",
        )
        (self.state / "oc_openai" / "session_admission.py").write_text(
            "import os, subprocess\n"
            "def AdmissionChannel(reader, writer, owner): return reader, writer, owner\n"
            "def run_admission_session(channel, terminal):\n"
            "    reader, writer, owner = channel\n"
            "    check = 'import os; assert not any(os.path.exists(f\"/proc/self/fd/{fd}\") for fd in (3, 4))'\n"
            "    subprocess.run(['/usr/bin/python3', '-IB', '-c', check], close_fds=False, check=True)\n"
            "    os.write(writer, b'VALID\\n')\n"
            "    assert os.read(reader, 5) == b'owner'\n"
            "    return 0\n", encoding="ascii",
        )
        launcher = self.state / "oc-sandbox"
        launcher.write_text(
            "set -euo pipefail\n"
            'coproc ADMISSION { exec /usr/bin/python3 -IB "$1" --admission distrobox 3<&0 4>&1; }\n'
            'pid=$!\n'
            'IFS= read -r -t 3 -u "${ADMISSION[0]}" reply\n'
            '[[ $reply == VALID ]]\n'
            'printf owner >&"${ADMISSION[1]}"\n'
            'wait "$pid"\n', encoding="ascii",
        )
        private = subprocess.run(
            ["/usr/bin/bash", "-p", str(launcher), str(helper)],
            stdin=subprocess.DEVNULL, capture_output=True, timeout=5,
        )
        self.assertEqual(private.returncode, 0, private.stderr)
        direct = subprocess.run(
            ["/usr/bin/python3", "-IB", str(helper), "--admission", "distrobox"],
            stdin=subprocess.DEVNULL, capture_output=True, timeout=5,
        )
        self.assertEqual(direct.returncode, 1)
        self.assertIn(b"trusted workstation supervisor unavailable", direct.stderr)

        no_arg = subprocess.run(
            ["/usr/bin/python3", "-IB", str(helper)],
            stdin=subprocess.DEVNULL, capture_output=True, timeout=5,
        )
        self.assertEqual(no_arg.returncode, 2)
        self.assertIn(b"isolated workstation supervisor invocation required", no_arg.stderr)

        # Non-shebang bash forms (-s, omitted -p, option-argument like -o pipefail) must be refused.
        check_cmd = (
            'coproc ADMISSION { exec /usr/bin/python3 -IB "$1" --admission distrobox 3<&0 4>&1; }\n'
            'wait "$!"\n'
        )
        for label, argv, stdin_bytes in (
            ("stdin_s", ["/usr/bin/bash", "-s", str(launcher)], check_cmd.replace('"$1"', f'"{helper}"').encode()),
            ("missing_p", ["/usr/bin/bash", str(launcher), str(helper)], b""),
            ("option_arg", ["/usr/bin/bash", "-o", "pipefail", str(launcher), str(helper)], b""),
        ):
            with self.subTest(form=label):
                rejected = subprocess.run(
                    argv,
                    input=stdin_bytes,
                    capture_output=True,
                    timeout=5,
                )
                self.assertEqual(rejected.returncode, 1, rejected.stderr)
                self.assertIn(b"trusted workstation supervisor unavailable", rejected.stderr)

        # Damaged oc_google package must stop startup with a clear refusal message.
        bad_google = self.state / "oc_google" / "tampered.txt"
        bad_google.write_text("bad", encoding="ascii")
        try:
            damaged = subprocess.run(
                ["/usr/bin/bash", "-p", str(launcher), str(helper)],
                stdin=subprocess.DEVNULL, capture_output=True, timeout=5,
            )
            self.assertEqual(damaged.returncode, 1, damaged.stderr)
            self.assertIn(b"trusted workstation supervisor unavailable", damaged.stderr)
        finally:
            bad_google.unlink()
        restored = subprocess.run(
            ["/usr/bin/bash", "-p", str(launcher), str(helper)],
            stdin=subprocess.DEVNULL, capture_output=True, timeout=5,
        )
        self.assertEqual(restored.returncode, 0, restored.stderr)

    def test_frame_rejects_duplicates_and_oversize(self):
        for payload in (b'{"key":1,"key":2}\n', b"{}\n{}\n", b"\n"):
            with self.subTest(payload=payload), make_channel() as (channel, send, _):
                os.write(send, payload)
                deadline = time.monotonic() + 1
                with self.assertRaises(ValueError):
                    channel.read_frame(deadline)
        with make_channel() as (channel, send, _), patch.object(admission, "MAX_FRAME", 4):
            os.write(send, b"12345\n")
            deadline = time.monotonic() + 1
            with self.assertRaisesRegex(ValueError, "Oversized"):
                channel.read_frame(deadline)

    def test_fresh_pod_rollback_disposition_precedes_possible_broker_create(self):
        for fresh, may_create in ((True, False), (True, True), (False, False)):
            with self.subTest(fresh=fresh, may_create=may_create), make_channel() as (channel, _, receive):
                with patch.object(admission.select, "select", wraps=admission.select.select) as ready:
                    # The mocked final wait avoids waiting for the normal driver's pipe close.
                    ready.side_effect = [([], [], []), ([], [channel.writer], []), ([], [], [])] if fresh and not may_create else []
                    with admission._rollback_disposition(channel, {"fresh_pod": fresh}) as possible_create:
                        if may_create:
                            possible_create()
                if fresh and not may_create:
                    self.assertEqual(os.read(receive, 64), b"FAILED_SAFE\n")
                    self.assertEqual(os.read(receive, 64), b"")
                else:
                    self.assertEqual(select.select([receive], [], [], 0)[0], [])

    def test_idle_terminal_choice_stops_on_owner_loss(self):
        with make_channel() as (channel, send, _):
            prompt = admission.AdmissionTerminal(self.terminal, channel, time.monotonic() + 3)
            with tempfile.TemporaryFile() as tty_fixture:
                os.close(send)
                fd = tty_fixture.fileno()
                with self.assertRaisesRegex(LaunchRefusedError, "owner channel closed"):
                    prompt._read_bounded_line(fd, 8)
            self.assertTrue(channel.cancelled.is_set())

    def test_restart_watch_cancels_on_owner_loss_even_with_pipe_open(self):
        with make_channel() as (channel, _, __):
            channel.watch_owner()
            channel.finish()
            with patch.object(channel, "_owner_missing", return_value=True):
                channel.watch_owner()
                self.assertTrue(channel.cancelled.wait(1))
            self.assertTrue(channel.cancelled.is_set())

    def test_workspace_record_and_replacement(self):
        expected = admission._expected_workspace(self.intent, self.sandbox)
        spec = valid_spec(self.sandbox)
        before = admission._verify_workspace(spec, self.intent, self.sandbox, expected)
        (self.sandbox / "construct").rename(self.sandbox / "old")
        (self.sandbox / "construct").mkdir()
        self.assertNotEqual(admission._verify_workspace(spec, self.intent, self.sandbox, expected), before)
        with self.assertRaisesRegex(ValueError, "differs from the approved request"):
            admission._verify_workspace({**spec, "cwd": "wrong"}, self.intent, self.sandbox, expected)
        (self.sandbox / "construct").rmdir()
        (self.sandbox / "construct").symlink_to(self.sandbox / "old")
        with self.assertRaises(OSError):
            admission._verify_workspace(spec, self.intent, self.sandbox, expected)

    def test_inferred_workspace_requires_original_caller_and_exact_record(self):
        intent = {
            **self.intent, "instance": "work", "cwd": "wt/work", "caller_cwd": str(self.sandbox / "repository" / "sub"),
        }
        expected = admission._expected_workspace(intent, self.sandbox)
        record_dir = self.state / "worktrees"
        record_dir.mkdir(mode=0o700)
        record = record_dir / "work"
        record.write_text("wt/repository/work\nrepository\nwork\n", encoding="ascii")
        record.chmod(0o600)
        (self.sandbox / "wt/repository/work").mkdir(parents=True)
        spec = {**valid_spec(self.sandbox), "instance": "work", "cwd": "wt/repository/work"}
        admission._verify_workspace(spec, intent, self.sandbox, expected)
        with self.assertRaisesRegex(ValueError, "differs from the approved selector"):
            admission._verify_workspace(spec, {**intent, "caller_cwd": "/outside"}, self.sandbox, expected)

    def test_overlap_keeps_lock_when_parent_helper_exits(self):
        helper = Path(__file__).resolve().parents[1] / "oc-setup-lock.py"
        owner = subprocess.Popen(
            ["/usr/bin/python3", "-I", str(helper), str(self.state), "lifecycle", "shared", "default", str(os.getpid())],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        )
        try:
            self.assertTrue(select.select([owner.stdout], [], [], 5)[0])
            self.assertEqual(owner.stdout.readline(), b"LOCKED\n")
            with patch.object(admission.os, "getppid", return_value=os.getpid()):
                with admission._lifecycle_guard(self.intent, self.sandbox, os.getpid(), owner.pid, lambda: None):
                    owner.stdin.close()
                    self.assertEqual(owner.wait(timeout=3), 0)
                    with (self.state / "lifecycle.lock").open("rb") as competitor:
                        with self.assertRaises(BlockingIOError):
                            fcntl.flock(competitor, fcntl.LOCK_EX | fcntl.LOCK_NB)
            with (self.state / "lifecycle.lock").open("rb") as competitor:
                fcntl.flock(competitor, fcntl.LOCK_EX | fcntl.LOCK_NB)
        finally:
            if owner.poll() is None:
                owner.kill()
                owner.wait(timeout=3)
            for pipe in (owner.stdin, owner.stdout, owner.stderr):
                pipe.close()

    def test_qualification_and_config_drift_gate_before_session_effects(self):
        for qualification, configs, should_admit in (
            (2, [(None, None)], False),
            (0, [(None, None), (None, None), (None, "changed")], True),
        ):
            with self.subTest(qualification=qualification), make_channel() as (channel, send, receive):
                events = []
                placement = {"spec": valid_spec(self.sandbox), "pod_id": POD_ID, "lifecycle_pid": 1234}

                def prepare():
                    if select.select([receive], [], [], 2)[0]:
                        events.append(os.read(receive, 64))
                        send_frame(send, placement)

                send_frame(send, self.intent)
                owner = threading.Thread(target=prepare, daemon=True)
                owner.start()
                with (
                    patch.object(broker, "_qualify_session", return_value=qualification),
                    patch.object(admission, "load_managed_provider_config_with_digest", side_effect=configs),
                    patch.object(broker, "_resolve_adapters_and_lock_dir", return_value=({}, self.state)),
                    patch.object(admission, "plan_interactive_launch", return_value=SimpleNamespace(admitted=())) as planner,
                    patch.object(admission, "_lifecycle_guard", return_value=nullcontext()),
                    patch.object(admission, "_report_prepared_workspace"),
                    patch.object(broker, "_run_admitted_session") as guarded_effects,
                ):
                    result = admission.run_admission_session(channel, self.terminal)
                owner.join(timeout=3)
                self.assertEqual(bool(events), should_admit)
                self.assertEqual(events, [b"ADMITTED\n"] if should_admit else [])
                self.assertEqual(result, 1 if should_admit else 2)
                self.assertEqual(planner.call_count, int(should_admit))
                guarded_effects.assert_not_called()

    def test_a_launch_asks_only_the_providers_it_can_use(self):
        gpt = ProviderInstanceSpec("openai", "personal", True, "subscription")
        intent = {**self.intent, "provider_filter": ""}
        channel = SimpleNamespace(cancelled=threading.Event())
        for title, others in (
            ("not configured", ()), ("disabled", (ProviderInstanceSpec("claude", "work", False, "subscription"),)),
        ):
            openai = Mock(spec=("is_qualified", "active_label", "selection_state", "preflight_instance"))
            openai.is_qualified.return_value = True
            openai.active_label.return_value = "personal"
            openai.selection_state.return_value = PersistedSelection(SelectionState.SELECTED, "personal")
            openai.preflight_instance.return_value = InstancePreflight(
                gpt, ReadinessState.READY, ("choice",), route_policy="subscription",
            )
            # Whatever a launch asks this adapter ends the test: it has no attribute at all.
            adapters = {"openai": openai, "claude": Mock(spec=())}
            loaded = ProviderConfig((gpt, *others), {}, LaunchDefaults()), "digest"
            with (
                self.subTest(title), patch.object(self.terminal, "confirm", return_value=True),
                patch.object(admission, "load_managed_provider_config_with_digest", return_value=loaded),
                patch.object(broker, "_resolve_adapters_and_lock_dir", return_value=(adapters, self.state)),
            ):
                config, digest, used, _lock_dir, selection, plan = admission._plan_admitted_launch(
                    intent, channel, self.terminal, time.monotonic() + 30.0, None,
                )
                self.assertEqual([item.spec for item in plan.admitted], [gpt])
                admission._verify_admission_snapshot(intent, config, digest, used, selection)
                openai.selection_state.return_value = PersistedSelection(SelectionState.SELECTED, "work")
                with self.assertRaises(LaunchRefusedError) as drift:
                    admission._verify_admission_snapshot(intent, config, digest, used, selection)
                self.assertEqual(drift.exception.code, "launch_config_drift")

    def test_a_direct_start_outside_the_devbox_refuses_before_any_socket(self):
        def admit(provider_filter, terminal):
            with make_channel() as (channel, send, receive):
                send_frame(send, {**self.intent, "provider_filter": provider_filter})
                result = admission.run_admission_session(channel, terminal)
                self.assertEqual(select.select([receive], [], [], 0)[0], [])
            return result

        def run_admitted(provider_filter, terminal):
            return broker.run_interactive_session(
                {**valid_spec(self.sandbox), "provider_filter": provider_filter}, terminal,
            )

        # The host has no bridge to a host: that is what makes it no devbox. Nothing else is replaced in the check.
        for start in (admit, run_admitted):
            for provider_filter in ("", "claude", "claude/work", "google/work", "openai/personal"):
                terminal = StreamTerminal(io.StringIO(), io.StringIO(), io.StringIO())
                with (
                    self.subTest(start=start.__name__, provider_filter=provider_filter),
                    patch.object(StreamTerminal, "attended", return_value=True),
                    patch.object(runtime, "HOST_SPAWN", str(self.state / "no-host-bridge")),
                    patch.object(runtime, "host_command") as host_command,
                    patch.object(socket, "socket") as opened,
                    patch.object(broker, "_resolve_adapters_and_lock_dir") as adapters,
                    patch.object(admission, "load_managed_provider_config_with_digest") as admission_config,
                    patch.object(broker, "_load_session_config") as session_config,
                    patch.object(broker, "_run_admitted_session") as effects,
                ):
                    self.assertEqual(start(provider_filter, terminal), 1)
                    for step in (host_command, opened, adapters, admission_config, session_config, effects):
                        step.assert_not_called()
                    self.assertEqual(
                        terminal.errors.getvalue(),
                        "oc-sandbox openai: Interactive managed provider sessions require the qualified devbox host "
                        "with SELinux enforcing.\n",
                    )

    def test_selected_set_refuses_before_admission_even_with_explicit_provider(self):
        for provider_filter in ("", "openai/personal"):
            with self.subTest(provider_filter=provider_filter), make_channel() as (channel, send, receive):
                send_frame(send, {**self.intent, "provider_filter": provider_filter})
                terminal = StreamTerminal(io.StringIO(), io.StringIO(), io.StringIO())
                with (
                    patch.object(provider_config, "default_config_dir", return_value=self.state),
                    patch.object(provider_config, "_read_trusted_toml_bytes", return_value=SELECTED_SET),
                    patch.object(broker, "_qualify_session", return_value=0),
                    patch.object(broker, "_resolve_adapters_and_lock_dir") as adapters,
                    patch.object(broker, "_run_admitted_session") as effects,
                ):
                    self.assertEqual(admission.run_admission_session(channel, terminal), 1)
                self.assertIn(PROFILE_SET_REFUSAL, terminal.errors.getvalue())
                self.assertEqual(select.select([receive], [], [], 0)[0], [])
                adapters.assert_not_called()
                effects.assert_not_called()

    def test_preconfirmed_broker_refuses_selected_set_with_matching_digest(self):
        provider = ProviderInstanceSpec("openai", "personal", True, "subscription")
        ready = InstancePreflight(provider, ReadinessState.READY, ("choice",), route_policy="subscription")
        plan = ResolvedLaunchPlan((ready,), (), {}, provider.scoped_id, "choice", "mini", "fixture")
        adapter = SimpleNamespace(is_qualified=lambda *_: True)
        for raw, selected in ((NAMED_SET, False), (SELECTED_SET, True)):
            with self.subTest(selected=selected):
                terminal = StreamTerminal(io.StringIO(), io.StringIO(), io.StringIO())
                approval = SimpleNamespace(
                    providers_config_digest=provider_config.hash_providers_config_bytes(raw),
                    ui_mode="mini", scoped_provider_id=provider.scoped_id, approved_model="choice",
                    auth_mode="subscription",
                )
                options = broker.ProofSessionOptions(SimpleNamespace(approval=approval), preconfirmed_plan=plan)
                with (
                    patch.object(provider_config, "_read_trusted_toml_bytes", return_value=raw),
                    patch.object(broker, "_qualify_session", return_value=0),
                    patch.object(broker, "_resolve_adapters_and_lock_dir",
                                 return_value=({"openai": adapter}, self.state)) as adapters,
                    patch.object(broker, "_run_admitted_session", return_value=0) as effects,
                ):
                    result = broker.run_interactive_session(
                        valid_spec(self.sandbox), terminal, config_dir=self.state, proof_options=options,
                    )
                self.assertEqual(result, int(selected))
                self.assertEqual(adapters.call_count, int(not selected))
                self.assertEqual(effects.call_count, int(not selected))
                if selected:
                    self.assertIn(PROFILE_SET_REFUSAL, terminal.errors.getvalue())

    def test_change_only_to_dormant_declarations_stops_before_admitted_ack(self):
        changed = NAMED_SET.replace(b'["choice"]', b'["choice", "other"]')
        with make_channel() as (channel, send, receive):
            send_frame(send, self.intent)
            with (
                patch.object(provider_config, "default_config_dir", return_value=self.state),
                patch.object(provider_config, "_read_trusted_toml_bytes", side_effect=(NAMED_SET, changed)),
                patch.object(broker, "_qualify_session", return_value=0),
                patch.object(broker, "_resolve_adapters_and_lock_dir", return_value=({}, self.state)),
                patch.object(admission, "plan_interactive_launch", return_value=SimpleNamespace(admitted=())) as planner,
                patch.object(broker, "_run_admitted_session") as effects,
            ):
                self.assertEqual(admission.run_admission_session(channel, self.terminal), 1)
            self.assertEqual(select.select([receive], [], [], 0)[0], [])
        self.assertIn("Provider configuration or selection changed", self.terminal.errors.getvalue())
        planner.assert_called_once()
        effects.assert_not_called()

    def test_route_revalidation_compares_all_models_holds_and_registration(self):
        provider = ProviderInstanceSpec("openai", "personal", True, "subscription")
        old = InstancePreflight(provider, ReadinessState.READY, ("choice", "other"), None, "subscription", "v1")
        plan = ResolvedLaunchPlan((old,), (), {}, provider.scoped_id, "choice", "mini", "--mini")
        for update in (
            {"models": ("choice",)},
            {"exposure_hold": ExposureHoldSummary("openai", 1, 0, "d" * 64)},
            {"handle": "v2"},
            {"route_policy": "metered"},
        ):
            adapter = Mock(spec=("is_qualified", "preflight_instance"))
            adapter.is_qualified.return_value = True
            adapter.preflight_instance.return_value = replace(old, **update)
            deadline = time.monotonic() + 1
            cancelled = threading.Event()
            with self.subTest(update=update), self.assertRaisesRegex(LaunchRefusedError, "approved route"):
                revalidate_interactive_launch(
                    plan, {"openai": adapter}, deadline=deadline,
                    cancelled=cancelled, checkpoint=lambda: None,
                )

    def test_admission_observes_hold_created_during_model_discovery(self):
        provider = ProviderInstanceSpec("openai", "personal", True, "subscription")
        hold = ExposureHoldSummary("openai", 1, 0, "d" * 64)
        observed_hold = None
        connection = Mock(spec=("models_with_metadata",))
        backend = SimpleNamespace(profile_connection=lambda _label: (object(), connection, object()))
        adapter = OpenAISessionAdapter(backend)

        def discover(*_args, **_kwargs):
            nonlocal observed_hold
            observed_hold = hold
            return ("choice",), {}

        connection.models_with_metadata.side_effect = discover
        with patch.object(adapter, "_inspect_shared_exposure", side_effect=lambda _backend, **_: observed_hold):
            route = adapter.preflight_for_admission(
                provider, deadline=time.monotonic() + 1, cancelled=threading.Event(),
            )
        self.assertEqual(route.exposure_hold, hold)

    def test_closing_messages_wait_for_the_guard_and_keep_their_order(self):
        events = []
        terminal = SimpleNamespace(
            write=lambda message: events.append(("write", message)),
            error=lambda message: events.append(("error", message)),
        )
        with self.assertRaises(KeyboardInterrupt), admission._deferred_guard_messages(terminal) as held:
            budget = broker.LaunchBudgetCoordinator(max_total_requests=10)
            held.write("first")
            held.error("second")
            budget._total_warned = True
            broker._emit_budget_summary(held, budget)
            self.assertEqual(events, [])
            raise KeyboardInterrupt
        self.assertEqual(events[:2], [("write", "first"), ("error", "second")])
        self.assertEqual([kind for kind, _ in events], ["write", "error", "write"])
        self.assertTrue(events[2][1].startswith("[budget] Launch total: 0/10"))

    def test_two_ack_boundaries_preserve_the_plan_and_release_guard(self):
        with make_channel() as (channel, send, receive):
            placement = {"spec": valid_spec(self.sandbox), "pod_id": POD_ID, "lifecycle_pid": 1234}
            plan = SimpleNamespace(admitted=())
            stages = []
            route_checks = []
            replies = []
            observed = threading.Event()

            @contextmanager
            def guarded(*args):
                stages.append("guard held")
                try:
                    yield
                finally:
                    stages.append("guard released")

            def prepare():
                if select.select([receive], [], [], 2)[0]:
                    replies.append(os.read(receive, 64))
                    send_frame(send, placement)
                if select.select([receive], [], [], 2)[0]:
                    replies.append(os.read(receive, 64))
                    replies.append(os.read(receive, 64))
                observed.set()

            def create(spec, approved, _adapters, _lock_dir, session_terminal, _proof_options, **hooks):
                self.assertIs(approved, plan)
                self.assertEqual(spec, placement["spec"])
                session_terminal.write("[budget] fixture line")
                self.assertEqual(hooks["prepared_pod"], POD_ID)
                hooks["checkpoint"]()
                route_checks.append(revalidate.call_count)
                hooks["before_lease"]()
                route_checks.append(revalidate.call_count)
                stages.append("created")
                hooks["created"]()
                route_checks.append(revalidate.call_count)
                stages.append("attached")
                return 0

            send_frame(send, self.intent)
            owner = threading.Thread(target=prepare, daemon=True)
            owner.start()
            with (
                patch.object(broker, "_qualify_session", return_value=0),
                patch.object(admission, "load_managed_provider_config_with_digest", return_value=(None, None)),
                patch.object(broker, "_resolve_adapters_and_lock_dir", return_value=({}, self.state)),
                patch.object(admission, "plan_interactive_launch", return_value=plan),
                patch.object(admission, "revalidate_interactive_launch") as revalidate,
                patch.object(admission, "_lifecycle_guard", side_effect=guarded),
                patch.object(admission, "_report_prepared_workspace"),
                patch.object(broker, "_run_admitted_session", side_effect=create),
            ):
                self.assertEqual(admission.run_admission_session(channel, self.terminal), 0)
            self.assertEqual(route_checks, [1, 2, 3])
            self.assertTrue(observed.wait(3))
            self.assertEqual(replies, [b"ADMITTED\n", b"CREATED\n", b""])
            self.assertEqual(stages, ["guard held", "created", "guard released", "attached"])
            self.assertIn("[budget] fixture line\n", self.terminal.writer.getvalue())

    def test_prepared_owner_opens_only_the_approved_named_text_route(self):
        self._assert_prepared_route_config_binding("8" * 64)

    def test_prepared_digest_mismatch_stops_before_broker_effects(self):
        self._assert_prepared_route_config_binding("a" * 64, expect_refused=True)

    def test_a_wrong_grant_a_late_creation_or_a_moved_workspace_stops_before_the_worker(self):
        for fault in ("grant", "timeout", "workspace"):
            with self.subTest(fault=fault):
                self._assert_prepared_route_config_binding("8" * 64, fault=fault)

    def _assert_prepared_route_config_binding(self, grant_digest, *, expect_refused=False, fault=None):
        active = ProviderInstanceSpec("google", "personal", True, "subscription")
        sibling = ProviderInstanceSpec("google", "work", True, "subscription")
        plan = ResolvedLaunchPlan(
            tuple(InstancePreflight(row, ReadinessState.READY, ("shared", "other"), route_policy="synthetic")
                  for row in (active, sibling)),
            (), {}, active.scoped_id, "shared", "mini", "cli",
        )
        grants = []
        opened = []
        replies = []
        adapter = Mock(requires_prepared_grant=True)

        def prepare_route(_plan, _digest, _spec, cancelled):
            binding = PreparedRouteBinding(
                ActiveBinding("google", "lineage", "generation", "personal", "epoch"),
                "subscription", "shared", "synthetic", "worker", "turn", grant_digest, "9" * 64, None,
            )
            grant = PreparedRouteGrant(
                binding, fence=threading.Lock(), pending_stop=cancelled,
                current_binding=lambda: binding, deadline=time.monotonic() + 10,
            )
            grants.append((grant, binding))
            return object() if fault == "grant" else grant

        def provider_config_entry(item, *, port, worker_token, display_label):
            return {
                "name": f"Google Subscription ({display_label})",
                "package": "@opencode/ai/providers/openai-compatible/chat",
                "settings": {"baseURL": f"http://127.0.0.1:{port}/v1", "apiKey": worker_token},
                "models": {
                    slug: {"name": slug, "capabilities": {"tools": True, "input": ["text"], "output": ["text"]},
                           "limit": {"context": 32, "output": 12}}
                    for slug in item.models
                },
            }

        @contextmanager
        def open_slot(item, *, slot_index, slot_root, port, worker_token, prepared_grant, **_kwargs):
            grant, binding = grants[0]
            grant.require_prepared(prepared_grant, binding)
            opened.append((item.spec, item.models, worker_token))
            for subdir in ("provider", "proof"):
                (slot_root / subdir).mkdir()
            handle = _test_slot_handle(
                slot_root, slot_index=slot_index, scoped_id=item.spec.scoped_id,
                provider_label=item.spec.qualified_name, port=port,
            )
            yield handle

        def start_worker(_spec, worker_plan, cfg, _xdg_dir, _coordinator, proof_options):
            self.assertIsNone(proof_options)
            self.assertEqual(tuple(item.spec for item in worker_plan.admitted), (active,))
            self.assertEqual(worker_plan.ui_mode, "mini")
            config = json.loads(cfg.read_bytes())
            self.assertEqual(tuple(config["providers"]), (active.scoped_id,))
            route = config["providers"][active.scoped_id]
            self.assertEqual(route["settings"]["apiKey"], opened[0][2])
            self.assertEqual(tuple(route["models"]), ("shared",))
            self.assertFalse(route["models"]["shared"]["capabilities"]["tools"])
            self.assertNotIn("mcp", config)
            self.assertNotIn(grants[0][0].reference.value, cfg.read_text())
            return "e" * 64

        def attach(_agent, coordinator, stopped, _root, cleanup, cutover):
            self.assertIsNone(cutover)
            broker._release_session_creation_guard(coordinator, stopped, cleanup)
            return 0

        adapter.provider_config_entry = provider_config_entry
        adapter.open_slot = open_slot
        placement = {
            "spec": {**valid_spec(self.sandbox), "provider_filter": ""},
            "pod_id": POD_ID, "lifecycle_pid": 1234,
        }
        with make_channel() as (channel, send, receive):
            def owner():
                if select.select([receive], [], [], 2)[0]:
                    replies.append(os.read(receive, 64))
                    send_frame(send, placement)
                if select.select([receive], [], [], 2)[0]:
                    replies.append(os.read(receive, 64))

            send_frame(send, {**self.intent, "provider_filter": ""})
            owner_thread = threading.Thread(target=owner, daemon=True)
            owner_thread.start()
            with (
                patch.object(broker, "_qualify_session", return_value=0),
                patch.object(admission, "load_managed_provider_config_with_digest", return_value=(None, "8" * 64)),
                patch.object(broker, "_resolve_adapters_and_lock_dir", return_value=({"google": adapter}, self.state)),
                patch.object(admission, "plan_interactive_launch", return_value=plan),
                patch.object(admission, "revalidate_interactive_launch"),
                patch.object(admission, "_lifecycle_guard", return_value=nullcontext()),
                patch.object(admission, "_report_prepared_workspace"),
                patch.object(broker, "SHARED_TMP", self.state),
                patch.object(broker, "_verify_pod_with_containers", return_value=(POD_ID, [])) as verify_pod,
                patch.object(broker, "_ensure_containers_idle"),
                patch.object(broker, "_start_and_verify_slot_relay", return_value="d" * 64) as relay,
                patch.object(broker, "_start_session_agent", side_effect=start_worker) as worker,
                patch.object(broker, "_attach_session_worker", side_effect=attach),
                patch.object(broker._SessionSlotCoordinator, "remove_created_container"),
                patch.object(admission, "CREATION_SECONDS", -1 if fault == "timeout" else admission.CREATION_SECONDS),
                patch.object(admission, "_verify_workspace", side_effect=self._moving_workspace(fault)),
            ):
                result = admission.run_admission_session(channel, self.terminal, prepare_route=prepare_route)
            owner_thread.join(timeout=3)
        if fault is not None:
            self.assertEqual(result, 1)
            relay.assert_not_called()
            worker.assert_not_called()
            self.assertEqual(opened, [])
            return
        if expect_refused:
            self.assertEqual((result, replies, opened), (1, [b"ADMITTED\n"], []))
            verify_pod.assert_not_called()
            relay.assert_not_called()
            worker.assert_not_called()
        else:
            self.assertEqual((result, replies), (0, [b"ADMITTED\n", b"CREATED\n"]))
            self.assertEqual([(item, models) for item, models, _ in opened], [(active, ("shared",))])
            relay.assert_called_once()
        grant, binding = grants[0]
        with self.assertRaisesRegex(ProviderIntegrityError, "prepared_route_refused"):
            grant.require_prepared(grant.reference, binding)
        self.assertEqual(list(self.state.glob("oc-chat-*")), [])

    @staticmethod
    def _moving_workspace(fault):
        real = admission._verify_workspace
        calls = []

        def verify(*args):
            selected = real(*args)
            calls.append(selected)
            # Each later check sees a different directory for the same workspace.
            return (*selected[:3], selected[3] + len(calls) - 1) if fault == "workspace" else selected

        return verify

    def test_hold_drift_closes_guarded_launch_at_each_lease_and_before_ack(self):
        providers = [ProviderInstanceSpec("openai", label, True, "subscription") for label in ("personal", "work")]
        approved = tuple(
            InstancePreflight(spec, ReadinessState.READY, ("choice",), None, "subscription", spec.label)
            for spec in providers
        )
        plan = ResolvedLaunchPlan(approved, (), {}, providers[0].scoped_id, "choice", "mini", "--mini")
        for drift_phase, lease_count in (("preparation", 0), ("first lease", 1), ("worker create", 2)):
            with self.subTest(drift_phase=drift_phase), make_channel() as (channel, send, receive):
                self._guarded_hold_drift(channel, send, receive, plan, drift_phase, lease_count)

    def _guarded_hold_drift(self, channel, send, receive, plan, drift_phase, lease_count):
        hold = ExposureHoldSummary("openai", 1, 0, "d" * 64)
        observed_hold = None
        replies = []
        opened = []
        retired = []
        placement = {
            "spec": {**valid_spec(self.sandbox), "provider_filter": ""},
            "pod_id": POD_ID, "lifecycle_pid": 1234,
        }
        intent = {**self.intent, "provider_filter": ""}

        def preflight(spec):
            route = next(item for item in plan.admitted if item.spec == spec)
            return replace(route, exposure_hold=observed_hold)

        adapter = Mock(spec=("selection_state", "is_qualified", "preflight_instance"))
        adapter.is_qualified.return_value = True
        adapter.preflight_instance.side_effect = preflight

        def prepare():
            if select.select([receive], [], [], 2)[0]:
                replies.append(os.read(receive, 64))
                send_frame(send, placement)

        def mark_drift(phase):
            nonlocal observed_hold
            if drift_phase == phase:
                observed_hold = hold

        @contextmanager
        def lease(idx):
            try:
                yield
            finally:
                retired.append(idx)

        def open_slot(idx, route, context):
            opened.append(idx)
            slot_root = self.state / f"slot-{idx}"
            slot_root.mkdir(mode=0o700)
            handle = _test_slot_handle(
                slot_root,
                slot_index=idx,
                scoped_id=route.spec.scoped_id,
                provider_label=route.spec.label,
                port=18100 + idx,
            )
            slot = lease(idx)
            slot.__enter__()
            coordinator = context["coordinator"]
            coordinator.register_slot(slot, handle, slot_root)
            coordinator.record_container(str(idx) * 64, slot_index=idx)
            if idx == 0:
                mark_drift("first lease")

        worker = "e" * 64

        def start_worker(_spec, _plan, _config, _xdg_dir, coordinator, _proof):
            coordinator._verified_creates[worker] = Mock()
            mark_drift("worker create")
            return worker

        send_frame(send, intent)
        owner = threading.Thread(target=prepare, daemon=True)
        owner.start()
        with (
            patch.object(broker, "_qualify_session", return_value=0),
            patch.object(admission, "load_managed_provider_config_with_digest", return_value=(None, None)),
            patch.object(broker, "_resolve_adapters_and_lock_dir", return_value=({"openai": adapter}, self.state)),
            patch.object(admission, "plan_interactive_launch", return_value=plan),
            patch.object(admission, "_lifecycle_guard", return_value=nullcontext()),
            patch.object(admission, "_report_prepared_workspace"),
            patch.object(broker, "SHARED_TMP", self.state),
            patch.object(broker, "_verify_pod_with_containers", return_value=(POD_ID, [])),
            patch.object(broker, "build_multi_provider_opencode_config", return_value={}),
            patch.object(broker, "_ensure_containers_idle", side_effect=lambda *_args, **_kwargs: mark_drift("preparation")),
            patch.object(broker, "_open_single_admitted_slot", side_effect=open_slot),
            patch.object(broker, "_start_session_agent", side_effect=start_worker) as create,
            patch.object(broker._SessionSlotCoordinator, "remove_created_container") as remove,
            patch.object(broker, "_verify_prepared_create"),
            patch.object(broker, "filtered_attach_evidence", return_value=nullcontext(Mock())),
            patch.object(broker, "_launch_agent_tty", return_value=0) as attach,
        ):
            self.assertEqual(admission.run_admission_session(channel, self.terminal), 1)
        owner.join(timeout=3)
        self.assertEqual(replies, [b"ADMITTED\n"])
        self.assertEqual(select.select([receive], [], [], 0)[0], [])
        self.assertEqual(opened, list(range(lease_count)))
        self.assertEqual(retired, opened)
        self.assertTrue(channel.cancelled.is_set())
        self.assertEqual(create.call_count, int(drift_phase == "worker create"))
        self.assertEqual(remove.call_count, lease_count + create.call_count)
        attach.assert_not_called()

    def test_failed_worker_stop_still_kills_and_reaps_stubborn_transport(self):
        stop_event = threading.Event()
        process = subprocess.Popen(
            [
                "/usr/bin/python3", "-IB", "-c",
                "import signal; signal.signal(signal.SIGTERM, signal.SIG_IGN); "
                "print('ready', flush=True); signal.pause()",
            ],
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
        )
        try:
            self.assertTrue(select.select([process.stdout], [], [], 3)[0])
            self.assertEqual(process.stdout.readline(), b"ready\n")

            def spawn(*_args, **_kwargs):
                stop_event.set()
                return process

            with (
                patch.object(broker.subprocess, "Popen", side_effect=spawn),
                patch.object(broker, "podman", side_effect=runtime.JobRuntimeError("Podman stop failed")) as stop,
                self.assertRaises(runtime.JobRuntimeError),
            ):
                broker._launch_agent_tty("e" * 64, stop_event)
            stop.assert_called_once_with("stop", "-t", "2", "e" * 64, check=False, timeout=6)
            self.assertIsNotNone(process.returncode, "Owned transport survived failed Podman stop")
        finally:
            if process.poll() is None:
                process.kill()
                process.wait(timeout=3)
            process.stdout.close()

    def test_unreaped_transport_retains_evidence_after_worker_cleanup(self):
        stop_event = threading.Event()
        coordinator = broker._SessionSlotCoordinator(stop_event)
        worker = "e" * 64
        child = Mock(spec=("poll", "wait", "terminate", "kill"))
        child.poll.return_value = None
        child.wait.side_effect = subprocess.TimeoutExpired("attached transport", broker._ATTACH_REAP_SECONDS)

        def spawn(*_args, **_kwargs):
            stop_event.set()
            return child

        rejected_stop = subprocess.CompletedProcess(("podman",), 125, b"", b"")
        with (
            patch.object(coordinator, "any_active", return_value=True),
            patch.object(broker.subprocess, "Popen", side_effect=spawn),
            patch.object(broker, "podman", return_value=rejected_stop),
            self.assertRaisesRegex(broker._AgentTransportUnverified, "Could not reap"),
        ):
            broker._attach_session_worker(worker, coordinator, stop_event, self.state, {}, None)
        child.terminate.assert_called_once()
        child.kill.assert_called_once()
        self.assertEqual(child.wait.call_count, 2)
        self.assertTrue(all(call.kwargs["timeout"] > 0 for call in child.wait.call_args_list))

        cleanup_state = {"clean": False}
        with patch.object(broker, "_remove_container_verified") as remove:
            self.assertFalse(
                broker._finalize_session_teardown(
                    coordinator, worker, None, None, cleanup_state, self.state, self.terminal,
                )
            )
        remove.assert_called_once_with(worker)
        self.assertFalse(cleanup_state["clean"])
        self.assertIn("cleanup needs verification", self.terminal.errors.getvalue())

    def _guarded_create_receipt_case(self, *, is_relay, cancel_as_create_returns):
        spec = {**valid_spec(self.sandbox), "_prepared_pod": POD_ID}
        cid = "e" * 64
        result = subprocess.CompletedProcess(("podman",), 0, cid.encode("ascii"), b"")
        name = "oc-relay-0" if is_relay else spec["agent"]
        labels = {"oc.sandbox": "1", "oc.instance": "default"}
        if is_relay:
            labels["oc.role"] = "provider-relay"
        inspect = {
            "Name": name, "Id": cid, "Pod": POD_ID,
            "Image": spec["relay_image"] if is_relay else spec["agent_image"],
            "State": {"Status": "created"}, "Config": {"Labels": labels},
        }
        cancel = threading.Event()
        coordinator = broker._SessionSlotCoordinator(cancel)
        coordinator.guarded_creation = True
        handle = _test_slot_handle(
            self.state,
            slot_index=0,
            build_relay_args=lambda spec: ["create", *broker._hardening_args(spec), "--name", name, "--pod", POD_ID],
        )
        if is_relay:
            coordinator._slots[0] = broker._SlotState(nullcontext(), handle, self.state)
        plan = SimpleNamespace(admitted=(SimpleNamespace(spec=SimpleNamespace(kind="openai")),), ui_mode="mini")

        def host_create(*args, **_):
            if cancel_as_create_returns:
                # Simulate an actual verified create completing after owner cancellation.
                labels["oc.session.create"] = next(
                    arg.removeprefix("oc.session.create=") for arg in args if arg.startswith("oc.session.create=")
                )
                cancel.set()
            return result

        calls = []

        def host_inspect(*args):
            calls.append(args)
            _, cancelled = runtime._HOST_OPERATION_BUDGET.get()
            if cancelled is not None and cancelled.is_set():
                raise runtime.JobRuntimeError("Cancelled create-phase inspection")
            return inspect

        needle = "Cancelled create-phase inspection" if cancel_as_create_returns else "failed placement and ownership"
        xdg_dir = broker._prepare_session_opencode_xdg(self.state)
        start = (
            partial(broker._start_slot_relay_deferred, spec, POD_ID, handle, coordinator, [], [], cancel)
            if is_relay else partial(broker._start_session_agent, spec, plan, self.state / "config", xdg_dir, coordinator, None)
        )
        with (
            patch.object(broker, "podman", side_effect=host_create) as podman,
            patch.object(broker, "inspected", side_effect=host_inspect),
            patch.object(broker, "_filtered_container_exists", return_value=True),
            patch.object(broker, "_remove_filtered_container") as remove,
        ):
            with runtime.host_operation_budget(time.monotonic() + 5, cancel):
                with self.assertRaisesRegex(RuntimeError, needle):
                    start()
            self.assertEqual(coordinator._created_containers, [])
            with runtime.host_operation_budget(time.monotonic() + 5):
                cleanup_error = coordinator.teardown_all(None)
        self.assertEqual(calls, [("container", "inspect", cid)] * (3 if cancel_as_create_returns else 2))
        self.assertEqual(podman.call_count, 1)
        self.assertEqual(podman.call_args.args[0], "create")
        if cancel_as_create_returns:
            self.assertIsNone(cleanup_error)
            remove.assert_called_once_with(cid, coordinator.verified_receipt(cid).selector, force=True)
        else:
            self.assertIsInstance(cleanup_error, RuntimeError)
            remove.assert_not_called()

    def test_create_reply_cannot_authorize_start_or_removal_without_ownership(self):
        for is_relay in (False, True):
            with self.subTest(is_relay=is_relay):
                self._guarded_create_receipt_case(is_relay=is_relay, cancel_as_create_returns=False)

    def test_verified_cleanup_uses_only_full_id_filters_and_confirms_absence(self):
        cid = "e" * 64
        receipt = broker._PreparedCreateReceipt(cid, "default", POD_ID, "oc-agent", None, "c" * 64, "marker")
        blank = subprocess.CompletedProcess((), 0, b"", b"")
        absent = subprocess.CompletedProcess((), 0, b"[]", b"")
        still_present = subprocess.CompletedProcess((), 0, json.dumps([{"Id": cid}]).encode("ascii"), b"")
        replies = (blank, blank, blank, still_present, blank, absent)
        with patch.object(broker, "podman", side_effect=replies) as pm:
            with self.assertRaisesRegex(RuntimeError, "Malformed filtered container"):
                broker._remove_filtered_container(cid, receipt.selector, force=True)
            with self.assertRaisesRegex(RuntimeError, "exact container selector"):
                broker._remove_filtered_container(cid, receipt.selector, force=True)
            broker._remove_filtered_container(cid, receipt.selector, force=True)
        self.assertEqual(pm.call_args_list[0].args, ("rm", "-f", *receipt.selector))
        self.assertEqual(pm.call_args_list[1].args, ("ps", "-a", "--no-trunc", "--filter", f"id=^{cid}$",
                                                    "--format", "json"))
        self.assertNotIn(cid, receipt.selector)
        self.assertIn("label=oc.session.create=marker", receipt.selector)

    def test_attach_requires_a_positive_exact_id_event_at_the_pinned_inode(self):
        def observed_stat(*args):
            return session_attach._identity(Path(args[-1]).lstat())

        cid = "e" * 64
        for case in ("empty", "other id", "verified", "replaced"):
            with self.subTest(case=case), tempfile.TemporaryDirectory(dir=self.state) as directory:
                root = Path(directory)
                with patch.object(session_attach, "host_output", side_effect=observed_stat):
                    with session_attach.filtered_attach_evidence(root, cid) as evidence:
                        event = root / "worker-attach.events"
                        if case == "replaced":
                            event.rename(event.with_suffix(".old"))
                            event.touch(mode=0o600)
                        if case != "empty":
                            use_id = "f" * 64 if case == "other id" else cid
                            event.write_text(json.dumps({"ID": use_id, "Type": "container", "Status": "attach"}) + "\n")
                        if case == "verified":
                            evidence.verify()
                        else:
                            with self.assertRaises(runtime.JobRuntimeError):
                                evidence.verify()

    def test_relay_readiness_is_bound_to_label_lease_and_port(self):
        for case in ("verified", "wrong label", "too long", "duplicate", "replaced"):
            with self.subTest(case=case), tempfile.TemporaryDirectory(dir=self.state) as directory:
                job = broker._SessionJob(Path(directory), "test-slot")
                job.prepare()
                self.addCleanup(job.revoke)
                expected = b"system_u:system_r:container_t:s0:c1,c2"
                observed = b"system_u:system_r:container_t:s0:c3,c4" if case == "wrong label" else expected
                digest = broker.readiness_mac(job.relay_proof, job.lease.active_record, 8401, observed).hex()
                packet = f"2026-01-01T00:00:00Z stdout F OC_RELAY_READY {digest}\n".encode("ascii")
                with patch.object(session_attach, "host_output",
                                  side_effect=lambda *args: session_attach._identity(Path(args[-1]).lstat())):
                    with job.relay_ready_log():
                        if case == "replaced":
                            job.ready_path.rename(job.ready_path.with_suffix(".old"))
                            job.ready_path.touch(mode=0o600)
                            job.ready_path.with_suffix(".old").write_bytes(packet)
                        else:
                            self._write_ready_fixture(job.ready_path, case, packet)
                        cancelled = threading.Event()
                        if case == "verified":
                            broker._wait_prepared_relay_bound(job, expected, 8401, cancelled)
                        else:
                            with self.assertRaises(RuntimeError):
                                broker._wait_prepared_relay_bound(job, expected, 8401, cancelled)
                        self.assertEqual(job.lease.status(), "pending")
                        job.revoke()

    @staticmethod
    def _write_ready_fixture(path, case, packet):
        if case == "too long":
            path.write_bytes(b"x" * 300 + packet)
        elif case == "duplicate":
            path.write_bytes(packet * 2)
        else:
            path.write_bytes(packet)

    def test_activation_rejects_new_log_bytes_after_final_host_check(self):
        job = broker._SessionJob(self.state, "test-slot")
        job.prepare()
        self.addCleanup(job.revoke)
        label = "system_u:system_r:container_t:s0:c1,c2"
        mac = broker.readiness_mac(job.relay_proof, job.lease.active_record, 8401, label.encode("ascii"))
        record = f"2026-01-01T00:00:00Z stdout F OC_RELAY_READY {mac.hex()}\n".encode("ascii")
        details = {
            "HostConfig": {"LogConfig": {"Type": "k8s-file", "Path": str(job.ready_path)}},
            "State": {"Running": True}, "ProcessLabel": label,
        }
        handle = SimpleNamespace(job=job, port=8401, broker=SimpleNamespace(_revoked=threading.Event()))
        cancelled = threading.Event()
        receipt = object()

        def append_during_check(_path, _fd):
            with job.ready_path.open("ab") as log:
                log.write(record)

        with (
            patch.object(session_attach, "host_output",
                         side_effect=lambda *args: session_attach._identity(Path(args[-1]).lstat())),
            job.relay_ready_log(),
        ):
            job.ready_path.write_bytes(record)
            with (
                patch.object(broker, "_inspect_prepared_identity", return_value=details),
                patch.object(broker, "verify_shared_file", side_effect=append_during_check),
                self.assertRaisesRegex(RuntimeError, "Invalid prepared"),
            ):
                broker._activate_prepared_relay(handle, receipt, cancelled)
            self.assertEqual(job.lease.status(), "pending")

    def test_missing_attach_evidence_does_not_report_unreaped_transport(self):
        stop_event = threading.Event()
        coordinator = broker._SessionSlotCoordinator(stop_event)
        worker = "e" * 64
        receipt = broker._PreparedCreateReceipt(worker, "default", POD_ID, "oc-agent", None, "c" * 64, "marker")
        coordinator._verified_creates[worker] = receipt
        options = {"prepared_pod": POD_ID, "created": Mock(), "checkpoint": Mock()}
        evidence = SimpleNamespace(variables={}, options=(), verify=Mock(side_effect=ValueError("No attach event")))
        child = SimpleNamespace(poll=lambda: 0)
        with (
            patch.object(coordinator, "any_active", return_value=True),
            patch.object(broker, "filtered_attach_evidence", return_value=nullcontext(evidence)),
            patch.object(broker, "_verify_prepared_create"),
            patch.object(broker.subprocess, "Popen", return_value=child),
            self.assertRaisesRegex(broker._AgentAttachUnverified, "attached worker selection"),
        ):
            broker._attach_session_worker(worker, coordinator, stop_event, self.state, options, None)
        self.assertIsNone(coordinator._cleanup_error)
        evidence.verify.assert_called_once()

    def test_cancelled_create_receipt_is_verified_with_fresh_cleanup_budget(self):
        for is_relay in (False, True):
            with self.subTest(is_relay=is_relay):
                self._guarded_create_receipt_case(is_relay=is_relay, cancel_as_create_returns=True)

    def test_stopped_container_after_pod_name_replacement_is_not_removed(self):
        details = {
            "Id": "d" * 64, "Name": "oc-agent", "Pod": "e" * 64, "State": {"Status": "exited"},
            "Config": {"Labels": {"oc.sandbox": "1", "oc.instance": "default"}},
        }
        with (
            patch.object(broker, "_inspect_existing_container", return_value=details),
            patch.object(broker, "_remove_filtered_container") as remove,
        ):
            with self.assertRaisesRegex(RuntimeError, "unowned stopped"):
                broker._ensure_single_container_idle("oc-agent", "default", (None,), expected_pod=POD_ID)
            remove.assert_not_called()
            broker._ensure_single_container_idle("oc-agent", "default", (None,), expected_pod=details["Pod"])
            selector = broker._owned_container_selector(details["Id"], "default", "oc-agent")
            remove.assert_called_once_with(details["Id"], selector)

    def test_workspace_checked_after_relays_and_before_ack_or_attach(self):
        spec = valid_spec(self.sandbox)
        provider = ProviderInstanceSpec("openai", "personal", True, "subscription")
        ready = InstancePreflight(provider, ReadinessState.READY, ("choice",), None, "subscription", "v1")
        plan = ResolvedLaunchPlan((ready,), (), {}, provider.scoped_id, "choice", "mini", "--mini")
        expected = admission._expected_workspace(self.intent, self.sandbox)
        for replacement_phase in ("relays", "worker"):
            with self.subTest(replacement_phase=replacement_phase):
                workspace = self.sandbox / "construct"
                selected = admission._verify_workspace(spec, self.intent, self.sandbox, expected)

                def replace_workspace(*_):
                    workspace.rename(self.sandbox / replacement_phase)
                    workspace.mkdir()
                    return "e" * 64

                def checkpoint():
                    if admission._verify_workspace(spec, self.intent, self.sandbox, expected) != selected:
                        raise ValueError("Workspace replaced")

                def created():
                    checkpoint()
                    self.fail("Replacement should prevent creation acknowledgment")

                with (
                    patch.object(broker, "_verify_pod_with_containers", return_value=(POD_ID, [])),
                    patch.object(broker, "build_multi_provider_opencode_config", return_value={}),
                    patch.object(broker, "_write_session_opencode_config"),
                    patch.object(broker, "_ensure_containers_idle"),
                    patch.object(broker, "_SessionSlotCoordinator"),
                    patch.object(broker, "_finalize_session_teardown", return_value=True) as cleanup,
                    patch.object(broker, "_open_single_admitted_slot") as relays,
                    patch.object(broker, "_start_session_agent", return_value="e" * 64) as worker,
                    patch.object(broker, "_verify_prepared_create"),
                    patch.object(broker, "filtered_attach_evidence", return_value=nullcontext(Mock())),
                    patch.object(broker, "_launch_agent_tty") as attach,
                ):
                    (relays if replacement_phase == "relays" else worker).side_effect = replace_workspace
                    with self.assertRaisesRegex(ValueError, "Workspace replaced"):
                        broker._run_multi_slot_session(
                            spec, plan, {}, self.state, threading.Event(), self.terminal,
                            {"prepared_pod": POD_ID, "checkpoint": checkpoint, "created": created},
                        )
                self.assertEqual(worker.call_count, int(replacement_phase == "worker"))
                attach.assert_not_called()
                cleanup.assert_called_once()


class RecordingOrdinaryOwner:
    def __init__(self, binding):
        self.binding = binding
        self.bind = Mock(return_value=binding)
        self.require_current = Mock()
        self.require_current.return_value = None
        self.accept_discovery = Mock(side_effect=self.accept)
        self.before_accept = None
        self.deliveries = []
        self.reserved = binding

    def accept(self, binding, result, deadline, window_check):
        if self.before_accept is not None:
            self.before_accept(window_check)
        if self.reserved is not binding:
            raise RuntimeError("stale owner forbidden marker")
        window_check()
        self.reserved = None
        self.deliveries.append((binding, result, deadline))


class OrdinaryAdmissionTests(unittest.TestCase):
    def setUp(self):
        self.fixture = self._protected_fixture()
        self.intent = {
            "instance": "default", "cwd": "construct", "provider_filter": "",
            "cli_ui_mode": "full", "workspace_mode": "automatic", "caller_cwd": "/home/example",
            "lifecycle_dir": str(self.fixture.root / "unused-state"), "sandbox": str(self.fixture.sandbox),
            "worktree_repo": "", "worktree_branch": "",
        }
        self.terminal = StreamTerminal(io.StringIO(), io.StringIO(), io.StringIO())

    def _protected_fixture(self, *, placement=discovery_fixture.PLACEMENT, config=None):
        fixture = discovery_fixture.OrdinaryDiscoveryReaderTests()
        self.addCleanup(fixture.doCleanups)
        fixture.setUp()
        if config is not None:
            fixture.configure(config)
        route = f"sandbox/{placement.ui_mode.value}/{placement.topology}"
        fixture.approve(
            fixture.make_rule(discovery_fixture.PERSONAL, route=route, models=("Model-common", discovery_fixture.MODEL)),
            fixture.make_rule(discovery_fixture.GOOGLE, route=route),
            fixture.make_rule(discovery_fixture.CLAUDE, route=route),
        )
        fixture.local.profiles[discovery_fixture.WORK] = ProfileReadback(
            discovery_fixture.WORK, placement, DiscoveryReadiness.UNQUALIFIED, None, (),
        )
        if placement != discovery_fixture.PLACEMENT:
            for target, profile in fixture.local.profiles.items():
                fixture.local.profiles[target] = replace(profile, placement=placement)
            for target, mapping in fixture.local.mappings.items():
                fixture.local.mappings[target] = replace(mapping, placement=placement)
        return fixture

    def _binding(self, *, fixture=None, placement=discovery_fixture.PLACEMENT):
        fixture = self.fixture if fixture is None else fixture
        return admission.OrdinaryAdmissionBinding(
            tuple(sorted(self.intent.items())), placement, fixture.local.expected_epoch,
            fixture.config, fixture.store, fixture.local,
            replace(discovery_fixture.CLAUDE, model=discovery_fixture.MODEL),
        )

    def _run(self, owner, *, alter=None, watcher=True, prepare_route=None, expected_reads=1, concrete=False):
        with make_channel() as (channel, send, receive), ExitStack() as stack:
            send_frame(send, self.intent)
            stack.enter_context(patch.object(self.terminal, "attended", return_value=True))
            if not watcher:
                stack.enter_context(patch.object(channel, "watch_owner"))
            read = stack.enter_context(patch.object(channel, "read_frame", wraps=channel.read_frame))
            forbidden = (
                (channel, "acknowledge"),
                (admission, "_expected_workspace"),
                (admission, "_plan_admitted_launch"),
                (admission, "load_managed_provider_config_with_digest"),
                (broker, "_qualify_session"),
                (broker, "_resolve_adapters_and_lock_dir"),
                (broker, "_run_admitted_session"),
                (broker, "_open_single_admitted_slot"),
                (broker, "_start_and_verify_slot_relay"),
                (broker, "_start_session_agent"),
                (broker, "_attach_session_worker"),
                (broker, "build_openai_provider_entry"),
                (broker, "build_prepared_worker_config"),
                (OpenAISessionAdapter, "preflight_for_admission"),
                (ClaudeTextAdapter, "provider_config_entry"),
                (ClaudeTextAdapter, "provider_entry"),
                (ClaudeTextAdapter, "issue_grant"),
                (ClaudeTextAdapter, "lower_request"),
                (claude_fixture, "probe_fixture"),
                (claude_fixture, "run_fixture_text"),
                (subprocess, "Popen"),
                *((adapter, method)
                  for adapter in (OpenAISessionAdapter, SyntheticGoogleTextAdapter, UnqualifiedProviderAdapter)
                  for method in ("preflight_instance", "provider_config_entry", "open_slot", "open_discovery_slot")),
            )
            sentinels = [
                stack.enter_context(patch.object(owner_module, method, side_effect=AssertionError(method)))
                for owner_module, method in forbidden
            ]
            if alter is not None:
                arrangement = alter(channel, send)
                if arrangement is not None:
                    stack.enter_context(arrangement)
            try:
                if concrete:
                    return owner.run(channel, self.terminal)
                return admission.run_admission_session(
                    channel, self.terminal, prepare_route=prepare_route, ordinary_owner=owner,
                )
            finally:
                for sentinel in sentinels:
                    sentinel.assert_not_called()
                self.assertEqual(read.call_count, expected_reads)
                if not concrete and owner.bind.called:
                    self.assertEqual(owner.bind.call_args.args[1], read.call_args.args[0])
                self.assertEqual(select.select([receive], [], [], 0)[0], [])
                self.assertIsNone(channel._watcher)

    def _assert_delivered(self, owner, local):
        self.assertEqual(len(owner.deliveries), 1)
        binding, result, deadline = owner.deliveries[0]
        self.assertIs(binding, owner.binding)
        self.assertGreater(deadline, time.monotonic())
        owner.bind.assert_called_once_with(tuple(sorted(self.intent.items())), deadline)
        self.assertEqual(owner.require_current.call_count, 2)
        for readback in owner.require_current.call_args_list:
            self.assertIs(readback.args[0], binding)
            self.assertEqual(readback.args[1], deadline)
        owner.accept_discovery.assert_called_once()
        self.assertEqual(local.values("open"), [binding.placement])
        self.assertEqual(local.calls[-2:], [("verify", None), ("exit", None)])
        self.assertEqual(local.values("epoch"), [None, None])
        return result

    def test_foreground_admission_delivers_one_keyless_three_kind_config(self):
        owner = RecordingOrdinaryOwner(self._binding())
        with patch.object(self.fixture.local, "open_read", wraps=self.fixture.local.open_read) as read:
            self.assertEqual(self._run(owner), 0)
        result = self._assert_delivered(owner, self.fixture.local)
        read.assert_called_once_with(owner.binding.placement, owner.deliveries[0][2])
        stock = json.loads(result.config_bytes)
        self.assertEqual(
            {scope: tuple(provider["models"]) for scope, provider in stock["providers"].items()},
            {
                "openai--personal": ("Model-common", "model-common"),
                "google--personal": ("model-common",),
                "claude--work": ("model-common",),
            },
        )
        self.assertEqual(stock["model"], "claude--work/model-common")
        self.assertIs(result.catalog.suggestion_status, DiscoverySuggestionStatus.SELECTED)
        self.assertEqual(result.catalog.suggestion, owner.binding.saved_row)
        self.assertNotIn(b"apiKey", result.config_bytes)
        self.assertNotIn(b"private-", result.config_bytes)

    def test_explicit_mini_and_config_bound_default_keep_the_narrowed_scope(self):
        placement = replace(discovery_fixture.PLACEMENT, ui_mode=DiscoveryUiMode.MINI)
        config = discovery_fixture.CONFIG + b"\n[launch]\nmini = true\n"
        for mode in ("mini", "default"):
            with self.subTest(mode=mode):
                self.intent.update(cli_ui_mode=mode, provider_filter="claude/work")
                fixture = self._protected_fixture(placement=placement, config=config)
                owner = RecordingOrdinaryOwner(self._binding(fixture=fixture, placement=placement))
                self.assertEqual(self._run(owner), 0)
                result = self._assert_delivered(owner, fixture.local)
                self.assertEqual(fixture.local.values("profile"), [discovery_fixture.CLAUDE])
                self.assertEqual(tuple(json.loads(result.config_bytes)["providers"]), ("claude--work",))

    def test_binding_refuses_changed_request_explicit_mode_or_invalid_evidence(self):
        binding = self._binding()
        epoch = binding.config_observation
        inconsistent = {
            "intent": replace(binding, intent=binding.intent[:-1]),
            "placement": replace(binding, placement=replace(binding.placement, ui_mode=DiscoveryUiMode.MINI)),
            "missing evidence": replace(binding, config_observation=replace(epoch, evidence=None)),
            "invalid ancestry": replace(
                binding, config_observation=replace(epoch, evidence=replace(epoch.evidence, ancestry="invalid")),
            ),
        }
        for field, candidate in inconsistent.items():
            with self.subTest(field=field):
                owner = RecordingOrdinaryOwner(candidate)
                self.assertEqual(self._run(owner), 1)
                self.assertFalse(owner.deliveries)
                owner.accept_discovery.assert_not_called()
        self.assertFalse(self.fixture.local.calls)

    def test_coherent_other_source_cannot_replace_the_bound_config(self):
        expected = self._binding()
        other = self._protected_fixture(config=discovery_fixture.CONFIG + b"\n# other epoch and digest\n")
        other_epoch = other.local.expected_epoch
        self.assertNotEqual(expected.config_observation.epoch, other_epoch.epoch)
        self.assertNotEqual(expected.config_observation.evidence.digest, other_epoch.evidence.digest)
        self.assertNotEqual(expected.config_observation.evidence.ancestry, other_epoch.evidence.ancestry)
        self.assertEqual(len(other.build_stock_config().catalog.rows), 4)
        other.local.calls.clear()
        owner = RecordingOrdinaryOwner(replace(expected, config=other.config, policy=other.store, authority=other.local))
        self.assertEqual(self._run(owner), 1)
        self.assertEqual(other.local.calls, [("open", expected.placement), ("epoch", None), ("exit", None)])
        owner.accept_discovery.assert_not_called()

    def test_epoch_change_with_identical_config_bytes_refuses_at_final_readback(self):
        owner = RecordingOrdinaryOwner(self._binding())
        local = self.fixture.local

        def change_epoch(operation, _value):
            if operation == "epoch" and len(local.values("epoch")) == 2:
                local.expected_epoch = replace(local.expected_epoch, epoch=local.expected_epoch.epoch + 1)

        local.hook = change_epoch
        self.assertEqual(self._run(owner), 1)
        self.assertEqual(local.values("epoch"), [None, None])
        self.assertEqual(local.calls[-1], ("exit", None))
        self.assertEqual(local.expected_epoch.evidence, owner.binding.config_observation.evidence)
        owner.accept_discovery.assert_not_called()

    def test_other_profile_placement_refuses_before_delivery(self):
        local = self.fixture.local
        target = discovery_fixture.GOOGLE
        profile = local.profiles[target]
        other = replace(profile.placement, topology="other-worker")
        local.profiles[target] = replace(profile, placement=other)
        owner = RecordingOrdinaryOwner(self._binding())
        self.assertEqual(self._run(owner), 1)
        self.assertIn(target, local.values("profile"))
        self.assertEqual(local.calls[-1], ("exit", None))
        owner.accept_discovery.assert_not_called()

    def test_lost_config_evidence_refuses_at_final_readback(self):
        owner = RecordingOrdinaryOwner(self._binding())
        local = self.fixture.local

        def lose_evidence(operation, _value):
            if operation == "epoch" and len(local.values("epoch")) == 2:
                local.expected_epoch = replace(local.expected_epoch, evidence=None)

        local.hook = lose_evidence
        self.assertEqual(self._run(owner), 1)
        self.assertEqual(local.values("epoch"), [None, None])
        self.assertEqual(local.calls[-1], ("exit", None))
        owner.accept_discovery.assert_not_called()

    def test_pre_and_post_read_cancellation_leave_no_delivery(self):
        owner = RecordingOrdinaryOwner(self._binding())
        self.assertEqual(self._run(owner, alter=lambda channel, _: channel.cancelled.set()), 1)
        owner.bind.assert_not_called()
        self.assertFalse(self.fixture.local.calls)

        def cancel_at_exit(channel, _send):
            def cancel(operation, _value):
                if operation == "exit":
                    channel.cancelled.set()

            self.fixture.local.hook = cancel

        self.assertEqual(self._run(owner, alter=cancel_at_exit), 1)
        self.assertEqual(self.fixture.local.calls[-1], ("exit", None))
        owner.accept_discovery.assert_not_called()

    def test_in_point_extra_input_or_foreground_loss_refuses_with_idle_watcher(self):
        for event in ("input", "foreground", "cancel"):
            with self.subTest(event=event):
                owner = RecordingOrdinaryOwner(self._binding())

                def arrange(channel, send):
                    def before_accept(_window_check):
                        if event == "input":
                            os.write(send, b"unexpected extra control input\n")
                        if event == "foreground":
                            self.terminal.attended.return_value = False
                        if event == "cancel":
                            channel.cancelled.set()

                    owner.before_accept = before_accept

                self.assertEqual(self._run(owner, alter=arrange, watcher=False), 1)
                owner.accept_discovery.assert_called_once()
                self.assertFalse(owner.deliveries)

    def test_owner_cannot_report_success_after_swallowing_failed_window_check(self):
        owner = RecordingOrdinaryOwner(self._binding())
        failures = []

        def swallow(_binding, _result, _deadline, window_check):
            for attended in (False, True):
                self.terminal.attended.return_value = attended
                try:
                    window_check()
                except LaunchRefusedError:
                    failures.append(attended)

        owner.accept_discovery.side_effect = swallow
        self.assertEqual(self._run(owner, watcher=False), 1)
        self.assertEqual(failures, [False, True])
        self.assertFalse(owner.deliveries)

    def test_receiver_must_check_window_and_return_none(self):
        owner = RecordingOrdinaryOwner(self._binding())
        owner.accept_discovery.side_effect = None
        owner.accept_discovery.return_value = None
        self.assertEqual(self._run(owner), 1)
        self.assertFalse(owner.deliveries)

        def checked_without_accepting(_binding, _result, _deadline, window_check):
            window_check()
            return False

        owner.accept_discovery.side_effect = checked_without_accepting
        self.assertEqual(self._run(owner), 1)
        self.assertFalse(owner.deliveries)

    def test_no_final_window_recheck_after_receiver_commits(self):
        owner = RecordingOrdinaryOwner(self._binding())

        def cancel_after_commit(channel, _send):
            def commit_then_cancel(*args):
                owner.accept(*args)
                channel.cancelled.set()

            owner.accept_discovery.side_effect = commit_then_cancel

        self.assertEqual(self._run(owner, alter=cancel_after_commit, watcher=False), 0)
        self._assert_delivered(owner, self.fixture.local)

    def test_stale_owner_at_delivery_and_non_none_current_status_refuse(self):
        owner = RecordingOrdinaryOwner(self._binding())

        def retire_reservation(_window_check):
            owner.reserved = None

        owner.before_accept = retire_reservation
        self.assertEqual(self._run(owner), 1)
        owner.accept_discovery.assert_called_once()
        self.assertFalse(owner.deliveries)
        self.assertNotIn("forbidden marker", self.terminal.errors.getvalue())

        owner = RecordingOrdinaryOwner(self._binding())
        owner.require_current.return_value = False
        self.assertEqual(self._run(owner), 1)
        owner.accept_discovery.assert_not_called()

    def test_deadline_expiring_during_acceptance_refuses_commit(self):
        owner = RecordingOrdinaryOwner(self._binding())
        admission_clock = Mock(wraps=time)

        def expire(_window_check):
            admission_clock.monotonic.return_value = owner.bind.call_args.args[1] + 1

        owner.before_accept = expire
        with patch.object(admission, "time", admission_clock):
            self.assertEqual(self._run(owner, watcher=False), 1)
        owner.accept_discovery.assert_called_once()
        self.assertFalse(owner.deliveries)

    def test_owner_callback_errors_are_redacted_and_control_exceptions_propagate(self):
        marker = "private callback exception marker"
        for name in ("bind", "require_current", "accept_discovery"):
            for error in (LaunchRefusedError("test_error", marker), ProviderIntegrityError("test_error", marker)):
                with self.subTest(callback=name, type=type(error)):
                    owner = RecordingOrdinaryOwner(self._binding())
                    getattr(owner, name).side_effect = error
                    self.assertEqual(self._run(owner), 1)
                    self.assertFalse(owner.deliveries)
                    self.assertNotIn(marker, self.terminal.errors.getvalue())

        for error in (KeyboardInterrupt(), SystemExit(42)):
            with self.subTest(type=type(error)):
                owner = RecordingOrdinaryOwner(self._binding())
                owner.accept_discovery.side_effect = error
                with self.assertRaises(type(error)) as caught:
                    self._run(owner)
                self.assertIs(caught.exception, error)
                self.assertFalse(owner.deliveries)
                self.assertEqual(self.fixture.local.calls[-1], ("exit", None))

    def test_authority_cleanup_refusal_remains_a_safe_reader_error(self):
        owner = RecordingOrdinaryOwner(self._binding())
        local = self.fixture.local
        local.fail_exit = RuntimeError("private authority cleanup marker")
        self.assertEqual(self._run(owner), 1)
        self.assertEqual(local.calls[-1], ("exit", None))
        owner.accept_discovery.assert_not_called()
        diagnostics = self.terminal.errors.getvalue()
        self.assertIn("Ordinary provider discovery", diagnostics)
        self.assertNotIn("private authority cleanup marker", diagnostics)

    def test_authority_cannot_suppress_interruption_from_a_protected_read(self):
        owner = RecordingOrdinaryOwner(self._binding())
        local = self.fixture.local
        interruption = KeyboardInterrupt()
        local.suppress = True

        def interrupt(operation, _value):
            if operation == "profile":
                raise interruption

        local.hook = interrupt
        with self.assertRaises(KeyboardInterrupt) as caught:
            self._run(owner)
        self.assertIs(caught.exception, interruption)
        self.assertEqual(local.calls[-1], ("exit", None))
        owner.accept_discovery.assert_not_called()

    def test_timeout_malformed_frame_and_competing_factory_refuse_before_bind(self):
        owner = RecordingOrdinaryOwner(self._binding())
        with patch.object(admission, "ADMISSION_SECONDS", -1):
            self.assertEqual(self._run(owner), 1)
        self.intent["unexpected"] = "anything"
        self.assertEqual(self._run(owner), 1)
        factory = Mock()
        self.assertEqual(self._run(owner, prepare_route=factory, expected_reads=0), 1)
        factory.assert_not_called()
        owner.bind.assert_not_called()
        self.assertFalse(self.fixture.local.calls)

    def _concrete_owner(self, binding=None, expiry=None):
        if binding is None:
            binding = self._binding()
        if expiry is None:
            expiry = time.monotonic() + admission.ADMISSION_SECONDS + 30
        reservation = foreground.HeldOrdinaryReservation(binding, expires_at=expiry)
        return reservation, foreground.ReservationOrdinaryAdmissionOwner(reservation)

    def _run_with_concrete_cleanup_check(self, reservation, owner):
        duplicate = foreground.ReservationOrdinaryAdmissionOwner(reservation)
        cleanup_replies = []

        def arrange(channel, _send):
            original_finish = channel.finish

            def finish():
                original_finish()
                cleanup_replies.append(owner.run(channel, self.terminal))
                cleanup_replies.append(duplicate.run(channel, self.terminal))

            return patch.object(channel, "finish", side_effect=finish)

        response = self._run(owner, concrete=True, alter=arrange)
        self.assertEqual(cleanup_replies, [(1, None), (1, None)])
        return response

    def test_concrete_owner_returns_exact_result_once_after_real_cleanup(self):
        binding = self._binding()
        reservation, owner = self._concrete_owner(binding)
        with (
            patch.object(owner, "bind", wraps=owner.bind) as bind,
            patch.object(owner, "accept_discovery", wraps=owner.accept_discovery) as accept,
            patch.object(admission, "build_stock_discovery_config", wraps=admission.build_stock_discovery_config) as build,
        ):
            status, result = self._run_with_concrete_cleanup_check(reservation, owner)
        self.assertEqual(status, 0)
        intent, deadline = bind.call_args.args
        self.assertEqual(intent, binding.intent)
        self.assertIs(accept.call_args.args[0], binding)
        self.assertIs(accept.call_args.args[1], result)
        self.assertEqual(build.call_args.kwargs["deadline"], deadline)
        self.assertEqual(build.call_args.kwargs["provider_filter"], "")
        self.assertIs(build.call_args.kwargs["placement"], binding.placement)
        self.assertEqual(self.fixture.local.values("epoch"), [None, None])
        self.assertEqual(self.fixture.local.calls[-1], ("exit", None))
        self.assertEqual(
            {row.scoped_provider_id + "/" + row.target.model for row in result.catalog.rows},
            {"claude--work/model-common", "google--personal/model-common",
             "openai--personal/Model-common", "openai--personal/model-common"},
        )
        self.assertEqual(result.catalog.suggestion, binding.saved_row)
        self.assertNotIn(b"apiKey", result.config_bytes)
        self.assertEqual(self._run(owner, concrete=True, expected_reads=0), (1, None))

    def _discover_saved_provider_row(self, mode, selected, *, unqualified=None):
        placement = replace(discovery_fixture.PLACEMENT, ui_mode=mode)
        fixture = self._protected_fixture(placement=placement)
        self.intent.update(cli_ui_mode=mode.value, sandbox=str(fixture.sandbox),
                           lifecycle_dir=str(fixture.root / "unused-state"))
        self.assertEqual(self.intent["provider_filter"], "")
        if unqualified is not None:
            fixture.local.profiles[unqualified] = ProfileReadback(
                unqualified, placement, DiscoveryReadiness.UNQUALIFIED, None, (),
            )
        binding = replace(self._binding(fixture=fixture, placement=placement), saved_row=selected)
        reservation, owner = self._concrete_owner(binding)
        status, result = self._run_with_concrete_cleanup_check(reservation, owner)
        self.assertEqual(status, 0)
        self.assertEqual(fixture.local.values("open"), [placement])
        self.assertEqual(fixture.local.calls[-2:], [("verify", None), ("exit", None)])
        self.assertEqual(self._run(owner, concrete=True, expected_reads=0), (1, None))
        return result

    def _assert_inert_provider_config(self, result, expected_targets):
        stock = json.loads(result.config_bytes)
        providers = stock["providers"]
        self.assertEqual(set(providers), {f"{target.kind}--{target.label}" for target in expected_targets})
        self.assertEqual(
            {(row.scoped_provider_id, row.target) for row in result.catalog.rows},
            {(f"{target.kind}--{target.label}", target) for target in expected_targets},
        )
        self.assertEqual(
            {f"{scope}/{model}" for scope, provider in providers.items() for model in provider["models"]},
            {f"{target.kind}--{target.label}/{target.model}" for target in expected_targets},
        )
        deny = [{"action": "*", "resource": "*", "effect": "deny"}]
        self.assertEqual(stock["defaultAgent"], "discovery")
        self.assertEqual(stock["permissions"], deny)
        self.assertEqual(stock["plugins"], ["-opencode.tool.*"])
        self.assertEqual(stock["agents"], {
            "discovery": {"mode": "primary", "permissions": deny},
            **dict.fromkeys(("build", "plan", "general", "explore", "title", "summary", "compaction"), {"disabled": True}),
        })
        self.assertEqual(stock["policies"], [
            *({"action": action, "resource": "*", "effect": "deny"} for action in
              ("provider.use", "integration.connect", "mcp.use", "skill.use", "websearch.use")),
            *({"action": "provider.use", "resource": scope, "effect": "allow"} for scope in sorted(providers)),
        ])
        self.assertNotIn(b"apiKey", result.config_bytes)
        self.assertNotIn(b"private-", result.config_bytes)
        for scope, provider in providers.items():
            self.assertEqual(provider["name"], scope.replace("--", "/", 1))
            self.assertEqual(provider["package"], "@opencode/ai/providers/openai-compatible")
            self.assertEqual(provider["settings"], {"baseURL": "http://127.0.0.1:8421/v1"})
            for model in provider["models"].values():
                self.assertEqual(model["capabilities"], {"tools": False, "input": ["text"], "output": ["text"]})
        return stock

    def _eligible_provider_rows(self):
        google, claude, openai = discovery_fixture.GOOGLE, discovery_fixture.CLAUDE, discovery_fixture.PERSONAL
        return tuple(
            replace(target, model=model)
            for target, model in ((google, discovery_fixture.MODEL), (claude, discovery_fixture.MODEL),
                                  (openai, discovery_fixture.MODEL), (openai, "Model-common"))
        )

    def _discover_full_picker_profiles(self):
        google_work = replace(discovery_fixture.GOOGLE, label="work")
        config = discovery_fixture.CONFIG + b"""
[providers.google.work]
enabled = true
auth_mode = "subscription"
"""
        fixture = self._protected_fixture(config=config)
        fixture.approve(fixture.make_rule(google_work))
        self.intent.update(sandbox=str(fixture.sandbox), lifecycle_dir=str(fixture.root / "unused-state"))
        binding = self._binding(fixture=fixture)
        self.assertEqual(binding.placement.ui_mode, DiscoveryUiMode.FULL)
        self.assertEqual(self.intent["provider_filter"], "")
        reservation, owner = self._concrete_owner(binding)
        status, collected = self._run_with_concrete_cleanup_check(reservation, owner)
        self.assertEqual(status, 0)
        self.assertEqual(fixture.local.values("open"), [binding.placement])
        self.assertEqual(fixture.local.calls[-2:], [("verify", None), ("exit", None)])
        self.assertEqual(self._run(owner, concrete=True, expected_reads=0), (1, None))
        return collected, binding

    def _assert_picker_refusals(self, collected, held, proposal, pick, proposal_epoch):
        context = held.context
        copied_catalog = replace(held, catalog=replace(held.catalog))
        malformed_row = replace(pick.row, credit="invalid")
        variants = {
            "withheld pick": {"pick": None},
            "missing proposal": {"proposal": None},
            "copied source": {"collected": replace(collected)},
            "copied catalog": {"held": copied_catalog, "pick": replace(pick, held=copied_catalog)},
            "copied pick display": {"pick": replace(pick, held=replace(held))},
            "copied pick row": {"pick": replace(pick, row=replace(pick.row))},
            "malformed pick row": {"pick": replace(pick, row=malformed_row)},
            "missing pick fields": {"pick": object.__new__(selected_route._GesturePick)},
            "missing proposal fields": {"proposal": object.__new__(selected_route._PickerProposal)},
            "stale owner generation": {"proposal_epoch": "picker-generation-next"},
            "other pick generation": {"pick": replace(pick, proposal_epoch="other-generation")},
            "other pick event": {"pick": replace(pick, event_id="other-event")},
            "sibling Google account": {"proposal": replace(proposal, scoped_provider_id="google--personal")},
            "same label on Claude": {"proposal": replace(proposal, scoped_provider_id="claude--work")},
            "excluded scope": {"proposal": replace(proposal, scoped_provider_id="openai--work")},
            "unknown scope": {"proposal": replace(proposal, scoped_provider_id="google--unknown")},
            "malformed scope": {"proposal": replace(proposal, scoped_provider_id="google/work")},
            "oversized scope": {"proposal": replace(proposal, scoped_provider_id="google--" + "a" * 41)},
            "case-changed scope": {"proposal": replace(proposal, scoped_provider_id="Google--work")},
            "case-changed model": {"proposal": replace(proposal, model="Model-common")},
            "malformed model": {"proposal": replace(proposal, model="invalid/model")},
            "stale proposed generation": {"proposal": replace(proposal, proposal_epoch="older-generation")},
            "crossed proposed event": {"proposal": replace(proposal, event_id="crossed-event")},
            "malformed event": {"proposal": replace(proposal, event_id=[])},
            "malformed context": {"proposal": replace(proposal, context=())},
        }
        for field, value in (
            ("request_id", "other-request"), ("display_digest", "a" * 64), ("placement_digest", "b" * 64),
            ("placement", replace(context.placement, ui_mode=DiscoveryUiMode.MINI)),
            ("placement", replace(context.placement, topology="other-worker")),
        ):
            variants[f"crossed {field} {value}"] = {
                "proposal": replace(proposal, context=replace(context, **{field: value})),
            }
        mini_context = replace(context, placement=replace(context.placement, ui_mode=DiscoveryUiMode.MINI))
        mini_held = replace(held, context=mini_context)
        variants["coherent Mini"] = dict(held=mini_held, pick=replace(pick, held=mini_held),
                                        proposal=replace(proposal, context=mini_context))
        malformed_context = replace(context, display_digest=[])
        malformed_held = replace(held, context=malformed_context)
        variants["coherent malformed context"] = dict(held=malformed_held,
                                                      pick=replace(pick, held=malformed_held),
                                                      proposal=replace(proposal, context=malformed_context))
        arguments = dict(collected=collected, held=held, proposal=proposal, pick=pick,
                         proposal_epoch=proposal_epoch)
        for label, changes in variants.items():
            with self.subTest(refusal=label):
                with self.assertRaises(ProviderIntegrityError) as caught:
                    selected_route._bind_picker_proposal(**(arguments | changes))
                self.assertEqual(caught.exception.code, "ordinary_picker_refused")
                self.assertEqual(str(caught.exception), "ordinary_picker_refused")
                self.assertTrue(caught.exception.__suppress_context__)
        interruption = KeyboardInterrupt()
        with patch.object(selected_route, "_resolve_ordinary_row", side_effect=interruption):
            with self.assertRaises(KeyboardInterrupt) as caught:
                selected_route._bind_picker_proposal(**arguments)
            self.assertIs(caught.exception, interruption)

    def _open_picker_composer(self, collected, held, selection, proposal_epoch):
        case = _ComposerCase(collected, held, selection)
        case.pins = replace(case.pins, proposal_epoch=proposal_epoch)
        case.opening = replace(case.opening, observation=replace(case.opening.observation, pins=case.pins))
        copied_selection = replace(selection)
        copied_opening = replace(case.opening, observation=replace(case.opening.observation, selection=copied_selection))
        with self.assertRaisesRegex(ProviderIntegrityError, "^ordinary_composer_refused$"):
            case.open(opening=copied_opening)
        self.assertEqual(case.consume_calls, 0)
        case.arm()
        self.assertEqual(case.consume_calls, 1)
        return case

    def _match_full_picker_choices(self, held, proposal_epoch, choices):
        selected = {}
        for scope, target, event_id in choices:
            with self.subTest(scope=scope):
                row = next(row for row in held.catalog.rows if row.target == target)
                pick = selected_route._GesturePick(held, row, proposal_epoch, event_id)
                expected = selected_route.OrdinarySelection(held.context, event_id, row.target)
                proposal = selected_route._PickerProposal(scope, "model-common", proposal_epoch, event_id,
                                                          replace(held.context))
                selection = selected_route._bind_picker_proposal(
                    held.collected, held=held, proposal=proposal, pick=pick, proposal_epoch=proposal_epoch,
                )
                self.assertEqual(selection, expected)
                self.assertIs(selection.target, row.target)
                self.assertIs(selection.context, held.context)
                self.assertEqual(f"{selection.target.kind}--{selection.target.label}", scope)
                self.assertEqual(repr(proposal), "_PickerProposal(<redacted>)")
                self.assertEqual(repr(pick), "_GesturePick(<redacted>)")
                selected[scope] = selection, proposal, pick
        return selected

    def _assert_full_picker_composer(self, held, proposal_epoch, selection, row, other_selection):
        case = self._open_picker_composer(held.collected, held, selection, proposal_epoch)
        self.assertIs(case.display.selection, selection)
        self.assertIs(case.display.row, row)
        prompt = "  show café  ".encode()
        case.replace_prompt(prompt)
        case.session.enter(case.owner, case.enter_event())
        submission = case.session.take_submission(case.owner)
        self.assertIs(submission.selection, selection)
        self.assertIs(submission.row, row)
        self.assertIs(submission.pins, case.pins)
        self.assertEqual(submission.pins.proposal_epoch, proposal_epoch)
        self.assertIs(row.credit, DiscoveryBilling.NO_CHARGE)
        self.assertIs(row.overage, DiscoveryBilling.NO_CHARGE)
        self.assertEqual(submission.draft.prompt, prompt)
        self.assertEqual(submission.draft.digest, sha256(prompt).hexdigest())
        with self.assertRaisesRegex(ProviderIntegrityError, "^ordinary_composer_refused$"):
            case.session.take_submission(case.owner)

        lost = self._open_picker_composer(held.collected, held, other_selection, proposal_epoch)
        lost.replace_prompt(prompt)
        event = lost.enter_event()
        with patch.object(lost.owner, "_require_current", side_effect=ValueError("seat changed")) as current:
            with self.assertRaisesRegex(ProviderIntegrityError, "^ordinary_composer_refused$"):
                lost.session.enter(lost.owner, event)
            current.assert_called_once_with(lost.selection, lost.pins)
        with self.assertRaisesRegex(ProviderIntegrityError, "^ordinary_composer_refused$"):
            lost.session.take_submission(lost.owner)

    def test_full_picker_binds_scoped_proposal_to_provisional_gesture_before_composer_confirmation(self):
        collected, binding = self._discover_full_picker_profiles()
        google_work = replace(discovery_fixture.GOOGLE, label="work", model=discovery_fixture.MODEL)
        google_personal, claude_work, openai_personal, openai_variant = self._eligible_provider_rows()
        stock = self._assert_inert_provider_config(collected, (
            google_work, google_personal, claude_work, openai_personal, openai_variant,
        ))
        self.assertIn(("openai", "work", DiscoveryExclusionReason.UNQUALIFIED),
                      {(row.kind, row.label, row.reason) for row in collected.catalog.exclusions})
        self.assertIs(collected.catalog.suggestion_status, DiscoverySuggestionStatus.SELECTED)
        self.assertEqual(collected.catalog.suggestion, claude_work)
        self.assertEqual(stock["model"], "claude--work/model-common")

        context = selected_route.OrdinarySelectionContext(
            "request-full-picker", sha256(collected.config_bytes).hexdigest(), binding.placement, "e" * 64,
        )
        held = selected_route.HeldOrdinaryDiscovery(context, collected, collected.catalog)
        proposal_epoch = "frontend-proposal-epoch"
        self.assertEqual(tuple(field.name for field in fields(selected_route._PickerProposal)),
                         ("scoped_provider_id", "model", "proposal_epoch", "event_id", "context"))
        self.assertEqual(tuple(field.name for field in fields(selected_route._GesturePick)),
                         ("held", "row", "proposal_epoch", "event_id"))
        choices = (
            ("google--work", google_work, "owner-google-work"),
            ("google--personal", google_personal, "owner-google-personal"),
            ("claude--work", claude_work, "owner-claude-work"),
            ("openai--personal", openai_personal, "owner-openai-personal"),
        )
        with (
            patch.object(selected_route, "project_prepared_route", side_effect=AssertionError("projection")) as project,
            patch.object(PreparedRouteGrant, "__init__", side_effect=AssertionError("grant")) as grant,
        ):
            selected = self._match_full_picker_choices(held, proposal_epoch, choices)
            selection, proposal, pick = selected["google--work"]
            with patch.object(composer, "_open_composer", side_effect=AssertionError("premature opening")) as opened:
                self._assert_picker_refusals(collected, held, proposal, pick, proposal_epoch)
                opened.assert_not_called()
            self._assert_full_picker_composer(held, proposal_epoch, selection, pick.row, selected["claude--work"][0])
            project.assert_not_called()
            grant.assert_not_called()

    def test_concrete_full_and_mini_discovery_keep_the_exact_gemini_or_claude_row(self):
        eligible = self._eligible_provider_rows()
        gemini, claude = eligible[:2]
        for mode in (DiscoveryUiMode.FULL, DiscoveryUiMode.MINI):
            for selected in (gemini, claude):
                with self.subTest(mode=mode, selected=selected):
                    result = self._discover_saved_provider_row(mode, selected)
                    stock = self._assert_inert_provider_config(result, eligible)
                    self.assertIs(result.catalog.suggestion_status, DiscoverySuggestionStatus.SELECTED)
                    self.assertEqual(result.catalog.suggestion, selected)
                    self.assertEqual(stock["model"], f"{selected.kind}--{selected.label}/{selected.model}")

    def test_concrete_discovery_never_substitutes_a_same_slug_for_an_unavailable_row(self):
        eligible = self._eligible_provider_rows()
        gemini, claude = eligible[:2]
        for selected, unqualified, expected in (
            (replace(gemini, label=claude.label), None, eligible),
            (gemini, discovery_fixture.GOOGLE, eligible[1:]),
        ):
            with self.subTest(selected=selected, unqualified=unqualified):
                result = self._discover_saved_provider_row(DiscoveryUiMode.FULL, selected, unqualified=unqualified)
                stock = self._assert_inert_provider_config(result, expected)
                self.assertIs(result.catalog.suggestion_status, DiscoverySuggestionStatus.UNAVAILABLE)
                self.assertIsNone(result.catalog.suggestion)
                self.assertNotIn("model", stock)
                if unqualified is not None:
                    self.assertIn(
                        (unqualified.kind, unqualified.label, DiscoveryExclusionReason.UNQUALIFIED),
                        {(row.kind, row.label, row.reason) for row in result.catalog.exclusions},
                    )

    def test_concrete_owner_preserves_named_and_bare_narrowing(self):
        self.fixture.local.selection_state = PersistedSelection(SelectionState.SELECTED, "work")
        for selector in ("claude", "claude/work"):
            with self.subTest(selector=selector):
                self.intent["provider_filter"] = selector
                self.fixture.local.calls.clear()
                _, owner = self._concrete_owner()
                status, result = self._run(owner, concrete=True)
                self.assertEqual(status, 0)
                self.assertEqual(self.fixture.local.values("profile"), [discovery_fixture.CLAUDE])
                self.assertEqual(tuple(json.loads(result.config_bytes)["providers"]), ("claude--work",))

    def test_concrete_owner_refuses_changed_intent_or_short_loan_before_read(self):
        _, wrong_intent = self._concrete_owner()
        self.intent["cli_ui_mode"] = "mini"
        self.assertEqual(self._run(wrong_intent, concrete=True), (1, None))
        self.intent["cli_ui_mode"] = "full"
        _, short_loan = self._concrete_owner(expiry=time.monotonic() + 1.0)
        self.assertEqual(self._run(short_loan, concrete=True), (1, None))
        self.assertFalse(self.fixture.local.calls)

    def test_concrete_owner_refuses_live_config_and_profile_drift(self):
        for drift in ("epoch", "digest", "ancestry", "placement"):
            with self.subTest(drift=drift):
                fixture = self._protected_fixture()
                binding = self._binding(fixture=fixture)
                _, owner = self._concrete_owner(binding)
                local = fixture.local

                def change_at_read(operation, _value):
                    if operation != "epoch" or len(local.values("epoch")) != 2:
                        return
                    if drift == "epoch":
                        local.expected_epoch = replace(local.expected_epoch, epoch=local.expected_epoch.epoch + 1)
                    elif drift in ("digest", "ancestry"):
                        evidence = replace(local.expected_epoch.evidence, **{drift: "f" * 64})
                        local.expected_epoch = replace(local.expected_epoch, evidence=evidence)

                if drift == "placement":
                    target = discovery_fixture.PERSONAL
                    placement = replace(binding.placement, topology="other-worker")
                    local.profiles[target] = replace(local.profiles[target], placement=placement)

                local.hook = change_at_read
                self.assertEqual(self._run(owner, concrete=True), (1, None))
                self.assertEqual(local.calls[-1], ("exit", None))

    def test_concrete_owner_refuses_unverified_terminal_policy(self):
        _, owner = self._concrete_owner()
        self.fixture.prepare(self.fixture.make_rule(discovery_fixture.PERSONAL))
        self.assertEqual(self._run(owner, concrete=True), (1, None))
        self.assertEqual(self.fixture.local.values("profile"), [])
        self.assertEqual(self.fixture.local.calls[-1], ("exit", None))

    def test_concrete_owner_revokes_during_held_read_without_early_retirement(self):
        for when in ("before-open", "active-read"):
            with self.subTest(when=when):
                self._exercise_concrete_read_revocation(when)

    def _exercise_concrete_read_revocation(self, when):
        local = self.fixture.local
        local.calls.clear()
        reservation, owner = self._concrete_owner()
        revoked = threading.Event()
        read_quiescent = threading.Event()
        admission_quiescent = threading.Event()
        retired = threading.Event()

        def revoke_then_retire():
            reservation.revoke()
            revoked.set()
            if read_quiescent.wait(2) and admission_quiescent.wait(2):
                retired.set()

        thread = threading.Thread(target=revoke_then_retire, daemon=True)

        def revoke_now():
            thread.start()
            self.assertTrue(revoked.wait(2))
            self.assertFalse(retired.is_set())

        original_current = owner.require_current

        def check(binding, deadline):
            original_current(binding, deadline)
            if when == "before-open" and not revoked.is_set():
                self.assertFalse(local.calls)
                revoke_now()

        def read_hook(operation, _value):
            if when == "active-read" and operation == "profile" and not revoked.is_set():
                revoke_now()
            if operation == "exit":
                self.assertFalse(retired.is_set())

        local.hook = read_hook
        original_open = local.open_read

        @contextmanager
        def observe_quiescence(*args):
            with original_open(*args) as session:
                yield session
            read_quiescent.set()

        def arrange(channel, _send):
            original_finish = channel.finish

            def finish():
                self.assertTrue(read_quiescent.is_set())
                self.assertFalse(retired.is_set())
                original_finish()

            return patch.object(channel, "finish", side_effect=finish)

        try:
            with (
                patch.object(owner, "require_current", side_effect=check),
                patch.object(local, "open_read", side_effect=observe_quiescence),
            ):
                self.assertEqual(self._run(owner, concrete=True, alter=arrange), (1, None))
            self.assertEqual(local.values("open"), [discovery_fixture.PLACEMENT])
            self.assertEqual(local.calls[-1], ("exit", None))
            self.assertFalse(retired.is_set())
        finally:
            admission_quiescent.set()
            if thread.ident is not None:
                thread.join(timeout=3)
        self.assertTrue(retired.is_set())

    def test_concrete_owner_unresolved_read_cleanup_does_not_establish_quiescence(self):
        reservation, owner = self._concrete_owner()
        local = self.fixture.local
        quiescent = threading.Event()
        original_open = local.open_read
        local.fail_exit = RuntimeError("private cleanup diagnostic")

        @contextmanager
        def observe_quiescence(*args):
            with original_open(*args) as session:
                yield session
            quiescent.set()

        with patch.object(local, "open_read", side_effect=observe_quiescence):
            self.assertEqual(self._run(owner, concrete=True), (1, None))
        reservation.revoke()
        self.assertFalse(quiescent.is_set())
        self.assertEqual(self._run(owner, concrete=True, expected_reads=0), (1, None))
        self.assertNotIn("private cleanup diagnostic", self.terminal.errors.getvalue())

    def test_concrete_owner_discards_if_last_window_loses_input_or_foreground(self):
        for event in ("input", "foreground", "cancel"):
            with self.subTest(event=event):
                _, owner = self._concrete_owner()
                accept = owner.accept_discovery
                window_calls = []

                def arrange(channel, send):
                    def accept_with_event(binding, result, deadline, window_check):
                        def lose_window():
                            window_calls.append(event)
                            if event == "input":
                                os.write(send, b"unexpected extra control input\n")
                            elif event == "foreground":
                                self.terminal.attended.return_value = False
                            else:
                                channel.cancelled.set()
                            window_check()

                        accept(binding, result, deadline, lose_window)

                    return patch.object(owner, "accept_discovery", side_effect=accept_with_event)

                self.assertEqual(self._run(owner, concrete=True, alter=arrange, watcher=False), (1, None))
                self.assertEqual(window_calls, [event])

    def test_concrete_owner_cleanup_error_preserves_original_and_refuses_reentry(self):
        _, owner = self._concrete_owner()
        reentrant = []
        cleanup_error = KeyboardInterrupt()
        signals = (signal.SIGINT, signal.SIGTERM, signal.SIGHUP)
        original_signals = {sig: signal.getsignal(sig) for sig in signals}

        def arrange(channel, _send):
            original_finish = channel.finish

            def finish():
                original_finish()
                reentrant.append(owner.run(channel, self.terminal))
                raise cleanup_error

            return patch.object(channel, "finish", side_effect=finish)

        try:
            with self.assertRaises(KeyboardInterrupt) as caught:
                self._run(owner, concrete=True, alter=arrange)
            self.assertIs(caught.exception, cleanup_error)
        finally:
            for signum, handler in original_signals.items():
                signal.signal(signum, handler)
        self.assertEqual(reentrant, [(1, None)])
        self.assertEqual(self._run(owner, concrete=True, expected_reads=0), (1, None))

    def test_concrete_owner_discards_after_commit_if_collection_guard_changes(self):
        for event in ("cancel", "revoke", "replace-event"):
            with self.subTest(event=event):
                reservation, owner = self._concrete_owner()

                def arrange(channel, _send):
                    original_finish = channel.finish

                    def finish():
                        original_finish()
                        if event == "cancel":
                            channel.cancelled.set()
                        elif event == "revoke":
                            reservation.revoke()
                        else:
                            channel.cancelled = threading.Event()

                    return patch.object(channel, "finish", side_effect=finish)

                self.assertEqual(self._run(owner, concrete=True, alter=arrange), (1, None))
                self.assertEqual(self._run(owner, concrete=True, expected_reads=0), (1, None))

    def test_concrete_owner_interrupted_discard_keeps_the_original_error_and_closes_collection(self):
        binding = self._binding()
        reservation, owner = self._concrete_owner(binding)
        result = self.fixture.build_stock_config()
        original = KeyboardInterrupt()

        def invoke(_channel, _terminal, *, ordinary_owner):
            deadline = time.monotonic() + 30
            ordinary_owner.bind(binding.intent, deadline)
            ordinary_owner.accept_discovery(binding, result, deadline, lambda: None)
            raise original

        with patch.object(reservation, "_discard", side_effect=SystemExit(42)) as discard:
            with self.assertRaises(KeyboardInterrupt) as caught:
                self._with_owner_session(owner, invoke)
        self.assertIs(caught.exception, original)
        discard.assert_called_once()
        self.assertIsNone(owner._active)
        replay = Mock(return_value=0)
        for receiver in (owner, foreground.ReservationOrdinaryAdmissionOwner(reservation)):
            self.assertEqual(self._with_owner_session(receiver, replay), (1, None))
        replay.assert_not_called()
        reservation.revoke()

    def test_recording_owner_cannot_use_window_after_return(self):
        owner = RecordingOrdinaryOwner(self._binding())
        self.assertEqual(self._run(owner), 0)
        window = owner.accept_discovery.call_args.args[3]
        with self.assertRaises(LaunchRefusedError):
            window()

    def _with_owner_session(self, owner, function):
        with make_channel() as (channel, _send, _receive):
            with patch.object(foreground, "run_admission_session", side_effect=function):
                return owner.run(channel, self.terminal)

    def test_concrete_owner_refuses_anomalous_exit_even_after_acceptance(self):
        result = self.fixture.build_stock_config()
        statuses = (1, False, 0.0, None, RuntimeError("uncertain cleanup"))
        for status in statuses:
            with self.subTest(status=status):
                binding = self._binding()
                _, owner = self._concrete_owner(binding)

                def invoke(_channel, _terminal, *, ordinary_owner):
                    deadline = time.monotonic() + 30
                    ordinary_owner.bind(binding.intent, deadline)
                    ordinary_owner.accept_discovery(binding, result, deadline, lambda: None)
                    if isinstance(status, RuntimeError):
                        raise status
                    return status

                self._assert_non_successful_collection(owner, invoke, status)

        _, owner = self._concrete_owner()
        self.assertEqual(self._with_owner_session(owner, Mock(return_value=0)), (1, None))

    def _assert_non_successful_collection(self, owner, invoke, status):
        if isinstance(status, RuntimeError):
            with self.assertRaises(RuntimeError) as caught:
                self._with_owner_session(owner, invoke)
            self.assertIs(caught.exception, status)
        else:
            self.assertEqual(self._with_owner_session(owner, invoke), (1, None))
        replay = Mock(return_value=0)
        self.assertEqual(self._with_owner_session(owner, replay), (1, None))
        replay.assert_not_called()

    def test_concrete_owner_refuses_noncanonical_reservation_inputs(self):
        binding = self._binding()
        now = time.monotonic()
        invalid_bindings = (
            replace(binding, intent=binding.intent[:-1]),
            replace(binding, intent=binding.intent + binding.intent[:1]),
            replace(binding, intent=tuple(reversed(binding.intent))),
            replace(binding, placement=replace(binding.placement, ui_mode=DiscoveryUiMode.MINI)),
        )
        for candidate in invalid_bindings:
            with self.subTest(intent=candidate.intent):
                with self.assertRaises(LaunchRefusedError):
                    foreground.HeldOrdinaryReservation(candidate, expires_at=now)
        constructor = foreground.HeldOrdinaryReservation
        for deadline in (True, 100, float("inf"), float("nan")):
            invalid_expiry = cast(Any, deadline)
            with self.subTest(deadline=deadline):
                with self.assertRaises(LaunchRefusedError):
                    constructor(binding, expires_at=invalid_expiry)

    def test_concrete_owner_latches_own_failed_operations(self):
        binding = self._binding()
        result = self.fixture.build_stock_config()
        cases = (
            ("bind", "wrong intent"),
            ("bind", "not float"),
            ("bind", "at deadline"),
            ("current", "cloned binding"),
            ("current", "wrong deadline"),
            ("current", "expired"),
            ("accept", "empty bytes"),
            ("accept", "bad catalog"),
            ("accept", "noncallable"),
            ("accept", "callback error"),
            ("accept", "callback result"),
        )
        for phase, fault in cases:
            with self.subTest(phase=phase, fault=fault):
                _, owner = self._concrete_owner(binding)
                clock = Mock(return_value=time.monotonic())
                callback = Mock(return_value=None)
                invoke = partial(
                    self._exercise_failed_operation, phase, fault, binding, result, clock, callback,
                )
                with patch.object(foreground, "time", SimpleNamespace(monotonic=clock)):
                    self.assertEqual(self._with_owner_session(owner, invoke), (1, None))

    def _exercise_failed_operation(
        self, phase, fault, binding, result, clock, callback, _channel, _terminal, *, ordinary_owner,
    ):
        deadline = clock.return_value + 30
        retry_bind = partial(ordinary_owner.bind, binding.intent, deadline)
        retry_current = partial(ordinary_owner.require_current, binding, deadline)
        retry_accept = partial(ordinary_owner.accept_discovery, binding, result, deadline, callback)
        if phase != "bind":
            retry_bind()
        failed = self._invalid_owner_call(fault, ordinary_owner, binding, result, deadline, clock, callback)
        with self.assertRaises((LaunchRefusedError, ValueError)):
            failed()
        self.assertEqual(callback.call_count, int(fault in ("callback error", "callback result")))
        clock.return_value = deadline - 1
        callback.reset_mock(side_effect=True, return_value=True)
        callback.return_value = None
        for retry in (retry_bind, retry_current, retry_accept):
            with self.assertRaises(LaunchRefusedError):
                retry()
        callback.assert_not_called()
        return 0

    def _invalid_owner_call(self, fault, owner, binding, result, deadline, clock, callback):
        if fault in ("expired", "at deadline"):
            clock.return_value = deadline
        if fault == "callback error":
            callback.side_effect = ValueError("private callback marker")
        if fault == "callback result":
            callback.return_value = False
        return {
            "wrong intent": partial(owner.bind, (), deadline),
            "not float": partial(owner.bind, binding.intent, cast(Any, int(deadline))),
            "at deadline": partial(owner.bind, binding.intent, deadline),
            "cloned binding": partial(owner.require_current, replace(binding), deadline),
            "wrong deadline": partial(owner.require_current, binding, deadline + 1),
            "expired": partial(owner.require_current, binding, deadline),
            "empty bytes": partial(owner.accept_discovery, binding, replace(result, config_bytes=b""), deadline, callback),
            "bad catalog": partial(owner.accept_discovery, binding, replace(result, catalog=None), deadline, callback),
            "noncallable": partial(owner.accept_discovery, binding, result, deadline, cast(Any, None)),
            "callback error": partial(owner.accept_discovery, binding, result, deadline, callback),
            "callback result": partial(owner.accept_discovery, binding, result, deadline, callback),
        }[fault]

    def test_concrete_owner_foreign_run_and_busy_operations_leave_the_genuine_claim(self):
        binding = self._binding()
        reservation, owner = self._concrete_owner(binding)
        foreign = foreground.ReservationOrdinaryAdmissionOwner(reservation)
        result = self.fixture.build_stock_config()

        def invoke(channel, terminal, *, ordinary_owner):
            deadline = time.monotonic() + 30
            ordinary_owner.bind(binding.intent, deadline)
            held = threading.Event()
            release = threading.Event()
            outcomes = []
            requests = (
                partial(ordinary_owner.bind, binding.intent, deadline),
                partial(ordinary_owner.require_current, binding, deadline),
                partial(ordinary_owner.accept_discovery, binding, result, deadline, Mock()),
                partial(foreground.ReservationOrdinaryAdmissionOwner, reservation),
            )

            def contend():
                outcomes.append(owner.run(channel, terminal))
                for request in requests:
                    try:
                        request()
                    except LaunchRefusedError:
                        outcomes.append("refused")
                def hold():
                    held.set()
                    release.wait(3)

                reservation._run_fenced(hold, blocking=True)

            callback = Mock(return_value=None)
            thread = threading.Thread(target=contend, daemon=True)
            thread.start()
            try:
                self.assertTrue(held.wait(2))
                with self.assertRaises(LaunchRefusedError):
                    ordinary_owner.accept_discovery(binding, result, deadline, callback)
                self.assertFalse(release.is_set())
                callback.assert_not_called()
            finally:
                release.set()
                thread.join(timeout=3)
            self.assertFalse(thread.is_alive())
            self.assertEqual(outcomes, [(1, None)] + ["refused"] * len(requests))
            self.assertEqual(foreign.run(channel, terminal), (1, None))
            with self.assertRaises(LaunchRefusedError):
                foreign.require_current(binding, deadline)
            ordinary_owner.accept_discovery(binding, result, deadline, callback)
            callback.assert_called_once_with()
            return 0

        status, collected = self._with_owner_session(owner, invoke)
        self.assertEqual(status, 0)
        self.assertIs(collected, result)

    def test_concrete_owner_pid_drift_blocks_reservation_rewrap_and_mutation(self):
        reservation, owner = self._concrete_owner()
        invocation = foreground._Invocation(owner)
        original_state = reservation._state
        foreign_pid = os.getpid() + 1
        with make_channel() as (channel, _send, _receive):
            with patch.object(foreground, "getpid", return_value=foreign_pid):
                with self.assertRaises(LaunchRefusedError) as wrapped:
                    foreground.ReservationOrdinaryAdmissionOwner(reservation)
                self.assertEqual(wrapped.exception.code, "ordinary_admission_owner_unavailable")
                self.assertIsNone(wrapped.exception.__cause__)
                self.assertTrue(wrapped.exception.__suppress_context__)
                for operation in (
                    partial(reservation._claim, invocation),
                    partial(reservation._discard, invocation),
                    reservation.revoke,
                ):
                    with self.assertRaises(LaunchRefusedError) as caught:
                        operation()
                    self.assertEqual(caught.exception.code, "ordinary_admission_owner_unavailable")
                self.assertEqual(
                    owner._collect(invocation, 0, channel, channel.cancelled),
                    (1, None),
                )
        self.assertIs(reservation._state, original_state)
        self.assertIsNone(owner._active)

    def test_concrete_owner_pid_drift_closes_callback_and_run_outcomes(self):
        binding = self._binding()
        result = self.fixture.build_stock_config()
        marker = "private forked callback detail"

        for outcome in ("normal", "exception"):
            with self.subTest(outcome=outcome):
                reservation, owner = self._concrete_owner(binding)
                creator_pid = os.getpid()
                drifted = False
                callback_refusal = []

                def current_pid():
                    return creator_pid + int(drifted)

                def invoke(_channel, _terminal, *, ordinary_owner):
                    nonlocal drifted
                    deadline = time.monotonic() + 30
                    ordinary_owner.bind(binding.intent, deadline)

                    def drift():
                        nonlocal drifted
                        drifted = True
                        if outcome == "exception":
                            raise RuntimeError(marker)

                    try:
                        ordinary_owner.accept_discovery(binding, result, deadline, drift)
                    except LaunchRefusedError as caught:
                        callback_refusal.append(caught)
                    return 0

                with patch.object(foreground, "getpid", side_effect=current_pid):
                    self.assertEqual(self._with_owner_session(owner, invoke), (1, None))
                self.assertEqual(len(callback_refusal), 1)
                refusal = callback_refusal[0]
                self.assertEqual(refusal.code, "ordinary_admission_owner_unavailable")
                self.assertIsNone(refusal.__cause__)
                self.assertTrue(refusal.__suppress_context__)
                self.assertNotIn(marker, str(refusal))
                self.assertIs(type(reservation._state), foreground._Invocation)
                self.assertIs(owner._active, reservation._state)
                self.assertIs(reservation._state.stage, foreground._BOUND)
                reservation.revoke()

        for primary in (KeyboardInterrupt(), SystemExit(17)):
            with self.subTest(callback_primary=type(primary).__name__):
                reservation, owner = self._concrete_owner(binding)
                creator_pid = os.getpid()
                drifted = False

                def current_pid():
                    return creator_pid + int(drifted)

                def invoke(_channel, _terminal, *, ordinary_owner):
                    nonlocal drifted
                    deadline = time.monotonic() + 30
                    ordinary_owner.bind(binding.intent, deadline)

                    def drift():
                        nonlocal drifted
                        drifted = True
                        raise primary

                    with self.assertRaises(type(primary)) as caught:
                        ordinary_owner.accept_discovery(binding, result, deadline, drift)
                    self.assertIs(caught.exception, primary)
                    return 0

                with patch.object(foreground, "getpid", side_effect=current_pid):
                    self.assertEqual(self._with_owner_session(owner, invoke), (1, None))
                self.assertIs(type(reservation._state), foreground._Invocation)
                self.assertIs(owner._active, reservation._state)
                self.assertIs(reservation._state.stage, foreground._BOUND)
                reservation.revoke()

        for outcome in ("normal", "exception"):
            with self.subTest(run_outcome=outcome):
                reservation, owner = self._concrete_owner(binding)
                creator_pid = os.getpid()
                drifted = False

                def current_pid():
                    return creator_pid + int(drifted)

                def invoke(_channel, _terminal, *, ordinary_owner):
                    nonlocal drifted
                    self.assertIs(ordinary_owner, owner)
                    drifted = True
                    if outcome == "exception":
                        raise RuntimeError(marker)
                    return 0

                with patch.object(foreground, "getpid", side_effect=current_pid):
                    self.assertEqual(self._with_owner_session(owner, invoke), (1, None))
                self.assertIs(type(reservation._state), foreground._Invocation)
                self.assertIs(owner._active, reservation._state)
                reservation.revoke()

        for primary in (KeyboardInterrupt(), SystemExit(17)):
            with self.subTest(primary=type(primary).__name__):
                reservation, owner = self._concrete_owner(binding)
                creator_pid = os.getpid()
                drifted = False

                def current_pid():
                    return creator_pid + int(drifted)

                def invoke(_channel, _terminal, *, ordinary_owner):
                    nonlocal drifted
                    self.assertIs(ordinary_owner, owner)
                    drifted = True
                    raise primary

                with patch.object(foreground, "getpid", side_effect=current_pid):
                    with self.assertRaises(type(primary)) as caught:
                        self._with_owner_session(owner, invoke)
                self.assertIs(caught.exception, primary)
                self.assertIs(type(reservation._state), foreground._Invocation)
                self.assertIs(owner._active, reservation._state)
                reservation.revoke()

    def test_concrete_owner_forked_callback_cannot_publish_or_clean_up_parent(self):
        binding = self._binding()
        result = self.fixture.build_stock_config()
        reservation, owner = self._concrete_owner(binding)
        parent_pid = os.getpid()
        read_fd, write_fd = os.pipe()
        child_pid = None

        def invoke(_channel, _terminal, *, ordinary_owner):
            nonlocal child_pid
            deadline = time.monotonic() + 30
            ordinary_owner.bind(binding.intent, deadline)

            def fork_child():
                nonlocal child_pid
                child_pid = os.fork()

            ordinary_owner.accept_discovery(binding, result, deadline, fork_child)
            return 0

        outcome = caught = None
        try:
            try:
                outcome = self._with_owner_session(owner, invoke)
            except BaseException as error:
                caught = error
            if os.getpid() != parent_pid:
                try:
                    valid = outcome == (1, None) and caught is None
                    valid = valid and type(reservation._state) is foreground._Invocation
                    valid = valid and owner._active is reservation._state
                    os.write(write_fd, b"P" if valid else b"F")
                except BaseException:
                    os._exit(91)
                finally:
                    os._exit(0)
            self.assertIsNone(caught)
            self.assertEqual(outcome, (0, result))
            self.assertIsNotNone(child_pid)
            os.close(write_fd)
            write_fd = None
            self.assertEqual(os.read(read_fd, 1), b"P")
        finally:
            for descriptor in (read_fd, write_fd):
                if descriptor is not None:
                    with suppress(OSError):
                        os.close(descriptor)
            if child_pid not in (None, 0):
                waited, status = os.waitpid(child_pid, 0)
                self.assertEqual(waited, child_pid)
                self.assertEqual(os.waitstatus_to_exitcode(status), 0)
        self.assertIs(reservation._state, foreground._FINISHED)
        self.assertIsNone(owner._active)

    def test_concrete_owner_forked_control_exception_keeps_identity_and_parent_continues(self):
        binding = self._binding()
        result = self.fixture.build_stock_config()
        reservation, owner = self._concrete_owner(binding)
        primary = KeyboardInterrupt()
        parent_pid = os.getpid()
        read_fd, write_fd = os.pipe()
        child_pid = None

        def invoke(_channel, _terminal, *, ordinary_owner):
            nonlocal child_pid
            deadline = time.monotonic() + 30
            ordinary_owner.bind(binding.intent, deadline)

            def fork_child():
                nonlocal child_pid
                child_pid = os.fork()
                if child_pid == 0:
                    raise primary

            ordinary_owner.accept_discovery(binding, result, deadline, fork_child)
            return 0

        outcome = caught = None
        try:
            try:
                outcome = self._with_owner_session(owner, invoke)
            except BaseException as error:
                caught = error
            if os.getpid() != parent_pid:
                try:
                    valid = outcome is None and caught is primary
                    valid = valid and type(reservation._state) is foreground._Invocation
                    valid = valid and owner._active is reservation._state
                    os.write(write_fd, b"P" if valid else b"F")
                except BaseException:
                    os._exit(92)
                finally:
                    os._exit(0)
            self.assertIsNone(caught)
            self.assertEqual(outcome, (0, result))
            self.assertIsNotNone(child_pid)
            os.close(write_fd)
            write_fd = None
            self.assertEqual(os.read(read_fd, 1), b"P")
        finally:
            for descriptor in (read_fd, write_fd):
                if descriptor is not None:
                    with suppress(OSError):
                        os.close(descriptor)
            if child_pid not in (None, 0):
                waited, status = os.waitpid(child_pid, 0)
                self.assertEqual(waited, child_pid)
                self.assertEqual(os.waitstatus_to_exitcode(status), 0)
        self.assertIs(reservation._state, foreground._FINISHED)
        self.assertIsNone(owner._active)

    def test_concrete_owner_direct_foreign_entries_refuse_before_callbacks(self):
        binding = self._binding()
        result = self.fixture.build_stock_config()
        reservation, owner = self._concrete_owner(binding)
        callback = Mock(return_value=None)
        foreign_pid = os.getpid() + 1

        def invoke(channel, terminal, *, ordinary_owner):
            with patch.object(foreground, "getpid", return_value=foreign_pid):
                self.assertEqual(ordinary_owner.run(channel, terminal), (1, None))
                for operation in (
                    partial(ordinary_owner.bind, binding.intent, time.monotonic() + 30),
                    partial(ordinary_owner.require_current, binding, time.monotonic() + 30),
                    partial(
                        ordinary_owner.accept_discovery,
                        binding,
                        result,
                        time.monotonic() + 30,
                        callback,
                    ),
                ):
                    with self.assertRaises(LaunchRefusedError) as caught:
                        operation()
                    self.assertEqual(caught.exception.code, "ordinary_admission_owner_unavailable")
                    self.assertIsNone(caught.exception.__cause__)
                    self.assertTrue(caught.exception.__suppress_context__)
            callback.assert_not_called()
            return 1

        self.assertEqual(self._with_owner_session(owner, invoke), (1, None))
        self.assertIs(reservation._state, foreground._FINISHED)
        self.assertIsNone(owner._active)

    def test_concrete_owner_clock_pid_drift_precedes_binding_and_callback_mutation(self):
        binding = self._binding()
        result = self.fixture.build_stock_config()
        real_clock = time.monotonic

        for phase, drift_on in (("bind", 1), ("current", 2), ("accept", 2)):
            with self.subTest(phase=phase):
                reservation, owner = self._concrete_owner(binding)
                creator_pid = os.getpid()
                calls = 0
                drifted = False
                callback = Mock(return_value=None)

                def current_pid():
                    return creator_pid + int(drifted)

                def clock():
                    nonlocal calls, drifted
                    calls += 1
                    if calls == drift_on:
                        drifted = True
                    return real_clock()

                def invoke(_channel, _terminal, *, ordinary_owner):
                    deadline = real_clock() + 30
                    if phase != "bind":
                        ordinary_owner.bind(binding.intent, deadline)
                    operation = {
                        "bind": partial(ordinary_owner.bind, binding.intent, deadline),
                        "current": partial(ordinary_owner.require_current, binding, deadline),
                        "accept": partial(
                            ordinary_owner.accept_discovery, binding, result, deadline, callback,
                        ),
                    }[phase]
                    with self.assertRaises(LaunchRefusedError) as caught:
                        operation()
                    self.assertEqual(caught.exception.code, "ordinary_admission_owner_unavailable")
                    self.assertIsNone(caught.exception.__cause__)
                    self.assertTrue(caught.exception.__suppress_context__)
                    return 0

                with patch.object(foreground, "getpid", side_effect=current_pid), \
                        patch.object(foreground.time, "monotonic", side_effect=clock):
                    self.assertEqual(self._with_owner_session(owner, invoke), (1, None))
                self.assertIs(type(reservation._state), foreground._Invocation)
                self.assertIs(owner._active, reservation._state)
                self.assertIs(
                    reservation._state.stage,
                    foreground._INVOKING if phase == "bind" else foreground._BOUND,
                )
                callback.assert_not_called()
                reservation.revoke()

    def test_concrete_owner_collect_callbacks_recheck_pid_before_finish_or_result(self):
        binding = self._binding()
        result = self.fixture.build_stock_config()
        real_clock = time.monotonic

        for boundary in ("clock", "cancelled"):
            with self.subTest(boundary=boundary):
                reservation, owner = self._concrete_owner(binding)
                creator_pid = os.getpid()
                collecting = False
                drifted = False
                patcher = None

                def current_pid():
                    return creator_pid + int(drifted)

                def clock():
                    nonlocal drifted
                    if collecting and boundary == "clock":
                        drifted = True
                    return real_clock()

                def invoke(channel, _terminal, *, ordinary_owner):
                    nonlocal collecting, patcher
                    deadline = real_clock() + 30
                    ordinary_owner.bind(binding.intent, deadline)
                    ordinary_owner.accept_discovery(binding, result, deadline, lambda: None)
                    collecting = True
                    if boundary == "cancelled":
                        event_type = type(channel.cancelled)
                        original = event_type.is_set

                        def is_set(event):
                            nonlocal drifted
                            if event is channel.cancelled:
                                drifted = True
                            return original(event)

                        patcher = patch.object(event_type, "is_set", is_set)
                        patcher.start()
                    return 0

                try:
                    with patch.object(foreground, "getpid", side_effect=current_pid), \
                            patch.object(foreground.time, "monotonic", side_effect=clock):
                        self.assertEqual(self._with_owner_session(owner, invoke), (1, None))
                finally:
                    if patcher is not None:
                        patcher.stop()
                self.assertIs(type(reservation._state), foreground._Invocation)
                self.assertIs(owner._active, reservation._state)
                self.assertIs(type(reservation._state.stage), foreground._Accepted)
                reservation.revoke()

    def test_concrete_owner_forked_collect_clock_never_returns_result_in_child(self):
        binding = self._binding()
        result = self.fixture.build_stock_config()
        reservation, owner = self._concrete_owner(binding)
        real_clock = time.monotonic
        parent_pid = os.getpid()
        child_pid = None
        collecting = False
        read_fd, write_fd = os.pipe()

        def clock():
            nonlocal child_pid
            if collecting and child_pid is None:
                child_pid = os.fork()
            return real_clock()

        def invoke(_channel, _terminal, *, ordinary_owner):
            nonlocal collecting
            deadline = real_clock() + 30
            ordinary_owner.bind(binding.intent, deadline)
            ordinary_owner.accept_discovery(binding, result, deadline, lambda: None)
            collecting = True
            return 0

        outcome = caught = None
        try:
            with patch.object(foreground.time, "monotonic", side_effect=clock):
                try:
                    outcome = self._with_owner_session(owner, invoke)
                except BaseException as error:
                    caught = error
            if os.getpid() != parent_pid:
                try:
                    valid = outcome == (1, None) and caught is None
                    valid = valid and type(reservation._state) is foreground._Invocation
                    valid = valid and type(reservation._state.stage) is foreground._Accepted
                    os.write(write_fd, b"P" if valid else b"F")
                except BaseException:
                    os._exit(93)
                finally:
                    os._exit(0)
            self.assertIsNone(caught)
            self.assertEqual(outcome, (0, result))
            self.assertIsNotNone(child_pid)
            os.close(write_fd)
            write_fd = None
            self.assertEqual(os.read(read_fd, 1), b"P")
        finally:
            for descriptor in (read_fd, write_fd):
                if descriptor is not None:
                    with suppress(OSError):
                        os.close(descriptor)
            if child_pid not in (None, 0):
                waited, status = os.waitpid(child_pid, 0)
                self.assertEqual(waited, child_pid)
                self.assertEqual(os.waitstatus_to_exitcode(status), 0)
        self.assertIs(reservation._state, foreground._FINISHED)
        self.assertIsNone(owner._active)

    def test_concrete_owner_forked_direct_collect_never_returns_result_in_child(self):
        binding = self._binding()
        result = self.fixture.build_stock_config()
        reservation, owner = self._concrete_owner(binding)
        invocation = foreground._Invocation(owner)
        invocation.stage = foreground._Accepted(result)
        invocation.deadline = time.monotonic() + 30
        reservation._state = invocation
        owner._active = invocation
        read_fd, write_fd = os.pipe()
        child_pid = os.fork()
        if child_pid == 0:
            try:
                with make_channel() as (channel, _send, _receive):
                    outcome = owner._collect(invocation, 0, channel, channel.cancelled)
                unchanged = reservation._state is invocation and invocation.stage.result is result
                os.write(write_fd, b"P" if outcome == (1, None) and unchanged else b"F")
                os._exit(0)
            except BaseException:
                os._exit(97)
        try:
            os.close(write_fd)
            write_fd = None
            self.assertEqual(os.read(read_fd, 1), b"P")
            with make_channel() as (channel, _send, _receive):
                self.assertEqual(
                    owner._collect(invocation, 0, channel, channel.cancelled),
                    (0, result),
                )
            self.assertIs(reservation._state, foreground._FINISHED)
        finally:
            owner._active = None
            for descriptor in (read_fd, write_fd):
                if descriptor is not None:
                    with suppress(OSError):
                        os.close(descriptor)
            waited, status = os.waitpid(child_pid, 0)
            self.assertEqual(waited, child_pid)
            self.assertEqual(os.waitstatus_to_exitcode(status), 0)

    def test_concrete_owner_bind_and_current_clock_interrupts_keep_identity(self):
        binding = self._binding()
        for phase in ("bind", "current"):
            for primary in (KeyboardInterrupt(), SystemExit(31)):
                with self.subTest(phase=phase, primary=type(primary).__name__):
                    reservation, owner = self._concrete_owner(binding)

                    def invoke(_channel, _terminal, *, ordinary_owner):
                        deadline = time.monotonic() + 30
                        if phase == "current":
                            ordinary_owner.bind(binding.intent, deadline)
                        operation = (
                            partial(ordinary_owner.bind, binding.intent, deadline)
                            if phase == "bind"
                            else partial(ordinary_owner.require_current, binding, deadline)
                        )
                        with patch.object(foreground.time, "monotonic", side_effect=primary):
                            operation()
                        return 0

                    with self.assertRaises(type(primary)) as caught:
                        self._with_owner_session(owner, invoke)
                    self.assertIs(caught.exception, primary)
                    self.assertIs(reservation._state, foreground._FINISHED)
                    self.assertIsNone(owner._active)

    def test_concrete_owner_forked_unclaimed_reservation_is_inert(self):
        reservation, owner = self._concrete_owner()
        invocation = foreground._Invocation(owner)
        parent_pid = os.getpid()
        read_fd, write_fd = os.pipe()
        child_pid = os.fork()
        if child_pid == 0:
            try:
                refused = 0
                for operation in (
                    partial(foreground.ReservationOrdinaryAdmissionOwner, reservation),
                    partial(reservation._claim, invocation),
                    partial(reservation._discard, invocation),
                    reservation.revoke,
                ):
                    try:
                        operation()
                    except LaunchRefusedError:
                        refused += 1
                with make_channel() as (channel, _send, _receive):
                    collected = owner._collect(invocation, 0, channel, channel.cancelled)
                os.write(write_fd, b"P" if refused == 4 and collected == (1, None) else b"F")
                os._exit(0)
            except BaseException:
                os._exit(94)
        try:
            os.close(write_fd)
            write_fd = None
            self.assertEqual(os.read(read_fd, 1), b"P")
            self.assertEqual(os.getpid(), parent_pid)
            self.assertIs(reservation._state, foreground._AVAILABLE)
            reservation.revoke()
            self.assertIs(reservation._state, foreground._FINISHED)
        finally:
            for descriptor in (read_fd, write_fd):
                if descriptor is not None:
                    with suppress(OSError):
                        os.close(descriptor)
            waited, status = os.waitpid(child_pid, 0)
            self.assertEqual(waited, child_pid)
            self.assertEqual(os.waitstatus_to_exitcode(status), 0)

    def test_concrete_owner_accept_control_exceptions_keep_identity(self):
        binding = self._binding()
        result = self.fixture.build_stock_config()
        for primary in (KeyboardInterrupt(), SystemExit(19)):
            with self.subTest(primary=type(primary).__name__):
                reservation, owner = self._concrete_owner(binding)

                def invoke(_channel, _terminal, *, ordinary_owner):
                    deadline = time.monotonic() + 30
                    ordinary_owner.bind(binding.intent, deadline)

                    def stop():
                        raise primary

                    ordinary_owner.accept_discovery(binding, result, deadline, stop)
                    return 0

                with self.assertRaises(type(primary)) as caught:
                    self._with_owner_session(owner, invoke)
                self.assertIs(caught.exception, primary)
                self.assertIs(reservation._state, foreground._FINISHED)
                self.assertIsNone(owner._active)

    def test_concrete_owner_forked_callback_exception_dispositions_preserve_parent(self):
        binding = self._binding()
        result = self.fixture.build_stock_config()
        for outcome in ("exception", "system_exit"):
            with self.subTest(outcome=outcome):
                reservation, owner = self._concrete_owner(binding)
                primary = RuntimeError("private child callback") if outcome == "exception" else SystemExit(23)
                parent_pid = os.getpid()
                read_fd, write_fd = os.pipe()
                child_pid = None

                def invoke(_channel, _terminal, *, ordinary_owner):
                    nonlocal child_pid
                    deadline = time.monotonic() + 30
                    ordinary_owner.bind(binding.intent, deadline)

                    def fork_child():
                        nonlocal child_pid
                        child_pid = os.fork()
                        if child_pid == 0:
                            raise primary

                    ordinary_owner.accept_discovery(binding, result, deadline, fork_child)
                    return 0

                outcome_value = caught = None
                try:
                    try:
                        outcome_value = self._with_owner_session(owner, invoke)
                    except BaseException as error:
                        caught = error
                    if os.getpid() != parent_pid:
                        try:
                            if outcome == "exception":
                                valid = outcome_value == (1, None) and caught is None
                            else:
                                valid = outcome_value is None and caught is primary
                            valid = valid and type(reservation._state) is foreground._Invocation
                            valid = valid and reservation._state.stage is foreground._BOUND
                            valid = valid and owner._active is reservation._state
                            os.write(write_fd, b"P" if valid else b"F")
                        except BaseException:
                            os._exit(95)
                        finally:
                            os._exit(0)
                    self.assertIsNone(caught)
                    self.assertEqual(outcome_value, (0, result))
                    self.assertIsNotNone(child_pid)
                    os.close(write_fd)
                    write_fd = None
                    self.assertEqual(os.read(read_fd, 1), b"P")
                finally:
                    for descriptor in (read_fd, write_fd):
                        if descriptor is not None:
                            with suppress(OSError):
                                os.close(descriptor)
                    if child_pid not in (None, 0):
                        waited, status = os.waitpid(child_pid, 0)
                        self.assertEqual(waited, child_pid)
                        self.assertEqual(os.waitstatus_to_exitcode(status), 0)
                self.assertIs(reservation._state, foreground._FINISHED)
                self.assertIsNone(owner._active)

    def test_concrete_owner_forked_session_return_and_exceptions_are_inert(self):
        binding = self._binding()
        result = self.fixture.build_stock_config()
        for outcome in ("normal", "exception", "system_exit"):
            with self.subTest(outcome=outcome):
                reservation, owner = self._concrete_owner(binding)
                primary = RuntimeError("private child session") if outcome == "exception" else SystemExit(29)
                parent_pid = os.getpid()
                read_fd, write_fd = os.pipe()
                child_pid = None

                def invoke(_channel, _terminal, *, ordinary_owner):
                    nonlocal child_pid
                    deadline = time.monotonic() + 30
                    ordinary_owner.bind(binding.intent, deadline)
                    ordinary_owner.accept_discovery(binding, result, deadline, lambda: None)
                    child_pid = os.fork()
                    if child_pid == 0 and outcome != "normal":
                        raise primary
                    return 0

                outcome_value = caught = None
                try:
                    try:
                        outcome_value = self._with_owner_session(owner, invoke)
                    except BaseException as error:
                        caught = error
                    if os.getpid() != parent_pid:
                        try:
                            if outcome == "system_exit":
                                valid = outcome_value is None and caught is primary
                            else:
                                valid = outcome_value == (1, None) and caught is None
                            valid = valid and type(reservation._state) is foreground._Invocation
                            valid = valid and type(reservation._state.stage) is foreground._Accepted
                            valid = valid and owner._active is reservation._state
                            os.write(write_fd, b"P" if valid else b"F")
                        except BaseException:
                            os._exit(96)
                        finally:
                            os._exit(0)
                    self.assertIsNone(caught)
                    self.assertEqual(outcome_value, (0, result))
                    self.assertIsNotNone(child_pid)
                    os.close(write_fd)
                    write_fd = None
                    self.assertEqual(os.read(read_fd, 1), b"P")
                finally:
                    for descriptor in (read_fd, write_fd):
                        if descriptor is not None:
                            with suppress(OSError):
                                os.close(descriptor)
                    if child_pid not in (None, 0):
                        waited, status = os.waitpid(child_pid, 0)
                        self.assertEqual(waited, child_pid)
                        self.assertEqual(os.waitstatus_to_exitcode(status), 0)
                self.assertIs(reservation._state, foreground._FINISHED)
                self.assertIsNone(owner._active)

    def test_concrete_owner_pending_revoke_cannot_retire_before_fenced_acceptance(self):
        binding = self._binding()
        reservation, owner = self._concrete_owner(binding)
        result = self.fixture.build_stock_config()
        started = threading.Event()
        revoked = threading.Event()
        thread = threading.Thread(target=self._revoke_with_receipt, args=(reservation, started, revoked), daemon=True)

        def invoke(_channel, _terminal, *, ordinary_owner):
            deadline = time.monotonic() + 30
            ordinary_owner.bind(binding.intent, deadline)

            def window():
                thread.start()
                self.assertTrue(started.wait(2))
                self.assertFalse(revoked.is_set())
                with self.assertRaises(LaunchRefusedError):
                    reservation.revoke()
                self.assertFalse(revoked.is_set())

            ordinary_owner.accept_discovery(binding, result, deadline, window)
            self.assertTrue(revoked.wait(2))
            return 0

        try:
            self.assertEqual(self._with_owner_session(owner, invoke), (1, None))
        finally:
            if thread.ident is not None:
                thread.join(timeout=3)
        self.assertFalse(thread.is_alive())

    @staticmethod
    def _revoke_with_receipt(reservation, started, revoked):
        started.set()
        reservation.revoke()
        revoked.set()

    def test_concrete_owner_releases_fence_after_interrupted_claim_or_collection(self):
        _require_untraced(self)
        for operation in ("claim", "collect"):
            for moment in ("after-acquire", "before-release"):
                with self.subTest(operation=operation, moment=moment):
                    self._exercise_interrupted_fence(operation, moment)

    def _exercise_interrupted_fence(self, operation, moment):
        binding = self._binding()
        reservation, owner = self._concrete_owner(binding)
        result = self.fixture.build_stock_config()
        error = KeyboardInterrupt()
        original_discard = reservation._discard

        def discard_if_unlocked(invocation):
            # Keep the old-source failure bounded even though its mutex strands.
            if self._mutex_available_on_other_thread(reservation):
                original_discard(invocation)

        def admit(_channel, _terminal, *, ordinary_owner):
            deadline = time.monotonic() + 30
            ordinary_owner.bind(binding.intent, deadline)
            ordinary_owner.accept_discovery(binding, result, deadline, lambda: None)
            return 0

        target, name = (reservation, "_claim") if operation == "claim" else (owner, "_collect")
        original_operation = getattr(target, name)

        def interrupt(*args):
            with self._interrupt_fence(reservation, moment, error):
                return original_operation(*args)

        admission_call = Mock(side_effect=admit)
        with (
            patch.object(target, name, side_effect=interrupt),
            patch.object(reservation, "_discard", side_effect=discard_if_unlocked),
            self.assertRaises(KeyboardInterrupt) as caught,
        ):
            self._with_owner_session(owner, admission_call)
        self.assertIs(caught.exception, error)
        self.assertIsNone(owner._active)
        self.assertTrue(self._mutex_available_on_other_thread(reservation))
        self.assertEqual(admission_call.call_count, int(operation == "collect"))

        replay = Mock(return_value=0)
        duplicate = foreground.ReservationOrdinaryAdmissionOwner(reservation)
        self.assertEqual(self._with_owner_session(duplicate, replay), (1, None))
        # Only a pre-publication claim interruption leaves the reservation available.
        self.assertEqual(replay.call_count, int(operation == "claim" and moment == "after-acquire"))

    @contextmanager
    def _interrupt_fence(self, reservation, moment, error):
        code = type(reservation)._run_fenced.__code__
        calls = {
            instruction.offset for instruction in dis.get_instructions(code)
            if instruction.opname == "CALL"
        }
        mutex = reservation._mutex
        held_here = getattr(mutex, "_is_owned", None)
        if held_here is None:
            held_here = mutex.locked
        original_state = reservation._state

        def interrupt(frame, event, _argument):
            if frame.f_code is code:
                frame.f_trace_opcodes = True
                if event == "opcode" and held_here():
                    if moment == "after-acquire" or (
                        reservation._state is not original_state and frame.f_lasti in calls
                    ):
                        raise error
            return interrupt

        previous = sys.gettrace()
        # Python 3.12 requires a frame to request opcode events before installing tracing.
        scope = sys._getframe()
        prior_opcodes = scope.f_trace_opcodes
        scope.f_trace_opcodes = True
        sys.settrace(interrupt)
        try:
            yield
        finally:
            sys.settrace(previous)
            scope.f_trace_opcodes = prior_opcodes

    @staticmethod
    def _mutex_available_on_other_thread(reservation):
        acquired = threading.Event()

        def probe():
            if reservation._mutex.acquire(blocking=False):
                reservation._mutex.release()
                acquired.set()

        thread = threading.Thread(target=probe, daemon=True)
        thread.start()
        thread.join(timeout=2)
        return acquired.is_set()

    # Compiler-generated instructions with no source line that never check for
    # signals: closure prologue (MAKE_CELL, COPY_FREE_VARS), handler entry and
    # exit (PUSH_EXC_INFO, COPY, POP_EXCEPT, RERAISE) and intrinsic helpers.
    # A raise injected before handler bookkeeping finishes leaves a stale
    # handled exception on the thread, which no real signal can do.
    _LINELESS_BOOKKEEPING = frozenset({
        "MAKE_CELL", "COPY_FREE_VARS", "PUSH_EXC_INFO", "COPY", "POP_EXCEPT", "RERAISE",
        "CALL_INTRINSIC_1",
    })

    @classmethod
    def _interrupt_delivery_point(cls, frame, event):
        # Inject at frame entry and at every real instruction. Skip only what no
        # signal can reach: line and branch markers (NOP, NOT_TAKEN), whose
        # exception-table coverage varies by CPython patch release, and the
        # named lineless bookkeeping above. Any other instruction without a
        # source line (for example a generator's RESUME after a yield) is still
        # a delivery point, so a future CPython that leaves a real check point
        # without a line is swept rather than silently skipped.
        if event == "call":
            return True
        if event != "opcode":
            return False
        opname = dis.opname[frame.f_code.co_code[frame.f_lasti]]
        if frame.f_lineno is None:
            return opname not in cls._LINELESS_BOOKKEEPING
        return opname not in ("NOP", "NOT_TAKEN")

    def test_concrete_owner_single_interrupt_in_any_frame_under_the_mutex_strands_nothing(self):
        _require_untraced(self)
        # Sweep every frame, including helper and context-manager frames, while
        # this thread holds the reservation mutex. One interruption must leave
        # the mutex free and the fence closed while the error is still alive.
        result = self.fixture.build_stock_config()
        for operation in ("claim", "bind", "require_current", "accept_discovery", "collect", "revoke"):
            total = self._interrupt_under_mutex(operation, result, None)
            self.assertGreater(total, 0)
            for index in range(1, total + 1):
                with self.subTest(operation=operation, index=index):
                    self._interrupt_under_mutex(operation, result, index)

    def _interrupt_under_mutex(self, operation, result, index):
        binding = self._binding()
        reservation, owner = self._concrete_owner(binding)
        error = KeyboardInterrupt()
        owned = reservation._mutex._is_owned
        seen = [0]

        def trace(frame, event, _argument):
            frame.f_trace_opcodes = True
            if not self._interrupt_delivery_point(frame, event):
                return trace
            if owned():
                seen[0] += 1
                if seen[0] == index:
                    raise error
            return trace

        def traced(function, *args):
            previous = sys.gettrace()
            scope = sys._getframe()
            prior_opcodes = scope.f_trace_opcodes
            scope.f_trace_opcodes = True
            sys.settrace(trace)
            try:
                return function(*args)
            finally:
                sys.settrace(previous)
                scope.f_trace_opcodes = prior_opcodes

        def admit(_channel, _terminal, *, ordinary_owner):
            deadline = time.monotonic() + 30
            ordinary_owner.bind(binding.intent, deadline)
            ordinary_owner.require_current(binding, deadline)
            ordinary_owner.accept_discovery(binding, result, deadline, lambda: None)
            return 0

        try:
            if operation == "revoke":
                traced(reservation.revoke)
                outcome = None
            else:
                target, name = {
                    "claim": (reservation, "_claim"), "collect": (owner, "_collect"),
                }.get(operation, (owner, operation))
                original = getattr(target, name)
                with patch.object(target, name, side_effect=partial(traced, original)):
                    outcome = self._with_owner_session(owner, admit)
        except KeyboardInterrupt as caught:
            self.assertIs(caught, error)
            # Checked while the traceback still references every interrupted frame.
            self.assertTrue(self._mutex_available_on_other_thread(reservation))
            self.assertFalse(reservation._mutex._is_owned())
            self.assertIsNot(type(reservation._state), foreground._Invocation)
            if operation != "revoke" and operation != "claim":
                # Anything after a published claim is terminal, with no retained result.
                self.assertIs(reservation._state, foreground._FINISHED)
        else:
            self.assertIsNone(index)
            if operation != "revoke":
                self.assertEqual(outcome, (0, result))
        return seen[0]

    def test_concrete_owner_single_interrupt_anywhere_in_the_owner_module_stays_revocable(self):
        _require_untraced(self)
        # Sweep every frame entry and real instruction in the owner module during
        # run(), whether or not the mutex is held, on a clean admission and on one
        # that fails after acceptance. While the interruption is still alive the
        # mutex must be free, and the host's own revoke() on this same thread must
        # then retire whatever claim is left.
        result = self.fixture.build_stock_config()
        for failing in (False, True):
            total = self._interrupt_owner_module(result, failing, None)
            self.assertGreater(total, 0)
            for index in range(1, total + 1):
                with self.subTest(failing=failing, index=index):
                    self._interrupt_owner_module(result, failing, index)

    def _interrupt_owner_module(self, result, failing, index):
        binding = self._binding()
        reservation, owner = self._concrete_owner(binding)
        error = KeyboardInterrupt()
        failure = RuntimeError("uncertain cleanup")
        module = foreground.__file__
        seen = [0]

        def trace(frame, event, _argument):
            if frame.f_code.co_filename != module:
                return None
            frame.f_trace_opcodes = True
            if self._interrupt_delivery_point(frame, event):
                seen[0] += 1
                if seen[0] == index:
                    raise error
            return trace

        def admit(_channel, _terminal, *, ordinary_owner):
            deadline = time.monotonic() + 30
            ordinary_owner.bind(binding.intent, deadline)
            ordinary_owner.require_current(binding, deadline)
            ordinary_owner.accept_discovery(binding, result, deadline, lambda: None)
            if failing:
                raise failure
            return 0

        outcome = raised = None
        with make_channel() as (channel, _send, _receive):
            with patch.object(foreground, "run_admission_session", side_effect=admit):
                previous = sys.gettrace()
                scope = sys._getframe()
                prior_opcodes = scope.f_trace_opcodes
                scope.f_trace_opcodes = True
                sys.settrace(trace)
                try:
                    outcome = owner.run(channel, self.terminal)
                except (KeyboardInterrupt, RuntimeError) as caught:
                    raised = caught
                finally:
                    sys.settrace(previous)
                    scope.f_trace_opcodes = prior_opcodes
        fired = index is not None and seen[0] >= index
        if not fired:
            self.assertIsNone(index)
            if failing:
                self.assertIs(raised, failure)
            else:
                self.assertEqual(outcome, (0, result))
        else:
            # A fired interruption never yields a result. It surfaces itself, or
            # the earlier admission failure when it lands in the discard after it.
            self.assertIsNone(outcome)
            self.assertIn(raised, (error, failure) if failing else (error,))
        # Checked while the traceback still references every interrupted frame.
        self.assertIsNone(sys.exception())
        self.assertFalse(reservation._mutex._is_owned())
        self.assertTrue(self._mutex_available_on_other_thread(reservation))
        reservation.revoke()
        self.assertIs(reservation._state, foreground._FINISHED)
        replay = Mock(return_value=0)
        self.assertEqual(self._with_owner_session(foreground.ReservationOrdinaryAdmissionOwner(reservation), replay), (1, None))
        replay.assert_not_called()
        del raised
        return seen[0]

    def test_concrete_owner_redacts_malformed_placement_and_saved_row(self):
        binding = self._binding()
        marker = "private malformed\nvalue"
        cases = (
            replace(binding, placement=replace(binding.placement, topology=marker)),
            replace(binding, saved_row=replace(binding.saved_row, label=marker)),
        )
        for candidate in cases:
            with self.subTest(placement=candidate.placement):
                with self.assertRaises(LaunchRefusedError) as caught:
                    self._concrete_owner(candidate)
                self.assertEqual(caught.exception.code, "ordinary_admission_owner_unavailable")
                self.assertNotIn(marker, str(caught.exception))

    def test_concrete_fence_busy_and_nested_refusals_keep_the_mutex_owned(self):
        reservation, _owner = self._concrete_owner()
        held = threading.Event()
        release = threading.Event()

        def hold():
            def wait():
                held.set()
                release.wait(3)

            reservation._run_fenced(wait, blocking=True)

        holder = threading.Thread(target=hold, daemon=True)
        holder.start()
        try:
            self.assertTrue(held.wait(2))
            entered = Mock()
            with self.assertRaises(LaunchRefusedError):
                reservation._run_fenced(entered, blocking=False)
            entered.assert_not_called()
            self.assertFalse(self._mutex_available_on_other_thread(reservation))
        finally:
            release.set()
            holder.join(timeout=3)
        self.assertFalse(holder.is_alive())

        # The thread refused above must be able to enter as soon as the holder leaves.
        def nested():
            with self.assertRaises(LaunchRefusedError):
                reservation.revoke()
            self.assertFalse(self._mutex_available_on_other_thread(reservation))

        reservation._run_fenced(nested, blocking=False)
        self.assertTrue(self._mutex_available_on_other_thread(reservation))

    def test_a_binding_whose_intent_is_not_a_tuple_of_pairs_is_refused(self):
        binding = self._binding()

        class Pairs(tuple):
            pass

        for intent in (list(binding.intent), Pairs(binding.intent), (("cli_ui_mode",),), ((1, "tui"),)):
            with self.subTest(intent=intent):
                with self.assertRaises(LaunchRefusedError) as caught:
                    self._concrete_owner(replace(binding, intent=intent))
                self.assertEqual(caught.exception.code, "ordinary_admission_owner_unavailable")
        with self.assertRaises(LaunchRefusedError):
            foreground.HeldOrdinaryReservation(object(), expires_at=time.monotonic() + 60)

    def test_a_revoked_reservation_refuses_to_run_without_admitting(self):
        reservation, owner = self._concrete_owner()
        reservation.revoke()
        with make_channel() as (channel, _send, _receive):
            with patch.object(foreground, "run_admission_session") as admit:
                self.assertEqual(owner.run(channel, self.terminal), (1, None))
        admit.assert_not_called()
        self.assertIsNone(owner._active)
        self.assertTrue(self._mutex_available_on_other_thread(reservation))

    def test_an_interruption_during_admission_discards_the_claim_and_propagates(self):
        # Direct injection for the coverage run, where the trace-driven sweeps above are skipped.
        for error in (KeyboardInterrupt(), RuntimeError("admission failed")):
            with self.subTest(error=type(error).__name__):
                reservation, owner = self._concrete_owner()
                with make_channel() as (channel, _send, _receive):
                    with patch.object(foreground, "run_admission_session", side_effect=error):
                        with self.assertRaises(type(error)):
                            owner.run(channel, self.terminal)
                self.assertIsNone(owner._active)
                self.assertIs(reservation._state, foreground._FINISHED)
                self.assertTrue(self._mutex_available_on_other_thread(reservation))
                with make_channel() as (channel, _send, _receive):
                    self.assertEqual(owner.run(channel, self.terminal), (1, None))


    def test_the_pinned_discovery_authority_opens_one_read_for_its_own_placement_and_deadline(self):
        binding = self._binding()
        deadline = time.monotonic() + 30
        authority = admission._PinnedDiscoveryAuthority(binding, deadline)
        with self.assertRaises(LaunchRefusedError):
            authority.open_read(binding.placement, deadline + 1)
        with self.assertRaises(LaunchRefusedError):
            authority.open_read(binding.placement, int(deadline))
        with patch.object(authority, "_open_session", return_value="session") as opened:
            self.assertEqual(authority.open_read(binding.placement, deadline), "session")
            with self.assertRaises(LaunchRefusedError):
                authority.open_read(binding.placement, deadline)
        opened.assert_called_once_with(binding.placement, deadline)

    def test_a_foreign_channel_or_a_channel_without_its_cancel_event_is_refused(self):
        reservation, owner = self._concrete_owner()
        with patch.object(foreground, "run_admission_session") as admit:
            self.assertEqual(owner.run(object(), self.terminal), (1, None))
            with make_channel() as (channel, _send, _receive):
                with patch.object(channel, "cancelled", None):
                    self.assertEqual(owner.run(channel, self.terminal), (1, None))
        admit.assert_not_called()
        self.assertIs(reservation._state, foreground._AVAILABLE)

    def test_an_interrupted_release_still_frees_the_fence(self):
        # Direct injection of an interruption while release() is still running, for the coverage
        # run where the trace-driven sweeps are skipped.
        reservation, _owner = self._concrete_owner()
        real = reservation._mutex

        class InterruptedRelease:
            interrupted = False

            def acquire(self, blocking=True):
                return real.acquire(blocking)

            def _is_owned(self):
                return real._is_owned()

            def release(self):
                if not InterruptedRelease.interrupted:
                    InterruptedRelease.interrupted = True
                    raise KeyboardInterrupt
                real.release()

        reservation._mutex = InterruptedRelease()
        with self.assertRaises(KeyboardInterrupt):
            reservation._run_fenced(lambda: None, blocking=True)
        reservation._mutex = real
        self.assertTrue(self._mutex_available_on_other_thread(reservation))

    def test_a_failed_admission_after_revocation_leaves_the_revocation_in_place(self):
        reservation, owner = self._concrete_owner()

        def revoked_then_failed(_channel, _terminal, *, ordinary_owner):
            reservation.revoke()
            raise RuntimeError("admission failed")

        with make_channel() as (channel, _send, _receive):
            with patch.object(foreground, "run_admission_session", side_effect=revoked_then_failed):
                with self.assertRaises(RuntimeError):
                    owner.run(channel, self.terminal)
        self.assertIs(reservation._state, foreground._FINISHED)
        self.assertTrue(self._mutex_available_on_other_thread(reservation))

def _require_untraced(test):
    # These tests raise an interruption from their own sys.settrace hook. A trace hook that raises is
    # removed, so a coverage tracer installed before it loses its frame stack and can fail the whole
    # run. They run in the untraced test job; the coverage run reaches the same recovery paths
    # through direct injection.
    if sys.gettrace() is not None:
        test.skipTest("needs the trace hook to itself")


def _interrupt_handler(_signum, _frame):
    pass


def _terminate_handler(_signum, _frame):
    pass


def _hangup_handler(_signum, _frame):
    pass


ADMISSION_SIGNALS = (signal.SIGINT, signal.SIGTERM, signal.SIGHUP)
DISTINCT_HANDLERS = dict(zip(ADMISSION_SIGNALS, (_interrupt_handler, _terminate_handler, _hangup_handler)))


class AdmissionSignalRestorationTests(unittest.TestCase):
    """The entry puts every caller handler back, whatever its cleanup does."""

    def setUp(self):
        originals = {signum: signal.getsignal(signum) for signum in ADMISSION_SIGNALS}
        self.addCleanup(lambda: [signal.signal(signum, handler) for signum, handler in originals.items()])
        for signum, handler in DISTINCT_HANDLERS.items():
            signal.signal(signum, handler)
        self.terminal = StreamTerminal(io.StringIO(), io.StringIO(), io.StringIO())

    def assert_caller_handlers(self):
        for signum, handler in DISTINCT_HANDLERS.items():
            self.assertIs(signal.getsignal(signum), handler, signal.Signals(signum).name)

    def _channel(self, finish_error=None):
        return SimpleNamespace(cancelled=threading.Event(), finish=Mock(side_effect=finish_error))

    def test_failed_cleanup_after_success_restores_handlers_and_propagates(self):
        for error in (RuntimeError("cleanup failed"), KeyboardInterrupt()):
            with self.subTest(type(error).__name__):
                channel = self._channel(error)
                with (
                    patch.object(admission, "_run_admission_session", return_value=0),
                    self.assertRaises(type(error)) as raised,
                ):
                    admission.run_admission_session(channel, self.terminal)
                self.assertIs(raised.exception, error)
                channel.finish.assert_called_once_with()
                self.assert_caller_handlers()

    def test_failed_cleanup_wins_over_failed_admission_and_restores_handlers(self):
        error = RuntimeError("cleanup failed")
        channel = self._channel(error)
        with (
            patch.object(admission, "_run_admission_session", side_effect=ValueError("placement")),
            self.assertRaises(RuntimeError) as raised,
        ):
            admission.run_admission_session(channel, self.terminal)
        self.assertIs(raised.exception, error)
        self.assert_caller_handlers()

    def test_failed_admission_with_clean_cleanup_keeps_error_mapping(self):
        channel = self._channel()
        with patch.object(admission, "_run_admission_session", side_effect=ValueError("placement")):
            self.assertEqual(admission.run_admission_session(channel, self.terminal), 1)
        self.assertIn("could not verify its approved placement", self.terminal.errors.getvalue())
        channel.finish.assert_called_once_with()
        self.assert_caller_handlers()

    def test_unstarted_owner_watcher_cleanup_restores_handlers(self):
        def admit(channel, *_args, **_kwargs):
            # The watcher thread cannot start, so the admission body fails and the real cleanup
            # then fails to join a thread that never ran.
            with patch.object(threading.Thread, "start", side_effect=RuntimeError("can't start new thread")):
                channel.watch_owner()

        with (
            make_channel() as (channel, _send, _receive),
            patch.object(admission, "_run_admission_session", side_effect=admit),
        ):
            try:
                with self.assertRaisesRegex(RuntimeError, "cannot join thread before it is started"):
                    admission.run_admission_session(channel, self.terminal)
                self.assert_caller_handlers()
            finally:
                channel._watcher = None  # Let the fixture's own cleanup finish.

    def test_unrestorable_caller_handler_refuses_before_admission(self):
        real_getsignal = signal.getsignal
        channel = self._channel()
        with (
            patch.object(admission.signal, "getsignal",
                         side_effect=lambda signum: None if signum == signal.SIGTERM else real_getsignal(signum)),
            patch.object(admission, "_run_admission_session") as admit,
            self.assertRaisesRegex(ValueError, "cannot restore an existing signal handler"),
        ):
            admission.run_admission_session(channel, self.terminal)
        admit.assert_not_called()
        channel.finish.assert_not_called()
        self.assert_caller_handlers()

    def test_one_failed_restore_still_restores_the_others(self):
        real_signal = signal.signal
        restoring = []

        def flaky_signal(signum, handler):
            if handler is DISTINCT_HANDLERS.get(signum):
                restoring.append(signum)
                if signum == signal.SIGINT:
                    raise TypeError("restore refused")
            return real_signal(signum, handler)

        channel = self._channel()
        with (
            patch.object(admission.signal, "signal", side_effect=flaky_signal),
            patch.object(admission, "_run_admission_session", return_value=0),
            self.assertRaisesRegex(TypeError, "restore refused"),
        ):
            admission.run_admission_session(channel, self.terminal)
        self.assertEqual(restoring, list(ADMISSION_SIGNALS))
        for signum in ADMISSION_SIGNALS[1:]:
            self.assertIs(signal.getsignal(signum), DISTINCT_HANDLERS[signum])

    def test_signal_during_restore_waits_until_every_handler_is_back(self):
        def raising_interrupt(_signum, _frame):
            raise KeyboardInterrupt

        signal.signal(signal.SIGINT, raising_interrupt)
        expected = {**DISTINCT_HANDLERS, signal.SIGINT: raising_interrupt}
        real_signal = signal.signal

        def restore_then_interrupt(signum, handler):
            previous = real_signal(signum, handler)
            if signum == signal.SIGINT and handler is raising_interrupt:
                # Ctrl-C right after SIGINT is back and before the other two are.
                signal.raise_signal(signal.SIGINT)
            return previous

        channel = self._channel()
        with (
            patch.object(admission.signal, "signal", side_effect=restore_then_interrupt),
            patch.object(admission, "_run_admission_session", return_value=0),
            self.assertRaises(KeyboardInterrupt),
        ):
            admission.run_admission_session(channel, self.terminal)
        for signum, handler in expected.items():
            self.assertIs(signal.getsignal(signum), handler, signal.Signals(signum).name)

    def test_failed_restore_after_failed_cleanup_keeps_the_cleanup_error(self):
        cleanup = RuntimeError("cleanup failed")
        real_signal = signal.signal

        def refuse_interrupt_restore(signum, handler):
            if signum == signal.SIGINT and handler is DISTINCT_HANDLERS[signum]:
                raise TypeError("restore refused")
            return real_signal(signum, handler)

        channel = self._channel(cleanup)
        with (
            patch.object(admission.signal, "signal", side_effect=refuse_interrupt_restore),
            patch.object(admission, "_run_admission_session", return_value=0),
            self.assertRaisesRegex(TypeError, "restore refused") as raised,
        ):
            admission.run_admission_session(channel, self.terminal)
        self.assertIs(raised.exception.__context__, cleanup)
        for signum in ADMISSION_SIGNALS[1:]:
            self.assertIs(signal.getsignal(signum), DISTINCT_HANDLERS[signum])

    def test_signal_taken_by_another_thread_during_restore_still_restores_every_handler(self):
        def raising_interrupt(_signum, _frame):
            raise KeyboardInterrupt

        signal.signal(signal.SIGINT, raising_interrupt)
        expected = {**DISTINCT_HANDLERS, signal.SIGINT: raising_interrupt}
        stop = threading.Event()
        other = threading.Thread(target=stop.wait, name="idle-signal-target", daemon=True)
        other.start()
        self.addCleanup(other.join, 3)
        self.addCleanup(stop.set)
        real_signal = signal.signal
        sent = []

        def restore_then_interrupt(signum, handler):
            previous = real_signal(signum, handler)
            if signum == signal.SIGINT and handler is raising_interrupt and not sent:
                # The other thread has SIGINT unblocked, so it takes the signal and Python runs
                # the restored handler in this thread at its next check. One Ctrl-C only: the
                # interrupted restore is repeated.
                sent.append(signum)
                signal.pthread_kill(other.ident, signal.SIGINT)
                time.sleep(0.05)
            return previous

        channel = self._channel()
        with (
            patch.object(admission.signal, "signal", side_effect=restore_then_interrupt),
            patch.object(admission, "_run_admission_session", return_value=0),
            self.assertRaises(KeyboardInterrupt),
        ):
            admission.run_admission_session(channel, self.terminal)
        for signum, handler in expected.items():
            self.assertIs(signal.getsignal(signum), handler, signal.Signals(signum).name)

    def test_interruption_right_after_installing_a_handler_rolls_it_back(self):
        real_signal = signal.signal

        def install_then_interrupt(signum, handler):
            previous = real_signal(signum, handler)
            if signum == signal.SIGTERM and handler is not DISTINCT_HANDLERS[signum]:
                raise KeyboardInterrupt  # Arrives after the handler is in place.
            return previous

        channel = self._channel()
        with (
            patch.object(admission.signal, "signal", side_effect=install_then_interrupt),
            patch.object(admission, "_run_admission_session") as admit,
            self.assertRaises(KeyboardInterrupt),
        ):
            admission.run_admission_session(channel, self.terminal)
        admit.assert_not_called()
        channel.finish.assert_not_called()
        self.assert_caller_handlers()


class AdmissionHelperTests(unittest.TestCase):
    """The admission channel, prompt reader and state checks, driven directly."""

    def setUp(self):
        root = self.enterContext(tempfile.TemporaryDirectory())
        self.root = Path(root)
        self.sandbox = self.root / "sandbox"
        (self.sandbox / "construct").mkdir(parents=True)
        self.state = self.root / "state"
        self.state.mkdir(mode=0o700)
        self.intent = {
            "instance": "default", "cwd": "construct", "provider_filter": "openai/personal",
            "cli_ui_mode": "mini", "workspace_mode": "automatic", "caller_cwd": "/home/example",
            "lifecycle_dir": str(self.state), "sandbox": str(self.sandbox),
            "worktree_repo": "", "worktree_branch": "",
        }

    def pipe(self):
        read, write = os.pipe()
        self.addCleanup(lambda: [os.close(fd) for fd in (read, write) if _is_open(fd)])
        return read, write

    def test_the_owner_channel_stops_when_its_owner_or_stream_ends(self):
        request, send = self.pipe()
        _receive, reply = self.pipe()
        orphaned = admission.AdmissionChannel(request, reply, os.getppid() + 1)
        with self.assertRaises(LaunchRefusedError) as caught:
            orphaned.read_frame(time.monotonic() + 1)
        self.assertEqual(caught.exception.code, "launch_interrupted")
        self.assertTrue(orphaned.cancelled.is_set())
        channel = admission.AdmissionChannel(request, reply, os.getppid())
        os.write(send, b'{"partial": ')
        with self.assertRaises(LaunchRefusedError):
            channel.read_frame(time.monotonic() + 0.3)
        self.assertFalse(channel.cancelled.is_set())
        os.close(send)
        with self.assertRaises(LaunchRefusedError):
            channel.read_frame(time.monotonic() + 1)
        self.assertTrue(channel.cancelled.is_set())

    def test_an_acknowledgment_needs_room_for_the_whole_message(self):
        request, _send = self.pipe()
        _receive, reply = self.pipe()
        channel = admission.AdmissionChannel(request, reply, os.getppid())
        with patch.object(admission.os, "write", return_value=1):
            with self.assertRaisesRegex(ValueError, "incomplete"):
                channel.acknowledge(b"ADMITTED\n")
        os.set_blocking(reply, False)
        with suppress(BlockingIOError):
            while True:
                os.write(reply, b"x" * 65536)
        with self.assertRaisesRegex(ValueError, "unavailable"):
            channel.acknowledge(b"ADMITTED\n")

    def test_the_admission_prompt_reader_is_bounded_and_interruptible(self):
        request, _send = self.pipe()
        _receive, reply = self.pipe()
        channel = admission.AdmissionChannel(request, reply, os.getppid())
        base = StreamTerminal(io.StringIO(), io.StringIO(), io.StringIO())
        keys, typed = self.pipe()

        def reader(seconds):
            return admission.AdmissionTerminal(base, channel, time.monotonic() + seconds)

        os.write(typed, b"y\n")
        self.assertEqual(reader(1)._read_bounded_line(keys, 4), b"y\n")
        os.write(typed, b"yesyes")
        with patch.object(admission.termios, "tcflush") as flush:
            self.assertIsNone(reader(1)._read_bounded_line(keys, 4))
        flush.assert_called_once_with(keys, admission.termios.TCIFLUSH)
        os.read(keys, 16)
        with self.assertRaises(LaunchRefusedError) as caught:
            reader(0.2)._read_bounded_line(keys, 4)
        self.assertEqual(caught.exception.code, "launch_admission_timeout")
        os.close(typed)
        self.assertIsNone(reader(1)._read_bounded_line(keys, 4))

    def test_an_intent_outside_the_approved_workspace_grammar_is_refused(self):
        cases = (
            ({"workspace_mode": "other"}, "workspace selector"),
            ({"cwd": "elsewhere"}, "automatic workspace"),
            ({"caller_cwd": "relative"}, "launch path"),
            ({"lifecycle_dir": "/state/../escape"}, "launch path"),
            ({"worktree_repo": "repo", "worktree_branch": "bad branch"}, "worktree request"),
            ({"worktree_repo": "../repo", "worktree_branch": "main"}, "worktree request"),
        )
        for change, message in cases:
            with self.subTest(change=change), self.assertRaisesRegex(ValueError, message):
                admission._validate_intent({**self.intent, **change})
        admission._validate_intent({**self.intent, "workspace_mode": "explicit", "cwd": "elsewhere"})

    def test_an_automatic_workspace_uses_its_saved_record_unless_a_repository_is_named(self):
        self.assertEqual(admission._expected_workspace(self.intent, self.sandbox), ("construct", None))
        records = self.state / "worktrees"
        records.mkdir(mode=0o700)
        (records / "default").write_bytes(b"wt/repo/main\nrepo\nmain\n")
        (records / "default").chmod(0o600)
        self.assertEqual(admission._expected_workspace(self.intent, self.sandbox),
                         ("wt/repo/main", ("wt/repo/main", "repo", "main")))
        named = {**self.intent, "worktree_repo": "other", "worktree_branch": "topic"}
        self.assertEqual(admission._expected_workspace(named, self.sandbox),
                         ("wt/repo/main", ("wt/repo/main", "other", "topic")))

    def test_lifecycle_state_must_be_private_and_apart_from_the_sandbox(self):
        with self.assertRaisesRegex(ValueError, "overlaps"):
            with admission._owned_state_dir(self.sandbox / "state", sandbox=self.sandbox):
                pass
        loose = self.root / "loose"
        loose.mkdir(mode=0o700)
        loose.chmod(0o775)
        (loose / "state").mkdir(mode=0o700)
        with self.assertRaisesRegex(ValueError, "Untrusted lifecycle state path"):
            with admission._owned_state_dir(loose / "state", sandbox=self.sandbox):
                pass
        with patch.object(admission.os.path, "samestat", return_value=False):
            with self.assertRaisesRegex(ValueError, "Untrusted lifecycle state directory"):
                with admission._owned_state_dir(self.state, sandbox=self.sandbox):
                    pass

    def test_a_worktree_record_must_be_private_bounded_and_well_formed(self):
        records = self.state / "worktrees"
        records.mkdir(mode=0o755)
        record = records / "default"
        record.write_bytes(b"construct\nrepo\nmain\n")
        record.chmod(0o600)
        with self.assertRaisesRegex(ValueError, "Untrusted worktree record directory"):
            admission._read_worktree(self.intent, self.sandbox)
        records.chmod(0o700)
        self.assertEqual(admission._read_worktree(self.intent, self.sandbox), ("construct", "repo", "main"))
        for data, message in ((b"x" * 4097, "record changed"), (b"construct\nrepo\nbad branch\n", "Malformed"),
                              (b"construct\nrepo\nmain\nextra", "Malformed")):
            with self.subTest(data=data[:24]):
                record.write_bytes(data)
                with self.assertRaisesRegex(ValueError, message):
                    admission._read_worktree(self.intent, self.sandbox)
        record.chmod(0o644)
        with self.assertRaisesRegex(ValueError, "Untrusted managed launch state file"):
            admission._read_worktree(self.intent, self.sandbox)

    def test_a_workspace_that_differs_from_its_approval_is_refused(self):
        spec = valid_spec(self.sandbox)
        expected = admission._expected_workspace(self.intent, self.sandbox)
        admission._verify_workspace(spec, self.intent, self.sandbox, expected)
        records = self.state / "worktrees"
        records.mkdir(mode=0o700)
        (records / "default").write_bytes(b"construct\nrepo\nmain\n")
        (records / "default").chmod(0o600)
        with self.assertRaisesRegex(ValueError, "differs from the approved selector"):
            admission._verify_workspace(spec, self.intent, self.sandbox, expected)
        named = {**self.intent, "workspace_mode": "explicit", "worktree_repo": "repo", "worktree_branch": "main"}
        with self.assertRaisesRegex(ValueError, "worktree record changed"):
            admission._verify_workspace(spec, named, self.sandbox, ("construct", ("construct", "repo", "other")))
        # An explicit selection reads no record, so only the workspace directory itself is compared.
        explicit = {**self.intent, "workspace_mode": "explicit"}
        selected = admission._expected_workspace(explicit, self.sandbox)
        with patch.object(admission.os.path, "samestat", return_value=False):
            with self.assertRaisesRegex(ValueError, "workspace changed"):
                admission._verify_workspace(spec, explicit, self.sandbox, selected)

    def test_the_parent_guard_check_fails_closed(self):
        info = os.fstat(0) if _is_open(0) else os.stat("/")
        with patch.object(admission.os, "geteuid", return_value=os.geteuid() + 1):
            self.assertFalse(admission._parent_holds_guard(os.getpid(), os.getppid(), info))
        self.assertFalse(admission._parent_holds_guard(os.getpid(), os.getppid() + 1, info))
        self.assertFalse(admission._parent_holds_guard(os.getpid(), os.getppid(), os.stat(self.state)))
        self.assertFalse(admission._parent_holds_guard(2 ** 31 + 7, 1, info))
        # An open but unlocked file matches by identity and still is not a held guard.
        unlocked = self.state / "lifecycle.lock"
        unlocked.touch(mode=0o600)
        fd = os.open(unlocked, os.O_RDONLY | os.O_CLOEXEC)
        self.addCleanup(os.close, fd)
        self.assertFalse(admission._parent_holds_guard(os.getpid(), os.getppid(), os.fstat(fd)))
        real = Path.iterdir

        def vanishing(path):
            for entry in real(path):
                yield entry
                break
            yield Path(path) / "999999"

        with patch.object(Path, "iterdir", vanishing):
            self.assertFalse(admission._parent_holds_guard(os.getpid(), os.getppid(), os.stat(self.state)))

    def test_the_lifecycle_guard_waits_for_the_lock_and_needs_the_parent_to_hold_it(self):
        lock = self.state / "lifecycle.lock"
        lock.touch(mode=0o600)
        holder = os.open(lock, os.O_RDWR | os.O_CLOEXEC)
        self.addCleanup(os.close, holder)
        fcntl.flock(holder, fcntl.LOCK_EX)
        checks = []
        with patch.object(admission.time, "sleep", lambda seconds: fcntl.flock(holder, fcntl.LOCK_UN)), \
                patch.object(admission, "_parent_holds_guard", return_value=False):
            with self.assertRaisesRegex(ValueError, "did not retain"):
                with admission._lifecycle_guard(self.intent, self.sandbox, os.getppid(), os.getpid(),
                                                lambda: checks.append(1)):
                    self.fail("the guard was entered")
        self.assertGreaterEqual(len(checks), 2)

    def test_a_placement_outside_its_exact_shape_is_refused(self):
        spec = valid_spec(self.sandbox)
        self.assertEqual(admission._validate_placement({"spec": spec, "pod_id": POD_ID, "lifecycle_pid": "1234"})[2],
                         1234)
        for placement in (None, {"spec": spec, "pod_id": POD_ID}, {"spec": spec, "pod_id": POD_ID,
                                                                  "lifecycle_pid": 2, "fresh_pod": 1},
                          {"spec": spec, "pod_id": "pod", "lifecycle_pid": 2},
                          {"spec": spec, "pod_id": POD_ID, "lifecycle_pid": 1},
                          {"spec": spec, "pod_id": POD_ID, "lifecycle_pid": "01"}):
            with self.subTest(placement=placement), self.assertRaises(ValueError):
                admission._validate_placement(placement)

    def test_the_prepared_workspace_report_waits_for_a_writable_terminal(self):
        tty, output = self.pipe()
        real_open = os.open
        attempts = []
        real_write = os.write

        opened = []

        def open_tty(path, flags):
            if path != "/dev/tty":
                return real_open(path, flags)
            opened.append(os.dup(output))
            return opened[-1]

        def write(fd, data):
            if opened and fd == opened[0] and not attempts:
                attempts.append(1)
                raise BlockingIOError
            return real_write(fd, data)

        real_select = select.select
        waits = []

        def select_writable(readers, writers, errors, timeout):
            if writers and not waits:
                waits.append(1)
                return [], [], []
            return real_select(readers, writers, errors, timeout)

        with patch.object(admission.os, "open", open_tty), patch.object(admission.os, "write", write), \
                patch.object(admission.select, "select", select_writable):
            admission._report_prepared_workspace("construct", lambda: None)
        self.assertEqual((waits, attempts), ([1], [1]))
        self.assertEqual(os.read(tty, 128), b"Prepared workspace: /sandbox/construct\n")

    def test_a_signal_during_admission_cancels_the_owner_channel(self):
        request, _send = self.pipe()
        _receive, reply = self.pipe()
        channel = admission.AdmissionChannel(request, reply, os.getppid())
        terminal = StreamTerminal(io.StringIO(), io.StringIO(), io.StringIO())

        def interrupted(*args, **kwargs):
            os.kill(os.getpid(), signal.SIGTERM)
            return 1

        with patch.object(admission, "_run_admission_session", side_effect=interrupted):
            self.assertEqual(admission.run_admission_session(channel, terminal), 1)
        self.assertTrue(channel.cancelled.is_set())


def _is_open(fd):
    try:
        os.fstat(fd)
    except OSError:
        return False
    return True
