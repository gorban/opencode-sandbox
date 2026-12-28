import contextlib
import hashlib
import io
import json
import os
from pathlib import Path
import socket
import sys
import tarfile
import tempfile
import threading
from concurrent.futures import ThreadPoolExecutor
from types import SimpleNamespace
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from fixtures.seccomp_profile import hardening_spec  # noqa: E402
from unittest.mock import Mock, patch

from google_picker_fixture import (
    MODEL, OTHER_MODEL, PROMPT, ROUTES, ConfirmedLaunch, PickerAdapter, fixture_admission,
)
from google_picker_guest import (
    ADAPTER, ADMISSION, CONFIRM_SEAM, DRIVER, PLAN_SEAM, SHARED_HOME, SUPPORT, _cleanup_owned_resources,
    _configuration, _launch_environment, _require_fixture_scope_empty, _verify_containment, project,
)
import google_picker_guest as guest
from oc_openai import session_attach, session_broker
from oc_openai.managed import relay
from oc_openai.managed import runtime
from oc_providers.catalog import (
    ResolvedLaunchPlan,
    build_multi_provider_opencode_config,
    plan_interactive_launch,
    project_picker_rows,
    validate_opencode_config,
)
from oc_providers.config import _parse_provider_config_bytes, hash_providers_config_bytes
from tests.fixtures.seccomp_profile import guard_real_accounts

setUpModule = guard_real_accounts


def _request(job, *, port, token, body=None):
    if body is None:
        method = "GET /v1/models"
        payload = b""
    else:
        method = "POST /v1/responses"
        payload = json.dumps(body).encode("ascii")
    raw = (
        f"{method} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {token}\r\n"
        f"Content-Type: application/json\r\nContent-Length: {len(payload)}\r\n\r\n"
    ).encode("ascii") + payload
    frame = relay.PROOF_PREFIX + job.relay_proof + session_broker.REQUEST_LENGTH.pack(len(raw)) + raw
    with socket.socket(socket.AF_UNIX) as client:
        client.settimeout(3)
        client.connect(str(job.provider_socket))
        client.sendall(frame)
        with client.makefile("rb") as stream:
            return stream.read(65536)


def _ordinary_turn():
    return {"model": MODEL, "input": [{"role": "user", "content": PROMPT}], "stream": True, "store": False}


class SourceProjectionTests(unittest.TestCase):
    def _archive(self, *, linked=False):
        checkout = Path(__file__).resolve().parents[1]
        output = io.BytesIO()
        with tarfile.open(fileobj=output, mode="w") as archive:
            for name in ("oc-sandbox", "oc-openai-session.py", ADMISSION, "oc_openai/session_broker.py", SUPPORT, DRIVER):
                raw = (checkout / name).read_bytes()
                entry = tarfile.TarInfo(name)
                entry.size = len(raw)
                if linked and name == SUPPORT:
                    entry.type = tarfile.SYMTYPE
                    entry.linkname = "/dev/null"
                    entry.size = 0
                archive.addfile(entry, io.BytesIO(raw))
        return output.getvalue()

    def test_projection_composes_the_copied_admission_and_adds_its_static_adapter(self):
        data = self._archive()
        files = project(data, hashlib.sha256(data).hexdigest())
        admission = files[ADMISSION]
        self.assertIn(b"broker._resolve_adapters_and_lock_dir(adapters, None, None)", admission)
        self.assertNotIn(PLAN_SEAM.encode(), admission)
        self.assertNotIn(CONFIRM_SEAM.encode(), admission)
        self.assertIn(b"return config, digest, adapters, lock_dir, selection, plan, confirm_fixture_plan", admission)
        self.assertIn(b"selection, plan, confirm_fixture_plan = _plan_admitted_launch(", admission)
        self.assertLess(
            admission.index(b"    verify_config_and_selection()\n    confirm_fixture_plan(plan)\n"
                            b"    _require_open_admission_window(deadline)"),
            admission.index(b'channel.acknowledge(b"ADMITTED'),
        )
        self.assertEqual(files[ADAPTER], files[SUPPORT])
        self.assertEqual(files["oc-sandbox"], (Path(__file__).resolve().parents[1] / "oc-sandbox").read_bytes())

    def test_projection_writes_validated_no_tool_config_before_worker_mount(self):
        data = self._archive()
        files = project(data, hashlib.sha256(data).hexdigest())
        broker = files["oc_openai/session_broker.py"]
        hardening = broker.find(b"config_payload = no_tool_opencode_config(config_payload)")
        self.assertGreaterEqual(hardening, 0, "the fixture must disable native tool declarations")
        writing = broker.index(b"config_path = _write_session_opencode_config(root, config_payload)")
        self.assertIn(b"slot_tokens=slot_tokens, proof_hardened=True)", broker[hardening:writing])

    def test_projection_refuses_bad_archive_pin_and_symlink(self):
        data = self._archive(linked=True)
        archive_digest = hashlib.sha256(data).hexdigest()
        with self.assertRaisesRegex(ValueError, "SHA-256"):
            project(data, "0" * 64)
        with self.assertRaisesRegex(ValueError, "archive member"):
            project(data, archive_digest)


class GuestLaunchTests(unittest.TestCase):
    def test_wait_accepts_normal_pane_exit_between_status_reads(self):
        terminal = guest.Terminal.__new__(guest.Terminal)
        states = iter(("0", "1"))
        screen = "OpenCode finished the fixture turn."

        def call(command, *_):
            return screen if command == "capture-pane" else next(states)

        terminal.call = call
        self.assertEqual(terminal.wait(lambda _: terminal.call("display-message", "-p", "#{pane_dead}") == "1",
                                       "normal launcher exit"), screen)

    def test_mini_picker_disambiguates_the_attach_prefix_before_typing(self):
        composer = "▪ oc mini v2.3.0 · /sandbox/construct\nAsk anything…\nctrl+p menu"
        palette = "▪ oc mini v2.3.0 · /sandbox/construct\n  Commands         esc\n  Search\n  Switch model"
        searched = "  Commands         esc\n  Switch model\n  Switch model\n  Switch model variant"
        terminal = Mock()
        forwarded = []

        def key(*keys):
            # The attach path withholds a lone Ctrl-P until it can check the next byte.
            if keys != ("C-p",):
                forwarded.extend(keys)

        def wait(predicate, label):
            if label == "Mini command palette":
                self.assertTrue(predicate(palette if forwarded == ["C-p", "C-a"] else composer), label)
            else:
                self.assertFalse(predicate("Commands       esc\nSwitch model\nSwitch model variant"))
                self.assertTrue(predicate(searched), label)

        terminal.key.side_effect = key
        terminal.wait.side_effect = wait
        guest._open_stock_picker(terminal, "mini")
        self.assertEqual(forwarded, ["C-p", "C-a", "Enter"])
        terminal.type.assert_called_once_with("Switch model")

    def test_mini_collects_all_rows_across_picker_viewports(self):
        rows = [f"{model} - {label}" for label in ("openai/personal", "google/personal", "work")
                for model in (MODEL, OTHER_MODEL)]
        first = "Select model 6       esc\nSearch\n" + "\n".join(rows[:-1])
        last = "Select model 6       esc\nSearch\n" + "\n".join(rows[1:])
        screens = iter([
            f"Initial active model: google--personal/{MODEL}\nStart interactive session",
            "ctrl+p menu", "Commands       esc\nSearch", "Commands       esc\nSwitch model\nSwitch model",
            first, first, last,
        ])
        test = self

        class PickerCaptured(Exception):
            pass

        class MiniTerminal:
            keys = []

            def wait(self, predicate, label, **_):
                screen = next(screens)
                test.assertTrue(predicate(screen), label)
                return screen

            def key(self, *keys):
                self.keys.extend(keys)

            def type(self, _text):
                pass

        terminal = MiniTerminal()
        with (
            tempfile.TemporaryDirectory() as tmp,
            patch.object(guest, "_verify_containment", side_effect=PickerCaptured),
            contextlib.redirect_stderr(io.StringIO()),
        ):
            case = Path(tmp)
            with self.assertRaises(PickerCaptured):
                guest._drive(terminal, mode="mini", selected="google/personal",
                             fixture=sys.modules["google_picker_fixture"], case=case, podman=None,
                             host_output=None, sentinel=None, sandbox=None, config_digest="fixture")
            self.assertEqual((case / "picker.txt").read_text(), first + "\n\n" + last)
        self.assertEqual(terminal.keys[-2:], ["Home", "End"])

    def test_stock_fuzzy_search_keeps_the_provider_variant_and_verifies_exact_current_row(self):
        selected = "shared-text-model - google/personal"
        variant = "shared-text-model-v2 - google/personal"
        other_rows = [f"{model} - {label}" for label in ("work", "openai/personal") for model in (MODEL, OTHER_MODEL)]
        browse = "Select model             esc\nSearch\n" + "\n".join([f"● {selected}", variant, *other_rows])
        filtered = (f"Select model             esc\n{selected}\n● {selected}\n{variant}\n"
                    "View all integrations ctrl+a  Favorite ctrl+f\n"
                    "Build · shared-text…le/personal Google Subscription (google/personal)\n")
        composer = "Build · shared-text…le/personal Google Subscription (google/personal)\n/sandbox/construct"

        class PromptReady(Exception):
            pass

        class RecordedTerminal:
            def __init__(self, test):
                self.test = test
                self.screens = iter([
                    f"Initial active model: google--personal/{MODEL}\nStart interactive session",
                    "ctrl+p", browse, filtered, composer, browse, composer,
                ])

            def wait(self, predicate, label, *, timeout=30, poll_interval=.08):
                screen = next(self.screens)
                if label.startswith("OpenCode startup"):
                    cold_build = "Building oc-chromium\nSTEP 1/12: FROM registry.fedoraproject.org/fedora"
                    self.test.assertFalse(predicate(cold_build))
                    self.test.assertEqual(timeout, 600, "cold startup must allow the image builds to finish")
                    self.test.assertEqual(poll_interval, .5)
                elif label != "the exact foreground confirmation":
                    self.test.assertEqual((timeout, poll_interval), (30, .08))
                self.test.assertTrue(predicate(screen), label)
                return screen

            def key(self, *_):
                pass

            def type(self, value):
                if value == PROMPT:
                    raise PromptReady()
                self.test.assertEqual(value, selected)

        with (
            tempfile.TemporaryDirectory() as tmp,
            patch.object(guest, "_verify_containment"),
            patch.object(guest, "_capture_chromium", return_value=SimpleNamespace(pod_id="fixture")),
            patch.object(guest, "_capture_managed_ids", return_value=set()),
            contextlib.redirect_stderr(io.StringIO()) as progress,
        ):
            case = Path(tmp)
            terminal = RecordedTerminal(self)
            with self.assertRaises(PromptReady):
                guest._drive(terminal, mode="full", selected="google/personal",
                             fixture=sys.modules["google_picker_fixture"], case=case, podman=None,
                             host_output=None, sentinel=None, sandbox=None, config_digest="fixture")
            self.assertEqual((case / "picker-search.txt").read_text(), filtered)
            self.assertEqual((case / "picker-current.txt").read_text(), browse)
            self.assertIn("600s for OpenCode startup", progress.getvalue())

    def test_mini_search_requires_exact_first_row_with_repeated_personal_labels(self):
        rows = [f"{model} - {label}" for label in ("openai/personal", "google/personal", "work")
                for model in (MODEL, OTHER_MODEL)]
        selected, alternate, google_personal = rows[:3]
        picker = "Select model 6\nSearch\n" + "\n".join(rows)
        filtered = f"Select model 4/6\n{selected}\n{selected}\n{alternate}\n{google_personal}\n"
        screens = {
            "the exact foreground confirmation": f"Initial active model: openai--personal/{MODEL}\nStart interactive",
            "OpenCode startup after confirmation and any cold image builds": "ctrl+p menu",
            "Mini command palette": "Commands       esc\nSearch",
            "Mini Switch model command": "Commands       esc\nSwitch model\nSwitch model",
            "Mini model picker": picker,
            "the stock search field and first picker viewport": picker,
            "exact picker search": filtered,
        }

        class SearchCaptured(Exception):
            pass

        def wait(predicate, label, **_):
            if label == "model picker to close after selection":
                raise SearchCaptured
            screen = screens[label]
            self.assertTrue(predicate(screen), label)
            if label == "exact picker search":
                self.assertFalse(predicate(f"Select model 4/6\n{selected}\n{google_personal}\n{selected}"))
            return screen

        terminal = Mock()
        terminal.wait.side_effect = wait
        with (
            tempfile.TemporaryDirectory() as tmp,
            patch.object(guest, "_verify_containment"),
            patch.object(guest, "_capture_chromium", return_value=SimpleNamespace(pod_id="fixture")),
            patch.object(guest, "_capture_managed_ids", return_value=set()),
            contextlib.redirect_stderr(io.StringIO()),
        ):
            case = Path(tmp)
            with self.assertRaises(SearchCaptured):
                guest._drive(terminal, mode="mini", selected="openai/personal",
                             fixture=sys.modules["google_picker_fixture"], case=case, podman=None,
                             host_output=None, sentinel=None, sandbox=None, config_digest="fixture")
            self.assertEqual((case / "picker-search.txt").read_text(), filtered)

    def test_picker_refuses_missing_query_wrong_first_row_or_cross_provider_match(self):
        chosen, variant, different = (f"{MODEL} - work", f"{OTHER_MODEL} - work", f"{MODEL} - google/personal")
        allowed, rows = {chosen, variant}, (chosen, variant, different)
        valid = f"Select model  esc\n{chosen}\n● {chosen}\n{variant}"
        self.assertTrue(guest._picker_search_matches(valid, chosen, allowed, rows))
        for invalid in (
            f"Select model  esc\nSearch\n● {chosen}\n{variant}",
            f"Select model  esc\n{chosen}\n● {variant}\n{chosen}",
            f"{valid}\n{different}",
        ):
            self.assertFalse(guest._picker_search_matches(invalid, chosen, allowed, rows))
        self.assertFalse(guest._picker_current_matches(f"Select model\n● {variant}\n{chosen}", "full", chosen))
        self.assertTrue(guest._picker_current_matches(f"Select model\n{chosen}    current", "mini", chosen))

    def test_stock_delivery_requires_successful_idle_and_exact_completed_reply(self):
        receipt = {"received": {"route": "google/personal", "model": MODEL, "prompt": PROMPT},
                   "reply": "The fictional moon glows silver. Fixture 0123456789abcdef."}
        session_id = "ses_123"
        assistant = {"type": "assistant", "model": {"id": MODEL, "providerID": "google--personal"},
                     "finish": "stop", "time": {"completed": 1},
                     "content": [{"type": "text", "text": receipt["reply"]}]}
        idle = {"type": "idle", "outcome": "succeeded"}
        root = {"info": {"id": session_id, "outcome": "succeeded"}}
        user = {"type": "user", "text": PROMPT, "files": [], "agents": []}
        selected = {"type": "model-switched", "model": assistant["model"]}
        foreign = {"type": "model-switched", "model": {"id": MODEL, "providerID": "openai--personal"}}
        for messages, expected in (
            ([user, assistant, idle], session_id),
            ([selected, user, assistant, idle], session_id),
            ([foreign, user, assistant, idle], None),
            ([user, assistant], None),
            ([user, assistant, {**idle, "outcome": "failed"}], None),
            ([user, {**assistant, "finish": "error"}, idle], None),
        ):
            with self.subTest(messages=messages):
                podman = Mock(side_effect=[
                    SimpleNamespace(stdout=json.dumps([{"id": session_id}])),
                    SimpleNamespace(stdout=json.dumps({**root, "messages": messages})),
                ])
                self.assertEqual(guest._stock_completed_reply(podman, "a" * 64, receipt), expected)

    @contextlib.contextmanager
    def _stubbed_public_entry(self, home, verify, check_devbox):
        start_dir = Path.cwd()
        try:
            with (
                patch.object(guest.pwd, "getpwuid", return_value=SimpleNamespace(pw_name=guest.ACCOUNT, pw_dir=str(home))),
                patch.object(guest.os, "geteuid", return_value=1234),
                patch.object(guest, "verify", side_effect=verify),
                patch.object(guest, "_write_mirror") as mirror,
                patch.object(guest, "Terminal"),
                patch.object(guest, "_drive", return_value=None),
                patch.object(guest, "_inventory", return_value={}),
                patch.object(runtime, "check_devbox", side_effect=check_devbox),
                patch.object(runtime, "check_host"),
                patch.dict(sys.modules, {"oc_providers.google_picker_fixture": sys.modules["google_picker_fixture"]}),
                patch.object(sys, "path", list(sys.path)),
                contextlib.redirect_stdout(io.StringIO()),
            ):
                yield mirror
        finally:
            os.chdir(start_dir)

    @staticmethod
    def _call_public_entry(mode, selected):
        with patch.object(sys, "argv", [guest.DRIVER, "run", mode, selected, "a" * 64]):
            guest.main()

    def test_public_entry_normalizes_container_only_cwd_before_host_calls(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            entry = home / "container-only"
            entry.mkdir()
            seen = []

            def require_shared_cwd():
                if Path.cwd() != Path("/"):
                    raise ValueError("host stat check failed (127)")
                seen.append(Path.cwd())

            def verify(_digest):
                require_shared_cwd()
                return "a" * 64, {}

            with (
                self._stubbed_public_entry(home, verify, require_shared_cwd),
                patch.object(guest, "_prepare_job_data", return_value=home / "opencode-sandbox/construct"),
            ):
                os.chdir(entry)
                self._call_public_entry("full", "google/personal")
                self.assertEqual(seen, [Path("/"), Path("/")])

    def test_public_entry_refuses_second_case_before_mirror_or_workspace_writes(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            state = home / ".oc-gemini-picker"
            with (
                self._stubbed_public_entry(home, lambda _: ("a" * 64, {}), lambda: None) as mirror,
                patch.object(guest, "_prepare_job_data", return_value=home / "opencode-sandbox/construct") as job_data,
            ):
                self._call_public_entry("full", "google/work")
                with self.assertRaisesRegex(ValueError, "fresh disposable guest snapshot"):
                    self._call_public_entry("mini", "google/personal")
                mirror.assert_called_once()
                job_data.assert_called_once_with(home)
                self.assertEqual([path.name for path in state.iterdir()], ["full-google--work"])

    def test_guest_does_not_require_wayland_or_inherit_ambient_chromium_mode(self):
        env = _launch_environment(Path("/home/oc-gemini-picker"), {
            "OC_CHROMIUM_MODE": "wayland", "WAYLAND_DISPLAY": "other", "CONTAINER_ID": "devbox",
        })
        self.assertEqual(env["OC_CHROMIUM_MODE"], "headless")
        self.assertNotIn("WAYLAND_DISPLAY", env)
        self.assertEqual(env["CONTAINER_ID"], "devbox")

    def test_cleanup_stops_and_removes_stock_chromium_only_by_its_observed_id(self):
        pod_id, infra, chrome = "b" * 64, "c" * 64, "d" * 64
        labels = {"oc.cfg": "1" * 16}
        pod_labels = {"oc.sandbox": "1", "oc.instance": "default"}
        pod = {"Id": pod_id, "InfraContainerID": infra, "Labels": pod_labels}
        infra_entry = {"Id": infra, "Name": "infra"}
        chrome_entry = {"Id": chrome, "Name": "oc-chromium"}
        chrome_inspect = {**chrome_entry, "Pod": pod_id, "Config": {"Labels": labels}, "State": {"Running": True}}
        shared = (('time', '/path'), {"oc.sandbox": "1", "oc.instance": "shared"})
        before = {guest.POD: (pod_id, pod_labels), guest.CHROMIUM: (chrome, labels), SHARED_HOME: shared}
        after = {guest.POD: (pod_id, pod_labels), SHARED_HOME: shared}

        def output(data):
            return SimpleNamespace(stdout=json.dumps(data).encode())

        for baseline in ({}, {SHARED_HOME: shared}):
            with self.subTest(shared_preexisted=bool(baseline)):
                _require_fixture_scope_empty(baseline)
                podman = Mock(side_effect=[output(pod), output(chrome_inspect),
                                          output({**pod, "Containers": [infra_entry, chrome_entry]}),
                                          None, None, output({**pod, "Containers": [infra_entry]})])
                receipt = guest._capture_chromium(podman)
                with patch.object(guest, "_inventory", side_effect=[before, after]):
                    retained = _cleanup_owned_resources(podman, baseline, receipt)
                self.assertEqual(retained["retained_pod"], {"pod_id": pod_id, "infra_id": infra})
                self.assertEqual(len(retained["retained_volumes"]), 0 if baseline else 1)
                self.assertEqual([call.args for call in podman.call_args_list if call.args[1] != "inspect"],
                                 [("container", "stop", "--", chrome), ("container", "rm", "--", chrome)])

    def test_cleanup_refuses_replaced_shared_identity(self):
        podman = Mock()
        labels = {"oc.sandbox": "1", "oc.instance": "shared"}
        with patch("google_picker_guest._inventory", side_effect=[{SHARED_HOME: ("first", labels)},
                                                                  {SHARED_HOME: ("replaced", labels)}]):
            with self.assertRaisesRegex(RuntimeError, "inventory differs"):
                _cleanup_owned_resources(podman, {})
        podman.assert_not_called()

    def test_cleanup_stops_before_deletion_when_an_unrelated_container_joined(self):
        pod_id, infra, extra = "b" * 64, "c" * 64, "d" * 64
        pod = ("pod", "oc")
        podman = Mock(return_value=SimpleNamespace(stdout=json.dumps({
            "Id": pod_id, "InfraContainerID": infra,
            "Containers": [{"Id": infra, "Name": "infra"}, {"Id": extra, "Name": "unrelated"}],
        }).encode()))
        with patch("google_picker_guest._inventory", return_value={
            pod: (pod_id, {"oc.sandbox": "1", "oc.instance": "default"}),
        }):
            with self.assertRaisesRegex(RuntimeError, "unexpected member"):
                _cleanup_owned_resources(podman, {})
        podman.assert_called_once_with("pod", "inspect", pod_id, "--format", "{{json .}}")

    def test_member_joining_after_inspection_is_never_stopped_or_deleted(self):
        pod, infra, chromium, foreign = "a" * 64, "b" * 64, "c" * 64, "d" * 64
        labels = {"oc.cfg": "e" * 16, "oc.sandbox": "1", "oc.instance": "default"}
        resources = {guest.POD: (pod, labels), guest.CHROMIUM: (chromium, labels)}
        receipt = guest.ChromiumReceipt(pod, chromium, labels["oc.cfg"])
        members = [{"Id": infra, "Name": "infra"}, {"Id": chromium, "Name": "oc-chromium"}]
        foreign_effects = []

        def podman(*args):
            if args[:2] == ("pod", "inspect"):
                view = json.dumps({"Id": pod, "InfraContainerID": infra, "Containers": members}).encode()
                if len(members) == 2 and members[-1]["Id"] == chromium:
                    members.append({"Id": foreign, "Name": "outside-fixture"})
                return SimpleNamespace(stdout=view)
            if args[0] == "pod":
                foreign_effects.append(args)
            self.assertEqual(args[2:], ("--", chromium))
            if args[:2] == ("container", "rm"):
                members.pop(1)
            return None

        with patch.object(guest, "_inventory", return_value=resources):
            with self.assertRaisesRegex(RuntimeError, "unexpected member"):
                _cleanup_owned_resources(podman, {}, receipt)
        self.assertEqual(foreign_effects, [])
        self.assertEqual(members[-1]["Id"], foreign)

    def test_fresh_job_data_refuses_a_reused_directory_or_symlink(self):
        for symlink_directory in (False, True):
            with self.subTest(symlink_directory=symlink_directory), tempfile.TemporaryDirectory() as tmp:
                home = Path(tmp)
                workspace = home / "opencode-sandbox/construct"
                private = home / "private"
                private.mkdir()
                protected = private / "gemini-picker-job-data"
                protected.write_bytes(b"unchanged")
                workspace.parent.mkdir()
                if symlink_directory:
                    workspace.symlink_to(private, target_is_directory=True)
                else:
                    workspace.mkdir()
                    (workspace / protected.name).symlink_to(protected)
                with self.assertRaises(FileExistsError):
                    guest._prepare_job_data(home)
                self.assertEqual(protected.read_bytes(), b"unchanged")

    def test_fresh_job_data_only_writes_the_expected_workspace_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            work = guest._prepare_job_data(home)
            self.assertEqual([path.name for path in work.iterdir()], ["gemini-picker-job-data"])
            self.assertEqual((work / "gemini-picker-job-data").read_bytes(), guest.JOB_DATA)

    def test_picker_cases_require_separate_fresh_guest_accounts(self):
        with tempfile.TemporaryDirectory() as first, tempfile.TemporaryDirectory() as second:
            first_home, second_home = Path(first), Path(second)
            current, case = guest._reserve_guest_case(first_home, "full", "google/work")
            job = guest._prepare_job_data(first_home) / "gemini-picker-job-data"
            current.rename(case)
            with self.assertRaisesRegex(ValueError, "fresh disposable guest snapshot"):
                guest._reserve_guest_case(first_home, "mini", "google/personal")
            self.assertEqual(job.read_bytes(), guest.JOB_DATA)
            self.assertEqual(list(case.parent.iterdir()), [case])
            other_current, _ = guest._reserve_guest_case(second_home, "mini", "google/personal")
            self.assertTrue(other_current.is_dir())
            self.assertTrue(guest._prepare_job_data(second_home).is_dir())

    @staticmethod
    def _host_probe(program, *argv):
        if program == "stat":
            return f"{os.getuid()}:600:1:regular file\n".encode("ascii")
        if program == "sha256sum":
            return hashlib.sha256(guest.CREDENTIAL_SENTINEL).hexdigest().encode() + b"  filename\n"
        return os.fsencode(argv[-1]) + b"\n"

    def test_remapped_source_requires_complete_physical_and_container_hash_match(self):
        driver = b"driver bytes"
        digest = hashlib.sha256(driver).hexdigest()
        archive = "a" * 64
        raw = json.dumps({"archive_sha256": archive, "files": {DRIVER: digest}}).encode()
        files = {DRIVER: driver, guest.MANIFEST: raw}
        expected = {name: hashlib.sha256(data).hexdigest() for name, data in files.items()}
        with (
            patch.object(guest.os, "geteuid", return_value=1234),
            patch.object(guest, "__file__", str(guest.PROJECT / DRIVER)),
            patch.object(guest, "_host_source_snapshot", return_value=expected) as bridge,
            patch.object(guest, "_projection_bytes", return_value=files) as scan,
        ):
            self.assertEqual(guest.verify(archive), (expected[guest.MANIFEST], files))
            self.assertTrue(scan.call_args.kwargs["verify_owner"](65534))
            bridge.return_value = {**expected, DRIVER: "b" * 64}
            with self.assertRaisesRegex(ValueError, "differs"):
                guest.verify(archive)

    def test_containment_rejects_sentinel_mount_at_other_destination(self):
        sandbox = Path("/home/fixture/opencode-sandbox")
        sentinel = Path("/home/fixture/.fixture/current/sentinel")
        for source in (sentinel, sentinel.parent):
            with self.subTest(source=source):
                podman = Mock(return_value=SimpleNamespace(stdout=json.dumps([
                    {"Source": str(source), "Destination": "/foreign/path"},
                ]).encode()))
                with self.assertRaisesRegex(RuntimeError, "private host data"):
                    _verify_containment(podman, sentinel, sandbox, self._host_probe)
                self.assertEqual(podman.call_count, 1)

    def test_containment_uses_worker_read_and_relay_denial_probes(self):
        sandbox = Path("/home/fixture/opencode-sandbox")
        sentinel = Path("/home/fixture/.fixture/current/sentinel")
        podman = Mock(return_value=SimpleNamespace(stdout=b"[]"))
        _verify_containment(podman, sentinel, sandbox, self._host_probe)
        probes = [call.args for call in podman.call_args_list if call.args[0] == "exec"]
        self.assertEqual(len(probes), 4)
        self.assertIn('cat "$2"', probes[0][4])
        self.assertTrue(all('test ! -e "$2"' in command[4] for command in probes[1:]))

    def test_containment_refuses_an_absent_host_sentinel(self):
        podman = Mock()
        sentinel = Path("/absent")
        sandbox = Path("/sandbox")
        with self.assertRaisesRegex(RuntimeError, "host-only credential sentinel"):
            _verify_containment(podman, sentinel, sandbox, lambda *_: b"")
        podman.assert_not_called()


class GooglePickerFixtureTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory(prefix="oc-gpf-", dir="/tmp")))
        self.selected = "google/work"
        self.snapshot = self._snapshot(self.selected)
        self.current_snapshot = self.snapshot
        self.approval = ConfirmedLaunch(self.snapshot, lambda: self.current_snapshot)
        self.adapters = {
            kind: PickerAdapter(kind, approved_launch=self.approval, attempt_dir=self.root)
            for kind in ("openai", "google")
        }
        self.admitted = tuple(adapter.preflight_instance(spec)
                              for adapter in self.adapters.values() for spec in adapter.specs)
        self.ports = {row.spec.scoped_id: 8401 + index for index, row in enumerate(self.admitted)}
        self.tokens = {row.spec.scoped_id: f"token-{row.spec.scoped_id}" for row in self.admitted}

    def _snapshot(self, route):
        raw = _configuration(ROUTES, route, MODEL).encode("ascii")
        return _parse_provider_config_bytes(raw, sandbox=self.root), hash_providers_config_bytes(raw)

    def _plan(self, route="google--work"):
        return ResolvedLaunchPlan(self.admitted, (), {}, route, MODEL, "full", "fixture")

    def test_config_projects_duplicate_ids_from_three_instances_in_both_modes(self):
        self.assertEqual(len(self.admitted), 3)
        rows = project_picker_rows(self.admitted)
        self.assertEqual(len({(row.scoped_provider_id, row.upstream_model_id) for row in rows}), 6)
        for mode in ("full", "mini"):
            with self.subTest(mode=mode):
                plan = ResolvedLaunchPlan(self.admitted, (), {}, "google--work", MODEL, mode, "fixture")
                cfg = build_multi_provider_opencode_config(plan=plan, adapters=self.adapters,
                                                           slot_ports=self.ports, slot_tokens=self.tokens)
                providers = cfg["providers"]
                self.assertEqual(cfg["model"], f"google--work/{MODEL}")
                self.assertEqual({p["name"] for p in providers.values()}, {
                    "ChatGPT Subscription (openai/personal)", "Google Subscription (google/personal)",
                    "Google Subscription (work)",
                })
                for row in rows:
                    provider = providers[row.scoped_provider_id]
                    model = provider["models"][row.upstream_model_id]
                    self.assertEqual(model["name"], f"{row.upstream_model_id} - {row.display_label}")
                    self.assertIs(model["capabilities"]["tools"], False)
                    self.assertEqual(provider["settings"]["apiKey"], self.tokens[row.scoped_provider_id])

    def test_no_tool_overlay_preserves_picker_routes_and_denies_builtin_and_mcp_tools(self):
        plan = self._plan()
        original = build_multi_provider_opencode_config(plan=plan, adapters=self.adapters,
                                                         slot_ports=self.ports, slot_tokens=self.tokens)
        fixture = sys.modules["google_picker_fixture"]
        config = fixture.no_tool_opencode_config(original)
        validate_opencode_config(config, plan=plan, slot_ports=self.ports, slot_tokens=self.tokens, proof_hardened=True)
        self.assertIn("mcp", original)
        self.assertNotIn("mcp", config)
        self.assertNotIn("plugins", original)
        self.assertEqual(config["providers"], original["providers"])
        self.assertEqual(config["model"], original["model"])
        self.assertEqual(config["policies"], original["policies"])

    @contextlib.contextmanager
    def _slots(self):
        with contextlib.ExitStack() as stack:
            slots = {}
            for index, item in enumerate(self.admitted):
                adapter = self.adapters[item.spec.kind]
                scoped = item.spec.scoped_id
                root = self.root / str(index)
                root.mkdir()
                handle = stack.enter_context(adapter.open_slot(
                    item, slot_index=index, slot_root=root, port=self.ports[scoped], worker_token=self.tokens[scoped],
                    acknowledged_exposure_digest=None, on_revoke=lambda _index: None,
                ))
                handle.activate_route()
                # The slot publishes the real relay proof and socket only in this private scratch.
                job = type("Relay", (), {"relay_proof": handle.relay_paths.proof_file.read_bytes(),
                                         "provider_socket": handle.relay_paths.provider_socket})
                slots[item.spec.qualified_name] = (job, self.ports[scoped], self.tokens[scoped])
            yield slots

    def test_prepared_fixture_relay_uses_its_pinned_readiness_log_to_activate(self):
        self.approval.confirm(self._plan())
        item = next(item for item in self.admitted if item.spec.qualified_name == self.selected)
        slot_root = self.root / "prepared"
        slot_root.mkdir()
        scoped = item.spec.scoped_id
        port = self.ports[scoped]
        pod_id, relay_id = "a" * 64, "b" * 64
        spec = {"_prepared_pod": pod_id, "pod": "oc", "instance": "default", "relay_image": "c" * 64,
                **hardening_spec()}
        label = "system_u:system_r:container_t:s0:c1,c2"
        stop = threading.Event()
        coordinator = Mock()
        coordinator.slot_allows_legacy.return_value = False
        details = {
            "HostConfig": {"LogConfig": {"Type": "k8s-file", "Path": str(slot_root / "relay-ready.log")}},
            "State": {"Running": True},
            "ProcessLabel": label,
        }

        def simulated_relay_start(launch_spec, _pod, handle, *_):
            job = handle.job
            self.assertEqual(job.lease.status(), "pending")
            self.assertIn(f"path={job.ready_path}", handle.build_relay_args(launch_spec))
            mac = session_broker.readiness_mac(job.relay_proof, job.lease.active_record, port, label.encode("ascii"))
            with job.ready_path.open("ab") as stream:
                stream.write(f"2026-01-01T00:00:00Z stdout F OC_RELAY_READY {mac.hex()}\n".encode("ascii"))
            session_broker._wait_prepared_relay_bound(job, label.encode("ascii"), port, stop)
            return relay_id

        with (
            self.adapters[item.spec.kind].open_slot(
                item, slot_index=0, slot_root=slot_root, port=port, worker_token=self.tokens[scoped],
                acknowledged_exposure_digest=None, on_revoke=lambda _index: None,
            ) as handle,
            patch.object(session_attach, "host_output",
                         side_effect=lambda *args: session_attach._identity(Path(args[-1]).lstat())),
            patch.object(session_broker, "_start_slot_relay_deferred", side_effect=simulated_relay_start),
            patch.object(session_broker, "_inspect_prepared_identity", return_value=details),
        ):
            started = session_broker._start_and_verify_slot_relay(spec, pod_id, handle, coordinator, [], [], stop)
            self.assertEqual(started, relay_id)
            self.assertEqual(handle.route_state(), "active")
            self.assertIsNone(handle.job.ready_fd)
        self.assertEqual(handle.route_state(), "retired")

    @staticmethod
    def _call(slot, body=None, token=None):
        job, port, own_token = slot
        return _request(job, port=port, token=token or own_token, body=body)

    def test_truncated_stream_visible_reply_does_not_count_as_delivered(self):
        self.approval.confirm(self._plan())
        fixture = sys.modules["google_picker_fixture"]
        normal_events = fixture._response_events

        def truncated_events(model, reply):
            for event in normal_events(model, reply):
                yield event
                if event["type"] == "response.output_text.delta":
                    break

        chosen = f"{MODEL} - work"
        picker = f"Select model\n● {chosen}"
        screens = {
            "the exact foreground confirmation": f"Initial active model: google--work/{MODEL}\nStart interactive",
            "OpenCode startup after confirmation and any cold image builds": chosen,
            "exact picker search": f"Select model\n{chosen}\n● {chosen}",
            "model picker to close after selection": "composer",
            "exact active model after selection": picker,
            "composer after verifying the active model": "composer",
            "normal launcher exit": "exited",
        }
        terminal = Mock()
        terminal.call.side_effect = lambda *args: "1" if args[-1] == "#{pane_dead}" else "0"
        podman = Mock(return_value=SimpleNamespace(returncode=1))
        visible = None

        def wait(predicate, label, **_):
            screen = screens.get(label, visible)
            if not predicate(screen):
                raise TimeoutError(f"Timed out waiting for {label}")
            return screen

        def type_text(value):
            nonlocal visible
            if value == PROMPT:
                wire = self._call(slots[self.selected], _ordinary_turn())
                receipt = json.loads((self.root / "google--work.json").read_text())
                visible = receipt["reply"]
                self.assertIn(visible.encode("ascii"), wire)
                self.assertNotIn(b"response.completed", wire)
                self.assertFalse(wire.endswith(b"0\r\n\r\n"))

        terminal.type.side_effect = type_text
        terminal.wait.side_effect = wait
        with (
            self._slots() as slots,
            patch.object(fixture, "_response_events", side_effect=truncated_events),
            patch.object(guest, "_browse_stock_picker", return_value=picker),
            patch.object(guest, "_verify_containment"),
            patch.object(guest, "_capture_chromium", return_value=SimpleNamespace(pod_id="fixture")),
            patch.object(guest, "_capture_managed_ids", return_value={"oc-agent": "a" * 64}),
            contextlib.redirect_stderr(io.StringIO()),
        ):
            with self.assertRaisesRegex(TimeoutError, "verified terminal delivery"):
                guest._drive(
                    terminal, mode="full", selected=self.selected, fixture=fixture, case=self.root,
                    podman=podman, host_output=None, sentinel=None, sandbox=None, config_digest=self.snapshot[1],
                )
        self.assertFalse((self.root / "broker-delivery").exists())
        self.assertFalse((self.root / "reply.txt").exists())
        self.assertNotIn(("C-c", "C-c"), [call.args for call in terminal.key.call_args_list])
        podman.assert_not_called()

    def test_only_one_selected_ordinary_turn_reaches_peer(self):
        self.approval.confirm(self._plan())
        with self._slots() as slots:
            for route in ROUTES:
                self.assertTrue(self._call(slots[route]).startswith(b"HTTP/1.1 200"))
            own_slot = slots[self.selected]
            for other in set(ROUTES) - {self.selected}:
                self.assertIn(b"fixture_turn_denied", self._call(slots[other], _ordinary_turn()))
                self.assertIn(b"unauthorized", self._call(own_slot, _ordinary_turn(), token=slots[other][2]))
            for extra in (
                {"model": OTHER_MODEL},
                {"input": [{"role": "user", "content": f"Reply with only a title for {PROMPT}"}]},
                {"tools": [{"type": "function", "name": "shell", "parameters": {}}]},
                {"input": [{"role": "user", "content": PROMPT}, {"role": "assistant", "content": "previous"}]},
            ):
                self.assertNotIn(b"200 OK", self._call(own_slot, {**_ordinary_turn(), **extra}))
            self.assertEqual(list(self.root.glob("*.json")), [])

            with ThreadPoolExecutor(max_workers=4) as executor:
                replies = list(executor.map(lambda _: self._call(own_slot, _ordinary_turn()), range(4)))
            allowed = [reply for reply in replies if reply.startswith(b"HTTP/1.1 200")]
            self.assertEqual(len(allowed), 1)
            self.assertEqual(sum(b"fixture_grant_closed" in reply for reply in replies), 3)
            receipts = list(self.root.glob("*.json"))
            self.assertEqual([path.name for path in receipts], ["google--work.json"])
            receipt = json.loads(receipts[0].read_text())
            self.assertEqual(receipt["received"]["route"], self.selected)
            self.assertEqual(receipt["received"]["model"], MODEL)
            self.assertEqual(receipt["received"]["prompt"], PROMPT)
            self.assertEqual(receipt["received"]["config_digest"], self.snapshot[1])
            self.assertIn(receipt["reply"].encode("ascii"), allowed[0])
            self.assertIn(b"response.completed", allowed[0])
            self.assertEqual(json.loads((self.root / "broker-delivery").read_text()), receipt)
            self.assertIn(b"fixture_grant_closed", self._call(own_slot, _ordinary_turn()))

    def test_unconfirmed_and_changed_launch_do_not_send(self):
        with self._slots() as slots:
            for after_confirmation in (False, True):
                with self.subTest(after_confirmation=after_confirmation):
                    if after_confirmation:
                        self.approval.confirm(self._plan())
                        self.current_snapshot = self._snapshot("google/personal")
                    denied = self._call(slots[self.selected], _ordinary_turn())
                    self.assertIn(b"fixture_grant_closed", denied)
                    self.assertEqual(list(self.root.glob("*.json")), [])

    def test_confirmation_refuses_mismatched_plan_or_config_snapshot(self):
        incorrect_plan = self._plan("google--personal")
        with self.assertRaisesRegex(ValueError, "plan or config changed"):
            self.approval.confirm(incorrect_plan)
        self.current_snapshot = self._snapshot("google/personal")
        initial_plan = self._plan()
        with self.assertRaisesRegex(ValueError, "plan or config changed"):
            self.approval.confirm(initial_plan)
        self.assertFalse(self.approval.permits(self.selected, MODEL, self.snapshot[1]))

    def test_plan_resolver_uses_canonical_home_and_refuses_a_drifted_grant(self):
        current = self.root / ".oc-gemini-picker/current"
        current.mkdir(mode=0o700, parents=True)
        alias_home = self.root / "passwd-home-alias"
        alias_home.symlink_to(self.root, target_is_directory=True)
        (current / "source-pin").write_text("a" * 64)
        (current / "source-pin").chmod(0o600)
        terminal = Mock()

        def confirm(_message):
            self.current_snapshot = self._snapshot("google/personal")
            return True

        terminal.confirm.side_effect = confirm
        with (
            patch("google_picker_fixture.pwd.getpwuid", return_value=SimpleNamespace(
                pw_name="oc-gemini-picker", pw_dir=str(alias_home),
            )),
            patch("google_picker_fixture.__file__", str(current / "source/oc_providers/google_picker_fixture.py")),
            patch("google_picker_fixture._open_trusted_dir", side_effect=lambda p, **_: os.open(p, os.O_DIRECTORY)),
            patch("google_picker_fixture._mirror_matches", return_value=True),
            patch("google_picker_fixture.load_provider_config_with_digest", side_effect=lambda: self.current_snapshot),
        ):
            adapters, confirm_fixture_plan = fixture_admission(*self.snapshot)
            plan = plan_interactive_launch(instance_name="default", cwd="construct", provider_filter="",
                                           cli_ui_mode="default", config=self.snapshot[0], adapters=adapters,
                                           terminal=terminal)
            with self.assertRaisesRegex(ValueError, "plan or config changed"):
                confirm_fixture_plan(plan)
        terminal.confirm.assert_called_once()
        self.assertTrue(any("google--work/" in call.args[0] for call in terminal.write.call_args_list))
