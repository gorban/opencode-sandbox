"""Portable contracts for the closed Claude picker composition."""

from contextlib import ExitStack
from copy import deepcopy
import errno
from hashlib import sha256
import io
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tarfile
import tempfile
import threading
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from oc_openai import session_attach, session_broker
from oc_openai.cli import StreamTerminal
from oc_openai.managed import runtime
from oc_providers.catalog import build_multi_provider_opencode_config, plan_interactive_launch, validate_opencode_config
from oc_providers.config import hash_providers_config_bytes, load_provider_config
from oc_providers.registry import default_session_adapters
from tests import claude_picker_guest as guest
from tests.claude_picker_fixture import (
    AUDIT_NAME, CONFIG, CONFIGS, CONFIG_DIGESTS, MODEL, PROMPT, DiscoveryAdapter, disable_tools, fixture_adapters,
)
from tests.test_mixed_provider_launch import _make_http_request, _make_launch_spec, _send_framed_uds

ROOT = Path(__file__).resolve().parents[1]
PORTS = {"claude--personal": 8401, "openai--personal": 8402}
TOKENS = {"claude--personal": "c" * 43, "openai--personal": "o" * 43}
TITLE = (
    f"Here is the first message of the conversation:\n\n<message>\n{PROMPT}\n</message>"
    "\n\nReply with only the title."
)



class Terminal(StreamTerminal):
    def confirm(self, message):
        self.write(message)
        return True


class SourceProjectionTests(unittest.TestCase):
    def archive(self, *, admission=None, extra=None):
        names = ("oc-sandbox", "oc-openai-session.py", guest.DRIVER, guest.SUPPORT, guest.ADMISSION, guest.BROKER,
                 "tests/test_mixed_provider_launch.py")
        stream = io.BytesIO()
        with tarfile.open(fileobj=stream, mode="w") as archive:
            for name in names:
                data = admission if name == guest.ADMISSION and admission is not None else (ROOT / name).read_bytes()
                entry = tarfile.TarInfo(name)
                entry.size = len(data)
                archive.addfile(entry, io.BytesIO(data))
            if extra is not None:
                archive.addfile(extra)
        return stream.getvalue()

    def test_only_composition_seams_are_projected(self):
        data = self.archive()
        projected = guest.project(data, sha256(data).hexdigest())
        self.assertEqual(projected["oc-sandbox"], (ROOT / "oc-sandbox").read_bytes())
        self.assertEqual(set(projected), {"oc-sandbox", "oc-openai-session.py", guest.DRIVER, guest.PROJECTED_SUPPORT,
                                         guest.ADMISSION, guest.BROKER, guest.PROJECTED_SLOTS})
        self.assertEqual(projected[guest.PROJECTED_SUPPORT], (ROOT / guest.SUPPORT).read_bytes())
        self.assertEqual(projected[guest.PROJECTED_SLOTS], (ROOT / guest.SLOTS).read_bytes())
        self.assertEqual(projected[guest.ADMISSION].decode().replace(guest.PLAN_OVERLAY, guest.PLAN_SEAM),
                         (ROOT / guest.ADMISSION).read_text())
        self.assertEqual(projected[guest.BROKER].decode().replace(guest.CONFIG_OVERLAY, guest.CONFIG_SEAM),
                         (ROOT / guest.BROKER).read_text())

    def test_rejects_unpinned_bytes_unsafe_member_and_missing_or_duplicate_seams(self):
        data = self.archive()
        wrong_digest = "0" * 64
        with self.assertRaisesRegex(ValueError, "SHA-256"):
            guest.project(data, wrong_digest)
        unsafe = tarfile.TarInfo("../outside")
        data = self.archive(extra=unsafe)
        digest = sha256(data).hexdigest()
        with self.assertRaisesRegex(ValueError, "unsafe source archive path"):
            guest.project(data, digest)
        duplicate = tarfile.TarInfo(guest.SUPPORT)
        data = self.archive(extra=duplicate)
        digest = sha256(data).hexdigest()
        with self.assertRaisesRegex(ValueError, "unexpected source archive member"):
            guest.project(data, digest)
        for text in ("# seam absent\n", guest.PLAN_SEAM * 2):
            with self.subTest(text=text):
                data = self.archive(admission=text.encode())
                digest = sha256(data).hexdigest()
                with self.assertRaisesRegex(ValueError, "launcher seam changed"):
                    guest.project(data, digest)

    def test_guest_engine_allows_only_the_explicit_full_id_of_its_running_devbox(self):
        devbox = "d" * 64
        extra = "e" * 64
        reply = lambda raw: subprocess.CompletedProcess((), 0, raw.encode("ascii"), b"")
        inventory = reply(devbox + "\n")
        inspected = reply(json.dumps({"Id": devbox, "Name": "devbox", "State": {"Running": True}}))
        with patch.object(guest, "_inspect", return_value=json.loads(inspected.stdout)) as inspect:
            responses = (inventory, reply(""), reply(""), reply(""))
            with patch("subprocess.run", side_effect=responses) as podman:
                guest.require_clean_engine(podman, devbox)
            inspect.assert_called_once_with(podman, "container", devbox)
            with patch("subprocess.run", return_value=reply(devbox + "\n" + extra + "\n")) as podman:
                with self.assertRaisesRegex(ValueError, "unexpected containers"):
                    guest.require_clean_engine(podman, devbox)
            with patch("subprocess.run", side_effect=(inventory, reply("an-extra-pod"))) as podman:
                with self.assertRaisesRegex(ValueError, "existing pods"):
                    guest.require_clean_engine(podman, devbox)

    def test_requires_dedicated_source_and_account(self):
        with self.assertRaisesRegex(ValueError, "dedicated guest source projection"):
            fixture_adapters("0" * 64)


class ClaudePickerTests(unittest.TestCase):
    def test_plans_duplicate_rows_with_distinct_routes_and_no_native_auth(self):
        with tempfile.TemporaryDirectory(prefix="oc-cl-cfg-") as temporary:
            path = Path(temporary)
            file = path / "providers.toml"
            file.write_text(CONFIG, encoding="ascii")
            file.chmod(0o600)
            config = load_provider_config(config_dir=path)
        terminal = Terminal(io.StringIO(), io.StringIO(), io.StringIO())
        adapters = {kind: DiscoveryAdapter(kind) for kind in ("claude", "openai")}
        plan = plan_interactive_launch(instance_name="picker", cwd="construct", provider_filter="",
                                       config=config, adapters=adapters, terminal=terminal, cli_ui_mode="default")
        self.assertEqual(plan.ui_mode, "full")
        payload = disable_tools(build_multi_provider_opencode_config(
            plan=plan, adapters=adapters, slot_ports=PORTS, slot_tokens=TOKENS,
        ))
        validate_opencode_config(payload, plan=plan, slot_ports=PORTS, slot_tokens=TOKENS, proof_hardened=True)
        self.assertEqual(payload["model"], "claude--personal/opal-v2")
        self.assertEqual(set(payload["providers"]), set(PORTS))
        self.assertIn({"action": "integration.connect", "resource": "*", "effect": "deny"}, payload["policies"])
        for scope, row, provider in (("claude--personal", guest.ROWS["claude/personal"], guest.PROVIDERS["claude/personal"]),
                                     ("openai--personal", guest.ROWS["openai/personal"], guest.PROVIDERS["openai/personal"])):
            with self.subTest(scope=scope):
                entry = payload["providers"][scope]
                self.assertEqual(entry["name"], provider)
                self.assertEqual(entry["models"][MODEL]["name"], row)
                self.assertFalse(entry["models"][MODEL]["capabilities"]["tools"])
                self.assertEqual(entry["settings"]["apiKey"], TOKENS[scope])
                self.assertEqual(entry["settings"]["baseURL"], f"http://127.0.0.1:{PORTS[scope]}/v1")

    def test_production_claude_remains_unqualified(self):
        claude = default_session_adapters(backend_factory=object)["claude"]
        self.assertFalse(claude.is_qualified("subscription", "sandbox"))
        self.assertFalse(claude.is_qualified("subscription", "orchestrator"))
        self.assertEqual(claude.discover_instances(), ())

    def test_public_slot_hook_allows_discovery_and_refuses_every_inference(self):
        paths = []
        with tempfile.TemporaryDirectory(prefix="oc-cl-slot-") as scratch:
            audit = Path(scratch) / AUDIT_NAME
            adapters = [DiscoveryAdapter(kind, audit) for kind in ("claude", "openai")]
            with ExitStack() as handles:
                for idx, (scope, adapter) in enumerate(zip(PORTS, adapters, strict=True)):
                    preflight = adapter.preflight_instance(adapter.discover_instances()[0])
                    port, token = PORTS[scope], TOKENS[scope]
                    handle = handles.enter_context(adapter.open_slot(
                        preflight, slot_index=idx, slot_root=Path(scratch) / str(idx),
                        port=port, worker_token=token, acknowledged_exposure_digest=None, on_revoke=lambda _: None,
                    ))
                    handle.activate_route()
                    relay = handle.relay_paths
                    paths.append(relay.provider_socket)
                    proof = relay.proof_file.read_bytes()
                    request = _make_http_request(method="GET", path="/v1/models", port=port, token=token)
                    catalog = _send_framed_uds(relay.provider_socket, proof, request)
                    self.assertIn(b"200 OK", catalog)
                    self.assertIn(MODEL.encode("ascii"), catalog)
                    self.assertEqual(adapter.audits[scope].attempts, [])
                    for prompt in (PROMPT, TITLE):
                        for candidate in TOKENS.values():
                            with self.subTest(scope=scope, prompt=prompt, valid_token=candidate == token):
                                status = b"403 Forbidden" if candidate == token else b"401 Unauthorized"
                                response = self.refused_turn(relay.provider_socket, proof, port, candidate, prompt)
                                self.assertIn(status, response)
                                if candidate == token:
                                    self.assertIn(b"proof_slot_not_approved", response)
                                    self.assertIn(f"Synthetic slot {scope} refused.".encode("ascii"), response)
                                self.assertNotIn(b"text/event-stream", response)
                    self.assertEqual(adapter.recorder, [])
                    self.assertIsNone(adapter.active_turn_gate)
            self.assertTrue(all(not path.exists() for path in paths))
            expected = [{"slot": scope, "kind": kind} for scope in PORTS for kind in ("ordinary", "title")]
            guest.check_retired_attempts(audit, expected, PORTS)
            audit.with_name("claude--personal.audit.json").unlink()
            with self.assertRaisesRegex(RuntimeError, "missing or invalid audit completion for claude--personal"):
                guest.check_retired_attempts(audit, expected, PORTS)
            with self.assertRaisesRegex(RuntimeError, "unexpected authenticated inference attempts"):
                guest.check_attempts(audit, [{"slot": "openai--personal", "kind": "ordinary"}])

    def test_dropped_startup_record_poisons_retired_audit_despite_expected_rows(self):
        expected = [{"slot": "openai--personal", "kind": kind} for kind in ("ordinary", "title")]
        with tempfile.TemporaryDirectory(prefix="oc-cl-audit-") as scratch:
            root = Path(scratch)
            audit = root / AUDIT_NAME
            with ExitStack() as slots:
                for idx, (scope, port) in enumerate(PORTS.items()):
                    adapter = DiscoveryAdapter(scope.split("--")[0], audit)
                    preflight = adapter.preflight_instance(adapter.discover_instances()[0])
                    handle = slots.enter_context(adapter.open_slot(
                        preflight, slot_index=idx, slot_root=root / str(idx), port=port, worker_token=TOKENS[scope],
                        acknowledged_exposure_digest=None, on_revoke=lambda _: None,
                    ))
                    handle.activate_route()
                relay = handle.relay_paths
                proof = relay.proof_file.read_bytes()
                with patch.object(adapter.audits[scope], "_append_audit", side_effect=OSError("transient audit failure")):
                    self.refused_turn(relay.provider_socket, proof, port, TOKENS[scope], "unexpected startup inference")
                guest.check_attempts(audit, [])
                for prompt in (PROMPT, TITLE):
                    refusal = self.refused_turn(relay.provider_socket, proof, port, TOKENS[scope], prompt)
                    self.assertIn(b"403 Forbidden", refusal)
            guest.check_attempts(audit, expected)
            marker = audit.with_name("openai--personal.audit.json")
            self.assertTrue(marker.is_file(), "missing poisoned completion lets the audit lose a startup attempt")
            self.assertEqual(json.loads(marker.read_bytes()), {
                "slot": "openai--personal", "count": 3, "audit_failed": True,
            })
            with self.assertRaisesRegex(RuntimeError, "unverified audit completion for openai--personal"):
                guest.check_retired_attempts(audit, expected, PORTS)

    def test_failed_completion_sync_cannot_leave_a_valid_marker(self):
        scope = "openai--personal"
        for fail_at in ("record", "directory"):
            with self.subTest(fail_at=fail_at), tempfile.TemporaryDirectory(prefix="oc-cl-sync-") as scratch:
                root = Path(scratch)
                audit = root / AUDIT_NAME
                marker = root / f"{scope}.audit.json"
                adapter = DiscoveryAdapter("openai", audit)
                preflight = adapter.preflight_instance(adapter.discover_instances()[0])
                real_fsync = os.fsync
                failed = []

                def fsync(fd):
                    target = Path(os.readlink(f"/proc/self/fd/{fd}"))
                    if ((fail_at == "record" and target.name == marker.name)
                            or (fail_at == "directory" and target == root)):
                        failed.append(True)
                        raise OSError(errno.EIO, "simulated audit completion sync failure")
                    real_fsync(fd)

                claude = DiscoveryAdapter("claude", audit)
                with claude.open_slot(
                    claude.preflight_instance(claude.discover_instances()[0]), slot_index=0, slot_root=root / "claude",
                    port=PORTS["claude--personal"], worker_token=TOKENS["claude--personal"],
                    acknowledged_exposure_digest=None, on_revoke=lambda _: None,
                ):
                    pass
                slot = adapter.open_slot(
                    preflight, slot_index=1, slot_root=root / "openai", port=PORTS[scope], worker_token=TOKENS[scope],
                    acknowledged_exposure_digest=None, on_revoke=lambda _: None,
                )
                handle = slot.__enter__()
                handle.activate_route()
                relay = handle.relay_paths
                proof = relay.proof_file.read_bytes()
                for prompt in (PROMPT, TITLE):
                    response = self.refused_turn(relay.provider_socket, proof, PORTS[scope], TOKENS[scope], prompt)
                    self.assertIn(b"403 Forbidden", response)
                with patch("os.fsync", side_effect=fsync):
                    with self.assertRaisesRegex(OSError, "simulated audit completion sync failure"):
                        slot.__exit__(None, None, None)
                self.assertEqual(failed, [True])
                guest.check_attempts(audit, guest.expected_attempts("openai/personal"))
                self.assertFalse(marker.exists(), "completion marker survived failed durability")
                with self.assertRaisesRegex(RuntimeError, "missing or invalid audit completion for openai--personal"):
                    guest.check_retired_attempts(audit, guest.expected_attempts("openai/personal"), PORTS)

    def test_slash_command_waits_for_real_menu_row_before_enter(self):
        terminal = Mock()
        terminal.call.return_value = "0\n"

        def wait(predicate, description, **_kwargs):
            if description == "stock /exit command":
                self.assertFalse(predicate("┃ /exit"))
                self.assertFalse(predicate("┃ /exit-all   Something else ┃"))
                self.assertTrue(predicate("┃ /exit           Exit OpenCode ┃"))
                terminal.type.assert_called_once_with("/exit")
                terminal.key.assert_not_called()
                return ""
            self.assertEqual(description, "normal launcher exit")
            terminal.key.assert_called_once_with("Enter")
            return ""

        terminal.wait.side_effect = wait
        guest.quit_cleanly(terminal)
        self.assertEqual(terminal.wait.call_count, 2)

    def test_normal_quit_requires_launcher_exit_zero(self):
        terminal = Mock()
        terminal.call.return_value = "0\n"
        guest.quit_cleanly(terminal)
        terminal.type.assert_called_once_with("/exit")
        terminal.key.assert_called_once_with("Enter")
        for status in ("1", "130", ""):
            with self.subTest(status=status):
                terminal.call.return_value = status
                with self.assertRaisesRegex(RuntimeError, "the public launcher failed"):
                    guest.quit_cleanly(terminal)

    def test_submission_waits_for_delayed_title_record(self):
        with tempfile.TemporaryDirectory(prefix="oc-cl-delayed-") as scratch:
            audit = Path(scratch) / AUDIT_NAME
            terminal = Mock()
            pane = "Synthetic slot openai--personal refused."

            def wait(predicate, description):
                if description == "the selected slot's inference refusal":
                    audit.write_text(json.dumps(guest.expected_attempts("openai/personal")[0]) + "\n", encoding="ascii")
                    self.assertTrue(predicate(pane))
                    return pane
                self.assertEqual(description, "both selected-slot journal records")
                self.assertFalse(predicate(pane))
                with audit.open("a", encoding="ascii") as stream:
                    stream.write(json.dumps(guest.expected_attempts("openai/personal")[1]) + "\n")
                self.assertTrue(predicate(pane))
                return pane

            terminal.wait.side_effect = wait
            self.assertEqual(guest.submit_refusal(terminal, audit, PROMPT, "openai/personal"), pane)
            self.assertEqual(terminal.wait.call_count, 2)
            terminal.key.assert_called_once_with("Enter")

    @staticmethod
    def append_after_stat(audit, record):
        real_fstat = os.fstat
        sample = audit.stat()
        pending = [record]

        def fstat(fd):
            info = real_fstat(fd)
            if os.path.samestat(info, sample) and pending:
                with audit.open("ab") as stream:
                    stream.write(pending.pop())
            return info

        return patch.object(guest.os, "fstat", side_effect=fstat)

    def test_submission_tolerates_title_append_between_stat_and_read(self):
        with tempfile.TemporaryDirectory() as scratch:
            audit = Path(scratch) / AUDIT_NAME
            ordinary, title = guest.expected_attempts("claude/work")
            audit.write_text(json.dumps(ordinary) + "\n")
            append = (json.dumps(title) + "\n").encode("ascii")
            terminal = Mock()
            pane = "Synthetic slot claude--work refused."

            def wait(predicate, description):
                if description == "the selected slot's inference refusal":
                    self.assertTrue(predicate(pane))
                else:
                    self.assertEqual(description, "both selected-slot journal records")
                    with self.append_after_stat(audit, append):
                        self.assertFalse(predicate(pane))
                        self.assertTrue(predicate(pane))
                return pane

            terminal.wait.side_effect = wait
            self.assertEqual(guest.submit_refusal(terminal, audit, PROMPT, "claude/work"), pane)
            guest.check_attempts(audit, [ordinary, title])

    def test_retired_audit_refuses_change_between_stat_and_read(self):
        with tempfile.TemporaryDirectory() as scratch:
            audit = Path(scratch) / AUDIT_NAME
            ordinary, title = guest.expected_attempts("claude/work")
            audit.write_text(json.dumps(ordinary) + "\n")
            append = (json.dumps(title) + "\n").encode("ascii")
            with self.append_after_stat(audit, append):
                with self.assertRaisesRegex(ValueError, "changed during readback"):
                    guest.check_retired_attempts(audit, [ordinary, title])

    def test_submission_does_not_hide_incomplete_audit_prefix(self):
        with tempfile.TemporaryDirectory() as scratch:
            audit = Path(scratch) / AUDIT_NAME
            ordinary = guest.expected_attempts("claude/work")[0]
            audit.write_text(json.dumps(ordinary))
            terminal = Mock()

            def wait(predicate, description):
                pane = "Synthetic slot claude--work refused."
                if description == "the selected slot's inference refusal":
                    self.assertTrue(predicate(pane))
                else:
                    predicate(pane)
                return pane

            terminal.wait.side_effect = wait
            with self.assertRaisesRegex(RuntimeError, "invalid closed-slot request evidence"):
                guest.submit_refusal(terminal, audit, PROMPT, "claude/work")

    @staticmethod
    def refused_turn(path, proof, port, token, prompt):
        body = json.dumps({
            "model": MODEL, "stream": True, "store": False, "prompt_cache_key": "ses_picker_title_example",
            "include": ["reasoning.encrypted_content"],
            "input": [{"type": "message", "role": "user", "content": [{"type": "input_text", "text": prompt}]}],
        }).encode("ascii")
        raw = _make_http_request(method="POST", path="/v1/responses", port=port, token=token, body=body)
        return _send_framed_uds(path, proof, raw)

    @staticmethod
    def pane(rows, query="Search", outside=()):
        header = guest.PICKER_INDENT + "Select model" + " " * 37 + "esc"
        lines = [
            header, "", guest.PICKER_INDENT + query, "",
            *(guest.PICKER_INDENT + row for row in rows), guest.PICKER_WALL, guest.PICKER_FLOOR, *outside,
        ]
        return "\n".join(lines + [""] * (guest.LINES - len(lines))) + "\n"

    def test_picker_rows_exclude_query_composer_and_stale_text(self):
        rows = tuple(guest.ROWS.values())
        for query in ("Search", "Opal v2"):
            with self.subTest(query=query):
                self.assertTrue(guest.shows_rows(self.pane(rows, query, (rows[0],)), query, rows))
        target = "claude/work"
        self.assertTrue(guest.shows_rows(self.pane((guest.ROWS[target],), target), target, (guest.ROWS[target],)))
        self.assertFalse(guest.shows_rows(self.pane(rows[:-1]), "Search", rows))
        self.assertFalse(guest.shows_rows("Search\n" + rows[0], "Search", rows))

    def test_picker_rejects_unknown_clipped_and_duplicate_panel_rows(self):
        rows = tuple(guest.ROWS.values())
        for extra in ("unlisted provider", "Opal v2 - claude/wo", rows[0]):
            with self.subTest(extra=extra):
                pane = self.pane((*rows, extra))
                with self.assertRaisesRegex(RuntimeError, "Unknown, clipped or duplicate"):
                    guest.shows_rows(pane, "Search", rows)

    def test_picker_rejects_multiple_current_markers_and_rows_after_footer(self):
        rows = tuple(guest.ROWS.values())
        pane = self.pane(rows)
        for row in rows[:2]:
            pane = pane.replace(guest.PICKER_INDENT + row, guest.PICKER_INDENT[:-2] + "● " + row)
        with self.assertRaisesRegex(RuntimeError, "Ambiguous stock Full picker current markers"):
            guest.picker_panel(pane)

        pane = self.pane(rows)
        pane = pane.replace(guest.PICKER_INDENT + rows[2], guest.PICKER_FOOTER + "\n" + guest.PICKER_INDENT + rows[2])
        pane = pane.removesuffix("\n")
        with self.assertRaisesRegex(RuntimeError, "Unexpected stock Full picker row after footer"):
            guest.picker_panel(pane)

    def test_composer_requires_both_exact_labels_and_transition(self):
        initial, target = guest.CASES["claude-personal"]
        initial_pane = f" │ Build · {guest.ROWS[initial]} · {guest.PROVIDERS[initial]} │"
        target_pane = f" │ Build · {guest.ROWS[target]} · {guest.PROVIDERS[target]} │"
        self.assertFalse(guest.composer_shows(initial_pane, target))
        self.assertTrue(guest.composer_shows(target_pane, target))
        self.assertFalse(guest.composer_shows(target_pane.replace(guest.ROWS[target], "Opal v2"), target))
        self.assertFalse(guest.composer_shows(target_pane.replace(guest.PROVIDERS[target], guest.PROVIDERS[initial]), target))
        with self.assertRaisesRegex(ValueError, "different composer"):
            guest.capture_picker(Mock(), Path("."), target, target)

    def test_named_plan_projects_three_exact_scopes_for_both_defaults(self):
        adapters = {
            "claude": DiscoveryAdapter("claude", labels=("personal", "work")),
            "openai": DiscoveryAdapter("openai"),
        }
        ports = dict(zip(guest.AUDIT_SLOTS, (8401, 8402, 8403), strict=True))
        tokens = dict(zip(guest.AUDIT_SLOTS, ("a" * 43, "b" * 43, "c" * 43), strict=True))
        for initial, text in CONFIGS.items():
            with self.subTest(initial=initial), tempfile.TemporaryDirectory() as temporary:
                directory = Path(temporary)
                path = directory / "providers.toml"
                path.write_text(text, encoding="ascii")
                path.chmod(0o600)
                self.assertEqual(hash_providers_config_bytes(path.read_bytes()), CONFIG_DIGESTS[initial])
                config = load_provider_config(config_dir=directory)
                plan = plan_interactive_launch(
                    instance_name="picker", cwd="construct", provider_filter="", config=config, adapters=adapters,
                    terminal=Terminal(io.StringIO(), io.StringIO(), io.StringIO()), cli_ui_mode="default",
                )
                self.assertEqual(plan.initial_provider_id, initial.replace("/", "--"))
                self.assertEqual(tuple(item.spec.scoped_id for item in plan.admitted), guest.AUDIT_SLOTS)
                payload = disable_tools(build_multi_provider_opencode_config(
                    plan=plan, adapters=adapters, slot_ports=ports, slot_tokens=tokens,
                ))
                validate_opencode_config(payload, plan=plan, slot_ports=ports, slot_tokens=tokens, proof_hardened=True)
                for item in plan.admitted:
                    entry = payload["providers"][item.spec.scoped_id]
                    self.assertEqual(entry["name"], guest.PROVIDERS[item.spec.qualified_name])
                    self.assertEqual(entry["models"][MODEL]["name"], guest.ROWS[item.spec.qualified_name])

    def test_failed_audit_append_poisons_only_the_same_kind_target_slot(self):
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            audit = directory / AUDIT_NAME
            adapter = DiscoveryAdapter("claude", audit, labels=("personal", "work"))
            with ExitStack() as slots:
                handles = {}
                for index, spec in enumerate(adapter.discover_instances()):
                    handle = slots.enter_context(adapter.open_slot(
                        adapter.preflight_instance(spec), slot_index=index, slot_root=directory / spec.scoped_id,
                        port=8401 + index, worker_token=str(index) * 43, acknowledged_exposure_digest=None,
                        on_revoke=lambda _: None,
                    ))
                    handle.activate_route()
                    handles[spec.scoped_id] = handle
                route = handles["claude--personal"].relay_paths
                with patch.object(adapter.audits["claude--personal"], "_append_audit", side_effect=OSError):
                    response = self.refused_turn(
                        route.provider_socket, route.proof_file.read_bytes(), 8401, "0" * 43, PROMPT,
                    )
                    self.assertIn(b"403 Forbidden", response)
            for scope, count in (("claude--personal", 1), ("claude--work", 0)):
                with self.subTest(scope=scope):
                    marker = json.loads((directory / f"{scope}.audit.json").read_bytes())
                    self.assertEqual(marker, {"slot": scope, "count": count, "audit_failed": bool(count)})

    def test_named_claude_slot_refusals_stay_local_and_audits_distinct(self):
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            audit = directory / AUDIT_NAME
            adapters = {
                "claude": DiscoveryAdapter("claude", audit, labels=("personal", "work")),
                "openai": DiscoveryAdapter("openai", audit),
            }
            tokens = dict(zip(guest.AUDIT_SLOTS, ("a" * 43, "b" * 43, "c" * 43), strict=True))
            with ExitStack() as slots:
                for index, (qualified, scope) in enumerate(zip(guest.ROW_SCOPES, guest.AUDIT_SLOTS, strict=True)):
                    kind, label = qualified.split("/")
                    adapter = adapters[kind]
                    spec = next(spec for spec in adapter.discover_instances() if spec.label == label)
                    port = 8401 + index
                    handle = slots.enter_context(adapter.open_slot(
                        adapter.preflight_instance(spec), slot_index=index, slot_root=directory / scope,
                        port=port, worker_token=tokens[scope], acknowledged_exposure_digest=None,
                        on_revoke=lambda _: None,
                    ))
                    handle.activate_route()
                    proof = handle.relay_paths.proof_file.read_bytes()
                    socket = handle.relay_paths.provider_socket
                    for peer_scope, token in tokens.items():
                        with self.subTest(scope=scope, peer_scope=peer_scope):
                            response = self.refused_turn(socket, proof, port, token, PROMPT)
                            if peer_scope == scope and scope == "claude--work":
                                self.assertIn(b"403 Forbidden", response)
                                self.assertIn(b"Synthetic slot claude--work refused.", response)
                                title = self.refused_turn(socket, proof, port, token, TITLE)
                                self.assertIn(b"403 Forbidden", title)
                            elif peer_scope != scope:
                                self.assertIn(b"401 Unauthorized", response)
                            else:
                                # The other exact same-kind slot must use its own audit and refusal.
                                self.assertIn(f"Synthetic slot {scope} refused.".encode("ascii"), response)
                            self.assertNotIn(b"text/event-stream", response)
                    self.assertEqual(adapter.recorder, [])
                    self.assertIsNone(adapter.active_turn_gate)
            expected = [
                {"slot": "claude--personal", "kind": "ordinary"},
                *guest.expected_attempts("claude/work"),
                {"slot": "openai--personal", "kind": "ordinary"},
            ]
            guest.check_retired_attempts(audit, expected)


class PreparedLaunchTests(unittest.TestCase):
    def test_discovery_slots_cross_prepared_relay_readiness_before_created(self):
        stop = threading.Event()
        output = io.StringIO()
        terminal = Terminal(io.StringIO(), output, output)
        adapters = {
            "claude": DiscoveryAdapter("claude", labels=("personal", "work")),
            "openai": DiscoveryAdapter("openai"),
        }
        pod = "f" * 64
        process_label = b"system_u:system_r:container_t:s0:c31,c40"
        created = []
        ready = []
        confirmed = []

        def podman(*args, **_kwargs):
            if args[0] != "create":
                self.fail(f"unexpected host command: {args[0]}")
            container_name = args[args.index("--name") + 1]
            ident = str(len(created) + 1) * 64
            created.append((ident, container_name, args))
            return subprocess.CompletedProcess(args, 0, (ident + "\n").encode("ascii"), b"")

        def wait_bound(job, reported_label, port, cancelled):
            self.assertIs(cancelled, stop)
            self.assertEqual(reported_label, process_label)
            self.assertEqual(job.lease.status(), "pending")
            digest = session_broker.readiness_mac(job.relay_proof, job.lease.active_record, port, process_label)
            job.ready_path.write_bytes(b"2026-01-01T00:00:00Z stdout F OC_RELAY_READY "
                                       + digest.hex().encode("ascii") + b"\n")
            ready.append(port)
            real_wait(job, reported_label, port, cancelled)

        def inspect_identity(receipt):
            args = next(args for ident, _, args in created if ident == receipt.container_id)
            path = next((value.removeprefix("path=") for value in args if value.startswith("path=")), None)
            return {"HostConfig": {"LogConfig": {"Type": "k8s-file", "Path": path}},
                    "State": {"Running": True}, "ProcessLabel": process_label.decode("ascii")}

        with tempfile.TemporaryDirectory(prefix="oc-cl-ready-") as temporary, ExitStack() as mocks:
            scratch = Path(temporary)
            config = scratch / "providers.toml"
            config.write_text(CONFIG, encoding="ascii")
            config.chmod(0o600)
            lock_root = scratch / "locks"
            lock_root.mkdir(mode=0o700)
            plan = plan_interactive_launch(
                instance_name="default", cwd="construct", provider_filter="",
                config=load_provider_config(config_dir=scratch), adapters=adapters, terminal=terminal,
                cli_ui_mode="default",
            )
            real_wait = session_broker._wait_prepared_relay_bound
            mock = mocks.enter_context
            mock(patch.object(session_broker, "SHARED_TMP", scratch))
            mock(patch.object(session_broker, "_verify_pod_with_containers", return_value=(pod, [])))
            mock(patch.object(session_broker, "_ensure_containers_idle"))
            mock(patch.object(session_broker, "podman", side_effect=podman))
            mock(patch.object(session_broker, "_verify_prepared_create"))
            mock(patch.object(session_broker, "_verify_relay_prestart"))
            mock(patch.object(session_broker, "_start_verified_relay"))
            mock(patch.object(session_broker, "_verify_relay_isolation", return_value=process_label))
            mock(patch.object(session_broker, "_wait_prepared_relay_bound", side_effect=wait_bound))
            mock(patch.object(session_broker, "_inspect_prepared_identity", side_effect=inspect_identity))
            mock(patch.object(session_attach, "host_output",
                              side_effect=lambda *args: session_attach._identity(Path(args[-1]).lstat())))
            errors = mock(patch.object(session_broker, "_report_session_error",
                                       wraps=session_broker._report_session_error))
            attach = mock(patch.object(session_broker, "_launch_agent_tty", return_value=0))
            mock(patch.object(session_broker, "_filtered_container_exists", return_value=True))
            remove = mock(patch.object(session_broker, "_remove_filtered_container"))
            spec = _make_launch_spec(instance="default", cwd="construct", cli_ui_mode="default")
            result = session_broker._run_admitted_session(
                spec, plan, adapters, lock_root, terminal, None, stop_event=stop, prepared_pod=pod,
                checkpoint=lambda: None, before_lease=lambda: None,
                created=lambda: confirmed.append(tuple(ready)),
            )
            self.assertEqual(list(scratch.glob("oc-chat-*")), [], output.getvalue())

        errors_seen = [str(call.args[1]) for call in errors.call_args_list]
        self.assertEqual(result, 0, errors_seen or output.getvalue())
        self.assertEqual([name for _, name, _ in created], ["oc-relay-0", "oc-relay-1", "oc-relay-2", "oc-agent"])
        self.assertEqual(confirmed, [(8401, 8402, 8403)])
        self.assertTrue(guest.confirmation_shows(output.getvalue(), "claude/personal"))
        attach.assert_called_once()
        self.assertEqual({call.args[0] for call in remove.call_args_list}, {ident for ident, _, _ in created})
        self.assertTrue(all(not adapter.recorder for adapter in adapters.values()))


class GuestCaseTests(unittest.TestCase):
    @staticmethod
    def plan(name, index=1):
        return {
            "case": name, "run_id": f"{index:032x}", "clone_id": f"{index:064x}",
            "boot_id": f"00000000-0000-0000-0000-{index:012x}", "archive_sha256": "e" * 64,
            "config_digest": CONFIG_DIGESTS[guest.CASES[name][0]], "stock_sha256": "f" * 64,
            "images": {"worker": "a" * 64, "relay": "b" * 64, "chromium": "c" * 64},
            "devbox_id": None, "baseline": guest.EMPTY_BASELINE.copy(), "seal_sha256": "d" * 64,
        }

    def test_case_plan_requires_matching_default_source_and_empty_baseline(self):
        plan = self.plan("claude-personal")
        self.assertEqual(guest.validate_case_plan(plan, "e" * 64, CONFIG_DIGESTS), ("claude/work", "claude/personal"))
        with self.assertRaisesRegex(ValueError, "exact source, launch or stock"):
            guest.validate_case_plan(plan | {"config_digest": CONFIG_DIGESTS["claude/personal"]}, "e" * 64, CONFIG_DIGESTS)
        with self.assertRaisesRegex(ValueError, "fresh fixture baseline"):
            guest.validate_case_plan(
                plan | {"baseline": plan["baseline"] | {"volumes": ["oc-home"]}}, "e" * 64, CONFIG_DIGESTS,
            )

    def test_case_plan_rechecks_owner_and_mode_on_open_descriptor(self):
        with tempfile.TemporaryDirectory() as temporary:
            plan = Path(temporary).resolve() / "case-plan.json"
            plan.write_text("{}")
            mode = lambda current: stat.S_IFREG | 0o600 if current == plan else stat.S_IFDIR | 0o755
            with patch.object(Path, "lstat", lambda current: SimpleNamespace(st_uid=0, st_mode=mode(current))):
                for uid, opened_mode in ((1234, 0o600), (0, 0o622)):
                    with self.subTest(uid=uid, opened_mode=opened_mode), patch.object(
                        guest.os, "fstat", return_value=SimpleNamespace(
                            st_uid=uid, st_mode=stat.S_IFREG | opened_mode, st_size=2,
                        ),
                    ):
                        with self.assertRaisesRegex(ValueError, "opened case plan must be root-controlled"):
                            guest.read_case_plan(plan)

    def test_driver_checks_boot_with_host_basename_then_requires_host_enforcement(self):
        from tests import claude_picker_fixture as fixture

        class InventoryReached(Exception):
            pass

        for scenario in ("ready", "wrong boot", "permissive"):
            with self.subTest(scenario=scenario), tempfile.TemporaryDirectory() as temporary, ExitStack() as stack:
                home = Path(temporary)
                archive = home / "source.tar"
                archive.write_bytes(b"synthetic source archive")
                plan = self.plan("claude-work")
                events = []

                def host_output(program, path):
                    events.append((program, path))
                    self.assertEqual(program, "cat")
                    if path == "/proc/sys/kernel/random/boot_id":
                        boot = plan["boot_id"] if scenario != "wrong boot" else "00000000-0000-0000-0000-ffffffffffff"
                        return boot.encode("ascii") + b"\n"
                    if path == str(runtime.SELINUX_ENFORCE):
                        return b"0\n" if scenario == "permissive" else b"1\n"
                    self.assertEqual(path, str(runtime.FIPS_STATUS))
                    return b"0\n"

                def podman(*args):
                    self.assertEqual(args[0], "info")
                    events.append(("podman", "info"))
                    return subprocess.CompletedProcess(args, 0, b"true true v2\n")

                mock = stack.enter_context
                mock(patch.object(guest.pwd, "getpwuid", return_value=SimpleNamespace(pw_name=guest.ACCOUNT, pw_dir=home)))
                mock(patch.object(guest.os, "geteuid", return_value=1000))
                mock(patch.object(guest.os, "getuid", return_value=1000))
                mock(patch.object(guest.os, "chdir"))
                mock(patch.object(guest, "read_case_plan", return_value=(plan, b"{}")))
                mock(patch.object(guest, "project", return_value={guest.DRIVER: Path(guest.__file__).read_bytes()}))
                mock(patch.object(guest, "prepare_source"))
                mock(patch.object(sys, "path", sys.path.copy()))
                mock(patch.dict(sys.modules, {"oc_providers.claude_picker_fixture": fixture}))
                mock(patch.object(runtime, "check_devbox"))
                mock(patch.object(runtime, "host_output", side_effect=host_output))
                mock(patch.object(runtime, "podman", side_effect=podman))
                inventory = mock(patch.object(guest, "require_clean_engine", side_effect=InventoryReached))

                boot_probe = ("cat", "/proc/sys/kernel/random/boot_id")
                host_probes = [("cat", str(runtime.SELINUX_ENFORCE)), ("podman", "info")]
                inputs = (archive, plan["archive_sha256"], home / "case-plan.json")
                if scenario == "ready":
                    with self.assertRaises(InventoryReached):
                        guest.run(*inputs)
                    self.assertEqual(events, [boot_probe, *host_probes, ("cat", str(runtime.FIPS_STATUS))])
                    inventory.assert_called_once()
                elif scenario == "wrong boot":
                    with self.assertRaisesRegex(ValueError, "different boot"):
                        guest.run(*inputs)
                    self.assertEqual(events, [boot_probe])
                    inventory.assert_not_called()
                else:
                    with self.assertRaisesRegex(runtime.JobRuntimeError, "SELinux enforcing"):
                        guest.run(*inputs)
                    self.assertEqual(events, [boot_probe, ("cat", str(runtime.SELINUX_ENFORCE))])
                    inventory.assert_not_called()

    def test_fixture_accepts_only_the_two_named_managed_digests(self):
        from tests import claude_picker_fixture as fixture

        self.assertEqual(CONFIG_DIGESTS, guest.CONFIG_DIGESTS)
        self.assertEqual(MODEL, guest.MODEL)
        with tempfile.TemporaryDirectory() as temporary:
            home = Path(temporary)
            expected = home / ".oc-claude-picker/source/oc_providers/claude_picker_fixture.py"
            with (
                patch.object(fixture.pwd, "getpwuid", return_value=Mock(pw_name=guest.ACCOUNT, pw_dir=home)),
                patch.object(fixture.os, "geteuid", return_value=1000),
                patch.object(fixture, "__file__", str(expected)),
            ):
                for digest in CONFIG_DIGESTS.values():
                    adapters = fixture_adapters(digest)
                    self.assertEqual([item.label for item in adapters["claude"].discover_instances()], ["personal", "work"])
                with self.assertRaisesRegex(ValueError, "reviewed synthetic configuration"):
                    fixture_adapters("0" * 64)

    def fixture_pod(self):
        images = self.plan("claude-personal")["images"]
        pod_id = "a" * 64
        marker = "b" * 32

        def item(name, index, role, labels):
            return {
                "Name": name, "Id": f"{index:064x}", "Pod": pod_id, "Image": f"sha256:{images[role]}",
                "Config": {"Labels": {"oc.sandbox": "1", "oc.instance": "default", **labels}},
                "State": {"Running": True},
            }

        engine = {
            "oc-agent": item("oc-agent", 1, "worker", {"oc.provider": "multi", "oc.ui_mode": "full"}),
            "oc-chromium": item("oc-chromium", 2, "chromium", {"oc.role": "chromium", "oc.launch": marker}),
        }
        for slot, scope in enumerate(guest.ROW_SCOPES):
            name = f"oc-relay-{slot}"
            engine[name] = item(name, slot + 3, "relay", {
                "oc.provider": scope, "oc.role": "provider-relay", "oc.provider-slot": str(slot),
            })
        infra_id = "d" * 64
        engine[infra_id] = {"Name": "infra", "Id": infra_id, "Pod": pod_id, "IsInfra": True}
        engine["oc"] = {
            "Name": "oc", "Id": pod_id, "InfraContainerID": infra_id,
            "Labels": {"oc.sandbox": "1", "oc.instance": "default", "oc.launch": marker},
            "Containers": [{"Name": entry["Name"], "Id": entry["Id"]} for entry in engine.values()],
        }
        return engine, images

    def test_placement_rejects_relay_pod_scope_slot_and_membership_drift(self):
        engine, images = self.fixture_pod()

        def inspect(data):
            with patch.object(guest, "_inspect", side_effect=lambda _podman, _kind, target: data[target]):
                return guest.check_placement(Mock(), images)[0]

        placement = inspect(engine)
        self.assertEqual(list(placement["relays"]), list(guest.AUDIT_SLOTS))
        for key, value in (("oc.provider", "claude/personal"), ("oc.provider-slot", "0")):
            with self.subTest(key=key):
                wrong = deepcopy(engine)
                wrong["oc-relay-1"]["Config"]["Labels"][key] = value
                with self.assertRaisesRegex(RuntimeError, "placement for oc-relay-1"):
                    inspect(wrong)
        wrong = deepcopy(engine)
        wrong["oc-relay-1"]["Pod"] = "f" * 64
        with self.assertRaisesRegex(RuntimeError, "placement for oc-relay-1"):
            inspect(wrong)
        for extra in (engine["oc"]["Containers"][2], {"Id": "f" * 64, "Name": "oc-relay-3"}):
            wrong = deepcopy(engine)
            wrong["oc"]["Containers"].append(extra)
            with self.assertRaisesRegex(RuntimeError, "Unexpected or duplicate"):
                inspect(wrong)

    def test_retirement_rejects_legacy_home_or_exact_worker_remaining(self):
        engine, images = self.fixture_pod()
        with patch.object(guest, "_inspect", side_effect=lambda _podman, _kind, target: engine[target]):
            placement, _ = guest.check_placement(Mock(), images)
        retained_ids = [placement["infra"], placement["chromium"]]
        pod = {"Id": placement["pod"], "Containers": [{"Id": value} for value in retained_ids]}

        def podman(*args, **_kwargs):
            records = {
                ("ps", "-a"): retained_ids,
                ("pod", "ps"): [placement["pod"]],
                ("volume", "ls"): volumes,
                ("secret", "ls"): [],
            }
            if args[:2] == ("container", "exists"):
                return subprocess.CompletedProcess((), int(args[-1] != stuck))
            return subprocess.CompletedProcess((), 0, "\n".join(records[args[:2]]).encode("ascii"))

        volumes, stuck = ["oc-chrome", "oc-openai-home"], None
        with patch.object(guest, "_inspect", return_value=pod):
            self.assertEqual(guest.verify_retirement(podman, placement, None)["volumes"], volumes)
            volumes.append("oc-home")
            with self.assertRaisesRegex(RuntimeError, "Unexpected retained"):
                guest.verify_retirement(podman, placement, None)
            stuck = placement["worker"]
            with self.assertRaisesRegex(RuntimeError, "did not retire"):
                guest.verify_retirement(podman, placement, None)

    @staticmethod
    def _composer(scope):
        return f" │ Build · {guest.ROWS[scope]} · {guest.PROVIDERS[scope]} │\n"

    def _seal_bundle(self, bundle, result):
        """Reconcile digest-only envelopes after changing one fixture observation."""
        plan = result["plan"]
        (bundle / "case-plan.json").write_text(json.dumps(plan))
        file = bundle / "case-result.json"
        file.unlink(missing_ok=True)
        guest.record_evidence(bundle, plan, result["placement"], result["inventory"])
        (bundle / "outer-receipt.json").write_text(json.dumps({
            **{key: plan[key] for key in ("case", "run_id", "clone_id", "boot_id", "seal_sha256")},
            "verified_cleanup": True, "stopped_or_discarded": True,
            "result_sha256": sha256(file.read_bytes()).hexdigest(),
            "plan_sha256": sha256((bundle / "case-plan.json").read_bytes()).hexdigest(),
        }))

    def _bundle(self, root, name, index):
        bundle = root / name
        bundle.mkdir()
        plan = self.plan(name, index)
        seal = json.dumps({"case": name, "boot_id": plan["boot_id"], "egress": "sealed"}).encode()
        plan["seal_sha256"] = sha256(seal).hexdigest()
        (bundle / "guest-seal.json").write_bytes(seal)
        initial, target = guest.CASES[name]
        rows = tuple(guest.ROWS.values())
        slot = target.replace("/", "--")
        previews = {
            "confirmation.txt": (
                f"Initial active model: {initial.replace('/', '--')}/{MODEL} | Synthetic model context\n"
                "Start interactive session? [y/N]\n"
            ),
            "initial.txt": self._composer(initial),
            "connect.txt": f"{guest.CONNECT_TITLE}\nNo integrations available\n",
            "picker.txt": ClaudePickerTests.pane(rows),
            "picker-search.txt": ClaudePickerTests.pane(rows, guest.STOCK_MODEL_LABEL),
            "selected.txt": self._composer(target),
            "refusal.txt": f"Error: Synthetic slot {slot} refused.\n",
            AUDIT_NAME: "".join(json.dumps(item) + "\n" for item in guest.expected_attempts(target)),
        }
        for scope, current_slot in zip(guest.ROW_SCOPES, guest.AUDIT_SLOTS, strict=True):
            previews[f"search-{current_slot}.txt"] = ClaudePickerTests.pane((guest.ROWS[scope],), scope)
            previews[f"{current_slot}.audit.json"] = json.dumps({
                "slot": current_slot, "count": 2 if current_slot == slot else 0, "audit_failed": False,
            }) + "\n"
        for file, content in previews.items():
            (bundle / file).write_text(content, encoding="utf-8")

        identifiers = iter(f"{10 * index + role:064x}" for role in range(1, 9))
        placement = {role: next(identifiers) for role in ("pod", "launch_sha256", "worker", "infra", "chromium")}
        placement["relays"] = {scope: next(identifiers) for scope in guest.AUDIT_SLOTS}
        inventory = {
            "containers": sorted((placement["infra"], placement["chromium"])),
            "pods": [placement["pod"]], "volumes": ["oc-chrome", "oc-openai-home"], "secrets": [],
        }
        result = {"plan": plan, "placement": placement, "inventory": inventory}
        self._seal_bundle(bundle, result)
        return bundle, result

    def _matrix(self, root):
        return [self._bundle(root, name, index) for index, name in enumerate(guest.CASES, 1)]

    def test_matrix_rejects_crossed_and_reused_cases_and_missing_artifacts(self):
        with tempfile.TemporaryDirectory() as temporary:
            bundles = [bundle for bundle, _ in self._matrix(Path(temporary))]
            guest.verify_matrix(bundles)
            with self.assertRaisesRegex(ValueError, "reused"):
                guest.verify_matrix([bundles[0], bundles[0], bundles[2]])
            old_receipt = (bundles[1] / "outer-receipt.json").read_bytes()
            (bundles[1] / "outer-receipt.json").write_bytes((bundles[0] / "outer-receipt.json").read_bytes())
            with self.assertRaisesRegex(ValueError, "crossed"):
                guest.verify_matrix(bundles)
            (bundles[1] / "outer-receipt.json").write_bytes(old_receipt)
            (bundles[1] / "selected.txt").write_bytes(b"different trial")
            with self.assertRaisesRegex(ValueError, "artifact"):
                guest.verify_matrix(bundles)

    def test_matrix_rejects_semantically_wrong_plan_despite_matching_receipts(self):
        for field, value, message in (
            ("config_digest", CONFIG_DIGESTS["claude/personal"], "exact source, launch or stock"),
            ("baseline", guest.EMPTY_BASELINE | {"volumes": ["oc-home"]}, "fresh fixture baseline"),
        ):
            with self.subTest(field=field), tempfile.TemporaryDirectory() as temporary:
                matrix = self._matrix(Path(temporary))
                bundle, result = matrix[1]
                result["plan"][field] = value
                self._seal_bundle(bundle, result)
                with self.assertRaisesRegex(ValueError, message):
                    guest.verify_matrix([case for case, _ in matrix])

    def test_matrix_rejects_wrong_placement_or_legacy_home_despite_matching_receipts(self):
        for change, message in (
            ("alias", "aliased fixture case placement"),
            ("reused", "reused fixture case placement"),
            ("missing", "invalid fixture case placement"),
            ("legacy", "invalid fixture case retained inventory"),
        ):
            with self.subTest(change=change), tempfile.TemporaryDirectory() as temporary:
                matrix = self._matrix(Path(temporary))
                bundle, result = matrix[1]
                placement = result["placement"]
                if change == "alias":
                    placement["relays"]["claude--work"] = placement["worker"]
                elif change == "reused":
                    placement["worker"] = matrix[0][1]["placement"]["worker"]
                elif change == "missing":
                    del placement["worker"]
                else:
                    result["inventory"]["volumes"].insert(1, "oc-home")
                self._seal_bundle(bundle, result)
                with self.assertRaisesRegex(ValueError, message):
                    guest.verify_matrix([case for case, _ in matrix])

    def test_matrix_rejects_invalid_audit_despite_matching_receipts(self):
        for artifact, contents, message in (
            (
                "claude--personal.audit.json",
                [{"slot": "claude--personal", "count": 2, "audit_failed": True}],
                "unverified audit completion for claude--personal",
            ),
            (AUDIT_NAME, guest.expected_attempts("claude/work"), "unexpected authenticated inference attempts"),
        ):
            with self.subTest(artifact=artifact), tempfile.TemporaryDirectory() as temporary:
                matrix = self._matrix(Path(temporary))
                bundle, result = matrix[1]
                (bundle / artifact).write_text("".join(json.dumps(record) + "\n" for record in contents))
                self._seal_bundle(bundle, result)
                with self.assertRaisesRegex(RuntimeError, message):
                    guest.verify_matrix([case for case, _ in matrix])

    def test_matrix_rejects_wrong_pty_despite_matching_receipts(self):
        initial, _ = guest.CASES["claude-personal"]
        for artifact, contents in (
            ("confirmation.txt", "Initial active model: claude--personal/opal-v2\nStart interactive"),
            ("connect.txt", f"{guest.CONNECT_TITLE}\nAvailable integrations"),
            ("initial.txt", self._composer("claude/personal")),
            ("picker.txt", ClaudePickerTests.pane(tuple(guest.ROWS.values())[:-1])),
            ("picker-search.txt", ClaudePickerTests.pane(tuple(guest.ROWS.values()), "Search")),
            ("search-claude--work.txt", ClaudePickerTests.pane((guest.ROWS["claude/personal"],), "claude/work")),
            ("selected.txt", self._composer(initial)),
            ("refusal.txt", "Error: Synthetic slot claude--work refused.\n"),
        ):
            with self.subTest(artifact=artifact), tempfile.TemporaryDirectory() as temporary:
                matrix = self._matrix(Path(temporary))
                bundle, result = matrix[1]
                (bundle / artifact).write_text(contents)
                self._seal_bundle(bundle, result)
                with self.assertRaisesRegex(ValueError, artifact):
                    guest.verify_matrix([case for case, _ in matrix])
