"""Synthetic tests of the foreground OpenAI authorization boundary."""

from collections import deque
from dataclasses import replace
import io
import os
import select
import signal
import time
import traceback
import unittest
from unittest.mock import patch

from oc_openai.acceptance import run_attended
from oc_openai.cli import (
    MODEL, PROPOSAL_MARKER, ConnectionBinding, ConnectionStatus, Reason, RouteUnavailable, SavedProfile,
    Stage, StreamTerminal, WorkerEvidence, run,
)
from tests.fixtures.seccomp_profile import guard_real_accounts

setUpModule = guard_real_accounts


BINDING = ConnectionBinding("a" * 43, "b" * 43, MODEL, "personal", "e" * 43)
COMPLETE = WorkerEvidence(True, True, True, True)
CANARY = "private-fixture-content"
SIGN_IN_LINK = "http://127.0.0.1:12345/start/synthetic-browser-start"


class FakeTerminal:
    def __init__(self, *approvals, attended=True):
        self.interactive = attended
        self.approvals = deque(approvals)
        self.prompts = []
        self.output = []

    def attended(self):
        return self.interactive

    def write(self, message):
        self.output.append(message)

    error = write

    def confirm(self, message):
        self.prompts.append(message)
        answer = self.approvals.popleft()
        return answer() if callable(answer) else answer


class FakeBackend:
    def __init__(self):
        self.binding = BINDING
        self.response = PROPOSAL_MARKER
        self.evidence = COMPLETE
        self.calls = []
        self.revoked = True
        self.preflight_error = None
        self.browser_starts = 0
        self.browser_available = True
        self.local_status = ConnectionStatus((SavedProfile("personal", True),), "personal")

    def connection(self):
        return self.binding

    def propose(self, approval):
        self.calls.append(("inference", approval))
        if isinstance(self.response, BaseException):
            raise self.response
        return self.response

    def prove(self, approval):
        self.calls.append(("proof", approval))
        return self.evidence

    def connect(self, label, *, handoff=None):
        self.calls.append(("connect", label))
        if handoff is not None:
            handoff(SIGN_IN_LINK, self.open_browser)

    def open_browser(self):
        self.browser_starts += 1
        return self.browser_available

    def active_label(self):
        return self.status().active

    def status(self):
        return self.local_status

    def select(self, label):
        self.calls.append(("select", label))

    def require_acceptance(self, proposal):
        if self.preflight_error is not None:
            raise self.preflight_error

    def disconnect(self):
        self.calls.append(("disconnect", None))
        return self.revoked


class OpenAICommandTests(unittest.TestCase):
    def setUp(self):
        self.backend = FakeBackend()

    def call(self, terminal, *args):
        return run(args, terminal=terminal, backend_factory=lambda: self.backend)

    def test_second_confirmation_authorizes_exactly_one_proof_and_pins_both_stages(self):
        def first():
            self.assertEqual(self.backend.calls, [])
            return True

        def second():
            self.assertEqual([kind for kind, _ in self.backend.calls], ["inference"])
            return True

        terminal = FakeTerminal(first, second)
        self.assertEqual(run_attended(terminal, backend_factory=lambda: self.backend), 0)
        self.assertEqual([kind for kind, _ in self.backend.calls], ["inference", "proof"])
        (_, request), (_, proof) = self.backend.calls
        self.assertEqual((request.stage, proof.stage), (Stage.ORCHESTRATOR, Stage.WORKER))
        self.assertEqual(request.run_id, proof.run_id)
        self.assertEqual(request.connection, BINDING)
        self.assertEqual(proof.connection, BINDING)
        self.assertEqual(len(terminal.prompts), 2)
        output = "\n".join(terminal.output)
        self.assertNotIn(BINDING.registration_id, output)
        self.assertEqual(output.count("Active registration: personal."), 2)
        self.assertIn("922,000 input and 128,000 output", output)
        self.assertIn("1,844,000 input and 256,000 output", output)
        self.assertEqual(output.count("There is no verified hard spending cap."), 2)
        self.assertEqual(output.count("API-key fallback is disabled."), 2)
        self.assertIn("OpenAI-provided encrypted", output)

    def test_declines_at_each_stage(self):
        for approvals, effects in [((False,), []), ((True, False), ["inference"])]:
            with self.subTest(approvals=approvals):
                self.backend.calls.clear()
                terminal = FakeTerminal(*approvals)
                self.assertEqual(run_attended(terminal, backend_factory=lambda: self.backend), 1)
                self.assertEqual([kind for kind, _ in self.backend.calls], effects)

    def test_connection_change_during_each_approval_voids_it(self):
        changes = (
            replace(BINDING, generation="c" * 43),
            replace(BINDING, registration_id="d" * 43),
            replace(BINDING, model="other-model"),
            replace(BINDING, label="work"),
            replace(BINDING, selection_epoch="f" * 43),
            None,
        )
        for target, effects in [(1, []), (2, ["inference"])]:
            for binding in changes:
                with self.subTest(stage=target, binding=binding):
                    self.backend.binding = BINDING
                    self.backend.calls.clear()

                    def reconnect():
                        self.backend.binding = binding
                        return True

                    approvals = (reconnect,) if target == 1 else (True, reconnect)
                    terminal = FakeTerminal(*approvals)
                    self.assertEqual(run_attended(terminal, backend_factory=lambda: self.backend), 1)
                    self.assertEqual([kind for kind, _ in self.backend.calls], effects)

    def test_missing_terminal_or_invalid_arguments_never_construct_backend(self):
        def forbidden_factory():
            self.fail("invalid invocation constructed a backend")

        for argv in [
            ("accept",), ("connect", "personal"), ("connect",), ("connect", "../outside"),
            ("select", "personal", "extra"), ("select", "\x1b[31m"), ("status", "--debug"), (),
            ("unsupported",),
        ]:
            with self.subTest(argv=argv):
                terminal = FakeTerminal(attended=argv == ("accept",))
                self.assertEqual(run(argv, terminal=terminal, backend_factory=forbidden_factory), 2)

    def test_rejects_wrong_response_and_redacts_route_failures(self):
        for response, result in [
            (PROPOSAL_MARKER + "\n", 1),
            (CANARY, 1),
            (RuntimeError(CANARY), 1),
            (RouteUnavailable(CANARY), 1),
            (KeyboardInterrupt(), 130),
        ]:
            with self.subTest(response=response):
                self.backend.calls.clear()
                self.backend.response = response
                terminal = FakeTerminal(True)
                self.assertEqual(run_attended(terminal, backend_factory=lambda: self.backend), result)
                self.assertEqual([kind for kind, _ in self.backend.calls], ["inference"])
                self.assertEqual(len(terminal.prompts), 1)
                self.assertNotIn(CANARY, "\n".join(terminal.output))

    def test_all_worker_receipts_required_even_after_a_valid_proposal(self):
        for field in vars(COMPLETE):
            with self.subTest(field=field):
                self.backend.evidence = replace(COMPLETE, **{field: False})
                terminal = FakeTerminal(True, True)
                self.assertEqual(run_attended(terminal, backend_factory=lambda: self.backend), 1)
                self.assertNotIn("completed the scratch-file proof", "\n".join(terminal.output))

    def test_connect_status_disconnect_have_no_inference(self):
        terminal = FakeTerminal(False)
        self.assertEqual(self.call(terminal, "connect", "work"), 1)
        self.assertEqual(self.backend.calls, [])
        terminal = FakeTerminal(True)
        for args in (("connect", "work"), ("select", "work"), ("status",), ("disconnect",)):
            self.assertEqual(self.call(terminal, *args), 0)
        self.assertEqual(self.backend.calls, [("connect", "work"), ("select", "work"), ("disconnect", None)])
        self.backend.revoked = False
        self.assertEqual(self.call(terminal, "disconnect"), 1)
        self.assertIn("Remote revocation could not be confirmed", "\n".join(terminal.output))
        self.assertNotIn(BINDING.registration_id, "\n".join(terminal.output))
        disclosure = "\n".join(terminal.output)
        for fact in (
            "Active registration: personal.", "Continue with ChatGPT for registration work",
            "installation's identifier", "verified account identity and provider tokens",
            "attempts revocation with OpenAI", "registration labels and IDs", "numeric usage accounting",
            "only after separate authorization",
        ):
            self.assertIn(fact, disclosure)

    def test_manual_link_instructions_precede_consent_and_only_manual_skips_browser(self):
        terminal = FakeTerminal()

        def approve():
            self.assertIn("copy the sign-in link", "\n".join(terminal.output))
            self.assertIn("Keep this terminal open", "\n".join(terminal.output))
            self.assertNotIn(SIGN_IN_LINK, "\n".join(terminal.output))
            self.assertFalse(self.backend.calls)
            return True

        terminal.approvals.append(approve)
        self.assertEqual(self.call(terminal, "connect", "work", "--no-browser"), 0)
        self.assertIn(SIGN_IN_LINK, "\n".join(terminal.output))
        self.assertEqual(self.backend.browser_starts, 0)

        self.backend.browser_available = False
        terminal = FakeTerminal(True)
        self.assertEqual(self.call(terminal, "connect", "work"), 0)
        output = "\n".join(terminal.output)
        self.assertLess(output.index(SIGN_IN_LINK), output.index("Could not open a browser. Copy the link above into the browser you want to use."))
        self.assertEqual(self.backend.browser_starts, 1)

    def test_auto_open_browser_shows_signin_link_and_600s_end_time_window(self):
        from oc_openai import connection as conn_mod
        from oc_providers import signin_ui

        self.assertEqual(signin_ui.SIGNIN_TIMEOUT_SECONDS, 600)
        self.assertEqual(conn_mod.CONNECT_SECONDS, 600)
        self.backend.browser_available = True
        terminal = FakeTerminal(True)
        prev_tz = os.environ.get("TZ")
        try:
            os.environ["TZ"] = "UTC"
            time.tzset()
            with patch.object(signin_ui.time, "time", return_value=1_700_000_000.0):
                self.assertEqual(self.call(terminal, "connect", "work"), 0)
        finally:
            if prev_tz is None:
                os.environ.pop("TZ", None)
            else:
                os.environ["TZ"] = prev_tz
            time.tzset()

        output = "\n".join(terminal.output)
        self.assertEqual(self.backend.browser_starts, 1)
        self.assertIn(SIGN_IN_LINK, output)
        self.assertIn("Valid for 10 minutes (until 22:23 UTC).", output)
        self.assertNotIn(signin_ui.OPENER_FALLBACK_LINE, output)

    def test_lost_foreground_prevents_link_presentation_and_browser_start(self):
        terminal = FakeTerminal()

        def lose_foreground():
            terminal.interactive = False
            return True

        terminal.approvals.append(lose_foreground)
        self.assertEqual(self.call(terminal, "connect", "work"), 1)
        self.assertNotIn(SIGN_IN_LINK, "\n".join(terminal.output))
        self.assertEqual(self.backend.browser_starts, 0)

    def test_status_reports_local_connection_without_model_qualification(self):
        self.backend.binding = replace(BINDING, model="unqualified-model")
        self.backend.local_status = ConnectionStatus(
            (SavedProfile("personal", True), SavedProfile("work", False)), "personal",
        )
        terminal = FakeTerminal()
        self.assertEqual(self.call(terminal, "status"), 0)
        self.assertEqual(terminal.output, ["personal (saved, not checked, active)", "work (disconnected)"])
        self.assertEqual(self.backend.calls, [])
        self.backend.local_status = ConnectionStatus((), None)
        self.assertEqual(self.call(terminal, "status"), 0)
        self.assertEqual(terminal.output[-1], "No ChatGPT registrations are saved.")

    def test_status_refuses_untrusted_label_text(self):
        self.backend.local_status = ConnectionStatus((SavedProfile(CANARY + "\x1b[2J", True),), None)
        terminal = FakeTerminal()
        self.assertEqual(self.call(terminal, "status"), 1)
        self.assertNotIn(CANARY, "\n".join(terminal.output))

    def test_status_marks_revocation_uncertainty_per_label_including_unpublished(self):
        self.backend.local_status = ConnectionStatus((
            SavedProfile("personal", True),
            SavedProfile("work", False, True),
            SavedProfile("pending", False, True, False),
        ), "personal")
        terminal = FakeTerminal()
        self.assertEqual(self.call(terminal, "status"), 0)
        self.assertEqual(terminal.output, [
            "personal (saved, not checked, active)",
            "work (disconnected, remote revocation unconfirmed)",
            "pending (sign-in incomplete, remote revocation unconfirmed)",
        ])

    def test_placement_failure_precedes_both_prompts_and_all_effects(self):
        self.backend.preflight_error = RouteUnavailable(Reason.PLACEMENT)
        terminal = FakeTerminal()
        self.assertEqual(run_attended(terminal, backend_factory=lambda: self.backend), 1)
        self.assertEqual(terminal.prompts, [])
        self.assertEqual(self.backend.calls, [])
        self.assertIn("managed worker prerequisites", terminal.output[0])

    def test_unavailable_diagnostics_are_projected_from_fixed_reasons(self):
        terminal = FakeTerminal(True)
        self.backend.response = RouteUnavailable(Reason.EXPOSURE)
        self.assertEqual(run_attended(terminal, backend_factory=lambda: self.backend), 1)
        self.assertIn("Further inference is suspended.", "\n".join(terminal.output))

    def test_terminal_rejects_eof_partial_approval_and_extra_input(self):
        cases = (b"", b"\n", b"n\n", b"no\n", b"yes", b"yes please\n", b"y\n", b"Y\n", b"YeS\n")
        for source in cases:
            with self.subTest(source=source):
                read_fd, write_fd = os.pipe()
                os.write(write_fd, source)
                os.close(write_fd)
                with os.fdopen(read_fd) as reader:
                    terminal = StreamTerminal(reader, io.StringIO(), io.StringIO())
                    with patch.object(terminal, "attended", return_value=True), patch("oc_openai.cli.termios.tcflush"):
                        self.assertEqual(terminal.confirm("Approve?"), source.lower() in (b"y\n", b"yes\n"))
                        self.assertEqual(terminal.writer.getvalue(), "Approve? [y/N]\n")

    def test_controlling_foreground_tty_is_required_and_typeahead_cannot_approve_stage_two(self):
        other_master, other_slave = os.openpty()
        master, slave = os.openpty()
        child = os.fork()
        if child == 0:
            os.login_tty(slave)
            result = 1
            stdin = os.fdopen(os.dup(0))
            stdout = os.fdopen(os.dup(1), "w")
            stderr = os.fdopen(os.dup(2), "w", buffering=1)
            try:
                terminal = StreamTerminal(stdin, stdout, stderr)
                if not terminal.attended():
                    raise RuntimeError("expected controlling terminal to be attended")
                with os.fdopen(master) as master_side:
                    if StreamTerminal(master_side, stdout, stderr).attended():
                        raise RuntimeError("master stdin must not be attended")
                    if StreamTerminal(stdin, master_side, stderr).attended():
                        raise RuntimeError("master stdout must not be attended")
                with os.fdopen(other_slave) as other:
                    if StreamTerminal(stdin, other, stderr).attended():
                        raise RuntimeError("foreign tty stdout must not be attended")
                    if StreamTerminal(other, other, stderr).attended():
                        raise RuntimeError("foreign tty must not be attended")
                for detach in (os.setsid, lambda: os.setpgid(0, 0)):
                    subchild = os.fork()
                    if subchild == 0:
                        detach()
                        os._exit(1 if terminal.attended() else 0)
                    if os.waitpid(subchild, 0)[1] != 0:
                        raise RuntimeError("detached child reported attended")
                first = terminal.confirm("First?")
                second = terminal.confirm("Second?")
                terminal.write(f"Approvals: {first} {second}")
                third = terminal.confirm("Overlong?")
                queued = bool(select.select([stdin], [], [], 0)[0])
                terminal.write(f"Overlong approval: {third}, queued input: {queued}")
                result = 0
            except BaseException:
                traceback.print_exc(file=stderr)
            finally:
                os._exit(result)

        os.close(slave)
        os.close(other_slave)
        output = bytearray()

        def receive(marker):
            deadline = time.monotonic() + 3
            while marker not in output:
                ready, _, _ = select.select([master], [], [], max(0, deadline - time.monotonic()))
                self.assertTrue(ready, output)
                try:
                    chunk = os.read(master, 4096)
                except OSError:
                    chunk = b""
                self.assertTrue(chunk, output)
                output.extend(chunk)

        reaped = False
        try:
            receive(b"First? [y/N]")
            os.write(master, b"Y\nyes\n")
            receive(b"Second? [y/N]")
            os.write(master, b"\n")
            receive(b"Approvals: True False")
            receive(b"Overlong? [y/N]")
            os.write(master, b"yes and extra input\n")
            receive(b"Overlong approval: False, queued input: False")
            _, status = os.waitpid(child, 0)
            reaped = True
            self.assertEqual(os.waitstatus_to_exitcode(status), 0)
        finally:
            os.close(master)
            os.close(other_master)
            if not reaped and not os.waitpid(child, os.WNOHANG)[0]:
                os.kill(child, signal.SIGKILL)
                os.waitpid(child, 0)


class OrdinaryHoldRecoveryCliTests(unittest.TestCase):
    def test_status_displays_hold_reason_and_recover_hold_cli_guards(self):
        from pathlib import Path
        from oc_providers.ordinary_holds import OrdinaryHoldError, OrdinaryHoldRecord, RecoveryPlan

        backend = FakeBackend()
        backend.local_status = ConnectionStatus(
            (SavedProfile("work", True, hold_reason="overage_hold"), SavedProfile("other", False)),
            "work",
        )
        term = FakeTerminal(attended=True)
        self.assertEqual(run(["status"], terminal=term, backend_factory=lambda: backend), 0)
        self.assertTrue(any("work (saved, not checked, active, held (overage_hold))" in line for line in term.output))
        backend.local_status = ConnectionStatus((SavedProfile("other", False),), None)
        term_inact = FakeTerminal(attended=True)
        self.assertEqual(run(["status"], terminal=term_inact, backend_factory=lambda: backend), 0)
        self.assertTrue(any("No saved registration is active." in line for line in term_inact.output))

        # Usage errors and unattended refusal.
        term_bad = FakeTerminal(attended=True)
        self.assertEqual(run(["recover-hold"], terminal=term_bad, backend_factory=lambda: backend), 2)
        self.assertEqual(run(["recover-hold", "a", "b"], terminal=term_bad, backend_factory=lambda: backend), 2)
        term_unatt = FakeTerminal(attended=False)
        self.assertEqual(run(["recover-hold", "work"], terminal=term_unatt, backend_factory=lambda: backend), 2)
        self.assertTrue(any("attended workstation terminal" in line for line in term_unatt.output))

        # Missing recovery methods on backend.
        term_nosup = FakeTerminal(attended=True)
        self.assertEqual(run(["recover-hold", "work"], terminal=term_nosup, backend_factory=lambda: backend), 1)

        # Clean (no hold) -> exit 0.
        backend.prepare_ordinary_hold_recovery = lambda label: None
        backend.execute_ordinary_hold_recovery = lambda plan: "archived.json"
        term_none = FakeTerminal(attended=True)
        self.assertEqual(run(["recover-hold", "work"], terminal=term_none, backend_factory=lambda: backend), 0)
        self.assertTrue(any("No ordinary hold is active" in line for line in term_none.output))

        # Error from prepare (e.g. active session present) -> exit 1.
        def _active_err(_label):
            raise OrdinaryHoldError("active_session_present", "Active session holds this account.")
        backend.prepare_ordinary_hold_recovery = _active_err
        term_err = FakeTerminal(attended=True)
        self.assertEqual(run(["recover-hold", "work"], terminal=term_err, backend_factory=lambda: backend), 1)
        self.assertTrue(any("Active session holds this account" in line for line in term_err.output))

        # Confirmed False -> cancelled (exit 1) without executing recovery.
        rec = OrdinaryHoldRecord(
            provider="openai", account_key="b" * 64, reason="overage_hold",
            created_at_unix=1_700_000_000, launch_id="1" * 32, slot_live_id="2" * 32,
            operation_id="3" * 32, model="gpt-5.4", worst_case_input=100,
            worst_case_output=100, worst_case_units=200, observed_input=950_000,
            observed_output=10_000, consecutive_missing_usage=0,
        )
        plan = RecoveryPlan(
            provider="openai", account_key="b" * 64, affected_labels=("work", "backup"),
            reason="overage_hold", hold_id="a" * 12, snapshot_digest="d" * 64,
            hold_record=rec, dead_pending=(), corrupt_detail="",
        )
        executed = []
        backend.prepare_ordinary_hold_recovery = lambda _label: plan
        backend.execute_ordinary_hold_recovery = lambda p: (executed.append(p), "1700000001-aaaaaaaaaaaa-12345678.json")[1]

        term_no = FakeTerminal(False, attended=True)
        self.assertEqual(run(["recover-hold", "work"], terminal=term_no, backend_factory=lambda: backend), 1)
        self.assertEqual(executed, [])
        self.assertTrue(any("backup" in line for line in term_no.output))

        # Confirmed True -> executes recovery and prints archive filename.
        term_yes = FakeTerminal(True, attended=True)
        self.assertEqual(run(["recover-hold", "work"], terminal=term_yes, backend_factory=lambda: backend), 0)
        self.assertEqual(len(executed), 1)
        self.assertTrue(any("1700000001-aaaaaaaaaaaa-12345678.json" in line for line in term_yes.output))

        # Error during execute (e.g., TOCTOU change) -> exit 1; OSError on prepare/execute -> clear message (exit 1).
        def _exec_err(_plan):
            raise OrdinaryHoldError("hold_changed_during_recovery", "Hold changed.")
        backend.execute_ordinary_hold_recovery = _exec_err
        term_xerr = FakeTerminal(True, attended=True)
        self.assertEqual(run(["recover-hold", "work"], terminal=term_xerr, backend_factory=lambda: backend), 1)
        self.assertTrue(any("Hold changed" in line for line in term_xerr.output))

        def _exec_oserr(_plan):
            raise OSError("disk full")
        backend.execute_ordinary_hold_recovery = _exec_oserr
        term_oserr = FakeTerminal(True, attended=True)
        self.assertEqual(run(["recover-hold", "work"], terminal=term_oserr, backend_factory=lambda: backend), 1)
        self.assertTrue(any("storage error" in line and "not be fully cleared" in line for line in term_oserr.output))

        def _prep_oserr(_label):
            raise OSError("io error")
        backend.prepare_ordinary_hold_recovery = _prep_oserr
        term_poserr = FakeTerminal(attended=True)
        self.assertEqual(run(["recover-hold", "work"], terminal=term_poserr, backend_factory=lambda: backend), 1)
        self.assertTrue(any("nothing was cleared" in line for line in term_poserr.output))

        # Recovery plan with dead pending + corrupt_detail (hold_record=None).
        from oc_providers.ordinary_holds import PendingSendEntry
        dead_entry = PendingSendEntry(
            operation_id="4" * 32, launch_id="5" * 32, slot_live_id="6" * 32,
            model="gpt-5.4", worst_case_input=10, worst_case_output=10,
            worst_case_units=20, created_at_unix=1_700_000_000,
        )
        plan_corrupt = RecoveryPlan(
            provider="openai", account_key="b" * 64, affected_labels=("work",),
            reason="ordinary_hold_corrupt", hold_id="corrupt", snapshot_digest="d" * 64,
            hold_record=None, dead_pending=(dead_entry,), corrupt_detail="ordinary-hold.json: bad json",
        )
        backend.prepare_ordinary_hold_recovery = lambda _label: plan_corrupt
        backend.execute_ordinary_hold_recovery = lambda _p: "corrupt-archive.json"
        term_corrupt = FakeTerminal(True, attended=True)
        self.assertEqual(run(["recover-hold", "work"], terminal=term_corrupt, backend_factory=lambda: backend), 0)
        self.assertTrue(any("Unsettled dead pending send(s): 1" in line for line in term_corrupt.output))
        self.assertTrue(any("Damaged hold record detail:" in line for line in term_corrupt.output))

        # Real ProfileBackend end-to-end recover-hold (connected + disconnected label).
        import pwd
        import tempfile
        from oc_openai.connection import Connection, PhysicalHost
        from oc_openai.profile_backend import ProfileBackend
        from test_openai_connection import FixtureBrowser, FixtureTransport, FixtureVerifier
        from oc_providers.ordinary_holds import PendingSendEntry

        home = Path(pwd.getpwuid(os.getuid()).pw_dir).resolve(strict=True)
        with tempfile.TemporaryDirectory(dir=home) as td:
            root = Path(td)
            os.chmod(root, 0o700)
            host = PhysicalHost("a" * 64, "11111111-2222-3333-4444-555555555555")
            verifier = FixtureVerifier()
            transport = FixtureTransport()
            client_counter = [0]

            def _next_browser():
                client_counter[0] += 1
                b = FixtureBrowser()
                b.client = f"oaiapp_cli-{client_counter[0]}"
                return b

            with patch("oc_openai.connection._open_host_browser", side_effect=AssertionError("browser")):
                real_backend = ProfileBackend(
                    root / "openai",
                    connection=lambda d: Connection(
                        d, transport=transport, verifier=verifier,
                        browser=_next_browser(), host_probe=lambda: host,
                    ),
                )
                real_backend.connect("work")
                real_backend.connect("backup")
                acct_key, affected_labels = real_backend.resolve_saved_account_key("work")
                self.assertEqual(affected_labels, ("openai/backup", "openai/work"))
                store = real_backend.ordinary_hold_store()
                live = store.acquire_live_slot(acct_key, slot_live_id="f" * 32)
                try:
                    with store.write_fence(acct_key) as acct:
                        store.record_pending_send_locked(
                            acct,
                            PendingSendEntry(
                                operation_id="e" * 32, launch_id="d" * 32, slot_live_id="f" * 32,
                                model="gpt-5.4", worst_case_input=50, worst_case_output=50,
                                worst_case_units=100, created_at_unix=1_700_000_000,
                            ),
                        )
                    hold_rec = OrdinaryHoldRecord(
                        provider="openai", account_key=acct_key, reason="overage_hold",
                        created_at_unix=1_700_000_001, launch_id="d" * 32, slot_live_id="f" * 32,
                        operation_id="e" * 32, model="gpt-5.4", worst_case_input=50,
                        worst_case_output=50, worst_case_units=100, observed_input=950_000,
                        observed_output=10_000, consecutive_missing_usage=0,
                    )
                    store.settle_pending_send(
                        acct_key, operation_id="e" * 32, settlement_outcome="overage_hold",
                        hold_on_ambiguity=False, hold_record=hold_rec,
                    )
                finally:
                    store.release_live_slot_clean(live)

                # Status shows both same-account labels held!
                st_term = FakeTerminal(attended=True)
                self.assertEqual(run(["status"], terminal=st_term, backend_factory=lambda: real_backend), 0)
                self.assertTrue(any("work" in l and "held (overage_hold)" in l for l in st_term.output))
                self.assertTrue(any("backup" in l and "held (overage_hold)" in l for l in st_term.output))

                # Disconnect work -> recover-hold on disconnected label still works!
                real_backend.select("work")
                real_backend.disconnect()
                rec_term = FakeTerminal(True, attended=True)
                self.assertEqual(run(["recover-hold", "work"], terminal=rec_term, backend_factory=lambda: real_backend), 0)
                self.assertFalse(store.inspect_account(acct_key).held)

                # Unknown label fails cleanly.
                unk_term = FakeTerminal(True, attended=True)
                self.assertEqual(run(["recover-hold", "nonexistent"], terminal=unk_term, backend_factory=lambda: real_backend), 1)


class VerifyAndStatusHonestyTests(unittest.TestCase):
    def setUp(self) -> None:
        from pathlib import Path
        import pwd
        import tempfile

        home = Path(pwd.getpwuid(os.getuid()).pw_dir).resolve(strict=True)
        self._tmp = tempfile.TemporaryDirectory(dir=home)
        self.state = Path(self._tmp.name)
        os.chmod(self.state, 0o700)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    @staticmethod
    def _write_state(state_dir, record: dict) -> None:
        from oc_openai.connection import Connection

        state_dir.mkdir(parents=True, exist_ok=True)
        os.chmod(state_dir, 0o700)
        conn = Connection(state_dir)
        with conn._store.locked(create=True) as directory:
            conn._store.write(directory, record)

    def test_no_acceptance_run_in_any_cli_message_and_distinct_expired_vs_changed(self):
        from oc_openai import cli
        from oc_openai.cli import PYJWT_INSTALL_CMD, report_failure

        with patch.object(cli, "pyjwt_crypto_missing", return_value=False):
            for reason in Reason:
                term = FakeTerminal()
                rc = report_failure(term, RouteUnavailable(reason, label="personal"))
                self.assertEqual(rc, 1)
                self.assertNotIn("acceptance run", "\n".join(term.output).lower())

            term_exp = FakeTerminal()
            report_failure(term_exp, RouteUnavailable(Reason.SIGN_IN_EXPIRED, label="personal"))
            self.assertEqual(
                term_exp.output,
                ["Your ChatGPT sign-in has expired. Sign in again: oc-sandbox openai connect personal"],
            )

            term_chg = FakeTerminal()
            report_failure(term_chg, RouteUnavailable(Reason.CONNECTION_CHANGED, label="personal"))
            self.assertEqual(term_chg.output, ["The selected ChatGPT connection changed. Re-run the command."])

            term_pyjwt = FakeTerminal()
            report_failure(term_pyjwt, RouteUnavailable(Reason.PYJWT_REQUIRED))
            self.assertIn(PYJWT_INSTALL_CMD, term_pyjwt.output[0])

            term_scope = FakeTerminal()
            report_failure(term_scope, RouteUnavailable(Reason.ROUTE_SCOPE, label="personal"))
            self.assertIn("oc-sandbox openai connect personal", term_scope.output[0])

            term_hold = FakeTerminal()
            report_failure(term_hold, RouteUnavailable(Reason.ORDINARY_HOLD, label="personal", recoverable=True))
            self.assertIn("oc-sandbox openai recover-hold personal", term_hold.output[0])

            term_hold_unrec = FakeTerminal()
            report_failure(term_hold_unrec, RouteUnavailable(Reason.ORDINARY_HOLD, label="personal", recoverable=False))
            self.assertIn("host storage inspection", term_hold_unrec.output[0])

        with patch.object(cli, "pyjwt_crypto_missing", return_value=True):
            term_exp_missing = FakeTerminal()
            report_failure(term_exp_missing, RouteUnavailable(Reason.SIGN_IN_EXPIRED, label="personal"))
            self.assertIn(PYJWT_INSTALL_CMD, term_exp_missing.output[0])

    def test_pyjwt_crypto_missing_checks_usable_id_token_library(self):
        from oc_openai import cli, connection
        from oc_openai.cli import PYJWT_INSTALL_CMD, append_pyjwt_hint
        from oc_openai.connection import ConnectionError as OpenAIConnectionError

        with patch.object(connection, "_usable_id_token_library", side_effect=OpenAIConnectionError("openai_jose_prerequisite_missing")):
            self.assertTrue(cli.pyjwt_crypto_missing())
            self.assertIn(PYJWT_INSTALL_CMD, append_pyjwt_hint("Sign in again"))
        with patch.object(connection, "_usable_id_token_library", return_value=object()):
            self.assertFalse(cli.pyjwt_crypto_missing())
            self.assertEqual(append_pyjwt_hint("Sign in again"), "Sign in again")

    def test_verify_refuses_missing_subject_and_ordinary_hold_like_launch(self):
        from oc_openai import live
        from oc_openai.connection import Connection
        from oc_openai.profile_backend import ProfileBackend
        from oc_openai.profiles import Profile
        from oc_providers.ordinary_holds import (
            AccountHoldInspection,
            OrdinaryHoldError,
            OrdinaryHoldLockBusyError,
        )

        conn_dir = self.state / "conn_no_sub"
        self._write_state(conn_dir, {
            "version": 1,
            "generation": "gen-1",
            "profile": "prof-1",
            "client": "client-1",
            "tokens": {"access": "tok", "refresh": "ref", "expiry": 4_000_000_000.0},
        })
        conn = Connection(conn_dir, clock=lambda: 1_700_000_000.0)
        wb = live.WorkstationBackend(conn, None, label="personal", selection_epoch="e" * 43, placement_qualified=True)
        with self.assertRaises(RouteUnavailable) as caught:
            wb.verify()
        self.assertIs(caught.exception.reason, Reason.SIGN_IN_EXPIRED)
        self.assertEqual(caught.exception.label, "personal")

        backend = ProfileBackend(self.state, reviewed=True)
        unpublished = Profile(
            label="personal", directory=conn_dir, host_id="h1", epoch="e" * 43, client_id=None, retiring=False,
        )
        with patch.object(backend.profiles, "selected", return_value=unpublished):
            with self.assertRaises(RouteUnavailable) as caught_unpub:
                backend.verify()
            self.assertIs(caught_unpub.exception.reason, Reason.SIGN_IN_EXPIRED)
            self.assertEqual(caught_unpub.exception.label, "personal")

        conn_with_sub_dir = self.state / "conn_sub"
        self._write_state(conn_with_sub_dir, {
            "version": 1,
            "generation": "gen-1",
            "profile": "prof-1",
            "client": "client-1",
            "subject": "acct-subject-1",
            "tokens": {"access": "tok", "refresh": "ref", "expiry": 4_000_000_000.0},
        })
        published = Profile(
            label="personal", directory=conn_with_sub_dir, host_id="h1", epoch="e" * 43,
            client_id="client-1", retiring=False,
        )
        models_called = False

        class _NoNetConnection(Connection):
            def models(self, binding, **kwargs):
                nonlocal models_called
                models_called = True
                return ("gpt-5",)

        backend_hold = ProfileBackend(self.state, connection=_NoNetConnection, reviewed=True)
        held_insp = AccountHoldInspection(
            held=True, reason="overage_hold", digest="abc123456789", recoverable=True, detail="overage",
        )
        with patch.object(backend_hold.profiles, "selected", return_value=published):
            with patch.object(backend_hold._ordinary_holds, "inspect_account", return_value=held_insp):
                with self.assertRaises(RouteUnavailable) as caught_hold:
                    backend_hold.verify()
            self.assertIs(caught_hold.exception.reason, Reason.ORDINARY_HOLD)
            self.assertEqual(caught_hold.exception.label, "personal")
            self.assertTrue(caught_hold.exception.recoverable)
            self.assertFalse(models_called)

            with patch.object(backend_hold._ordinary_holds, "inspect_account", side_effect=OrdinaryHoldLockBusyError("busy")):
                with self.assertRaises(RouteUnavailable) as caught_busy:
                    backend_hold.verify()
            self.assertIs(caught_busy.exception.reason, Reason.HOLD_LOCK_BUSY)

            with patch.object(backend_hold._ordinary_holds, "inspect_account", side_effect=OrdinaryHoldError("corrupt", "bad")):
                with self.assertRaises(RouteUnavailable) as caught_err:
                    backend_hold.verify()
            self.assertIs(caught_err.exception.reason, Reason.ORDINARY_HOLD)
            self.assertFalse(caught_err.exception.recoverable)

            clear_insp = AccountHoldInspection(held=False, reason="", digest="", recoverable=False, detail="")
            with patch.object(backend_hold._ordinary_holds, "inspect_account", return_value=clear_insp):
                res = backend_hold.verify()
            self.assertTrue(models_called)
            self.assertEqual(res.label, "personal")
            self.assertEqual(res.models, ("gpt-5",))

    def test_status_shows_last_renewed_date_locally_without_contacting_openai(self):
        import time
        from oc_openai.connection import Connection
        from oc_openai.connection_state import _valid_record

        legacy_dir = self.state / "legacy"
        self._write_state(legacy_dir, {
            "version": 1,
            "generation": "gen-1",
            "profile": "prof-1",
            "client": "client-1",
            "tokens": {"access": "tok", "refresh": "ref", "expiry": 1764028800.0},
        })
        legacy_conn = Connection(legacy_dir, transport=object(), clock=lambda: 1764025200.0)
        # Legacy records without renewed_at must return None (never the future expiry date).
        self.assertIsNone(legacy_conn.saved_renewed_date())

        renewed_dir = self.state / "renewed"
        renewed_ts = 1764027000
        rec = {
            "version": 1,
            "generation": "gen-2",
            "profile": "prof-2",
            "client": "client-2",
            "tokens": {
                "access": "tok",
                "refresh": "ref",
                "renewed_at": renewed_ts,
                "expiry": 1764030600.0,
            },
        }
        self.assertTrue(_valid_record(rec))
        self._write_state(renewed_dir, rec)
        renewed_conn = Connection(renewed_dir, transport=object(), clock=lambda: float(renewed_ts))
        expected_local_date = time.strftime("%Y-%m-%d", time.localtime(renewed_ts))
        self.assertEqual(renewed_conn.saved_renewed_date(), expected_local_date)

        disconn_dir = self.state / "disconn"
        self._write_state(disconn_dir, {"version": 1, "generation": "gen-3", "profile": "prof-3"})
        self.assertIsNone(Connection(disconn_dir, transport=object()).saved_renewed_date())

        term = FakeTerminal()
        backend = FakeBackend()
        backend.local_status = ConnectionStatus(
            (
                SavedProfile("personal", True, last_renewed_date="2025-11-24"),
                SavedProfile("work", True, last_renewed_date=None),
            ),
            "personal",
        )
        self.assertEqual(run(["status"], terminal=term, backend_factory=lambda: backend), 0)
        self.assertEqual(
            term.output,
            [
                "personal (saved, last renewed on 2025-11-24, active)",
                "work (saved, not checked)",
            ],
        )
        self.assertNotIn("connected", "\n".join(term.output))

        term_bad = FakeTerminal()
        backend.local_status = ConnectionStatus(
            (SavedProfile("personal", True, last_renewed_date="2025-11-24\x1b[31m"),), "personal",
        )
        self.assertEqual(run(["status"], terminal=term_bad, backend_factory=lambda: backend), 1)

    def test_docs_include_fedora_scoped_pyjwt_install_command(self):
        from pathlib import Path
        from oc_openai.cli import PYJWT_INSTALL_CMD

        root = Path(__file__).resolve().parent.parent
        for rel in ("docs/openai-acceptance.md", "README.md"):
            with self.subTest(doc=rel):
                self.assertIn(PYJWT_INSTALL_CMD, (root / rel).read_text(encoding="utf-8"))

    def test_connect_timeout_ctrl_c_and_unfinished_sign_in_messages(self):
        from oc_openai import cli
        from oc_openai.profile_backend import ProfileBackend
        from oc_openai.profiles import Profile

        class _TimeoutBackend(FakeBackend):
            def connect(self, label, *, handoff=None):
                raise RouteUnavailable(Reason.SIGN_IN_TIMED_OUT, label=label)

        term_to = FakeTerminal(True, attended=True)
        self.assertEqual(run(["connect", "personal"], terminal=term_to, backend_factory=_TimeoutBackend), 1)
        self.assertIn("ChatGPT sign-in timed out. Start again: oc-sandbox openai connect personal", term_to.output)

        class _InterruptBackend(FakeBackend):
            def connect(self, label, *, handoff=None):
                raise KeyboardInterrupt

        term_int = FakeTerminal(True, attended=True)
        self.assertEqual(run(["connect", "personal"], terminal=term_int, backend_factory=_InterruptBackend), 130)
        self.assertIn("ChatGPT sign-in cancelled. Start again: oc-sandbox openai connect personal", term_int.output)

        # D5: unfinished sign-in with clean state -> NOT_SIGNED_IN; with revocation_unconfirmed -> SIGN_IN_EXPIRED.
        clean_dir = self.state / "unfinished_clean"
        self._write_state(clean_dir, {"version": 1, "generation": "g1", "profile": "p1"})
        dirty_dir = self.state / "unfinished_dirty"
        self._write_state(dirty_dir, {"version": 1, "generation": "g2", "profile": "p2", "revocation_unconfirmed": True})
        backend = ProfileBackend(self.state, reviewed=True)
        clean_prof = Profile("personal", clean_dir, "h1", "e" * 43, None, False)
        dirty_prof = Profile("personal", dirty_dir, "h1", "e" * 43, None, False)
        with patch.object(backend.profiles, "selected", return_value=clean_prof):
            with self.assertRaises(RouteUnavailable) as caught_clean:
                backend.verify()
            self.assertIs(caught_clean.exception.reason, Reason.NOT_SIGNED_IN)
        with patch.object(backend.profiles, "selected", return_value=dirty_prof):
            with self.assertRaises(RouteUnavailable) as caught_dirty:
                backend.verify()
            self.assertIs(caught_dirty.exception.reason, Reason.MANAGED_RETIREMENT)
        with patch.object(cli, "pyjwt_crypto_missing", return_value=False):
            term_nsi = FakeTerminal()
            cli.report_failure(term_nsi, RouteUnavailable(Reason.NOT_SIGNED_IN, label="personal"))
            self.assertEqual(term_nsi.output, ["Not signed in. Run: oc-sandbox openai connect personal"])

        # _safe_terminal_write forwards normal output and suppresses OSError.
        ok_term = FakeTerminal()
        cli._safe_terminal_write(ok_term, "Link opened")
        self.assertEqual(ok_term.output, ["Link opened"])

        class _BrokenTerm(FakeTerminal):
            def write(self, message):
                raise OSError("broken pipe")

        cli._safe_terminal_write(_BrokenTerm(), "ignored")


if __name__ == "__main__":
    unittest.main()
