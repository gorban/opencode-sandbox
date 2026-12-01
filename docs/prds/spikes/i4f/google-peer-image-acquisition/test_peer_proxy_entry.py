"""Offline entrypoint tests using only synthetic plan, process and stream data."""

from contextlib import redirect_stderr
import io
import json
from pathlib import Path
import subprocess
import sys
import unittest
from unittest.mock import patch

from peer_acquisition_plan import _MAX_PLAN_SIZE
from peer_guest_identity import GuestIdentityError
from peer_origin_server import ServeOutcome
from peer_proxy_entry import main
from test_peer_acquisition_plan import _load, _raw, _record


class RecordingPipe(io.BytesIO):
    def __init__(self):
        super().__init__()
        self.flushed_lines = []

    def flush(self):
        self.flushed_lines.append(len(self.getvalue().splitlines()))


class ProxyEntryTests(unittest.TestCase):
    def setUp(self):
        self.raw = _raw(_record())
        self.plan = _load(self.raw)
        self.generation = "probe-01"
        self.argv = [self.plan.sha256, self.generation, "deny"]
        self.pipe = RecordingPipe()
        uid_patch = patch("peer_proxy_entry.require_unprivileged_uid")
        self.require_uid = uid_patch.start()
        self.addCleanup(uid_patch.stop)
        server_patch = patch("peer_proxy_entry.serve_loopback")
        self.server = server_patch.start()
        self.addCleanup(server_patch.stop)

    def run_entry(self, *, argv=None, source=None):
        return main(self.argv if argv is None else argv,
                    io.BytesIO(self.raw) if source is None else source, self.pipe)

    def output(self):
        lines = self.pipe.getvalue().splitlines(keepends=True)
        self.assertLessEqual(sum(map(len, lines)), 1024)
        for line in lines:
            self.assertLessEqual(len(line), 512)
            self.assertEqual(line,
                             json.dumps(json.loads(line), sort_keys=True,
                                        separators=(",", ":")).encode("ascii") + b"\n")
        return [json.loads(line) for line in lines]

    def test_exact_loopback_readiness_then_reaped_outcome(self):
        def serve(address, port, origins, *, max_workers, max_accepted, on_ready):
            self.assertEqual((address, port, max_workers, max_accepted),
                             ("127.0.0.1", self.plan.proxy_port, 1, 1))
            self.assertEqual(dict(origins), dict(self.plan.origins))
            self.assertEqual(self.output(), [])
            on_ready()
            self.assertEqual([line["event"] for line in self.output()], ["ready"])
            self.assertEqual(self.pipe.flushed_lines, [1])
            return ServeOutcome(1, policy_denied=1)

        self.server.side_effect = serve
        self.assertEqual(self.run_entry(), 0)
        self.require_uid.assert_called_once_with(self.plan.proxy_uid)
        common = {
            "schema": "google-peer-proxy-process-v1", "generation": self.generation,
            "purpose": "deny", "plan_sha256": self.plan.sha256,
        }
        self.assertEqual(self.output(), [
            {
                **common, "event": "ready", "address": "127.0.0.1",
                "port": self.plan.proxy_port, "proxy_uid": self.plan.proxy_uid,
            },
            {
                **common, "event": "outcome", "outcome": {
                    "accepted": 1, "authorized_clean": 0, "policy_denied": 1,
                    "operational_failure": 0, "endpoint_rejected": 0, "parent_stopped": 0,
                },
            },
        ])
        self.assertEqual(self.pipe.flushed_lines, [1, 2])

    def test_pull_uses_its_reviewed_bounds_and_one_bounded_long_generation(self):
        def serve(*_args, max_workers, max_accepted, on_ready):
            self.assertEqual((max_workers, max_accepted), (4, 64))
            on_ready()
            return ServeOutcome(64, authorized_clean=64)

        self.server.side_effect = serve
        generation = "g" * 64
        self.assertEqual(self.run_entry(argv=[self.plan.sha256, generation, "pull"]), 0)
        ready, outcome = self.output()
        self.assertEqual((ready["purpose"], ready["generation"]), ("pull", generation))
        self.assertEqual(outcome["outcome"]["authorized_clean"], 64)

    def test_wrong_digest_arguments_or_uid_never_open_listener(self):
        for argv in (
            [], self.argv + ["extra"], ["0" * 64, self.generation, "deny"],
            ["F" * 64, self.generation, "deny"], [self.plan.sha256, "../skip", "deny"],
            [self.plan.sha256, self.generation, "other"],
        ):
            with self.subTest(argv=argv):
                self.assertEqual(self.run_entry(argv=argv), 1)
        self.require_uid.assert_not_called()
        self.require_uid.side_effect = GuestIdentityError("synthetic rejected runtime identity")
        self.assertEqual(self.run_entry(), 1)
        self.require_uid.assert_called_once_with(self.plan.proxy_uid)
        self.server.assert_not_called()
        self.assertEqual(self.output(), [])

    def test_absolute_python_import_smoke_never_reaches_listener(self):
        script = Path(__file__).resolve().with_name("peer_proxy_entry.py")
        python = Path(sys.executable).resolve()
        result = subprocess.run(
            (str(python), "-EBsS", str(script)), input=b"", capture_output=True,
            env={"PATH": "/usr/bin", "LC_ALL": "C"}, timeout=5, check=False,
        )
        self.assertEqual((result.returncode, result.stdout, result.stderr), (1, b"", b""))

    def test_input_byte_cap_and_mandatory_eof(self):
        class ShortPipe(io.BytesIO):
            def read(self, size=-1):
                return super().read(min(size, len(raw)))

        raw = self.raw
        for payload in (io.BytesIO(b""), io.BytesIO(b"x" * (_MAX_PLAN_SIZE + 1)),
                        ShortPipe(raw + b"trailing")):
            self.assertEqual(self.run_entry(source=payload), 1)
        self.server.assert_not_called()

    def test_startup_failure_or_missing_readiness_emits_no_record(self):
        stderr = io.StringIO()
        with redirect_stderr(stderr):
            self.server.side_effect = OSError("synthetic private details")
            self.assertEqual(self.run_entry(), 1)
            self.server.side_effect = None
            self.server.return_value = ServeOutcome(0)
            self.assertEqual(self.run_entry(), 1)
        self.assertEqual(stderr.getvalue(), "")
        self.assertEqual(self.output(), [])

    def test_retirement_failure_or_interrupt_never_emits_outcome(self):
        for problem, expected in ((RuntimeError("synthetic worker custody"), 1),
                                  (KeyboardInterrupt(), 130)):
            with self.subTest(status=expected):
                self.pipe = RecordingPipe()

                def serve(*_args, on_ready, problem=problem, **_kwargs):
                    on_ready()
                    raise problem

                self.server.side_effect = serve
                self.assertEqual(self.run_entry(), expected)
                self.assertEqual([line["event"] for line in self.output()], ["ready"])

    def test_terminal_pipe_failure_has_no_success_status_or_raw_diagnostic(self):
        class FailingPipe(RecordingPipe):
            def write(self, raw):
                if self.flushed_lines:
                    raise BrokenPipeError("synthetic private pipe detail")
                return super().write(raw)

        self.pipe = FailingPipe()

        def serve(*_args, on_ready, **_kwargs):
            on_ready()
            return ServeOutcome(1, policy_denied=1)

        self.server.side_effect = serve
        stderr = io.StringIO()
        with redirect_stderr(stderr):
            self.assertEqual(self.run_entry(), 1)
        self.assertEqual(stderr.getvalue(), "")
        self.assertEqual([line["event"] for line in self.output()], ["ready"])

    def test_duplicate_readiness_and_invalid_outcomes_fail_closed(self):
        for result in (
            None, ServeOutcome(1), ServeOutcome(True, policy_denied=1),
            ServeOutcome(2, policy_denied=2),
        ):
            with self.subTest(result=result):
                self.pipe = RecordingPipe()

                def serve(*_args, on_ready, result=result, **_kwargs):
                    on_ready()
                    if result is None:
                        on_ready()
                    return result

                self.server.side_effect = serve
                self.assertEqual(self.run_entry(), 1)
                self.assertEqual([line["event"] for line in self.output()], ["ready"])


if __name__ == "__main__":
    unittest.main()
