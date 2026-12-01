"""Harmless local subprocess and mocked custody tests for acquisition I/O."""

import errno
import io
import os
import signal
import sys
from types import MappingProxyType, SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from peer_acquisition_commands import AcquisitionCommand
import peer_acquisition_exec as execution


_ENV = {
    "HOME": "/var/tmp/acquisition/home",
    "XDG_RUNTIME_DIR": "/var/tmp/acquisition/runtime",
    "TMPDIR": "/var/tmp/acquisition/tmp",
    "PATH": "/usr/bin",
    "LC_ALL": "C",
    "PODMAN_NO_PAUSE_PROCESS": "1",
}


def _command(code):
    return AcquisitionCommand((sys.executable, "-I", "-S", "-B", "-c", code), MappingProxyType(_ENV))


class AcquisitionExecTests(unittest.TestCase):
    def setUp(self):
        self.custody = execution.CommandCustody()

    def run_command(self, command, *, stdout_limit, timeout):
        return execution.run_command(command, stdout_limit=stdout_limit, timeout=timeout, custody=self.custody)

    def track_process(self):
        processes = []
        launch = execution.subprocess.Popen

        def record(*args, **kwargs):
            process = launch(*args, **kwargs)
            processes.append(process)
            return process

        self.addCleanup(self.custody.retire)
        return processes, patch.object(execution.subprocess, "Popen", side_effect=record)

    def assert_retired(self, process):
        self.assertIsNotNone(process.returncode)
        self.assertTrue(process.stdout.closed)
        self.assertTrue(process.stderr.closed)

    def test_drain_both_pipes_and_return_only_exact_binary_stdout(self):
        command = _command("import os; os.write(2, b'x' * 95000); os.write(1, b'abc\\xff')")
        self.assertEqual(self.run_command(command, stdout_limit=4, timeout=3), b"abc\xff")

    def test_clean_cwd_child_environment_stdin_and_umask(self):
        command = _command(
            "import os; "
            "print(os.getcwd(), os.environ['HOME'], os.environ.get('UNPINNED'), "
            "os.environ['PODMAN_NO_PAUSE_PROCESS'], os.read(0, 1), oct(os.umask(0o077)))"
        )
        ambient = {"UNPINNED": "ambient", "HOME": "/ambient", "PODMAN_NO_PAUSE_PROCESS": "0"}
        with patch.dict("os.environ", ambient, clear=True):
            stdout = self.run_command(command, stdout_limit=80, timeout=3)
        self.assertEqual(stdout, b"/ /var/tmp/acquisition/home None 1 b'' 0o77\n")

    def test_no_pause_environment_pin_is_required_before_spawn(self):
        command = _command("pass")
        missing = {key: value for key, value in _ENV.items() if key != "PODMAN_NO_PAUSE_PROCESS"}
        with patch.object(execution.subprocess, "Popen", side_effect=AssertionError("spawn reached")):
            for env in (missing, {**_ENV, "PODMAN_NO_PAUSE_PROCESS": "0"}):
                candidate = AcquisitionCommand(command.argv, MappingProxyType(env))
                with (
                    self.subTest(value=env.get("PODMAN_NO_PAUSE_PROCESS")),
                    self.assertRaisesRegex(execution.AcquisitionExecError, "environment"),
                ):
                    self.run_command(candidate, stdout_limit=0, timeout=3)

    def test_output_limits_for_either_stream_and_explicit_zero_stdout(self):
        cases = ((1, 2, 1), (2, 128 * 1024 + 1, 0))
        for fd, count, limit in cases:
            command = _command(f"import os; os.write({fd}, b'x' * {count})")
            with self.subTest(fd=fd), self.assertRaisesRegex(execution.AcquisitionExecError, "output limit"):
                self.run_command(command, stdout_limit=limit, timeout=3)
        self.assertEqual(self.run_command(_command("pass"), stdout_limit=0, timeout=3), b"")

    def test_timeout_reaps_after_pipes_close_and_leader_stays_alive(self):
        command = _command("import os, time; os.close(1); os.close(2); time.sleep(10)")
        processes, recording = self.track_process()
        with recording, self.assertRaisesRegex(execution.AcquisitionExecError, "deadline"):
            self.run_command(command, stdout_limit=0, timeout=0.25)
        self.assertEqual(len(processes), 1)
        self.assert_retired(processes[0])

    def test_status_failure_discards_child_diagnostics_and_reaps(self):
        command = _command("import os; os.write(2, b'diagnostic marker'); os._exit(4)")
        processes, recording = self.track_process()
        with recording, self.assertRaises(execution.AcquisitionExecError) as failure:
            self.run_command(command, stdout_limit=0, timeout=3)
        self.assertEqual(str(failure.exception), "Acquisition command exited unsuccessfully")
        self.assertEqual(processes[0].returncode, 4)
        self.assert_retired(processes[0])

    def test_control_exceptions_preserve_exception_and_reap(self):
        command = _command("import time; time.sleep(10)")
        for interruption in (KeyboardInterrupt(), SystemExit(7)):
            processes, recording = self.track_process()
            with (self.subTest(interruption=type(interruption)), recording,
                  patch.object(execution, "_drain", side_effect=interruption),
                  self.assertRaises(type(interruption)) as failed):
                self.run_command(command, stdout_limit=0, timeout=3)
            self.assertIs(failed.exception, interruption)
            self.assert_retired(processes[0])

    def test_group_signal_precedes_reap_on_success(self):
        events = Mock()
        process = Mock(pid=123, stdout=io.BytesIO(), stderr=io.BytesIO())
        events.waitid.return_value = SimpleNamespace(si_code=os.CLD_EXITED, si_status=0)
        process.wait.side_effect = events.reap
        command = _command("pass")
        with (patch.object(execution.subprocess, "Popen", return_value=process),
              patch.object(execution, "_drain", return_value=b""),
              patch.object(execution.os, "waitid", events.waitid),
              patch.object(execution.os, "killpg", events.killpg)):
            self.assertEqual(self.run_command(command, stdout_limit=0, timeout=3), b"")
        self.assertEqual([call[0] for call in events.mock_calls], ["waitid", "waitid", "killpg", "reap"])
        events.killpg.assert_called_once_with(123, signal.SIGKILL)
        self.assertTrue(process.stdout.closed and process.stderr.closed)
        self.assertFalse(self.custody.pending)

    def test_idle_custody_clears_prior_group_signal_before_launch(self):
        # Model a control exception just after detaching a retired child.
        self.custody._group_signalled = True
        self.assertFalse(self.custody.pending)
        process = Mock(pid=123, stdout=io.BytesIO(), stderr=io.BytesIO())
        exited = SimpleNamespace(si_code=os.CLD_EXITED, si_status=0)
        with (patch.object(execution.subprocess, "Popen", return_value=process),
              patch.object(execution, "_drain", return_value=b""),
              patch.object(execution.os, "waitid", return_value=exited),
              patch.object(execution.os, "killpg") as kill):
            self.run_command(_command("pass"), stdout_limit=0, timeout=3)
        kill.assert_called_once_with(123, signal.SIGKILL)
        process.wait.assert_called_once()

    def test_lost_child_custody_leaves_foreign_groups_alone(self):
        process = Mock(pid=123, stdout=io.BytesIO(), stderr=io.BytesIO())
        command = _command("pass")
        with (patch.object(execution.subprocess, "Popen", return_value=process),
              patch.object(execution, "_drain", return_value=b""),
              patch.object(execution.os, "waitid", side_effect=ChildProcessError),
              patch.object(execution.os, "killpg") as kill,
              self.assertRaisesRegex(execution.AcquisitionExecError, "child custody")):
            self.run_command(command, stdout_limit=0, timeout=3)
        kill.assert_not_called()
        process.wait.assert_not_called()
        self.assertTrue(process.stdout.closed and process.stderr.closed)
        self.assertTrue(self.custody.pending)

    def test_group_signal_eperm_keeps_leader_unreaped_until_owned_retry(self):
        process = Mock(pid=123, stdout=io.BytesIO(), stderr=io.BytesIO())
        command = _command("pass")
        exited = SimpleNamespace(si_code=os.CLD_EXITED, si_status=0)
        with (patch.object(execution.subprocess, "Popen", return_value=process) as launch,
              patch.object(execution, "_drain", return_value=b""),
              patch.object(execution.os, "waitid", return_value=exited),
              patch.object(execution.os, "killpg", side_effect=[PermissionError(errno.EPERM, "blocked"), None]) as kill):
            with self.assertRaisesRegex(execution.AcquisitionExecError, "cleanup was not confirmed"):
                self.run_command(command, stdout_limit=0, timeout=3)
            self.assertTrue(self.custody.pending)
            process.wait.assert_not_called()
            self.assertTrue(process.stdout.closed and process.stderr.closed)
            with self.assertRaisesRegex(execution.AcquisitionExecError, "idle supervisor custody"):
                self.run_command(command, stdout_limit=0, timeout=3)
            launch.assert_called_once()
            self.custody.retire()
        process.wait.assert_called_once()
        self.assertEqual(kill.call_count, 2)
        self.assertFalse(self.custody.pending)

    def test_interrupt_during_retirement_keeps_unreaped_leader(self):
        command = _command("pass")
        exited = SimpleNamespace(si_code=os.CLD_EXITED, si_status=0)
        for operation in ("waitid", "killpg"):
            with self.subTest(operation=operation):
                process = Mock(pid=123, stdout=io.BytesIO(), stderr=io.BytesIO())
                interruption = KeyboardInterrupt()
                with (patch.object(execution.subprocess, "Popen", return_value=process),
                      patch.object(execution, "_drain", return_value=b""),
                      patch.object(execution.os, "waitid", return_value=exited) as observe,
                      patch.object(execution.os, "killpg") as kill):
                    if operation == "waitid":
                        observe.side_effect = (exited, interruption, exited)
                    else:
                        kill.side_effect = (interruption, None)
                    with self.assertRaises(KeyboardInterrupt) as failed:
                        self.run_command(command, stdout_limit=0, timeout=3)
                    self.assertIs(failed.exception, interruption)
                    process.wait.assert_not_called()
                    self.assertTrue(self.custody.pending)
                    self.assertTrue(process.stdout.closed and process.stderr.closed)
                    self.custody.retire()
                    process.wait.assert_called_once()
                    self.assertFalse(self.custody.pending)

    def test_control_flow_survives_operational_cleanup_failure(self):
        process = Mock(pid=123, stdout=io.BytesIO(), stderr=io.BytesIO())
        command = _command("pass")
        interruption = SystemExit(7)
        with (patch.object(execution.subprocess, "Popen", return_value=process),
              patch.object(execution, "_drain", side_effect=interruption),
              patch.object(execution.os, "waitid", return_value=None),
              patch.object(execution.os, "killpg", side_effect=[PermissionError(errno.EPERM, "blocked"), None])):
            with self.assertRaises(SystemExit) as failed:
                self.run_command(command, stdout_limit=0, timeout=3)
            self.assertIs(failed.exception, interruption)
            self.assertTrue(self.custody.pending)
            process.wait.assert_not_called()
            self.custody.retire()
        process.wait.assert_called_once()

    def test_reap_retry_never_resignals_a_group_after_delivery(self):
        process = Mock(pid=123, stdout=io.BytesIO(), stderr=io.BytesIO())
        command = _command("pass")
        exited = SimpleNamespace(si_code=os.CLD_EXITED, si_status=0)
        process.wait.side_effect = (execution.subprocess.TimeoutExpired(command.argv, 2), 0)
        with (patch.object(execution.subprocess, "Popen", return_value=process),
              patch.object(execution, "_drain", return_value=b""),
              patch.object(execution.os, "waitid", return_value=exited),
              patch.object(execution.os, "killpg", side_effect=ProcessLookupError) as kill):
            with self.assertRaisesRegex(execution.AcquisitionExecError, "cleanup was not confirmed"):
                self.run_command(command, stdout_limit=0, timeout=3)
            self.assertTrue(self.custody.pending)
            self.custody.retire()
        kill.assert_called_once()
        self.assertEqual(process.wait.call_count, 2)
        self.assertFalse(self.custody.pending)

    def test_deadline_equality_refuses_stdout_after_successful_retirement(self):
        process = Mock(pid=123, stdout=io.BytesIO(), stderr=io.BytesIO())
        command = _command("pass")
        with (patch.object(execution.subprocess, "Popen", return_value=process),
              patch.object(execution, "_drain", return_value=b"ready"),
              patch.object(execution, "_wait_for_exit"),
              patch.object(execution.os, "waitid", return_value=None),
              patch.object(execution.os, "killpg"),
              patch.object(execution.time, "monotonic", side_effect=(10, 13)),
              self.assertRaisesRegex(execution.AcquisitionExecError, "deadline")):
            self.run_command(command, stdout_limit=5, timeout=3)
        process.wait.assert_called_once()
        self.assertTrue(process.stdout.closed and process.stderr.closed)
        self.assertFalse(self.custody.pending)

    def test_rejects_bad_limits_or_nonclosed_input_before_spawn(self):
        command = _command("pass")
        cases = (
            (command, True, 3), (command, 128 * 1024 + 1, 3), (command, 0, float("inf")),
            (command, 0, True), (AcquisitionCommand(command.argv, _ENV), 0, 3),
            (AcquisitionCommand(("python",), command.env), 0, 3),
            (AcquisitionCommand(command.argv, MappingProxyType({**_ENV, "NO_PROXY": "*"})), 0, 3),
        )
        with patch.object(execution.subprocess, "Popen") as launch:
            for candidate, limit, seconds in cases:
                with self.subTest(limit=limit, seconds=seconds), self.assertRaises(execution.AcquisitionExecError):
                    self.run_command(candidate, stdout_limit=limit, timeout=seconds)
            with self.assertRaisesRegex(execution.AcquisitionExecError, "idle supervisor custody"):
                execution.run_command(command, stdout_limit=0, timeout=3, custody=object())
        launch.assert_not_called()


if __name__ == "__main__":
    unittest.main()
