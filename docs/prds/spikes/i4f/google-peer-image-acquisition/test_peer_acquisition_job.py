"""Synthetic private job requests with mocked credential and command I/O."""

import io
import unittest
from unittest.mock import patch

from peer_acquisition_commands import GuestPaths, build_inspect, build_pull, build_save
from peer_acquisition_exec import CommandCustody
import peer_acquisition_job as job
from peer_acquisition_plan import _MAX_PLAN_SIZE, load_plan
from peer_guest_identity import GuestIdentityError
from test_peer_acquisition_plan import _raw, _record, _sha


_PATHS = (
    "/usr/bin/podman", "/var/tmp/acquisition/home", "/var/tmp/acquisition/runtime",
    "/var/tmp/acquisition/tmp", "/var/tmp/acquisition/auth.json", "/var/tmp/acquisition/image.tar",
)
_ID = "sha256:" + "a" * 64


def _argv(role, raw, *args):
    return (role, _sha(raw), *_PATHS, *args)


class _FragmentedPlan(io.BytesIO):
    def read(self, size=-1):
        return super().read(min(size, 509))


class AcquisitionJobTests(unittest.TestCase):
    def setUp(self):
        self.raw = _raw(_record())
        self.plan = load_plan(self.raw, _sha(self.raw))
        self.custody = CommandCustody()
        self.uid = self.plan.acquisition_uid

    def test_each_role_uses_only_exact_built_command_and_fixed_bounds(self):
        paths = GuestPaths(*_PATHS)
        cases = (
            ("pull", (), build_pull(self.plan, paths), 72, 300),
            ("inspect", (_ID,), build_inspect(paths, _ID), 128 * 1024, 30),
            ("save", (_ID,), build_save(paths, _ID), 4096, 300),
        )
        for role, args, expected, limit, timeout in cases:
            with self.subTest(role=role):
                private_stream = _FragmentedPlan(self.raw)
                with (patch.object(job.os, "fdopen", return_value=private_stream) as opened,
                      patch.object(job, "require_unprivileged_uid") as identity,
                      patch.object(job, "run_command", return_value=b"bounded stdout") as run):
                    output = job.run_job(_argv(role, self.raw, *args), custody=self.custody)
                self.assertEqual(output, b"bounded stdout")
                self.assertTrue(private_stream.closed)
                opened.assert_called_once_with(0, "rb", buffering=0)
                identity.assert_called_once_with(self.uid)
                run.assert_called_once_with(expected, stdout_limit=limit, timeout=timeout, custody=self.custody)

    def test_rejects_other_roles_wrong_id_arity_and_unpinned_argument_shapes(self):
        pull = _argv("pull", self.raw)
        cases = (
            _argv("run", self.raw), _argv("pull", self.raw, _ID), _argv("inspect", self.raw),
            _argv("inspect", self.raw, _ID[7:]), _argv("save", self.raw, _ID[:-1]),
            (pull[0], "x" * 64, *pull[2:]), (*pull[:2], "podman", *pull[3:]),
            (*pull, _ID, _ID),
        )
        with (patch.object(job.os, "fdopen") as opened, patch.object(job, "run_command") as run):
            for args in cases:
                with self.subTest(role=args[0]), self.assertRaises((ValueError, job.AcquisitionJobError)):
                    job.run_job(args, custody=self.custody)
        opened.assert_not_called()
        run.assert_not_called()

    def test_identity_refusal_prevents_command_launch(self):
        args = _argv("pull", self.raw)
        with (patch.object(job, "run_command") as run,
              patch.object(job, "require_unprivileged_uid", side_effect=GuestIdentityError("identity refused")),
              patch.object(job.os, "fdopen", return_value=io.BytesIO(self.raw)),
              self.assertRaises(GuestIdentityError)):
            job.run_job(args, custody=self.custody)
        run.assert_not_called()

    def test_plan_byte_limit_and_mandatory_eof_preserve_original_hash_binding(self):
        at_limit = self.raw.ljust(_MAX_PLAN_SIZE, b" ")
        with (patch.object(job, "require_unprivileged_uid"),
              patch.object(job, "run_command", return_value=b"") as run):
            with patch.object(job.os, "fdopen", return_value=_FragmentedPlan(at_limit)):
                self.assertEqual(job.run_job(_argv("pull", at_limit), custody=self.custody), b"")
            for raw, hashed in ((at_limit + b" ", at_limit + b" "), (self.raw + b"\n", self.raw)):
                stream = _FragmentedPlan(raw)
                args = _argv("pull", hashed)
                with (self.subTest(size=len(raw)), patch.object(job.os, "fdopen", return_value=stream),
                      self.assertRaises((ValueError, job.AcquisitionJobError))):
                    job.run_job(args, custody=self.custody)
                self.assertTrue(stream.closed)
        run.assert_called_once()

    def test_non_eof_stream_and_unsettled_or_oversized_stdout_are_refusals(self):
        stream = _FragmentedPlan(self.raw)
        args = _argv("pull", self.raw)
        with (
            patch.object(stream, "read", return_value=None),
            patch.object(job.os, "fdopen", return_value=stream),
            patch.object(job, "run_command") as run,
            self.assertRaisesRegex(job.AcquisitionJobError, "EOF"),
        ):
            job.run_job(args, custody=self.custody)
        run.assert_not_called()

        for result, pending in ((b"x" * 73, False), ("text", False), (b"stdout", True)):
            with (self.subTest(pending=pending), patch.object(job, "require_unprivileged_uid"),
                  patch.object(job.os, "fdopen", return_value=io.BytesIO(self.raw)),
                  patch.object(CommandCustody, "pending", pending),
                  patch.object(job, "run_command", return_value=result),
                  self.assertRaisesRegex(job.AcquisitionJobError, "output or custody")):
                job.run_job(args, custody=self.custody)

    def test_main_emits_only_exact_stdout_with_short_writes(self):
        chunks = []

        def count(fd, data):
            self.assertEqual(fd, 1)
            chunks.append(bytes(data[:3]))
            return len(chunks[-1])

        with (patch.object(job, "run_job", return_value=b"result\x00\xff"),
              patch.object(job.os, "write", side_effect=count)):
            self.assertEqual(job.main(_argv("pull", self.raw), custody=self.custody), 0)
        self.assertEqual(b"".join(chunks), b"result\x00\xff")

    def test_main_control_and_ordinary_failures_never_report_success(self):
        cases = ((RuntimeError("private diagnostic"), 2), (SystemExit(0), 125), (KeyboardInterrupt(), 130))
        for error, status in cases:
            with (self.subTest(status=status), patch.object(job, "run_job", side_effect=error),
                  patch.object(job.os, "write") as write):
                self.assertEqual(job.main(_argv("pull", self.raw), custody=self.custody), status)
                write.assert_not_called()
        with (patch.object(job, "run_job", return_value=b"stdout"),
              patch.object(job.os, "write", side_effect=BrokenPipeError)):
            self.assertEqual(job.main(_argv("pull", self.raw), custody=self.custody), 2)

    def test_partial_stdout_followed_by_stream_failure_has_nonzero_exit(self):
        written = bytearray()

        def write_prefix(_fd, data):
            if written:
                raise BrokenPipeError
            written.extend(data[:3])
            return 3

        with (patch.object(job, "run_job", return_value=b"stdout"),
              patch.object(job.os, "write", side_effect=write_prefix)):
            self.assertEqual(job.main(_argv("pull", self.raw), custody=self.custody), 2)
        self.assertEqual(written, b"std")


if __name__ == "__main__":
    unittest.main()
