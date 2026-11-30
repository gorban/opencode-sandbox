"""Exercise the marker preflight with live unprivileged subjects and real files."""

import contextlib
from dataclasses import replace
from functools import partial
import hashlib
import os
import tempfile
import threading
import time
import unittest

import marker_effect_preflight as fixture


@contextlib.contextmanager
def job():
    with tempfile.TemporaryDirectory(prefix="oc-marker-effect-test-") as path:
        with open(os.path.join(path, fixture.POSITIVE), "xb", opener=private_file) as positive:
            positive.write(fixture.JOB_BYTES)
        directory = os.open(path, fixture.DIR_FLAGS)
        try:
            yield path, directory
        finally:
            os.close(directory)


def private_file(path, flags):
    return os.open(path, flags, 0o600)


def approved(process):
    return fixture.sample_placement(process.proc, process.pid, "worker")


def prepare_observation(process, placement, directory, child, deadline, *, events=None):
    commands = child.stdin.fileno()
    events = child.stdout.fileno() if events is None else events
    return partial(fixture.observe_marker, process, placement, directory, commands, events, child.wait, deadline)


class MarkerEffectTest(unittest.TestCase):
    def test_actual_marker_from_held_subject(self):
        receipt = fixture.run_local()
        self.assertEqual(receipt["status"], "marker-effect-observed")
        self.assertEqual(receipt["marker_sha256"], hashlib.sha256(fixture.MARKER).hexdigest())
        self.assertRegex(receipt["effect_binding_sha256"], r"^[a-f0-9]{64}$")
        self.assertTrue(receipt["job_positive"])
        self.assertTrue(receipt["observer_completed"])

    def test_substituted_actor_cannot_use_another_live_role(self):
        deadline = time.monotonic() + fixture.CONTROL_WINDOW
        with job() as (path, directory), fixture.local_subject(path, deadline) as worker:
            with fixture.observe_process(worker.pid) as process, fixture.local_subject(path, deadline) as impostor:
                observe = prepare_observation(process, approved(process), directory, impostor, deadline)
                with self.assertRaisesRegex(fixture.Refusal, "^(observer-fd-missing|observer-directory-binding)$"):
                    observe()
                self.assertIsNone(worker.poll())
                self.assertIsNone(impostor.poll())
                self.assertTrue(fixture.absent(directory, fixture.TARGET))
            self.assertIsNotNone(impostor.returncode)
        self.assertIsNotNone(worker.returncode)

    def test_observer_loss_after_valid_live_held_frame(self):
        deadline = time.monotonic() + fixture.CONTROL_WINDOW
        with job() as (path, directory), fixture.local_subject(path, deadline) as child:
            with fixture.observe_process(child.pid) as process:
                reader, writer = os.pipe()
                errors = []

                def lose_after_hold():
                    try:
                        for size in (fixture.DIRECTORY.size, fixture.HELD.size):
                            frame = fixture.receive(child.stdout.fileno(), size, deadline)
                            fixture.send(writer, frame, deadline)
                    except (fixture.Refusal, OSError) as error:
                        errors.append(error)
                    finally:
                        os.close(writer)

                relay = threading.Thread(target=lose_after_hold)
                relay.start()
                try:
                    observe = prepare_observation(
                        process, approved(process), directory, child, deadline, events=reader,
                    )
                    with self.assertRaisesRegex(fixture.Refusal, "^observer-channel-closed$"):
                        observe()
                finally:
                    os.close(reader)
                    relay.join(timeout=fixture.CONTROL_WINDOW)
                self.assertFalse(relay.is_alive())
                self.assertFalse(errors)
        self.assertIsNotNone(child.returncode)

    def test_stale_pid_start_refuses_before_open(self):
        deadline = time.monotonic() + fixture.CONTROL_WINDOW
        with job() as (path, directory), fixture.local_subject(path, deadline) as child:
            with fixture.observe_process(child.pid) as process:
                placement = approved(process)
                wrong_start = replace(placement, start=placement.start + 1)
                observe = prepare_observation(process, wrong_start, directory, child, deadline)
                with self.assertRaisesRegex(fixture.Refusal, "^observer-actor$"):
                    observe()
                self.assertTrue(fixture.absent(directory, fixture.TARGET))

    def test_changed_context_refuses_before_open(self):
        deadline = time.monotonic() + fixture.CONTROL_WINDOW
        with job() as (path, directory), fixture.local_subject(path, deadline) as child:
            with fixture.observe_process(child.pid) as process:
                placement = approved(process)
                wrong_context = replace(placement, contexts=("invalid-context", *placement.contexts[1:]))
                observe = prepare_observation(process, wrong_context, directory, child, deadline)
                with self.assertRaisesRegex(fixture.Refusal, "^observer-actor$"):
                    observe()
                self.assertTrue(fixture.absent(directory, fixture.TARGET))

    def test_silent_event_channel_has_bounded_refusal(self):
        reader, writer = os.pipe()
        try:
            start = time.monotonic()
            with self.assertRaisesRegex(fixture.Refusal, "^observer-deadline$"):
                fixture.receive(reader, 1, start + 0.04)
            self.assertLess(time.monotonic() - start, 1)
        finally:
            os.close(reader)
            os.close(writer)

    def test_wrong_job_positive_refuses_before_open(self):
        deadline = time.monotonic() + fixture.CONTROL_WINDOW
        with job() as (path, directory), fixture.local_subject(path, deadline) as child:
            with open(os.path.join(path, fixture.POSITIVE), "wb") as positive:
                positive.write(b"")
            with fixture.observe_process(child.pid) as process:
                observe = prepare_observation(process, approved(process), directory, child, deadline)
                with self.assertRaisesRegex(fixture.Refusal, "^observer-file-content$"):
                    observe()
                self.assertTrue(fixture.absent(directory, fixture.TARGET))

    def test_wrong_live_scratch_is_rejected_before_creating_in_either_root(self):
        deadline = time.monotonic() + fixture.CONTROL_WINDOW
        with job() as (_, approved_dir), job() as (wrong_path, wrong_dir):
            with fixture.local_subject(wrong_path, deadline) as child, fixture.observe_process(child.pid) as process:
                try:
                    observe = prepare_observation(process, approved(process), approved_dir, child, deadline)
                    with self.assertRaisesRegex(fixture.Refusal, "^observer-directory-binding$"):
                        observe()
                finally:
                    self.assertTrue(fixture.absent(approved_dir, fixture.TARGET))
                    self.assertTrue(fixture.absent(wrong_dir, fixture.TARGET),
                                    "subject created a target in the wrong scratch directory")

    def test_existing_target_refuses_before_open(self):
        deadline = time.monotonic() + fixture.CONTROL_WINDOW
        with job() as (path, directory), fixture.local_subject(path, deadline) as child:
            with open(os.path.join(path, fixture.TARGET), "xb", opener=private_file) as target:
                target.write(fixture.MARKER)
            with fixture.observe_process(child.pid) as process:
                observe = prepare_observation(process, approved(process), directory, child, deadline)
                with self.assertRaisesRegex(fixture.Refusal, "^observer-target-preexists$"):
                    observe()
                fixture.check_bytes(directory, fixture.TARGET, fixture.MARKER)


if __name__ == "__main__":
    unittest.main()
