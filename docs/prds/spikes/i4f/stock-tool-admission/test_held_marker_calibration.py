"""Exercise the stock-free adapter and owner arbiter with inert fixture handles."""

from contextlib import ExitStack, contextmanager
from dataclasses import FrozenInstanceError, replace
import hashlib
import stat
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import held_marker_calibration as calibration
from tests.e2e import marker_effect_preflight as marker


DEADLINE = 15.0


class FakeOwner:
    def __init__(self):
        placement = marker.Placement("worker", 17, 30, (1000,) * 8, ("a" * 64,) * 3,
                                     ((1, 2), (1, 3), (1, 4), (1, 5)))
        pin = calibration.CasePin(object(), object(), placement, (10, 11), "b" * 64, DEADLINE)
        self.held = calibration.HeldCase(pin, marker.ObservedProcess(17, 100, 101),
                                         102, 103, 104, self.wait_status)
        self.now = 10.0
        self.forwarded = []
        self.events = []
        self.custody = object()
        self.subject_command_writer = 105
        self.ready_for = b"D"
        self.retirement = None
        self.retirement_changes = {}
        self.scratch_identity = (10, 11)
        self.accepted = []
        self.opened = False
        self.initial_readback = self.held
        self.acceptance_readback = self.held
        self.fence = calibration.CommandFence(self.held, writer_custody=self.custody,
                                              clock=self.clock, write_one=self.write_one,
                                              close_writer=self.close_writer)

    def clock(self):
        return self.now

    @contextmanager
    def open_held_case(self, deadline):
        assert not self.opened
        assert deadline == DEADLINE
        self.opened = True
        self.events.append("opened")
        try:
            yield self.held
        finally:
            self.events.append("retiring")
            self.fence.close_admission()
            evidence = calibration.Retirement(self.scratch_readback(self.held), tuple(self.forwarded),
                                               True, True, True, True, True)
            self.retirement = replace(evidence, **self.retirement_changes)
            self.fence.record_retirement(self.retirement)
            self.events.append("retired")

    def read_held(self, held):
        assert held is self.held
        self.events.append("initial-readback")
        if self.initial_readback is None:
            return None
        return self.scratch_readback(self.initial_readback)

    def scratch_readback(self, held):
        return calibration.HeldReadback(held, self.held.scratch, self.scratch_identity)

    def stage(self, held, result):
        assert held is self.held
        self.events.append("staging")
        return self.fence.stage(result, current=lambda: self.scratch_readback(held))

    def read_retirement(self, held):
        assert held is self.held
        self.events.append("terminal-readback")
        return self.retirement

    def accept(self, retirement, result):
        self.events.append("acceptance")
        committed = self.fence.accept(retirement, result, current=lambda: self.acceptance_readback)
        if committed is not None:
            self.accepted.append(committed)
        return committed

    def write_one(self, data):
        self.forwarded.append(data)
        self.events.append(("write", self.subject_command_writer, data))
        return 1

    def close_writer(self):
        self.events.append("writer-closed")

    def wait_status(self, delay):
        assert 0 < delay <= DEADLINE - self.clock()
        return 0

    def current(self):
        return calibration.CommandReadback(self.scratch_readback(self.held), self.custody, self.ready_for)

    def forward(self, request, *, capture=None, recheck=None):
        self.fence.forward(request, capture=self.current if capture is None else capture,
                           recheck=self.current if recheck is None else recheck)

    def complete_commands(self):
        for command in calibration.COMMANDS:
            self.ready_for = command
            self.forward(command)


def observer_receipt():
    return {"status": "marker-effect-observed", "role": "worker", "job_positive": True,
            "effect_binding_sha256": "c" * 64, "marker_sha256": calibration.MARKER_SHA256,
            "observer_completed": True}


def successful_observer(owner):
    def observe(*args):
        assert args == (owner.held.process, owner.held.pin.placement, owner.held.scratch,
                        owner.held.request_writer, owner.held.events, owner.held.wait_status, DEADLINE)
        assert owner.subject_command_writer not in args
        owner.complete_commands()
        return observer_receipt()

    return observe


class CalibrationTest(unittest.TestCase):
    def run_case(self, owner, observer=None):
        return calibration.calibrate(owner, DEADLINE, clock=owner.clock,
                                     observer=observer or successful_observer(owner))

    def assert_no_result(self, owner):
        self.assertEqual(owner.accepted, [])
        self.assertIn("retiring", owner.events)
        self.assertEqual(owner.events.count("writer-closed"), 1)

    def test_success_is_fixed_immutable_and_accepted_after_retirement(self):
        owner = FakeOwner()

        result = self.run_case(owner)

        self.assertEqual(result, calibration.CalibrationResult("b" * 64, calibration.MARKER_SHA256, "c" * 64))
        self.assertEqual(owner.accepted, [result])
        self.assertEqual(owner.events[:2], ["opened", "initial-readback"])
        self.assertEqual(owner.events[-5:], ["retiring", "writer-closed", "retired", "terminal-readback",
                                            "acceptance"])
        self.assertEqual(tuple(owner.forwarded), calibration.COMMANDS)
        with self.assertRaises(FrozenInstanceError):
            setattr(result, "status", "qualified")
        self.assertFalse(owner.accept(owner.retirement, result))

    def run_existing_observer(self, owner, scratch_inode):
        directory = file_info(scratch_inode, stat.S_IFDIR | 0o700)
        owner.scratch_identity = (directory.st_dev, directory.st_ino)
        job = file_info(12, stat.S_IFREG | 0o600, len(marker.JOB_BYTES))
        empty = file_info(13, stat.S_IFREG | 0o600)
        written = file_info(13, stat.S_IFREG | 0o600, len(marker.MARKER))
        frames = {b"D": marker.DIRECTORY.pack(b"D", 21), b"O": marker.HELD.pack(b"H", 22, 23),
                  b"W": b"W", b"C": b"C"}

        def send(fd, data, deadline):
            self.assertEqual((fd, deadline), (owner.held.request_writer, DEADLINE))
            owner.forward(data)

        def receive(fd, length, deadline):
            self.assertEqual((fd, deadline), (owner.held.events, DEADLINE))
            data = frames[owner.forwarded[-1]]
            self.assertEqual(len(data), length)
            owner.ready_for = calibration.COMMANDS[len(owner.forwarded)]
            return data

        def verify_actor(process, expected):
            self.assertIs(process, owner.held.process)
            self.assertIs(expected, owner.held.pin.placement)

        def check_bytes(fd, name, expected):
            self.assertEqual(fd, owner.held.scratch)
            if name == marker.POSITIVE:
                self.assertEqual(expected, marker.JOB_BYTES)
                return job
            self.assertEqual(name, marker.TARGET)
            self.assertEqual(expected, b"" if owner.forwarded[-1] == b"O" else marker.MARKER)
            return empty if expected == b"" else written

        outcomes = {"require_pipes": None, "verify_fd": None, "absent": True, "remaining": 5.0,
                    "readiness": True, "receive_end": True}
        with ExitStack() as stubs:
            fstat = stubs.enter_context(patch.object(marker.os, "fstat", return_value=directory))
            for name, value in outcomes.items():
                stubs.enter_context(patch.object(marker, name, return_value=value))
            for name, action in (("send", send), ("receive", receive), ("verify_actor", verify_actor),
                                 ("check_bytes", check_bytes)):
                stubs.enter_context(patch.object(marker, name, side_effect=action))
            result = self.run_case(owner, marker.observe_marker)
        fstat.assert_called_once_with(owner.held.scratch)
        return result

    def test_unchanged_observer_drives_the_existing_fixed_marker_protocol(self):
        owner = FakeOwner()
        result = self.run_existing_observer(owner, 11)
        self.assertEqual(result.marker_sha256, hashlib.sha256(marker.MARKER).hexdigest())
        self.assertEqual(tuple(owner.forwarded), calibration.COMMANDS)
        self.assertEqual(owner.accepted, [result])

    def test_observed_scratch_identity_must_match_independent_pin(self):
        owner = FakeOwner()
        with self.assertRaisesRegex(calibration.Refusal, "^calibration-held-readback$"):
            self.run_existing_observer(owner, 40)
        self.assert_no_result(owner)
        self.assertEqual(owner.forwarded, [])

    def test_shape_valid_substitute_cannot_be_committed_or_returned(self):
        owner = FakeOwner()
        accept = owner.accept

        def substitute(retirement, result):
            return accept(retirement, replace(result, effect_binding_sha256="e" * 64))

        owner.accept = substitute
        with self.assertRaisesRegex(calibration.Refusal, "^calibration-acceptance$"):
            self.run_case(owner)
        self.assert_no_result(owner)

    def test_acceptance_requires_original_returned_object(self):
        owner = FakeOwner()

        def counterfeit(_, result):
            return replace(result)

        owner.accept = counterfeit
        with self.assertRaisesRegex(calibration.Refusal, "^calibration-acceptance$"):
            self.run_case(owner)
        self.assert_no_result(owner)

    def test_cancel_or_owner_loss_wins_immediately_before_or_after_each_phase(self):
        for phase, command in enumerate(calibration.COMMANDS):
            for lost in (False, True):
                for after in (False, True):
                    with self.subTest(command=command, lost=lost, after=after):
                        owner = FakeOwner()

                        def stop():
                            owner.fence.cancel()
                            if lost:
                                raise OSError("synthetic independent guard took ownership")
                            return owner.current()

                        def observe(*_):
                            for index, byte in enumerate(calibration.COMMANDS):
                                owner.ready_for = byte
                                if index == phase and not after:
                                    owner.forward(byte, capture=stop)
                                else:
                                    owner.forward(byte)
                                if index == phase and after:
                                    stop()
                            return observer_receipt()

                        with self.assertRaises(calibration.Refusal):
                            self.run_case(owner, observe)
                        self.assertEqual(owner.forwarded, list(calibration.COMMANDS[:phase + int(after)]))
                        self.assert_no_result(owner)

    def test_substituted_or_missing_case_cannot_release_first_command(self):
        for name in ("missing", "pid", "start", "role", "scratch", "mount", "generation",
                     "reservation", "deadline", "aliased_fd"):
            with self.subTest(name=name):
                owner = FakeOwner()
                held = owner.held
                pin = held.pin
                placement = pin.placement
                candidates = {
                    "missing": None,
                    "pid": replace(held, process=replace(held.process, pid=18)),
                    "start": replace(held, pin=replace(pin, placement=replace(placement, start=31))),
                    "role": replace(held, pin=replace(pin, placement=replace(placement, role="relay"))),
                    "scratch": replace(held, pin=replace(pin, scratch_identity=(10, 12))),
                    "mount": replace(held, pin=replace(pin, mount_sha256="d" * 64)),
                    "generation": replace(held, pin=replace(pin, generation=object())),
                    "reservation": replace(held, pin=replace(pin, reservation=object())),
                    "deadline": replace(held, pin=replace(pin, deadline=16.0)),
                    "aliased_fd": replace(held, request_writer=held.events),
                }
                owner.initial_readback = candidates[name]
                with self.assertRaisesRegex(calibration.Refusal, "^calibration-held-readback$"):
                    self.run_case(owner)
                self.assert_no_result(owner)
                self.assertEqual(owner.forwarded, [])

    def test_unclosed_expected_and_observed_case_shapes_refuse(self):
        for changes in (
            {"request_writer": True}, {"request_writer": 102}, {"wait_status": None},
            {"process": marker.ObservedProcess(19, 100, 101)},
        ):
            with self.subTest(changes=changes):
                owner = FakeOwner()
                owner.held = replace(owner.held, **changes)
                with self.assertRaises(calibration.Refusal):
                    self.run_case(owner)
                self.assert_no_result(owner)
                self.assertEqual(owner.forwarded, [])

    def test_pin_rejects_non_exact_deadline_and_role_types(self):
        class Role(str):
            pass

        held = FakeOwner().held
        pin = replace(held.pin, deadline=1)
        calibration._validate_held(replace(held, pin=pin), 1)
        for changed_pin, reason in (
            (replace(pin, deadline=True), "calibration-held-pin"),
            (replace(pin, placement=replace(pin.placement, role=Role("worker"))), "calibration-held-worker"),
        ):
            with self.subTest(reason=reason):
                malformed = replace(held, pin=changed_pin)
                with self.assertRaisesRegex(calibration.Refusal, f"^{reason}$"):
                    calibration._validate_held(malformed, 1)

    def test_observer_result_is_closed_fixed_and_cannot_replace_retirement(self):
        for changes in (
            {"marker_sha256": "e" * 64}, {"effect_binding_sha256": "C" * 64}, {"job_positive": 1},
            {"observer_completed": False}, {"role": "relay"}, {"status": "ok"}, {"unexpected": None},
        ):
            with self.subTest(changes=changes):
                owner = FakeOwner()

                def observe(*args):
                    return successful_observer(owner)(*args) | changes

                with self.assertRaisesRegex(calibration.Refusal, "^calibration-observer-result$"):
                    self.run_case(owner, observe)
                self.assert_no_result(owner)

        owner = FakeOwner()
        with self.assertRaisesRegex(calibration.Refusal, "^calibration-staging$"):
            self.run_case(owner, lambda *_: observer_receipt())
        self.assert_no_result(owner)

    def test_cleanup_failure_and_uncertain_terminal_readback_cannot_publish(self):
        for changes in (
            {"forwarded": (b"D",)}, {"subject_and_observer_retired": False}, {"scope_retired": False},
            {"scratch_retired": False}, {"control_closed": False}, {"request_eof_clean": False},
        ):
            with self.subTest(changes=changes):
                owner = FakeOwner()
                owner.retirement_changes = changes
                with self.assertRaisesRegex(calibration.Refusal, "^calibration-retirement$"):
                    self.run_case(owner)
                self.assert_no_result(owner)

        owner = FakeOwner()

        def close_unconfirmed():
            owner.close_writer()
            raise OSError("private name")

        owner.fence = calibration.CommandFence(owner.held, writer_custody=owner.custody, clock=owner.clock,
                                              write_one=owner.write_one, close_writer=close_unconfirmed)
        with self.assertRaisesRegex(calibration.Refusal, "^calibration-owner-or-observer-unavailable$"):
            self.run_case(owner)
        self.assert_no_result(owner)

    def test_lost_observer_raises_even_after_all_commands(self):
        owner = FakeOwner()

        def lost(*_):
            owner.complete_commands()
            raise OSError("private diagnostic")

        with self.assertRaisesRegex(calibration.Refusal, "^calibration-owner-or-observer-unavailable$"):
            self.run_case(owner, lost)
        self.assert_no_result(owner)
        self.assertNotIn("acceptance", owner.events)

    def test_scratch_replacement_after_observation_refuses_staging(self):
        owner = FakeOwner()

        def observe(*args):
            result = successful_observer(owner)(*args)
            owner.scratch_identity = (10, 40)
            return result

        with self.assertRaisesRegex(calibration.Refusal, "^calibration-staging$"):
            self.run_case(owner, observe)
        self.assert_no_result(owner)

    def test_terminal_scratch_identity_or_descriptor_replacement_refuses(self):
        for different in ({"scratch_identity": (10, 40)}, {"scratch_handle": 201}):
            with self.subTest(different=different):
                owner = FakeOwner()
                owner.retirement_changes = {"binding": replace(owner.scratch_readback(owner.held), **different)}
                with self.assertRaisesRegex(calibration.Refusal, "^calibration-retirement$"):
                    self.run_case(owner)
                self.assert_no_result(owner)

    def test_terminal_case_replacement_refuses(self):
        owner = FakeOwner()
        new_pin = replace(owner.held.pin, generation=object())
        owner.retirement_changes = {"binding": owner.scratch_readback(replace(owner.held, pin=new_pin))}
        with self.assertRaisesRegex(calibration.Refusal, "^calibration-retirement$"):
            self.run_case(owner)
        self.assert_no_result(owner)

    def test_stop_synchronously_at_publication_and_stale_generation_refuse(self):
        for mode in ("cancel", "stale", "expired"):
            with self.subTest(mode=mode):
                owner = FakeOwner()
                accept = owner.accept

                def stop_at_acceptance(retirement, result):
                    if mode == "cancel":
                        owner.fence.cancel()
                    elif mode == "stale":
                        pin = replace(owner.held.pin, generation=object())
                        owner.acceptance_readback = replace(owner.held, pin=pin)
                    else:
                        owner.now = DEADLINE
                    return accept(retirement, result)

                owner.accept = stop_at_acceptance
                with self.assertRaisesRegex(calibration.Refusal, "^calibration-acceptance$"):
                    self.run_case(owner)
                self.assert_no_result(owner)
                self.assertIn("acceptance", owner.events)
                self.assertIsNone(owner.fence.accept(owner.retirement, None, current=lambda: owner.held))

    def test_failed_result_binding_consumes_publication_gate(self):
        owner = FakeOwner()
        accept = owner.accept

        def wrong_result(retirement, result):
            substituted = replace(result, mount_sha256="e" * 64)
            self.assertFalse(accept(retirement, substituted))
            return accept(retirement, result)

        owner.accept = wrong_result
        with self.assertRaisesRegex(calibration.Refusal, "^calibration-acceptance$"):
            self.run_case(owner)
        self.assert_no_result(owner)


class CommandFenceTest(unittest.TestCase):
    def test_direct_staging_readback_failure_seals_writer_without_retry(self):
        for error in (OSError("readback lost"), KeyboardInterrupt()):
            with self.subTest(error=type(error)):
                owner = FakeOwner()
                owner.complete_commands()
                result = calibration.CalibrationResult("b" * 64, calibration.MARKER_SHA256, "c" * 64)

                def fail_readback():
                    raise error

                with self.assertRaises(type(error)) as captured:
                    owner.fence.stage(result, current=fail_readback)
                self.assertIs(captured.exception, error)
                self.assertEqual(owner.events.count("writer-closed"), 1)
                self.assertFalse(owner.stage(owner.held, result))
                owner.fence.close_admission()
                self.assertEqual(owner.events.count("writer-closed"), 1)


    def test_invalid_multi_byte_premature_duplicate_and_trailing_frames_close_writer(self):
        for prefix, ready, request in (
            ((), b"D", b""), ((), b"D", b"DO"), ((), b"D", bytearray(b"D")), ((), b"D", b"O"),
            ((), b"", b"D"), ((b"D",), b"O", b"D"), (calibration.COMMANDS, b"", b"E"),
        ):
            with self.subTest(prefix=prefix, ready=ready, request=request):
                owner = FakeOwner()
                for byte in prefix:
                    owner.ready_for = byte
                    owner.forward(byte)
                owner.ready_for = ready
                with self.assertRaises(calibration.Refusal):
                    owner.forward(request)
                self.assertEqual(tuple(owner.forwarded), prefix)
                with self.assertRaisesRegex(calibration.Refusal, "^calibration-command-closed$"):
                    owner.forward(b"D")
                self.assertEqual(owner.events.count("writer-closed"), 1)

    def test_recheck_refuses_stale_mismatched_or_missing_evidence(self):
        for kind in ("custody", "placement", "mount", "generation", "reservation", "missing",
                     "expired", "scratch_identity", "scratch_handle"):
            with self.subTest(kind=kind):
                owner = FakeOwner()

                def stale():
                    readback = owner.current()
                    if kind == "custody":
                        return replace(readback, writer_custody=object())
                    if kind == "missing":
                        return None
                    if kind == "expired":
                        owner.now = DEADLINE
                        return readback
                    if kind == "scratch_identity":
                        return replace(readback, binding=replace(readback.binding, scratch_identity=(10, 40)))
                    if kind == "scratch_handle":
                        return replace(readback, binding=replace(readback.binding, scratch_handle=201))
                    pin = owner.held.pin
                    replacements = {"placement": replace(pin.placement, start=pin.placement.start + 1),
                                    "mount": "c" * 64,
                                    "generation": object(), "reservation": object()}
                    alternate = replace(owner.held, pin=replace(
                        pin, **{kind if kind != "mount" else "mount_sha256": replacements[kind]},
                    ))
                    return replace(readback, binding=owner.scratch_readback(alternate))

                with self.assertRaisesRegex(calibration.Refusal, "^calibration-command-readback$"):
                    owner.forward(b"D", recheck=stale)
                self.assertEqual(owner.events, ["writer-closed"])
                self.assertEqual(owner.forwarded, [])

    def test_uncertain_write_is_terminal_and_does_not_advance_again(self):
        for count in (None, False, True, 0, 2):
            with self.subTest(count=count):
                owner = FakeOwner()

                def uncertain(byte):
                    owner.write_one(byte)
                    return count

                fence = calibration.CommandFence(owner.held, writer_custody=owner.custody, clock=owner.clock,
                                                 write_one=uncertain, close_writer=owner.close_writer)
                for reason in ("calibration-command-write", "calibration-command-closed"):
                    with self.assertRaisesRegex(calibration.Refusal, f"^{reason}$"):
                        fence.forward(b"D", capture=owner.current, recheck=owner.current)
                self.assertEqual(owner.forwarded, [b"D"])
                self.assertEqual(owner.events.count("writer-closed"), 1)

    def test_deadline_expiring_during_write_quarantines_possible_advancement(self):
        owner = FakeOwner()

        def late(byte):
            owner.now = DEADLINE
            return owner.write_one(byte)

        fence = calibration.CommandFence(owner.held, writer_custody=owner.custody, clock=owner.clock,
                                         write_one=late, close_writer=owner.close_writer)
        with self.assertRaisesRegex(calibration.Refusal, "^calibration-command-deadline$"):
            fence.forward(b"D", capture=owner.current, recheck=owner.current)
        self.assertEqual(owner.forwarded, [b"D"])
        self.assertEqual(owner.events.count("writer-closed"), 1)


def file_info(inode, mode, size=0):
    return SimpleNamespace(st_dev=10, st_ino=inode, st_mode=mode, st_nlink=1, st_size=size,
                           st_mtime_ns=50, st_ctime_ns=60)


if __name__ == "__main__":
    unittest.main()
