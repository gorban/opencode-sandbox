"""Offline exact-wire controls for OpenAI Full terminal records."""

from dataclasses import replace
from hashlib import sha256
from struct import pack
import unittest

from openai_full_close import CloseError, Operation, TerminalFrame, checkpoint_digest, decode, encode
from submit_witness import ClockSample, MAX_UNCERTAINTY_NS


SUBJECT = b"subject-for-private-fixture-0001"
CHECKPOINT = b"checkpoint-for-the-fixture-00001"
SAMPLE = ClockSample(100, 7, 103)
SAMPLE_BYTES = bytes.fromhex("000000000000006400000000000000070000000000000067")
CLOSE_HEADER = b"OCFULCL1\x01\x01\x00\x58"
ACK_HEADER = b"OCFULCL1\x01\x02\x00\x78"
CLOSE_FRAME = CLOSE_HEADER + SUBJECT + SAMPLE_BYTES + CHECKPOINT
CLOSE_DIGEST = sha256(CLOSE_FRAME).digest()
ACK_FRAME = ACK_HEADER + SUBJECT + SAMPLE_BYTES + CHECKPOINT + CLOSE_DIGEST


class TerminalRecordTests(unittest.TestCase):
    def test_close_full_wire(self):
        frame = TerminalFrame(Operation.FULL_CLOSE1, SUBJECT, SAMPLE, CHECKPOINT)
        self.assertEqual(encode(frame), CLOSE_FRAME)
        self.assertEqual(len(CLOSE_FRAME), 100)
        self.assertEqual(decode(Operation.FULL_CLOSE1, CLOSE_FRAME), frame)

    def test_ack_full_wire(self):
        frame = TerminalFrame(Operation.FULL_CLOSE1_ACK, SUBJECT, SAMPLE, CHECKPOINT, CLOSE_DIGEST)
        self.assertEqual(encode(frame), ACK_FRAME)
        self.assertEqual(len(ACK_FRAME), 132)
        self.assertEqual(decode(Operation.FULL_CLOSE1_ACK, ACK_FRAME), frame)

    def test_wrong_wire_shape_refuses(self):
        changes = (
            b"X" + CLOSE_FRAME[1:],
            CLOSE_FRAME[:8] + b"\x02" + CLOSE_FRAME[9:],
            CLOSE_FRAME[:9] + b"\x02" + CLOSE_FRAME[10:],
            CLOSE_FRAME[:9] + b"\x03" + CLOSE_FRAME[10:],
            CLOSE_FRAME[:11] + b"\x57" + CLOSE_FRAME[12:],
            CLOSE_FRAME[:12],
            CLOSE_FRAME[:-1],
            CLOSE_FRAME + b"\x00",
            bytearray(CLOSE_FRAME),
        )
        for index, candidate in enumerate(changes):
            with self.subTest(index=index), self.assertRaises(CloseError):
                decode(Operation.FULL_CLOSE1, candidate)
        with self.assertRaises(CloseError):
            decode(Operation.FULL_CLOSE1, ACK_FRAME)
        with self.assertRaises(CloseError):
            decode(Operation.FULL_CLOSE1_ACK, CLOSE_FRAME)
        with self.assertRaises(CloseError):
            decode(Operation.FULL_CLOSE1_ACK, ACK_FRAME[:9] + b"\x01" + ACK_FRAME[10:])
        with self.assertRaises(CloseError):
            decode(1, CLOSE_FRAME)

    def test_clock_sample_with_reversed_bracket_refuses(self):
        reversed_sample = bytes.fromhex("000000000000006700000000000000070000000000000064")
        with self.assertRaises(CloseError):
            decode(Operation.FULL_CLOSE1, CLOSE_HEADER + SUBJECT + reversed_sample + CHECKPOINT)

    def test_clock_sample_above_maximum_bracket_width_refuses(self):
        before = SAMPLE.realtime_before_ns
        maximum_after = before + MAX_UNCERTAINTY_NS
        maximum = pack(">QQQ", before, SAMPLE.monotonic_ns, maximum_after)
        too_wide = pack(">QQQ", before, SAMPLE.monotonic_ns, maximum_after + 1)
        maximum_frame = CLOSE_HEADER + SUBJECT + maximum + CHECKPOINT
        oversized_frame = CLOSE_HEADER + SUBJECT + too_wide + CHECKPOINT
        self.assertEqual(decode(Operation.FULL_CLOSE1, maximum_frame).sample.realtime_after_ns, maximum_after)
        with self.assertRaises(CloseError):
            decode(Operation.FULL_CLOSE1, oversized_frame)

    def test_post_init_mutated_clock_sample_refuses(self):
        modified = replace(SAMPLE)
        modified.__dict__["realtime_after_ns"] = SAMPLE.realtime_before_ns - 1
        modified.__dict__["__post_init__"] = lambda: None
        frame = TerminalFrame(Operation.FULL_CLOSE1, SUBJECT, modified, CHECKPOINT)
        with self.assertRaises(CloseError):
            encode(frame)

    def test_typed_fields_and_operation_specific_echo(self):
        close = TerminalFrame(Operation.FULL_CLOSE1, SUBJECT, SAMPLE, CHECKPOINT)
        ack = TerminalFrame(Operation.FULL_CLOSE1_ACK, SUBJECT, SAMPLE, CHECKPOINT, CLOSE_DIGEST)
        cases = (
            (close, {"operation": 1}),
            (close, {"subject_digest": SUBJECT[:-1]}),
            (close, {"checkpoint_digest": bytearray(CHECKPOINT)}),
            (close, {"sample": (100, 7, 103)}),
            (close, {"sample": ClockSample(100, 2**64, 103)}),
            (close, {"close_frame_sha256": CLOSE_DIGEST}),
            (ack, {"close_frame_sha256": None}),
            (ack, {"close_frame_sha256": CLOSE_DIGEST + b"\x00"}),
        )
        for index, (frame, changes) in enumerate(cases):
            candidate = replace(frame, **changes)
            with self.subTest(index=index), self.assertRaises(CloseError):
                encode(candidate)

    def test_repr_does_not_include_private_fields(self):
        rendered = repr(decode(Operation.FULL_CLOSE1, CLOSE_FRAME))
        self.assertNotIn(SUBJECT.decode("ascii"), rendered)
        self.assertNotIn(CHECKPOINT.decode("ascii"), rendered)
        self.assertNotIn(repr(SAMPLE), rendered)

    def test_checkpoint_commitment(self):
        body = b"fixture-checkpoint"
        expected = sha256(b"oc-sandbox/openai-full/checkpoint-1/v1\x00\x00\x00\x00\x12" + body).digest()
        self.assertEqual(len(body), 18)
        self.assertEqual(checkpoint_digest(body), expected)
        self.assertNotEqual(checkpoint_digest(body + b"\x00"), expected)
        self.assertEqual(len(checkpoint_digest(b"x" * (16 * 1024))), 32)
        for index, wrong in enumerate((b"", "not bytes", bytearray(body), b"x" * (16 * 1024 + 1))):
            with self.subTest(index=index), self.assertRaises(CloseError):
                checkpoint_digest(wrong)


if __name__ == "__main__":
    unittest.main()
