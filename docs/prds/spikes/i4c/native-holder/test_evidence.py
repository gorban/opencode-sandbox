from dataclasses import replace
import queue
import unittest

from evidence import (
    AttemptBinding, FakeReceipt, TextEvidence, TOOL_KINDS, ToolEvidence,
    Unqualified, Watermark, verify_tool_free,
)


BINDING = AttemptBinding("run", "boot", "source", "policy", "generation", "holder", "model", "attempt")
DIGEST = "a" * 64
CHALLENGE = "0123456789abcdef" * 4
RECEIPT = FakeReceipt(BINDING, DIGEST, CHALLENGE)


class TextEvidenceTests(unittest.TestCase):
    def test_complete_challenge_in_first_event(self):
        evidence = TextEvidence(BINDING, DIGEST)
        evidence.text(CHALLENGE, RECEIPT)
        evidence.text(" ok", RECEIPT)
        evidence.terminal(RECEIPT)
        evidence.verify_complete()

    def test_unread_early_prefix_rejected_after_fake_release(self):
        evidence = TextEvidence(BINDING, DIGEST)
        inbound = queue.Queue()
        fake = queue.Queue()
        # Queue the first event before release. The owner does not drain until
        # the independent fake receipt and the rest of the answer are present.
        inbound.put(CHALLENGE[:13])
        fake.put(RECEIPT)
        inbound.put(CHALLENGE[13:] + " ok")
        receipt = fake.get_nowait()
        first_event = inbound.get_nowait()
        with self.assertRaisesRegex(Unqualified, "first text event"):
            evidence.text(first_event, receipt)
        second_event = inbound.get_nowait()
        with self.assertRaises(Unqualified):
            evidence.text(second_event, receipt)
        with self.assertRaises(Unqualified):
            evidence.verify_complete()

    def test_pre_release_text_or_terminal_cannot_be_recovered(self):
        for record_event, args in (
            (TextEvidence.text, (CHALLENGE + " ok", None)),
            (TextEvidence.terminal, (None,)),
        ):
            with self.subTest(event=record_event.__name__):
                evidence = TextEvidence(BINDING, DIGEST)
                with self.assertRaisesRegex(Unqualified, "missing or mismatched fake receipt"):
                    record_event(evidence, *args)
                with self.assertRaises(Unqualified):
                    evidence.text(CHALLENGE + " ok", RECEIPT)

    def test_cross_attempt_receipt_and_stale_text(self):
        for case, receipt, chunk in (
            ("wrong generation", replace(RECEIPT, binding=replace(BINDING, generation="old")), CHALLENGE + " ok"),
            ("wrong request digest", replace(RECEIPT, request_digest="b" * 64), CHALLENGE + " ok"),
            ("wrong challenge", RECEIPT, "e" * 64 + " ok"),
            ("empty text", RECEIPT, ""),
        ):
            evidence = TextEvidence(BINDING, DIGEST)
            with self.subTest(case=case), self.assertRaises(Unqualified):
                evidence.text(chunk, receipt)

    def test_post_terminal_data_invalidates_completion(self):
        evidence = TextEvidence(BINDING, DIGEST)
        evidence.text(CHALLENGE + " ok", RECEIPT)
        evidence.terminal(RECEIPT)
        with self.assertRaises(Unqualified):
            evidence.text("extra", RECEIPT)
        with self.assertRaises(Unqualified):
            evidence.verify_complete()


class ToolEvidenceTests(unittest.TestCase):
    def test_closed_empty_inventory(self):
        evidence = ToolEvidence(BINDING, frozenset({"native", "acp"}))
        evidence.watermark(Watermark(BINDING, "native", 0, True, 0, False))
        evidence.watermark(Watermark(BINDING, "acp", 0, True, 0, False))
        verify_tool_free(evidence.seal())

    def test_delayed_event_drains_to_producer_tail(self):
        for kind in TOOL_KINDS:
            with self.subTest(kind=kind):
                evidence = ToolEvidence(BINDING, frozenset({"native"}))
                evidence.watermark(Watermark(BINDING, "native", 1, True, 0, False))
                evidence.event(BINDING, "native", 1, kind)
                counts = evidence.seal()
                self.assertEqual(counts[kind], 1)
                with self.assertRaises(Unqualified):
                    verify_tool_free(counts)

    def test_unknown_unclosed_dropped_saturated_and_substituted_sources(self):
        base = Watermark(BINDING, "native", 0, True, 0, False)
        for mark in (
            replace(base, binding=replace(BINDING, boot="old")),
            replace(base, drops=1),
            replace(base, overflow=True),
            replace(base, complete=False),
            replace(base, source="replacement"),
        ):
            with self.subTest(mark=mark):
                evidence = ToolEvidence(BINDING, frozenset({"native"}))
                with self.assertRaises(Unqualified):
                    evidence.watermark(mark)
                with self.assertRaises(Unqualified):
                    evidence.seal()
        evidence = ToolEvidence(BINDING, frozenset({"native"}))
        with self.assertRaises(Unqualified):
            evidence.seal()

    def test_missing_tail_or_internal_gap(self):
        for sequences in ((1, 2), (1, 3)):
            with self.subTest(sequences=sequences):
                evidence = ToolEvidence(BINDING, frozenset({"native"}))
                for sequence in sequences:
                    evidence.event(BINDING, "native", sequence, "attempt")
                evidence.watermark(Watermark(BINDING, "native", 3, True, 0, False))
                with self.assertRaisesRegex(Unqualified, "missing tool event"):
                    evidence.seal()

    def test_duplicate_and_beyond_watermark_rejected(self):
        for sequence in (1, 2):
            with self.subTest(sequence=sequence):
                evidence = ToolEvidence(BINDING, frozenset({"native"}))
                evidence.event(BINDING, "native", 1, "attempt")
                evidence.watermark(Watermark(BINDING, "native", 1, True, 0, False))
                with self.assertRaises(Unqualified):
                    evidence.event(BINDING, "native", sequence, "attempt")
