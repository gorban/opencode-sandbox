"""Test supervisor proxy frame validation with synthetic data and pipes."""

import io
import json
import unittest
from dataclasses import FrozenInstanceError, replace
from unittest.mock import patch

from peer_origin_server import ServeOutcome
from peer_proxy_entry import main
from peer_proxy_records import ProxyRecordError, ProxyRecordExpectation, parse_outcome, parse_ready
from test_peer_acquisition_plan import _load, _raw, _record


def _line(record):
    return json.dumps(record, sort_keys=True, separators=(",", ":")).encode("ascii") + b"\n"


class ProxyRecordTests(unittest.TestCase):
    def setUp(self):
        self.raw_plan = _raw(_record())
        self.plan = _load(self.raw_plan)
        self.deny = ProxyRecordExpectation.from_plan(self.plan, "deny-41", "deny")
        self.pull = ProxyRecordExpectation.from_plan(self.plan, "pull-41", "pull")

    def emitted(self, expected, result):
        def serve(*_args, on_ready, **_kwargs):
            on_ready()
            return result

        sink = io.BytesIO()
        with (patch("peer_proxy_entry.require_unprivileged_uid"),
              patch("peer_proxy_entry.serve_loopback", side_effect=serve)):
            status = main([expected.plan_sha256, expected.generation, expected.purpose],
                          io.BytesIO(self.raw_plan), sink)
        self.assertEqual(status, 0)
        with sink:
            ready, outcome = sink.getvalue().splitlines(keepends=True)
        return ready, outcome

    def test_accepts_both_wire_events_from_actual_entrypoint(self):
        cases = (
            (self.deny, ServeOutcome(1, policy_denied=1)),
            (replace(self.pull, generation="g" * 64), ServeOutcome(64, authorized_clean=64)),
            (self.pull, ServeOutcome(0)),
            (self.pull, ServeOutcome(3, authorized_clean=1, operational_failure=1, parent_stopped=1)),
        )
        for expected, outcome in cases:
            with self.subTest(expected=expected, outcome=outcome):
                ready, terminal = self.emitted(expected, outcome)
                parse_ready(ready, expected)
                self.assertEqual(parse_outcome(terminal, expected), outcome)

    def test_expectation_validates_pins_and_is_immutable(self):
        with self.assertRaises(FrozenInstanceError):
            self.deny.port = 1
        for change in ({"plan_sha256": "F" * 64}, {"generation": "bad/id"}, {"purpose": "unknown"},
                       {"address": "127.0.0.2"}, {"port": True}, {"proxy_uid": 0}):
            with self.subTest(change=change), self.assertRaises(ProxyRecordError):
                replace(self.deny, **change)

    def test_both_events_require_exact_expected_incarnation_and_type(self):
        ready, terminal = self.emitted(self.deny, ServeOutcome(1, policy_denied=1))
        wrong = (replace(self.deny, plan_sha256="0" * 64),
                 replace(self.deny, generation="deny-42"),
                 replace(self.deny, purpose="pull"))
        for expected in wrong:
            with self.subTest(expected=expected):
                with self.assertRaisesRegex(ProxyRecordError, "expected process"):
                    parse_ready(ready, expected)
                with self.assertRaisesRegex(ProxyRecordError, "expected process"):
                    parse_outcome(terminal, expected)
        with self.assertRaisesRegex(ProxyRecordError, "schema or event"):
            parse_outcome(ready, self.deny)
        with self.assertRaisesRegex(ProxyRecordError, "schema or event"):
            parse_ready(terminal, self.deny)

    def test_ready_requires_exact_endpoint_uid_and_closed_fields(self):
        raw, _ = self.emitted(self.deny, ServeOutcome(1, policy_denied=1))
        record = json.loads(raw)
        wrong_endpoint = ({"address": "127.0.0.2"}, {"port": self.deny.port + 1},
                          {"proxy_uid": self.deny.proxy_uid + 1}, {"proxy_uid": True},
                          {"port": str(self.deny.port)})
        for update in wrong_endpoint:
            raw = _line(record | update)
            with self.subTest(update=update), self.assertRaisesRegex(ProxyRecordError, "endpoint or UID"):
                parse_ready(raw, self.deny)
        for malformed in (record | {"extra": 1}, record | {"schema": "wrong"},
                          {key: value for key, value in record.items() if key != "address"}):
            raw = _line(malformed)
            with self.subTest(malformed=malformed), self.assertRaisesRegex(ProxyRecordError, "schema"):
                parse_ready(raw, self.deny)

    def test_frames_require_single_canonical_ascii_line_and_size_bound(self):
        raw, _ = self.emitted(self.deny, ServeOutcome(1, policy_denied=1))
        record = json.loads(raw)
        wrong_frames = (
            b"", b"a" * 512 + b"\n", raw[:-1], raw + raw, b" " + raw,
            raw[:-1] + b"\r\n", raw.replace(b'"deny"', b'"de\\u006ey"'),
            raw.replace(b'"deny"', b'"\xff"'), bytearray(raw),
            json.dumps(record).encode("ascii") + b"\n",
            b'{"schema":null,' + raw[1:], b"[]\n",
        )
        for bad in wrong_frames:
            with self.subTest(length=len(bad)), self.assertRaises(ProxyRecordError):
                parse_ready(bad, self.deny)

    def test_outcome_requires_closed_counts_and_enforces_purpose_bound(self):
        _, terminal = self.emitted(self.deny, ServeOutcome(1, policy_denied=1))
        record = json.loads(terminal)
        counts = record["outcome"]
        malformed = (
            counts | {"extra": 0}, {key: value for key, value in counts.items() if key != "accepted"},
            counts | {"accepted": True}, counts | {"accepted": 1.0},
            counts | {"policy_denied": -1}, counts | {"authorized_clean": 1},
            counts | {"accepted": 2, "policy_denied": 2}, [],
        )
        for invalid in malformed:
            raw = _line(record | {"outcome": invalid})
            with self.subTest(invalid=invalid), self.assertRaises(ProxyRecordError):
                parse_outcome(raw, self.deny)
        duplicate = terminal.replace(b'"accepted":1', b'"accepted":1,"accepted":1')
        with self.assertRaisesRegex(ProxyRecordError, "Duplicate"):
            parse_outcome(duplicate, self.deny)

        _, pull_terminal = self.emitted(self.pull, ServeOutcome(64, authorized_clean=64))
        pull_record = json.loads(pull_terminal)
        excessive = pull_record["outcome"] | {"accepted": 65, "authorized_clean": 65}
        raw = _line(pull_record | {"outcome": excessive})
        with self.assertRaisesRegex(ProxyRecordError, "counts did not reconcile"):
            parse_outcome(raw, self.pull)


if __name__ == "__main__":
    unittest.main()
