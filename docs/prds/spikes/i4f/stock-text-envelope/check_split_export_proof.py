"""Synthetic controls for in-memory stock LIST/EXPORT proof verification."""

from dataclasses import asdict, replace
from hashlib import sha256
import json
from typing import cast
import unittest
from unittest.mock import patch

from capture import MODEL, PROMPT, PROVIDER, TITLE
from split_export_proof import (
    ExpectedRole, ExportProofError, RoleEvidence, RoleRecord, Scope, SessionProof, StreamPin,
    verify_list, verify_session,
)


SESSION = "ses_Exact1"
OTHER = "ses_Other2"
GENERATION = "00000000000000000000000000000001"
INDEPENDENT_PIN = "independent pin"
SCOPE_MISMATCH = "scope mismatch"
EXCEEDED_BOUND = "exceeded bound"


def digest(value):
    return sha256(value).digest()


SCOPE = Scope(digest(b"source"), GENERATION, digest(b"custody"), digest(b"shutdown"))


def encoded(value):
    return json.dumps(value, ensure_ascii=False, allow_nan=False).encode("utf-8")


def pin(data):
    return StreamPin(len(data), digest(data))


def export_json():
    return {
        "info": {"id": SESSION, "title": TITLE, "outcome": "succeeded"},
        "messages": [
            {"type": "user", "text": PROMPT, "files": [], "agents": []},
            {"type": "assistant", "model": {"id": MODEL, "providerID": PROVIDER},
             "content": [{"type": "text", "text": "ok"}]},
            {"type": "idle", "outcome": "succeeded"},
        ],
    }


def role_fixture(role: str, stdout: bytes, stderr: bytes = b"", scope: Scope = SCOPE,
                 export_id: str | None = None) -> tuple[ExpectedRole, RoleEvidence]:
    """Build fictional independent pins and an observation with matching values."""
    pins = (
        scope, role, digest(role.encode()), digest((role + "-cgroup").encode()),
        digest((role + "-exits").encode()), 0, True, True, True,
        pin(stdout), pin(stderr), export_id,
    )
    expected = ExpectedRole(RoleRecord(*pins), 4096, 128)
    return expected, RoleEvidence(RoleRecord(*pins), stdout, stderr)


class SplitExportProofTest(unittest.TestCase):
    def setUp(self):
        self.list_pin, self.listed = role_fixture("list", encoded([{"id": SESSION, "other": "metadata"}]))
        self.export_pin, self.exported = role_fixture("export", encoded(export_json()), export_id=SESSION)

    def verify(self, *, scope=SCOPE, list_pin=None, listed=None, export_pin=None, exported=None):
        return verify_session(scope, list_pin or self.list_pin, export_pin or self.export_pin,
                              listed or self.listed, exported or self.exported)

    def test_matching_session_projects_only_the_id_digest(self):
        self.assertEqual(verify_list(SCOPE, self.list_pin, self.listed), SESSION)
        result = self.verify()
        self.assertEqual(result, SessionProof(sha256(SESSION.encode()).hexdigest()))
        self.assertEqual(set(asdict(result)), {"session_id_sha256"})
        self.assertNotIn(SESSION, repr(self.exported))

    def test_list_requires_one_session_and_valid_ascii_id(self):
        for sessions in (
            [], [{"id": SESSION}, {"id": SESSION}], {"id": SESSION}, [SESSION], [{}], [{"id": 17}],
            [{"id": "ses_"}], [{"id": "--ses_1"}], [{"id": "ses_é"}], [{"id": "ses_1\n"}],
            [{"id": "ses_" + "a" * 65}],
        ):
            with self.subTest(sessions=sessions):
                expected, evidence = role_fixture("list", encoded(sessions))
                with self.assertRaises(ExportProofError):
                    verify_list(SCOPE, expected, evidence)

    def test_list_accepts_document_whitespace_and_boundary_ids(self):
        for session_id in ("ses_a", "ses_" + "a" * 64):
            expected, evidence = role_fixture("list", b" \t" + encoded([{"id": session_id}]) + b"\r\n")
            self.assertEqual(verify_list(SCOPE, expected, evidence), session_id)

    def test_bad_json_is_refused_with_no_input_reflection(self):
        for raw in (
            b'[{"id":"ses_Secret","id":"ses_Secret"}]',
            br'[{"id":"ses_Secret","\u0069d":"ses_Secret"}]',
            b'[{"id":"ses_Secret","other":{"x":0,"x":0}}]',
            b'[{"id":"ses_Secret"}][]', b'[{"id":"ses_Secret","x":NaN}]',
            b'[{"id":"ses_Secret","x":Infinity}]', b'[{"id":"ses_Secret","x":"\xff"}]',
            b'[{"id":"ses_Secret",}]', b'',
            b'[' * 1100 + b']' * 1100,
        ):
            with self.subTest(raw=raw):
                expected, evidence = role_fixture("list", raw)
                with self.assertRaises(ExportProofError) as result:
                    verify_list(SCOPE, expected, evidence)
                self.assertNotIn("ses_Secret", str(result.exception))

    def test_export_refuses_duplicate_trailing_and_malformed_documents(self):
        for raw in (
            b'{"info":{},"info":{}}',
            encoded(export_json()) + b"{}",
            b'{"info":{"id":"ses_Exact1","title":false},"messages":NaN}',
            b'{"info":{"id":"\xff"}}', b'[{}]', b'{"info":[]}',
            b'{"info":{"id":"ses_Exact1","title":"Synthetic text"},"messages":42}',
        ):
            expected, evidence = role_fixture("export", raw, export_id=SESSION)
            with self.subTest(raw=raw), self.assertRaises(ExportProofError):
                self.verify(export_pin=expected, exported=evidence)

    def test_id_changes_in_list_output_export_exec_and_export_output(self):
        other_list_pin, other_listed = role_fixture("list", encoded([{"id": OTHER}]))
        with self.assertRaisesRegex(ExportProofError, INDEPENDENT_PIN):
            self.verify(listed=other_listed)
        with self.assertRaisesRegex(ExportProofError, "exec did not use"):
            self.verify(list_pin=other_list_pin, listed=other_listed)
        expected, evidence = role_fixture("export", encoded(export_json()), export_id=OTHER)
        with self.assertRaisesRegex(ExportProofError, "exec did not use"):
            self.verify(export_pin=expected, exported=evidence)
        wrong = export_json()
        wrong["info"]["id"] = OTHER
        expected, evidence = role_fixture("export", encoded(wrong), export_id=SESSION)
        with self.assertRaisesRegex(ExportProofError, "output did not match"):
            self.verify(export_pin=expected, exported=evidence)

    def test_title_checked_independently(self):
        wrong = export_json()
        wrong["info"]["title"] = "Different title"
        expected, evidence = role_fixture("export", encoded(wrong), export_id=SESSION)
        with self.assertRaisesRegex(ExportProofError, "expected title"):
            self.verify(export_pin=expected, exported=evidence)

    def test_transcript_model_provider_and_outcome_use_capture_export_proof(self):
        for index, key, value in (
            (0, "text", "different"), (0, "files", ["x"]), (0, "agents", ["x"]),
            (1, "model", {"id": "different", "providerID": PROVIDER}),
            (1, "model", {"id": MODEL, "providerID": "different"}),
            (1, "content", [{"type": "tool", "text": "ok"}]),
            (1, "content", [{"type": "text", "text": "different"}]),
            (2, "outcome", "failed"),
        ):
            with self.subTest(index=index, key=key):
                wrong = export_json()
                wrong["messages"][index][key] = value
                expected, evidence = role_fixture("export", encoded(wrong), export_id=SESSION)
                with self.assertRaisesRegex(ExportProofError, "tool-free reply"):
                    self.verify(export_pin=expected, exported=evidence)
        wrong = export_json()
        wrong["info"]["outcome"] = "failed"
        expected, evidence = role_fixture("export", encoded(wrong), export_id=SESSION)
        with self.assertRaisesRegex(ExportProofError, "tool-free reply"):
            self.verify(export_pin=expected, exported=evidence)

    def test_wrong_scope_refuses_even_matching_role_pin(self):
        for field_name, scope in (
            ("generation", Scope(SCOPE.source_sha256, "00000000000000000000000000000002",
                                 SCOPE.custody_sha256, SCOPE.shutdown_sha256)),
            ("source_sha256", Scope(digest(b"other source"), SCOPE.generation,
                                    SCOPE.custody_sha256, SCOPE.shutdown_sha256)),
            ("custody_sha256", Scope(SCOPE.source_sha256, SCOPE.generation,
                                     digest(b"other custody"), SCOPE.shutdown_sha256)),
            ("shutdown_sha256", Scope(SCOPE.source_sha256, SCOPE.generation,
                                      SCOPE.custody_sha256, digest(b"other shutdown"))),
        ):
            with self.subTest(field=field_name):
                expected, evidence = role_fixture("list", self.listed.stdout, scope=scope)
                with self.assertRaisesRegex(ExportProofError, SCOPE_MISMATCH):
                    self.verify(list_pin=expected, listed=evidence)
                expected, evidence = role_fixture("export", self.exported.stdout, scope=scope, export_id=SESSION)
                with self.assertRaisesRegex(ExportProofError, SCOPE_MISMATCH):
                    self.verify(export_pin=expected, exported=evidence)

    def test_role_and_all_identity_records_are_compared(self):
        with self.assertRaisesRegex(ExportProofError, SCOPE_MISMATCH):
            verify_list(SCOPE, self.export_pin, self.exported)
        for field_name in ("exec_sha256", "cgroup_sha256", "task_exits_sha256"):
            with self.subTest(field=field_name):
                changed = replace(self.listed.record, **{field_name: digest(b"substitute")})
                evidence = RoleEvidence(changed, self.listed.stdout, self.listed.stderr)
                with self.assertRaisesRegex(ExportProofError, INDEPENDENT_PIN):
                    verify_list(SCOPE, self.list_pin, evidence)

    def test_list_and_export_cannot_share_one_exec_identity(self):
        same_exec = self.listed.record.exec_sha256
        expected_record = replace(self.export_pin.record, exec_sha256=same_exec)
        observed_record = replace(self.exported.record, exec_sha256=same_exec)
        expected = ExpectedRole(expected_record, self.export_pin.stdout_limit, self.export_pin.stderr_limit)
        evidence = RoleEvidence(observed_record, self.exported.stdout, self.exported.stderr)
        with self.assertRaisesRegex(ExportProofError, "must have distinct exec identities"):
            self.verify(export_pin=expected, exported=evidence)
        self.assertEqual(self.verify(), SessionProof(sha256(SESSION.encode()).hexdigest()))

    def test_repinning_observed_record_does_not_reauthorize_outputs(self):
        changed = b"[]"
        for stream, stdout, stderr in (
            ("stdout", changed, self.listed.stderr),
            ("stderr", self.listed.stdout, changed),
        ):
            with self.subTest(stream=stream):
                repinned = replace(self.listed.record, **{stream: pin(changed)})
                evidence = RoleEvidence(repinned, stdout, stderr)
                with self.assertRaisesRegex(ExportProofError, INDEPENDENT_PIN):
                    verify_list(SCOPE, self.list_pin, evidence)
                evidence = RoleEvidence(self.listed.record, stdout, stderr)
                with self.assertRaisesRegex(ExportProofError, "stream differs"):
                    verify_list(SCOPE, self.list_pin, evidence)

    def test_exit_status_pipe_eof_and_entire_role_retirement_required(self):
        for field_name, value in (
            ("exit_status", 1), ("stdout_eof", False), ("stderr_eof", False), ("tree_retired", False),
        ):
            with self.subTest(field=field_name):
                list_record = replace(self.listed.record, **{field_name: value})
                export_record = replace(self.exported.record, **{field_name: value})
                with self.assertRaisesRegex(ExportProofError, "did not close and retire"):
                    self.verify(list_pin=replace(self.list_pin, record=list_record),
                                listed=replace(self.listed, record=list_record))
                with self.assertRaisesRegex(ExportProofError, "did not close and retire"):
                    self.verify(export_pin=replace(self.export_pin, record=export_record),
                                exported=replace(self.exported, record=export_record))

    def test_bounds_checked_before_json_and_cover_both_streams(self):
        list_limit = ExpectedRole(self.list_pin.record, len(self.listed.stdout) - 1, self.list_pin.stderr_limit)
        with patch("split_export_proof._json") as parser:
            with self.assertRaisesRegex(ExportProofError, EXCEEDED_BOUND):
                verify_list(SCOPE, list_limit, self.listed)
            expected, evidence = role_fixture("list", self.listed.stdout, stderr=b"e" * 129)
            with self.assertRaisesRegex(ExportProofError, EXCEEDED_BOUND):
                verify_list(SCOPE, expected, evidence)
            parser.assert_not_called()
        export_limit = ExpectedRole(self.export_pin.record, len(self.exported.stdout) - 1, self.export_pin.stderr_limit)
        with self.assertRaisesRegex(ExportProofError, EXCEEDED_BOUND):
            self.verify(export_pin=export_limit)
        expected, evidence = role_fixture("export", self.exported.stdout, stderr=b"e" * 129, export_id=SESSION)
        with self.assertRaisesRegex(ExportProofError, EXCEEDED_BOUND):
            self.verify(export_pin=expected, exported=evidence)

    def test_bounds_accept_exact_length_and_deny_non_integer_caps_or_non_bytes(self):
        exact_limit = ExpectedRole(self.list_pin.record, len(self.listed.stdout), 1)
        self.assertEqual(verify_list(SCOPE, exact_limit, self.listed), SESSION)
        for limit in (True, 0, -1, 1.5):
            with self.subTest(limit=limit), self.assertRaises(ExportProofError):
                ExpectedRole(self.list_pin.record, cast(int, limit), self.list_pin.stderr_limit)
        evidence = RoleEvidence(self.listed.record, cast(bytes, bytearray(self.listed.stdout)), self.listed.stderr)
        with self.assertRaisesRegex(ExportProofError, "invalid"):
            verify_list(SCOPE, self.list_pin, evidence)

    def test_refused_list_does_not_consult_export(self):
        expected, evidence = role_fixture("list", b"[]")
        missing_pin = cast(ExpectedRole, None)
        missing_evidence = cast(RoleEvidence, None)
        with self.assertRaisesRegex(ExportProofError, "exactly one session"):
            verify_session(SCOPE, expected, missing_pin, evidence, missing_evidence)

    def test_constructors_reject_invalid_types_and_zero_generation(self):
        with self.assertRaisesRegex(ExportProofError, "generation"):
            replace(SCOPE, generation="0" * 32)
        with self.assertRaisesRegex(ExportProofError, "retirement"):
            replace(self.listed.record, exit_status=False)
        with self.assertRaisesRegex(ExportProofError, "retirement"):
            replace(self.listed.record, tree_retired=1)
        with self.assertRaisesRegex(ExportProofError, "role ID"):
            replace(self.exported.record, export_id="--ses_1")


if __name__ == "__main__":
    unittest.main()
