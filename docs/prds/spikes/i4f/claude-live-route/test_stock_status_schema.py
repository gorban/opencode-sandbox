"""Synthetic status captures and outer receipts. No native execution."""

import hashlib
import json
import sys
import unittest
from dataclasses import asdict, replace

from stock_status_schema import (
    StatusIdentity,
    StatusIntegrityRefused,
    StatusReceipt,
    SchemaVerdict,
    validate_status,
)


MARKER = "private-capture-marker"
EXPECTED = StatusIdentity(
    "2.1.332",
    "a2df1f41bb00250992926420d0063f89b127cb81abdd284dbefb80c50ff1d026",
    "24889a915d13b00c65a2ee107976d2fea709352c",
    "a" * 64,
    "4b1e07e7935179dbfc6046e88739c9058897572a2e98e2679ddabe63ff37a570",
    f"/{MARKER}/claude",
    f"/{MARKER}/profile",
    "candidate-1",
)
FIELDS = {"loggedIn": False, "authMethod": "none", "configDirectory": EXPECTED.profile}


def capture(fields=FIELDS):
    return json.dumps(fields, indent=2).encode("utf-8") + b"\n"


def receipt(stdout, stderr=b"", **changes):
    observed = StatusReceipt(
        identity=EXPECTED,
        argv=(EXPECTED.executable, "auth", "status"),
        stdout_sha256=hashlib.sha256(stdout).hexdigest(),
        stderr_sha256=hashlib.sha256(stderr).hexdigest(),
        stdout_size=len(stdout),
        stderr_size=len(stderr),
        exit_status=1,
        signal=None,
        timed_out=False,
        vendor_provenance_verified=True,
        environment_closed=True,
        private_cwd_empty=True,
        private_profile_empty=True,
        effective_profile_verified=True,
        host_profile_denied=True,
        egress_denied=True,
        no_extra_descriptors=True,
        no_helpers=True,
        owned_scope_retired=True,
        cgroup_leaf_absent=True,
        owned_cleanup_verified=True,
    )
    return replace(observed, **changes)


class StockStatusSchemaTests(unittest.TestCase):
    def assert_result(self, result, verdict, matched=False, expiry=False):
        self.assertEqual(asdict(result), {
            "schema_verdict": verdict,
            "config_dir_matched": matched,
            "expiry_present": expiry,
            "live_readiness": "UNQUALIFIED",
            "credential_free": True,
            "positive_readiness_enabled": False,
            "dispatch_authority": False,
        })
        self.assertNotIn(MARKER, repr(result))

    def assert_refused(self, stdout, stderr, observed, expected=EXPECTED):
        with self.assertRaises(StatusIntegrityRefused) as caught:
            validate_status(stdout, stderr, expected, observed)
        self.assertEqual(str(caught.exception), "Claude stock status evidence refused")
        self.assertNotIn(MARKER, repr(caught.exception))
        self.assertIsNone(caught.exception.__context__)

    def test_candidate_accepts_missing_and_null_expiry_with_whitespace(self):
        for expiry in (False, True):
            with self.subTest(expiry=expiry):
                fields = dict(FIELDS, loginExpiresAt=None) if expiry else FIELDS
                stdout = b" \t\r\n" + capture(fields) + b"\t"
                result = validate_status(stdout, b"", EXPECTED, receipt(stdout))
                self.assert_result(result, SchemaVerdict.RECOGNIZED_LOGGED_OUT_SHAPE, True, expiry)

    def test_integrity_refuses_all_identity_drift(self):
        stdout = capture()
        drift = {
            "version": "2.1.333",
            "elf_sha256": "b" * 64,
            "elf_build_id": "a" * 38,
            "loader_closure_sha256": "c" * 64,
            "manifest_sha256": "d" * 64,
            "executable": f"/{MARKER}/other-claude",
            "profile": f"/{MARKER}/other-profile",
            "generation": "other-generation",
        }
        for field, value in drift.items():
            with self.subTest(field=field):
                self.assert_refused(stdout, b"", receipt(stdout, identity=replace(EXPECTED, **{field: value})))
        for field in ("version", "elf_sha256", "elf_build_id", "manifest_sha256"):
            with self.subTest(both=field):
                modified = replace(EXPECTED, **{field: drift[field]})
                self.assert_refused(stdout, b"", receipt(stdout, identity=modified), modified)

    def test_integrity_refuses_invalid_expected_identity_values(self):
        stdout = capture()
        for field, value in (
            ("executable", f"/{MARKER}/../claude"),
            ("profile", f"/{MARKER}//profile"),
            ("profile", f"/{MARKER}/profile\x00"),
            ("profile", "/" + "x" * 1024),
            ("profile", 7),
            ("generation", "x" * 65),
            ("generation", ""),
            ("loader_closure_sha256", "x" * 64),
        ):
            with self.subTest(field=field):
                identity = replace(EXPECTED, **{field: value})
                self.assert_refused(stdout, b"", receipt(stdout, identity=identity), identity)

    def test_integrity_requires_each_independent_receipt_fact(self):
        stdout = capture()
        facts = (
            "vendor_provenance_verified", "environment_closed", "private_cwd_empty", "private_profile_empty",
            "effective_profile_verified", "host_profile_denied", "egress_denied", "no_extra_descriptors",
            "no_helpers", "owned_scope_retired", "cgroup_leaf_absent", "owned_cleanup_verified",
        )
        for fact in facts:
            for invalid in (False, None, 1):
                with self.subTest(fact=fact, invalid=invalid):
                    self.assert_refused(stdout, b"", receipt(stdout, **{fact: invalid}))
        self.assert_refused(stdout, b"", None)

    def test_integrity_refuses_inconsistent_capture_receipt(self):
        stdout = capture()
        stderr = MARKER.encode()
        for changes in (
            {"argv": (EXPECTED.executable, "auth", "status", "--text")},
            {"argv": [EXPECTED.executable, "auth", "status"]},
            {"argv": (EXPECTED.executable, "status", "auth")},
            {"argv": (EXPECTED.executable, "auth", f"status{MARKER}")},
            {"stdout_sha256": "a" * 64},
            {"stderr_sha256": "a" * 64},
            {"stdout_size": len(stdout) - 1},
            {"stderr_size": 0},
            {"stderr_size": float(len(stderr))},
            {"exit_status": True},
            {"exit_status": 1.0},
            {"exit_status": -1},
            {"exit_status": 256},
            {"signal": 9},
            {"signal": 0},
            {"timed_out": True},
            {"timed_out": 0},
        ):
            with self.subTest(field=next(iter(changes))):
                self.assert_refused(stdout, stderr, receipt(stdout, stderr, **changes))

    def test_integrity_enforces_byte_caps_before_schema(self):
        stdout = capture()
        for out, err in (
            (stdout.ljust(8193), b""),
            (stdout, b"x" * 4097),
            (bytearray(stdout), b""),
            (stdout, bytearray()),
        ):
            with self.subTest(stdout_size=len(out), stderr_size=len(err)):
                self.assert_refused(out, err, receipt(out, err))
        at_cap = stdout.ljust(8192)
        self.assert_result(validate_status(at_cap, b"", EXPECTED, receipt(at_cap)),
                           SchemaVerdict.RECOGNIZED_LOGGED_OUT_SHAPE, True)
        at_stderr_cap = b"x" * 4096
        self.assert_result(validate_status(stdout, at_stderr_cap, EXPECTED, receipt(stdout, at_stderr_cap)),
                           SchemaVerdict.INCONCLUSIVE)

    def test_integrity_refuses_malformed_or_unbounded_json(self):
        bad = (
            b"\xff",
            b" ",
            b"[]",
            b"{}{}",
            b'{"x":"raw\x00"}',
            b'{"x":"escaped\\u0000"}',
            b'{"x":"escaped\\u007f"}',
            b'{"x":"escaped\\u0080"}',
            b'{"x":"escaped\\ud800"}',
            b'{"\\u0001":"value"}',
            b'{"x":NaN}',
            b'{"x":Infinity}',
            b'{"x":1e309}',
            b'{"x":1,"\\u0078":2}',
            b'{"x":{"y":1,"y":2}}',
            b'{"x":[{"y":[[]]}]}',
            b'{"x":' + b"[" * 1000 + b"]" * 1000 + b"}",
            capture({str(index): None for index in range(33)}),
            capture({"nested": {str(index): None for index in range(32)}}),
            capture({"x": "x" * 1025}),
            capture({"x" * 1025: None}),
        )
        for index, stdout in enumerate(bad):
            with self.subTest(index=index):
                self.assert_refused(stdout, b"", receipt(stdout))

    def test_verified_schema_discrepancy_is_fixed_inconclusive(self):
        for fields in (
            {key: value for key, value in FIELDS.items() if key != "loggedIn"},
            dict(FIELDS, loggedIn=0),
            dict(FIELDS, loggedIn=True),
            dict(FIELDS, authMethod="claude.ai"),
            dict(FIELDS, authMethod=MARKER),
            dict(FIELDS, authMethod=None),
            dict(FIELDS, configDirectory=f"/{MARKER}/unverified"),
            dict(FIELDS, configDirectory=[]),
            dict(FIELDS, loginExpiresAt=MARKER),
            dict(FIELDS, loginExpiresAt=False),
            dict(FIELDS, **{MARKER: "unrecognized"}),
            dict(FIELDS, apiProvider="firstParty"),
            {"unknown": ["escaped quote \"", "{[", "x" * 1024]},
            {str(index): None for index in range(32)},
        ):
            with self.subTest(fields=tuple(fields)):
                stdout = capture(fields)
                result = validate_status(stdout, b"", EXPECTED, receipt(stdout))
                self.assert_result(result, SchemaVerdict.INCONCLUSIVE)

    def test_verified_output_and_exit_discrepancies_are_inconclusive(self):
        for stdout, stderr, status in (
            (b"", b"", 1),
            (capture(), MARKER.encode(), 1),
            (capture(), b"", 0),
            (capture(), b"", 2),
        ):
            with self.subTest(stdout_size=len(stdout), stderr_size=len(stderr), status=status):
                result = validate_status(stdout, stderr, EXPECTED, receipt(stdout, stderr, exit_status=status))
                self.assert_result(result, SchemaVerdict.INCONCLUSIVE)

    def test_large_integer_schema_discrepancy_ignores_interpreter_limit(self):
        stdout = b'{"unknown":' + b"9" * 4500 + b"}"
        observed = receipt(stdout)
        prior_limit = sys.get_int_max_str_digits()
        try:
            for limit in (4300, 0):
                with self.subTest(limit=limit):
                    sys.set_int_max_str_digits(limit)
                    result = validate_status(stdout, b"", EXPECTED, observed)
                    self.assert_result(result, SchemaVerdict.INCONCLUSIVE)
        finally:
            sys.set_int_max_str_digits(prior_limit)

    def test_schema_discrepancy_does_not_mask_integrity_refusal(self):
        invalid_stdout = b'{"' + MARKER.encode() + b'":'
        stderr = MARKER.encode()
        self.assert_refused(invalid_stdout, stderr, receipt(invalid_stdout, stderr, exit_status=2))
        stdout = capture({MARKER: MARKER})
        self.assert_refused(stdout, stderr, receipt(stdout, stderr, egress_denied=False))


if __name__ == "__main__":
    unittest.main()
