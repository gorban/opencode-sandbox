"""Offline byte vectors and refusal checks for the private stock release."""

import unittest

from stock_role_frame import MAX_FRAME_BYTES, RoleFrameError, decode, encode, project


GENERATION = "00112233445546778899aabbccddeeff"
OTHER_GENERATION = "00112233445546778899aabbccddee01"
HEADER_PREFIX = bytes.fromhex("4f43424f4f54303100112233445546778899aabbccddeeff")
SESSION_ID = b"ses_Az09"
TUI_FRAME = HEADER_PREFIX + b"\x01\x00"
LIST_FRAME = HEADER_PREFIX + b"\x02\x00"
EXPORT_FRAME = HEADER_PREFIX + b"\x03\x08" + SESSION_ID
ACCEPTED_READ = {"eof_observed_ns": 95, "deadline_ns": 100}
STOCK_ENV = (
    b"PATH=/usr/bin:/bin",
    b"TERM=xterm-256color",
    b"LANG=C.UTF-8",
    b"OPENCODE_CONFIG_PROJECT_DISABLE=true",
    b"OPENCODE_DISABLE_MODELS_FETCH=true",
    b"OPENCODE_DISABLE_FREE_MODELS=true",
    b"OPENCODE_DISABLE_AUTOUPDATE=true",
    b"OPENCODE_DISABLE_CLAUDE_CODE=true",
    b"LD_LIBRARY_PATH=/stock/lib",
    b"HOME=/run/oc-stock/home",
    b"XDG_CONFIG_HOME=/run/oc-stock/config",
    b"XDG_DATA_HOME=/run/oc-stock/data",
    b"XDG_STATE_HOME=/run/oc-stock/state",
    b"XDG_CACHE_HOME=/run/oc-stock/cache",
    b"XDG_RUNTIME_DIR=/run/oc-stock/run",
    b"XDG_CONFIG_DIRS=/run/oc-stock/config-defaults",
    b"XDG_DATA_DIRS=/run/oc-stock/data-defaults",
    b"OPENCODE_CONFIG=/run/oc-stock-config/opencode.json",
)


def project_read(frame, role="tui", **override):
    expected = dict(expected_role=role, expected_generation_hex=GENERATION, **ACCEPTED_READ)
    expected.update(override)
    return project(frame, **expected)


class RoleFrameTests(unittest.TestCase):
    def test_rfc_order_and_role_bytes(self):
        self.assertEqual(len(TUI_FRAME), 26)
        self.assertEqual(encode("tui", GENERATION), TUI_FRAME)
        self.assertEqual(encode("list", GENERATION), LIST_FRAME)
        self.assertEqual(encode("export", GENERATION, SESSION_ID), EXPORT_FRAME)

    def test_decode_returns_only_role_payload(self):
        for role, frame, session_id in (
            ("tui", TUI_FRAME, b""),
            ("list", LIST_FRAME, b""),
            ("export", EXPORT_FRAME, SESSION_ID),
        ):
            with self.subTest(role=role):
                self.assertEqual(
                    decode(frame, expected_role=role, expected_generation_hex=GENERATION, **ACCEPTED_READ),
                    session_id,
                )

    def test_stock_projection_matches_all_exact_vectors(self):
        stock_executable = b"/stock/opencode"
        for role, frame, argv in (
            ("tui", TUI_FRAME, (stock_executable, b"/sandbox/construct")),
            ("list", LIST_FRAME, (stock_executable, b"--standalone", b"session", b"list", b"--format", b"json")),
            ("export", EXPORT_FRAME, (stock_executable, b"--standalone", b"session", b"export", SESSION_ID)),
        ):
            with self.subTest(role=role):
                result = project_read(frame, role)
                self.assertEqual(result.argv, argv)
                self.assertEqual(result.env, STOCK_ENV)
                self.assertEqual(len({entry.split(b"=", 1)[0] for entry in result.env}), 18)
                self.assertEqual(result.cwd, b"/sandbox/construct")

    def test_export_id_length_endpoints(self):
        for suffix in (b"0", b"Az09" * 16):
            with self.subTest(length=len(suffix)):
                session_id = b"ses_" + suffix
                frame = HEADER_PREFIX + b"\x03" + bytes([len(session_id)]) + session_id
                self.assertEqual(encode("export", GENERATION, session_id), frame)
                self.assertEqual(project_read(frame, "export").argv[-1], session_id)
        self.assertEqual(len(frame), 94)
        self.assertEqual(MAX_FRAME_BYTES, 94)

    def test_roles_cannot_consume_one_anothers_frames(self):
        for role, frame in (
            ("tui", LIST_FRAME), ("tui", EXPORT_FRAME), ("list", TUI_FRAME),
            ("list", EXPORT_FRAME), ("export", TUI_FRAME), ("export", LIST_FRAME),
        ):
            with self.subTest(role=role, frame=frame), self.assertRaises(RoleFrameError):
                project_read(frame, role)

    def test_invalid_roles_and_wire_role_bytes(self):
        for role in ("", "TUI", "export ", "form", 1, b"tui"):
            with self.subTest(role=role):
                with self.assertRaises(RoleFrameError):
                    encode(role, GENERATION)
                with self.assertRaises(RoleFrameError):
                    project_read(TUI_FRAME, role)
        for role_byte in (0, 4, 255):
            with self.subTest(role_byte=role_byte), self.assertRaises(RoleFrameError):
                project_read(HEADER_PREFIX + bytes([role_byte, 0]))

    def test_wrong_magic_and_wrong_or_stale_generation(self):
        for frame in (b"OCBOOT02" + TUI_FRAME[8:], b"OCSPLIT1" + TUI_FRAME[8:],
                      encode("tui", OTHER_GENERATION), TUI_FRAME[:8] + b"\0" * 16 + TUI_FRAME[24:]):
            with self.subTest(frame=frame), self.assertRaises(RoleFrameError):
                project_read(frame)
        with self.assertRaises(RoleFrameError):
            project_read(TUI_FRAME, expected_generation_hex=OTHER_GENERATION)

    def test_expected_generation_is_nonzero_exact_lowercase_hex(self):
        for generation in ("0" * 32, GENERATION.upper(), GENERATION + "\n", GENERATION[:-1], "９" + GENERATION[1:],
                           " " + GENERATION[1:], "g" + GENERATION[1:], b"0" * 32, None):
            with self.subTest(generation=generation):
                with self.assertRaises(RoleFrameError):
                    project_read(TUI_FRAME, expected_generation_hex=generation)
                with self.assertRaises(RoleFrameError):
                    encode("tui", generation)

    def test_tui_and_list_refuse_any_payload(self):
        for role, role_byte in (("tui", 1), ("list", 2)):
            with self.subTest(role=role):
                with self.assertRaises(RoleFrameError):
                    encode(role, GENERATION, SESSION_ID)
                with self.assertRaises(RoleFrameError):
                    project_read(HEADER_PREFIX + bytes([role_byte, len(SESSION_ID)]) + SESSION_ID, role)

    def test_export_refuses_missing_and_non_ascii_or_option_like_ids(self):
        for session_id in (b"", b"ses_", b"--help", b"ses_a-b", b"ses_a_b", b"ses_a\n", b"ses_\0",
                           b"ses_\xc3\xa9", b"ses_\xff", b"ses_ a", b"ses_" + b"A" * 65):
            frame = HEADER_PREFIX + bytes([3, len(session_id)]) + session_id
            with self.subTest(session_id=session_id):
                with self.assertRaises(RoleFrameError):
                    encode("export", GENERATION, session_id)
                with self.assertRaises(RoleFrameError):
                    project_read(frame, "export")

    def test_frame_and_id_require_actual_byte_strings(self):
        for value in (None, "", bytearray(TUI_FRAME), memoryview(TUI_FRAME), 0):
            with self.subTest(value=value):
                with self.assertRaises(RoleFrameError):
                    project_read(value)
                with self.assertRaises(RoleFrameError):
                    encode("tui", GENERATION, value)

    def test_refuses_wrong_count_and_all_prefix_truncations(self):
        for count in (0, 7, 9, 255):
            with self.subTest(count=count), self.assertRaises(RoleFrameError):
                project_read(EXPORT_FRAME[:25] + bytes([count]) + SESSION_ID, "export")
        for role, frame in (("tui", TUI_FRAME), ("list", LIST_FRAME), ("export", EXPORT_FRAME)):
            for length in range(len(frame)):
                with self.subTest(role=role, length=length), self.assertRaises(RoleFrameError):
                    project_read(frame[:length], role)

    def test_refuses_trailing_bytes_and_repeated_frames(self):
        for role, frame in (("tui", TUI_FRAME), ("list", LIST_FRAME), ("export", EXPORT_FRAME)):
            for suffix in (b"\0", TUI_FRAME, frame, b"x" * 200):
                with self.subTest(role=role, suffix=suffix), self.assertRaises(RoleFrameError):
                    project_read(frame + suffix, role)
        maximum = encode("export", GENERATION, b"ses_" + b"x" * 64)
        with self.assertRaises(RoleFrameError):
            project_read(maximum + b"\0", "export")

    def test_refuses_missing_late_and_invalid_eof_or_deadline(self):
        for observations in (
            {"eof_observed_ns": None}, {"eof_observed_ns": 101}, {"eof_observed_ns": -1},
            {"eof_observed_ns": True}, {"eof_observed_ns": 95.0}, {"deadline_ns": None},
            {"deadline_ns": False}, {"deadline_ns": 94}, {"deadline_ns": -1},
            {"deadline_ns": 100.0}, {"deadline_ns": 1 << 64},
        ):
            with self.subTest(observations=observations), self.assertRaises(RoleFrameError):
                project_read(TUI_FRAME, **observations)
        self.assertEqual(project_read(TUI_FRAME, eof_observed_ns=100), project_read(TUI_FRAME))
        self.assertEqual(project_read(TUI_FRAME, eof_observed_ns=(1 << 64) - 1, deadline_ns=(1 << 64) - 1),
                         project_read(TUI_FRAME))


if __name__ == "__main__":
    unittest.main()
