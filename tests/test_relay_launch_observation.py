"""Synthetic tests for the native relay inspection receipt boundary."""

import json
from traceback import walk_tb
import unittest
from unittest.mock import patch

from oc_providers.relay_launch_identity import (
    ContainerInvocationObservation,
    RelayInvocationExpectation,
    RelayInvocationRefused,
    verify_created_relay_invocation,
)
from oc_providers.relay_launch_observation import (
    RelayContainerObservationRefused,
    decode_relay_container_invocation,
)

_CONTAINER_ID = "a" * 64
_MANIFEST = "b" * 64
_OTHER_ID = "c" * 64
_INTERPRETER = "/usr/bin/python3.12"
_COMMAND = ("-E", "-S", "-B", "/source/google_relay_entry.py", "--held")
_TZ = "TZ=UTC"
_LANG = "LANG=C.UTF-8"
_ENVIRONMENT = (_TZ, _LANG)
_CWD = "/source"
_REFUSAL = "relay container invocation readback refused"
_ENTRYPOINT_FIELD = "Entrypoint"
_COMMAND_FIELD = "Cmd"
_ENV_FIELD = "Env"
_CWD_FIELD = "WorkingDir"
_CONFIG_FIELD = "Config"


class _BytesSubclass(bytes):
    pass


class _StringSubclass(str):
    pass


def _record(**config_values):
    config = {
        _ENTRYPOINT_FIELD: [_INTERPRETER],
        _COMMAND_FIELD: list(_COMMAND),
        _ENV_FIELD: list(_ENVIRONMENT),
        _CWD_FIELD: _CWD,
    }
    config.update(config_values)
    return {"Id": _CONTAINER_ID, _CONFIG_FIELD: config}


def _json(value):
    return json.dumps(value, ensure_ascii=True, separators=(",", ":")).encode("ascii")


def _receipt(**config_values):
    return _json([_record(**config_values)])


def _ignored_value(value):
    return _receipt()[:-2] + b',"ignored":' + value + b'}]'


class RelayContainerObservationTests(unittest.TestCase):
    def decode(self, receipt, *, container_id=_CONTAINER_ID, manifest=_MANIFEST):
        return decode_relay_container_invocation(
            receipt, expected_container_id=container_id, observed_source_manifest_sha256=manifest
        )

    def assertRefused(self, receipt, **pins):
        with self.assertRaises(RelayContainerObservationRefused) as caught:
            self.decode(receipt, **pins)
        refusal = caught.exception
        self.assertIs(type(refusal), RelayContainerObservationRefused)
        self.assertEqual(refusal.args, (_REFUSAL,))
        return refusal

    def assertConfigRefused(self, field, *values):
        for value in values:
            with self.subTest(field=field, value=value):
                self.assertRefused(_receipt(**{field: value}))

    def test_native_fields_project_to_the_existing_comparator_dto(self):
        observation = self.decode(_receipt())
        expected = RelayInvocationExpectation(
            _INTERPRETER, (_INTERPRETER,), _COMMAND, _ENVIRONMENT, _CWD, _MANIFEST
        )
        self.assertIs(type(observation), ContainerInvocationObservation)
        self.assertEqual(
            observation,
            ContainerInvocationObservation((_INTERPRETER,), _COMMAND, _ENVIRONMENT, _CWD, _MANIFEST),
        )
        self.assertIsNone(verify_created_relay_invocation(expected, observation))

    def test_empty_environment_is_explicit(self):
        self.assertEqual(self.decode(_receipt(Env=[])).environment, ())

    def test_arguments_and_environment_keep_order_and_repetitions(self):
        command = _COMMAND + ("--first", "--second", "--first")
        environment = (_TZ, "UNKNOWN=1", _TZ)
        observation = self.decode(_receipt(Cmd=command, Env=environment))
        self.assertEqual(observation.command, command)
        self.assertEqual(observation.environment, environment)

    def test_environment_policy_is_enforced_by_the_comparator(self):
        expected = RelayInvocationExpectation(
            _INTERPRETER, (_INTERPRETER,), _COMMAND, _ENVIRONMENT, _CWD, _MANIFEST
        )
        for environment in (
            (_TZ, _LANG, _TZ),
            (_TZ, "UNKNOWN=1"),
            (_TZ, "no-equals"),
        ):
            with self.subTest(environment=environment):
                observation = self.decode(_receipt(Env=environment))
                self.assertEqual(observation.environment, environment)
                with self.assertRaises(RelayInvocationRefused):
                    verify_created_relay_invocation(expected, observation)

    def test_projection_does_not_apply_path_or_command_policy(self):
        observation = self.decode(_receipt(Entrypoint=["relative"], Cmd=list("ABCDE"), WorkingDir="relative"))
        self.assertEqual(observation.entrypoint, ("relative",))
        self.assertEqual(observation.command, tuple("ABCDE"))
        self.assertEqual(observation.cwd, "relative")

    def test_independent_source_pin_ignores_competing_inspect_fields(self):
        record = _record(source_manifest_sha256=_OTHER_ID)
        record.update(Labels={"source_manifest_sha256": _OTHER_ID}, source_manifest_sha256=_OTHER_ID)
        self.assertEqual(self.decode(_json([record])).source_manifest_sha256, _MANIFEST)

    def test_receipt_and_pins_require_exact_argument_types(self):
        receipt = _receipt()
        for value in (bytearray(receipt), memoryview(receipt), receipt.decode(), _BytesSubclass(receipt), None):
            with self.subTest(receipt_type=type(value)):
                self.assertRefused(value)
        self.assertRefused(receipt, container_id=_StringSubclass(_CONTAINER_ID))
        self.assertRefused(receipt, manifest=_StringSubclass(_MANIFEST))

    def test_independent_id_and_manifest_must_be_full_lowercase_hex(self):
        receipt = _receipt()
        for pin in ("container_id", "manifest"):
            for malformed in ("", "a" * 63, "a" * 65, "A" * 64, "g" * 64, b"a" * 64, 9, None):
                with self.subTest(pin=pin, malformed=malformed):
                    self.assertRefused(receipt, **{pin: malformed})
        self.assertRefused(receipt, container_id=_OTHER_ID)

    def test_record_id_must_match_full_pin(self):
        for wrong_id in (_OTHER_ID, _CONTAINER_ID[:12], _CONTAINER_ID.upper(), 123, None, []):
            with self.subTest(record_id=wrong_id):
                record = _record()
                record["Id"] = wrong_id
                self.assertRefused(_json([record]))
        record = _record()
        record["ID"] = record.pop("Id")
        self.assertRefused(_json([record]))

    def test_requires_one_native_inspect_record(self):
        for envelope in (_record(), [], [_record(), _record()], [None], [[]], [1], "record", None):
            with self.subTest(envelope=envelope):
                self.assertRefused(_json(envelope))

    def test_requires_native_config_object(self):
        for config in (None, [], "{}", 10, False):
            with self.subTest(config=config):
                record = _record()
                record[_CONFIG_FIELD] = config
                self.assertRefused(_json([record]))
        record = _record()
        record["config"] = record.pop(_CONFIG_FIELD)
        self.assertRefused(_json([record]))

    def test_config_fields_have_no_fallback(self):
        for field in (_ENTRYPOINT_FIELD, _COMMAND_FIELD, _ENV_FIELD, _CWD_FIELD):
            with self.subTest(field=field):
                record = _record()
                value = record[_CONFIG_FIELD].pop(field)
                record[_CONFIG_FIELD][field.lower()] = value
                record.update({field: value, "Path": _INTERPRETER, "Args": list(_COMMAND), "Labels": {field: value}})
                self.assertRefused(_json([record]))

    def test_refuses_legacy_or_missing_entrypoint_variants(self):
        self.assertConfigRefused(_ENTRYPOINT_FIELD, None, "", _INTERPRETER, [], [_INTERPRETER, "-E"])

    def test_refuses_wrong_invocation_field_shapes(self):
        self.assertConfigRefused(_COMMAND_FIELD, None, "-E", {"0": "-E"}, 3)
        self.assertConfigRefused(_ENV_FIELD, None, "", _LANG, {"LANG": "C.UTF-8"}, 1)
        self.assertConfigRefused(_CWD_FIELD, None, [], [_CWD], 3, True)

    def test_list_caps_and_minimum_command_length(self):
        command = list("a" * 20)
        environment = ["e"] * 16
        at_limit = self.decode(_receipt(Cmd=command, Env=environment))
        self.assertEqual(at_limit.command, tuple(command))
        self.assertEqual(at_limit.environment, tuple(environment))
        self.assertConfigRefused(_COMMAND_FIELD, command[:4], command + ["x"])
        self.assertConfigRefused(_ENV_FIELD, environment + ["x"])

    def test_word_limits_and_visible_ascii_endpoints(self):
        max_word = "!" * 1023 + "~"
        max_env = "~" * 63 + "!"
        at_limit = self.decode(_receipt(Entrypoint=[max_word], Cmd=[max_word] * 5, Env=[max_env], WorkingDir=max_word))
        self.assertEqual(at_limit.entrypoint, (max_word,))
        self.assertEqual(at_limit.command, (max_word,) * 5)
        self.assertEqual(at_limit.cwd, max_word)
        self.assertEqual(at_limit.environment, (max_env,))
        self.assertConfigRefused(_ENTRYPOINT_FIELD, [max_word + "!"])
        self.assertConfigRefused(_COMMAND_FIELD, [*_COMMAND[:4], max_word + "!"])
        self.assertConfigRefused(_CWD_FIELD, max_word + "!")
        self.assertConfigRefused(_ENV_FIELD, [max_env + "!"])

    def test_every_consumed_word_requires_exact_visible_ascii_string(self):
        for word in ("", "a b", "\x00", "\t", "\n", "\x7f", "é", "\ud800", None, 1, 1.5, True, []):
            self.assertConfigRefused(_ENTRYPOINT_FIELD, [word])
            self.assertConfigRefused(_COMMAND_FIELD, [*_COMMAND[:4], word])
            self.assertConfigRefused(_ENV_FIELD, [word])
            self.assertConfigRefused(_CWD_FIELD, word)

    def test_document_byte_limit_before_parsing(self):
        receipt = _receipt()
        at_limit = receipt.ljust(128 * 1024)
        self.assertEqual(self.decode(at_limit), self.decode(receipt))
        self.assertRefused(at_limit + b" ")
        self.assertRefused(b"")

    def test_malformed_json_encoding_and_trailing_payload(self):
        receipt = _receipt()
        for malformed in (
            b"\xef\xbb\xbf" + receipt,
            receipt.replace(b"/source", b"/\xff", 1),
            receipt[:-1],
            b"]" + receipt + b"[",
            receipt + b"{}",
            receipt + b"\x00",
            _ignored_value(b'{"value":1,}'),
            _ignored_value(b'["\\q"]'),
            b'["unterminated',
        ):
            with self.subTest(malformed=malformed):
                self.assertRefused(malformed)

    def test_duplicate_decoded_keys_refused_at_every_scope(self):
        receipt = _receipt()
        for duplicate in (
            receipt.replace(b'{"Id":', b'{"\\u0049d":null,"Id":', 1),
            receipt.replace(b'"Config":{"Entrypoint":', b'"Config":{"Entrypoint":null,"Entrypoint":', 1),
            _ignored_value(b'[{"nested":[{"same":1,"s\\u0061me":2}]}]'),
        ):
            with self.subTest(duplicate=duplicate):
                self.assertRefused(duplicate)

    def test_ignored_nested_strings_do_not_count_as_depth(self):
        previous = _record()
        previous["ignored"] = {"key": ['{"text": "' + "[" * 100 + '\\"' + "]" * 100 + '"}']}
        self.assertEqual(self.decode(_json([previous])), self.decode(_receipt()))

    def test_document_depth_limit_includes_arrays_and_objects(self):
        # The receipt array and record add two levels.
        at_limit = b'{"obj":[' * 15 + b'0' + b']}' * 15
        self.assertEqual(self.decode(_ignored_value(at_limit)), self.decode(_receipt()))
        self.assertRefused(_ignored_value(b"[" + at_limit + b"]"))

    def test_ignored_numbers_have_raw_token_bounds_for_int_and_float(self):
        integer = b"1" * 64
        decimal = b"-1." + b"1" * 61
        for number in (integer, decimal, b"1e309"):
            with self.subTest(number=number):
                self.assertEqual(self.decode(_ignored_value(number)), self.decode(_receipt()))
        for number in (integer + b"1", decimal + b"1", b"NaN", b"Infinity", b"-Infinity"):
            with self.subTest(number=number):
                self.assertRefused(_ignored_value(number))

    def test_refusal_contains_no_raw_parse_error_or_input(self):
        receipt = _ignored_value(b'{"synthetic-private-text":}')
        try:
            self.decode(receipt)
        except RelayContainerObservationRefused as refusal:
            self.assertIs(type(refusal), RelayContainerObservationRefused)
            self.assertEqual(refusal.args, (_REFUSAL,))
            self.assertIsNone(refusal.__context__)
            self.assertIsNone(refusal.__cause__)
            self.assertFalse(hasattr(refusal, "__notes__"))
            self.assertEqual(vars(refusal), {})
            self.assertNotIn("synthetic-private-text", repr(refusal))

            decoder_locals = [
                set(frame.f_locals)
                for frame, _ in walk_tb(refusal.__traceback__)
                if frame.f_code is decode_relay_container_invocation.__code__
            ]
            self.assertEqual(len(decoder_locals), 1)
            raw_argument_names = {"inspect_json", "expected_container_id", "observed_source_manifest_sha256"}
            self.assertEqual(decoder_locals[0] & raw_argument_names, set())
        else:
            self.fail("invalid inspection receipt did not raise")

    def test_decoding_only_uses_supplied_bytes(self):
        receipt = _receipt()
        failure = receipt + b"{}"
        with (
            patch("builtins.open", side_effect=AssertionError("file read")),
            patch("subprocess.Popen", side_effect=AssertionError("process start")),
            patch("socket.socket", side_effect=AssertionError("socket open")),
        ):
            self.assertEqual(self.decode(receipt).command, _COMMAND)
            self.assertRefused(failure)
