"""Synthetic contract tests for strict relay invocation readback."""

from dataclasses import FrozenInstanceError, replace
import traceback
import unittest

from oc_providers.relay_launch_identity import (
    ContainerInvocationObservation,
    ProcessInvocationObservation,
    RelayInvocationExpectation,
    RelayInvocationRefused,
    verify_created_relay_invocation,
    verify_started_relay_invocation,
)

_INTERPRETER = "/usr/bin/python3.12"
_ARGS = ("-E", "-S", "-B", "/source/google_relay_entry.py")
_SUFFIX = ("--held-fixture",)
_LANG = "LANG=C.UTF-8"
_TZ = "TZ=UTC"
_ENVIRONMENT = (_LANG, "LC_ALL=C.UTF-8", _TZ, "container=podman")
_CWD = "/source"
_OTHER_CWD = "/different"
_MANIFEST = "a" * 64
_REFUSAL = "relay invocation readback refused"
_MAX_MINOR_SUFFIX = "/python3.99"
_ENTRYPOINT_FIELD = "entrypoint"
_COMMAND_FIELD = "command"
_ENVIRONMENT_FIELD = "environment"
_EXECUTABLE_FIELD = "executable"
_MANIFEST_FIELD = "source_manifest_sha256"


def _invocations(
    *,
    interpreter=_INTERPRETER,
    prefix=_ARGS,
    suffix=_SUFFIX,
    environment=_ENVIRONMENT,
    cwd=_CWD,
    manifest=_MANIFEST,
    explicit_entrypoint=False,
):
    argv = (interpreter, *prefix, *suffix)
    entrypoint = (interpreter,) if explicit_entrypoint else ()
    command = argv[len(entrypoint):]
    return (
        RelayInvocationExpectation(interpreter, entrypoint, command, environment, cwd, manifest),
        ContainerInvocationObservation(entrypoint, command, environment, cwd, manifest),
        ProcessInvocationObservation(interpreter, argv, environment, cwd, manifest),
    )


class _StringSubclass(str):
    pass


class _TupleSubclass(tuple):
    pass


class _ConfigSubclass(ContainerInvocationObservation):
    __slots__ = ()


class RelayInvocationTests(unittest.TestCase):
    def assertRefused(self, verifier, *invocations):
        with self.assertRaises(RelayInvocationRefused) as caught:
            verifier(*invocations)
        self.assertIs(type(caught.exception), RelayInvocationRefused)
        self.assertEqual(caught.exception.args, (_REFUSAL,))
        return caught.exception

    def assertFieldRefused(self, index, field, value):
        invocations = list(_invocations())
        invocations[index] = replace(invocations[index], **{field: value})
        if index < 2:
            self.assertRefused(verify_created_relay_invocation, *invocations[:2])
        self.assertRefused(verify_started_relay_invocation, *invocations)

    def test_both_command_splits_and_argument_count_boundaries(self):
        for explicit_entrypoint in (False, True):
            for length in (1, 16):
                with self.subTest(explicit_entrypoint=explicit_entrypoint, length=length):
                    invocations = _invocations(
                        suffix=("!",) * (length - 1) + ("~" * 1024,),
                        explicit_entrypoint=explicit_entrypoint,
                    )
                    self.assertIsNone(verify_created_relay_invocation(*invocations[:2]))
                    self.assertIsNone(verify_started_relay_invocation(*invocations))

    def test_empty_environment_and_root_cwd(self):
        invocations = _invocations(environment=(), cwd="/")
        self.assertIsNone(verify_created_relay_invocation(*invocations[:2]))
        self.assertIsNone(verify_started_relay_invocation(*invocations))

    def test_environment_order_is_independently_irrelevant_for_all_inputs(self):
        expected, container, process = _invocations()
        expected = replace(expected, environment=tuple(reversed(_ENVIRONMENT)))
        container = replace(container, environment=_ENVIRONMENT[1:] + _ENVIRONMENT[:1])
        process = replace(process, environment=_ENVIRONMENT[::2] + _ENVIRONMENT[1::2])
        self.assertIsNone(verify_created_relay_invocation(expected, container))
        self.assertIsNone(verify_started_relay_invocation(expected, container, process))

    def test_environment_subset_follows_expectation(self):
        expected, container, process = _invocations(environment=(_TZ,))
        self.assertIsNone(verify_started_relay_invocation(expected, container, process))
        self.assertRefused(
            verify_started_relay_invocation,
            expected,
            container,
            replace(process, environment=(_TZ, "container=podman")),
        )

    def test_versioned_interpreter_minor_bounds(self):
        for minor in (0, 9, 10, 99):
            with self.subTest(minor=minor):
                self.assertIsNone(
                    verify_started_relay_invocation(*_invocations(interpreter=f"/bin/python3.{minor}"))
                )

    def test_standalone_path_at_character_limit(self):
        interpreter = "/" + "a" * (1023 - len(_MAX_MINOR_SUFFIX)) + _MAX_MINOR_SUFFIX
        cwd = "/" + "b" * 1023
        self.assertEqual(len(interpreter), 1024)
        self.assertEqual(len(cwd), 1024)
        invocations = _invocations(interpreter=interpreter, cwd=cwd)
        self.assertIsNone(verify_created_relay_invocation(*invocations[:2]))
        self.assertIsNone(verify_started_relay_invocation(*invocations))

    def test_standalone_path_over_limit_independently(self):
        interpreter = "/" + "a" * (1024 - len(_MAX_MINOR_SUFFIX)) + _MAX_MINOR_SUFFIX
        self.assertEqual(len(interpreter), 1025)
        self.assertFieldRefused(0, "interpreter", interpreter)
        self.assertFieldRefused(2, _EXECUTABLE_FIELD, interpreter)
        for index in range(3):
            with self.subTest(index=index):
                self.assertFieldRefused(index, "cwd", "/" + "b" * 1024)

    def test_relative_and_noncanonical_paths(self):
        paths = (
            "", "source", "//source", "/source/", "/./source", "/source/..",
            "/so urce", "/sourcé", "/source\0", "/source\n", "/source\\sub",
        )
        for index in range(3):
            for path in paths:
                with self.subTest(index=index, path=path):
                    self.assertFieldRefused(index, "cwd", path)
        for prefix in ("", "//", "/./", "/p/../", "/p!/"):
            with self.subTest(prefix=prefix):
                path = prefix + "python3.12"
                self.assertFieldRefused(0, "interpreter", path)
                self.assertFieldRefused(2, _EXECUTABLE_FIELD, path)

    def test_nonversioned_and_noncanonical_interpreter_basenames(self):
        basenames = (
            "python", "python3", "python3.", "python3.00", "python3.01", "python3.100",
            "python3.-1", "python3.１２", "python3.12m", "pypy3.12",
        )
        for basename in basenames:
            with self.subTest(basename=basename):
                path = f"/bin/{basename}"
                self.assertRefused(verify_started_relay_invocation, *_invocations(interpreter=path))
                self.assertFieldRefused(2, _EXECUTABLE_FIELD, path)

    def test_missing_dto_or_uninitialized_slot_refuses(self):
        for index, invocation in enumerate(_invocations()):
            with self.subTest(index=index):
                invocations = list(_invocations())
                invocations[index] = None
                self.assertRefused(verify_started_relay_invocation, *invocations)
                invocations[index] = object.__new__(type(invocation))
                self.assertRefused(verify_started_relay_invocation, *invocations)

    def test_partially_initialized_dto_refuses_even_with_valid_others(self):
        expected, container, process = _invocations()
        object.__delattr__(container, _ENTRYPOINT_FIELD)
        self.assertRefused(verify_created_relay_invocation, expected, container)
        object.__delattr__(process, _ENVIRONMENT_FIELD)
        _, container, _ = _invocations()
        self.assertRefused(verify_started_relay_invocation, expected, container, process)

    def test_dto_subclass_refuses_even_with_identical_fields(self):
        expected, container, process = _invocations()
        subclass = _ConfigSubclass(
            container.entrypoint, container.command, container.environment,
            container.cwd, container.source_manifest_sha256,
        )
        self.assertRefused(verify_started_relay_invocation, expected, subclass, process)

    def test_exact_scalar_and_tuple_types_are_required(self):
        for index, invocation in enumerate(_invocations()):
            for field in invocation.__slots__:
                current = getattr(invocation, field)
                if isinstance(current, tuple):
                    invalid_values = (None, list(current), _TupleSubclass(current))
                else:
                    invalid_values = (None, current.encode("ascii"), _StringSubclass(current))
                for value in invalid_values:
                    with self.subTest(index=index, field=field, invalid_type=type(value)):
                        self.assertFieldRefused(index, field, value)

    def test_each_command_tuple_cap(self):
        full = (_INTERPRETER, *_ARGS, *_SUFFIX)
        for index in range(2):
            with self.subTest(index=index):
                self.assertFieldRefused(index, _ENTRYPOINT_FIELD, (_INTERPRETER, "-E"))
                self.assertFieldRefused(index, _COMMAND_FIELD, full + ("x",) * 16)
        self.assertFieldRefused(2, "argv", full + ("x",) * 16)
        expected, container, process = _invocations(explicit_entrypoint=True)
        overflow = expected.command + ("x",) * 16
        self.assertRefused(
            verify_created_relay_invocation, replace(expected, command=overflow), container
        )
        self.assertRefused(
            verify_started_relay_invocation, expected, replace(container, command=overflow), process
        )

    def test_arg_words_are_bounded_exact_visible_ascii(self):
        invalid_words = ("", "x" * 1025, " ", "a b", "café", "\x1f", "\x7f", _StringSubclass("x"), 7)
        prefix = (_INTERPRETER, *_ARGS)
        for word in invalid_words:
            with self.subTest(kind=type(word), sample=repr(word)[:16]):
                self.assertFieldRefused(0, _COMMAND_FIELD, (*prefix, word))
                self.assertFieldRefused(1, _COMMAND_FIELD, (*prefix, word))
                self.assertFieldRefused(2, "argv", (*prefix, word))

    def test_omitted_reordered_and_repeated_flags_and_wrong_entry_script(self):
        bad_prefixes = (
            ("-E", "-S", _ARGS[-1]),
            ("-E", "-B", "-S", _ARGS[-1]),
            ("-E", "-S", "-E", _ARGS[-1]),
            ("-E", "-S", "-B", "/source/different.py"),
        )
        for prefix in bad_prefixes:
            with self.subTest(prefix=prefix):
                argv = (_INTERPRETER, *prefix, "fixed-first", "fixed-second")
                self.assertFieldRefused(0, _COMMAND_FIELD, argv)
                self.assertFieldRefused(1, _COMMAND_FIELD, argv)
                self.assertFieldRefused(2, "argv", argv)

    def test_empty_suffix_is_refused_even_with_matching_observations(self):
        for explicit_entrypoint in (False, True):
            with self.subTest(explicit_entrypoint=explicit_entrypoint):
                invocations = _invocations(suffix=(), explicit_entrypoint=explicit_entrypoint)
                self.assertRefused(verify_created_relay_invocation, *invocations[:2])
                self.assertRefused(verify_started_relay_invocation, *invocations)

    def test_changed_suffix_executable_and_cwd_refuse(self):
        argv = (_INTERPRETER, *_ARGS, "changed-suffix")
        self.assertFieldRefused(1, _COMMAND_FIELD, argv)
        self.assertFieldRefused(2, "argv", argv)
        self.assertFieldRefused(2, _EXECUTABLE_FIELD, "/usr/bin/python3.13")
        self.assertFieldRefused(2, "argv", ("/bin/python3.12", *_ARGS, *_SUFFIX))
        self.assertFieldRefused(1, "cwd", _OTHER_CWD)
        self.assertFieldRefused(2, "cwd", _OTHER_CWD)

    def test_alternate_command_split_refused_even_with_correct_live_argv(self):
        expected, _, process = _invocations()
        _, alternative, _ = _invocations(explicit_entrypoint=True)
        self.assertRefused(verify_created_relay_invocation, expected, alternative)
        self.assertRefused(verify_started_relay_invocation, expected, alternative, process)

    def test_wrapper_and_ambient_entrypoint_refused(self):
        for index in range(2):
            with self.subTest(index=index):
                self.assertFieldRefused(index, _ENTRYPOINT_FIELD, ("/bin/sh",))

    def test_manifest_digest_shape_and_exact_content_identity(self):
        for index in range(3):
            for digest in ("A" * 64, "g" * 64, "e" * 63, "f" * 65):
                with self.subTest(index=index, digest=digest):
                    self.assertFieldRefused(index, _MANIFEST_FIELD, digest)
        self.assertFieldRefused(0, _MANIFEST_FIELD, "b" * 64)
        self.assertFieldRefused(1, _MANIFEST_FIELD, "b" * 64)
        self.assertFieldRefused(2, _MANIFEST_FIELD, "c" * 64)

    def test_rejects_malformed_duplicate_and_hostile_environment_in_each_dto(self):
        environments = (
            ("",), ("LANG",), ("=C.UTF-8",), ("lang=C.UTF-8",), ("LANG=C.UTF-8=late",),
            ("LANG=C.UTF-8\n",), ("LANG=C.UTF-８",), ("TZ=" + "x" * 62,),
            (_LANG, _LANG),
            (_LANG, "LANG=en_US.UTF-8"),
            (*_ENVIRONMENT, _TZ),
            ("TZ=LOCAL",), ("container=docker",), ("PATH=/bin",), ("HOME=/tmp",),
            ("PYTHONPATH=/tmp",), ("HTTP_PROXY=example",), ("CONFIG=secret",),
            (_StringSubclass(_TZ),), (None,),
        )
        for index in range(3):
            for name, environment in enumerate(environments):
                with self.subTest(index=index, case=name):
                    self.assertFieldRefused(index, _ENVIRONMENT_FIELD, environment)

    def test_matching_observations_do_not_excuse_invalid_shape(self):
        cases = {
            "wrong argv prefix": _invocations(prefix=("-e", *_ARGS[1:])),
            "disallowed environment value": _invocations(environment=("LANG=C",)),
            "noncanonical cwd": _invocations(cwd="/source/./held"),
            "uppercase manifest digest": _invocations(manifest="B" * 64),
        }
        for case, invocations in cases.items():
            with self.subTest(case=case, stage="created"):
                self.assertRefused(verify_created_relay_invocation, *invocations[:2])
            with self.subTest(case=case, stage="started"):
                self.assertRefused(verify_started_relay_invocation, *invocations)

    def test_each_environment_rejects_duplicate_with_matching_distinct_entries(self):
        valid = _invocations(environment=(_LANG, _TZ))
        duplicate = (_LANG, _TZ, _LANG)
        for index in range(3):
            invocations = list(valid)
            invocations[index] = replace(invocations[index], environment=duplicate)
            with self.subTest(index=index):
                self.assertRefused(verify_started_relay_invocation, *invocations)

    def test_removed_environment_entries_refuse_against_populated_expectation(self):
        for index in range(3):
            with self.subTest(index=index):
                self.assertFieldRefused(index, _ENVIRONMENT_FIELD, _ENVIRONMENT[:-1])
        self.assertFieldRefused(1, _ENVIRONMENT_FIELD, ())
        self.assertFieldRefused(2, _ENVIRONMENT_FIELD, ())

    def test_unavailable_entrypoint_or_environment_is_not_empty(self):
        expected, container, process = _invocations(environment=())
        unavailable = {_ENTRYPOINT_FIELD: None}
        self.assertRefused(
            verify_created_relay_invocation, expected, replace(container, **unavailable)
        )
        unavailable = {_ENVIRONMENT_FIELD: None}
        self.assertRefused(
            verify_started_relay_invocation, expected, container, replace(process, **unavailable)
        )

    def test_dtos_are_frozen_and_repr_does_not_expose_values(self):
        for invocation in _invocations():
            with self.subTest(dto=type(invocation)):
                self.assertFalse(hasattr(invocation, "__dict__"))
                self.assertNotIn(_CWD, repr(invocation))
                self.assertNotIn(_MANIFEST, repr(invocation))
                self.assertNotIn(_ENVIRONMENT[0], repr(invocation))
                with self.assertRaises(FrozenInstanceError):
                    invocation.cwd = _OTHER_CWD

    def test_refusal_has_fixed_details_and_no_input_rendered(self):
        sentinel = "sentinel-private-malformed-env-value"
        expected, container, process = _invocations()
        process = replace(process, environment=(f"TOKEN={sentinel}",))
        error = self.assertRefused(verify_started_relay_invocation, expected, container, process)
        self.assertIsNone(error.__cause__)
        self.assertIsNone(error.__context__)
        self.assertFalse(hasattr(error, "__notes__"))
        self.assertEqual(vars(error), {})
        self.assertNotIn(sentinel, "".join(traceback.format_exception_only(error)))

    def test_refusal_suppresses_unrelated_active_exception_rendering(self):
        expected, container, _ = _invocations()
        sentinel = "sentinel-unrelated-caller-error"
        try:
            raise RuntimeError(sentinel)
        except RuntimeError:
            error = self.assertRefused(verify_started_relay_invocation, expected, container, None)
        self.assertTrue(error.__suppress_context__)
        self.assertNotIn(sentinel, "".join(traceback.format_exception(error)))


if __name__ == "__main__":
    unittest.main()
