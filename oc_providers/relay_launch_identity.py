"""Compare complete relay invocation evidence supplied by the trusted host owner."""

from dataclasses import dataclass, fields
import re

_REFUSAL = "relay invocation readback refused"
_MAX_WORD_LENGTH = 1024
_PATH_COMPONENT = re.compile(r"[A-Za-z0-9._-]+")
_INTERPRETER_BASENAME = re.compile(r"python3\.(?:0|[1-9]\d?)", re.ASCII)
_MANIFEST_DIGEST = re.compile(r"[0-9a-f]{64}")
_ARG_WORD = re.compile(r"[!-~]+")
_RELAY_ARGS = ("-E", "-S", "-B", "/source/google_relay_entry.py")
_ALLOWED_ENVIRONMENT = frozenset(
    {"LANG=C.UTF-8", "LC_ALL=C.UTF-8", "TZ=UTC", "container=podman"}
)


class RelayInvocationRefused(ValueError):
    """The expected or observed relay invocation was invalid or mismatched."""


@dataclass(frozen=True, slots=True, repr=False)
class RelayInvocationExpectation:
    """Independently pinned invocation for the held relay deployment."""

    interpreter: str
    entrypoint: tuple[str, ...]
    command: tuple[str, ...]
    environment: tuple[str, ...]
    cwd: str
    source_manifest_sha256: str


@dataclass(frozen=True, slots=True, repr=False)
class ContainerInvocationObservation:
    """Complete container config and independently observed source manifest."""

    entrypoint: tuple[str, ...]
    command: tuple[str, ...]
    environment: tuple[str, ...]
    cwd: str
    source_manifest_sha256: str


@dataclass(frozen=True, slots=True, repr=False)
class ProcessInvocationObservation:
    """Authenticated exec-time invocation and live identity for the held task.

    The collector independently pins executable custody and authenticates
    argv and environment. Procfs readback alone is corroboration only.
    """

    executable: str
    argv: tuple[str, ...]
    environment: tuple[str, ...]
    cwd: str
    source_manifest_sha256: str


def _complete_dto(value, expected_type: type) -> bool:
    return type(value) is expected_type and all(hasattr(value, field.name) for field in fields(value))


def _canonical_path(path: str) -> bool:
    if type(path) is not str or not 1 <= len(path) <= _MAX_WORD_LENGTH:
        return False
    if path == "/":
        return True
    return path.startswith("/") and all(
        component not in {".", ".."} and _PATH_COMPONENT.fullmatch(component) is not None
        for component in path[1:].split("/")
    )


def _interpreter_path(path: str) -> bool:
    return _canonical_path(path) and _INTERPRETER_BASENAME.fullmatch(path.rpartition("/")[2]) is not None


def _manifest_digest(digest: str) -> bool:
    return type(digest) is str and len(digest) == 64 and _MANIFEST_DIGEST.fullmatch(digest) is not None


def _argument_word(word: str) -> bool:
    return (
        type(word) is str
        and 1 <= len(word) <= _MAX_WORD_LENGTH
        and _ARG_WORD.fullmatch(word) is not None
    )


def _argument_tuple(words: tuple[str, ...], minimum: int, maximum: int) -> bool:
    return (
        type(words) is tuple
        and minimum <= len(words) <= maximum
        and all(_argument_word(word) for word in words)
    )


def _strict_config_argv(
    interpreter: str, entrypoint: tuple[str, ...], command: tuple[str, ...]
) -> tuple[str, ...]:
    if not _argument_tuple(entrypoint, 0, 1):
        raise RelayInvocationRefused(_REFUSAL) from None
    if not _argument_tuple(command, 6 - len(entrypoint), 21 - len(entrypoint)):
        raise RelayInvocationRefused(_REFUSAL) from None
    argv = entrypoint + command
    if argv[:5] != (interpreter, *_RELAY_ARGS):
        raise RelayInvocationRefused(_REFUSAL) from None
    return argv


def _environment_set(environment: tuple[str, ...]) -> frozenset[str]:
    if type(environment) is not tuple or len(environment) > len(_ALLOWED_ENVIRONMENT):
        raise RelayInvocationRefused(_REFUSAL) from None
    names = set()
    for entry in environment:
        if type(entry) is not str or len(entry) > 64 or entry not in _ALLOWED_ENVIRONMENT:
            raise RelayInvocationRefused(_REFUSAL) from None
        name, _, _ = entry.partition("=")
        if name in names:
            raise RelayInvocationRefused(_REFUSAL) from None
        names.add(name)
    return frozenset(environment)


def _verify_created(
    expected: RelayInvocationExpectation, container: ContainerInvocationObservation
) -> tuple[tuple[str, ...], frozenset[str]]:
    if not _complete_dto(expected, RelayInvocationExpectation):
        raise RelayInvocationRefused(_REFUSAL) from None
    if not _interpreter_path(expected.interpreter) or not _canonical_path(expected.cwd):
        raise RelayInvocationRefused(_REFUSAL) from None
    if not _manifest_digest(expected.source_manifest_sha256):
        raise RelayInvocationRefused(_REFUSAL) from None
    argv = _strict_config_argv(expected.interpreter, expected.entrypoint, expected.command)
    environment = _environment_set(expected.environment)

    if not _complete_dto(container, ContainerInvocationObservation):
        raise RelayInvocationRefused(_REFUSAL) from None
    _strict_config_argv(expected.interpreter, container.entrypoint, container.command)
    if (
        not _canonical_path(container.cwd)
        or not _manifest_digest(container.source_manifest_sha256)
        or container.entrypoint != expected.entrypoint
        or container.command != expected.command
        or _environment_set(container.environment) != environment
        or container.cwd != expected.cwd
        or container.source_manifest_sha256 != expected.source_manifest_sha256
    ):
        raise RelayInvocationRefused(_REFUSAL) from None
    return argv, environment


def verify_created_relay_invocation(
    expected: RelayInvocationExpectation, container: ContainerInvocationObservation
) -> None:
    """Validate the expectation and exactly match the created container's config."""
    _verify_created(expected, container)


def verify_started_relay_invocation(
    expected: RelayInvocationExpectation,
    container: ContainerInvocationObservation,
    process: ProcessInvocationObservation,
) -> None:
    """Match the container config and the complete invocation of its held task."""
    argv, environment = _verify_created(expected, container)
    if not _complete_dto(process, ProcessInvocationObservation):
        raise RelayInvocationRefused(_REFUSAL) from None
    if (
        not _interpreter_path(process.executable)
        or not _argument_tuple(process.argv, 6, 21)
        or not _canonical_path(process.cwd)
        or not _manifest_digest(process.source_manifest_sha256)
        or process.executable != expected.interpreter
        or process.argv != argv
        or _environment_set(process.environment) != environment
        or process.cwd != expected.cwd
        or process.source_manifest_sha256 != expected.source_manifest_sha256
    ):
        raise RelayInvocationRefused(_REFUSAL) from None
