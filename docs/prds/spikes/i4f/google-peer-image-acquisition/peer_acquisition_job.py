"""One-shot command entrypoint under the plan's dedicated acquisition UID.

The private supervisor launches it with exact argv, writes the original
hash-pinned plan to stdin and closes the pipe. It pins the guest tool and
paths, bounds startup and I/O, and checks both the exit status and independent
cgroup closure before using stdout. A failed write can leave a partial stdout
prefix in the pipe, so every nonzero exit invalidates all collected bytes.
The command entrypoint emits no diagnostics.
"""

import os
import sys

from peer_acquisition_commands import GuestPaths, _full_image_id, build_inspect, build_pull, build_save
from peer_acquisition_exec import CommandCustody, run_command
from peer_acquisition_plan import _MAX_PLAN_SIZE, _SHA256, load_plan
from peer_guest_identity import require_unprivileged_uid
from peer_image_inspect import _MAX_RAW_BYTES


_ROLE_LIMITS = {"pull": (72, 300), "inspect": (_MAX_RAW_BYTES, 30), "save": (4096, 300)}
_REFUSED = 2
_ABORTED = 125
_INTERRUPTED = 130


class AcquisitionJobError(RuntimeError):
    """The private request or successful output did not match the entry protocol."""


def _request(argv: list[str] | tuple[str, ...]) -> tuple[str, str, GuestPaths, str | None]:
    if (type(argv) not in (list, tuple) or len(argv) not in (8, 9)
            or any(type(argument) is not str for argument in argv)):
        raise AcquisitionJobError("Invalid acquisition job arguments")
    role, digest = argv[:2]
    if role not in _ROLE_LIMITS or not _SHA256.fullmatch(digest):
        raise AcquisitionJobError("Invalid acquisition job role or plan hash")
    if len(argv) != (8 if role == "pull" else 9):
        raise AcquisitionJobError("Unexpected acquisition job image ID")
    image_id = None if role == "pull" else argv[8]
    if image_id is not None and image_id != _full_image_id(image_id):
        raise AcquisitionJobError("Expected a canonical acquisition job image ID")
    return role, digest, GuestPaths(*argv[2:8]), image_id


def _read_plan_bytes() -> bytes:
    data = bytearray()
    with os.fdopen(0, "rb", buffering=0) as stream:
        while len(data) <= _MAX_PLAN_SIZE:
            block = stream.read(_MAX_PLAN_SIZE + 1 - len(data))
            if block == b"":
                return bytes(data)
            if block is None:
                raise AcquisitionJobError("Private plan stream did not reach EOF")
            data.extend(block)
    raise AcquisitionJobError("Private plan stream exceeded its byte limit")


def run_job(argv: list[str] | tuple[str, ...], *, custody: CommandCustody) -> bytes:
    """Read one plan, verify the local unprivileged identity, and execute one role."""
    role, plan_hash, paths, image_id = _request(argv)
    plan = load_plan(_read_plan_bytes(), plan_hash)
    require_unprivileged_uid(plan.acquisition_uid)
    if role == "pull":
        command = build_pull(plan, paths)
    elif role == "inspect":
        command = build_inspect(paths, image_id)
    else:
        command = build_save(paths, image_id)
    limit, timeout = _ROLE_LIMITS[role]
    stdout = run_command(command, stdout_limit=limit, timeout=timeout, custody=custody)
    if type(stdout) is not bytes or len(stdout) > limit or custody.pending:
        raise AcquisitionJobError("Acquisition job output or custody did not settle")
    return stdout


def _write_stdout(data: bytes) -> None:
    remaining = memoryview(data)
    while remaining:
        count = os.write(1, remaining)
        if not 0 < count <= len(remaining):
            raise AcquisitionJobError("Acquisition job stdout could not be written")
        remaining = remaining[count:]


def main(argv: list[str] | tuple[str, ...], *, custody: CommandCustody) -> int:
    try:
        _write_stdout(run_job(argv, custody=custody))
    except KeyboardInterrupt:
        return _INTERRUPTED
    except SystemExit:
        return _ABORTED
    except Exception:
        # Exceptions can contain local paths or diagnostics. Only status leaves on failure.
        return _REFUSED
    return 0


if __name__ == "__main__":
    # Keep any unsettled Popen handle out of interpreter finalization. The
    # external supervisor owns terminal cgroup cleanup and evidence.
    command_custody = CommandCustody()
    os._exit(main(sys.argv[1:], custody=command_custody))
