"""Order one guest acquisition under the reviewed supervisor's custody.

The private adapter owns UID, namespace, firewall, process, path and tool
verification, and enforces the supplied deadlines. Typed callbacks document
that boundary; these results cannot establish the physical controls. An error
ends the transaction without a receipt. The supervisor owns cleanup or
quarantine after either result.
"""

from contextlib import AbstractContextManager, contextmanager
from dataclasses import dataclass
import hashlib
import json
import math
import re
import time
from typing import Protocol

from peer_acquisition_commands import (
    AcquisitionCommand, GuestPaths, build_inspect, build_pull, build_save,
)
from peer_acquisition_plan import AcquisitionPlan
from peer_acquisition_stage import FinalizedStage
from peer_image_archive import _DIGEST, _HEX, _MAX_ARCHIVE, _MAX_JSON
from peer_image_inspect import _MAX_RAW_BYTES, project_image_inspect
from peer_image_receipt import _pull_image_id, build_source_receipt
from peer_origin_server import ServeOutcome


_GENERATION = re.compile(r"[a-zA-Z0-9_-]{1,64}")
_PULL_STDOUT_LIMIT = 72
_SAVE_STDOUT_LIMIT = 4096
_MAX_ACCEPTED = 128
_EXPORT_FIELDS = frozenset({
    "schema", "archive_size", "archive_sha256", "manifest_digest",
    "config_digest", "layer_digests", "diff_ids", "source_receipt_sha256",
})


class AcquisitionTransactionError(RuntimeError):
    """The acquisition stopped without a promotable transaction receipt."""


class _StageFailure(RuntimeError):
    """Internal stage name, separated from any adapter exception."""


@dataclass(frozen=True, slots=True)
class ProxySettlement:
    """One generation's closed server outcome, read after verified reap."""

    generation: str
    outcome: ServeOutcome


@dataclass(frozen=True, slots=True)
class AcquisitionTransaction:
    """Correlated acquisition evidence for subsequent transfer and cleanup."""

    plan_sha256: str
    image_id: str
    deny_probe: ProxySettlement
    pull_proxy: ProxySettlement
    source_receipt: bytes
    source_receipt_sha256: str
    export_receipt: bytes
    export_receipt_sha256: str


class _PullProxy(Protocol):
    @property
    def generation(self) -> str: ...

    def settle(self, deadline: float) -> ProxySettlement:
        """Close admission, verify worker and listener removal and read the outcome."""


class _GuestAcquisition(Protocol):
    def verify_deny_probe(self, plan: AcquisitionPlan, deadline: float) -> ProxySettlement:
        """Independently verify denied direct egress and one off-list CONNECT, then reap."""

    def pull_proxy(
        self, plan: AcquisitionPlan, deadline: float,
    ) -> AbstractContextManager[_PullProxy]:
        """Yield a verified, fresh proxy; finish cleanup even after an exception."""

    def execute(
        self, command: AcquisitionCommand, deadline: float, *, stdout_limit: int,
    ) -> bytes:
        """Run the exact command; return complete stdout only on successful exit."""

    def verify_command_quiescence(self, deadline: float) -> None:
        """Independently prove all owned command processes and group descendants absent.

        Raise on failed or ambiguous verification. The command's own exit or
        stdout cannot supply this evidence.
        """

    def verify_export(
        self, paths: GuestPaths, source_receipt: bytes,
        source_receipt_sha256: str, deadline: float,
    ) -> FinalizedStage:
        """Independently verify the exact saved archive and return its export receipt."""


@contextmanager
def _stage(name: str):
    try:
        yield
    except Exception:
        # Adapter errors may carry raw process diagnostics. Report the fixed stage
        # without chaining or retaining the adapter's exception.
        pass
    else:
        return
    raise _StageFailure(name) from None


@contextmanager
def _preserve_active_control(manager: AbstractContextManager[_PullProxy]):
    control = None
    try:
        with manager as proxy:
            try:
                yield proxy
            except (KeyboardInterrupt, SystemExit) as error:
                control = error
                raise
    except BaseException:
        if control is None:
            raise
    if control is not None:
        raise control from None


def _check_deadline(deadline: float) -> None:
    if (type(deadline) not in (int, float) or not math.isfinite(deadline)
            or time.monotonic() >= deadline):
        raise ValueError("Acquisition deadline expired or invalid")


def _valid_generation(generation: str) -> bool:
    return type(generation) is str and _GENERATION.fullmatch(generation) is not None


def _closed_proxy_outcome(settlement: ProxySettlement) -> ServeOutcome:
    if type(settlement) is not ProxySettlement or not _valid_generation(settlement.generation):
        raise ValueError("Missing exact proxy generation")
    outcome = settlement.outcome
    if type(outcome) is not ServeOutcome:
        raise ValueError("Missing closed proxy outcome")
    counts = (
        outcome.authorized_clean, outcome.policy_denied, outcome.operational_failure,
        outcome.endpoint_rejected, outcome.parent_stopped,
    )
    if (type(outcome.accepted) is not int or not 1 <= outcome.accepted <= _MAX_ACCEPTED
            or any(type(count) is not int or count < 0 for count in counts)
            or sum(counts) != outcome.accepted):
        raise ValueError("Proxy outcome did not reconcile")
    return outcome


def _execute(authority, command, deadline, stdout_limit):
    _check_deadline(deadline)
    interrupted = False
    try:
        stdout = authority.execute(command, deadline, stdout_limit=stdout_limit)
    except (KeyboardInterrupt, SystemExit):
        interrupted = True
        raise
    finally:
        try:
            if authority.verify_command_quiescence(deadline) is not None:
                raise ValueError("Invalid command quiescence completion")
        except BaseException:
            if not interrupted:
                raise
    _check_deadline(deadline)
    if type(stdout) is not bytes or len(stdout) > stdout_limit:
        raise ValueError("Invalid bounded command stdout")
    return stdout


def _full_digest(value) -> bool:
    return type(value) is str and _DIGEST.fullmatch(value) is not None


def _checked_export(export, source_receipt, source_sha256, image_id):
    if (type(export) is not dict or any(type(field) is not str for field in export)
            or set(export) != _EXPORT_FIELDS
            or type(export["schema"]) is not str
            or export["schema"] != "google-peer-oci-export-v1"
            or type(export["archive_size"]) is not int
            or not 0 < export["archive_size"] <= _MAX_ARCHIVE
            or type(export["archive_sha256"]) is not str
            or not _HEX.fullmatch(export["archive_sha256"])
            or not _full_digest(export["manifest_digest"])):
        raise ValueError("Invalid bounded export receipt")
    source_diffs = json.loads(source_receipt)["diff_ids"]
    layers, diffs = export["layer_digests"], export["diff_ids"]
    if (not _full_digest(export["config_digest"]) or export["config_digest"] != image_id
            or type(export["source_receipt_sha256"]) is not str
            or export["source_receipt_sha256"] != source_sha256
            or type(layers) is not list or len(layers) != len(source_diffs)
            or any(not _full_digest(digest) for digest in layers)
            or type(diffs) is not list or len(diffs) != len(source_diffs)
            or any(not _full_digest(digest) for digest in diffs)
            or diffs != source_diffs):
        raise ValueError("Export did not match source receipt")
    return json.dumps(export, sort_keys=True, separators=(",", ":")).encode("ascii")


def _checked_stage(verified, source, source_sha256, image_id):
    if type(verified) is not FinalizedStage:
        raise ValueError("Missing exact finalized archive stage")
    raw = verified.export_receipt
    if type(raw) is not bytes or not 0 < len(raw) <= _MAX_JSON:
        raise ValueError("Missing bounded published export receipt bytes")
    record = json.loads(raw.decode("ascii"))
    if (raw != _checked_export(record, source, source_sha256, image_id)
            or type(verified.archive_size) is not int
            or verified.archive_size != record["archive_size"]
            or type(verified.archive_sha256) is not str
            or verified.archive_sha256 != record["archive_sha256"]
            or type(verified.source_receipt_sha256) is not str
            or verified.source_receipt_sha256 != source_sha256
            or type(verified.export_receipt_sha256) is not str
            or verified.export_receipt_sha256 != hashlib.sha256(raw).hexdigest()):
        raise ValueError("Finalized archive stage did not match its published receipt")
    return raw


def _execute_transaction(
    plan: AcquisitionPlan, paths: GuestPaths, authority: _GuestAcquisition, *, deadline: float,
) -> AcquisitionTransaction:
    with _stage("preflight"):
        _check_deadline(deadline)
        pull = build_pull(plan, paths)
        if type(plan.sha256) is not str or not _HEX.fullmatch(plan.sha256):
            raise ValueError("Missing exact acquisition plan digest")

    with _stage("isolated deny probe"):
        _check_deadline(deadline)
        deny = authority.verify_deny_probe(plan, deadline)
        _check_deadline(deadline)
        if _closed_proxy_outcome(deny) != ServeOutcome(1, policy_denied=1):
            raise ValueError("The independent proxy deny probe did not settle as denied")

    with _stage("pull and proxy settlement"):
        _check_deadline(deadline)
        settled = None
        with _preserve_active_control(authority.pull_proxy(plan, deadline)) as proxy:
            _check_deadline(deadline)
            generation = proxy.generation
            if not _valid_generation(generation) or generation == deny.generation:
                raise ValueError("Pull proxy reused the independent deny generation")
            pull_stdout = _execute(authority, pull, deadline, _PULL_STDOUT_LIMIT)
            settled = proxy.settle(deadline)
        _check_deadline(deadline)
        outcome = _closed_proxy_outcome(settled)
        if settled.generation != generation or outcome.authorized_clean != outcome.accepted:
            raise ValueError("Pull proxy did not settle with all tunnels clean")
        image_id = "sha256:" + _pull_image_id(pull_stdout)

    with _stage("offline image inspection"):
        output = _execute(authority, build_inspect(paths, image_id), deadline, _MAX_RAW_BYTES)
        source = build_source_receipt(project_image_inspect(output), pull_stdout)
        source_sha256 = hashlib.sha256(source).hexdigest()

    with _stage("offline image export"):
        _execute(authority, build_save(paths, image_id), deadline, _SAVE_STDOUT_LIMIT)

    with _stage("archive verification"):
        _check_deadline(deadline)
        verified = authority.verify_export(paths, source, source_sha256, deadline)
        export = _checked_stage(verified, source, source_sha256, image_id)
        result = AcquisitionTransaction(
            plan.sha256, image_id, deny, settled, source, source_sha256,
            export, verified.export_receipt_sha256,
        )
        _check_deadline(deadline)
    return result


def run_acquisition_transaction(
    plan: AcquisitionPlan, paths: GuestPaths, authority: _GuestAcquisition, *, deadline: float,
) -> AcquisitionTransaction:
    """Run once in a fresh supervisor-owned transaction, with no retry."""
    try:
        return _execute_transaction(plan, paths, authority, deadline=deadline)
    except _StageFailure as failure:
        name = failure.args[0]
    except (KeyboardInterrupt, SystemExit) as control:
        control.__context__ = None
        control.__cause__ = None
        raise
    raise AcquisitionTransactionError(f"Acquisition failed during {name}") from None
