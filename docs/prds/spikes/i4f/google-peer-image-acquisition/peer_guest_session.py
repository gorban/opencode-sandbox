"""Compose one guest acquisition under retained preboot resource pins.

The preboot supervisor supplies the exclusive firewall namespace and table
fence, retained procfs and cgroup2 descriptors, source and stage custody, and
the fixed bounded nft runner. It excludes foreign processes, admission and
migration, and establishes that acquisition roles and their sockets cannot
escape the held groups. The supervisor stays in the pinned namespace and
uses the retained, authentic procfs root to observe its own namespace.
It also owns guest quarantine and artifact transfer.
A returned receipt is guest-side evidence for the later cleanup and promotion
gate. Invoke the session once. Failure with uncertain retirement or readback
requires quarantine.
"""

from collections.abc import Mapping
from contextlib import ExitStack
from dataclasses import dataclass
import os
import time
from types import MappingProxyType

from peer_acquisition_commands import GuestPaths
from peer_acquisition_plan import load_plan
from peer_acquisition_quiescence import QuiescenceError, _check_directory, require_empty_cgroup
import peer_acquisition_stage
from peer_acquisition_transaction import AcquisitionTransaction, run_acquisition_transaction
from peer_guest_firewall import FirewallOwnership, GuestFirewall, NetNamespace
from peer_guest_listener import GuestListenerVerifier, _namespace_identity
from peer_guest_retire import retire_role
from peer_guest_supervisor import (
    GuestRoleSupervisor, RoleCgroup, _close_even_on_stop, _defer_stop_signals, _valid_deadline,
)


class GuestSessionError(RuntimeError):
    """The guest session failed to establish safe completion."""


@dataclass(frozen=True, slots=True)
class DirectoryPin:
    """One borrowed preboot directory descriptor and its recorded identity."""

    fd: int
    dev: int
    ino: int

    def __post_init__(self):
        if (type(self.fd) is not int or self.fd < 3 or type(self.dev) is not int or self.dev < 0
                or type(self.ino) is not int or self.ino <= 0):
            raise GuestSessionError("Expected exact retained guest directory identity")


@dataclass(frozen=True, slots=True)
class GuestSessionPins:
    package_root: str
    paths: GuestPaths
    acquisition_gid: int
    proxy_gid: int
    network_fd: int
    namespace: NetNamespace
    proc_root: DirectoryPin
    stage: DirectoryPin
    nft_version: str
    groups: Mapping[str, RoleCgroup]

    def __post_init__(self):
        if (type(self.network_fd) is not int or self.network_fd < 3
                or type(self.namespace) is not NetNamespace
                or type(self.proc_root) is not DirectoryPin or type(self.stage) is not DirectoryPin):
            raise GuestSessionError("Expected exact guest namespace, proc and stage pins")
        object.__setattr__(self, "groups", MappingProxyType(dict(self.groups)))


class _Retirements:
    """Track confirmations from the independently owned exact-child callback."""

    def __init__(self, groups, cleanup_deadline):
        self._groups = frozenset(groups)
        self._deadline = cleanup_deadline
        self._completed = {}
        self._unexpected = False

    def retire(self, custody, group, deadline, *, force):
        if (type(group) is not RoleCgroup or group not in self._groups
                or group in self._completed or deadline != self._deadline):
            self._unexpected = True
            raise GuestSessionError("Unexpected guest role retirement request")
        self._completed[group] = False
        _check_deadline(deadline)
        if retire_role(custody, group, deadline, force=force) is not None:
            raise GuestSessionError("Guest role retirement was not confirmed")
        _check_deadline(deadline)
        self._completed[group] = True

    def require_certain(self):
        if self._unexpected or not all(self._completed.values()):
            raise GuestSessionError("Exact child retirement is uncertain; retain firewall for quarantine")

    def require_all_completed(self):
        self.require_certain()
        if self._completed.keys() != self._groups:
            raise GuestSessionError("Guest transaction did not retire all expected roles")


def _check_deadline(deadline):
    if not _valid_deadline(deadline) or time.monotonic() >= deadline:
        raise GuestSessionError("Guest session deadline expired or was invalid")


def _check_run(deadline, stop_requested):
    _check_deadline(deadline)
    if stop_requested() is not False:
        raise GuestSessionError("Guest session stopped or stop state was uncertain")
    _check_deadline(deadline)


def _check_namespace(pins):
    proc = pins.proc_root
    expected = pins.namespace.dev, pins.namespace.ino
    try:
        _check_directory(proc.fd, proc.dev, proc.ino)
        with ExitStack() as closes:
            with _defer_stop_signals():
                # self and net are kernel links under the independently pinned procfs root.
                current = os.open("self/ns/net", os.O_RDONLY | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=proc.fd)
                closes.enter_context(_close_even_on_stop(lambda: os.close(current)))
            same_namespace = _namespace_identity(current) == _namespace_identity(pins.network_fd) == expected
        _check_directory(proc.fd, proc.dev, proc.ino)
    except (OSError, QuiescenceError):
        raise GuestSessionError("Unable to verify the supervisor network namespace from held procfs") from None
    if not same_namespace:
        raise GuestSessionError("Supervisor network namespace does not match its retained preboot pin")


class _NamespaceBoundSupervisor(GuestRoleSupervisor):
    """Observe ambient custody immediately before each existing role launch."""

    def __init__(self, *, check_namespace, **role_options):
        super().__init__(**role_options)
        self._check_namespace = check_namespace

    def _launch(self, slot, launch, deadline):
        self._check_namespace()
        return super()._launch(slot, launch, deadline)


def _check_empty(group, deadline):
    _check_deadline(deadline)
    if require_empty_cgroup(group.fd, group.dev, group.ino) is not None:
        raise GuestSessionError("Guest role cgroup emptiness was not confirmed")
    _check_deadline(deadline)


def _check_all_empty(groups, deadline):
    # Each observation runs even if an earlier group failed. The same unwind
    # semantics as role cleanup preserve the first active interrupt or exit.
    with ExitStack() as observations:
        for group in reversed(tuple(groups)):
            observations.enter_context(_close_even_on_stop(lambda group=group: _check_empty(group, deadline)))


def run_guest_session(
    pins: GuestSessionPins, *, plan_bytes: bytes, plan_sha256: str, run_nft,
    deadline: float, cleanup_deadline: float, stop_requested,
) -> AcquisitionTransaction:
    """Run the guest transaction and return its receipt only after safe removal."""
    if (type(pins) is not GuestSessionPins or not callable(stop_requested)
            or not _valid_deadline(deadline) or not _valid_deadline(cleanup_deadline)
            or deadline >= cleanup_deadline):
        raise GuestSessionError("Expected fixed guest session pins and separate cleanup deadline")
    _check_run(deadline, stop_requested)
    plan = load_plan(plan_bytes, plan_sha256)
    _check_namespace(pins)
    namespace_uncertain = False

    def check_namespace():
        nonlocal namespace_uncertain
        try:
            _check_namespace(pins)
        except BaseException:
            namespace_uncertain = True
            raise

    def scoped_nft(args, stdin, nft_deadline):
        check_namespace()
        _check_deadline(nft_deadline)
        result = run_nft(args, stdin, nft_deadline)
        check_namespace()
        return result

    if not callable(run_nft):
        raise GuestSessionError("Expected the fixed namespace-bound nft runner")
    firewall = GuestFirewall(plan, pins.namespace, pins.nft_version, scoped_nft)
    listener = GuestListenerVerifier(
        pins.network_fd, proc_root_fd=pins.proc_root.fd,
        proc_root_dev=pins.proc_root.dev, proc_root_ino=pins.proc_root.ino,
    )
    groups = tuple(pins.groups.values())
    retirements = _Retirements(groups, cleanup_deadline)
    owned = None
    containment_uncertain = False

    def verify_listener(expectation, custody, group, action_deadline):
        nonlocal containment_uncertain
        _check_run(action_deadline, stop_requested)
        containment_uncertain = True
        check_namespace()
        if firewall.verify(action_deadline) != owned:
            raise GuestSessionError("Guest firewall did not retain its exact ownership")
        if listener.verify_listener(expectation, custody, group, action_deadline) is not None:
            raise GuestSessionError("Guest listener custody was not confirmed")
        check_namespace()
        containment_uncertain = False
        _check_run(action_deadline, stop_requested)

    def verify_export(paths, source, source_sha256, action_deadline):
        nonlocal containment_uncertain
        _check_run(action_deadline, stop_requested)
        retirements.require_all_completed()
        containment_uncertain = True
        _check_all_empty(groups, action_deadline)
        check_namespace()
        containment_uncertain = False
        _check_run(action_deadline, stop_requested)
        return peer_acquisition_stage.finalize_guest_stage(
            paths, source, source_sha256, stage_fd=pins.stage.fd, stage_dev=pins.stage.dev,
            stage_ino=pins.stage.ino, source_uid=plan.acquisition_uid, source_gid=pins.acquisition_gid,
            deadline=action_deadline,
        )

    def remove_firewall():
        if owned is None:
            return
        _check_all_empty(groups, cleanup_deadline)
        retirements.require_certain()
        if containment_uncertain or namespace_uncertain:
            raise GuestSessionError("Guest containment evidence is uncertain; retain firewall for quarantine")
        check_namespace()
        _check_deadline(cleanup_deadline)
        if firewall.remove(cleanup_deadline) is not None:
            raise GuestSessionError("Guest firewall removal was not confirmed")
        _check_deadline(cleanup_deadline)

    authority = _NamespaceBoundSupervisor(
        check_namespace=check_namespace,
        plan_bytes=plan_bytes, plan_sha256=plan_sha256, package_root=pins.package_root,
        paths=pins.paths, acquisition_gid=pins.acquisition_gid, proxy_gid=pins.proxy_gid,
        groups=pins.groups, deadline=deadline, cleanup_deadline=cleanup_deadline,
        stop_requested=stop_requested, retire_role=retirements.retire,
        verify_listener=verify_listener, verify_export=verify_export,
    )
    with _close_even_on_stop(remove_firewall):
        _check_run(deadline, stop_requested)
        established = firewall.install(deadline)
        if type(established) is not FirewallOwnership:
            raise GuestSessionError("Guest firewall ownership was not confirmed")
        owned = established
        _check_run(deadline, stop_requested)
        receipt = run_acquisition_transaction(plan, pins.paths, authority, deadline=deadline)
        if type(receipt) is not AcquisitionTransaction or receipt.plan_sha256 != plan.sha256:
            raise GuestSessionError("Guest transaction did not return exact acquisition evidence")
        retirements.require_all_completed()
    check_namespace()
    _check_run(deadline, stop_requested)
    return receipt
