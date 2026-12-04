"""Connect the private acquisition transaction to supervised guest role pipes.

The dedicated root supervisor supplies exclusive cgroup2 descriptors and
qualified package, process, network and filesystem custody. It stays the sole
reaper. The retirement callback owns exact child reap and group retirement,
including when launch failed before the child reached the target group. It
enforces its independent cleanup deadline and quarantines uncertain custody.
"""

from collections.abc import Mapping
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass
import os
import secrets
import signal
import socket
import stat
import sys
import time

from peer_acquisition_commands import (
    AcquisitionCommand, GuestPaths, _check_path, build_inspect, build_pull, build_save,
)
from peer_acquisition_job import _ROLE_LIMITS
from peer_acquisition_plan import AcquisitionPlan, load_plan
from peer_acquisition_quiescence import require_empty_cgroup
from peer_acquisition_transaction import ProxySettlement, _preserve_active_control
from peer_deny_entry import DENY_RESULT
from peer_guest_role_io import RoleIO
from peer_guest_spawn import ChildStdio, RoleCustody, RoleLaunch, spawn_held_role
from peer_origin_server import LOOPBACK_ADDRESS, ServeOutcome
from peer_proxy_records import ProxyRecordExpectation


_SLOTS = frozenset({"deny", "deny-job", "pull-proxy", "pull", "inspect", "save"})
_STOP_SIGNALS = (signal.SIGINT, signal.SIGTERM)
_POLL_SECONDS = 0.05
_DIRECT_POSITIVE_SECONDS = 1
_STDIO_PARENT_INDEXES = frozenset({1, 2, 4})
_NEXT = {"pull": "settle", "inspect": "save", "save": "export"}


class SupervisorError(RuntimeError):
    """One supervised role did not establish complete exit and custody."""


@dataclass(frozen=True, slots=True)
class RoleCgroup:
    """One independently verified retained directory, reserved for one role."""

    fd: int
    dev: int
    ino: int

    def __post_init__(self):
        if (type(self.fd) is not int or self.fd < 3 or type(self.dev) is not int or self.dev < 0
                or type(self.ino) is not int or self.ino <= 0):
            raise SupervisorError("Expected exact pinned role cgroup identity")


def _valid_deadline(value):
    return type(value) in (int, float) and 0 < value <= sys.float_info.max


def _valid_gid(value):
    return type(value) is int and 1 <= value <= 2**32 - 2


@contextmanager
def _close_even_on_stop(cleanup):
    control = None
    try:
        yield
    except (KeyboardInterrupt, SystemExit) as exc:
        control = exc
        raise
    finally:
        try:
            cleanup()
        except BaseException:
            if control is None:
                raise
            control.add_note("Supervised role cleanup did not complete")


@contextmanager
def _defer_stop_signals():
    previous = signal.pthread_sigmask(signal.SIG_BLOCK, _STOP_SIGNALS)
    with _close_even_on_stop(lambda: signal.pthread_sigmask(signal.SIG_SETMASK, previous)):
        yield


def _close_stdio(fds, role_io, custody):
    with _defer_stop_signals(), ExitStack() as closes:
        for index, fd in enumerate(fds):
            owned = role_io is None if index in _STDIO_PARENT_INDEXES else not custody.child_stdio_consumed
            if owned:
                closes.enter_context(_close_even_on_stop(lambda fd=fd: os.close(fd)))
        if role_io is not None:
            closes.enter_context(_close_even_on_stop(role_io.close))


@contextmanager
def _private_stdio(custody, deadline, stop_requested):
    fds = []
    role_io = None
    with _close_even_on_stop(lambda: _close_stdio(fds, role_io, custody)):
        with _defer_stop_signals():
            for _ in range(3):
                fds.extend(os.pipe2(os.O_CLOEXEC))
            child_in, parent_in, parent_out, child_out, parent_err, child_err = fds
            role_io = RoleIO(stdin_fd=parent_in, stdout_fd=parent_out, stderr_fd=parent_err,
                             deadline=deadline, stop_requested=stop_requested)
        yield role_io, ChildStdio(child_in, child_out, child_err)


def _direct_remaining(deadline):
    if not _valid_deadline(deadline) or (left := deadline - time.monotonic()) <= 0:
        raise SupervisorError("Guest direct control deadline expired")
    return left


def _is_loopback_endpoint(endpoint):
    return (type(endpoint) is tuple and len(endpoint) == 2 and endpoint[0] == LOOPBACK_ADDRESS
            and type(endpoint[1]) is int and 1 <= endpoint[1] <= 65535)


def _direct_listener_identity(listener, endpoint):
    fd = listener.fileno()
    info = os.fstat(fd)
    if (listener.family != socket.AF_INET or listener.type != socket.SOCK_STREAM
            or not stat.S_ISSOCK(info.st_mode) or info.st_ino <= 0
            or listener.getsockname() != endpoint
            or listener.getsockopt(socket.SOL_SOCKET, socket.SO_ACCEPTCONN) != 1):
        raise SupervisorError("Owned direct control listener changed")
    return fd, info.st_dev, info.st_ino


@dataclass(frozen=True, slots=True)
class DirectControlWitness:
    """Retained listener pinned by the same-namespace root positive control."""

    listener: socket.socket
    endpoint: tuple[str, int]
    identity: tuple[int, int, int]

    @property
    def port(self) -> int:
        return self.endpoint[1]

    def require_clear(self, deadline):
        """Bracket a nonblocking queue observation with exact listener evidence."""
        _direct_remaining(deadline)
        if (not _is_loopback_endpoint(self.endpoint) or self.listener.getblocking() is not False
                or _direct_listener_identity(self.listener, self.endpoint) != self.identity):
            raise SupervisorError("Owned direct control witness changed")
        with _defer_stop_signals():
            _direct_remaining(deadline)
            try:
                accepted, _peer = self.listener.accept()
            except BlockingIOError:
                pass
            else:
                accepted.close()
                raise SupervisorError("Unexpected connection reached the direct control listener")
        if _direct_listener_identity(self.listener, self.endpoint) != self.identity:
            raise SupervisorError("Owned direct control witness changed")
        _direct_remaining(deadline)


def _close_direct_socket(endpoint):
    with _defer_stop_signals():
        endpoint.close()


def _direct_socket(closes):
    with _defer_stop_signals():
        endpoint = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        closes.enter_context(_close_even_on_stop(lambda: _close_direct_socket(endpoint)))
    return endpoint


@contextmanager
def open_direct_control(expectation: ProxyRecordExpectation, deadline: float):
    """Hold one positively measured listener in the independently verified guest netns."""
    if (type(expectation) is not ProxyRecordExpectation or expectation.purpose != "deny"
            or os.getresuid() != (0, 0, 0)):
        raise SupervisorError("Expected a root-side direct control for the deny generation")
    _direct_remaining(deadline)
    positive_deadline = min(deadline, time.monotonic() + _DIRECT_POSITIVE_SECONDS)
    with ExitStack() as listener_closes:
        listener = _direct_socket(listener_closes)
        listener.bind((LOOPBACK_ADDRESS, 0))
        endpoint = listener.getsockname()
        if not _is_loopback_endpoint(endpoint) or endpoint[1] < 1024 or endpoint[1] == expectation.port:
            raise SupervisorError("Direct control listener did not use a separate loopback port")
        listener.listen(1)
        identity = _direct_listener_identity(listener, endpoint)
        with ExitStack() as positive_closes:
            client = _direct_socket(positive_closes)
            client.settimeout(_direct_remaining(positive_deadline))
            client.connect(endpoint)
            local = client.getsockname()
            listener.settimeout(_direct_remaining(positive_deadline))
            with _defer_stop_signals():
                accepted, peer = listener.accept()
                positive_closes.enter_context(_close_even_on_stop(lambda: _close_direct_socket(accepted)))
            if (accepted.family != socket.AF_INET or accepted.type != socket.SOCK_STREAM
                    or not _is_loopback_endpoint(local) or local == endpoint or peer != local
                    or client.getpeername() != endpoint or accepted.getpeername() != local
                    or accepted.getsockname() != endpoint):
                raise SupervisorError("Guest direct positive control endpoints did not match")
        listener.setblocking(False)
        _direct_remaining(positive_deadline)
        if _direct_listener_identity(listener, endpoint) != identity:
            raise SupervisorError("Owned direct control listener changed after the positive control")
        _direct_remaining(positive_deadline)
        yield DirectControlWitness(listener, endpoint, identity)


@dataclass(slots=True)
class _RunningRole:
    io: RoleIO
    custody: RoleCustody
    group: RoleCgroup
    confirmed: bool = False


@dataclass(frozen=True, slots=True)
class _PullProxy:
    supervisor: "GuestRoleSupervisor"
    expectation: ProxyRecordExpectation
    role: _RunningRole

    @property
    def generation(self) -> str:
        return self.expectation.generation

    def settle(self, deadline: float) -> ProxySettlement:
        return self.supervisor._settle_pull(self, deadline)


class GuestRoleSupervisor:
    """One private transaction with dedicated role and retirement authorities.

    `retire_role(custody, group, cleanup_deadline, *, force)` acts outside the
    operation deadline and receives custody even for a failed spawn. It
    confirms exact reap and group retirement or raises. Its force path also
    covers a child whose placement or plan delivery was uncertain. A failed
    plan send can leave partial or full bytes and EOF in the child pipe, so
    the child may have dispatched. A failed send always forces retirement,
    returns no role authority and is terminal. Uncertain retirement requires
    quarantine.

    The pinned preboot listener verifier independently proves listener
    custody for each ready proxy immediately before its dependent operation.
    The readiness frame identifies the process for that proof. The direct
    control context owns its separate positive listener in the verified guest
    network namespace. The export callback owns bounded archive verification.
    """

    def __init__(
        self, *, plan_bytes: bytes, plan_sha256: str, package_root: str, paths: GuestPaths,
        acquisition_gid: int, proxy_gid: int, groups: Mapping[str, RoleCgroup],
        deadline: float, cleanup_deadline: float, stop_requested, retire_role,
        verify_listener, verify_export, direct_control=open_direct_control,
    ):
        self._plan = load_plan(plan_bytes, plan_sha256)
        _check_path(package_root)
        if (type(paths) is not GuestPaths or not _valid_gid(acquisition_gid)
                or not _valid_gid(proxy_gid) or acquisition_gid == proxy_gid
                or not _valid_deadline(deadline) or not _valid_deadline(cleanup_deadline)
                or deadline >= cleanup_deadline):
            raise SupervisorError("Invalid private guest role supervisor inputs")
        pins = dict(groups)
        if (pins.keys() != _SLOTS or any(type(group) is not RoleCgroup for group in pins.values())
                or len({group.fd for group in pins.values()}) != len(_SLOTS)
                or len({(group.dev, group.ino) for group in pins.values()}) != len(_SLOTS)):
            raise SupervisorError("Each guest role requires a distinct pinned cgroup")
        authorities = (stop_requested, retire_role, verify_listener, direct_control, verify_export)
        if not all(callable(item) for item in authorities):
            raise SupervisorError("Missing reviewed guest role authority")
        self._pkg = package_root
        self._paths = paths
        self._plan_bytes = plan_bytes
        self._acquisition_gid = acquisition_gid
        self._proxy_gid = proxy_gid
        self._groups = pins
        self._deadline = deadline
        self._cleanup_deadline = cleanup_deadline
        self._stop_requested = stop_requested
        self._retire_role = retire_role
        self._verify_listener = verify_listener
        self._direct_control = direct_control
        self._verify_export = verify_export
        self._phase = "deny"
        self._active_proxy = None
        self._command_quiescence = False

    def _check(self, deadline):
        if (not _valid_deadline(deadline) or deadline != self._deadline
                or time.monotonic() >= deadline or self._stop_requested() is not False):
            raise SupervisorError("Guest role operation stopped or its deadline expired")

    def _expect(self, phase, deadline):
        self._check(deadline)
        if self._phase != phase:
            raise SupervisorError("Unexpected guest role operation order")

    @contextmanager
    def _launch(self, slot, launch, deadline):
        self._check(deadline)
        group = self._groups.pop(slot)
        custody = RoleCustody()
        role = None

        def retire():
            confirmed = role is not None and role.confirmed
            if self._retire_role(custody, group, self._cleanup_deadline, force=not confirmed) is not None:
                raise SupervisorError("Guest role retirement did not establish exact completion")

        with _close_even_on_stop(retire):
            with _private_stdio(custody, deadline, self._stop_requested) as (role_io, stdio):
                spawn_held_role(launch, cgroup_fd=group.fd, cgroup_dev=group.dev, cgroup_ino=group.ino,
                                stdio=stdio, deadline=deadline, stop_requested=self._stop_requested,
                                custody=custody)
                self._check(deadline)
                role_io.send_plan(self._plan_bytes, self._plan.sha256)
                role = _RunningRole(role_io, custody, group)
                yield role
                if not role.confirmed:
                    raise SupervisorError("Guest role ended without exit and cgroup evidence")
        self._check(deadline)

    def _confirm_exit(self, role, deadline):
        while True:
            self._check(deadline)
            status = role.custody.poll_exit()
            if status is not None:
                break
            time.sleep(min(_POLL_SECONDS, max(0, deadline - time.monotonic())))
        if type(status) is not int or status != 0:
            raise SupervisorError("Guest role exit status was unsuccessful")
        group = role.group
        if require_empty_cgroup(group.fd, group.dev, group.ino) is not None:
            raise SupervisorError("Guest role cgroup evidence did not complete")
        self._check(deadline)
        role.confirmed = True

    def _proxy_launch(self, plan, purpose):
        if type(plan) is not AcquisitionPlan or plan != self._plan:
            raise SupervisorError("Guest proxy plan changed")
        generation = f"{purpose}-{secrets.token_hex(16)}"
        expectation = ProxyRecordExpectation.from_plan(self._plan, generation, purpose)
        launch = RoleLaunch("proxy", self._pkg, self._proxy_gid, self._plan_bytes,
                            (self._plan.sha256, generation, purpose))
        return expectation, launch

    @staticmethod
    def _require_live_proxy(role):
        if role.custody.poll_exit() is not None:
            raise SupervisorError("Guest proxy exited before the dependent operation")

    def _confirm_ready_listener(self, expected, role, deadline):
        self._check(deadline)
        if self._verify_listener(expected, role.custody, role.group, deadline) is not None:
            raise SupervisorError("Guest listener verification did not establish custody")
        self._require_live_proxy(role)
        self._check(deadline)

    def verify_deny_probe(self, plan, deadline):
        self._expect("deny", deadline)
        self._phase = "failed"
        expected, launch = self._proxy_launch(plan, "deny")
        with self._launch("deny", launch, deadline) as role:
            role.io.read_proxy_ready(expected)
            self._confirm_ready_listener(expected, role, deadline)
            denied = False
            with _preserve_active_control(self._direct_control(expected, deadline)) as witness:
                self._check(deadline)
                if (type(witness) is not DirectControlWitness or not _is_loopback_endpoint(witness.endpoint)
                        or witness.port < 1024 or witness.port == expected.port):
                    raise SupervisorError("Expected a separate retained direct control witness")
                witness.require_clear(deadline)
                self._confirm_ready_listener(expected, role, deadline)
                deny_job = RoleLaunch("deny", self._pkg, self._acquisition_gid, self._plan_bytes,
                                      (self._plan.sha256, str(witness.port)))
                with self._launch("deny-job", deny_job, deadline) as client:
                    token = client.io.read_command_stdout(stdout_limit=len(DENY_RESULT))
                    if type(token) is not bytes or token != DENY_RESULT:
                        raise SupervisorError("Guest deny job did not return the fixed result")
                    self._confirm_exit(client, deadline)
                witness.require_clear(deadline)
                self._check(deadline)
                denied = True
            if not denied:
                raise SupervisorError("Guest deny controls did not establish completion")
            self._check(deadline)
            outcome = role.io.read_proxy_outcome()
            if type(outcome) is not ServeOutcome or outcome != ServeOutcome(1, policy_denied=1):
                raise SupervisorError("Guest deny proxy did not report its one denied worker")
            self._confirm_exit(role, deadline)
        self._phase = "proxy"
        return ProxySettlement(expected.generation, outcome)

    @contextmanager
    def pull_proxy(self, plan, deadline):
        self._expect("proxy", deadline)
        self._phase = "failed"
        expected, launch = self._proxy_launch(plan, "pull")
        with self._launch("pull-proxy", launch, deadline) as role:
            role.io.read_proxy_ready(expected)
            self._check(deadline)
            self._require_live_proxy(role)
            self._check(deadline)
            proxy = _PullProxy(self, expected, role)
            self._active_proxy = proxy
            self._phase = "pull"
            try:
                yield proxy
                self._expect("pull-settled", deadline)
            finally:
                self._active_proxy = None
                self._phase = "failed"
        self._phase = "inspect"

    def _settle_pull(self, proxy, deadline):
        self._expect("settle", deadline)
        if proxy is not self._active_proxy or self._command_quiescence:
            raise SupervisorError("Pull or command quiescence custody did not settle")
        self._phase = "failed"
        role = proxy.role
        role.custody.request_graceful_stop()
        self._check(deadline)
        outcome = role.io.read_proxy_outcome()
        self._confirm_exit(role, deadline)
        self._phase = "pull-settled"
        return ProxySettlement(proxy.generation, outcome)

    def _job_launch(self, command, stdout_limit):
        if (type(command) is not AcquisitionCommand or type(command.argv) is not tuple
                or len(command.argv) < 3 or type(command.argv[2]) is not str
                or command.argv[2] not in _NEXT):
            raise SupervisorError("Unexpected acquisition command")
        job = command.argv[2]
        pins = self._paths
        image = ()
        if job == "pull":
            exact = build_pull(self._plan, pins)
        elif job == "inspect":
            exact = build_inspect(pins, command.argv[-1])
            image = (exact.argv[-1],)
        else:
            exact = build_save(pins, command.argv[-1])
            image = (exact.argv[-1],)
        if command != exact or type(stdout_limit) is not int or stdout_limit != _ROLE_LIMITS[job][0]:
            raise SupervisorError("Acquisition command or output bound did not match reviewed role")
        paths = (pins.podman, pins.home, pins.runtime_dir, pins.temp_dir, pins.authfile, pins.archive)
        launch = RoleLaunch("job", self._pkg, self._acquisition_gid, self._plan_bytes,
                            (job, self._plan.sha256, *paths, *image))
        return job, launch

    def execute(self, command, deadline, *, stdout_limit):
        self._check(deadline)
        job, launch = self._job_launch(command, stdout_limit)
        self._expect(job, deadline)
        self._phase = "failed"
        if self._command_quiescence:
            raise SupervisorError("Previous command quiescence was not consumed")
        if job == "pull":
            proxy = self._active_proxy
            if proxy is None:
                raise SupervisorError("Pull requires the private ready proxy")
            self._confirm_ready_listener(proxy.expectation, proxy.role, deadline)
        with self._launch(job, launch, deadline) as role:
            stdout = role.io.read_command_stdout(stdout_limit=stdout_limit)
            self._confirm_exit(role, deadline)
        self._command_quiescence = True
        self._phase = _NEXT[job]
        return stdout

    def verify_command_quiescence(self, deadline):
        self._check(deadline)
        if not self._command_quiescence:
            raise SupervisorError("No current independently verified command quiescence")
        self._command_quiescence = False

    def verify_export(self, paths, source_receipt, source_receipt_sha256, deadline):
        self._expect("export", deadline)
        if type(paths) is not GuestPaths or paths != self._paths or self._command_quiescence:
            raise SupervisorError("Export requires the exact settled save operation")
        self._phase = "failed"
        result = self._verify_export(paths, source_receipt, source_receipt_sha256, deadline)
        self._check(deadline)
        self._phase = "done"
        return result
