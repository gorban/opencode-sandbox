"""Protected installation bytes and the registered child's observational status channel."""

from dataclasses import dataclass
from hashlib import sha256
import json
import os
import re
import secrets
import select
import socket
import stat
from threading import Lock, current_thread

from . import ordinary_installed_acquisition as entry


_check = entry._issuer_check
_MAX = (1 << 64) - 1
_INVALID = (1 << 32) - 1
_FRESH = 250_000_000
_MAX_QUERIES = 65536
_POLICY_CAP = 8192
_PATHS = {
    "policy_path": "/etc/oc-sandbox/ordinary-launch.toml",
    "runtime_path": "/etc/oc-sandbox/ordinary-runtime",
    "generation_path": "/run/oc-sandbox/issuer-generation.json",
    "issuer_path": "/run/oc-sandbox/issuer.sock",
    "status_path": "/run/oc-sandbox/manager-status.sock",
    "client_path": "/usr/libexec/oc-sandbox/ordinary-client",
}
_LABELS = {
    "manager_peer_security": "manager_t",
    "manager_status_endpoint_security": "manager_status_sock_t",
    "issuer_endpoint_security": "issuer_sock_t",
    "issuer_peer_security": "issuer_t",
}
_LABEL = re.compile(r"[A-Za-z0-9_]+:[A-Za-z0-9_]+:([A-Za-z0-9_]+):[A-Za-z0-9_,.:-]+")
_PHASES = ("pre_g3", "post_g3", "pre_connect", "post_control_auth", "pre_send", "post_grant", "monitor")


def _number(value, minimum=1, maximum=_MAX):
    _check(type(value) is int and minimum <= value <= maximum)
    return value


def _digest(value):
    return entry._nonzero_hash(value)


def _pair(value):
    _check(type(value) is tuple and len(value) == 2)
    return _number(value[0], 0), _number(value[1])


def _label(raw, expected):
    # SO_PEERSEC(2const) permits one optional trailing NUL. Never strip
    # arbitrary suffixes or normalize an xattr as if it were a socket.
    _check(type(raw) is bytes and 0 < len(raw) <= 256)
    if expected.endswith("_peer_security"):
        raw = raw.removesuffix(b"\0")
    _check(raw.isascii())
    match = _LABEL.fullmatch(raw.decode("ascii"))
    _check(match is not None and match[1] == _LABELS[expected])
    return raw


@dataclass(frozen=True, slots=True, repr=False)
class _Policy:
    issuer_uid: int
    issuer_gid: int
    connector_gid: int
    issuer_identity_sha256: str
    manager_peer_security: bytes
    manager_status_endpoint_security: bytes
    issuer_endpoint_security: bytes
    issuer_peer_security: bytes
    excluded: tuple

    def render(self):
        for value in (self.issuer_uid, self.issuer_gid, self.connector_gid):
            _number(value, 1, _INVALID - 1)
        _check(self.issuer_gid != self.connector_gid)
        lines = [f'{name} = "{value}"' for name, value in _PATHS.items()]
        lines.extend(("manager_uid = 0", "manager_gid = 0"))
        for key in _LABELS:
            raw = getattr(self, key)
            _check(_label(raw, key) == raw)
            if key.endswith("_endpoint_security"):
                _check(len(raw) < 256)
            lines.append(f'{key} = "{raw.decode("ascii")}"')
        lines.extend((f"issuer_uid = {self.issuer_uid}", f"issuer_gid = {self.issuer_gid}",
                      f"connector_gid = {self.connector_gid}",
                      f'issuer_identity_sha256 = "{_digest(self.issuer_identity_sha256)}"'))
        _check(type(self.excluded) is tuple and 0 < len(self.excluded) <= 128)
        pins = tuple(map(_pair, self.excluded))
        _check(pins == tuple(sorted(set(pins))))
        lines.append("excluded_identities = " + _json(pins).decode("ascii"))
        result = ("\n".join(lines) + "\n").encode("ascii")
        _check(len(result) <= _POLICY_CAP)
        return result


@dataclass(frozen=True, slots=True, repr=False)
class _Image:
    image: str
    closure: str
    library: str
    stdlib: str
    package: str
    unique_mount: int
    library_pin: tuple
    directories: tuple

    def render(self, policy_sha256):
        digests = (self.image, policy_sha256, self.closure, self.library, self.stdlib, self.package)
        _check(type(self.library_pin) is tuple and len(self.library_pin) == 3)
        _check(type(self.directories) is tuple and len(self.directories) == 4)
        lib = (*_pair(self.library_pin[:2]), _number(self.library_pin[2]))
        pins = (lib, *map(_pair, self.directories))
        fields = ("v1", *map(_digest, digests), "/usr/libexec/oc-sandbox/python",
                  str(_number(self.unique_mount)), *(":".join(map(str, pin)) for pin in pins))
        result = (" ".join(fields) + "\n").encode("ascii")
        _check(len(result) <= 1024)
        return result


@dataclass(frozen=True, slots=True, repr=False)
class _Installation:
    policy: _Policy
    policy_sha256: str
    runtime_projection_sha256: str

    @classmethod
    def read(cls, policy, image, anchored):
        # The protected installer supplies the expected inputs independently.
        # The reader port must bracket each bounded read through EOF with pin checks.
        _check(type(policy) is _Policy and type(image) is _Image)
        raw = anchored(_PATHS["policy_path"], _POLICY_CAP)
        _check(type(raw) is bytes and len(raw) <= _POLICY_CAP and raw == policy.render())
        digest = sha256(raw).hexdigest()
        projection = anchored(_PATHS["runtime_path"], 1024)
        _check(type(projection) is bytes and len(projection) <= 1024 and projection == image.render(digest))
        return cls(policy, digest, sha256(projection).hexdigest())


def _json(value):
    return json.dumps(value, separators=(",", ":"), ensure_ascii=True).encode("ascii")


def _pin(value, kind, excluded):
    _check(type(value) is entry._FilesystemPin and type(value.mode) is int)
    _check(stat.S_IFMT(value.mode) == kind and 0 <= value.mode <= 0xffff)
    _check(_number(value.uid, 0, _INVALID - 1) == 0)
    _number(value.gid, 0, _INVALID - 1)
    _check(_pair((value.device, value.inode)) not in excluded)
    _number(value.mount_id)
    return (value.device, value.inode, value.mount_id, value.mode, value.uid, value.gid)


def _endpoint(node, name, policy):
    # A socket inode's sock_file permissions and label are distinct from
    # unix_stream_socket:connectto on the listener's socket SID.
    _check(type(node) is _Node and name in ("issuer", "manager_status"))
    _check(node.acl_absent is True and node.default_acl_absent is True)
    _check(_number(node.links) == 1)
    pin = _pin(node.pin, stat.S_IFSOCK, policy.excluded)
    _check(node.pin.mode == stat.S_IFSOCK | 0o620 and node.pin.gid == policy.connector_gid)
    key = name + "_endpoint_security"
    # The enrolled SELinux inode profile uses the SID-to-context byte
    # count, including its one terminator. getxattr itself is binary.
    expected = getattr(policy, key)
    _check(type(node.label) is bytes and node.label == expected + b"\0" and len(node.label) <= 256)
    _check(_label(expected, key) == expected)
    return pin


@dataclass(frozen=True, slots=True, repr=False)
class _Node:
    pin: entry._FilesystemPin
    label: bytes
    links: int
    acl_absent: bool
    default_acl_absent: bool


@dataclass(frozen=True, slots=True, repr=False)
class _Generation:
    installation: _Installation
    boot: str
    epoch: str
    issuer_pidfs: tuple
    directories: tuple
    issuer: _Node
    manager: _Node
    proc: entry._FilesystemPin
    executable: entry._FilesystemPin
    pid_namespace: tuple
    user_namespace: tuple

    def records(self):
        policy = self.installation.policy
        root, run, service, endpoint = _layout(policy, self.boot, self.directories, self.issuer, self.manager)
        proc = _pin(self.proc, stat.S_IFDIR, policy.excluded)
        executable = _pin(self.executable, stat.S_IFREG, policy.excluded)
        _check(not (self.proc.mode | self.executable.mode) & 0o022 and bool(self.executable.mode & 0o111))
        fixed = dict(boot_id=self.boot, service_epoch=_digest(self.epoch),
                     policy_sha256=_digest(self.installation.policy_sha256),
                     issuer_identity_sha256=policy.issuer_identity_sha256)
        namespaces = dict(pid_namespace=_pair(self.pid_namespace), user_namespace=_pair(self.user_namespace))
        peer = policy.issuer_peer_security.hex()
        record = _json(dict(version=1, **fixed, root=root, run=run, service_dir=service, endpoint=endpoint,
                            proc=proc, executable=executable, **namespaces, uid=policy.issuer_uid,
                            gid=policy.issuer_gid, peer_security_hex=peer))
        registration = dict(**fixed, runtime_projection_sha256=_digest(self.installation.runtime_projection_sha256),
                            generation_record_sha256=sha256(record).hexdigest(), issuer_pidfs=_pair(self.issuer_pidfs),
                            root_pin=root, run_pin=run, service_dir_pin=service, endpoint_pin=endpoint,
                            proc_pin=proc, executable_pin=executable, **namespaces,
                            issuer_uid=policy.issuer_uid, issuer_gid=policy.issuer_gid,
                            connector_gid=policy.connector_gid, endpoint_security_hex=self.issuer.label.hex(),
                            peer_security_hex=peer)
        return registration, record


def _layout(policy, boot, directories, issuer, manager):
    """The issuer-independent half of a generation record. The manager checks it before any spawn."""
    _check(type(boot) is str and re.fullmatch(r"[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}", boot) is not None)
    _check(int(boot.replace("-", ""), 16) > 0)
    _check(type(directories) is tuple and len(directories) == 3)
    root, run, service = (_pin(pin, stat.S_IFDIR, policy.excluded) for pin in directories)
    # This profile supports the 0755 layout only.
    for pin in (root, run, service):
        _check(pin[3:] == (stat.S_IFDIR | 0o755, 0, 0))
    endpoint = _endpoint(issuer, "issuer", policy)
    status = _endpoint(manager, "manager_status", policy)
    _check(endpoint[:2] != status[:2])
    return root, run, service, endpoint


def _decode(raw, maximum):
    _check(type(raw) is bytes and 0 < len(raw) <= maximum and raw.isascii())
    try:
        value = json.loads(raw, parse_constant=entry._reject_number, parse_float=entry._reject_number)
    except (ValueError, RecursionError, entry.OrdinaryEntryRefused):
        raise entry.OrdinaryInstalledClientRefused() from None
    _check(type(value) is dict and _json(value) == raw)
    return value


def _query(nonce, stage):
    _check(type(stage) is str and stage in _PHASES)
    return _json(dict(version=1, query_nonce=_digest(nonce), stage=stage))


@dataclass(frozen=True, slots=True, repr=False)
class _Arm:
    epoch: str
    ordinal: int
    child_pidfs: tuple
    arm_id: str
    expires: int

    def fields(self):
        return dict(service_epoch=_digest(self.epoch), event_ordinal=_number(self.ordinal),
                    child_pidfs=_pair(self.child_pidfs), arm_id=_digest(self.arm_id),
                    invocation_expiry_boottime_ns=_number(self.expires))


@dataclass(frozen=True, slots=True, repr=False)
class _Lineage:
    state: str
    connection: str = ""
    digest: str = ""
    nonce: str = ""

    def verify(self):
        _check(type(self.state) is str and self.state in ("ARMED", "MATCHING", "SPENT_LINEAGE"))
        if self.state == "ARMED":
            _check(self.connection == "")
        else:
            _digest(self.connection)
        if self.state == "SPENT_LINEAGE":
            _digest(self.digest)
            _digest(self.nonce)
        else:
            _check(self.digest == self.nonce == "")

    def follows(self, prior):
        self.verify()
        if prior.state == "SPENT_LINEAGE":
            _check(self == prior)
        elif prior.state == "MATCHING":
            _check(self.connection == prior.connection)


_ARMED = _Lineage("ARMED")


def _status_reply(nonce, registration, arm, version, observed, until, lineage):
    lineage.verify()
    _number(observed, 1, _MAX - _FRESH)
    _check(observed < _number(until) <= min(arm.expires, observed + _FRESH))
    validity = dict(revocation_version=_number(version), arm_state=lineage.state,
                    match_connection_sha256=lineage.connection, spent_request_sha256=lineage.digest,
                    spent_request_nonce=lineage.nonce,
                    observed_boottime_ns=observed, valid_until_boottime_ns=until)
    raw = _json(dict(version=1, query_nonce=_digest(nonce), registration=registration,
                     invocation=arm.fields(), validity=validity))
    _check(len(raw) <= 4096)
    return raw


@dataclass(frozen=True, slots=True, repr=False)
class _Process:
    pidfs: tuple
    uid: int
    gid: int
    label: bytes

    def child(self, policy):
        _pair(self.pidfs)
        _number(self.uid, 1, _INVALID - 1)
        _check(_number(self.gid, 1, _INVALID - 1) != policy.connector_gid)
        _check(type(self.label) is bytes and 0 < len(self.label) <= 256 and self.label.isascii())
        match = _LABEL.fullmatch(self.label.removesuffix(b"\0").decode("ascii"))
        _check(match is not None and match[1] == "fixed_client_t")
        _check(match[0].split(":", 3)[3] == policy.issuer_peer_security.decode("ascii").split(":", 3)[3])

    def manager(self, policy):
        _pair(self.pidfs)
        _check(_number(self.uid, 0) == _number(self.gid, 0) == 0)
        _check(_label(self.label, "manager_peer_security") == policy.manager_peer_security)


@dataclass(frozen=True, slots=True, eq=False, repr=False)
class _SpentReceipt:
    """Issuer-local CONSUMED receipt, formed once under the fence and never re-dated."""

    arm: _Arm
    version: int
    lineage: _Lineage
    consumed: int
    until: int

    def wire(self):
        # Plain values only. The B2 record codec and envelope are not part of this unit.
        return (self.arm.epoch, self.arm.ordinal, self.arm.arm_id, self.arm.expires, self.version,
                self.lineage.connection, self.lineage.digest, self.lineage.nonce, self.consumed, self.until)


def _spent_digest(wire):
    _check(type(wire) is tuple and len(wire) == 10)
    return _commit(b"spent receipt v1", list(wire))


@dataclass(frozen=True, slots=True, eq=False, repr=False)
class _SpendAck:
    """The issuer's one retained ACK. Never proof that the manager published SPENT."""

    receipt: _SpentReceipt
    received: int


@dataclass(frozen=True, slots=True, eq=False, repr=False)
class _ManagerSpend:
    """Manager-local staged or published spend, kept apart from any fresh observation."""

    lineage: _Lineage
    consumed: int
    until: int
    received: int
    limit: int
    digest: str


_ACTIVE_NS = 1_800_000_000_000
_CUSTODY_NS = _ACTIVE_NS + entry._CALLBACK_NS


def _commit(domain, values):
    return _digest(sha256(b"oc-sandbox g4 " + domain + b"\0" + _json(values)).hexdigest())


@dataclass(frozen=True, slots=True, repr=False)
class _Limits:
    active_end_ns: int
    active_max_ns: int
    quiet_ns: int
    cleanup_ns: int
    custody_end_ns: int
    shutdown_ns: int

    def values(self):
        return (_number(self.active_end_ns), _number(self.active_max_ns, 1, _ACTIVE_NS),
                _number(self.quiet_ns, 1, _FRESH // 2), _number(self.cleanup_ns, 1, entry._CALLBACK_NS),
                _number(self.custody_end_ns), _number(self.shutdown_ns))

    def resolve(self, submitted, expiry, arm_expiry):
        end, duration, quiet, cleanup, custody, shutdown = self.values()
        ceiling = min(_number(expiry), _number(arm_expiry))
        custody = entry._bounded_end(submitted, _CUSTODY_NS, ceiling, custody)
        shutdown = entry._bounded_end(submitted, _CUSTODY_NS, ceiling, shutdown)
        # An earlier hard expiry leaves no guaranteed cleanup reserve.
        end = entry._bounded_end(submitted, _ACTIVE_NS, end, custody, shutdown)
        _check(submitted < end)
        return _Limits(end, duration, quiet, cleanup, custody, shutdown)


@dataclass(frozen=True, slots=True, repr=False, eq=False)
class _LaunchPolicy:
    """Immutable enrollment inputs. Never parsed from a status reply."""

    version: int
    recipient_sha256: str
    clock_sha256: str
    limits: _Limits

    def preimage(self, generation, snapshot):
        entry._record(self.limits, _Limits)
        registration, _ = generation.records()
        return _json([
            "oc-sandbox enrolled foreground policy v1", _number(self.version),
            registration, snapshot.issuer_generation, snapshot.event_ordinal,
            snapshot.operator_id, snapshot.session_id, snapshot.seat_id,
            snapshot.workspace_id, snapshot.workspace_sha256, snapshot.foreground_generation,
            _digest(self.recipient_sha256), snapshot.boot_id, _digest(self.clock_sha256),
            snapshot.resume_epoch, snapshot.currentness_epoch, snapshot.continuity_sha256,
            snapshot.submitted_ns, snapshot.authority_expiry_ns, *self.limits.values(),
        ])


@dataclass(frozen=True, slots=True, repr=False)
class _Enrollment:
    effective: str
    pins: str
    limits: _Limits

    def commitment(self):
        entry._record(self.limits, _Limits)
        return _json([_digest(self.effective), _digest(self.pins), *self.limits.values()])

    @classmethod
    def resolve(cls, owner, generation, snapshot, arm):
        policy = getattr(owner, "foreground_policy", None)
        entry._record(policy, _LaunchPolicy)
        entry._record(snapshot, entry._InvocationSnapshot)
        snapshot.validate(snapshot.cell, snapshot.submitted_ns)
        _check(snapshot.boot_id == generation.boot and arm.epoch == generation.epoch)
        _check(snapshot.issuer_identity_sha256 == generation.installation.policy.issuer_identity_sha256)
        _check(arm.ordinal == snapshot.event_ordinal and _number(owner.version) == policy.version)
        effective = sha256(policy.preimage(generation, snapshot)).hexdigest()
        _check(_digest(owner.effective_policy_sha256) == effective == snapshot.effective_policy_sha256)
        limits = policy.limits.resolve(snapshot.submitted_ns, snapshot.authority_expiry_ns, arm.expires)
        registration, _ = generation.records()
        pins = _commit(b"scope pins v1", [
            registration, arm.fields(), policy.version, snapshot.issuer_generation, snapshot.event_ordinal,
            snapshot.operator_id, snapshot.session_id, snapshot.seat_id, snapshot.workspace_id,
            _digest(snapshot.workspace_sha256), snapshot.foreground_generation, policy.recipient_sha256,
            snapshot.boot_id, policy.clock_sha256, snapshot.resume_epoch, snapshot.currentness_epoch,
            _digest(snapshot.continuity_sha256), effective, snapshot.submitted_ns, snapshot.authority_expiry_ns,
        ])
        _check(owner.foreground_policy is policy)
        return cls(effective, pins, limits)


def _retired_query(nonce, retirement):
    return _json(dict(version=2, query_nonce=_digest(nonce), stage="retired",
                      client_data_retirement_sha256=_digest(retirement)))


def _query_digest(raw):
    return _commit(b"retirement query v1", [_decode(raw, 256)])


def _retired_reply(wire, enrollment, query):
    record = _decode(wire, 4096)
    record["version"] = 2
    record["terms"] = dict(effective_policy_sha256=_digest(enrollment.effective),
                           scope_pins_sha256=_digest(enrollment.pins),
                           **_limit_fields(enrollment.limits),
                           retirement_query_sha256=_digest(query))
    result = _json(record)
    _check(len(result) <= 4096)
    return result


_LIMIT_NAMES = ("active_end_ns", "active_max_ns", "quiet_ns", "cleanup_ns", "custody_end_ns", "shutdown_ns")


def _limit_fields(limits):
    return dict(zip(_LIMIT_NAMES, limits.values(), strict=True))


@dataclass(frozen=True, slots=True, eq=False, repr=False)
class _ReportedRetirement:
    digest: str
    query: str
    received: int
    observed: int
    sent: int
    until: int

    def wire(self, enrollment, lineage):
        return _json([enrollment.pins, lineage.connection, lineage.digest, lineage.nonce,
                      self.digest, self.query, self.received, self.observed, self.sent, self.until])


class _ManagerStatus:
    """One accepted connection to one held child, never a lookup by request values."""

    def __init__(self, generation, child, arm, kernel, snapshot):
        _check(type(child) is _Process and type(arm) is _Arm)
        arm.fields()
        child.child(generation.installation.policy)
        _check(arm.child_pidfs == child.pidfs and arm.epoch == generation.epoch)
        entry._record(snapshot, entry._InvocationSnapshot)
        _check(snapshot.boot_id == generation.boot and snapshot.event_ordinal == arm.ordinal)
        self._registration, _ = generation.records()
        self._generation, self._child, self._arm = generation, child, arm
        # The manager's own original bound. Never an issuer cursor or callback.
        self._snapshot, self._kernel = snapshot, kernel
        self._bootstrap = min(_number(snapshot.submitted_ns) + entry._ACQUISITION_NS,
                              _number(snapshot.authority_expiry_ns))
        self._connection = None
        self._confirmation = None
        self._matching_until = None
        self._staged = self._spend = None
        self._revoked = False
        self._used = set()
        self._closed = False
        self._version = None
        self._querying = False
        self._serial = Lock()
        self._enrolled = self._reported = None
        self._taken = False
        self._until = 0
        self._last = 0
        self._lineage = _ARMED

    def _authenticate(self, connection):
        peer = self._kernel.child_peer(connection)
        _check(type(peer) is _Process)
        peer.child(self._generation.installation.policy)
        _check(peer == self._child and not self._closed)
        _check(self._kernel.placed(self._generation, self._arm) is True)

    def _losses_current(self, connection, lineage):
        """R7 §3.4's covered losses, freshly observed. A closed query connection is not one of them."""
        _check(self._connection is connection and connection is not None)
        peer = self._kernel.child_peer(connection)
        _check(type(peer) is _Process)
        peer.child(self._generation.installation.policy)
        _check(peer == self._child)
        _check(self._kernel.placed(self._generation, self._arm) is True)
        _check(_number(self._kernel.version) == self._version)
        if self._enrolled is None:
            # Unprofiled at release, as the supervisor checked. A policy appearing later is a change,
            # and so is an effective policy other than the original snapshot's (desktop _live_registration).
            _check(getattr(self._kernel, "foreground_policy", None) is None)
            _check(_digest(self._kernel.effective_policy_sha256) == self._snapshot.effective_policy_sha256)
        else:
            # The enrolled policy, exactly as every report re-checks it.
            _, enrollment, policy = self._enrolled
            _check(self._kernel.foreground_policy is policy)
            _check(_digest(self._kernel.effective_policy_sha256) == enrollment.effective)
        self._check_pair(lineage)
        _check(self._kernel.live(self._generation, self._snapshot) is True)

    def accept(self, connection):
        _check(connection is not None and self._connection is None)
        self._authenticate(connection)
        _check(self._connection is None and not self._closed)
        self._connection = connection

    def _exclusive(self):
        # Serialize manager publication against queries. Refuse rather than wait.
        _check(not self._closed and self._serial.acquire(blocking=False))
        if self._querying:
            self._serial.release()
            _check(False)

    def retain_confirmation(self, arm, connection, digest, nonce, cutoff):
        """Publish MATCHING for confirmation only. No issuer endpoint or spent state."""
        _check(arm is self._arm and self._connection is not None)
        self._exclusive()
        try:
            _check(not self._closed and not self._revoked and self._confirmation is None)
            lineage = _Lineage("MATCHING", _digest(connection))
            lineage.follows(self._lineage)
            _check(self._lineage is _ARMED and self._matching_until is None)
            limit = _number(cutoff)
            _check(limit <= self._bootstrap)
            self._confirmation = connection, _digest(digest), _digest(nonce)
            self._matching_until = limit
            self._lineage = lineage
        finally:
            self._serial.release()

    def stage_spend(self, wire, received):
        """Private staging of the issuer's CONSUMED receipt. Invisible to every query."""
        self._exclusive()
        try:
            _check(not self._revoked and self._staged is None and self._spend is None)
            _check(self._lineage.state == "MATCHING" and type(wire) is tuple and len(wire) == 10)
            epoch, ordinal, arm_id, expires, version, connection, digest, nonce, consumed, until = wire
            arm = self._arm
            _check(type(epoch) is str and type(arm_id) is str and (epoch, arm_id) == (arm.epoch, arm.arm_id))
            _check(_number(ordinal) == arm.ordinal and _number(expires) == arm.expires)
            _check(_number(version) == self._version)
            lineage = _Lineage("SPENT_LINEAGE", connection, digest, nonce)
            lineage.follows(self._lineage)
            _check(self._confirmation == (connection, digest, nonce))
            # The manager's own ceiling. An upper bound, never an equality.
            _check(_number(until) <= min(self._bootstrap, arm.expires))
            limit = min(self._matching_until, until, arm.expires)
            _check(_number(consumed) <= _number(received) < limit)
            self._staged = _ManagerSpend(lineage, consumed, until, received, limit, _spent_digest(wire))
            return self._staged
        finally:
            self._serial.release()

    def publish_spend(self, staged):
        """Only after the full ACK send and a passing after-send sample."""
        self._exclusive()
        try:
            _check(staged is self._staged and type(staged) is _ManagerSpend)
            _check(not self._revoked and self._spend is None and self._lineage.state == "MATCHING")
            staged.lineage.follows(self._lineage)
            self._spend = staged
            self._lineage = staged.lineage
        finally:
            self._serial.release()

    def revoke(self):
        """Manager-observed loss. Permanent, and set before any other manager change."""
        self._revoked = True
        self._closed = True

    def _bound(self, lineage):
        if lineage.state == "ARMED":
            bound = self._bootstrap
        elif lineage.state == "MATCHING":
            bound = self._matching_until
        else:
            spend = self._spend
            _check(type(spend) is _ManagerSpend and spend.lineage is lineage)
            # The original receipt ceiling is never extended by a later sample.
            bound = min(spend.until, self._bootstrap)
        return min(_number(bound), self._arm.expires)

    def _observe(self):
        """Manager-local lineage plus a fresh live sample. Never a call to the issuer."""
        lineage = self._lineage
        _check(not self._revoked and not self._closed)
        _check(self._kernel.placed(self._generation, self._arm) is True)
        self._check_pair(lineage)
        _check(self._kernel.live(self._generation, self._snapshot) is True)
        cutoff = self._bound(lineage)
        observed = _number(self._kernel.now(), 1, _MAX - _FRESH)
        _check(self._last <= observed < cutoff and lineage is self._lineage)
        self._last = observed
        return lineage, observed, cutoff

    def _check_pair(self, lineage):
        _check(type(lineage) is _Lineage)
        lineage.follows(self._lineage)
        if lineage.state != "ARMED":
            # Never derive the sole connection from the child's query.
            # Historical exclusivity remains required after positive close.
            _check(self._kernel.exclusive_control(self._arm, self._child, lineage.connection) is True)
        if lineage.state == "SPENT_LINEAGE":
            # Independent evidence retained by the original confirming association.
            _check(self._confirmation == (lineage.connection, lineage.digest, lineage.nonce))

    def enroll(self, generation, snapshot, arm, enrollment):
        """Pin the original manager-side policy before the first child query."""
        _check(not self._closed and not self._querying and not self._used)
        _check(self._enrolled is None and self._arm is arm and self._generation is generation)
        _check(snapshot is self._snapshot)
        entry._record(enrollment, _Enrollment)
        _check(enrollment == _Enrollment.resolve(self._kernel, generation, snapshot, arm))
        self._enrolled = snapshot, enrollment, self._kernel.foreground_policy
        self._version = _number(self._kernel.version)
        _check(self._version == self._enrolled[2].version)

    def _current_report(self, connection, limit):
        snapshot, enrollment, policy = self._enrolled
        _check(self._connection is connection and connection is not None)
        self._authenticate(connection)
        self._check_pair(self._lineage)
        _check(self._kernel.foreground_policy is policy and _number(self._kernel.version) == self._version)
        _check(_digest(self._kernel.effective_policy_sha256) == enrollment.effective)
        _check(self._kernel.live(self._generation, snapshot) is True)
        now = _number(self._kernel.now())
        _check(not self._closed and self._last <= now < limit)
        self._last = now
        return now

    def _report(self, connection, request, raw, send, cutoff, received):
        _check(self._lineage.state == "SPENT_LINEAGE" and self._enrolled is not None)
        _check(self._reported is None and callable(send))
        nonce, digest = request.get("query_nonce"), request.get("client_data_retirement_sha256")
        _check(raw == _retired_query(nonce, digest) and nonce not in self._used)
        self._used.add(nonce)
        enrollment = self._enrolled[1]
        limit = min(self._until, _number(cutoff), enrollment.limits.active_end_ns)
        _check(self._last <= _number(received) < limit)
        self._last = received
        self._current_report(connection, limit)
        lineage, observed, cutoff = self._observe()
        _check(lineage.state == "SPENT_LINEAGE" and _number(self._kernel.version) == self._version)
        until = min(limit, cutoff, observed + _FRESH)
        wire = _status_reply(nonce, self._registration, self._arm, self._version, observed, until, self._lineage)
        query = _query_digest(raw)
        reply = _retired_reply(wire, enrollment, query)
        self._current_report(connection, until)
        _check(_number(send(reply, until)) == len(reply))
        sent = self._current_report(connection, until)
        self._reported = _ReportedRetirement(digest, query, received, observed, sent, until)
        self._until = until
        return None

    def _enter(self):
        _check(not self._closed and self._serial.acquire(blocking=False))
        self._querying = True

    def _leave(self):
        self._querying = False
        self._serial.release()

    def take_report(self, connection, cutoff):
        """One manager-side read for the original supervisor. Never wait for a report."""
        try:
            self._enter()
            try:
                _check(not self._taken)
                self._taken = True
                entry._record(self._reported, _ReportedRetirement)
                limit = min(_number(cutoff), self._reported.until, self._until)
                self._current_report(connection, limit)
                result = self._reported.wire(self._enrolled[1], self._lineage)
                self._current_report(connection, limit)
                return result
            finally:
                self._leave()
        except BaseException:
            self._closed = True
            raise

    def exchange(self, connection, raw, *, send=None, cutoff=None):
        _check(connection is self._connection and connection is not None and not self._closed)
        try:
            self._enter()
            try:
                return self._exchange(connection, raw, send, cutoff)
            finally:
                self._leave()
        except BaseException:
            self._closed = True
            raise

    def _exchange(self, connection, raw, send, cutoff):
        _check(len(self._used) < _MAX_QUERIES)
        received = _number(self._kernel.now()) if send is not None else None
        request = _decode(raw, 256)
        if request.get("version") == 2:
            return self._report(connection, request, raw, send, cutoff, received)
        _check(send is None and cutoff is None)
        self._authenticate(connection)
        nonce = request.get("query_nonce")
        _check(raw == _query(nonce, request.get("stage")) and nonce not in self._used)
        self._used.add(nonce)
        lineage, observed, cutoff = self._observe()
        version = _number(self._kernel.version)
        _check(self._version in (None, version))
        self._version = version
        until = min(observed + _FRESH, cutoff)
        wire = _status_reply(nonce, self._registration, self._arm, self._version, observed, until, lineage)
        self._check_pair(lineage)
        _check(lineage is self._lineage)
        self._authenticate(connection)
        completed = _number(self._kernel.now())
        _check(observed <= completed < until and not self._closed)
        self._last = completed
        self._until = until
        return wire


@dataclass(frozen=True, slots=True, repr=False, eq=False)
class _Retirement:
    """Local custody-owner evidence only. Never received from a status frame."""

    arm: _Arm
    role: str
    peer: _Process
    lineage: _Lineage


@dataclass(frozen=True, slots=True, repr=False)
class _Evidence:
    endpoint: tuple
    counterpart: tuple
    transfer: str
    fence: str
    sequence: int
    semantic: str
    raw: str

    def check(self, grant, registration, lineage):
        _check(lineage.state == "SPENT_LINEAGE" and grant["boot_id"] == registration["boot_id"])
        _check(grant["issuer_identity_sha256"] == registration["issuer_identity_sha256"])
        _check((grant["request_sha256"], grant["request_nonce"]) == (lineage.digest, lineage.nonce))
        _check(_pair(self.endpoint) == (grant["data_socket_device"], grant["data_socket_inode"]))
        _check(_pair(self.counterpart) != self.endpoint and self.counterpart[1] > 0)
        _check(_number(self.sequence) == grant["state_sequence"] + 2)
        for value in (self.transfer, self.fence, self.semantic, self.raw):
            _digest(value)
        expected = entry._commitment(b"entry transfer receipt", entry._TRANSFER_RECEIPT, {
            **grant, "send_fence_sha256": self.fence, "receipt_attempt_id": grant["attempt_id"],
            "receipt_approval_sha256": grant["approval_sha256"],
        })
        _check(self.transfer == expected)

    def retirement(self, registration, arm, version, lineage, grant):
        self.check(grant, registration, lineage)
        return _commit(b"creator retirement v1", [
            registration["policy_sha256"], registration["generation_record_sha256"], arm.epoch,
            arm.arm_id, arm.child_pidfs, version, lineage.connection, grant["grant_sha256"],
            lineage.digest, lineage.nonce, grant["attempt_id"], grant["approval_sha256"],
            grant["invocation_sha256"], *self.endpoint, *self.counterpart, self.transfer, self.fence,
            self.sequence, self.semantic, self.raw,
        ])

    def scope(self, registration, grant, lineage, enrollment, retirement):
        return _commit(b"foreground scope v1", [
            enrollment.pins, enrollment.effective, *enrollment.limits.values(),
            registration["policy_sha256"], registration["generation_record_sha256"],
            *(grant[key] for key in entry._LINEAGE), grant["boot_id"], grant["invocation_sha256"],
            grant["frontend_action_sha256"], grant["workspace_id"], grant["workspace_sha256"],
            grant["seat_id"], grant["foreground_generation"], grant["continuity_sha256"],
            lineage.connection, self.sequence, self.fence, self.transfer, self.semantic, self.raw, retirement,
        ])


def _creator_observation(confirmation, retirement, cutoff):
    entry._record(confirmation, entry._ConsumedEvidence)
    entry._record(retirement, entry._CreatorRetirement)
    _check(retirement.confirmation is confirmation and _number(retirement.cutoff_ns) == cutoff)
    fields = retirement.grant_fields
    layout = entry._BOOTSTRAP_GRANT
    _check(type(fields) is tuple and len(fields) == len(layout.fields) + 1)
    encoded = entry._encode_wire(layout, dict(zip(layout.fields, fields[:-1], strict=True)))
    grant = entry._decode_wire(layout, encoded)
    _check(grant is not None and _digest(fields[-1]) == grant[layout.commitment])
    receipt = confirmation.receipt
    entry._record(receipt, entry._EntryTransferReceipt)
    _check(receipt.attempt_id == grant["attempt_id"] and receipt.approval_sha256 == grant["approval_sha256"])
    return grant, _Evidence(confirmation.endpoint, confirmation.issuer_endpoint, confirmation.transfer_receipt_sha256,
                            confirmation.fence, confirmation.sequence, confirmation.confirmation_sha256,
                            confirmation.raw_sha256)


class _StatusClient:
    """Check status against the retained local acquisition. Never issues authority."""

    def __init__(self, generation, kernel, transport):
        self._generation, self._kernel, self._transport = generation, kernel, transport
        self._registration, self._record = generation.records()
        self._process = kernel.manager_peer()
        self._child = _pair(kernel.self_pidfs())
        self._lock = Lock()
        self._active = True
        self._last = self._observed = 0
        self._until = _MAX
        self._original = None
        self._used = set()
        # Both guarded receipt checkpoints run before data authentication.
        # Only the diagnostic wire stage is shared with the paired check.
        self._next = iter((*_PHASES[:5], "guarded", "guarded", *_PHASES[5:]))
        self._acquisition = _MAX
        self._lineage = _ARMED
        self._request = None
        self._control = None
        self._data = None
        self._retired = {}
        self._reported = False
        self._authenticate()

    def _authenticate(self):
        peer = self._kernel.manager_peer()
        _check(type(peer) is _Process)
        peer.manager(self._generation.installation.policy)
        _check(self._active and peer == self._process and self._kernel.current(self._generation) is True)

    def _now(self, deadline):
        now = _number(self._kernel.now())
        _check(self._last <= now < deadline)
        self._last = now
        return now

    def _issuer_peer(self, role, original):
        peer = self._kernel.issuer_peer(role)
        _check(type(peer) is _Process)
        policy = self._generation.installation.policy
        _check(_pair(peer.pidfs) == self._generation.issuer_pidfs)
        _check(_number(peer.uid) == policy.issuer_uid and _number(peer.gid) == policy.issuer_gid)
        _check(_label(peer.label, "issuer_peer_security") == policy.issuer_peer_security)
        _check(original is None or peer == original)
        return peer

    def _retirement(self, role, peer):
        # The owner observes a single successful physical close and retains
        # its evidence. This lookup can never touch an old descriptor number.
        proof = self._kernel.retirement(self._original[0], role)
        if proof is None:
            _check(role not in self._retired)
            return False
        _check(type(proof) is _Retirement and proof.role == role)
        _check(self._lineage.state == "SPENT_LINEAGE" and proof.lineage == self._lineage)
        _check(proof.arm == self._original[0] and proof.peer == peer)
        _check(self._retired.setdefault(role, proof) is proof)
        return True

    def _peers(self, stage):
        if stage in _PHASES[:3]:
            return
        if stage == "monitor" and self._retirement("CONTROL", self._control):
            _check(self._retirement("DATA", self._data))
            return
        _check(self._kernel.single_control(self._original[0]) is True)
        self._control = self._issuer_peer("CONTROL", self._control)
        if stage == "monitor" and self._retirement("DATA", self._data):
            return
        if stage in ("post_grant", "monitor"):
            self._data = self._issuer_peer("DATA", self._data)
            _check(self._control == self._data)

    def _accept_phase(self, stage, lineage):
        lineage.follows(self._lineage)
        if stage in _PHASES[:3]:
            _check(lineage == _ARMED)
        elif stage in ("post_control_auth", "pre_send"):
            _check(lineage.state in ("ARMED", "MATCHING"))
        else:
            _check(lineage.state == "SPENT_LINEAGE")
            _check(self._request == (lineage.digest, lineage.nonce))

    def _validate(self, raw, nonce, deadline, stage):
        value = _decode(raw, 4096)
        invocation, validity = value.get("invocation"), value.get("validity")
        _check(type(invocation) is dict and type(validity) is dict)
        arm = _Arm(self._generation.epoch, invocation.get("event_ordinal"), self._child,
                   invocation.get("arm_id"), invocation.get("invocation_expiry_boottime_ns"))
        version = _number(validity.get("revocation_version"))
        observed = _number(validity.get("observed_boottime_ns"))
        until = _number(validity.get("valid_until_boottime_ns"))
        lineage = _Lineage(validity.get("arm_state"), validity.get("match_connection_sha256"),
                           validity.get("spent_request_sha256"), validity.get("spent_request_nonce"))
        self._accept_phase(stage, lineage)
        _check(raw == _status_reply(nonce, self._registration, arm, version, observed, until, lineage))
        _check(self._original in (None, (arm, version)))
        self._peers(stage)
        self._authenticate()
        _check(self._observed <= observed <= self._now(min(until, deadline)))
        _check(self._active)
        self._original = arm, version
        self._observed = observed
        self._until = min(until, self._acquisition)
        self._lineage = lineage
        return arm

    def _step(self, stage, cutoff, request):
        _check(self._active and type(stage) is str)
        expected = next(self._next, "monitor")
        _check(expected == stage)
        _number(cutoff)
        # The first window is the absolute local acquisition ceiling. Later
        # per-call limits can shorten a step but cannot move that ceiling.
        if stage == "pre_g3":
            self._acquisition = cutoff
        if stage == "pre_send":
            _check(type(request) is bytes)
            decoded = entry._decode_wire(entry._BOOTSTRAP_REQUEST, request)
            _check(decoded is not None)
            self._request = _digest(decoded["request_sha256"]), _digest(decoded["request_nonce"])
        else:
            _check(request is None)
        return min(cutoff, self._until, self._acquisition)

    def query(self, stage, cutoff, *, request=None):
        _check(self._active)
        try:
            _check(self._lock.acquire(blocking=False))
            try:
                deadline = self._step(stage, cutoff, request)
                self._now(deadline)
                self._authenticate()
                self._peers(stage)
                nonce = secrets.token_hex(32)
                _check(nonce not in self._used and len(self._used) < _MAX_QUERIES)
                self._used.add(nonce)
                self._now(deadline)
                _check(self._active)
                wire_stage = "post_grant" if stage == "guarded" else stage
                raw = self._transport(_query(nonce, wire_stage), deadline)
                return self._validate(raw, nonce, deadline, stage)
            finally:
                self._lock.release()
        except BaseException:
            self._active = False
            raise

    def _live_report(self, deadline):
        _check(self._lineage.state == "SPENT_LINEAGE" and self._data is not None)
        _check(self._retirement("DATA", self._data) and not self._retirement("CONTROL", self._control))
        _check(self._kernel.single_control(self._original[0]) is True)
        self._issuer_peer("CONTROL", self._control)
        self._authenticate()
        sampled = self._now(deadline)
        _check(self._active)
        return sampled

    def _read_report(self, raw, request, nonce, deadline, cutoff, sent):
        reply = _decode(raw, 4096)
        terms = reply.pop("terms", None)
        _check(type(terms) is dict and reply.get("version") == 2)
        limits = _Limits(*(terms.get(k) for k in _LIMIT_NAMES))
        limits.values()
        _check(cutoff < limits.active_end_ns <= min(limits.custody_end_ns, limits.shutdown_ns))
        _check(max(limits.custody_end_ns, limits.shutdown_ns) <= self._original[0].expires)
        enrollment = _Enrollment(_digest(terms.get("effective_policy_sha256")),
                                 _digest(terms.get("scope_pins_sha256")), limits)
        reply["version"] = 1
        base = _json(reply)
        _check(raw == _retired_reply(base, enrollment, _query_digest(request)))
        self._validate(base, nonce, deadline, "monitor")
        _check(sent <= self._observed and _number(reply["validity"]["valid_until_boottime_ns"]) <= deadline)
        self._live_report(min(deadline, self._until))
        return enrollment

    def report_retirement(self, confirmation, retirement, cutoff):
        """Report once, under the same status serialization and without a data FD lookup."""
        try:
            _check(self._active and self._lock.acquire(blocking=False))
            try:
                _check(not self._reported)
                self._reported = True
                deadline = self._step("monitor", cutoff, None)
                self._live_report(deadline)
                grant, evidence = _creator_observation(confirmation, retirement, cutoff)
                _check(_number(confirmation.received_ns) <= self._last)
                digest = evidence.retirement(self._registration, *self._original, self._lineage, grant)
                nonce = secrets.token_hex(32)
                _check(nonce not in self._used and len(self._used) < _MAX_QUERIES)
                self._used.add(nonce)
                request = _retired_query(nonce, digest)
                sent = self._live_report(deadline)
                raw = self._transport(request, deadline)
                self._now(deadline)
                enrollment = self._read_report(raw, request, nonce, deadline, cutoff, sent)
                scope = evidence.scope(self._registration, grant, self._lineage, enrollment, digest)
                self._live_report(min(deadline, self._until))
                return (scope, digest, *enrollment.limits.values())
            finally:
                self._lock.release()
        except BaseException:
            self._active = False
            raise

    # The installed owner binds this same client method, never a second reader.
    foreground_scope = report_retirement

    def check_generation(self, cutoff):
        try:
            arm = self.query("pre_g3", cutoff)
            self._now(min(cutoff, self._until))
            record = self._kernel.read_generation(4096, min(cutoff, self._until))
            _check(type(record) is bytes and record == self._record)
            _check(self.query("post_g3", cutoff) == arm)
            return arm
        except BaseException:
            self._active = False
            raise


@dataclass(frozen=True, slots=True, repr=False, eq=False)
class _WithdrawnRegistration:
    cell: entry._InvocationCell
    registration: entry._RegistrationAck
    arm: _Arm
    released_ns: int


class _AdmissionBudget:
    """One issuer-owned host budget. No return without independent settlement."""

    def __init__(self):
        self.creator = os.getpid()
        self.lock = Lock()
        self.holds = {}

    def reserve(self, ledger, attempt):
        snapshot = ledger._snapshot
        key = snapshot.operator_id, snapshot.session_id
        _check(self.creator == os.getpid() and self.lock.acquire(blocking=False))
        try:
            _check(len(self.holds) < 2 and key not in self.holds)
            _check(all(other._attempt != attempt for other in self.holds.values()))
            ledger._attempt = attempt
            self.holds[key] = ledger
        finally:
            self.lock.release()

    def retained(self, ledger):
        snapshot = ledger._snapshot
        key = snapshot.operator_id, snapshot.session_id
        _check(self.creator == os.getpid() and self.lock.acquire(blocking=False))
        try:
            _check(self.holds.get(key) is ledger)
        finally:
            self.lock.release()


# Disabled startup (B1). No launcher, transport or deadline producer exists yet, so
# every input here is injected custody. Nothing in this unit listens on the issuer
# endpoint, publishes the generation record or admits an invocation.
_STARTUP_HORIZON_NS = 60_000_000_000
_STARTUP_ROLES = ("manager_rpc", "manager_revoke")


def _startup_handle(handle):
    # A retained descriptor holder, never a number, flag or digest standing in for one.
    _check(handle is not None and type(handle) not in (bool, int, str, bytes, tuple))
    return handle


class _StartupClock:
    """One process's own startup clock. A supplied bound may only shorten it."""

    def __init__(self, cutoff_ns, bound_ns=None):
        self.owner, self.creator = current_thread(), os.getpid()
        now = entry._boottime()
        _check(type(now) is int and 0 < now)
        limit = _number(cutoff_ns)
        # An absolute and finite deadline from the protected startup owner.
        _check(now < limit <= now + _STARTUP_HORIZON_NS)
        if bound_ns is not None:
            limit = min(limit, _number(bound_ns))
        _check(now < limit)
        self._last, self._limit = now, limit

    @property
    def limit(self):
        return self._limit

    def sample(self):
        _check(self.owner is current_thread() and self.creator == os.getpid())
        now = entry._boottime()
        _check(type(now) is int and self._last <= now < self._limit)
        self._last = now
        return now


@dataclass(frozen=True, slots=True, repr=False, eq=False)
class _StartupEnd:
    """One end of an exclusive startup channel. Its original owner is recorded before transfer."""

    role: str
    side: str
    owner: int
    handle: object

    def check(self, role, side):
        _check(type(self) is _StartupEnd and self.role == role and self.side == side)
        _number(self.owner)
        _startup_handle(self.handle)
        return self


_TO_ISSUER, _TO_MANAGER = "manager_to_issuer", "issuer_to_manager"
_RPC_STARTUP = ("version", "kind", "phase", "service_epoch_sha256", "generation_record_sha256", "rpc_sequence")
_RPC_ASSOCIATION = (*_RPC_STARTUP, "association_nonce", "association_ordinal")
_DESKTOP_START = b"\x01\x01\x00"
_SNAPSHOT_FIELDS = (
    "issuer_identity_sha256", "issuer_generation", "event_ordinal", "operator_id", "session_id", "seat_id",
    "foreground_generation", "boot_id", "resume_epoch", "currentness_epoch", "workspace_id", "workspace_sha256",
    "effective_policy_sha256", "continuity_sha256", "submitted_ns", "authority_expiry_ns",
)


def _rpc_layout(kind, direction, fields, limit, envelope=_RPC_ASSOCIATION):
    return entry._WireLayout((*envelope, *fields), "rpc_sha256", b"manager rpc " + kind.encode("ascii"), limit,
                             (("kind", kind), ("phase", direction)))


# The admitted acquisition codec, unchanged. Only these layouts and their field names are new.
_RPC_LAYOUTS = {layout.labels[0][1]: layout for layout in (
    _rpc_layout("relinquished", _TO_ISSUER, ("server_socket_device", "server_socket_inode"), 512, _RPC_STARTUP),
    _rpc_layout("listening", _TO_MANAGER, (), 512, _RPC_STARTUP),
    _rpc_layout("start", _TO_ISSUER, (
        "desktop_start_sha256", "submitted_boottime_ns", "authority_expiry_boottime_ns", "snapshot_sha256"), 1024),
    _rpc_layout("confirm", _TO_MANAGER, (
        "bootstrap_request", "connection_sha256", "peer_sha256", "matched_boottime_ns", "action_sha256"), 2048),
    _rpc_layout("confirmed", _TO_ISSUER, ("request_sha256", "request_nonce", "expected_action_sha256"), 1024),
    _rpc_layout("consumed", _TO_MANAGER, (
        "arm_id_sha256", "arm_expiry_boottime_ns", "policy_version", "connection_sha256", "request_sha256",
        "request_nonce", "spent_boottime_ns", "spend_until_boottime_ns"), 1024),
    _rpc_layout("spent_ack", _TO_ISSUER, ("received_boottime_ns", "spent_receipt_sha256"), 1024),
    _rpc_layout("refused", _TO_ISSUER, ("request_kind",), 1024),
    # B3a: the creation handoff. HELD alone carries one right, the child pidfd.
    _rpc_layout("create_held", _TO_MANAGER, ("seal_sha256",), 1024),
    _rpc_layout("held", _TO_ISSUER, (
        "child_pidfs_device", "child_pidfs_inode", "arm_id_sha256", "arm_expiry_boottime_ns", "placement_sha256"),
        1024),
    _rpc_layout("release_exec", _TO_MANAGER, ("registration_sha256",), 1024),
    _rpc_layout("released", _TO_ISSUER, ("registration_sha256", "released_boottime_ns"), 1024),
)}
# One reply per issuer request. Nothing else follows START from the manager.
_RPC_REPLIES = {
    "confirm": ("confirmed", "refused"), "consumed": ("spent_ack", "refused"),
    "create_held": ("held", "refused"), "release_exec": ("released", "refused"),
}
# What each side may receive while it owes or awaits nothing.
_RPC_INBOUND = {
    "manager": ("listening", "confirm", "consumed", "create_held", "release_exec"),
    "issuer": ("relinquished", "start"),
}
_SEAL_FIELDS = ("snapshot_sha256", "render_sha256", "input_epoch_sha256", "intent_sha256")
_REGISTRATION_FIELDS = (
    "service_epoch_sha256", "association_ordinal", "arm_id_sha256", "child_pidfs_device", "child_pidfs_inode",
    "arm_expiry_boottime_ns", "placement_sha256", "seal_sha256", "enrollment_sha256",
)
_NO_ENROLLMENT = "0" * 64
# Disposal has not yet read the record's identity. Never None and never an int.
_UNREAD = object()


def _snapshot_commitment(snapshot):
    """A commitment over the manager's snapshot. It carries no value the issuer could adopt."""
    entry._record(snapshot, entry._InvocationSnapshot)
    values = {name: getattr(snapshot, name) for name in _SNAPSHOT_FIELDS}
    return entry._commitment(b"manager rpc snapshot", _SNAPSHOT_FIELDS, values)


def _seal_commitment(seal):
    """The seal each side computes on its own. It detects divergence and is not a MAC."""
    entry._record(seal, entry._InvocationSeal)
    display = seal.display
    entry._record(display, entry._InvocationDisplay)
    _check(type(display.intent_record) is bytes)
    values = dict(snapshot_sha256=_snapshot_commitment(seal.snapshot), render_sha256=_digest(display.render_sha256),
                  input_epoch_sha256=_digest(display.input_epoch_sha256),
                  intent_sha256=sha256(display.intent_record).hexdigest())
    return entry._commitment(b"manager rpc seal", _SEAL_FIELDS, values)


def _registration_commitment(arm, placement, seal_sha256, enrollment):
    """The registration each side computes from its own arm, placement, seal and enrollment terms."""
    entry._record(arm, _Arm)
    device, inode = _pair(arm.child_pidfs)
    _check(enrollment is None or type(enrollment) is bytes)
    values = dict(service_epoch_sha256=_digest(arm.epoch), association_ordinal=_number(arm.ordinal),
                  arm_id_sha256=_digest(arm.arm_id), child_pidfs_device=device, child_pidfs_inode=inode,
                  arm_expiry_boottime_ns=_number(arm.expires), placement_sha256=_digest(placement),
                  seal_sha256=_digest(seal_sha256),
                  enrollment_sha256=_NO_ENROLLMENT if enrollment is None else sha256(enrollment).hexdigest())
    return entry._commitment(b"manager rpc registration", _REGISTRATION_FIELDS, values)


def _dispose_held(custody, creation):
    """Dispose of a received pidfd held by the record or the sink. Never closes one number twice.

    No number is closed while another holder may still name it. Step 2 runs only once the
    sink's holder is actually clear. Step 3 closes the sink's number only when the record's
    identity was actually read, which implies that clear, and differs from it. Otherwise the
    number stays open under the quarantined custody, with no closure claimed, and a later call
    may close it once.
    """
    taken = None
    closed = _UNREAD
    try:
        taken, creation.pidfd = creation.pidfd, None
    except BaseException:
        custody.quarantine()
    try:
        if creation.pidfd is None:
            record = custody.record
            if record is None:
                closed = None
            else:
                closed = record.unadopted_fd()
                record.close_unclaimed()
    except BaseException:
        custody.quarantine()
    try:
        if taken is not None and closed is not _UNREAD and taken != closed:
            entry._close_raw(taken, custody)
    except BaseException:
        custody.quarantine()


def _rpc_socket(handle):
    # The original exclusive end itself: a connected, nonblocking, non-inheritable SEQPACKET socket.
    _check(type(handle) is socket.socket)
    fd = handle.fileno()
    _check(entry._native_fd(fd) and handle.getblocking() is False and handle.gettimeout() == 0)
    _check(os.get_blocking(fd) is False and os.get_inheritable(fd) is False)
    _check(handle.getsockopt(socket.SOL_SOCKET, socket.SO_DOMAIN) == socket.AF_UNIX)
    _check(handle.getsockopt(socket.SOL_SOCKET, socket.SO_TYPE) == socket.SOCK_SEQPACKET)
    _check(handle.getsockopt(socket.SOL_SOCKET, socket.SO_ACCEPTCONN) == 0)
    handle.getpeername()
    return fd


def _witness_fd(handle):
    # A retained lifetime or revocation witness, polled beside the channel and never read.
    fd = handle.fileno()
    _check(entry._native_fd(fd))
    return fd


class _RpcEnd:
    """One process's framed end of the original manager_rpc channel. No resend and no resync."""

    def __init__(self, end, side, generation, witnesses):
        self.owner, self.creator = current_thread(), os.getpid()
        _check(type(end) is _StartupEnd and side in ("manager", "issuer"))
        end.check("manager_rpc", side)
        _check(type(witnesses) is tuple and len(witnesses) == (2 if side == "issuer" else 1))
        self._fd = _rpc_socket(end.handle)
        self._witnesses = tuple(_witness_fd(handle) for handle in witnesses)
        _check(len({self._fd, *self._witnesses}) == 1 + len(witnesses))
        self.side = side
        self._send_phase, self._receive_phase = (
            (_TO_ISSUER, _TO_MANAGER) if side == "manager" else (_TO_MANAGER, _TO_ISSUER))
        self.epoch = _digest(generation.epoch)
        self._record = _digest(generation.records()[0]["generation_record_sha256"])
        self._native = entry._ControlNative()
        self._next, self._last = 1, 0
        self.association = self.owed = None
        self.stage = "startup"
        self.closed = False

    def _own(self):
        _check(self.owner is current_thread() and self.creator == os.getpid() and not self.closed)

    def _sample(self, limit):
        now = entry._boottime()
        _check(type(now) is int and self._last <= now < limit)
        self._last = now
        return now

    def _fields(self, layout, values):
        record = dict(version=1, kind=layout.labels[0][1], phase=layout.labels[1][1],
                      service_epoch_sha256=self.epoch, generation_record_sha256=self._record,
                      rpc_sequence=self._next)
        if "association_nonce" in layout.fields:
            nonce, ordinal = self.association
            record.update(association_nonce=nonce, association_ordinal=ordinal)
        return {**record, **values}

    def send(self, kind, values, limit):
        """A failure before the native send is known. Any later failure is an uncertain attempt."""
        self._own()
        # HELD carries the child pidfd and has its own rights-bearing path.
        _check(kind != "held")
        self._send(kind, values, limit, None)

    def send_with_right(self, kind, values, limit, right_fd):
        """HELD only: the same send, with exactly one SCM_RIGHTS descriptor."""
        self._own()
        # A missing right never falls through to the plain send.
        _check(kind == "held" and type(right_fd) is int and right_fd >= 0)
        self._send(kind, values, limit, right_fd)

    def _send(self, kind, values, limit, right_fd):
        layout = _RPC_LAYOUTS[kind]
        _check(layout.labels[1][1] == self._send_phase)
        self._permit(kind)
        raw = entry._encode_wire(layout, self._fields(layout, values))
        _check(raw is not None)
        self._sample(limit)
        # The end closes before the attempt and reopens only after a definite, timely send.
        self.closed = True
        if right_fd is None:
            _check(self._native.send_record(self._fd, raw) is True)
        else:
            _check(self._native.send_record_with_right(self._fd, raw, right_fd) is True)
        self._sample(limit)
        self._next += 1
        # The issuer now awaits exactly one reply. The manager has answered what it owed.
        self.owed = kind if self.side == "issuer" and kind in _RPC_REPLIES else None
        if kind == "start":
            self.stage = "started"
        self.closed = False

    def _permit(self, kind):
        if kind in ("relinquished", "listening", "start"):
            _check(self.stage == "startup" and self.owed is None)
        elif self.side == "manager":
            # After START the manager only answers the one request it owes.
            _check(kind in _RPC_REPLIES.get(self.owed, ()))
        else:
            # One outstanding issuer request, and only inside an association.
            _check(self.owed is None and self.association is not None)

    def _expect(self, kinds):
        if self.side == "issuer" and self.owed is not None:
            allowed = _RPC_REPLIES[self.owed]
        else:
            _check(self.owed is None)
            allowed = _RPC_INBOUND[self.side]
        _check(all(kind in allowed for kind in kinds))

    def receive(self, kinds, limit):
        """One whole record of an expected kind, or the end closes for the generation."""
        self._own()
        # HELD is received only through receive_held, which keeps its right.
        _check(self.owed != "create_held")
        self._expect(kinds)
        self.closed = True
        before = self._sample(limit)
        remaining = entry._remaining_poll_ms(before, limit)
        _check(remaining is not None)
        watched = ((self._fd, select.POLLIN), *((fd, select.POLLIN) for fd in self._witnesses))
        quiet = (0,) * len(self._witnesses)
        _check(self._native.poll_once(watched, remaining) == (select.POLLIN, *quiet))
        custody = entry._ReceiveCustody()
        record = self._native.receive_record(self._fd, custody, frozenset(self._witnesses), grant=False)
        _check(record is not None and not custody.quarantined)
        decoded = self._decode(record.payload, kinds)
        # A second queued record is late or crossed data.
        _check(self._native.poll_once(watched, 0) == (0, *quiet))
        self._sample(limit)
        self._next += 1
        # A manager now owes one reply. An issuer's reply settles its one outstanding request.
        self.owed = decoded["kind"] if self.side == "manager" and decoded["kind"] in _RPC_REPLIES else None
        self.closed = False
        return decoded

    def receive_held(self, limit, verify, custody):
        """HELD with exactly one pidfd, or REFUSED with none. Every check runs before adoption.

        The caller owns the custody. Any right stays reachable through custody.record, and the
        caller's guard disposes of it on every exit. This never adopts.
        """
        _check(self.owed == "create_held")
        self._own()
        kinds = _RPC_REPLIES["create_held"]
        self._expect(kinds)
        self.closed = True
        before = self._sample(limit)
        remaining = entry._remaining_poll_ms(before, limit)
        _check(remaining is not None)
        watched = ((self._fd, select.POLLIN), *((fd, select.POLLIN) for fd in self._witnesses))
        quiet = (0,) * len(self._witnesses)
        _check(self._native.poll_once(watched, remaining) == (select.POLLIN, *quiet))
        record = self._native.receive_pidfd_record(self._fd, custody, frozenset(self._witnesses))
        _check(record is not None and not custody.quarantined)
        # Pairing: HELD has exactly one pidfd and REFUSED has none.
        held = entry._decode_wire(_RPC_LAYOUTS["held"], record.payload) is not None
        _check(held is (record.unadopted_fd() is not None))
        decoded = self._decode(record.payload, kinds)
        _check(self._native.poll_once(watched, 0) == (0, *quiet))
        if held:
            verify(decoded, record)
        self._sample(limit)
        self._next += 1
        self.owed = None
        self.closed = False
        return decoded, record

    def _decode(self, payload, kinds):
        decoded = [entry._decode_wire(_RPC_LAYOUTS[kind], payload) for kind in kinds]
        matches = [record for record in decoded if record is not None]
        _check(len(matches) == 1)
        record = matches[0]
        _check(record["phase"] == self._receive_phase and record["rpc_sequence"] == self._next)
        _check(record["service_epoch_sha256"] == self.epoch and record["generation_record_sha256"] == self._record)
        if "association_nonce" in record and record["kind"] != "start":
            _check((record["association_nonce"], record["association_ordinal"]) == self.association)
        if record["kind"] == "refused":
            # A refusal names the one outstanding request, from the current closed request table.
            _check(record["request_kind"] in _RPC_REPLIES and record["request_kind"] == self.owed)
        return record

    def _request(self, kind, values, limit):
        # The issuer is the only requester. One request is outstanding at a time.
        _check(self.side == "issuer" and self.association is not None)
        self.send(kind, values, limit)
        return self.receive(_RPC_REPLIES[kind], limit)

    def create_held_request(self, seal_sha256, cutoff, verify, custody, creation):
        """Issuer CREATE_HELD. The caller owns the custody and the creation sink."""
        _check(self.side == "issuer" and self.stage == "started")
        self.stage = "creating"
        self.send("create_held", dict(seal_sha256=seal_sha256), cutoff)
        try:
            decoded, record = self.receive_held(cutoff, verify, custody)
            _check(decoded["kind"] == "held")
            _check(record.adopt_pidfd(creation) is True)
            self.stage = "held"
        except BaseException as error:
            if not isinstance(error, Exception):
                custody.quarantine()
            _dispose_held(custody, creation)
            self.closed = True
            raise
        return decoded

    def release_exec_request(self, registration_sha256, cutoff):
        """Issuer RELEASE_EXEC, after the issuer's own single consumption."""
        _check(self.stage == "held")
        self.stage = "releasing"
        reply = self._request("release_exec", dict(registration_sha256=registration_sha256), cutoff)
        _check(reply["kind"] == "released")
        self.stage = "released"
        return reply

    def confirm_action(self, raw, connection, peer, matched, action, cutoff):
        """Issuer CONFIRM. Plain values only, bounded by the caller's D."""
        _check(self.stage == "released" and type(raw) is bytes and raw.isascii())
        self.stage = "confirming"
        reply = self._request("confirm", dict(
            bootstrap_request=raw.decode("ascii"), connection_sha256=connection, peer_sha256=peer,
            matched_boottime_ns=matched, action_sha256=action), cutoff)
        _check(reply["kind"] == "confirmed")
        self.stage = "confirmed"
        return reply["request_sha256"], reply["request_nonce"], reply["expected_action_sha256"]

    def record_spend(self, wire, limit):
        """Issuer CONSUMED. The receipt's epoch and ordinal must be this channel's own."""
        _check(self.stage == "confirmed" and type(wire) is tuple and len(wire) == 10)
        self.stage = "spending"
        epoch, ordinal, arm_id, expires, version, connection, digest, nonce, consumed, until = wire
        _check(epoch == self.epoch and ordinal == self.association[1])
        reply = self._request("consumed", dict(
            arm_id_sha256=arm_id, arm_expiry_boottime_ns=expires, policy_version=version,
            connection_sha256=connection, request_sha256=digest, request_nonce=nonce,
            spent_boottime_ns=consumed, spend_until_boottime_ns=until), limit)
        _check(reply["kind"] == "spent_ack")
        self.stage = "spent"
        return reply["received_boottime_ns"], reply["spent_receipt_sha256"]


class _IssuerCreation:
    """The issuer's observation-only record of the manager's held child. Never signals or waits."""

    __slots__ = ("handle", "pidfd", "pidfs", "arm", "placement")

    def __init__(self, handle):
        self.handle = handle
        self.pidfd = self.pidfs = self.arm = self.placement = None


# A fork copies every issuer port into the child. held() runs under the issuer fence and makes no
# syscall, so it cannot ask for the pid there. This counter marks every port that crossed a fork.
_FORK_GENERATION = [0]


def _count_fork():
    _FORK_GENERATION[0] += 1


os.register_at_fork(after_in_child=_count_fork)


class _IssuerCreationPort:
    """The issuer's supervisor for one association: creation and release over manager_rpc.

    It owns the received pidfd's custody from before CREATE_HELD is sent. The manager stays
    the sole creator, releaser and consuming waiter. B3c and B4 operations refuse here.
    """

    def __init__(self, end, snapshot, epoch, ordinal, owner):
        _check(owner is current_thread() and type(end) is _RpcEnd and end.side == "issuer")
        entry._record(snapshot, entry._InvocationSnapshot)
        _check(end.association is not None and epoch == end.epoch)
        _check(ordinal == end.association[1] == snapshot.event_ordinal)
        self.end, self.snapshot, self.epoch, self.ordinal = end, snapshot, epoch, ordinal
        self.owner, self.creator, self.forks = owner, os.getpid(), _FORK_GENERATION[0]
        self._ledger = self._custody = self._seal = self._seal_sha256 = self._observed = None
        self.child = self.registration = self.creation = self.ack = None
        self.phase = "empty"
        self.last = snapshot.submitted_ns
        self.bootstrap = min(self.last + entry._ACQUISITION_NS, snapshot.authority_expiry_ns)
        self.cutoff = self.bootstrap
        # The local pin is the port's own fstat and poll. There is no kernel port here.
        self.kernel = self

    @property
    def creation_pidfs(self):
        return self.creation.pidfs

    def bind_ledger(self, ledger):
        _check(self.owner is current_thread() and self.creator == os.getpid())
        _check(type(ledger) is _RegistrationLedger and ledger._supervisor is self and self._ledger is None)
        self._ledger = ledger

    def _own(self, phase):
        _check(self.owner is current_thread() and self.creator == os.getpid() and self.phase == phase)

    def _now(self):
        now = entry._positive_ns(entry._boottime())
        _check(self.last <= now < self.cutoff)
        self.last = now
        return now

    def create_held(self, cell, seal, argv, cutoff):
        """H1 and H3. The received right is disposed of on every exit before phase held."""
        self._own("empty")
        _check(self._ledger is not None and cell is self.snapshot.cell and seal.snapshot is self.snapshot)
        _check(type(argv) is tuple and not argv and type(cutoff) is int and cutoff == self.bootstrap == self.cutoff)
        self.phase = "creating"
        self._seal, self._seal_sha256 = seal, _seal_commitment(seal)
        custody = self._custody = entry._ReceiveCustody()
        creation = self.creation = _IssuerCreation(entry._CreationHandle())
        try:
            decoded = self.end.create_held_request(
                self._seal_sha256, self.cutoff, self._verify_held, custody, creation)
            arm = _Arm(self.epoch, self.ordinal, self._observed, decoded["arm_id_sha256"],
                       decoded["arm_expiry_boottime_ns"])
            creation.pidfs, creation.arm, creation.placement = self._observed, arm, decoded["placement_sha256"]
            self.child = entry._HeldChild(seal, creation.handle)
            self.registration = arm
            self.cutoff = min(self.bootstrap, arm.expires)
            self.phase = "held"
        except BaseException as error:
            if not isinstance(error, Exception):
                custody.quarantine()
            _dispose_held(custody, creation)
            raise
        return self.child

    def _verify_held(self, decoded, record):
        """H3 on the still-unadopted fd: identity, not yet readable, and a live arm."""
        fd = record.unadopted_fd()
        _check(entry._native_fd(fd))
        info = os.fstat(fd)
        observed = (info.st_dev, info.st_ino)
        _check(observed == (decoded["child_pidfs_device"], decoded["child_pidfs_inode"]))
        _check(self.end._native.poll_once(((fd, select.POLLIN),), 0) == (0,))
        _check(self._now() < decoded["arm_expiry_boottime_ns"])
        self._observed = observed

    def pinned_creation(self, pidfd):
        """A local fstat and poll, used only outside the fence. The port's creation or a refusal."""
        creation = self.creation
        _check(type(creation) is _IssuerCreation and creation.pidfd is not None and pidfd == creation.pidfd)
        info = os.fstat(pidfd)
        _check((info.st_dev, info.st_ino) == creation.pidfs)
        _check(self.end._native.poll_once(((pidfd, select.POLLIN),), 0) == (0,))
        return creation

    def release_exec(self, child, ack, cutoff):
        """H5 and H7. One consumption, before the send and outside the fence. No retry."""
        self._own("held")
        _check(child is self.child and type(cutoff) is int and cutoff == self.bootstrap)
        entry._record(ack, entry._RegistrationAck)
        ack.verify(child)
        _check(self.pinned_creation(self.creation.pidfd) is self.creation)
        self.phase = "releasing"
        ledger = self._ledger
        enrollment = None if ledger._profile is None else ledger._enrollment.commitment()
        _check(ledger.consume_registration(child, ack, enrollment=enrollment) is ack)
        registration = _registration_commitment(
            self.registration, self.creation.placement, self._seal_sha256, enrollment)
        first = self._now()
        reply = self.end.release_exec_request(registration, self.cutoff)
        last = self._now()
        _check(reply["registration_sha256"] == registration)
        _check(first <= reply["released_boottime_ns"] <= last)
        self.ack = ack
        self.phase = "released"
        return True

    def held(self, child, handle):
        """Local attributes only. No syscall, so it is safe under the issuer fence.

        release_exec checked the process outside the fence before phase released, and a fork since
        construction refuses here.
        """
        _check(self.forks == _FORK_GENERATION[0] and self.owner is current_thread() and self.phase == "released")
        _check(child is self.child and handle is self.creation.handle and child.creation_handle is handle)
        self.ack.verify(child)
        return True

    @property
    def reap(self):
        _check(False)  # B4: reaping stays with the manager.

    def spend_held(self, wire):
        _check(False)  # B3c

    def spend_current(self, wire):
        _check(False)  # B3c

    def retire(self, *args):
        _check(False)  # B3c

    def dispose_unmatched(self, *args):
        _check(False)  # B3c


@dataclass(frozen=True, slots=True, repr=False, eq=False)
class _IssuerObservation:
    """The manager's original observation of the issuer it created, retained across handoff."""

    pidfd: object
    pidfs: tuple
    proc: entry._FilesystemPin
    executable: entry._FilesystemPin
    pid_namespace: tuple
    user_namespace: tuple
    peer_label: bytes
    exec_verified: bool
    aliases: int


class _IssuerInheritance:
    """The designated issuer ends, bound non-listening server and manager lifetime witness."""

    def __init__(self, installation, generation, rpc, revoke, server, manager_lifetime, bound_ns):
        self.installation, self.generation = installation, generation
        self.rpc, self.revoke, self.server = rpc, revoke, server
        self.manager_lifetime, self.bound_ns = manager_lifetime, bound_ns
        self.adopted = False


class _IssuerGeneration:
    """The issuer's own startup record. Adopts one inherited bundle and never listens."""

    def __init__(self):
        self.owner, self.creator = current_thread(), os.getpid()
        self.phase = "fresh"
        self.clock = self.generation = self.budget = None
        self.rpc = self.revoke = self.server = self.manager_lifetime = None
        self.rpc_end = self.adopted_ns = None
        self.ordinal = 0
        self.nonces = set()

    def adopt(self, installation, inherited, cutoff_ns):
        _check(self.owner is current_thread() and self.creator == os.getpid() and self.phase == "fresh")
        self.phase = "adopting"
        _check(type(inherited) is _IssuerInheritance and inherited.adopted is False)
        # Burn the bundle first. A failed adoption is never repeated with it.
        inherited.adopted = True
        self.clock = _StartupClock(cutoff_ns, inherited.bound_ns)
        _check(type(installation) is _Installation and installation == inherited.installation)
        generation = inherited.generation
        _check(type(generation) is _Generation and generation.installation == installation)
        generation.records()
        # Checked by class, never through a method the bundle object supplies.
        ends = (_StartupEnd.check(inherited.rpc, "manager_rpc", "issuer"),
                _StartupEnd.check(inherited.revoke, "manager_revoke", "issuer"))
        handles = (*(end.handle for end in ends), _startup_handle(inherited.server),
                   _startup_handle(inherited.manager_lifetime))
        _check(len({id(handle) for handle in handles}) == len(handles))
        self.clock.sample()
        self.generation = generation
        self.rpc, self.revoke = ends
        self.server, self.manager_lifetime = inherited.server, inherited.manager_lifetime
        # One host budget for every later invocation. Never replaced to forget a hold.
        self.budget = _AdmissionBudget()
        self.adopted_ns = self.clock.sample()
        self.phase = "disabled"
        return self

    def _owner(self, phase):
        _check(self.owner is current_thread() and self.creator == os.getpid() and self.phase == phase)

    def _check_server(self, record):
        server = self.server
        _check(type(server) is socket.socket)
        info = os.fstat(server.fileno())
        _check((info.st_dev, info.st_ino) == (record["server_socket_device"], record["server_socket_inode"]))
        _check(server.getsockopt(socket.SOL_SOCKET, socket.SO_DOMAIN) == socket.AF_UNIX)
        _check(server.getsockopt(socket.SOL_SOCKET, socket.SO_TYPE) == socket.SOCK_SEQPACKET)
        _check(server.getsockopt(socket.SOL_SOCKET, socket.SO_ACCEPTCONN) == 0)
        _check(server.getsockname() == _PATHS["issuer_path"])
        return server

    def listen(self):
        """Listen only after the manager's RELINQUISHED names this exact server."""
        self._owner("disabled")
        self.phase = "relinquishing"
        try:
            witnesses = (self.revoke.handle, self.manager_lifetime)
            end = self.rpc_end = _RpcEnd(self.rpc, "issuer", self.generation, witnesses)
            self.clock.sample()
            server = self._check_server(end.receive(("relinquished",), self.clock.limit))
            self.clock.sample()
        except BaseException:
            # Never listen without a decoded, matching relinquishment.
            self.phase = "closed"
            raise
        self.phase = "listening"
        try:
            # Backlog 1 is a routine choice. Exclusive control is never derived from it (B4).
            server.listen(1)
            self.clock.sample()
            end.send("listening", {}, self.clock.limit)
        except BaseException:
            self.phase = "uncertain"
            raise
        return self

    def await_start(self, resolver):
        """One ordered START. The issuer resolves its own snapshot. B3 constructs the rest."""
        self._owner("listening")
        self.phase = "awaiting"
        end = self.rpc_end
        try:
            # The injected startup clock bounds this idle wait. It is not a production timer.
            record = end.receive(("start",), self.clock.limit)
            start = self._start(record, resolver)
        except BaseException:
            # A refusal after codec success also closes this end. A fresh incarnation is needed.
            end.closed = True
            self.phase = "closed"
            raise
        self.phase = "started"
        return start

    def _start(self, record, resolver):
        nonce, ordinal = record["association_nonce"], record["association_ordinal"]
        # Digest syntax alone admits zero. Each nonce and ordinal is spent once, refused or not.
        _check(int(nonce, 16) != 0 and nonce not in self.nonces and ordinal > self.ordinal)
        self.nonces.add(nonce)
        self.ordinal = ordinal
        _check(record["desktop_start_sha256"] == sha256(_DESKTOP_START).hexdigest())
        submitted, expiry = record["submitted_boottime_ns"], record["authority_expiry_boottime_ns"]
        cutoff = min(submitted + entry._ACQUISITION_NS, expiry)
        now = self.clock.sample()
        _check(self.adopted_ns <= submitted <= now < cutoff)
        _check(resolver is not None)
        cell = entry._InvocationCell()
        snapshot = resolver(self.generation, cell, ordinal)
        entry._record(snapshot, entry._InvocationSnapshot)
        snapshot.validate(cell, submitted)
        _check(snapshot.authority_expiry_ns == expiry and snapshot.event_ordinal == ordinal)
        _check(snapshot.boot_id == self.generation.boot)
        _check(snapshot.issuer_identity_sha256 == self.generation.installation.policy.issuer_identity_sha256)
        _check(_snapshot_commitment(snapshot) == record["snapshot_sha256"])
        # The resolver is independent, so the earlier cutoff is enforced again after it returns.
        _check(self.clock.sample() < cutoff)
        self.rpc_end.association = (nonce, ordinal)
        self.rpc_end.stage = "started"
        return _IssuerStart(cell, snapshot, nonce, ordinal)


@dataclass(frozen=True, slots=True, repr=False, eq=False)
class _IssuerStart:
    """The issuer's own validated START. No ledger, slot or authority exists until B3."""

    cell: object
    snapshot: object
    nonce: str
    ordinal: int


_ISSUER_STARTUP = None


def _receive_issuer_generation(installation, inherited, cutoff_ns):
    """Sole supervised issuer entry. One attempt per process, retained even if it fails."""
    global _ISSUER_STARTUP
    _check(_ISSUER_STARTUP is None)
    record = _ISSUER_STARTUP = _IssuerGeneration()
    return record.adopt(installation, inherited, cutoff_ns)


class _IssuerSlot:
    """Issuer-local one-shot reservation, retained through uncertain exits."""

    def __init__(self, snapshot, *, budget=None):
        self.budget = budget
        entry._record(snapshot, entry._InvocationSnapshot)
        snapshot.validate(snapshot.cell, snapshot.submitted_ns)
        self.snapshot = snapshot
        self.fence = Lock()
        self.winner = self.registration = self.withdrawal = None
        self.released = None

    def reserve(self, ledger):
        _check(self.winner is None and ledger._snapshot is self.snapshot)
        self.winner = ledger


class _RegistrationIngress:
    """Retain candidate custody and the actual outcome of the one reconciliation."""

    def __init__(self, cell, ingress):
        for method in ("take_registered", "read_once", "reconcile"):
            _check(callable(getattr(ingress, method, None)))
        self.cell = cell
        self.ingress = ingress
        self.attempted = self.reconciling = self.reconciled = False
        self.candidate = self._taken = self.reconciled_match = None
        self.empty_return = self.unmatched = False

    def take_registered(self, cell, child, cutoff):
        _check(cell is self.cell and not self.attempted and not self.reconciling)
        self.attempted = True
        candidate = self.ingress.take_registered(cell, child, cutoff)
        self.candidate = candidate
        _check(candidate is self.ingress.candidate)
        self._taken = candidate
        self.empty_return = candidate is None
        return candidate

    def registered(self, cell, match):
        """Check the original take locally. A started reconciliation needs its own receipt."""
        _check(match is not None and match is self._taken and match is self.candidate)
        _check(cell is self.cell and match.cell is cell)
        if self.reconciling:
            _check(self.reconciled and self.reconciled_match is match)
        return True

    def read_once(self, candidate, cutoff):
        _check(candidate is self.candidate and candidate is not None and not self.reconciling)
        return self.ingress.read_once(candidate, cutoff)

    def reconcile(self, cell):
        _check(cell is self.cell and not self.reconciling)
        self.reconciling = True
        # A lost take return may leave a candidate in the protected ingress.
        # Collect both observations outside the fence. Never skip cleanup.
        cleanup = entry._IssuerCleanup()
        with cleanup:
            before = self.ingress.candidate
        with cleanup:
            _check(self.ingress.reconcile(cell) is True)
        with cleanup:
            after = self.ingress.candidate
        if cleanup.interrupted is not None:
            raise cleanup.interrupted from None
        if cleanup.failed:
            return False
        self.unmatched = before is None and after is None and self.candidate is None
        if before is after and before is self.candidate:
            self.reconciled_match = before
        self.reconciled = True
        return True


@dataclass(frozen=True, slots=True, repr=False, eq=False)
class _UnsentStop:
    """Local ledger observation only. No approval, admission or terminal credit."""

    holder: entry._IssuerExchange
    transfer: entry._StagedTransfer
    loan: entry._DataDisposition
    custody: entry._ReceiveCustody


@dataclass(frozen=True, slots=True, repr=False, eq=False)
class _TransferHold:
    """Owner's STOP observation. Nothing here settles a loan or releases a registration."""

    holder: entry._IssuerExchange
    transfer: entry._StagedTransfer
    loan: entry._DataDisposition
    custody: entry._ReceiveCustody
    uncertain_write: bool


def _decode_report(raw, enrollment, lineage):
    _check(type(raw) is bytes and 0 < len(raw) <= 1024 and raw.isascii())
    try:
        row = json.loads(raw, parse_constant=entry._reject_number, parse_float=entry._reject_number)
    except (ValueError, RecursionError, entry.OrdinaryEntryRefused):
        raise entry.OrdinaryInstalledClientRefused() from None
    _check(type(row) is list and len(row) == 10)
    report = _ReportedRetirement(_digest(row[4]), _digest(row[5]), *map(_number, row[6:]))
    _check(report.wire(enrollment, lineage) == raw)
    return report


def _issuer_observation(holder, pending):
    """Reconstruct the observation using only the issuer's original objects and sent bytes."""
    transfer = pending.transfer
    grant = entry._decode_wire(entry._BOOTSTRAP_GRANT, transfer.wire)
    _check(grant is not None and grant == holder._grant)
    record = entry._decode_wire(entry._CONSUMED, pending.wire)
    _check(record is not None and sha256(pending.wire).hexdigest() == pending.raw_sha256)
    _check(record["confirmation_sha256"] == pending.confirmation_sha256)
    _check(record["state_sequence"] == pending.sequence)
    _check(record["consumed_send_fence_sha256"] == pending.fence == holder._current["send_fence_sha256"])
    _check(all(record[key] == grant[key] for key in entry._LINEAGE))
    client = transfer.client_pin.device, transfer.client_pin.inode
    issuer = transfer.retained_pin.device, transfer.retained_pin.inode
    _check(client == (record["client_endpoint_device"], record["client_endpoint_inode"]))
    _check(issuer == (record["issuer_data_peer_device"], record["issuer_data_peer_inode"]))
    evidence = _Evidence(client, issuer, record["transfer_receipt_sha256"], pending.fence, pending.sequence,
                         pending.confirmation_sha256, pending.raw_sha256)
    return grant, evidence, _number(record["evaluated_boottime_ns"])


@dataclass(frozen=True, slots=True, eq=False, repr=False)
class _IssuerReport:
    pending: entry._PendingForeground
    observed: int
    report: _ReportedRetirement

    def inputs(self, holder, registration, arm, version, lineage, enrollment, now):
        report, pending = self.report, self.pending
        grant, evidence, evaluated = _issuer_observation(holder, pending)
        _check(evaluated <= _number(pending.presend_ns) <= _number(pending.sent_ns) <= self.observed)
        _check(pending.presend_ns <= report.received <= self.observed <= now)
        _check(report.received <= report.observed <= self.observed)
        _check(report.observed <= report.sent <= now < report.until)
        _check(report.observed <= _MAX - _FRESH)
        _check(report.until <= min(arm.expires, pending.short_end_ns, report.observed + _FRESH))
        _check(pending.short_end_ns < enrollment.limits.active_end_ns)
        digest = evidence.retirement(registration, arm, version, lineage, grant)
        _check(digest == report.digest)
        scope = evidence.scope(registration, grant, lineage, enrollment, digest)
        return entry._ReadyInputs(pending, scope, digest)


class _RegistrationLedger:
    """The issuer's pre-grant cell. Never copied into the manager or the child."""

    def __init__(self, generation, slot, association, supervisor, ingress, barrier):
        _check(type(slot) is _IssuerSlot)
        self._slot = slot
        self._budget = slot.budget
        self._attempt = self._pair = self._uncertain = None
        self._spent_receipt = self._spend_ack = None
        self._controller = self._exchange = self._transfer = self._custody = self._stop_receipt = None
        self._binding = None
        self._exchange_started = False
        self._published = self._handback = self._hold = None
        self._finishing = self._serving = False
        self._reserved_fence = self._issued_fence = None
        self._allocating = self._aborted = self._closed = False
        snapshot = slot.snapshot
        entry._record(snapshot, entry._InvocationSnapshot)
        snapshot.validate(snapshot.cell, snapshot.submitted_ns)
        _check(type(snapshot.cell) is entry._InvocationCell and snapshot.boot_id == generation.boot)
        _check(snapshot.issuer_identity_sha256 == generation.installation.policy.issuer_identity_sha256)
        # The resolved launch policy includes scope and revision. It is
        # pinned independently of the static installation file's digest.
        self._profile = getattr(barrier, "foreground_policy", None)
        self._enrollment = None
        self._manager_rpc = getattr(barrier, "manager_rpc", None)
        self._original_rpc = getattr(association, "manager_rpc", None)
        self._fetch_started = self._compared = False
        self._issuer_report = None
        self._release_attempted = False
        self._effective = _digest(barrier.effective_policy_sha256)
        _check(snapshot.effective_policy_sha256 == self._effective)
        generation.records()
        self._generation, self._snapshot = generation, snapshot
        self._association, self._supervisor = association, supervisor
        self._ingress = _RegistrationIngress(snapshot.cell, ingress)
        self._barrier = barrier
        self._version = _number(barrier.version)
        self._fence = slot.fence
        self._claimed = self._denied = self._finished = self._confirming = False
        self._cursor = self._seal = self._child = self._ack = self._arm = None
        self._match = self._command = self._raw = self._confirmation = None
        self._phase = "FRESH"
        self._lineage = _ARMED
        self._bound_once = Lock()
        self._retired = False
        self._closed_control = None
        self._unsent = False

    def controller(self):
        controller = entry._EnrolledController(
            self._association, self._supervisor, self._ingress, self, self._fence,
            self._snapshot.cell, self._snapshot.submitted_ns,
        )
        self._controller = controller
        return controller

    def bound(self, cell, association, supervisor, ingress, fence, submitted):
        if self._claimed or self._denied:
            return False
        _check(cell is self._snapshot.cell and submitted == self._snapshot.submitted_ns)
        _check(association is self._association and supervisor is self._supervisor)
        _check(ingress is self._ingress and fence is self._fence)
        _check(self._bound_once.acquire(blocking=False))
        self._bound_supervisor, self._bound_ingress = supervisor, ingress
        self._claimed = True
        return True

    def origin_policy(self):
        return self._snapshot.origin, self._effective

    def _current_generation(self):
        return (self._barrier.live(self._generation, self._snapshot) is True
                and getattr(self._barrier, "foreground_policy", None) is self._profile
                and _number(self._barrier.version) == self._version
                and _digest(self._barrier.effective_policy_sha256) == self._effective)

    def check_unmatched_end(self, receipt):
        """Under the original fence. Never revive the denied ingress clock."""
        slot = self._slot
        _check(slot.winner is self and slot.registration is None and slot.withdrawal is receipt)
        _check(slot.released is self._ack and receipt.registration is self._ack)
        _check(receipt.cell is self._snapshot.cell and receipt.arm is self._arm)
        _check(self._retired and self._finished and self._denied and not self._confirming)
        _check(self._ingress.empty_return and self._ingress.unmatched and self._ingress.reconciled)
        _check(self._ingress.candidate is None and self._phase == "ARMED" and self._lineage is _ARMED)
        _check(self._match is None and self._command is None and self._raw is None)
        _check(self._current_generation())

    def cell_current(self, cell):
        if cell is not self._snapshot.cell or not self._claimed or self._finished or self._denied:
            return False
        # This is a local nonblocking, nonrenewable loss sample, never an RPC.
        if not self._current_generation():
            self.deny(cell)
        return not self._denied

    def deny(self, cell):
        _check(cell is self._snapshot.cell)
        self._denied = True
        return True

    def _sample(self, cell, limit):
        _check(self.cell_current(cell))
        now = self._cursor.sample(limit=min(limit, self._snapshot.authority_expiry_ns))
        _check(self.cell_current(cell))
        return now

    def _advance(self, cell, prior, successor, limit=_MAX):
        try:
            _check(self._phase == prior)
            self._sample(cell, limit)
            self._phase = successor
            self._sample(cell, limit)
        except BaseException:
            self._denied = True
            raise

    def begin(self, cell, submitted, cursor):
        _check(type(cursor) is entry._IngressClock and self._cursor is None)
        _check(self._snapshot.submitted_ns == submitted and submitted <= cursor.last)
        self._cursor = cursor
        _check(cell is self._snapshot.cell and self.cell_current(cell))
        self._slot.reserve(self)
        self._advance(cell, "FRESH", "BEGUN")
        return self._snapshot

    def seal(self, cell, snapshot, display, intent):
        _check(snapshot is self._snapshot and display.snapshot is snapshot)
        _check(display.intent_record == intent and self._association.display is display)
        self._seal = entry._InvocationSeal(snapshot, display)
        self._advance(cell, "BEGUN", "SEALED")
        return self._seal

    def arm(self, cell, child):
        _check(child.seal is self._seal and self._supervisor.child is child)
        arm = self._supervisor.registration
        _check(type(arm) is _Arm and arm.epoch == self._generation.epoch)
        arm.fields()
        _check(arm.ordinal == self._snapshot.event_ordinal)
        _check(arm.child_pidfs == _pair(self._supervisor.creation_pidfs))
        if self._profile is not None:
            self._enrollment = _Enrollment.resolve(self._barrier, self._generation, self._snapshot, arm)
        self._arm, self._child = arm, child
        self._ack = entry._RegistrationAck(cell, self._snapshot.issuer_generation, arm.ordinal,
                                          self._seal, child, child.creation_handle)
        self._advance(cell, "SEALED", "ARMED", arm.expires)
        self._slot.registration = self._ack
        return self._ack

    def consume_registration(self, child, ack, *, enrollment=None):
        """Single issuer-side consumption of the original ACK before exec."""
        with self._fence:
            slot = self._slot
            _check(not self._release_attempted)
            self._release_attempted = True
            _check(slot.winner is self and slot.registration is self._ack and self._phase == "ARMED")
            _check(ack is self._ack and child is self._child and slot.released is None)
            ack.verify(child)
            # No terms is the original grant-free v1 path only.
            if self._profile is None:
                _check(enrollment is None)
            else:
                _check(type(enrollment) is bytes)
                current = _Enrollment.resolve(self._barrier, self._generation, self._snapshot, self._arm)
                _check(enrollment == self._enrollment.commitment() == current.commitment())
            self._sample(self._snapshot.cell, self._arm.expires)
            slot.released = ack
            self._sample(self._snapshot.cell, self._arm.expires)
            return ack

    def _check_no_send(self):
        # Construction can fail after attach and before a continuation can abort.
        _check(self._uncertain is None)
        if self._aborted:
            _check(self._unsent)
        else:
            _check(self._phase == "MATCHING" and self._attempt is None and self._pair is None)

    def _check_unsent_end(self):
        """Retire only the registration. No budget or foreground release."""
        self._check_owner()
        self._registration_current()
        _check(self._current_generation() and self._slot.fence is self._fence)
        _check(self._closed_control is self._match and self._match is self._ingress.reconciled_match)
        _check(self._ingress.candidate is self._match)
        _check(self._phase in ("MATCHING", "CONSUMED", "ALLOCATED"))
        _check(self._lineage.connection == self._match.connection_sha256)
        if self._phase == "MATCHING":
            _check(self._lineage.state == "MATCHING" and self._confirmation is None)
        else:
            proof = self._confirmation
            _check(proof.match is self._match and proof.raw is self._raw)
            _check(self._lineage == _Lineage("SPENT_LINEAGE", self._match.connection_sha256,
                                             proof.request_sha256, proof.request_nonce))
        self._check_no_send()
        _check(self._pair is None or self._closed)
        if self._exchange_started:
            self._check_unsent_stop()
            _check(not self._controller._active)

    def _withdraw_entry(self, cell, registration, reap):
        """Consume this slot's live registration once under the original issuer fence."""
        slot = self._slot
        _check(slot.winner is self and self._retired and self._finished and self._denied)
        _check(self._supervisor.reap is reap and reap.child is self._child and reap.arm is self._arm)
        _check(slot.released is registration and self._supervisor.ack is registration)
        _check(self._ingress.reconciled)
        if self._match is None:
            _check(self._ingress.unmatched and self._phase == "ARMED" and self._command is None)
        else:
            self._check_unsent_end()
        _check(cell is self._snapshot.cell and registration is self._ack)
        _check(slot.registration is registration and slot.withdrawal is None)
        registration.verify(self._child)
        now = entry._positive_ns(entry._boottime())
        _check(self._cursor.last <= entry._positive_ns(reap.reaped_ns) <= now)
        _check(now < min(self._cursor.limit, self._arm.expires))
        receipt = _WithdrawnRegistration(cell, registration, self._arm, now)
        slot.registration = None
        slot.withdrawal = receipt
        return receipt

    def _registration_current(self):
        _check(self._slot.winner is self and self._slot.registration is self._ack)
        _check(self._slot.released is self._ack and self._slot.withdrawal is None)
        _check(self._slot.snapshot is self._snapshot and self._snapshot.cell is self._child.seal.snapshot.cell)
        _check(self._supervisor.child is self._child and self._supervisor.registration is self._arm)
        _check(self._seal.display is self._association.display and self._seal.snapshot is self._snapshot)
        self._ack.verify(self._child)

    def match(self, cell, child, match, deadline):
        self._registration_current()
        _check(child is self._child and match is self._ingress.candidate and match.child is child)
        _check(match.cell is cell and deadline == self._cursor.limit)
        _check(self._match is None and self._phase == "ARMED")
        lineage = _Lineage("MATCHING", _digest(match.connection_sha256))
        self._match = match
        self._lineage = lineage
        self._advance(cell, "ARMED", "MATCHING", min(deadline, self._arm.expires))
        return True

    def attach(self, cell, match, command, raw):
        _check(type(raw) is bytes and type(command) is entry._MatchedCommand)
        _check(match is self._match and match.command(self._seal) == command)
        match.quiet(self._child)
        with self._fence:
            _check(self._phase == "MATCHING" and self._command is None)
            self._sample(cell, self._arm.expires)
            self._command, self._raw = command, raw
        return True

    def current(self, command):
        return command is self._command and command is not None and self.cell_current(self._snapshot.cell)

    def consume(self, command, raw, action, cutoff):
        if self._confirming:
            self.deny(self._snapshot.cell)
            raise entry.OrdinaryInstalledClientRefused()
        self._confirming = True
        try:
            self._confirm_spend(command, raw, action, cutoff)
        except BaseException:
            # Any refusal or interruption from here on denies. An ambiguous CONSUMED is never reused.
            self._denied = True
            raise
        self._hand_spend()
        return True

    def _confirm_spend(self, command, raw, action, cutoff):
        _check(self.current(command) and raw is self._raw and self._phase == "MATCHING")
        _check(type(cutoff) is int and cutoff == command.deadline(entry._ACQUISITION_NS))
        # Never spend when the CONSUMED handoff has no original channel.
        self._spend_channel()
        proof = entry._ActionConfirmation.read(
            self._association, self._seal, self._child, self._match, raw, action, self._cursor,
        )
        with self._fence:
            self._registration_current()
            _check(self._match is self._ingress.candidate and self._lineage.connection == self._match.connection_sha256)
            _check(self._confirmation is None and self._command is command and self._raw is raw)
            proof.verify(self._seal, self._child, self._match, raw, action)
            receipt = _Lineage("SPENT_LINEAGE", self._match.connection_sha256,
                               proof.request_sha256, proof.request_nonce)
            receipt.follows(self._lineage)
            self._registration_current()
            # Again under the fence: CONFIRM ran on the channel, and it must still be the original.
            self._spend_channel()
            until = min(cutoff, self._arm.expires)
            self._advance(self._snapshot.cell, "MATCHING", "CONSUMED", until)
            # The trailing successful sample, never a value returned by _advance.
            consumed = self._cursor.last
            self._lineage = receipt
            self._confirmation = self._original_confirmation = proof
            self._spent_receipt = _SpentReceipt(self._arm, self._version, receipt, consumed, until)

    def _spend_channel(self):
        rpc = self._manager_rpc
        _check(rpc is not None and rpc is self._original_rpc and rpc is not self._supervisor)
        _check(self._association.manager_rpc is rpc and self._barrier.manager_rpc is rpc)
        return rpc

    def _hand_spend(self):
        """CONSUMED once on the original channel, after the fence and still under D."""
        try:
            self._check_owner()
            rpc = self._spend_channel()
            receipt = self._spent_receipt
            _check(type(receipt) is _SpentReceipt and receipt.lineage is self._lineage)
            _check(self._spend_ack is None and not self._fence.locked() and not self._cursor._consumed)
            wire = receipt.wire()
            limit = min(self._cursor.limit, receipt.until)
            self._sample(self._snapshot.cell, limit)
            reply = rpc.record_spend(wire, limit)
            after = self._sample(self._snapshot.cell, limit)
            _check(type(reply) is tuple and len(reply) == 2)
            received, digest = reply
            _check(receipt.consumed <= _number(received) <= after < limit)
            _check(digest == _spent_digest(wire))
            self._spend_ack = _SpendAck(receipt, received)
            self._sample(self._snapshot.cell, limit)
        except BaseException:
            # The spend stays. An uncertain ACK is history only and never retried.
            self._denied = True
            raise

    def finish_invocation(self, cell):
        _check(cell is self._snapshot.cell and self._claimed and not self._finished)
        live = self._exchange is not None and self._exchange._native is not None
        possible_send = self._uncertain is not None and self._uncertain[0] is not entry._IssuerDisposition.PAIR_UNCERTAIN
        if live or self._published is not None or possible_send:
            # Never run the unsent close/reap path after a possible transfer.
            return self._finish_transfer()
        self._finished = True
        self.deny(cell)
        if self._slot.winner is not self:
            return True
        cleanup = entry._IssuerCleanup()
        if self._match is not None:
            with cleanup:
                self._close_matched_control()
        # Send time bounds only. The manager never receives the issuer socket.
        with cleanup:
            self._retired = self._supervisor.retire(
                cell, self._child, self._cursor.last, self._cursor.limit) is True
        if self._exchange_started:
            with cleanup:
                self._check_unsent_stop()
        if cleanup.interrupted is not None:
            raise cleanup.interrupted from None
        return self._retired and not cleanup.failed

    def _close_matched_control(self):
        self._check_owner()
        match = self._match
        _check(self._ingress.reconciled and self._ingress.reconciled_match is match)
        _check(self._ingress.candidate is match and self._closed_control is None)
        self._check_no_send()
        _check(match.cell is self._snapshot.cell and match.child is self._child)
        match.verify(self._child)
        self._check_owner()
        _check(match.control.close() is None)
        self._check_owner()
        _check(match.control.fileno() == -1)
        self._closed_control = match

    def _check_owner(self):
        link = self._association
        _check(link.creator == os.getpid() and link.owner is current_thread())
        # Separate clocks: the issuer cursor is the controller's, never the manager's.
        controller = self._controller
        _check(controller is not None and controller._clock is self._cursor and link.clock is not self._cursor)
        _check(link.snapshot is self._snapshot)

    def _check_confirmation_owner(self):
        # Issuer-local only: the one retained ACK for the one receipt.
        ack, receipt = self._spend_ack, self._spent_receipt
        _check(type(ack) is _SpendAck and type(receipt) is _SpentReceipt and ack.receipt is receipt)
        _check(receipt.lineage is self._lineage and receipt.arm is self._arm and receipt.version == self._version)
        self._spend_channel()
        _check(self._confirmation is self._original_confirmation)
        supervisor = self._supervisor
        _check(supervisor.phase == "released" and supervisor.ack is self._ack)
        _check(self._current_generation())

    def _spent_action(self, command, cutoff):
        self._check_owner()
        _check(type(self._budget) is _AdmissionBudget and self._slot.budget is self._budget)
        _check(self.current(command) and self._cursor._consumed)
        _check(type(cutoff) is int and cutoff == self._cursor.limit == command.deadline(entry._ACQUISITION_NS))
        self._registration_current()
        _check(self._match is self._ingress.candidate)
        self._check_confirmation_owner()
        proof = self._confirmation
        _check(self._association.phase == "confirmed" and self._association.confirmation == proof.action)
        _check(self._lineage == _Lineage("SPENT_LINEAGE", self._match.connection_sha256,
                                         proof.request_sha256, proof.request_nonce))
        request = entry._decode_wire(entry._BOOTSTRAP_REQUEST, self._raw)
        action = command.bind(self._raw, request, self.origin_policy())
        _check(proof is self._original_confirmation and proof.action == action)
        _check(proof.seal is self._seal and proof.child is self._child and proof.match is self._match)
        _check(proof.raw == self._raw)
        return action

    def _check_spent(self, command, cutoff):
        action = self._spent_action(command, cutoff)
        self._confirmation.verify(self._seal, self._child, self._match, self._raw, action)
        self._sample(self._snapshot.cell, min(self._arm.expires, cutoff))

    def _check_custody(self):
        self._check_owner()
        _check(self._supervisor is self._bound_supervisor and self._ingress is self._bound_ingress)
        _check(not self._ingress.reconciling)
        _check(self._ingress.registered(self._snapshot.cell, self._match) is True)
        _check(self._supervisor.held(self._child, self._child.creation_handle) is True)
        self._registration_current()
        self._check_confirmation_owner()
        # In-process stand-in for reading manager_revoke_fd (B1, B4). Manager-local
        # attributes only, never a kernel port, so it is safe under the issuer fence.
        _check(self._supervisor.spend_held(self._spend_ack.receipt.wire()) is True)

    def _check_frontend(self):
        # The live peer checks stay outside both the admission and issuer locks.
        self._check_owner()
        self._association.quiet()
        self._check_custody()
        supervisor = self._supervisor
        creation = supervisor.creation
        self._cursor.sample(floor=supervisor.last, limit=supervisor.cutoff)
        _check(supervisor.kernel.pinned_creation(creation.pidfd) is creation)
        self._cursor.sample(limit=supervisor.cutoff)
        self._check_custody()
        # In-process B3 call into the manager's own synchronous loss observation.
        # The issuer never reads the status server. Cross-process this is B4.
        _check(supervisor.spend_current(self._spend_ack.receipt.wire()) is True)
        self._cursor.sample(limit=supervisor.cutoff)
        self._check_custody()
        _check(self._ingress.ingress.candidate is self._match)
        self._cursor.sample(limit=supervisor.cutoff)
        self._check_custody()

    def allocate(self, command, cutoff):
        try:
            _check(type(self._budget) is _AdmissionBudget and not self._allocating)
            self._check_owner()
            self._allocating = True
            _check(self._phase == "CONSUMED" and self._cursor._consumed)
            # Do not call the entropy source under either lock.
            self._check_frontend()
            attempt = _digest(secrets.token_hex(32))
            self._check_frontend()
            with self._fence:
                self._check_spent(command, cutoff)
                self._check_custody()
                self._budget.reserve(self, attempt)
                self._advance(self._snapshot.cell, "CONSUMED", "ALLOCATED", min(cutoff, self._arm.expires))
            return attempt
        except BaseException:
            self._denied = True
            raise

    def _check_adoption(self, expected):
        _check(self._slot.fence is self._fence and self._fence.locked())
        _check(self._phase == "ALLOCATED" and self._pair is expected and not self._denied)
        _check(self._budget is self._slot.budget)
        self._budget.retained(self)
        self._check_custody()

    def adopt(self, pair):
        """Called under the original fence by the sole allocating continuation."""
        if self._attempt is None:
            return False
        try:
            _check(self._phase == "ALLOCATED" and self._pair is None)
            self._check_spent(self._command, self._cursor.limit)
            entry._record(pair, entry._IssuerPair)
            _check(_digest(pair.attempt_id) == self._attempt)
            pair.verify(self._match.pin)
            self._check_adoption(None)
            self._pair = pair
            self._sample(self._snapshot.cell, self._arm.expires)
            # The continuation retains both endpoints until this return.
            self._check_adoption(pair)
            return True
        except BaseException:
            self._denied = True
            raise

    def abort(self, state, pending):
        self.deny(self._snapshot.cell)
        _check(not self._aborted)
        self._aborted = True
        self._unsent = state is entry._IssuerDisposition.UNSENT and pending is None
        if not self._unsent:
            self._uncertain = (state, pending)
            return
        if self._pair is None:
            return
        self._check_owner()
        cleanup = entry._IssuerCleanup()
        pair = self._pair
        for endpoint, pin in ((pair.client, pair.client_pin), (pair.retained, pair.retained_pin)):
            with cleanup:
                _check(entry._pinned_socket(endpoint, pin))
                endpoint.close()
                _check(endpoint.fileno() == -1)
        if cleanup.interrupted is not None:
            raise cleanup.interrupted from None
        _check(not cleanup.failed)
        self._closed = True

    def _original_transfer(self, holder, transfer):
        self._same_transfer(holder, transfer)
        _check(holder._native is None and not self._controller._accepted)
        _check(holder._pending_foreground is None and not holder._ready_started)

    def _same_transfer(self, holder, transfer):
        controller = self._controller
        self._check_owner()
        _check(type(holder) is entry._IssuerExchange and holder is self._exchange)
        _check(controller._association is self._association and controller._supervisor is self._supervisor)
        _check(controller._ingress is self._ingress and holder._policy is controller._policy)
        _check(holder._child is self._child and holder._creation is self._child.creation_handle)
        _check(holder._control is self._match.control and holder._pin is self._match.pin)
        _check(holder._controller is controller and controller._transfer is holder)
        _check(holder._ledger is self and controller._ledger is self)
        _check(holder._clock is controller._clock is self._cursor)
        _check(holder._fence is controller._fence is self._fence)
        _check(holder._cell is controller._cell is self._snapshot.cell)
        _check(holder._match is controller._registration is self._match)
        _check(holder._command is self._command and holder._raw is self._raw)
        entry._record(transfer, entry._StagedTransfer)
        _check(holder._lease == self._binding.lease_deadline_boottime_ns)
        _check(holder._transfer is transfer is self._transfer)
        _check(transfer.binding is self._binding and transfer.pair is self._pair)
        _check(holder._custody is self._custody)
        holder._owner()

    def exchange_current(self, holder, transfer, committed):
        """The unsent path cannot acquire a post-send snapshot."""
        if self._published is not None:
            self._check_transfer(holder, transfer, committed)
            return True
        _check(committed is False and self._fence.locked())
        self._original_transfer(holder, transfer)
        _check(self._controller._active and not self._controller._denied)
        _check(not holder._denied and not holder._staged and not holder._stopped)
        _check(transfer.binding.request_wire is self._raw)
        _check(transfer.binding.expected_attempt_id == self._attempt)
        _check(transfer.binding.frontend_action_sha256 == self._confirmation.action)
        self._check_spent(self._command, self._cursor.limit)
        self._check_adoption(transfer.pair)
        now = self._sample(self._snapshot.cell, min(self._arm.expires, holder._lease))
        _check(entry._issuer_bootstrap_matches(self._binding, self._raw, transfer.wire, now))
        self._original_transfer(holder, transfer)
        return True

    def _report_connection(self):
        self._check_owner()
        _check(self._manager_rpc is not None and self._association.manager_rpc is self._manager_rpc)
        _check(self._barrier.manager_rpc is self._manager_rpc and self._current_generation())
        _check(self._controller._association is self._association and self._controller._supervisor is self._supervisor)
        _check(self._manager_rpc is not self._supervisor)
        _check(self._manager_rpc is self._original_rpc and self._profile is not None)
        _check(self._fence is self._slot.fence and self._fence.locked())

    def _report_binding(self, holder, pending):
        self._report_connection()
        _check(holder is self._exchange and holder._ledger is self and holder._controller is self._controller)
        _check(holder._transfer is self._transfer and holder._clock is self._cursor)
        _check(holder._match is self._match and holder._child is self._child)
        _check(holder._command is self._command and self.current(self._command))
        _check(self._ingress.reconciled and self._ingress.reconciled_match is self._match)
        _check(self._transfer.binding is self._binding and self._binding.request_wire is self._raw)
        _check(self._transfer.pair is self._pair and self._pair.attempt_id == self._attempt)
        _check(self._phase == "ALLOCATED" and self._budget is self._slot.budget)
        _check(self._controller._registration is self._match)
        self._budget.retained(self)
        _check(self._ingress is self._controller._ingress and self._ingress.candidate is self._match)
        _check(self._binding.frontend_action_sha256 == self._confirmation.action)
        _check(self._lineage == _Lineage("SPENT_LINEAGE", self._match.connection_sha256,
                                         self._confirmation.request_sha256, self._confirmation.request_nonce))
        self._registration_current()
        enrollment = _Enrollment.resolve(self._barrier, self._generation, self._snapshot, self._arm)
        _check(enrollment == self._enrollment and self._version == self._profile.version)
        _check(holder._ready_started and not self._retired and self._closed_control is None)
        _check(self.current(self._command))
        return holder._pending_time(pending)

    def fetch_retirement(self, holder, pending, observed):
        """Only the original issuer reader may consume the authenticated RPC response."""
        try:
            self._check_owner()
            _check(not self._fetch_started and not self._fence.locked())
            self._fetch_started = True
            with self._fence:
                now = self._report_binding(holder, pending)
                _check(pending.sent_ns <= _number(observed) <= now)
                cutoff = min(pending.short_end_ns, self._arm.expires, self._enrollment.limits.active_end_ns)
                _check(now < cutoff)
            # The startup RPC owner authenticates both ends and enforces
            # its own shorter evidence lifetime. No peer-supplied selector.
            raw = self._manager_rpc.retirement_record(cutoff)
            with self._fence:
                now = self._report_binding(holder, pending)
                report = _decode_report(raw, self._enrollment, self._lineage)
                _check(report.sent <= now < report.until <= cutoff)
                holder._report_until = min(holder._report_until, report.until)
                self._issuer_report = _IssuerReport(pending, observed, report)
        except BaseException:
            self._denied = True
            raise

    def foreground_inputs(self, holder, pending):
        try:
            self._check_owner()
            proof = self._issuer_report
            entry._record(proof, _IssuerReport)
            _check(not self._compared and proof.pending is pending)
            self._compared = True
            now = self._report_binding(holder, pending)
            registration, _ = self._generation.records()
            result = proof.inputs(holder, registration, self._arm, self._version,
                                  self._lineage, self._enrollment, now)
            _check(self._report_binding(holder, pending) < proof.report.until)
            return result
        except BaseException:
            self._denied = True
            raise

    def _transfer_state(self, holder, transfer, committed):
        _check(self._published is transfer and holder._native is not None)
        _check(self._exchange_started and not self._aborted and self._uncertain is None)
        _check(not holder._denied and not holder._stopped and self._hold is None)
        _check(not self._controller._denied and self._controller._accepted is committed)
        _check(type(committed) is bool and self._controller._active is (not committed))
        _check(self._fence is self._slot.fence and self._fence.locked())
        _check(self._phase == "ALLOCATED" and self._budget is self._slot.budget)
        _check(self._supervisor is self._bound_supervisor and self._ingress is self._bound_ingress)
        _check(not self._retired and self._closed_control is None)

    def _check_transfer(self, holder, transfer, committed):
        self._same_transfer(holder, transfer)
        self._transfer_state(holder, transfer, committed)
        _check(self._ingress.registered(self._snapshot.cell, self._match) is True)
        _check(self._supervisor.held(self._child, self._child.creation_handle) is True)
        self._budget.retained(self)
        # After delivery the peer can already have queued its challenge.
        # Match the frozen proof without repeating the pre-send quiet probe.
        self._spent_action(self._command, self._cursor.limit)
        self._sample(self._snapshot.cell, min(self._arm.expires, holder._lease))
        _check(self._binding.request_wire is self._raw and self._binding.expected_attempt_id == self._attempt)
        _check(self._binding.frontend_action_sha256 == self._confirmation.action)
        _check(self._enrollment is not None and self._version == self._profile.version)
        _check(self._enrollment == _Enrollment.resolve(self._barrier, self._generation, self._snapshot, self._arm))
        if committed:
            _check(self._handback is transfer and holder._staged)
            _check(self._ingress.reconciled and self._ingress.reconciled_match is self._match)
        else:
            _check(self._handback is None and not holder._used and not holder._ready_started)
        self._same_transfer(holder, transfer)

    def _finish_transfer(self):
        try:
            self._check_owner()
            _check(not self._finishing and not self._fence.locked())
            self._finishing = True
            _check(self._published is not None and self._handback is None and not self._denied)
            _check(self._ingress.reconciled and self._ingress.reconciled_match is self._match)
            # Prepare the one-use CURRENT identifier outside the ledger fence.
            reserved = _digest(secrets.token_hex(32))
            with self._fence:
                holder = self._exchange
                _check(holder._staged and not holder._reader.locked())
                holder._check(committed=False)
                self._check_transfer(holder, self._published, False)
                self._reserved_fence = reserved
                self._handback = self._published
            return True
        except BaseException:
            self._denied = True
            raise

    def serve_transfer(self, controller):
        """After the controller returns, only its original owner may enter the reader."""
        cleanup = entry._IssuerCleanup()
        holder = None
        with cleanup:
            self._check_owner()
            _check(controller is self._controller and self._handback is not None)
            _check(not self._serving and not self._fence.locked())
            self._serving = True
            with self._fence:
                self._same_transfer(self._exchange, self._handback)
                holder = self._exchange
                self._check_transfer(holder, self._handback, True)
                _check(not holder._used and not holder._reader.locked())
            holder.serve()
        self._denied = True
        if holder is not None and not holder._stopped:
            with cleanup:
                holder.stop()
        if cleanup.interrupted is not None:
            raise cleanup.interrupted from None
        raise entry.OrdinaryInstalledClientRefused()

    def allocate_fence(self, cell):
        try:
            _check(cell is self._snapshot.cell and self._issued_fence is None)
            holder = self._exchange
            _check(self._handback is not None)
            self._check_transfer(holder, self._handback, True)
            _check(holder._reader.locked() and holder._used and holder._current is None)
            self._issued_fence = _digest(self._reserved_fence)
            return self._issued_fence
        except BaseException:
            self._denied = True
            raise

    def _check_stopped(self, holder, loan, custody):
        self._original_transfer(holder, self._transfer)
        _check(holder._stopped and holder._denied and not holder._staged)
        _check(not holder._used and not holder._write_uncertain and not holder._outbox)
        _check(holder._current is None and holder._consumption is None and holder._confirmation is None)
        _check(self._aborted and self._unsent and self._closed and self._uncertain is None)
        # LIVE describes the unloaned decoder state. Abort closed the pair.
        _check(loan is holder._loan is entry._DataDisposition.LIVE)
        _check(type(custody) is entry._ReceiveCustody and custody is self._custody)
        _check(not custody.quarantined and custody.record is None and custody.pending_connection is None)

    def stop_exchange(self, cell, holder, loan, custody):
        """Acknowledge only an original, definitely unsent and closed pair."""
        self._check_owner()
        self.deny(cell)
        _check(self._slot.fence is self._fence and self._fence.acquire(False))
        try:
            _check(self._stop_receipt is None)
            if self._published is not None:
                self._same_transfer(holder, self._published)
                _check(self._hold is None and holder._stopped and holder._settlement_pending)
                _check(holder._loan is loan and custody is self._custody)
                self._hold = _TransferHold(holder, self._published, loan, custody, holder._write_uncertain)
                # Acknowledge no settlement. Leave the holder pending for its supervisor.
                return False
            self._check_stopped(holder, loan, custody)
            _check(holder._settlement_pending and self._controller._active)
            self._stop_receipt = _UnsentStop(holder, self._transfer, loan, custody)
        finally:
            self._fence.release()
        return True

    def _check_unsent_stop(self):
        stop = self._stop_receipt
        entry._record(stop, _UnsentStop)
        self._check_stopped(stop.holder, stop.loan, stop.custody)
        _check(stop.transfer is self._transfer and not stop.holder._settlement_pending)
        _check(self._controller._denied and self._ingress.reconciled)
        _check(self._slot.budget is self._budget and self._slot.fence is self._fence)
        self._budget.retained(self)

    def authorize(self, binding, pair):
        if self._attempt is None:
            return False
        try:
            self._check_owner()
            _check(not self._exchange_started and pair is self._pair and self._fence.locked())
            self._exchange_started = True
            entry._record(binding, entry._IssuerBootstrapBinding)
            self._binding = binding
            holder = entry._IssuerExchange(
                self._controller, self._match, self._command, self._raw, binding, pair, unsent_only=True,
            )
            self._exchange, self._transfer, self._custody = holder, holder._transfer, holder._custody
            _check(self.exchange_current(holder, holder._transfer, False) is True)
            # Never send or publish until independent live handoff and settlement exist.
            return False
        finally:
            self._denied = True

    def publish(self, binding, pair):
        """Called only by the sending continuation under the original fence."""
        holder = self._exchange
        if holder is None or holder._native is None:
            return False
        try:
            _check(self._published is None and binding is self._binding and pair is self._pair)
            self._same_transfer(holder, self._transfer)
            _check(self._fence.locked() and self._exchange_started)
            self._published = self._transfer
            return holder.stage(binding, pair)
        except BaseException:
            self._denied = True
            raise
