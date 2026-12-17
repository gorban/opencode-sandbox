"""Inert host desktop intake and issuer-side foreground retention."""

from collections.abc import Callable
from dataclasses import dataclass
from functools import partial
from hashlib import sha256
import os
import secrets
import signal
from struct import pack, unpack
from threading import current_thread
import unicodedata

from . import ordinary_composer as composer
from . import ordinary_desktop_interaction as interaction
from . import ordinary_desktop_output as output
from . import ordinary_selected_route as route
from .ordinary_desktop_input import InputRefused
from .ordinary_text_delivery import _PROMPT
from .catalog import DiscoveryInstance, DiscoveryUiMode, _discovery_scope_valid
from .contracts import MAX_PROVIDER_SLOTS
from .ordinary_discovery_config import StockDiscoveryConfig
from . import ordinary_entry_codec as codec
from . import ordinary_installed_acquisition as entry
from . import ordinary_manager_status as status


_check = entry._issuer_check
_START = b"\x01\x01\x00"


def _escape(label):
    _check(type(label) is str and 0 < len(label) <= 4019)
    _check(all(unicodedata.category(c) not in ("Cc", "Cf", "Zl", "Zp", "Cs") for c in label))
    escaped = "".join(
        chr(b) if (b < 128 and chr(b).isalnum()) or b in b"._-" else f"%{b:02X}"
        for b in label.encode("utf-8")
    )
    _check(len(escaped) <= 4019)
    return escaped.encode("ascii")


def _render(labels, workspace):
    _check(type(labels) is dict and workspace in labels)
    _check(all(type(key) is str and type(value) is str for key, value in labels.items()))
    _check(len(set(labels.values())) == len(labels))
    return (b"oc-sandbox | Workspace: " + _escape(labels[workspace])
            + b" | Mode: Full | Providers: all eligible subscriptions")


class _ManagerGeneration:
    """The manager's own startup record, from before the first acquisition. Disabled."""

    def __init__(self, installation, custody, cutoff_ns):
        self.owner, self.creator = current_thread(), os.getpid()
        _check(type(installation) is status._Installation)
        installation.policy.render()
        self.installation, self.custody = installation, custody
        self.clock = status._StartupClock(cutoff_ns)
        self.phase = "acquiring"
        # Every original handle, in acquisition order. None is closed, reused or dropped here.
        self.holds = []
        self.generation = self.listener = self.issuer = self.inheritance = None
        self.rpc = self.revoke = None
        self.relinquished = False
        self.rpc_end = self.slot = self.identity = None
        self.ordinal = 0

    def _call(self, name, *args, keep=None):
        # Each boundary is bracketed by the manager's own clock and the earliest cutoff.
        # A returned handle is held before the trailing check, so a late return keeps it.
        self.clock.sample()
        result = getattr(self.custody, name)(*args)
        if keep is not None:
            keep(result)
        self.clock.sample()
        return result

    def _hold_first(self, kind, result):
        _check(type(result) is tuple and len(result) == 2)
        self._hold(kind, result[0])

    def _hold_ends(self, role, ends, pair):
        _check(type(pair) is tuple and len(pair) == 2)
        # The original owner of each end is recorded before any transfer.
        for side, handle in zip(("manager", "issuer"), pair):
            ends.append(status._StartupEnd(role, side, self.creator, self._hold(f"{role}:{side}", handle)))

    def _hold_issuer(self, observed):
        _check(type(observed) is status._IssuerObservation)
        self._hold("issuer_lifetime", observed.pidfd)

    def _hold(self, kind, handle):
        status._startup_handle(handle)
        _check(all(handle is not held for _, held in self.holds))
        self.holds.append((kind, handle))
        return handle

    def _channel(self, role):
        ends = []
        self._call("channel", role, keep=partial(self._hold_ends, role, ends))
        return tuple(ends)

    def start(self):
        _check(self.owner is current_thread() and self.creator == os.getpid() and self.phase == "acquiring")
        try:
            self._acquire()
        except BaseException:
            # A partial acquisition keeps every hold. Cleanup needs a verified producer (B4).
            self.phase = "closed"
            raise
        self.phase = "transferring"
        try:
            _check(self._call("transfer", self.inheritance) is True)
            self.phase = "transferred"
            self._observe()
        except BaseException:
            # Uncertain custody. Never repeated, and never replaced on process exit alone.
            self.phase = "uncertain"
            raise
        self.phase = "disabled"
        return self

    def _acquire(self):
        policy = self.installation.policy
        # Refuse, never remove, a stale incumbent or an unresolved earlier hold.
        _check(self._call("incumbents") == ())
        _check(self._call("placement", self.installation) is True)
        boot = self._call("boot")
        directories = self._call("pin_directories")
        server, issuer_node = self._call("bind_issuer", keep=partial(self._hold_first, "issuer_server"))
        self.listener, status_node = self._call("listen_status", keep=partial(self._hold_first, "status_listener"))
        # Every issuer-independent prerequisite is checked before the issuer exists.
        status._layout(policy, boot, directories, issuer_node, status_node)
        desktop = self._call("desktop_endpoint")
        _check(type(desktop) is entry._FilesystemPin)
        restricted = {(node.pin.device, node.pin.inode) for node in (issuer_node, status_node)}
        _check((desktop.device, desktop.inode) not in restricted)
        self.rpc = self._channel("manager_rpc")
        self.revoke = self._channel("manager_revoke")
        manager_lifetime = self._call("manager_lifetime", keep=partial(self._hold, "manager_lifetime"))
        observed = self._call("spawn_issuer", self.installation, keep=self._hold_issuer)
        _check(observed.exec_verified is True and observed.aliases == 0)
        _check(status._label(observed.peer_label, "issuer_peer_security") == policy.issuer_peer_security)
        self.issuer = observed
        generation = status._Generation(
            self.installation, boot, secrets.token_hex(32), observed.pidfs, directories, issuer_node,
            status_node, observed.proc, observed.executable, observed.pid_namespace, observed.user_namespace,
        )
        generation.records()
        self.generation = generation
        self.inheritance = status._IssuerInheritance(
            self.installation, generation, self.rpc[1], self.revoke[1], server, manager_lifetime,
            self.clock.limit,
        )

    def _observe(self):
        # Independent checks after the handoff. The issuer listener stays unverified,
        # because the issuer never listens before verified relinquishment (B2).
        _check(self._call("live", self.issuer.pidfd) is True)
        _check(self._call("listening", self.listener) is True)
        _check(self._call("incumbents") == ())

    def publish(self):
        """Refused. The issuer listener and live producers are B4."""
        _check(False)

    def _owned(self, phase):
        _check(self.owner is current_thread() and self.creator == os.getpid() and self.phase == phase)

    def _relinquished_hold(self, server):
        # The original hold stays in place with its disposition. It is never dropped.
        index = next(i for i, (_, handle) in enumerate(self.holds) if handle is server)
        _check(self.holds[index][0] == "issuer_server")
        self.holds[index] = ("issuer_server:relinquished", server)

    def relinquish(self):
        """Close and verify the manager's issuer.sock copy, then say so on the original channel."""
        self._owned("disabled")
        _check(self.relinquished is False and self.rpc_end is None)
        self.phase = "relinquishing"
        try:
            end = self.rpc_end = status._RpcEnd(self.rpc[0], "manager", self.generation, (self.issuer.pidfd,))
            server = self.inheritance.server
            identity = self.identity = self._call("socket_identity", server)
            _check(type(identity) is tuple and len(identity) == 2)
            device, inode = status._number(identity[0], 0), status._number(identity[1])
            _check(self._call("close_issuer_server", server) is True)
            _check(self._call("issuer_aliases", identity) == 0)
            self._relinquished_hold(server)
            self.relinquished = True
            end.send("relinquished", dict(server_socket_device=device, server_socket_inode=inode), self.clock.limit)
        except BaseException:
            # An alias may remain, the close is ambiguous or the send uncertain. The issuer never listens.
            self.phase = "uncertain"
            raise
        self.phase = "relinquished"
        return self

    def await_listening(self):
        """LISTENING alone verifies nothing. An independent observation is required (B4)."""
        self._owned("relinquished")
        self.phase = "awaiting-listener"
        try:
            self.clock.sample()
            self.rpc_end.receive(("listening",), self.clock.limit)
            self.clock.sample()
            _check(self._call("listening_issuer", self.identity) is True)
        except BaseException:
            self.phase = "uncertain"
            raise
        self.phase = "listening-verified"
        return self

    def send_start(self, association):
        """One ordered START for the one retained association. No snapshot value is sent."""
        self._owned("listening-verified")
        end = self.rpc_end
        _check(self.slot is None and end.stage == "startup")
        _check(type(association) is _DesktopAssociation and association.owner is self.owner)
        _check(association.phase == "started" and association.start == _START)
        snapshot = association.snapshot
        ordinal = status._number(snapshot.event_ordinal)
        _check(ordinal > self.ordinal and snapshot.boot_id == self.generation.boot)
        nonce = secrets.token_hex(32)
        _check(int(nonce, 16) != 0)
        values = dict(desktop_start_sha256=sha256(association.start).hexdigest(),
                      submitted_boottime_ns=association.submitted,
                      authority_expiry_boottime_ns=snapshot.authority_expiry_ns,
                      snapshot_sha256=status._snapshot_commitment(snapshot))
        slot = self.slot = _ManagerSlot(end, association, nonce, ordinal, self._call)
        end.association = (nonce, ordinal)
        try:
            association.clock.sample()
            end.send("start", values, association.clock.limit)
        except BaseException:
            if end.closed:
                # Attempted: the issuer may hold START. Terminal and closed, never resent.
                slot.terminal = True
                self.phase = "uncertain"
            else:
                # Known before the send: nothing left this process.
                self.slot = end.association = None
            raise
        self.ordinal = ordinal
        return slot

    def serve_one(self):
        """One issuer request on the original channel. B2 serves CONFIRM and CONSUMED only."""
        self._owned("listening-verified")
        _check(self.slot is not None)
        return self.slot.serve_one()


class _ManagerSlot:
    """The one retained association on the manager's rpc end. Replies only, never routes by payload."""

    # One request per stage, in B2 r3 section 3.3's order, then B3a's creation stages first.
    _SERVED = {"started": "create_held", "held": "release_exec", "released": "confirm", "confirmed": "consumed"}

    def __init__(self, end, association, nonce, ordinal, call):
        self.end, self.association = end, association
        self.nonce, self.ordinal = nonce, ordinal
        # The manager generation's bracketed custody call, for the placement attestation (B4).
        self.call = call
        self.stage = "started"
        self.terminal = False

    def _limit(self):
        link = self.association
        supervisor = link.supervisor
        return link.clock.limit if supervisor is None else min(link.clock.limit, supervisor.cutoff)

    def serve_one(self):
        link = self.association
        _check(not self.terminal and self.stage in self._SERVED)
        _check(link.owner is current_thread() and link.creator == os.getpid())
        _check(self.end.association == (self.nonce, self.ordinal))
        limit = self._limit()
        kind = self._SERVED[self.stage]
        try:
            request = self.end.receive((kind,), limit)
        except BaseException:
            self._terminal()
            raise
        handler = {"create_held": self._create, "release_exec": self._release,
                   "confirm": self._confirm, "consumed": self._consume}[kind]
        return handler(request, limit)

    def _create(self, request, limit):
        """H2: the unchanged create_held, then HELD with the manager's pidfd as its one right."""
        link = self.association
        try:
            _check(link.phase == "acknowledged")
            supervisor = link.supervisor
            _check(type(supervisor) is _ChildSupervisor and supervisor.snapshot is link.snapshot)
            _check(supervisor.phase == "empty")
            seal = entry._InvocationSeal(link.snapshot, link.display)
            _check(status._seal_commitment(seal) == request["seal_sha256"])
            supervisor.create_held(link.snapshot.cell, seal, (), supervisor.cutoff)
            creation = supervisor.creation
            supervisor.record_placement(self.call("attest_placement", creation))
            arm = creation.arm
            device, inode = status._pair(arm.child_pidfs)
            values = dict(child_pidfs_device=device, child_pidfs_inode=inode, arm_id_sha256=arm.arm_id,
                          arm_expiry_boottime_ns=arm.expires, placement_sha256=supervisor.placement_sha256)
            send_limit = self._limit()
            # The last step before the send: the right's identity is still the original creation.
            supervisor._verify_pin()
        except BaseException as error:
            self._refuse("create_held", limit, error)
            raise
        try:
            self.end.send_with_right("held", values, send_limit, creation.pidfd)
        except BaseException:
            self._terminal()
            raise
        self.stage = "held"
        return "held"

    def _release(self, request, limit):
        """H6: the extracted release body, with the issuer's registration checked before consuming."""
        link = self.association
        supervisor = link.supervisor
        try:
            _check(type(supervisor) is _ChildSupervisor and supervisor.phase == "held")
            snapshot, child = link.snapshot, supervisor.child
            own_ack = entry._RegistrationAck(snapshot.cell, snapshot.issuer_generation, supervisor.creation.arm.ordinal,
                                             child.seal, child, child.creation_handle)
            supervisor.release_held_remote(child, own_ack, request["registration_sha256"], supervisor.bootstrap)
            values = dict(registration_sha256=request["registration_sha256"],
                          released_boottime_ns=supervisor.last)
        except BaseException as error:
            # Once kernel.release may have run, no record follows (B2 I7).
            if type(supervisor) is _ChildSupervisor and supervisor.release_floor_ns is not None:
                self._terminal()
            else:
                self._refuse("release_exec", limit, error)
            raise
        try:
            self.end.send("released", values, self._limit())
        except BaseException:
            self._terminal()
            raise
        self.stage = "released"
        return "released"

    def _terminal(self):
        # A failed or skipped reply closes the end, so no reply stays owed on it (B2 I4, I7).
        self.terminal = True
        self.end.closed = True

    def _refuse(self, kind, limit, primary):
        # Terminal before any reply attempt: no re-entry, spend, release credit or new START.
        self.terminal = True
        try:
            self.end.send("refused", dict(request_kind=kind), min(limit, self._limit()))
        except BaseException as fault:
            self.end.closed = True
            # The first interruption propagates. An ordinary primary yields to an interrupted
            # cleanup; an interrupted primary stays primary across any later cleanup fault.
            if isinstance(primary, Exception) and not isinstance(fault, Exception):
                raise

    def _confirm(self, request, limit):
        try:
            reply = self.association.answer_confirm(
                request["bootstrap_request"].encode("ascii"), request["connection_sha256"],
                request["peer_sha256"], request["matched_boottime_ns"], request["action_sha256"])
        except BaseException as error:
            self._refuse("confirm", limit, error)
            raise
        digest, nonce, expected = reply
        try:
            self.end.send("confirmed", dict(
                request_sha256=digest, request_nonce=nonce, expected_action_sha256=expected), self._limit())
        except BaseException:
            self._terminal()
            raise
        self.stage = "confirmed"
        return "confirmed"

    def _consume(self, request, limit):
        wire = (self.end.epoch, self.ordinal, request["arm_id_sha256"], request["arm_expiry_boottime_ns"],
                request["policy_version"], request["connection_sha256"], request["request_sha256"],
                request["request_nonce"], request["spent_boottime_ns"], request["spend_until_boottime_ns"])
        sent = []
        try:
            self.association.supervisor.serve_spend(wire, partial(self._acknowledge, sent))
        except BaseException as error:
            # Once the ACK send was called, nothing more is sent for this request.
            if sent:
                self._terminal()
            else:
                self._refuse("consumed", limit, error)
            raise
        self.stage = "spent"
        return "spent"

    def _acknowledge(self, sent, reply):
        _check(type(reply) is tuple and len(reply) == 2)
        received, digest = reply
        sent.append(reply)
        self.end.send("spent_ack", dict(received_boottime_ns=received, spent_receipt_sha256=digest), self._limit())
        return True


_MANAGER_STARTUP = None


def _start_manager_generation(installation, custody, cutoff_ns):
    """Protected manager startup with admission closed. One retained attempt per process."""
    global _MANAGER_STARTUP
    _check(_MANAGER_STARTUP is None)
    # The attempt is retained before anything is validated or acquired.
    _MANAGER_STARTUP = False
    record = _MANAGER_STARTUP = _ManagerGeneration(installation, custody, cutoff_ns)
    return record.start()


class _ManagerClock:
    """The manager association's own BOOTTIME floor. Never the issuer cursor."""

    def __init__(self, submitted):
        status._number(submitted)
        _check(submitted <= entry._U64_MAX - 285_000_000_000)
        self._submitted = self._last = submitted
        self._limit = submitted + entry._ACQUISITION_NS
        self._cutoff = self._matched = None

    @property
    def last(self):
        return self._last

    @property
    def limit(self):
        return self._limit

    def sample(self, floor=0, limit=entry._U64_MAX):
        now = entry._boottime()
        _check(type(now) is int)
        _check(max(floor, self._last) <= now < min(limit, self._limit))
        self._last = now
        return now

    def constrain(self, expiry):
        status._number(expiry)
        _check(self._cutoff is None and self._last < expiry)
        self._cutoff = self._limit = min(self._limit, expiry)

    def narrow(self, first, cutoff):
        """One use. Narrow to the authenticated historical match, never roll the floor back."""
        status._number(first)
        status._number(cutoff)
        _check(self._cutoff is not None and self._matched is None)
        _check(self._submitted <= first <= self._last < cutoff <= self._limit)
        _check(cutoff == min(self._limit, first + entry._MATCH_WINDOW_NS))
        self._matched = first
        self._limit = cutoff


class _DesktopAssociation:
    """One original peer. The protected listener retains even a failed reservation."""

    manager_rpc = None

    def __init__(self, enrollment, submitted):
        self.owner = current_thread()
        self.enrollment = enrollment
        self.clock = _ManagerClock(submitted)
        self.submitted = submitted
        self.peer = self.snapshot = self.start = self.display = None
        self.phase = "pending"
        self.reader_claimed = False
        self.ack_ns = None
        self.request = self.reply = None
        self.presentation = self.confirmation = self.supervisor = None
        self.creator = os.getpid()

    def check(self):
        _check(self.owner is current_thread())
        self.clock.sample()
        _check(self.enrollment.current(self.peer, self.snapshot) is True)
        self.clock.sample()

    def quiet(self):
        self.check()
        _check(self.peer.empty() is True)
        self.check()

    def receive(self, size):
        self.check()
        raw = self.peer.receive(size, self.clock.limit)
        if self.phase == "awaiting":
            self.ack_ns = self.clock.sample()
        self.quiet()
        _check(type(raw) is bytes and len(raw) == size)
        return raw

    def acknowledge(self, snapshot, intent, cutoff_ns):
        return _acknowledge_desktop(self, snapshot, intent, cutoff_ns)

    def confirm(self, seal, child, match, raw, action, cutoff):
        """Issuer-side CONFIRM caller. Plain values on the original channel only."""
        _check(self.owner is current_thread() and self.creator == os.getpid())
        rpc = self.manager_rpc
        _check(rpc is not None)
        entry._record(match, entry._RegisteredMatch)
        _check(child.seal is seal and match.child is child and match.cell is seal.snapshot.cell)
        snapshot = seal.snapshot
        _check(type(cutoff) is int and type(raw) is bytes and cutoff == min(
            snapshot.submitted_ns + entry._ACQUISITION_NS, snapshot.authority_expiry_ns,
            match.matched_ns + entry._MATCH_WINDOW_NS))
        # Keep the accepted control and its descriptor pin on the issuer side.
        reply = rpc.confirm_action(
            raw, match.connection_sha256, match.peer_sha256, match.matched_ns, action, cutoff)
        _check(type(reply) is tuple and len(reply) == 3)
        digest, nonce, expected = reply
        return entry._ActionConfirmation(seal, child, match, raw, digest, nonce, expected)

    def answer_confirm(self, raw, connection, peer, matched, action):
        """Manager CONFIRM handler. Confirmation only, never consumption."""
        _check(self.owner is current_thread() and self.creator == os.getpid())
        if self.phase == "confirming":
            self.phase = "denied"
        _check(self.phase == "acknowledged" and self.confirmation is None)
        self.phase = "confirming"
        _check(type(raw) is bytes)
        supervisor = self.supervisor
        _check(type(supervisor) is _ChildSupervisor and supervisor.phase == "released")
        server, child = supervisor.status_owner, supervisor.child
        _check(type(server) is status._ManagerStatus and type(child) is entry._HeldChild)
        first = status._number(matched)
        now = self.clock.sample(floor=max(supervisor.last, server._last), limit=supervisor.creation.arm.expires)
        # Authenticate the claim against the immutable pre-release floor, never a query floor.
        floor = supervisor.release_floor_ns
        _check(type(floor) is int and self.submitted <= floor <= first <= now)
        _check(first <= entry._U64_MAX - entry._MATCH_WINDOW_NS)
        cutoff = min(supervisor.bootstrap, first + entry._MATCH_WINDOW_NS)
        self.clock.narrow(first, cutoff)
        evidence = _ConfirmationInput(first, peer, connection)
        digest, nonce, expected = _confirm_request(self, child.seal, child, evidence, raw, action, cutoff)
        _check(self.phase == "confirming")
        self.confirmation = expected
        self.phase = "confirmed"
        return digest, nonce, expected


def _accept_desktop(listener, enrollment):
    """Reserve before resolving or reading. The custodian handles dispatch loss."""
    submitted = entry._boottime()
    association = _DesktopAssociation(enrollment, submitted)
    association.peer = listener.reserve(association)
    _check(association.peer is not None)
    association.clock.sample()
    snapshot = enrollment.resolve(association.peer, submitted, association.clock.limit)
    entry._record(snapshot, entry._InvocationSnapshot)
    snapshot.validate(snapshot.cell, submitted)
    association.snapshot = snapshot
    association.clock.constrain(snapshot.authority_expiry_ns)
    association.start = association.receive(len(_START))
    _check(association.start == _START)
    association.phase = "started"
    return association


def _display_packet(association, snapshot, intent):
    enrollment = association.enrollment
    _check(snapshot is association.snapshot)
    _check(type(intent) is bytes and intent == codec.encode_ordinary_launch_intent(
        codec.OrdinaryLaunchIntent("default", None)))
    _check(enrollment.mode == "full" and enrollment.provider_filter is None)
    _check(snapshot.effective_policy_sha256 == enrollment.effective_policy_sha256)
    content = _render(enrollment.labels, snapshot.workspace_id)
    challenge = enrollment.fresh_challenge(association.peer)
    _check(type(challenge) is bytes and len(challenge) == 32 and any(challenge))
    return b"\x01\x02" + challenge + len(content).to_bytes(2, "big") + content


def _acknowledge_desktop(association, snapshot, intent, cutoff_ns):
    _check(association.phase == "presenting" and association.owner is current_thread())
    association.phase = "awaiting"
    _check(type(cutoff_ns) is int and cutoff_ns == association.clock.limit)
    association.quiet()
    packet = _display_packet(association, snapshot, intent)
    association.quiet()
    sent = association.peer.send(packet, cutoff_ns)
    association.check()
    _check(type(sent) is int and sent == len(packet))
    digest = sha256(packet).digest()
    _check(association.receive(66) == b"\x01\x03" + packet[2:34] + digest)
    epoch = association.enrollment.take_input_epoch(association.peer, snapshot, digest)
    association.quiet()
    display = entry._InvocationDisplay(snapshot, intent, digest.hex(), entry._nonzero_hash(epoch))
    association.presentation = (association.peer, association.enrollment, display, packet)
    association.display = display
    association.phase = "acknowledged"
    return display


@dataclass(frozen=True, slots=True, repr=False, eq=False)
class _ChildReap:
    """Protected supervisor observation for the original held creation only."""

    child: entry._HeldChild
    creation: entry._CreationHandle
    arm: status._Arm
    pidfs: tuple
    reaped_ns: int


@dataclass(frozen=True, slots=True, repr=False, eq=False)
class _Creation:
    """Private creation record pinned before releasing the pre-exec barrier."""

    handle: entry._CreationHandle
    process: status._Process
    pid: int
    pidfd: int
    arm: status._Arm


class _ChildSupervisor:
    """The original manager owns creation and the sole consuming wait."""

    def __init__(self, generation, snapshot, kernel):
        self.generation, self.snapshot, self.kernel = generation, snapshot, kernel
        self.owner = current_thread()
        self.creator = os.getpid()
        self.child = self.creation = self._original_creation = self.ack = self.reap = None
        self.status_owner = self.status_connection = None
        self._profile = getattr(kernel, "foreground_policy", None)
        self._enrollment = None
        self._wait_receipt = None
        self.disposal_started = self.disposed = False
        self.release_floor_ns = self._spend_server = None
        self.placement_sha256 = None
        self.phase = "empty"
        self.last = snapshot.submitted_ns
        self.bootstrap = min(self.last + entry._ACQUISITION_NS, snapshot.authority_expiry_ns)
        self.cutoff = self.bootstrap

    @property
    def registration(self):
        return self.creation.arm

    @property
    def creation_pidfs(self):
        return self.creation.process.pidfs

    def _now(self):
        now = entry._positive_ns(entry._boottime())
        _check(self.last <= now < self.cutoff)
        self.last = now
        return now

    def _verify_pin(self):
        self._now()
        creation = self._original_creation
        _check(self.creation is creation)
        _check(self.kernel.pinned_creation(creation.pidfd) is creation)
        self._now()
        _check(self.creation is creation)

    def create_held(self, cell, seal, argv, cutoff):
        _check(self.owner is current_thread() and self.phase == "empty")
        _check(cell is self.snapshot.cell and seal.snapshot is self.snapshot)
        _check(type(argv) is tuple and not argv and cutoff == self.cutoff)
        self.phase = "creating"
        self._now()
        handle = entry._CreationHandle()
        self.child = entry._HeldChild(seal, handle)
        # The kernel port retains custody under handle even on a lost return.
        creation = self.kernel.create(cell, handle, cutoff)
        entry._record(creation, _Creation)
        _check(creation.handle is handle)
        self.creation = self._original_creation = creation
        status._number(creation.pid)
        status._number(creation.pidfd, 3)
        entry._record(creation.process, status._Process)
        creation.process.child(self.generation.installation.policy)
        entry._record(creation.arm, status._Arm)
        creation.arm.fields()
        _check(creation.arm.epoch == self.generation.epoch and creation.arm.ordinal == self.snapshot.event_ordinal)
        _check(creation.arm.child_pidfs == creation.process.pidfs)
        self.cutoff = min(cutoff, creation.arm.expires)
        self._verify_pin()
        self.phase = "held"
        return self.child

    def record_placement(self, placement):
        """The attested placement of the held child, recorded once before HELD is sent (B3a H2)."""
        _check(self.owner is current_thread() and self.phase == "held" and self.placement_sha256 is None)
        self.placement_sha256 = status._digest(placement)

    def release_exec(self, child, ack, cutoff):
        return self._release(child, ack, cutoff, self.kernel.consume_registration)

    def release_held_remote(self, child, ack, registration_sha256, cutoff):
        """H6: the same release body. Its consume checks the issuer's registration and returns ack."""
        own_seal = status._seal_commitment(child.seal)

        def consume(creation, held, own_ack, limit, *, enrollment=None):
            expected = status._registration_commitment(
                creation.arm, self.placement_sha256, own_seal, enrollment)
            _check(registration_sha256 == expected)
            return own_ack

        return self._release(child, ack, cutoff, consume)

    def _release(self, child, ack, cutoff, consume):
        _check(self.owner is current_thread() and self.phase == "held")
        self.phase = "releasing"
        _check(child is self.child and type(cutoff) is int and cutoff == self.bootstrap)
        entry._record(ack, entry._RegistrationAck)
        ack.verify(child)
        self._verify_pin()
        # Injected private handoff must consume the issuer's original ACK.
        args = self.creation, child, ack, self.cutoff
        _check(getattr(self.kernel, "foreground_policy", None) is self._profile)
        if self._profile is None:
            _check(consume(*args) is ack)
        else:
            self._enrollment = self._resolve_enrollment()
            self._verify_pin()
            _check(consume(*args, enrollment=self._enrollment.commitment()) is ack)
            self._verify_pin()
            _check(self._enrollment == self._resolve_enrollment())
        self.ack = ack
        self._verify_pin()
        _check(getattr(self.kernel, "foreground_policy", None) is self._profile)
        # Captured once. No genuine match can precede the release of the child.
        _check(self.release_floor_ns is None)
        self.release_floor_ns = self.last
        _check(self.kernel.release(self.creation, child, ack, self.cutoff) is True)
        if self._profile is not None:
            _check(self.status_owner is not None and self.status_owner._connection is self.status_connection)
            _check(not self.status_owner._closed and self._enrollment == self._resolve_enrollment())
        self._now()
        self.phase = "released"
        return True

    def _resolve_enrollment(self):
        _check(self.kernel.foreground_policy is self._profile)
        result = status._Enrollment.resolve(self.kernel, self.generation, self.snapshot, self.creation.arm)
        _check(self.kernel.foreground_policy is self._profile)
        return result

    def held(self, child, handle):
        """Local custody only. Never call a kernel port under the issuer fence."""
        _check(self.creator == os.getpid() and self.owner is current_thread())
        _check(self.phase == "released" and self.reap is None and not self.disposal_started)
        _check(self.creation is self._original_creation and self.creation.handle is handle)
        _check(child is self.child and child.creation_handle is handle)
        self.ack.verify(child)
        return True

    def retain_status(self, server):
        """Bind the original accepted endpoint during the single release."""
        _check(self.owner is current_thread() and self.phase == "releasing" and self.status_owner is None)
        _check(type(server) is status._ManagerStatus and server._generation is self.generation)
        _check(server._child is self.creation.process and server._arm is self.creation.arm)
        _check(server._snapshot is self.snapshot and server._bootstrap == self.bootstrap)
        _check(server._connection is not None and not server._closed and not server._querying)
        if self._profile is not None:
            _check(self._enrollment == self._resolve_enrollment())
            server.enroll(self.generation, self.snapshot, self.creation.arm, self._enrollment)
        self.status_owner, self.status_connection = server, server._connection

    def retirement_record(self, cutoff):
        """Service one authenticated request from the existing manager RPC reader."""
        server = self.status_owner
        _check(self._enrollment is not None and server is not None)
        try:
            limit = min(self.cutoff, status._number(cutoff))
            self._check_report_owner(server, limit)
            wire = server.take_report(self.status_connection, limit)
            self._check_report_owner(server, limit)
            return wire
        except BaseException:
            server._closed = True
            raise

    def serve_spend(self, wire, send):
        """CONSUMED from the original issuer reader. One staged ACK, never a later callback."""
        _check(self.owner is current_thread() and self.creator == os.getpid())
        _check(self._spend_server is None and callable(send))
        server = self._spend_server = self.status_owner
        _check(type(server) is status._ManagerStatus and server._spend is None)
        # Revalidation before staging refuses. The revoke obligation starts at staging.
        self._spend_current(server, None, revoke=False)
        staged = server.stage_spend(wire, self._now())
        self._spend_current(server, staged)
        _check(self._now() < staged.limit)
        _check(send((staged.received, staged.digest)) is True)
        # After the send: a loss revokes inside _spend_current. A deadline-only miss
        # leaves the staging as unpublished MATCHING history, with no revocation.
        self._spend_current(server, staged)
        _check(self._now() < staged.limit)
        server.publish_spend(staged)
        return True

    def spend_current(self, wire):
        """Manager-side synchronous loss observation for the published spend."""
        server = self._spend_server
        _check(type(server) is status._ManagerStatus and type(server._spend) is status._ManagerSpend)
        _check(status._spent_digest(wire) == server._spend.digest)
        self._spend_current(server, server._spend)
        return True

    def spend_held(self, wire):
        """Synchronous invalidation check without a kernel port. A loss revokes first."""
        server = self._spend_server
        _check(type(server) is status._ManagerStatus)
        # An unpublished spend refuses. Only an observed loss revokes.
        spend = server._spend
        _check(type(spend) is status._ManagerSpend and status._spent_digest(wire) == spend.digest)
        try:
            _check(self.creator == os.getpid() and self.phase == "released" and self.reap is None)
            _check(server is self.status_owner and server._connection is self.status_connection)
            _check(not server._revoked and spend is server._staged)
            _check(server._lineage is spend.lineage)
            _check(server._confirmation == (spend.lineage.connection, spend.lineage.digest, spend.lineage.nonce))
        except BaseException:
            server.revoke()
            raise
        # Without a kernel port a closed query connection cannot be classified. It refuses and
        # leaves any loss to the next observing check (R7 selection (b)).
        _check(not server._closed)
        return True

    def _spend_current(self, server, spend, revoke=True):
        # A concurrent query refuses without revoking. It is not a loss.
        _check(self.owner is current_thread() and self.creator == os.getpid() and not server._querying)
        try:
            _check(self.held(self.child, self.creation.handle))
            _check(server is self.status_owner and server is self._spend_server)
            _check(server._connection is self.status_connection and not server._revoked)
            if spend is not None:
                _check(spend is server._staged)
            # Connection and child identity, placement, policy, exclusive control and, once
            # staged, the retained confirmation, then registration: each observed fresh.
            server._losses_current(self.status_connection, server._lineage if spend is None else spend.lineage)
            _check(self.kernel.pinned_creation(self.creation.pidfd) is self.creation)
        except BaseException:
            # The permanent revoke precedes every other manager change.
            if revoke:
                server.revoke()
            raise
        # A refused or late query closed the connection without any loss above. It refuses,
        # and is never a revoke (R7 selection (b)).
        _check(not server._closed)

    def _check_report_owner(self, server, limit):
        _check(self.held(self.child, self.creation.handle) and self._now() < limit)
        self._verify_pin()
        _check(server is self.status_owner and server._connection is self.status_connection)
        _check(server._enrolled[0] is self.snapshot and server._enrolled[1] is self._enrollment)
        _check(self._enrollment == self._resolve_enrollment())
        _check(not server._closed and self._now() < limit)

    def _dispose_clock(self):
        _check(self.creator == os.getpid() and self.owner is current_thread())
        self._now()

    def dispose_unmatched(self, ledger, withdrawal):
        _check(self.owner is current_thread() and self.phase == "retired" and not self.disposal_started)
        self.disposal_started = True
        server = self.status_owner
        self.last = max(self.last, withdrawal.released_ns)
        cleanup = entry._IssuerCleanup()
        with cleanup:
            self._dispose_clock()
        with cleanup:
            _check(self.creator == os.getpid())
            _check(server._generation is self.generation and server._arm is self.creation.arm)
            _check(server._child is self.creation.process)
            # A manager that ever retained a CONFIRM is never unmatched.
            _check(server._confirmation is None and server._staged is None and server._spend is None)
            _check(server._version == ledger._version and server._lineage is status._ARMED)
            _check(server._connection is self.status_connection and not server._closed and not server._querying)
            server._closed = True
            connection, server._connection = server._connection, None
            _check(server._kernel.close_status(connection) is None)
        with cleanup:
            self._dispose_clock()
        with cleanup:
            _check(self.creator == os.getpid())
            _check(self.kernel.pinned_creation(self.creation.pidfd) is self.creation)
            _check(self.creator == os.getpid())
            _check(self.kernel.close_creation(self.creation) is None)
        with cleanup:
            self._dispose_clock()
        if cleanup.interrupted is not None:
            raise cleanup.interrupted from None
        _check(not cleanup.failed)
        self.disposed = True

    def _wait_once(self):
        creation = self.creation
        self._verify_pin()
        _check(self.creator == os.getpid() and self.creation is creation)
        result = self.kernel.waitid(os.P_PIDFD, creation.pidfd, os.WEXITED | os.WNOHANG)
        _check(self.creator == os.getpid() and self.creation is creation)
        _check(type(result) is os.waitid_result)
        _check(status._number(result.si_pid) == creation.pid)
        _check(status._number(result.si_uid) == creation.process.uid)
        _check(status._number(result.si_signo) == signal.SIGCHLD)
        code = status._number(result.si_code)
        _check(code in (os.CLD_EXITED, os.CLD_KILLED, os.CLD_DUMPED))
        if code == os.CLD_EXITED:
            status._number(result.si_status, 0, 255)
        else:
            status._number(result.si_status, 1, signal.NSIG - 1)
        return _ChildReap(self.child, creation.handle, creation.arm, creation.process.pidfs, self._now())

    def retire(self, cell, child, floor, cutoff):
        _check(self.creator == os.getpid())
        _check(self.owner is current_thread() and cell is self.snapshot.cell)
        _check(self.phase not in ("retiring", "retired"))
        released = self.phase == "released"
        self.phase = "retiring"
        if self.child is None:
            return child is None
        # Always arrange supervised shutdown, including a lost create or
        # release return. Never wait on a guessed PID or a recycled FD.
        _check(self.kernel.stop(cell, self.child.creation_handle) is True)
        _check(self.creator == os.getpid() and child is self.child and released)
        self.last = max(self.last, entry._positive_ns(floor))
        self.cutoff = min(self.cutoff, entry._positive_ns(cutoff))
        self.reap = self._wait_receipt = self._wait_once()
        self.phase = "retired"
        return True


@dataclass(frozen=True, slots=True, eq=False, repr=False)
class _ConfirmationInput:
    matched_ns: int
    peer_sha256: str
    connection_sha256: str


def _presentation_action(snapshot, display, peer, connection, raw, request):
    """Manager readback of the enrolled action, independent of the issuer command."""
    digest, number = entry._issuer_hash, entry._issuer_integer
    name, frame = entry._issuer_id, entry._issuer_frame
    _check(snapshot.origin is entry._ActionOrigin.ENROLLED_DESKTOP)
    cutoff = min(snapshot.submitted_ns + entry._ACQUISITION_NS, snapshot.authority_expiry_ns)
    return sha256(b"".join((
        entry._ActionOrigin.ENROLLED_DESKTOP.value,
        digest(snapshot.issuer_identity_sha256), number(snapshot.issuer_generation), number(snapshot.event_ordinal),
        name(snapshot.operator_id), name(snapshot.session_id), name(snapshot.seat_id),
        name(snapshot.foreground_generation), name(snapshot.boot_id), name(snapshot.resume_epoch),
        name(snapshot.currentness_epoch), name(snapshot.workspace_id), digest(snapshot.workspace_sha256),
        digest(snapshot.effective_policy_sha256), digest(snapshot.continuity_sha256),
        digest(display.render_sha256), digest(display.input_epoch_sha256), digest(peer), digest(connection),
        frame(display.intent_record), frame(raw), digest(request["request_sha256"]), digest(request["request_nonce"]),
        number(snapshot.submitted_ns), number(snapshot.authority_expiry_ns), number(cutoff),
    ))).hexdigest()


def _live_presentation(link, seal, cutoff):
    peer, enrollment, display, packet = link.presentation
    _check(link.owner is current_thread() and link.creator == os.getpid())
    _check(link.peer is peer and link.enrollment is enrollment and link.phase == "confirming")
    _check(link.display is display and seal.display is display and seal.snapshot is link.snapshot)
    _check(display.snapshot is link.snapshot and display.render_sha256 == sha256(packet).hexdigest())
    _check(enrollment.mode == "full" and enrollment.provider_filter is None)
    _check(enrollment.effective_policy_sha256 == link.snapshot.effective_policy_sha256)
    _check(packet[36:] == _render(enrollment.labels, link.snapshot.workspace_id))
    _check(type(cutoff) is int and link.clock.limit == cutoff)
    link.clock.sample(limit=cutoff)
    _check(link.phase == "confirming" and link.creator == os.getpid())


def _live_registration(link, child, match, cutoff):
    supervisor = link.supervisor
    _check(type(supervisor) is _ChildSupervisor and supervisor.owner is current_thread())
    _check(supervisor.creator == os.getpid() and supervisor.phase == "released")
    _check(child is supervisor.child and child.seal.snapshot is supervisor.snapshot)
    _check(supervisor.creation.handle is child.creation_handle)
    supervisor.ack.verify(child)
    server, creation = supervisor.status_owner, supervisor.creation
    _check(type(server) is status._ManagerStatus and server._generation is supervisor.generation)
    _check(server._arm is creation.arm and server._child is creation.process)
    _check(server._connection is supervisor.status_connection and not server._querying and not server._closed)
    _check(cutoff == min(supervisor.bootstrap, match.matched_ns + entry._MATCH_WINDOW_NS))
    _check(supervisor.generation.boot == link.snapshot.boot_id)
    _check(supervisor.generation.epoch == server._arm.epoch)
    _check(server._version == status._number(server._kernel.version))
    _check(status._digest(server._kernel.effective_policy_sha256) == link.snapshot.effective_policy_sha256)
    link.clock.sample(floor=max(supervisor.last, server._last), limit=creation.arm.expires)
    _check(supervisor.kernel.pinned_creation(creation.pidfd) is creation)
    link.clock.sample(floor=max(supervisor.last, server._last), limit=creation.arm.expires)
    server._authenticate(supervisor.status_connection)
    link.clock.sample(limit=creation.arm.expires)
    server._check_pair(status._Lineage("MATCHING", match.connection_sha256))
    link.clock.sample(limit=creation.arm.expires)
    return server


def _confirm_request(link, seal, child, match, raw, action, cutoff):
    """Reconstruct the protected action from held presentation and manager observations."""
    _live_presentation(link, seal, cutoff)
    link.quiet()
    server = _live_registration(link, child, match, cutoff)
    peer = server._kernel.control_peer_digest(server._generation, server._arm, server._child)
    link.clock.sample(limit=server._arm.expires)
    _check(status._digest(peer) == match.peer_sha256)
    request = entry._decode_wire(entry._BOOTSTRAP_REQUEST, raw)
    _check(request is not None and request["intent_record"].encode("ascii") == link.display.intent_record)
    expected = _presentation_action(link.snapshot, link.display, peer, match.connection_sha256, raw, request)
    _check(status._digest(action) == expected)
    digest, nonce = status._digest(request["request_sha256"]), status._digest(request["request_nonce"])
    link.quiet()
    _live_presentation(link, seal, cutoff)
    _check(server is _live_registration(link, child, match, cutoff))
    _check(link.phase == "confirming" and link.owner is current_thread() and link.creator == os.getpid())
    _check(seal.display is link.display and link.display is link.presentation[2])
    _check(server._connection is link.supervisor.status_connection and not server._closed)
    link.clock.sample(limit=server._arm.expires)
    server.retain_confirmation(server._arm, match.connection_sha256, digest, nonce, cutoff)
    return digest, nonce, expected



@dataclass(frozen=True, slots=True, repr=False, eq=False)
class _ForegroundPins:
    owner_instance: str
    seat: str
    endpoint: str
    boot_id: str
    resume_epoch: str
    expiry: composer._BootMoment


@dataclass(frozen=True, slots=True, repr=False, eq=False)
class _RetainedDiscovery:
    collected: StockDiscoveryConfig
    held: route.HeldOrdinaryDiscovery
    instances: tuple[DiscoveryInstance, ...]
    workspace_id: str
    workspace_sha256: str
    workspace_label: str
    pins: _ForegroundPins
    require_current: Callable[[_ForegroundPins], composer._BootMoment]


def _check_catalog(discovery, source):
    held = discovery.held
    entry._record(held, route.HeldOrdinaryDiscovery)
    _check(held.context is source.context and held.catalog is source.catalog)
    _check(discovery.collected is source.collected and discovery.instances is source.instances)
    route._validate_context(held.context)
    route._validate_display(discovery.collected, held)
    _check(held.context.placement.ui_mode is DiscoveryUiMode.FULL)
    _check(held.context.placement_digest == source.placement_digest)
    instances = discovery.instances
    _check(type(instances) is tuple and 0 < len(instances) <= MAX_PROVIDER_SLOTS)
    enabled = set()
    for item in instances:
        entry._record(item, DiscoveryInstance)
        _check(_discovery_scope_valid(item.kind, item.label))
        _check(item.enabled is True and type(item.auth_mode) is str and item.auth_mode == "subscription")
        enabled.add((item.kind, item.label))
    _check(len(enabled) == len(instances))
    _check(all((row.target.kind, row.target.label) in enabled for row in held.catalog.rows))


def _check_workspace(owner, discovery):
    snapshot = owner.snapshot
    _check(type(discovery.workspace_id) is str and discovery.workspace_id == snapshot.workspace_id)
    _check(type(discovery.workspace_sha256) is str and discovery.workspace_sha256 == snapshot.workspace_sha256)
    labels = owner.enrollment.labels
    content = _render(labels, snapshot.workspace_id)
    _check(type(discovery.workspace_label) is str and discovery.workspace_label == labels[snapshot.workspace_id])
    peer, enrollment, display, packet = owner.association.presentation
    _check(peer is owner.peer and enrollment is owner.enrollment and display is owner.association.display)
    _check(display.snapshot is snapshot and sha256(packet).hexdigest() == display.render_sha256)
    _check(packet[34:] == len(content).to_bytes(2, "big") + content)
    _check(enrollment.mode == "full" and enrollment.provider_filter is None)
    _check(enrollment.effective_policy_sha256 == snapshot.effective_policy_sha256)


@dataclass(frozen=True, slots=True, repr=False, eq=False)
class _PaneCreation:
    child: object
    master: object


@dataclass(frozen=True, slots=True, repr=False, eq=False)
class _PaneSettlement:
    creation: _PaneCreation
    reaped_child: object
    closed_master: object
    remaining_handles: tuple
    relay_live: bool


class _PaneCustody:
    """Reserve before creation. Only the original supervisor can settle a lost return."""

    def __init__(self, supervisor):
        self.supervisor = supervisor
        self.state = "borrowed"
        self.creation = self.settlement = None
        self.attempted = False

    def acquire(self, config, clock):
        _check(not self.attempted and self.state == "borrowed")
        self.attempted = True
        created = clock.observe(self.supervisor.create, self, config, clock.limit)
        entry._record(created, _PaneCreation)
        _check(self.state == "borrowed" and clock.observe(self.supervisor.creation_for, self) is created)
        _check(created.child is not None and created.master is not None and created.child is not created.master)
        self.creation = created

    @property
    def child(self):
        return self.creation.child

    @property
    def master(self):
        return self.creation.master

    def abort(self):
        _check(self.state == "borrowed")
        self.state = "uncertain"
        result = self.supervisor.abort(self)
        entry._record(result, _PaneSettlement)
        created = result.creation
        entry._record(created, _PaneCreation)
        _check(self.supervisor.creation_for(self) is created)
        _check(self.creation is None or self.creation is created)
        _check(created.child is not None and created.master is not None and created.child is not created.master)
        _check(result.reaped_child is created.child and result.closed_master is created.master)
        _check(type(result.remaining_handles) is tuple and not result.remaining_handles and result.relay_live is False)
        self.settlement = result
        self.state = "aborted"


class _PickerAuthority:
    """Independent post-entry authority. The spent acquisition clock only supplies a floor."""

    def __init__(self, owner, source):
        self.owner = owner
        self.source = source
        self.pins = pins = source.pins
        entry._record(pins, _ForegroundPins)
        snapshot = owner.snapshot
        _check(entry._opaque_id(pins.owner_instance) and entry._opaque_id(pins.endpoint))
        _check(entry._opaque_id(pins.seat) and pins.seat == snapshot.seat_id)
        _check(composer._valid_moment(pins.expiry))
        _check((pins.boot_id, pins.resume_epoch) == (snapshot.boot_id, snapshot.resume_epoch))
        _check((pins.boot_id, pins.resume_epoch) == (pins.expiry.boot_id, pins.expiry.resume_epoch))
        self.expiry = entry._positive_ns(pins.expiry.nanoseconds)
        self.last = max(owner.association.clock.last, entry._positive_ns(source.floor))
        self.limit = min(self.expiry, entry._positive_ns(owner.association.ack_ns) + 5_000_000_000)
        self.supervisor = source.supervisor
        self.original = source.original
        self.read = source.require_current
        self.busy = self.failed = False

    def _identity(self):
        owner = self.owner
        link = owner.association
        _check(not self.failed and link.phase == "picker" and link.creator == os.getpid())
        _check(link.owner is current_thread() and link.reader_claimed and owner.picker is self)
        _check(link.peer is owner.peer and link.snapshot is owner.snapshot and link.enrollment is owner.enrollment)
        _check(owner.ledger._association is link and owner.ledger._generation is owner.generation)
        _check(owner.ledger._snapshot is owner.snapshot and owner.snapshot.cell is owner.cell)
        _check(not owner.ledger._denied and owner.final_disposition is None)
        _check(owner.source is self.source and self.source.pins is self.pins)
        _check(self.source.supervisor is self.supervisor and self.original is self.source.original)
        _check(self.source.require_current is self.read)
        _check(owner.ledger._version == owner.version and owner.ledger._fence is owner.fence)

    def sample(self, pins):
        if self.busy:
            self.failed = True
        self.busy = True
        try:
            self._identity()
            _check(pins is self.pins)
            moment = self.read(pins)
            self._identity()
            stamp = composer._time_in_scope(moment, self.pins.expiry)
            _check(self.last < stamp < self.limit)
            self.last = stamp
            self.busy = False
            return moment
        finally:
            if self.busy:
                self.failed = True

    def observe(self, action, *args, **kwargs):
        self.sample(self.pins)
        result = action(*args, **kwargs)
        self.sample(self.pins)
        return result


class _PickerExchange:
    """One injected picker epoch. Only a live tokenizer cancellation can reach DONE."""

    def __init__(self, owner, pane):
        self.owner = owner
        self.clock = owner.picker
        self.peer = owner.peer
        self.pane = pane
        self.lost = False
        self.reason = "refused"
        self.epoch = self.sequence = 0
        self.f0 = self.deadline = None
        self.interaction = None

    def _live(self):
        _check(not self.lost)
        self.lost = True
        _check(self.clock.observe(self.peer.connected) is True)
        self.lost = False

    def _send(self, raw):
        self._live()
        self.lost = True
        sent = self.clock.observe(self.peer.send, raw, self.clock.limit)
        _check(type(sent) is int and sent == len(raw))
        self.lost = False
        self._live()

    def _read(self):
        self._live()
        self.lost = True
        raw = self.clock.observe(self.peer.receive, 1034, self.clock.limit)
        stamp = self.clock.last
        _check(type(raw) is bytes and 3 <= len(raw) <= 1034)
        self.lost = False
        self._live()
        _check(raw[0] == 1)
        if raw[1] == 0x16:
            _check(len(raw) == 3 and raw[2] in (1, 2, 3))
            self.reason = "invalid-user-cancel" if raw[2] == 1 else "client-cancel"
            raise entry.OrdinaryInstalledClientRefused()
        return raw, stamp

    def _phase(self, phase, limit):
        self.epoch += 1
        self._live()
        remaining = limit - self.clock.last
        _check(remaining > 0)
        self._send(pack(">BBBBIQ", 1, 0x10, phase, 0, self.epoch, remaining))

    def _reset(self, op):
        self.sequence += 1
        self._send(pack(">BBBBIIH", 1, 0x12, op, 0, self.epoch, self.sequence, 0))
        while True:
            raw, stamp = self._read()
            if raw[1] == 0x13:
                _check(len(raw) == 16)
                _, _, reserved, epoch, seq, rows, cols = unpack(">BBHIIHH", raw)
                _check(reserved == 0 and epoch == self.epoch and seq == self.sequence)
                _check(1 <= rows <= 200 and 1 <= cols <= 512)
                return stamp
            _check(op == 5)
            _check(not self._dispatch(raw, stamp, resetting=True))

    def _pane_call(self, action, *args):
        self._live()
        _check(self.pane.state == "borrowed")
        sup = self.pane.supervisor
        _check(self.clock.observe(sup.creation_for, self.pane) is self.pane.creation)
        _check(self.clock.observe(sup.alive, self.pane.child) is True)
        self._live()
        result = self.clock.observe(action, self.pane.master, *args, self.clock.limit)
        self._live()
        return result

    def _forward(self, actions):
        for action in actions:
            # No gesture recognizer is installed in the refusal proof. A
            # picker CR therefore remains a key on the inert discovery pane.
            _check(type(action) in (interaction.Forward, interaction.PickerEnter))
            data = b"\r" if type(action) is interaction.PickerEnter else action.data
            _check(type(data) is bytes and len(data) > 0)
            sent = self._pane_call(self.pane.supervisor.write, data)
            _check(type(sent) is int and sent == len(data))

    def _dispatch(self, raw, stamp, *, resetting=False):
        _check(len(raw) >= 10)
        _, tag, flags, reserved, epoch = unpack(">BBBBI", raw[:8])
        _check(reserved == 0 and epoch <= self.epoch)
        if tag == 0x15:
            _check(len(raw) == 12 and flags == 0)
            rows, cols = unpack(">HH", raw[8:])
            _check(1 <= rows <= 200 and 1 <= cols <= 512)
            if epoch == self.epoch and not resetting:
                _check(self._pane_call(self.pane.supervisor.resize, rows, cols) is None)
            return False
        _check(tag == 0x14 and flags <= 2)
        data = raw[10:]
        _check(len(data) > 0 and int.from_bytes(raw[8:10], "big") == len(data))
        _check(flags == 0 or data == (b"\r" if flags == 1 else b"\x1b"))
        if resetting:
            # A well-formed key of the cancelled epoch during EXIT_RESET. The pane is already
            # aborted: it reaches neither the tokenizer nor the pane, and it does not refuse.
            return False
        try:
            actions = self.clock.observe(self.interaction.on_input, epoch, flags, data, stamp)
        except InputRefused as refusal:
            self.clock.sample(self.clock.pins)
            _check(not resetting and refusal.reason == "cancel")
            return True
        _check(not resetting)
        self._forward(actions)
        return False

    def _relay_output(self, output_filter):
        data = self._pane_call(self.pane.supervisor.read, 65536)
        _check(type(data) is bytes and 0 < len(data) <= 65536)
        safe = self.clock.observe(output_filter.feed, data)
        _check(type(safe) is bytes)
        for start in range(0, len(safe), 16384):
            chunk = safe[start:start + 16384]
            self._send(pack(">BBHIH", 1, 0x11, 0, self.epoch, len(chunk)) + chunk)

    def _expire(self):
        # A cursor key or a terminal report can straddle the Esc timeout.
        # Feed ready records in order and re-evaluate the same tokenizer.
        empty = self.clock.observe(self.peer.empty)
        _check(type(empty) is bool)
        if not empty:
            return self._dispatch(*self._read())
        self._live()
        actions = self.clock.observe(self.interaction.on_expiry, self.clock.last)
        self._forward(actions)
        return False

    def _step(self, output_filter):
        self._live()
        _check(self.clock.observe(self.pane.supervisor.alive, self.pane.child) is True)
        expiry = self.clock.observe(self.interaction.next_deadline)
        until = self.deadline
        if expiry is not None:
            until = min(until, entry._positive_ns(expiry))
        self._live()
        if self.clock.last >= until:
            return self._expire()
        event = self.clock.observe(self.peer.wait, self.pane.master, until)
        self._live()
        if event == "input":
            return self._dispatch(*self._read())
        _check(event in ("timer", "output"))
        if self.clock.last >= until:
            return self._expire()
        _check(event == "output")
        self._relay_output(output_filter)
        return False

    def relay(self):
        self.f0 = self._reset(1)
        self.deadline = min(self.clock.expiry, self.f0 + 120_000_000_000)
        self.interaction = self.clock.observe(
            interaction._ForegroundInteraction, epoch=1, prompt=_PROMPT, floor=self.f0)
        output_filter = self.clock.observe(output.output_filter_for, output.PICKER)
        _check(output_filter is not None)
        self._phase(1, self.deadline)
        self.clock.limit = self.deadline
        while True:
            if self._step(output_filter):
                break
        self.reason = "tokenizer-cancel"

    def finish(self):
        _check(self.reason == "tokenizer-cancel" and self.pane.state == "aborted")
        self._reset(5)
        self.clock.limit = self.clock.expiry
        self._phase(4, self.clock.expiry)


class _RetainedForeground:
    """Issuer-local owner. Entry teardown never releases the desktop association."""

    def __init__(self, association, ledger):
        _check(type(ledger) is status._RegistrationLedger and ledger._association is association)
        _check(type(association) is _DesktopAssociation and association.phase == "started")
        _check(ledger._snapshot is association.snapshot and association.owner is current_thread())
        self.ledger = ledger
        self.association = association
        self.cell = ledger._snapshot.cell
        self.fence = ledger._fence
        _check(not association.reader_claimed)
        association.reader_claimed = True
        self.controller = ledger.controller()
        association.supervisor = ledger._supervisor
        self.retirement = None
        self.final_disposition = self.finished = self.outstanding = None
        self.peer = association.peer
        self.generation = ledger._generation
        self.version = ledger._version
        self.supervisor = ledger._supervisor
        self.snapshot = ledger._snapshot
        self.limit = min(association.clock.limit, self.snapshot.authority_expiry_ns)
        self.enrollment = association.enrollment
        self.registration = None
        self.source = None
        self.picker = self.discovery = self.pane = self.exchange = None
        self.picker_started = self.spent = False

    def take_discovery(self):
        """One protected deposit. The pre-grant refusal path has no such handoff."""
        link = self.association
        _check(link.phase == "discovery-ready" and self.picker is None and not self.spent)
        self.spent = True
        link.phase = "picker"
        _check(self.source is not None)
        self.picker = clock = _PickerAuthority(self, self.source)
        _check(clock.observe(self.peer.connected) is True)
        original = clock.observe(self.source.take, self)
        entry._record(original, _RetainedDiscovery)
        _check(original is self.source.original and original.pins is clock.pins)
        _check(original.require_current is clock.read)
        _check_workspace(self, original)
        _check_catalog(original, self.source)
        clock.sample(clock.pins)
        self.discovery = original
        return original

    def spawn_pane(self, discovery):
        _check(self.pane is None and discovery is self.discovery and discovery is not None)
        _check(self.picker.original is discovery)
        _check(self.picker.observe(self.peer.connected) is True)
        self.pane = pane = _PaneCustody(self.picker.supervisor)
        pane.acquire(discovery.collected, self.picker)
        return pane

    def run_picker(self):
        """Injected refusal proof only. No route, prepare, submit or final authority."""
        _check(self.association.creator == os.getpid() and self.association.owner is current_thread())
        _check(not self.picker_started and not self.spent)
        self.picker_started = True
        cleanup = entry._IssuerCleanup()
        with cleanup:
            deposit = self.take_discovery()
            pane = self.spawn_pane(deposit)
            self.exchange = _PickerExchange(self, pane)
            self.exchange.relay()
        with cleanup:
            if self.exchange is not None and self.exchange.interaction is not None:
                self.exchange.interaction.close()
        with cleanup:
            if self.pane is not None:
                self.pane.abort()
        if cleanup.interrupted is not None:
            raise cleanup.interrupted from None
        _check(not cleanup.failed and self.pane.state == "aborted")
        self.exchange.finish()
        self.association.phase = "picker-refused"
        return self.pane.settlement

    def run(self):
        """Drive this pre-grant invocation once, retaining unresolved custody."""
        link = self.association
        _check(link.owner is current_thread() and link.phase == "started")
        cleanup = entry._IssuerCleanup()
        with cleanup:
            self._run_enrolled_invocation()
        if link.phase == "reconciling":
            with cleanup:
                self.retain_entry_retirement()
        if cleanup.interrupted is not None:
            raise cleanup.interrupted from None
        if link.phase == "entry-retired" and self.ledger._ingress.empty_return:
            with cleanup:
                self._settle_unmatched()
            if cleanup.interrupted is not None:
                raise cleanup.interrupted from None
        # Neither a reaped child nor a withdrawn registration settles a session.
        raise entry.OrdinaryInstalledClientRefused()

    def _run_enrolled_invocation(self):
        """Synchronous issuer reader for the protected invocation-start handoff."""
        link = self.association
        _check(link.owner is current_thread() and link.phase == "started")
        link.phase = "dispatching"
        cleanup = entry._IssuerCleanup()
        with cleanup:
            _check(link.start == _START and link.submitted == self.ledger._snapshot.submitted_ns)
            link.quiet()
            # Separate clocks. The issuer cursor starts at or after the manager floor
            # and the controller constrains it to the original expiry at begin.
            self.controller._clock.sample(floor=link.clock.last, limit=link.clock.limit)
            link.phase = "presenting"
            self.controller.run(())
            self.ledger.serve_transfer(self.controller)
        # A failed denial must not replace an earlier interruption or
        # authorize the retirement join after a partial dispatch.
        with cleanup, self.fence:
            _check(self.ledger.deny(self.cell) is True)
            self.registration = self.ledger._ack
            link.phase = "reconciling"
        if cleanup.interrupted is not None:
            raise cleanup.interrupted from None
        raise entry.OrdinaryInstalledClientRefused()

    def retain_entry_retirement(self):
        """Join the two original local observations. Never infer session settlement."""
        ledger = self.ledger
        _check(self.association.owner is current_thread())
        _check(self.association.phase == "reconciling" and self.retirement is None)
        self.association.phase = "checking"
        supervisor = ledger._supervisor
        _check(type(supervisor) is _ChildSupervisor and supervisor.snapshot is ledger._snapshot)
        _check(supervisor.generation is ledger._generation and supervisor.phase == "retired")
        reap = supervisor.reap
        entry._record(reap, _ChildReap)
        with self.fence:
            _check(self.registration is supervisor.ack and self.registration is ledger._ack)
            _check(reap is supervisor._wait_receipt)
            _check(reap.arm is ledger._arm and reap.child is ledger._child)
            _check(reap.creation is self.registration.creation_handle)
            _check(status._pair(reap.pidfs) == reap.arm.child_pidfs)
            self.registration.verify(reap.child)
            release = ledger._withdraw_entry(self.cell, self.registration, reap)
            self.retirement = reap, release
            self.association.phase = "entry-retired"

    def _binding(self):
        self.controller._owner()
        link, ledger, child = self.association, self.ledger, self.supervisor
        self._binding_custody(link, ledger, child)
        self._binding_controller(link, ledger)

    def _binding_custody(self, link, ledger, child):
        _check(link.owner is current_thread() and link.reader_claimed and link.peer is self.peer)
        _check(link.enrollment is self.enrollment and link.snapshot is self.snapshot)
        _check(ledger._association is link and ledger._fence is self.fence and ledger._snapshot is self.snapshot)
        _check(ledger._generation is self.generation and child.generation is self.generation)
        _check(ledger._supervisor is child and child.snapshot is self.snapshot and child.phase == "retired")
        _check(child.reap is self.retirement[0] and child.ack is self.registration and child.disposed)
        _check(ledger._version == self.version and ledger._slot.fence is self.fence)
        _check(self.registration is ledger._ack and ledger._seal.display is link.display)
        _check(ledger._slot.snapshot is self.snapshot and child.creation.handle is child.reap.creation)
        _check(child.status_owner._arm is child.reap.arm and child.status_owner._generation is self.generation)
        _check(self.snapshot.cell is self.cell and self.snapshot.event_ordinal == child.reap.arm.ordinal)
        _check(child.status_owner._closed and child.status_owner._connection is None)

    def _binding_controller(self, link, ledger):
        _check(self.controller._clock is ledger._cursor and link.clock is not ledger._cursor)
        _check(self.controller._cell is self.cell)
        _check(self.controller._denied and not self.controller._active and not self.controller._pending_denial)
        _check(self.controller._transfer is None and self.controller._registration is None)
        _check(not self.controller._accepted and type(link.clock) is _ManagerClock)

    def _sample(self):
        now = entry._positive_ns(entry._boottime())
        _check(self.last <= now < self.cutoff)
        self.last = now

    def _current(self):
        self._binding()
        self.ledger.check_unmatched_end(self.retirement[1])
        self._sample()
        self.ledger.check_unmatched_end(self.retirement[1])
        self._binding()

    def _manager_current(self):
        # Same in-process protected handoff as START. The manager uses
        # its retained endpoint and placement view outside the issuer lock.
        self._binding()
        link = self.association
        _check(link.phase == "finishing" and link.request is self.final_disposition and link.reply is None)
        self._sample()
        barrier = self.supervisor.status_owner._kernel
        _check(barrier.current(self.generation) is True)
        _check(status._number(barrier.version) == self.version)
        _check(self.supervisor.status_owner._version == self.version)
        _check(status._digest(barrier.effective_policy_sha256) == self.snapshot.effective_policy_sha256)
        self._sample()
        self._binding()
        _check(link.phase == "finishing" and link.request is self.final_disposition and link.reply is None)

    def _commit_unmatched(self):
        link = self.association
        reap, withdrawal = self.retirement
        self.last = self.supervisor.last
        self.cutoff = min(self.limit, link.clock.limit, reap.arm.expires)
        with self.fence:
            self._current()
            _check(link.phase == "settling" and self.final_disposition is None and link.request is None)
            decision = _UnmatchedRefusal(self, self.generation, self.snapshot, self.registration, reap, withdrawal)
            self.final_disposition = decision
            self._current()
            link.phase = "committed"
            return decision

    def _settle_unmatched(self):
        """Only the pre-match branch has no transfer, worker, debit or publication."""
        link = self.association
        self.controller._owner()
        _check(link.phase == "entry-retired" and self.ledger._ingress.empty_return)
        link.phase = "settling"
        self.supervisor.dispose_unmatched(self.ledger, self.retirement[1])
        decision = self._commit_unmatched()
        # A lost request burns the single synchronous send just as a
        # lost reply does. Never accept delayed delivery after unwind.
        self.outstanding = decision
        try:
            reply = _finish_desktop(link, decision)
        finally:
            self.outstanding = None
        with self.fence:
            self._current()
            entry._record(reply, _Finished)
            _check(link.phase == "retired" and link.request is decision and link.reply is reply)
            _check(reply.disposition is decision and decision is self.final_disposition and self.finished is None)
            self.finished = reply
            link.phase = "finished"


@dataclass(frozen=True, slots=True, eq=False, repr=False)
class _UnmatchedRefusal:
    owner: _RetainedForeground
    generation: status._Generation
    invocation: entry._InvocationSnapshot
    registration: entry._RegistrationAck
    reap: _ChildReap
    withdrawal: status._WithdrawnRegistration


@dataclass(frozen=True, slots=True, eq=False, repr=False)
class _Finished:
    disposition: _UnmatchedRefusal
    delivered: bool


def _deliver_refusal(owner):
    owner._manager_current()
    present = owner.enrollment.current(owner.peer, owner.snapshot)
    owner._manager_current()
    if present is False:
        return False
    _check(present is True and owner.peer.empty() is True)
    owner._manager_current()
    _check(owner.enrollment.current(owner.peer, owner.snapshot) is True)
    owner._manager_current()
    sent = owner.peer.send(b"\x01\x04\x40", owner.cutoff)
    owner._manager_current()
    _check(type(sent) is int and sent == 3)
    _check(owner.enrollment.current(owner.peer, owner.snapshot) is True)
    owner._manager_current()
    _check(owner.peer.empty() is True)
    owner._manager_current()
    return True


def _finish_desktop(association, disposition):
    """Synchronous private operation. Retain ambiguity on either lost return."""
    entry._record(disposition, _UnmatchedRefusal)
    owner = disposition.owner
    owner.controller._owner()
    _check(owner.association is association and owner.final_disposition is disposition)
    _check(owner.outstanding is disposition)
    _check(disposition.generation is owner.generation and disposition.invocation is owner.snapshot)
    _check(disposition.registration is owner.registration and disposition.reap is owner.retirement[0])
    _check(disposition.withdrawal is owner.retirement[1])
    _check(association.phase == "committed" and association.request is None and association.reply is None)
    association.request = disposition
    association.phase = "finishing"
    cleanup = entry._IssuerCleanup()
    with cleanup:
        delivered = _deliver_refusal(owner)
    with cleanup:
        owner.controller._owner()
        _check(owner.peer.close() is None)
    if cleanup.interrupted is not None:
        raise cleanup.interrupted from None
    _check(not cleanup.failed)
    owner._manager_current()
    _check(association.request is disposition and association.phase == "finishing")
    association.reply = _Finished(disposition, delivered)
    association.phase = "retired"
    return association.reply
