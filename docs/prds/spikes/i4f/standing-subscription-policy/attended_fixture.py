"""Scratch-only operator flow around the existing offline v2 policy store.

Import with the repository's tests directory on PYTHONPATH. Authority state
survives reconstruction of the store and operator, within the fixture process.
"""

from contextlib import contextmanager
from dataclasses import dataclass, replace
from enum import Enum
import re
import threading
import time

from oc_providers.contracts import PROVIDERS, is_valid_instance_label
from oc_providers.standing_policy import Completion, Decision, Head, Proposal, Transaction, _control
from oc_providers.standing_policy_records import PolicyError, _TOKEN, number, require
from test_standing_policy import Assent, FakeContinuity

_DENIED = "fixture_attended_denied"
_STALE = "fixture_attended_stale"
_DISPLAY = "fixture_attended_display"
_FOREGROUND_SECONDS = 30
_RECOVERY_SECONDS = 5
_PRINTABLE = re.compile(r"[!-~]+")
_WARNING = "Once recorded, cancellation can stop waiting but cannot restore this approval."


class Outcome(Enum):
    ABSENT = "No matching approval"
    REVOKED = "Approval revoked"
    REMOVED = "Cancelled approval removed"
    ABORTED = "Cancelled before the revocation was recorded"


class Phase(Enum):
    FIRST = "first"
    SUCCESSOR = "successor"


@dataclass(frozen=True)
class Target:
    kind: str
    label: str
    placement: str

    def validate(self):
        require(type(self.kind) is str and self.kind in PROVIDERS and is_valid_instance_label(self.label)
                and type(self.placement) is str and bool(_TOKEN.fullmatch(self.placement)), _DENIED)

    def matches(self, rule):
        return (self.kind, self.label, self.placement) == (rule.kind, rule.label, rule.placement)


def render_target(target, models, revision):
    fields = target.kind, target.label, target.placement, *models
    require(number(revision, 0) and all(type(value) is str and _PRINTABLE.fullmatch(value) for value in fields),
            _DISPLAY)
    return f"{target.kind}/{target.label} {target.placement} {', '.join(models)} revision {revision}\n{_WARNING}"


@dataclass(frozen=True)
class OperationRef:
    binding: object
    operation: int


@dataclass(frozen=True)
class Foreground:
    binding: object
    proposal: Proposal
    deadline: float
    nonce: object
    operation: OperationRef | None = None
    version: int | None = None


@dataclass(frozen=True)
class Hold:
    binding: object
    operation: int
    reference: OperationRef
    version: int
    base: Head
    keys: tuple[str, ...]
    retained_digest: str
    foreground: Foreground
    first: Transaction | None = None
    first_result: Completion | None = None
    successor: Transaction | None = None


@dataclass(frozen=True)
class Terminal:
    hold: Hold
    completion: Completion | None
    outcome: Outcome


@dataclass
class _Scope:
    binding: object
    deadline: float
    thread: int
    hold: Hold | None
    entry: bool = False


@dataclass
class _Writer:
    hold: Hold
    deadline: float
    phase: Phase
    thread: int
    foreground: Foreground | None = None
    transaction: Transaction | None = None


class ScratchAuthority(FakeContinuity):
    """Separate fake outer authority and exact v2 permit for this fixture."""

    def __init__(self):
        super().__init__()
        self.outer = threading.Lock()
        self.clock = time.monotonic
        self.closed_foregrounds = set()
        self._foregrounds = {}
        self._attested = set()
        self._spent = set()
        self._references = {}
        self._scope = None
        self.active = None
        self._outcomes = {}
        self._committed_outcomes = {}
        self.sequence = 0
        self._writer = None
        self._accepts = set()
        self.enforced = False

    @property
    def terminal(self):
        attempt = self._references.get(self.sequence)
        return None if attempt is None else self.read_terminal(self.binding, attempt)

    def read_terminal(self, binding, attempt):
        require(type(attempt) is OperationRef and attempt.binding == binding == self.binding
                and self._references.get(attempt.operation) is attempt, _STALE)
        original = self._committed_outcomes.get(attempt.operation)
        observed = self._outcomes.get(attempt.operation)
        if original is None and observed is None:
            return None
        require(original is not None and type(observed) is Terminal and observed == original
                and original.hold.reference is attempt and observed.hold.reference is attempt, _STALE)
        return original

    @contextmanager
    def window(self, binding, deadline, *, allow_held=False):
        remaining = deadline - self.clock()
        require(remaining > 0 and self.outer.acquire(timeout=remaining), _DENIED)
        try:
            hold = self.current_hold(binding)
            require(allow_held or hold is None, _DENIED)
            self._scope = _Scope(binding, deadline, threading.get_ident(), hold)
            self._check_scope()
            yield
        finally:
            self._scope = None
            self.outer.release()

    def _check_scope(self):
        scope = self._scope
        if scope is None:
            raise PolicyError(_DENIED)
        require(scope.thread == threading.get_ident() and self.clock() < scope.deadline, _DENIED)
        require(self.current_hold(scope.binding) == scope.hold, _STALE)
        return scope

    def invoke(self, operation, *args, **kwargs):
        scope = self._check_scope()
        require(not scope.entry, _DENIED)
        scope.entry = True
        try:
            result = operation(*args, **kwargs)
            require(not self._check_scope().entry, _STALE)
            return result
        finally:
            scope.entry = False

    @contextmanager
    def enter(self, binding):
        if not self.enforced:
            with super().enter(binding) as permit:
                yield permit
            return
        scope = self._check_scope()
        require(scope.binding == binding and scope.entry, _DENIED)
        scope.entry = False
        with super().enter(binding) as permit:
            self._check_scope()
            yield permit
            self._check_scope()

    def state(self):
        if self.enforced:
            self._check_scope()
        state = super().state()
        if self.enforced:
            self._check_scope()
        return state

    def current_hold(self, binding):
        require(binding is not None and binding == self.binding and self.reset is None, _STALE)
        return self.active

    def expect(self, hold):
        require(hold is not None and self.current_hold(hold.binding) == hold, _STALE)

    def register(self, proposal, deadline, *, hold=None):
        with self.lock:
            require(self.clock() < deadline, _DENIED)
            foreground = Foreground(self.binding, proposal, deadline, object(),
                                    None if hold is None else hold.reference,
                                    None if hold is None else hold.version)
            self._foregrounds[foreground.nonce] = foreground
            self.hook("foreground_registered")
            return foreground

    def attest(self, foreground):
        with self.lock:
            require(self.live(foreground) and foreground.nonce not in self._attested, _DENIED)
            self._attested.add(foreground.nonce)

    def _check_assent(self, foreground, *, unused=False):
        require(self.live(foreground) and foreground.nonce in self._attested
                and (not unused or foreground.nonce not in self._spent), _DENIED)

    def lose(self, foreground):
        with self.lock:
            require(self._foregrounds.get(foreground.nonce) is foreground, _DENIED)
            self.closed_foregrounds.add(foreground.nonce)

    def lost(self, foreground):
        with self.lock:
            return foreground.nonce in self.closed_foregrounds

    def live(self, foreground):
        return (foreground is not None and foreground.binding == self.binding
                and self._foregrounds.get(foreground.nonce) is foreground
                and not self.lost(foreground) and self.clock() < foreground.deadline)

    def create_hold(self, binding, snapshot, foreground):
        with self.lock:
            scope = self._check_scope()
            require(foreground.operation is None, _DENIED)
            require(scope.binding == binding and scope.hold is None, _DENIED)
            self._check_assent(foreground, unused=True)
            proposal = foreground.proposal
            require(snapshot.head == proposal.base and bool(proposal.affected), _STALE)
            survivors = tuple(rule for rule in snapshot.rules if rule.key not in proposal.affected)
            self.sequence += 1
            reference = OperationRef(binding, self.sequence)
            self._references[self.sequence] = reference
            self.active = Hold(binding, self.sequence, reference, 1, snapshot.head, proposal.affected,
                               _control(survivors, 0).payload_digest, foreground)
            scope.hold = self.active
            self.hook("hold_created")
            return self.active

    def transition(self, expected, **changes):
        scope = self._check_scope()
        self.expect(expected)
        self.active = replace(expected, version=expected.version + 1, **changes)
        scope.hold = self.active
        return self.active

    def release(self, hold, completion, outcome):
        scope = self._check_scope()
        self.expect(hold)
        require(self._writer is None, _DENIED)
        state = self.state()
        if completion is None:
            require(hold.first is None and state.pending is None and state.head == hold.base
                    and self.lost(hold.foreground) and outcome is Outcome.ABORTED, _STALE)
        else:
            require(state.pending is None and state.completion == completion
                    and state.head.control.payload_digest == hold.retained_digest
                    and completion.transaction == (hold.successor or hold.first), _STALE)
        self._check_scope()
        released = replace(hold, version=hold.version + 1)
        terminal = Terminal(released, completion, outcome)
        require(released.operation not in self._committed_outcomes and released.operation not in self._outcomes,
                _STALE)
        self._committed_outcomes[released.operation] = replace(terminal)
        self._outcomes[released.operation] = terminal
        self.active = None
        scope.hold = None
        self.hook("hold_released")
        recorded = self.read_terminal(released.binding, released.reference)
        require(recorded == terminal, _STALE)
        self._check_scope()
        return recorded.outcome

    @contextmanager
    def writer(self, expected, phase, *, foreground=None, transaction=None):
        scope = self._check_scope()
        self.expect(expected)
        require(self._writer is None, _DENIED)
        self._writer = _Writer(expected, scope.deadline, phase,
                               threading.get_ident(), foreground, transaction)
        try:
            yield
        finally:
            self._writer = None

    def _permitted(self, transaction=None):
        self._check_scope()
        writer = self._writer
        if writer is None:
            raise PolicyError(_DENIED)
        require(writer.thread == threading.get_ident() and self.clock() < writer.deadline, _DENIED)
        self.expect(writer.hold)
        if transaction is not None:
            require(writer.transaction == transaction, _STALE)
        return writer

    def authorize(self, proposal, assent):
        if self.enforced:
            writer = self._permitted()
            self._check_assent(writer.foreground, unused=True)
            require(writer.foreground.proposal == proposal, _DENIED)
        return super().authorize(proposal, assent)

    def begin(self, pending):
        if not self.enforced:
            return super().begin(pending)
        with self.lock:
            self.hook("before_prefix")
            writer = self._permitted()
            hold, transaction = writer.hold, pending.transaction
            self._check_assent(writer.foreground, unused=True)
            require(writer.foreground.proposal == transaction.proposal, _DENIED)
            require(self.current.pending is None and self.current.head == transaction.proposal.base, _STALE)
            require(hold.keys == transaction.proposal.affected, _STALE)
            if writer.phase is Phase.FIRST:
                require(hold.first is None and hold.base == transaction.proposal.base
                        and writer.foreground is hold.foreground, _STALE)
                writer.hold = self.transition(hold, first=transaction)
            else:
                require(hold.successor is None and hold.first_result is not None
                        and writer.foreground.operation is hold.reference
                        and writer.foreground.version == hold.version
                        and hold.first.proposal.operation == "publish" and self.lost(hold.foreground)
                        and hold.first_result.head == transaction.proposal.base
                        and transaction.proposal.operation == "revoke", _STALE)
                writer.hold = self.transition(hold, successor=transaction)
            self._spent.add(writer.foreground.nonce)
            writer.transaction = transaction
            self.current = replace(self.current, pending=pending)
            self.hook("prefix")

    def bind(self, transaction, preparation):
        if self.enforced:
            self._permitted(transaction)
        return super().bind(transaction, preparation)

    def accept(self, transaction, foreground):
        if not self.enforced:
            return super().accept(transaction, foreground)
        with self.lock:
            self.hook("before_accept")
            writer = self._permitted(transaction)
            pending = self.pending(transaction)
            self._check_assent(writer.foreground)
            require(writer.foreground.nonce in self._spent and transaction not in self._accepts
                    and foreground is self.owner and pending.decision is Decision.OPEN
                    and pending.repair is None, _DENIED)
            self._accepts.add(transaction)
            self.current = replace(self.current, pending=replace(pending, decision=Decision.ACCEPTED))
            self.hook("accepted")

    def repair(self, transaction, candidate):
        if self.enforced:
            self._permitted(transaction)
        return super().repair(transaction, candidate)

    def finish(self, subject, head, *, repaired=None):
        if self.enforced:
            self._permitted(subject)
        return super().finish(subject, head, repaired=repaired)

    def close_for_reset(self, binding, assent):
        require(not self.enforced, _DENIED)
        return super().close_for_reset(binding, assent)

    def provision(self, root, assent):
        require(not self.enforced, _DENIED)
        return super().provision(root, assent)


def _proposal(snapshot, operation, rules, keys):
    candidate = tuple(sorted(rules, key=lambda rule: rule.key))
    return Proposal(operation, snapshot.head, _control(candidate, snapshot.head.control.revision + 1), keys)


def _subtraction(snapshot, keys):
    require(bool(keys) and set(keys) <= {rule.key for rule in snapshot.rules}, _STALE)
    survivors = tuple(rule for rule in snapshot.rules if rule.key not in keys)
    return _proposal(snapshot, "revoke", survivors, keys)


class AttendedFixture:
    def __init__(self, store, authority):
        self.store = store
        self.authority = authority
        self.binding = authority.binding
        authority.enforced = True

    def use(self, request, effect):
        deadline = self.authority.clock() + _RECOVERY_SECONDS
        with self.authority.window(self.binding, deadline):
            return self.authority.invoke(self.store.synthetic_use, request, effect)

    def inspect(self):
        deadline = self.authority.clock() + _RECOVERY_SECONDS
        with self.authority.window(self.binding, deadline, allow_held=True):
            return self._snapshot()

    def _snapshot(self):
        return self.authority.invoke(self.store.snapshot)

    def _consent(self, proposal, rule, prompt, deadline, *, hold=None):
        display = render_target(Target(rule.kind, rule.label, rule.placement), rule.models,
                                proposal.base.control.revision)
        foreground = self.authority.register(proposal, deadline, hold=hold)
        try:
            accepted = prompt(display)
        except BaseException:
            self.authority.lose(foreground)
            raise
        if accepted is not True:
            self.authority.lose(foreground)
            return None
        self.authority.attest(foreground)
        return foreground

    def revoke(self, target, prompt):
        require(type(target) is Target, _DENIED)
        target.validate()
        deadline = self.authority.clock() + _FOREGROUND_SECONDS
        with self.authority.window(self.binding, deadline):
            snapshot = self._snapshot()
        matches = tuple(rule for rule in snapshot.rules if rule.set_name is None and target.matches(rule))
        if not matches:
            return Outcome.ABSENT
        require(len(matches) == 1, _DENIED)
        rule, = matches
        foreground = self._consent(_subtraction(snapshot, (rule.key,)), rule, prompt, deadline)
        if foreground is None:
            return Outcome.ABORTED
        with self.authority.window(self.binding, deadline):
            require(self._snapshot() == snapshot, _STALE)
            hold = self.authority.create_hold(self.binding, snapshot, foreground)
            completion = self._prepare(hold, Phase.FIRST, foreground)
            return self._finish(self.authority.active, completion, Outcome.REVOKED)

    def begin_cancelled_publication_scenario(self, rule):
        """Seed the reviewed synthetic predecessor under the same deny."""
        deadline = self.authority.clock() + _FOREGROUND_SECONDS
        with self.authority.window(self.binding, deadline):
            snapshot = self._snapshot()
            rules = tuple(old for old in snapshot.rules if old.key != rule.key) + (rule,)
            proposal = _proposal(snapshot, "publish", rules, (rule.key,))
            foreground = self.authority.register(proposal, deadline)
            self.authority.attest(foreground)
            hold = self.authority.create_hold(self.binding, snapshot, foreground)
            self._prepare(hold, Phase.FIRST, foreground, publication=rule)

    def _prepare(self, hold, phase, foreground, *, publication=None):
        authority = self.authority
        proposal = foreground.proposal
        assent = Assent(proposal, authority.owner)
        with authority.writer(hold, phase, foreground=foreground):
            if publication is None:
                transaction = authority.invoke(
                    self.store.prepare_revocation, proposal.base, proposal.affected, assent=assent,
                )
            else:
                transaction = authority.invoke(
                    self.store.prepare_publication, proposal.base, (publication,), assent=assent,
                )
            require(authority._permitted(transaction).phase is phase, _STALE)
            return authority.invoke(self.store.accept, transaction, foreground=authority.owner)

    def _recover_phase(self, hold, phase, transaction):
        authority = self.authority
        expected = hold.successor if phase is Phase.SUCCESSOR else hold.first
        require(transaction is not None and transaction == expected
                and (phase is Phase.SUCCESSOR or hold.successor is None), _STALE)
        state = authority.state()
        current = state.pending or state.completion
        require(current is not None and current.transaction == transaction, _STALE)
        with authority.writer(hold, phase, transaction=transaction):
            return authority.invoke(self.store.recover, transaction)

    def _finish(self, hold, completion, outcome):
        snapshot = self._snapshot()
        require(snapshot.head == completion.head and snapshot.head.control.payload_digest == hold.retained_digest
                and not any(rule.key in hold.keys for rule in snapshot.rules), _STALE)
        return self.authority.release(hold, completion, outcome)

    def _recover_held(self, hold):
        authority = self.authority
        if hold.successor is not None:
            require(hold.first_result is not None, _STALE)
            completion = self._recover_phase(hold, Phase.SUCCESSOR, hold.successor)
            return self._finish(hold, completion, Outcome.REMOVED)
        if hold.first is None:
            require(authority.lost(hold.foreground) and authority._writer is None
                    and authority.state().pending is None and self._snapshot().head == hold.base, _STALE)
            return authority.release(hold, None, Outcome.ABORTED)
        revoked = hold.first.proposal.operation == "revoke"
        require(revoked or authority.lost(hold.foreground), _DENIED)
        completion = hold.first_result or self._recover_phase(hold, Phase.FIRST, hold.first)
        if revoked:
            return self._finish(hold, completion, Outcome.REVOKED)
        snapshot = self._snapshot()
        require(snapshot.head == completion.head, _STALE)
        if not any(rule.key in hold.keys for rule in snapshot.rules):
            return self._finish(hold, completion, Outcome.REMOVED)
        if hold.first_result is None:
            hold = authority.transition(hold, first_result=completion)
        return hold, snapshot

    def recover(self, prompt, *, attempt=None):
        authority = self.authority
        deadline = authority.clock() + _RECOVERY_SECONDS
        with authority.window(self.binding, deadline, allow_held=True):
            hold = authority.current_hold(self.binding)
            if attempt is not None:
                terminal = authority.read_terminal(self.binding, attempt)
                if terminal is not None:
                    return terminal.outcome
                require(hold is not None and hold.reference is attempt, _STALE)
            require(hold is not None, _STALE)
            result = self._recover_held(hold)
        if isinstance(result, Outcome):
            return result
        hold, snapshot = result
        rules = tuple(rule for rule in snapshot.rules if rule.key in hold.keys)
        require(len(rules) == 1, _DENIED)
        foreground = self._consent(_subtraction(snapshot, hold.keys), rules[0], prompt, deadline, hold=hold)
        require(foreground is not None, _DENIED)
        with authority.window(self.binding, deadline, allow_held=True):
            authority.expect(hold)
            require(hold.successor is None and hold.first_result.head == snapshot.head
                    and self._snapshot() == snapshot, _STALE)
            completion = self._prepare(hold, Phase.SUCCESSOR, foreground)
            return self._finish(authority.active, completion, Outcome.REMOVED)
