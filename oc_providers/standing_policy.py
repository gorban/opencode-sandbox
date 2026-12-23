"""Host-only standing subscription policy v2 transaction.

This store has no default authorities. Callers must provide independently
durable continuity, identity, and observation implementations. The only
current implementations are offline test doubles. Effects run under the
policy and observation fences and are synthetic bounded local operations.
"""

from collections.abc import Callable, Iterator
from contextlib import AbstractContextManager, contextmanager
from dataclasses import asdict, dataclass, replace
from enum import Enum
import json
import os
from pathlib import Path
import secrets
from typing import Protocol, TypeVar

from .config import _parse_standing_policy_config
from .contracts import ProviderIntegrityError
from .standing_approval import _FileSnapshot
from .standing_policy_fs import (
    CONTROL, INTENT, PAYLOAD, PREPARATIONS, REPAIR_STAGING, STAGING,
    ConfigSample, Measure, ObjectIdentity, PinnedStore, Preparation, ProtectedConfig, StoreIdentity,
)
from .standing_policy_records import (
    Billing, ConfigFence, ConfigObservation, Control, Observations, PolicyError, RouteFence, RouteRule,
    canonical, decode_rules, digest, encode_rules, number, require,
)


@dataclass(frozen=True)
class Head:
    control: Control
    payload: ObjectIdentity
    control_file: ObjectIdentity


@dataclass(frozen=True)
class Proposal:
    operation: str
    base: Head
    candidate: Control
    affected: tuple[str, ...]


@dataclass(frozen=True)
class Transaction:
    proposal: Proposal
    nonce: str
    owner: str | None
    intent_digest: str


class Decision(str, Enum):
    OPEN = "open"
    CANCELLED = "cancelled"
    ACCEPTED = "accepted"


@dataclass(frozen=True)
class Pending:
    transaction: Transaction
    decision: Decision = Decision.OPEN
    preparations: tuple[Preparation, ...] = ()
    repair: Control | None = None

    def preparation(self, name: str) -> Preparation | None:
        return next((item for item in self.preparations if item.name == name), None)


@dataclass(frozen=True)
class Completion:
    transaction: Transaction
    head: Head
    repaired: bool


@dataclass(frozen=True)
class State:
    head: Head
    pending: Pending | None = None
    completion: Completion | None = None


class Permit(Protocol):
    """Registered for the whole operation, including terminal readback.

    Every mutation is durable or leaves protected ambiguity. state() verifies
    independent continuity and refuses ambiguity, including a lost begin.
    Failed operations must not allow the permit to release while still able
    to act. During an attended reset, existing permits can complete.
    """

    def state(self) -> State: ...
    def authorize(self, proposal: Proposal, assent: object) -> str:
        """Authenticate owner assent scoped to the exact base and candidate."""
        ...

    def begin(self, pending: Pending) -> None: ...
    def bind(self, transaction: Transaction, preparation: Preparation) -> None: ...

    def accept(self, transaction: Transaction, foreground: object) -> None:
        """Atomically accept the exact pending candidate against sticky owner loss/cancellation."""
        ...

    def repair(self, transaction: Transaction, candidate: Control) -> None:
        """Close the ordinary decision edge and attest an exact subtractive recovery."""
        ...

    def finish(self, transaction: Transaction, head: Head, *, repaired: bool) -> None: ...


class Provisioning(Protocol):
    root: ObjectIdentity

    def verify(self) -> None: ...
    def finish(self, binding: StoreIdentity, head: Head) -> None: ...
    def verify_finished(self, binding: StoreIdentity, head: Head) -> None: ...


class Continuity(Protocol):
    """Independent durable policy, writer-identity and reset entry authority."""

    measure: Measure

    def enter(self, binding: StoreIdentity) -> AbstractContextManager[Permit]:
        """Atomically check the exact bound incarnation is open and register a permit."""
        ...

    def provision(self, root: Path, assent: object) -> AbstractContextManager[Provisioning]:
        """Reserve a known unused root and verify permanent v1 writer compatibility.

        A reset successor also requires independently verified old retirement.
        A failed or lost provision leaves the new incarnation closed.
        """
        ...

    def close_for_reset(self, binding: StoreIdentity, assent: object) -> object:
        """Durably close entry and freeze the cohort. Return verified exact pending reset."""
        ...

    def reset_state(self, binding: StoreIdentity, assent: object) -> object:
        """Read back the authenticated reset for restart reconciliation."""
        ...

    def retire_if_drained(self, reset: object) -> bool:
        """Reconcile reset and retire only after proving the frozen cohort cannot act.

        This must be a bounded check. Release the continuity lock between
        checks so prior holders can complete and release their permits.
        """
        ...


@dataclass(frozen=True)
class _Records:
    control: _FileSnapshot | None
    payload: _FileSnapshot | None


@dataclass(frozen=True)
class _Intent:
    proposal: Proposal
    nonce: str
    owner: str | None
    base: tuple[RouteRule, ...]
    candidate: tuple[RouteRule, ...]

    def encode(self) -> bytes:
        return canonical({
            "version": 2, "proposal": asdict(self.proposal), "nonce": self.nonce, "owner": self.owner,
            "base": json.loads(encode_rules(self.base)), "candidate": json.loads(encode_rules(self.candidate)),
        })

    @property
    def transaction(self) -> Transaction:
        return Transaction(self.proposal, self.nonce, self.owner, digest(self.encode()))

    @classmethod
    def decode(cls, raw: bytes, transaction: Transaction) -> "_Intent":
        require(digest(raw) == transaction.intent_digest, "policy_intent_disagreement")
        try:
            record = json.loads(raw)
            intent = cls(transaction.proposal, transaction.nonce, transaction.owner,
                         decode_rules(canonical(record["base"])), decode_rules(canonical(record["candidate"])))
        except (TypeError, ValueError, KeyError, RecursionError):
            raise PolicyError("policy_corrupt_intent") from None
        require(raw == intent.encode()
                and _control(intent.base, intent.proposal.base.control.revision) == intent.proposal.base.control
                and _control(intent.candidate, intent.proposal.candidate.revision) == intent.proposal.candidate,
                "policy_intent_disagreement")
        return intent


def _control(rules: tuple[RouteRule, ...], revision: int) -> Control:
    return Control(revision, digest(encode_rules(rules)), not rules)


def _without(rules: tuple[RouteRule, ...], affected: tuple[str, ...]) -> tuple[RouteRule, ...]:
    return tuple(rule for rule in rules if rule.key not in affected)


@dataclass(frozen=True)
class PolicySnapshot:
    head: Head
    rules: tuple[RouteRule, ...]


@dataclass(frozen=True)
class RuleRequest:
    rule_key: str
    kind: str
    label: str
    auth_mode: str
    placement: str
    model: str
    units: int
    attempts: int

    def matches(self, rule: RouteRule) -> bool:
        return ((self.kind, self.label, self.auth_mode, self.placement)
                == (rule.kind, rule.label, rule.auth_mode, rule.placement)
                and type(self.model) is str and self.model in rule.models
                and number(self.units) and self.units <= rule.exposure.delegated_units
                and number(self.attempts) and self.attempts <= rule.exposure.upstream_attempts)


@dataclass(frozen=True)
class _Operation:
    files: PinnedStore
    permit: Permit

    def state(self) -> State:
        self.files.verify()
        state = self.permit.state()
        self.files.verify()
        return state

    def pending(self, transaction: Transaction) -> Pending:
        current = self.state()
        require(current.pending is not None and current.pending.transaction == transaction
                and current.head == transaction.proposal.base, "policy_pending_disagreement")
        return current.pending

    def check(self) -> None:
        self.state()


T = TypeVar("T")


class StandingPolicyStore:
    def __init__(self, *, root: Path, config_root: Path, config_dir: Path, sandbox: Path,
                 continuity: Continuity, observations: Observations):
        self._root = root
        self._sandbox = sandbox.resolve()
        self._continuity = continuity
        self._observations = observations
        self._config = ProtectedConfig(config_root, config_dir, self._sandbox)

    @contextmanager
    def _operation(self, *, expected_binding: StoreIdentity | None = None) -> Iterator[_Operation]:
        try:
            with PinnedStore.open(self._root, self._sandbox, self._continuity.measure) as files:
                files.verify()
                if expected_binding is not None:
                    require(
                        type(expected_binding) is StoreIdentity
                        and type(expected_binding.root) is ObjectIdentity
                        and type(expected_binding.lock) is ObjectIdentity
                        and files.binding == expected_binding,
                        "policy_store_identity_changed",
                    )
                with self._continuity.enter(files.binding) as permit:
                    operation = _Operation(files, permit)
                    operation.check()
                    yield operation
        except OSError:
            raise PolicyError("policy_storage_unavailable") from None
        except ProviderIntegrityError as error:
            if isinstance(error, PolicyError):
                raise
            raise PolicyError(error.code) from None

    def provision(self, assent: object) -> Head:
        """Initialize empty policy in a separately known unused protected root."""
        try:
            with self._continuity.provision(self._root, assent) as provisioning:
                provisioning.verify()
                with PinnedStore.open(self._root, self._sandbox, self._continuity.measure,
                                      provision_root=provisioning.root) as files:
                    def check() -> None:
                        files.verify()
                        provisioning.verify()

                    control = _control((), 0)
                    prepared = {}

                    def bind(preparation: Preparation) -> None:
                        prepared[preparation.name] = preparation.identity

                    for name, data in ((PAYLOAD, encode_rules(())), (CONTROL, control.encode())):
                        files.install(name, STAGING[name], data, check=check, bind=bind, expected_old=None)
                    expected = Head(control, prepared[STAGING[PAYLOAD]], prepared[STAGING[CONTROL]])
                    terminal = self._terminal(files, control, check=check, expected=expected)
                    check()
                    provisioning.finish(files.binding, terminal)
                    files.verify()
                    provisioning.verify_finished(files.binding, terminal)
                    files.verify()
                    return terminal
        except OSError:
            raise PolicyError("policy_storage_unavailable") from None
        except ProviderIntegrityError as error:
            if isinstance(error, PolicyError):
                raise
            raise PolicyError(error.code) from None

    def begin_reset(self, binding: StoreIdentity, assent: object) -> object:
        """Close exact old-incarnation entry independently of the local lock."""
        return self._continuity.close_for_reset(binding, assent)

    def resume_reset(self, binding: StoreIdentity, assent: object) -> object:
        return self._continuity.reset_state(binding, assent)

    def retire_reset(self, reset: object) -> bool:
        return self._continuity.retire_if_drained(reset)

    def _read_records(self, files: PinnedStore, *, sync: bool = False) -> _Records:
        return _Records(files.read(CONTROL, sync=sync), files.read(PAYLOAD, sync=sync))

    def _terminal(
        self, files: PinnedStore, control: Control, *, check: Callable[[], None], expected: Head | None = None,
    ) -> Head:
        check()
        files.absent((INTENT, *PREPARATIONS))
        records = self._read_records(files, sync=True)
        require(records.control is not None and records.control.data == control.encode()
                and records.payload is not None and digest(records.payload.data) == control.payload_digest,
                "policy_control_disagreement")
        rules = decode_rules(records.payload.data)
        require(control.no_grants == (not rules), "policy_control_disagreement")
        os.fsync(files.directory)
        result = Head(control, files.identify(PAYLOAD, records.payload), files.identify(CONTROL, records.control))
        require(expected is None or result == expected, "policy_terminal_identity_changed")
        files.absent((INTENT, *PREPARATIONS))
        check()
        return result

    def _snapshot(self, operation: _Operation) -> PolicySnapshot:
        state = operation.state()
        require(state.pending is None, "policy_pending")
        self._terminal(operation.files, state.head.control, expected=state.head, check=operation.check)
        raw = operation.files.read(PAYLOAD)
        require(raw is not None and digest(raw.data) == state.head.control.payload_digest
                and operation.files.identify(PAYLOAD, raw) == state.head.payload,
                "policy_control_disagreement")
        require(operation.state() == state, "policy_state_changed")
        return PolicySnapshot(state.head, decode_rules(raw.data))

    def snapshot(self, *, expected_binding: StoreIdentity | None = None) -> PolicySnapshot:
        """Read terminal policy for outside-lock setup, optionally requiring the exact store.

        This grants no admission.
        """
        with self._operation(expected_binding=expected_binding) as operation:
            return self._snapshot(operation)

    def _bind(self, operation: _Operation, transaction: Transaction, item: Preparation) -> None:
        pending = operation.pending(transaction)
        require(pending.preparation(item.name) is None, "policy_preparation_already_bound")
        operation.permit.bind(transaction, item)
        require(operation.pending(transaction).preparation(item.name) == item, "policy_unverified_preparation")

    def _begin(
        self, operation: _Operation, snapshot: PolicySnapshot, candidate: tuple[RouteRule, ...],
        affected: tuple[str, ...], kind: str, assent: object | None,
    ) -> Transaction:
        proposal = Proposal(kind, snapshot.head, _control(candidate, snapshot.head.control.revision + 1), affected)
        require(bool(affected), "policy_empty_transaction")
        owner = None
        if kind != "automatic":
            operation.check()
            owner = operation.permit.authorize(proposal, assent)
            require(type(owner) is str and 0 < len(owner) <= 128, "policy_unverified_owner")
        intent = _Intent(proposal, secrets.token_hex(16), owner, snapshot.rules, candidate)
        transaction = intent.transaction
        pending = Pending(transaction)
        require(self._snapshot(operation) == snapshot, "policy_state_changed")
        operation.permit.begin(pending)
        require(operation.pending(transaction) == pending, "policy_prefix_unverified")
        operation.files.install(INTENT, STAGING[INTENT], intent.encode(),
                                check=lambda: operation.pending(transaction),
                                bind=lambda prep: self._bind(operation, transaction, prep), expected_old=None)
        return transaction

    def _intent(self, operation: _Operation, pending: Pending) -> tuple[_Intent, _FileSnapshot] | None:
        raw = operation.files.read(INTENT)
        if raw is None:
            return None
        preparation = pending.preparation(STAGING[INTENT])
        require(preparation is not None and operation.files.identify(INTENT, raw) == preparation.identity,
                "policy_intent_identity_changed")
        return (_Intent.decode(raw.data, pending.transaction), raw)

    def _read_config(self, fence: ConfigFence) -> tuple[ConfigObservation, ConfigSample | None]:
        samples: list[ConfigSample | None] = []

        def read():
            require(not samples, "policy_config_observed_twice")
            samples.append(None)
            try:
                sample = self._config.read()
            except (OSError, ProviderIntegrityError):
                return None
            samples[0] = sample
            return sample.evidence

        observed = fence.observe(read)
        require(bool(samples), "policy_config_evidence_unverified")
        sample = samples[0]
        require(observed.evidence is None or (sample is not None and observed.evidence == sample.evidence),
                "policy_config_evidence_unverified")
        return observed, sample

    def _recheck_config(self, fence: ConfigFence, sample: ConfigSample) -> ConfigObservation:
        def read():
            try:
                return self._config.recheck(sample)
            except (OSError, ProviderIntegrityError):
                return None

        return fence.observe(read)

    def _config_rules(self, sample: ConfigSample, current: ConfigObservation, rules: tuple[RouteRule, ...]) -> None:
        require(current.evidence == sample.evidence, "policy_config_stale")
        instances, profiles = _parse_standing_policy_config(sample.raw.data, sandbox=self._sandbox)
        enabled = {(instance.kind, instance.label) for instance in instances
                   if instance.enabled and instance.auth_mode == "subscription"}
        selected = profiles.selected
        members = {} if selected is None else {member.provider: member.models for member in selected.members}
        for rule in rules:
            provider = (rule.kind, rule.label)
            require(current.matches(rule.config) and provider in enabled, "policy_config_route_mismatch")
            if selected is None:
                require(rule.set_name is None, "policy_config_set_mismatch")
            else:
                require(rule.set_name == selected.name and rule.declaration_digest == selected.declaration_digest
                        and set(rule.models) <= set(members.get(provider, ())), "policy_config_set_mismatch")

    @staticmethod
    def _stale_configs(current: ConfigObservation, rules: tuple[RouteRule, ...]) -> tuple[str, ...]:
        for rule in rules:
            require(current.epoch >= rule.config.epoch
                    and (current.epoch > rule.config.epoch or current.matches(rule.config)),
                    "policy_config_epoch_unverified")
        return tuple(rule.key for rule in rules if current.epoch > rule.config.epoch)

    @staticmethod
    def _stale_billing(scope: str, current: Billing, rules: tuple[RouteRule, ...]) -> tuple[str, ...]:
        require(current.scope == scope, "policy_billing_epoch_unverified")
        scoped = tuple(rule for rule in rules if rule.billing.scope == scope)
        require(all(current.epoch >= rule.billing.epoch for rule in scoped), "policy_billing_epoch_unverified")
        return tuple(rule.key for rule in scoped if current.epoch > rule.billing.epoch)

    def _route_rules(
        self, fence: RouteFence, billing: dict[str, Billing], rules: tuple[RouteRule, ...],
        *, request: RuleRequest | None,
    ) -> None:
        for rule in rules:
            registration = fence.registration(rule.kind, rule.label, rule.placement)
            require(registration is not None and registration.credential == rule.credential
                    and registration.auth_mode == rule.auth_mode
                    and registration.billing_scope == rule.billing.scope
                    and registration.exposure_scope == rule.exposure.scope
                    and set(rule.models) <= registration.qualified_models, "policy_registration_mismatch")
            current = billing[rule.billing.scope]
            require(current.scope == rule.billing.scope and current.epoch == rule.billing.epoch
                    and (request is not None or current == rule.billing)
                    and rule.consent.permits(rule.billing, current), "policy_billing_mismatch")
            exposure = fence.exposure(rule.exposure.scope)
            units, attempts = (request.units, request.attempts) if request else (
                rule.exposure.delegated_units, rule.exposure.upstream_attempts,
            )
            require(exposure is not None and exposure.permits(rule.exposure, units, attempts), "policy_exposure_denied")

    def _observed_billing(
        self, operation: _Operation, snapshot: PolicySnapshot, fence: RouteFence,
        rules: tuple[RouteRule, ...], *, pending: bool,
    ) -> dict[str, Billing]:
        billing = {}
        stale = []
        try:
            for scope in sorted({rule.billing.scope for rule in rules}):
                operation.check()
                current = fence.billing(scope)
                stale.extend(self._stale_billing(scope, current, snapshot.rules))
                billing[scope] = current
        except (OSError, ProviderIntegrityError):
            # Retain verified drift when a later scope cannot be observed.
            if not pending:
                self._automatic(operation, snapshot, tuple(sorted(stale)))
            raise
        if not pending:
            self._automatic(operation, snapshot, tuple(sorted(stale)))
        require(not stale, "policy_billing_stale")
        return billing

    def _automatic(self, operation: _Operation, snapshot: PolicySnapshot, affected: tuple[str, ...]) -> None:
        if affected:
            candidate = _without(snapshot.rules, affected)
            transaction = self._begin(operation, snapshot, candidate, affected, "automatic", None)
            self._commit(operation, transaction, candidate, repaired=False)

    @contextmanager
    def _observed(
        self, operation: _Operation, snapshot: PolicySnapshot, rules: tuple[RouteRule, ...],
        *, request: RuleRequest | None = None, pending: bool = False,
    ) -> Iterator[None]:
        operation.check()
        with self._observations.config() as fence:
            operation.check()
            current, sample = self._read_config(fence)
            stale = self._stale_configs(current, snapshot.rules)
            if not pending:
                self._automatic(operation, snapshot, stale)
            require(not stale and sample is not None, "policy_config_stale")
            self._config_rules(sample, current, rules)
            operation.check()
            with self._observations.routes(rules) as routes:
                operation.check()
                billing = self._observed_billing(operation, snapshot, routes, rules, pending=pending)
                self._route_rules(routes, billing, rules, request=request)
                if request is not None:
                    require(self._snapshot(operation) == snapshot, "policy_state_changed")
                final = self._recheck_config(fence, sample)
                stale = self._stale_configs(final, snapshot.rules)
                if not pending:
                    self._automatic(operation, snapshot, stale)
                require(not stale and final == current, "policy_config_stale")
                operation.check()
                yield

    def prepare_publication(
        self, expected: Head, rules: tuple[RouteRule, ...], *, assent: object,
    ) -> Transaction:
        """Prepare exact additions or replacements after attended scope approval."""
        encode_rules(rules)
        with self._operation() as operation:
            current = self._snapshot(operation)
            require(current.head == expected, "policy_base_changed")
            updated = {rule.key: rule for rule in current.rules}
            affected = tuple(rule.key for rule in rules if updated.get(rule.key) != rule)
            updated.update((rule.key, rule) for rule in rules)
            candidate = tuple(updated[key] for key in sorted(updated))
            with self._observed(operation, current, rules):
                return self._begin(operation, current, candidate, affected, "publish", assent)

    def prepare_revocation(
        self, expected: Head, keys: tuple[str, ...], *, assent: object,
    ) -> Transaction:
        """Prepare exact removal independently of every route observation."""
        with self._operation() as operation:
            current = self._snapshot(operation)
            require(current.head == expected and keys == tuple(sorted(set(keys)))
                    and set(keys) <= {rule.key for rule in current.rules}, "policy_base_changed")
            return self._begin(operation, current, _without(current.rules, keys), keys, "revoke", assent)

    def accept(self, transaction: Transaction, *, foreground: object) -> Completion:
        with self._operation() as operation:
            pending = operation.pending(transaction)
            entry = self._intent(operation, pending)
            require(entry is not None and pending.repair is None, "policy_pending_disagreement")
            intent, _ = entry
            if transaction.proposal.operation == "publish":
                changed = tuple(rule for rule in intent.candidate if rule.key in transaction.proposal.affected)
                with self._observed(operation, PolicySnapshot(transaction.proposal.base, intent.base), changed,
                                    pending=True):
                    return self._accept(operation, transaction, intent.candidate, foreground)
            require(transaction.proposal.operation == "revoke", "policy_decision_not_attended")
            return self._accept(operation, transaction, intent.candidate, foreground)

    def _accept(
        self, operation: _Operation, transaction: Transaction, candidate: tuple[RouteRule, ...], foreground: object,
    ) -> Completion:
        pending = operation.pending(transaction)
        require(pending.decision is Decision.OPEN and pending.repair is None, "policy_decision_closed")
        entry = self._intent(operation, pending)
        require(entry is not None and entry[0].candidate == candidate, "policy_pending_disagreement")
        operation.files.absent(PREPARATIONS)
        self._recovery_files(operation, pending)
        operation.pending(transaction)
        operation.permit.accept(transaction, foreground)
        require(operation.pending(transaction).decision is Decision.ACCEPTED, "policy_decision_closed")
        return self._commit(operation, transaction, candidate, repaired=False)

    def synthetic_use(self, request: RuleRequest, effect: Callable[[], T]) -> T:
        """Perform one bounded local test effect in the verified operation fences."""
        require(type(request) is RuleRequest, "policy_invalid_request")
        with self._operation() as operation:
            current = self._snapshot(operation)
            rule = next((item for item in current.rules if item.key == request.rule_key), None)
            require(rule is not None and request.matches(rule), "policy_route_denied")
            with self._observed(operation, current, (rule,), request=request):
                result = effect()
                require(self._snapshot(operation) == current, "policy_state_changed")
                return result

    def retire_stale_config(self) -> None:
        """Observe config and retire older rules without requiring route eligibility."""
        with self._operation() as operation:
            current = self._snapshot(operation)
            operation.check()
            with self._observations.config() as fence:
                operation.check()
                observed, _ = self._read_config(fence)
                self._automatic(operation, current, self._stale_configs(observed, current.rules))

    def retire_stale_billing(self, scope: str) -> None:
        """Observe one exact scope with no config, registry or exposure dependency."""
        with self._operation() as operation:
            current = self._snapshot(operation)
            scoped = tuple(rule for rule in current.rules if rule.billing.scope == scope)
            if scoped:
                operation.check()
                with self._observations.routes(scoped) as routes:
                    operation.check()
                    affected = self._stale_billing(scope, routes.billing(scope), scoped)
                    self._automatic(operation, current, affected)

    @staticmethod
    def _bound_head(pending: Pending, control: Control, names: dict[str, str]) -> Head:
        payload = pending.preparation(names[PAYLOAD])
        control_file = pending.preparation(names[CONTROL])
        require(payload is not None and payload.data_digest == control.payload_digest
                and control_file is not None and control_file.data_digest == digest(control.encode()),
                "policy_records_unbound")
        return Head(control, payload.identity, control_file.identity)

    def _completion(
        self, operation: _Operation, transaction: Transaction, head: Head, *, repaired: bool,
    ) -> Completion:
        expected = Completion(transaction, head, repaired)
        operation.pending(transaction)
        operation.permit.finish(transaction, head, repaired=repaired)
        require(operation.state() == State(head, completion=expected), "policy_finish_unverified")
        self._terminal(operation.files, head.control, expected=head, check=operation.check)
        require(operation.state() == State(head, completion=expected), "policy_finish_unverified")
        return expected

    def _commit(
        self, operation: _Operation, transaction: Transaction, candidate: tuple[RouteRule, ...], *, repaired: bool,
    ) -> Completion:
        pending = operation.pending(transaction)
        valid = (pending.repair is not None if repaired else
                 pending.repair is None and (pending.decision is Decision.ACCEPTED
                                             or transaction.proposal.operation == "automatic"))
        require(valid, "policy_decision_closed")
        control = pending.repair if repaired else transaction.proposal.candidate
        require(_control(candidate, control.revision) == control, "policy_candidate_disagreement")
        names = REPAIR_STAGING if repaired else STAGING
        records, _ = self._recovery_files(operation, pending)
        def check() -> None:
            operation.pending(transaction)

        def bind(prep: Preparation) -> None:
            self._bind(operation, transaction, prep)
        for name, data, raw in ((PAYLOAD, encode_rules(candidate), records.payload),
                                (CONTROL, control.encode(), records.control)):
            prepared = operation.pending(transaction).preparation(names[name])
            if prepared is None:
                operation.files.install(name, names[name], data, expected_old=raw, check=check, bind=bind)
            elif raw is None or raw.data != data or operation.files.identify(name, raw) != prepared.identity:
                operation.files.replace(name, prepared, data, raw, check)
        pending = operation.pending(transaction)
        expected = self._bound_head(pending, control, names)
        installed = self._read_records(operation.files, sync=True)
        self._verify_record(operation.files, PAYLOAD, installed.payload, control.payload_digest, expected.payload)
        self._verify_record(operation.files, CONTROL, installed.control, digest(control.encode()), expected.control_file)
        check()
        os.fsync(operation.files.directory)
        entry = self._intent(operation, pending)
        if entry is not None:
            operation.files.remove(INTENT, entry[1], check)
        self._terminal(operation.files, control, check=check, expected=expected)
        return self._completion(operation, transaction, expected, repaired=repaired)

    @staticmethod
    def _matches_record(
        files: PinnedStore, name: str, raw: _FileSnapshot | None, expected_digest: str, expected_id: ObjectIdentity,
    ) -> bool:
        return raw is not None and digest(raw.data) == expected_digest and files.identify(name, raw) == expected_id

    def _verify_record(
        self, files: PinnedStore, name: str, raw: _FileSnapshot | None, expected_digest: str,
        expected_id: ObjectIdentity,
    ) -> None:
        require(self._matches_record(files, name, raw, expected_digest, expected_id), "policy_record_disagreement")

    def _match_recovery_record(
        self, operation: _Operation, pending: Pending, name: str, raw: _FileSnapshot | None,
        base_digest: str, base_id: ObjectIdentity,
    ) -> bool:
        if self._matches_record(operation.files, name, raw, base_digest, base_id):
            return True
        for names in (STAGING, REPAIR_STAGING):
            bound = pending.preparation(names[name])
            if bound is not None and self._matches_record(operation.files, name, raw, bound.data_digest, bound.identity):
                return False
        raise PolicyError("policy_recovery_record_unverified")

    def _recovery_files(self, operation: _Operation, pending: Pending) -> tuple[_Records, bool]:
        records = self._read_records(operation.files)
        base = pending.transaction.proposal.base
        payload_is_base = self._match_recovery_record(
            operation, pending, PAYLOAD, records.payload, base.control.payload_digest, base.payload,
        )
        control_is_base = self._match_recovery_record(
            operation, pending, CONTROL, records.control, digest(base.control.encode()), base.control_file,
        )
        return records, payload_is_base and control_is_base

    def _recover_terminal(self, operation: _Operation, pending: Pending) -> Completion | None:
        transaction = pending.transaction
        repaired = pending.repair is not None
        if (not repaired and pending.decision is not Decision.ACCEPTED
                and transaction.proposal.operation != "automatic"):
            return None
        names = REPAIR_STAGING if repaired else STAGING
        if any(pending.preparation(names[name]) is None for name in (PAYLOAD, CONTROL)):
            return None
        control = pending.repair if repaired else transaction.proposal.candidate
        head = self._bound_head(pending, control, names)
        records = self._read_records(operation.files)
        if (not self._matches_record(operation.files, PAYLOAD, records.payload, control.payload_digest, head.payload)
                or not self._matches_record(operation.files, CONTROL, records.control, digest(control.encode()),
                                            head.control_file)):
            return None
        self._terminal(operation.files, control, check=lambda: operation.pending(transaction), expected=head)
        return self._completion(operation, transaction, head, repaired=repaired)

    def recover(self, transaction: Transaction | None = None) -> Completion | None:
        """Verify an exact completion, or recover a proven pending transaction by subtraction."""
        with self._operation() as operation:
            state = operation.state()
            if state.pending is None:
                self._snapshot(operation)
                require(transaction is None or (state.completion is not None
                        and state.completion.transaction == transaction), "policy_completion_unknown")
                return state.completion
            pending = state.pending
            require(transaction is None or pending.transaction == transaction, "policy_pending_disagreement")
            return self._recover(operation, pending)

    def _recover_without_intent(
        self, operation: _Operation, pending: Pending, records: _Records,
        preparations: dict[str, _FileSnapshot | None],
    ) -> Completion:
        transaction = pending.transaction
        if not any(preparations.values()):
            completed = self._recover_terminal(operation, pending)
            if completed is not None:
                return completed
        # Recovery can already have replaced the base payload despite the
        # original intent never being installed. Only the independently
        # bound repair payload can authorize continuation in that case.
        require(pending.repair is not None, "policy_recovery_unresolved")
        prep = pending.preparation(REPAIR_STAGING[PAYLOAD])
        require(prep is not None and prep.data_digest == pending.repair.payload_digest,
                "policy_recovery_unresolved")
        data = preparations[prep.name]
        if data is None:
            self._verify_record(operation.files, PAYLOAD, records.payload, prep.data_digest, prep.identity)
            data = records.payload
        return self._commit(operation, transaction, decode_rules(data.data), repaired=True)

    def _recover(self, operation: _Operation, pending: Pending) -> Completion:
        transaction = pending.transaction
        entry = self._intent(operation, pending)
        preparations = {name: operation.files.inspect_preparation(name, pending.preparation(name))
                        for name in PREPARATIONS}
        records, at_base = self._recovery_files(operation, pending)
        if entry is None and not at_base:
            return self._recover_without_intent(operation, pending, records, preparations)
        if entry is None:
            bootstrap = preparations[STAGING[INTENT]]
            base = (_Intent.decode(bootstrap.data, transaction).base if bootstrap is not None
                    else decode_rules(records.payload.data))
        else:
            base = entry[0].base
        candidate = _without(base, transaction.proposal.affected)
        control = _control(candidate, transaction.proposal.candidate.revision + 1)
        if pending.repair is None:
            operation.pending(transaction)
            operation.permit.repair(transaction, control)
            require(operation.pending(transaction).repair == control, "policy_repair_unverified")
        else:
            require(pending.repair == control, "policy_repair_disagreement")
        for name in STAGING.values():
            raw = preparations[name]
            if raw is not None:
                operation.files.remove(name, raw, lambda: operation.pending(transaction))
        return self._commit(operation, transaction, candidate, repaired=True)
