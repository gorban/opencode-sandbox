"""Offline qualification of standing policy with simulated independent authorities."""

from contextlib import contextmanager, nullcontext
from dataclasses import dataclass, replace
import os
from pathlib import Path
import secrets
import tempfile
import threading
import unittest
from unittest.mock import patch

from oc_providers.config import ProviderConfigError, _parse_standing_policy_config
from oc_providers.standing_approval import _LOCK, _RECEIPT
from oc_providers.contracts import ProviderIntegrityError
from oc_providers.standing_policy import (
    Completion, Decision, Proposal, RuleRequest, StandingPolicyStore, State, Transaction, _control, _Intent,
)
from oc_providers.standing_policy_fs import (
    CONTROL, INTENT, PAYLOAD, REPAIR_STAGING, STAGING, ObjectIdentity, PinnedStore,
)
from oc_providers.standing_policy_records import (
    Billing, BillingConsent, ChargeTerms, ConfigObservation, ConfigSeal, CredentialIdentity,
    ExposureLimits, ExposureObservation, PolicyError, Registration, RouteRule, decode_rules, digest,
)


def no_op(*_):
    pass


@dataclass(frozen=True)
class Assent:
    proposal: Proposal
    actor: object


class FakeContinuity:
    """Independent atomic state machine. Store reconstruction preserves this state."""

    def __init__(self):
        self.lock = threading.RLock()
        self.identities = {}
        self.pinned = []
        self.binding = None
        self.current = None
        self.active_permits = set()
        self.allowed_roots = {}
        self.reset = None
        self.retired = set()
        self.resets = {}
        self.owner = object()
        self.hook = no_op
        self.v1_compatible = True

    def measure(self, fd):
        stat = os.fstat(fd)
        identity = (stat.st_dev, stat.st_ino)
        with self.lock:
            if identity not in self.identities:
                self.identities[identity] = secrets.token_hex(16)
                self.pinned.append(os.open(f"/proc/self/fd/{fd}", os.O_PATH | os.O_CLOEXEC))
            return ObjectIdentity("scratch-mount", *identity, self.identities[identity])

    def close(self):
        for fd in self.pinned:
            os.close(fd)

    @contextmanager
    def provision(self, root, assent):
        with self.lock:
            if self.binding is not None or not self.v1_compatible or root not in self.allowed_roots or self.allowed_roots[root][0] is not assent:
                raise PolicyError("fake_provision_denied")
            _, self.root = self.allowed_roots.pop(root)
            yield self

    def verify(self):
        if self.binding is not None:
            raise PolicyError("fake_provision_denied")

    def verify_finished(self, binding, head):
        if self.binding != binding or self.current != State(head):
            raise PolicyError("fake_provision_unverified")

    def finish(self, subject, head, *, repaired=None):
        if repaired is None:
            self.verify()
            if subject in self.retired:
                raise PolicyError("fake_rebind_retired")
            self.binding = subject
            self.current = State(head)
            self.hook("provision_finished")
            return
        with self.lock:
            pending = self.pending(subject)
            self.hook("before_finish")
            self.current = State(head, completion=Completion(pending.transaction, head, repaired))
            self.hook("finished")

    @contextmanager
    def enter(self, binding):
        self.hook("before_entry")
        with self.lock:
            if self.binding != binding or self.reset is not None:
                raise PolicyError("fake_entry_closed")
            permit = object()
            self.active_permits.add(permit)
        try:
            self.hook("entered")
            yield self
        finally:
            with self.lock:
                self.active_permits.remove(permit)

    def state(self):
        with self.lock:
            self.hook("state")
            return self.current

    def authorize(self, proposal, assent):
        if type(assent) is not Assent or assent.actor is not self.owner or assent.proposal != proposal:
            raise PolicyError("fake_owner_denied")
        return "attended-owner"

    def begin(self, pending):
        with self.lock:
            self.hook("before_prefix")
            if self.current.pending is not None or self.current.head != pending.transaction.proposal.base:
                raise PolicyError("fake_begin_denied")
            self.current = replace(self.current, pending=pending)
            self.hook("prefix")

    def pending(self, transaction):
        pending = self.current.pending
        if pending is None or pending.transaction != transaction:
            raise PolicyError("fake_wrong_transaction")
        return pending

    def bind(self, transaction, preparation):
        with self.lock:
            pending = self.pending(transaction)
            if pending.preparation(preparation.name) is not None:
                raise PolicyError("fake_preparation_reuse")
            self.current = replace(self.current,
                                   pending=replace(pending, preparations=(*pending.preparations, preparation)))
            self.hook(f"bound:{preparation.name}")

    def cancel(self, transaction):
        with self.lock:
            pending = self.pending(transaction)
            if pending.decision is Decision.ACCEPTED:
                return False
            self.current = replace(self.current, pending=replace(pending, decision=Decision.CANCELLED))
            return True

    def accept(self, transaction, foreground):
        with self.lock:
            self.hook("before_accept")
            pending = self.pending(transaction)
            if pending.decision is Decision.OPEN and foreground is self.owner and pending.repair is None:
                self.current = replace(self.current, pending=replace(pending, decision=Decision.ACCEPTED))
                self.hook("accepted")

    def repair(self, transaction, candidate):
        with self.lock:
            pending = self.pending(transaction)
            self.current = replace(self.current, pending=replace(pending, repair=candidate))
            self.hook("repair")

    def close_for_reset(self, binding, assent):
        with self.lock:
            if self.binding != binding or assent is not self.owner or self.reset is not None:
                raise PolicyError("fake_reset_denied")
            self.hook("before_reset")
            self.reset = (binding, frozenset(self.active_permits), object())
            self.resets[binding] = self.reset
            self.hook("reset_pending")
            return self.reset

    def reset_state(self, binding, assent):
        with self.lock:
            if assent is not self.owner or binding not in self.resets:
                raise PolicyError("fake_reset_unknown")
            return self.resets[binding]

    def retire_if_drained(self, reset):
        with self.lock:
            if reset[0] in self.retired and self.resets[reset[0]] == reset:
                return True
            if self.reset != reset:
                raise PolicyError("fake_wrong_reset")
            if reset[1] & self.active_permits:
                return False
            self.hook("before_retire")
            self.retired.add(reset[0])
            self.binding, self.current, self.reset = None, None, None
            self.hook("retired")
            return True


class FakeObservations:
    def __init__(self, configured):
        self.config_stamp = configured
        self.config_epoch = 1
        self.config_stale = self.config_pending = False
        self.config_reads = self.billing_reads = 0
        self.bills = {}
        self.billing_details = {}
        self.billing_pending = set()
        self.exposures = {}
        self.registrations = {}
        self.retired_credentials = set()
        self.instance_owners = {}
        self.hook = no_op
        self.fail_route = None
        self.config_denied = False

    def config(self):
        if self.config_denied:
            raise PolicyError("fake_config_unavailable")
        return nullcontext(self)

    def observe(self, read):
        if self.config_pending:
            raise PolicyError("fake_config_observation_pending")
        self.hook("before_config_begin")
        self.config_pending = True
        self.hook("config_begin")
        self.config_reads += 1
        observed = read()
        self.hook("config_measured")
        if observed != self.config_stamp and not self.config_stale:
            self.config_epoch += 1
            self.config_stale = True
        self.config_pending = False
        return ConfigObservation(self.config_epoch, None if self.config_stale else observed)

    def managed_config(self, configured):
        self.config_stamp = configured
        self.config_epoch += 1
        self.config_stale = self.config_pending = False

    def routes(self, rules):
        self.hook("routes")
        return nullcontext(self)

    def registration(self, kind, label, placement):
        if self.fail_route == "registration":
            raise PolicyError("fake_registry_unavailable")
        row = self.registrations.get((kind, label, placement))
        if row is None or row.credential in self.retired_credentials:
            return None
        owner = self.instance_owners.setdefault(row.credential.instance_id, (kind, label))
        return row if owner == (kind, label) else None

    def billing(self, scope):
        if scope in self.billing_pending or self.fail_route == "billing":
            raise PolicyError("fake_billing_unavailable")
        self.hook("before_billing_begin")
        self.billing_pending.add(scope)
        self.hook("billing_begin")
        prior = self.bills[scope]
        self.billing_reads += 1
        credit, overage = self.billing_details.get(scope, (prior.credit, prior.overage))
        known_credit, known_overage = (prior.credit if credit is None else credit,
                                      prior.overage if overage is None else overage)
        if (known_credit, known_overage) != (prior.credit, prior.overage):
            prior = Billing(scope, prior.epoch + 1, known_credit, known_overage)
            self.bills[scope] = prior
        self.billing_pending.remove(scope)
        return Billing(scope, prior.epoch, credit, overage)

    def exposure(self, scope):
        if self.fail_route == "exposure":
            raise PolicyError("fake_exposure_unavailable")
        return self.exposures.get(scope)


OPENAI_CONFIG = b'''
[providers.openai.personal]
enabled = true
auth_mode = "subscription"

[providers.claude.work]
enabled = true
auth_mode = "subscription"
'''

NAMED = b'''
[launch]
profile_set = "daily"
[profile_sets.daily]
default_provider = "openai/personal"
default_model = "model-a"
[profile_sets.daily.members]
"openai/personal" = ["model-a", "model-b"]
'''


class StandingPolicyTests(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.root = Path(scratch.name)
        self.policy = self.root / "policy"
        self.policy.mkdir(mode=0o700)
        self.config_root = self.root / "configuration"
        self.config_dir = self.config_root / "profiles"
        self.config_dir.mkdir(parents=True, mode=0o700)
        self.config_file = self.config_dir / "providers.toml"
        self.config_file.write_bytes(OPENAI_CONFIG)
        self.continuity = FakeContinuity()
        self.addCleanup(self.continuity.close)
        self.observations = FakeObservations(None)
        self.store = self.restart()
        self.observations.config_stamp = self.store._config.read().evidence
        self.effects = []

    def restart(self):
        return StandingPolicyStore(root=self.policy, config_root=self.config_root, config_dir=self.config_dir,
                                   sandbox=self.root / "sandbox", continuity=self.continuity,
                                   observations=self.observations)

    def provision(self):
        authorization = object()
        fd = os.open(self.policy, os.O_PATH | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            self.continuity.allowed_roots[self.policy] = (authorization, self.continuity.measure(fd))
        finally:
            os.close(fd)
        return self.store.provision(authorization)

    def configure(self, raw):
        self.config_file.write_bytes(raw)
        self.observations.managed_config(self.store._config.read().evidence)

    def rule(self, kind="openai", label="personal", *, scope="p", consent=None):
        epoch = self.observations.config_epoch
        sample = self.store._config.read()
        _, sets = _parse_standing_policy_config(sample.raw.data, sandbox=self.root / "sandbox")
        selected = sets.selected
        credential = CredentialIdentity(kind + "-" + label + "-instance", "account-name-fake-" + kind,
                                        "credential-lineage-fake-" + kind, 1)
        billing = Billing("billing-scope-fake-" + scope, 1, ChargeTerms("no-credit-terms-fake", False),
                          ChargeTerms("no-overage-terms-fake", False))
        exposure = ExposureLimits("exposure-scope-fake-" + scope, "tokens", "day", 10, 2, 100, 10, 2)
        rule = RouteRule(ConfigSeal(epoch, sample.evidence.digest, sample.evidence.ancestry), kind, label, credential,
                         "subscription", "qualified/full", ("model-a",), selected.name if selected else None,
                         selected.declaration_digest if selected else None, billing,
                         consent or BillingConsent(False, False, False, False), exposure)
        self.observe_rule(rule)
        return rule

    def observe_rule(self, rule):
        observations = self.observations
        observations.registrations[rule.kind, rule.label, rule.placement] = Registration(
            rule.credential, "subscription", frozenset({"model-a", "model-b"}),
            rule.billing.scope, rule.exposure.scope,
        )
        observations.bills[rule.billing.scope] = rule.billing
        observations.exposures[rule.exposure.scope] = ExposureObservation(
            rule.exposure, False, rule.exposure.requests, rule.exposure.concurrency, rule.exposure.usage,
        )

    def approve(self, *rules, store=None):
        target = store or self.store
        tx = self.prepare(*rules, store=target)
        return target.accept(tx, foreground=self.continuity.owner)

    def prepare(self, *rules, store=None):
        target = store or self.store
        existing = target.snapshot()
        new = {rule.key: rule for rule in existing.rules}
        new.update((rule.key, rule) for rule in rules)
        candidate = tuple(new[key] for key in sorted(new))
        affected = tuple(sorted(rule.key for rule in rules if rule not in existing.rules))
        proposal = Proposal("publish", existing.head, _control(candidate, existing.head.control.revision + 1),
                            affected)
        return target.prepare_publication(existing.head, tuple(sorted(rules, key=lambda rule: rule.key)),
                                          assent=Assent(proposal, self.continuity.owner))

    def removal(self, *rules, store=None):
        target = store or self.store
        existing = target.snapshot()
        keys = tuple(sorted(rule.key for rule in rules))
        candidate = tuple(rule for rule in existing.rules if rule.key not in keys)
        proposal = Proposal("revoke", existing.head, _control(candidate, existing.head.control.revision + 1), keys)
        return target.prepare_revocation(existing.head, keys, assent=Assent(proposal, self.continuity.owner))

    def request(self, rule, **kwargs):
        return replace(RuleRequest(rule.key, rule.kind, rule.label, rule.auth_mode, rule.placement, "model-a", 5, 1),
                       **kwargs)

    def use(self, rule, *, store=None, **kwargs):
        return (store or self.store).synthetic_use(self.request(rule, **kwargs), lambda: self.effects.append(rule.key))

    def deny(self, rule, *, store=None, **kwargs):
        before = len(self.effects)
        with self.assertRaises(PolicyError):
            self.use(rule, store=store, **kwargs)
        self.assertEqual(before, len(self.effects))

    def crash(self, expected):
        def hook(point):
            if point == expected:
                raise OSError("injected failure")
        return hook

    def test_v1_absent_and_no_prompt_subsequent_uses(self):
        rule = self.rule()
        (self.policy / _RECEIPT).write_text("never v2 authority")
        (self.policy / _RECEIPT).chmod(0o600)
        self.deny(rule)
        self.assertFalse((self.policy / _LOCK).exists())
        self.provision()
        self.deny(rule)
        self.approve(rule)
        stable = (self.policy / CONTROL).stat().st_ino
        self.use(rule)
        self.use(rule, store=self.restart())
        self.assertEqual(self.effects, [rule.key, rule.key])
        self.assertEqual((self.policy / CONTROL).stat().st_ino, stable)
        self.assertEqual((self.policy / _RECEIPT).read_text(), "never v2 authority")

    def test_existing_compatible_v1_lock_shared_and_incompatible_provision_denied(self):
        self.continuity.v1_compatible = False
        lock = self.policy / _LOCK
        lock.touch(mode=0o600)
        old_lock = lock.stat().st_ino
        with self.assertRaisesRegex(PolicyError, "fake_provision_denied"):
            self.provision()
        self.continuity.v1_compatible = True
        self.provision()
        self.assertEqual(lock.stat().st_ino, old_lock)

    def test_provisioning_refuses_a_replacement_of_the_authorized_unused_root(self):
        authorization = object()
        fd = os.open(self.policy, os.O_PATH | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            self.continuity.allowed_roots[self.policy] = (authorization, self.continuity.measure(fd))
        finally:
            os.close(fd)
        self.policy.rename(self.root / "old-unused-root")
        self.policy.mkdir(mode=0o700)
        with self.assertRaisesRegex(PolicyError, "policy_unverified_provision_root"):
            self.store.provision(authorization)
        self.assertFalse((self.policy / _LOCK).exists())

    def test_named_config_single_decode_and_scope(self):
        from oc_providers.config import _decode_provider_config_bytes

        self.provision()
        self.configure(OPENAI_CONFIG + NAMED)
        rule = self.rule()
        for changed in (replace(rule, set_name="other"), replace(rule, declaration_digest="a" * 64),
                        replace(rule, models=("model-a", "model-c"))):
            with self.subTest(changed=changed):
                with self.assertRaisesRegex(PolicyError, "policy_config_set_mismatch"):
                    self.prepare(changed)
        with patch("oc_providers.config._decode_provider_config_bytes", wraps=_decode_provider_config_bytes) as decode:
            transaction = self.prepare(rule)
            self.assertEqual(decode.call_count, 1)
        self.store.accept(transaction, foreground=self.continuity.owner)
        self.deny(rule, model="model-b")
        disabled_config = (OPENAI_CONFIG + NAMED).replace(b"true", b"false")
        sandbox = self.root / "sandbox"
        with self.assertRaises(ProviderConfigError):
            _parse_standing_policy_config(disabled_config, sandbox=sandbox)

    def test_schema_api_key_and_disabled_rules(self):
        self.provision()
        rule = self.rule()
        for raw in (
            b"[providers.invalid",
            OPENAI_CONFIG.replace(b"enabled = true", b"enabled = false", 1),
            OPENAI_CONFIG.replace(b"subscription", b"api_key", 1),
            OPENAI_CONFIG + b"\n[unknown]\nenabled = true",
            OPENAI_CONFIG + b"\n[launch]\nmini = 42",
        ):
            with self.subTest(raw=raw):
                self.configure(raw)
                stamp = self.observations.config_stamp
                candidate = replace(rule, config=ConfigSeal(self.observations.config_epoch,
                                                            stamp.digest, stamp.ancestry))
                with self.assertRaises(PolicyError):
                    self.prepare(candidate)
                self.assertTrue(self.store.snapshot().head.control.no_grants)

    def test_identical_bytes_managed_change_retires_config_rules(self):
        self.provision()
        rule = self.rule()
        self.approve(rule)
        self.observations.managed_config(self.observations.config_stamp)
        self.deny(rule)
        self.assertTrue(self.store.snapshot().head.control.no_grants)

    def test_lost_config_begin_prevents_mutable_read(self):
        self.provision()
        rule = self.rule()
        self.approve(rule)
        before = self.observations.config_reads
        self.observations.hook = self.crash("before_config_begin")
        self.deny(rule)
        self.assertEqual(before, self.observations.config_reads)
        self.observations.hook = self.crash("config_begin")
        self.deny(rule)
        self.assertEqual(before, self.observations.config_reads)
        self.observations.hook = no_op
        self.deny(rule, store=self.restart())

    def test_disk_config_mismatch_before_policy_prefix_is_sticky(self):
        self.provision()
        rule = self.rule()
        self.approve(rule)
        self.config_file.write_bytes(OPENAI_CONFIG + b"\n# changed\n")
        self.continuity.hook = self.crash("before_prefix")
        self.deny(rule)
        self.assertIsNone(self.continuity.current.pending)
        self.config_file.write_bytes(OPENAI_CONFIG)
        self.continuity.hook = no_op
        fresh = self.restart()
        self.deny(rule, store=fresh)
        self.assertTrue(fresh.snapshot().head.control.no_grants)

    def test_ancestor_swap_with_unmodified_file_and_restoration(self):
        self.provision()
        rule = self.rule()
        self.approve(rule)
        original = self.config_file.stat()
        # Keep the entire config directory and file. Replace only its ancestor.
        parked = self.root / "parked"
        self.config_root.rename(parked)
        self.config_root.mkdir()
        (parked / self.config_dir.name).rename(self.config_dir)
        current = self.config_file.stat()
        self.assertEqual((current.st_ino, current.st_ctime_ns, current.st_mtime_ns),
                         (original.st_ino, original.st_ctime_ns, original.st_mtime_ns))
        self.continuity.hook = self.crash("before_prefix")
        self.deny(rule)
        self.config_dir.rename(parked / self.config_dir.name)
        self.config_root.rmdir()
        parked.rename(self.config_root)
        self.continuity.hook = no_op
        self.deny(rule, store=self.restart())
        self.assertTrue(self.store.snapshot().head.control.no_grants)

    def test_ancestry_change_between_read_and_effect_is_observed_and_retired(self):
        self.provision()
        rule = self.rule()
        self.approve(rule)

        def mutate(point):
            if point == "routes":
                self.config_file.write_bytes(OPENAI_CONFIG + b"\n# observed during validation\n")

        self.observations.hook = mutate
        self.deny(rule)
        self.assertTrue(self.store.snapshot().head.control.no_grants)

    def test_policy_replacement_during_observation_has_no_effect(self):
        self.provision()
        rule = self.rule()
        self.approve(rule)

        def mutate(point):
            if point == "routes":
                payload = self.policy / PAYLOAD
                saved = self.root / "atrisk-payload"
                payload.rename(saved)
                payload.write_bytes(saved.read_bytes())
                payload.chmod(0o600)

        self.observations.hook = mutate
        self.deny(rule)

    def test_registry_identity_components_narrowing_and_old_generation(self):
        self.provision()
        rule = self.rule()
        self.approve(rule)
        key = (rule.kind, rule.label, rule.placement)
        registration = self.observations.registrations[key]
        for changed in (dict(instance_id="other-instance-fake"), dict(account_id="other-account-fake"),
                        dict(lineage_id="other-lineage-fake"), dict(generation=2)):
            with self.subTest(changed=changed):
                self.observations.registrations[key] = replace(
                    registration, credential=replace(registration.credential, **changed),
                )
                self.deny(rule)
        for changed in (dict(model="model-b"), dict(auth_mode="api_key"), dict(placement="qualified/mini"),
                        dict(units=11), dict(attempts=3), dict(units=True)):
            self.deny(rule, **changed)
        for changed in (dict(billing_scope="different-billing-scope"), dict(exposure_scope="outside-exposure-scope"),
                        dict(qualified_models=frozenset({"model-b"}))):
            self.observations.registrations[key] = replace(registration, **changed)
            self.deny(rule)
        self.observations.retired_credentials.add(rule.credential)
        self.observations.registrations[key] = registration
        self.deny(rule, store=self.restart())

    def test_credit_and_overage_require_independent_unknown_consent(self):
        self.provision()
        rule = self.rule(consent=BillingConsent(False, False, True, False))
        self.approve(rule)
        scope = rule.billing.scope
        self.observations.billing_details[scope] = None, rule.billing.overage
        self.use(rule)
        self.observations.billing_details[scope] = rule.billing.credit, None
        self.deny(rule)
        self.observations.billing_pending.add(scope)
        self.observations.billing_details[scope] = None, rule.billing.overage
        self.deny(rule)

    def test_known_terms_require_separate_attended_consent(self):
        self.provision()
        rule = self.rule(consent=BillingConsent(True, False, True, True))
        paid = ChargeTerms("provider-paid-terms-fake", True)
        rule = replace(rule, billing=replace(rule.billing, credit=paid, overage=paid))
        self.observe_rule(rule)
        with self.assertRaisesRegex(PolicyError, "policy_billing_mismatch"):
            self.prepare(rule)
        rule = replace(rule, consent=replace(rule.consent, known_overage=True))
        self.approve(rule)
        self.use(rule)

    def test_billing_change_reversion_and_unrelated_rules(self):
        self.provision()
        first = self.rule(consent=BillingConsent(False, False, True, True))
        other = self.rule("claude", "work", scope="other")
        self.approve(first, other)
        scope = first.billing.scope
        self.observations.billing_details[scope] = ChargeTerms("new-paid-credit-fake", True), first.billing.overage
        self.continuity.hook = self.crash("before_prefix")
        self.deny(first)
        self.assertIsNone(self.continuity.current.pending)
        self.observations.billing_details[scope] = first.billing.credit, first.billing.overage
        self.continuity.hook = no_op
        fresh = self.restart()
        self.deny(first, store=fresh)
        self.assertEqual(fresh.snapshot().rules, (other,))
        self.use(other, store=fresh)

    def _multiscope_billing_fault(self):
        first = self.rule(scope="a")
        later = self.rule("claude", "work", scope="z")
        self.approve(first, later)
        with_new_consent = tuple(replace(rule, consent=replace(rule.consent, unknown_credit=True))
                                 for rule in (first, later))
        return first, later, with_new_consent

    def _fail_second_scope(self, first, later):
        self.observations.billing_details[first.billing.scope] = (
            ChargeTerms("new-paid-credit-fake", True), first.billing.overage,
        )
        # Only the second scope is unavailable. The first scope publishes a newer epoch.
        self.observations.billing_pending.add(later.billing.scope)

    def test_multiscope_publication_retires_verified_drift_before_later_observer_error(self):
        self.provision()
        first, later, proposed = self._multiscope_billing_fault()
        self._fail_second_scope(first, later)
        original = self.store.snapshot()
        with self.assertRaisesRegex(PolicyError, "fake_billing_unavailable"):
            self.prepare(*proposed)

        fresh = self.restart()
        retired = fresh.snapshot()
        self.assertEqual(retired.rules, (later,))
        self.assertEqual(retired.head.control.revision, original.head.control.revision + 1)
        completion = fresh.recover()
        self.assertEqual(completion.transaction.proposal.operation, "automatic")
        self.assertEqual(completion.transaction.proposal.affected, (first.key,))
        self.deny(first, store=fresh)
        self.observations.billing_pending.remove(later.billing.scope)
        self.use(later, store=fresh)

    def test_multiscope_pending_publication_stays_held_on_later_observer_error(self):
        self.provision()
        first, later, proposed = self._multiscope_billing_fault()
        transaction = self.prepare(*proposed)
        pending = self.continuity.current
        self._fail_second_scope(first, later)
        with self.assertRaisesRegex(PolicyError, "fake_billing_unavailable"):
            self.store.accept(transaction, foreground=self.continuity.owner)
        self.assertEqual(self.continuity.current, pending)
        self.assertGreater(self.observations.bills[first.billing.scope].epoch, first.billing.epoch)
        self.deny(first, store=self.restart())
        self.deny(later, store=self.restart())

    def test_explicit_billing_retirement_without_route_observation(self):
        self.provision()
        rule = self.rule()
        self.approve(rule)
        self.observations.config_denied = True
        self.observations.fail_route = "registration"
        self.observations.billing_details[rule.billing.scope] = rule.billing.credit, ChargeTerms(
            "new-overage-terms-fake", True,
        )
        self.store.retire_stale_billing(rule.billing.scope)
        self.assertTrue(self.store.snapshot().head.control.no_grants)

    def test_lost_billing_begin_performs_no_reads_and_leaves_scope_blocked(self):
        self.provision()
        rule = self.rule(consent=BillingConsent(False, False, True, True))
        self.approve(rule)
        before = self.observations.billing_reads
        self.observations.hook = self.crash("before_billing_begin")
        self.deny(rule)
        self.assertEqual(before, self.observations.billing_reads)
        self.observations.hook = self.crash("billing_begin")
        self.deny(rule)
        self.assertEqual(before, self.observations.billing_reads)
        self.observations.hook = no_op
        self.deny(rule, store=self.restart())

    def test_owner_subtraction_independent_from_all_observers(self):
        self.provision()
        first = self.rule()
        other = self.rule("claude", "work", scope="unrelated")
        self.approve(other)
        for failure in ("config", "registration", "billing", "exposure"):
            with self.subTest(failure=failure):
                self.approve(first)
                self.observations.config_denied = failure == "config"
                self.observations.fail_route = failure
                transaction = self.removal(first)
                self.store.accept(transaction, foreground=self.continuity.owner)
                self.observations.config_denied = False
                self.observations.fail_route = None
                self.deny(first)
                self.use(other)

    def test_exposure_scope_hold_and_exhaustion(self):
        self.provision()
        one = self.rule()
        shared = self.rule("claude", "work")
        self.approve(one, shared)
        scope = one.exposure.scope
        exposure = self.observations.exposures[scope]
        for changed in (None, replace(exposure, held=True), replace(exposure, requests_remaining=0),
                        replace(exposure, concurrency_remaining=0), replace(exposure, usage_remaining=0),
                        replace(exposure, limits=replace(exposure.limits, scope="unrelated-scope-fake"))):
            self.observations.exposures[scope] = changed
            self.deny(one, store=self.restart())
            self.deny(shared, store=self.restart())
        self.observations.exposures[scope] = exposure
        self.observations.exposures["unrelated-scope-fake"] = replace(exposure, held=True)
        self.use(one)
        transaction = self.removal(shared)
        self.observations.exposures[scope] = replace(exposure, held=True, usage_remaining=4)
        self.store.accept(transaction, foreground=self.continuity.owner)
        self.deny(one, store=self.restart())
        self.assertEqual(self.observations.exposures[scope].usage_remaining, 4)

    def test_exact_owner_and_foreground(self):
        self.provision()
        rule = self.rule()
        head = self.store.snapshot().head
        with self.assertRaisesRegex(PolicyError, "fake_owner_denied"):
            self.store.prepare_publication(head, (rule,), assent=object())
        self.assertIsNone(self.continuity.current.pending)
        transaction = self.prepare(rule)
        with self.assertRaisesRegex(PolicyError, "policy_pending_disagreement"):
            self.store.accept(replace(transaction, nonce="different"), foreground=self.continuity.owner)
        with self.assertRaisesRegex(PolicyError, "policy_decision_closed"):
            self.store.accept(transaction, foreground=object())
        self.deny(rule)
        self.store.accept(transaction, foreground=self.continuity.owner)
        self.use(rule)

    def test_sticky_cancellation_before_edge_survives_response_loss_and_restart(self):
        self.provision()
        rule = self.rule()
        transaction = self.prepare(rule)

        def interrupt(point):
            if point == "before_accept":
                self.assertTrue(self.continuity.cancel(transaction))
                raise OSError("foreground response lost")

        self.continuity.hook = interrupt
        with self.assertRaises(PolicyError):
            self.store.accept(transaction, foreground=self.continuity.owner)
        self.continuity.hook = no_op
        fresh = self.restart()
        self.deny(rule, store=fresh)
        with self.assertRaisesRegex(PolicyError, "policy_decision_closed"):
            fresh.accept(transaction, foreground=self.continuity.owner)
        completion = fresh.recover(transaction)
        self.assertTrue(completion.repaired)
        self.deny(rule, store=fresh)
        self.approve(rule, store=fresh)
        self.use(rule, store=fresh)

    def test_cancellation_after_edge_requires_separate_removal(self):
        self.provision()
        rule = self.rule()
        transaction = self.prepare(rule)

        def interrupt(point):
            if point == "before_finish":
                self.assertFalse(self.continuity.cancel(transaction))
                raise OSError("foreground response lost")

        self.continuity.hook = interrupt
        with self.assertRaises(PolicyError):
            self.store.accept(transaction, foreground=self.continuity.owner)
        self.continuity.hook = no_op
        fresh = self.restart()
        self.deny(rule, store=fresh)
        completion = fresh.recover(transaction)
        self.assertFalse(completion.repaired)
        self.assertEqual(completion, self.restart().recover(transaction))
        self.use(rule, store=fresh)
        removal = self.removal(rule, store=fresh)
        fresh.accept(removal, foreground=self.continuity.owner)
        self.deny(rule, store=fresh)

    def test_mismatch_during_pending_publication_never_accepts(self):
        self.provision()
        rule = self.rule()
        transaction = self.prepare(rule)
        self.config_file.write_bytes(OPENAI_CONFIG + b"\n# after prepare\n")
        with self.assertRaises(PolicyError):
            self.store.accept(transaction, foreground=self.continuity.owner)
        self.assertIs(self.continuity.current.pending.decision, Decision.OPEN)
        self.store.recover(transaction)
        self.deny(rule)

    def test_control_payload_missing_recreated_and_rollback_denied(self):
        self.provision()
        rule = self.rule()
        self.approve(rule)
        for name in (CONTROL, PAYLOAD):
            path = self.policy / name
            saved = self.policy / "saved"
            path.rename(saved)
            self.deny(rule, store=self.restart())
            path.write_bytes(saved.read_bytes())
            path.chmod(0o600)
            self.deny(rule, store=self.restart())
            path.unlink()
            saved.rename(path)
        self.use(rule)
        old_payload = (self.policy / PAYLOAD).read_bytes()
        transaction = self.removal(rule)
        self.store.accept(transaction, foreground=self.continuity.owner)
        (self.policy / PAYLOAD).write_bytes(old_payload)
        self.deny(rule, store=self.restart())

    def test_lost_prefix_ack_and_recovery_have_exact_outcome(self):
        self.provision()
        rule = self.rule()
        self.continuity.hook = self.crash("prefix")
        with self.assertRaises(PolicyError):
            self.prepare(rule)
        transaction = self.continuity.current.pending.transaction
        self.assertFalse((self.policy / INTENT).exists())
        self.continuity.hook = no_op
        fresh = self.restart()
        self.deny(rule, store=fresh)
        terminal = fresh.recover(transaction)
        self.assertTrue(terminal.repaired)
        self.assertEqual(terminal.head.control.revision, 2)
        self.assertEqual(terminal, self.restart().recover(transaction))
        self.deny(rule, store=fresh)

    def test_lost_terminal_ack_returns_exact_completion(self):
        self.provision()
        rule = self.rule()
        transaction = self.prepare(rule)
        self.continuity.hook = self.crash("finished")
        with self.assertRaises(PolicyError) as reported:
            self.store.accept(transaction, foreground=self.continuity.owner)
        self.assertFalse(hasattr(reported.exception, "publication"))
        self.continuity.hook = no_op
        fresh = self.restart()
        completion = fresh.recover(transaction)
        self.assertFalse(completion.repaired)
        self.use(rule, store=fresh)

    def test_unowned_or_partial_preparation_keeps_hold_and_evidence(self):
        self.provision()
        rule = self.rule()
        path = self.policy / STAGING[INTENT]
        path.touch(mode=0o600)
        self.deny(rule)
        with self.assertRaises(PolicyError):
            self.store.recover()
        self.assertTrue(path.exists())
        path.unlink()

        self.continuity.hook = self.crash(f"bound:{STAGING[INTENT]}")
        with self.assertRaises(PolicyError):
            self.prepare(rule)
        self.continuity.hook = no_op
        fresh = self.restart()
        self.deny(rule, store=fresh)
        with self.assertRaisesRegex(PolicyError, "policy_unverified_preparation"):
            fresh.recover()
        self.assertEqual(path.read_bytes(), b"")

    def test_complete_bootstrap_preparation_is_removed_with_exact_provenance(self):
        self.provision()
        rule = self.rule()
        unrelated = self.policy / ".standing-deadbeef.tmp"
        unrelated.write_bytes(b"unrelated artifact")
        with patch.object(PinnedStore, "replace", side_effect=OSError("before installing verified intent")):
            with self.assertRaises(PolicyError):
                self.prepare(rule)
        fresh = self.restart()
        bootstrap = self.policy / STAGING[INTENT]
        self.assertTrue(bootstrap.exists())
        self.deny(rule, store=fresh)
        self.assertTrue(fresh.recover().repaired)
        self.assertFalse(bootstrap.exists())
        self.assertEqual(unrelated.read_bytes(), b"unrelated artifact")

    def test_displaced_matching_bootstrap_bytes_are_not_cleaned_by_name(self):
        self.provision()
        rule = self.rule()
        with patch.object(PinnedStore, "replace", side_effect=OSError("before replacing verified intent")):
            with self.assertRaises(PolicyError):
                self.prepare(rule)
        path = self.policy / STAGING[INTENT]
        saved = self.policy / "saved"
        path.rename(saved)
        path.write_bytes(saved.read_bytes())
        path.chmod(0o600)
        fresh = self.restart()
        with self.assertRaisesRegex(PolicyError, "policy_unverified_preparation"):
            fresh.recover()
        self.assertTrue(path.exists())

    def test_fsync_and_rename_interruption_boundaries_fail_closed_and_recover(self):
        self.provision()
        rule = self.rule()
        transaction = self.prepare(rule)
        fsync = os.fsync

        def fail_directory_sync(fd):
            if (self.policy / PAYLOAD).stat().st_ino != transaction.proposal.base.payload.inode:
                raise OSError("directory sync after replacement failed")
            fsync(fd)

        with patch("oc_providers.standing_policy_fs.os.fsync", side_effect=fail_directory_sync):
            with self.assertRaises(PolicyError):
                self.store.accept(transaction, foreground=self.continuity.owner)
        fresh = self.restart()
        self.deny(rule, store=fresh)
        repaired = fresh.recover(transaction)
        self.assertTrue(repaired.repaired)
        self.deny(rule, store=fresh)

    def test_recovery_resumes_exact_repair_when_original_intent_never_installed(self):
        self.provision()
        rule = self.rule()
        self.continuity.hook = self.crash("prefix")
        with self.assertRaises(PolicyError):
            self.prepare(rule)
        self.continuity.hook = no_op
        install = PinnedStore.install

        def interrupt(files, name, staging, *args, **kwargs):
            if staging == REPAIR_STAGING[CONTROL]:
                raise OSError("repair control write interrupted")
            return install(files, name, staging, *args, **kwargs)

        fresh = self.restart()
        with patch.object(PinnedStore, "install", new=interrupt):
            with self.assertRaises(PolicyError):
                fresh.recover()
        self.assertFalse((self.policy / INTENT).exists())
        self.deny(rule, store=self.restart())
        self.assertTrue(self.restart().recover().repaired)

    def test_repair_cannot_replace_base_until_exact_staging_inode_syncs(self):
        self.provision()
        rule = self.rule()
        self.continuity.hook = self.crash("prefix")
        with self.assertRaises(PolicyError):
            self.prepare(rule)
        self.continuity.hook = no_op
        transaction = self.continuity.current.pending.transaction
        base_inode = (self.policy / PAYLOAD).stat().st_ino
        staging = self.policy / REPAIR_STAGING[PAYLOAD]
        fsync = os.fsync
        faults = []

        def fail_repair_file_sync(fd):
            inode = os.fstat(fd).st_ino
            first_fault = not faults and staging.exists() and inode == staging.stat().st_ino
            if first_fault or inode in faults:
                faults.append(inode)
                raise OSError("repair payload fsync failed")
            return fsync(fd)

        with patch("oc_providers.standing_policy_fs.os.fsync", side_effect=fail_repair_file_sync):
            with patch("oc_providers.standing_policy_fs.os.replace", wraps=os.replace) as rename:
                for _ in range(2):
                    fresh = self.restart()
                    with self.assertRaisesRegex(PolicyError, "policy_storage_unavailable"):
                        fresh.recover(transaction)
                rename.assert_not_called()
        self.assertEqual(faults, [staging.stat().st_ino] * 2)
        self.assertEqual((self.policy / PAYLOAD).stat().st_ino, base_inode)
        self.deny(rule, store=self.restart())

        completed = self.restart().recover(transaction)
        self.assertTrue(completed.repaired)
        self.assertFalse(staging.exists())
        self.assertEqual((self.policy / PAYLOAD).stat().st_ino, faults[0])
        self.deny(rule, store=self.restart())

    def test_recovery_subtracts_only_affected_rules(self):
        self.provision()
        removed = self.rule()
        unaffected = self.rule("claude", "work", scope="other")
        self.approve(removed, unaffected)
        tx = self.removal(removed)
        self.continuity.cancel(tx)
        self.assertTrue(self.restart().recover(tx).repaired)
        self.deny(removed)
        self.use(unaffected)

    def _parallel(self, operation):
        finished = []
        exceptions = []

        def run():
            try:
                finished.append(operation())
            except Exception as exc:
                exceptions.append(exc)

        thread = threading.Thread(target=run)
        thread.start()
        self.addCleanup(thread.join, 5)
        return thread, finished, exceptions

    def test_replacement_lock_and_root_refuse_fresh_and_existing_callers(self):
        self.provision()
        rule = self.rule()
        self.approve(rule)
        head = self.store.snapshot().head
        for replace_root in (False, True):
            with self.subTest(replace_root=replace_root):
                ready = threading.Event()
                resume = threading.Event()
                self.addCleanup(resume.set)

                def pause(point):
                    if point == "routes":
                        ready.set()
                        if not resume.wait(4):
                            raise RuntimeError("test synchronization timed out")

                self.observations.hook = pause
                thread, _, errors = self._parallel(lambda: self.use(rule))
                self.assertTrue(ready.wait(3))
                old = self.policy if replace_root else self.policy / _LOCK
                saved = self.root / "parked"
                old.rename(saved)
                if replace_root:
                    old.mkdir(mode=0o700)
                    for name in (CONTROL, PAYLOAD):
                        (old / name).write_bytes((saved / name).read_bytes())
                        (old / name).chmod(0o600)
                    (old / _LOCK).touch(mode=0o600)
                else:
                    old.touch(mode=0o600)
                fresh = self.restart()
                self.deny(rule, store=fresh)
                actions = (
                    lambda: fresh.prepare_publication(head, (rule,), assent=object()),
                    lambda: fresh.prepare_revocation(head, (rule.key,), assent=object()),
                    fresh.recover,
                )
                for action in actions:
                    with self.assertRaisesRegex(PolicyError, "fake_entry_closed"):
                        action()
                resume.set()
                thread.join(3)
                self.assertFalse(thread.is_alive())
                self.assertIsInstance(errors[0], PolicyError)
                self.assertEqual(self.effects, [])
                if replace_root:
                    for entry in old.iterdir():
                        entry.unlink()
                    old.rmdir()
                else:
                    old.unlink()
                saved.rename(old)
                self.observations.hook = no_op
        self.use(rule)

    def test_same_numeric_inode_different_incarnation_refuses(self):
        self.provision()
        rule = self.rule()
        self.approve(rule)
        stat = (self.policy / _LOCK).stat()
        self.continuity.identities[stat.st_dev, stat.st_ino] = "different-incarnation"
        self.deny(rule, store=self.restart())
        fresh = self.restart()
        with self.assertRaisesRegex(PolicyError, "fake_entry_closed"):
            fresh.recover()

    def test_reset_closed_before_flock_or_entry_denies_resumed_callers(self):
        from oc_providers.standing_policy_fs import _flock

        for before_flock in (True, False):
            with self.subTest(before_flock=before_flock):
                self.provision()
                rule = self.rule()
                self.approve(rule)
                binding = self.continuity.binding
                ready = threading.Event()
                resume = threading.Event()
                self.addCleanup(resume.set)

                def pause():
                    ready.set()
                    if not resume.wait(4):
                        raise RuntimeError("test synchronization timed out")

                def hook(point):
                    if point == "before_entry":
                        pause()

                def pause_flock(fd):
                    pause()
                    _flock(fd)

                if not before_flock:
                    self.continuity.hook = hook
                with patch("oc_providers.standing_policy_fs._flock",
                           side_effect=pause_flock if before_flock else _flock):
                    thread, _, errors = self._parallel(lambda: self.use(rule))
                    self.assertTrue(ready.wait(3))
                    marker = self.store.begin_reset(binding, self.continuity.owner)
                    old_lock = self.policy / _LOCK
                    if before_flock:
                        parked = self.root / "parked-lock"
                        old_lock.rename(parked)
                        parked.rename(old_lock)
                    self.assertTrue(self.store.retire_reset(marker))
                    resume.set()
                    thread.join(3)
                    self.assertFalse(thread.is_alive())
                    self.assertIsInstance(errors[0], PolicyError)
                    self.assertEqual(self.effects, [])
                self.continuity.hook = no_op
                self.deny(rule, store=self.restart())
                self.policy = self.root / f"new-policy-{before_flock}"
                self.policy.mkdir(mode=0o700)
                self.store = self.restart()
        self.provision()
        self.deny(rule)

    def test_reset_waits_for_permit_that_won_entry_and_survives_interruptions(self):
        self.provision()
        rule = self.rule()
        self.approve(rule)
        old = self.continuity.binding
        ready = threading.Event()
        resume = threading.Event()
        self.addCleanup(resume.set)

        def effect():
            ready.set()
            if not resume.wait(4):
                raise RuntimeError("test synchronization timed out")
            self.effects.append(rule.key)

        thread, finished, errors = self._parallel(lambda: self.store.synthetic_use(self.request(rule), effect))
        self.assertTrue(ready.wait(3))
        self.continuity.hook = self.crash("before_reset")
        with self.assertRaises(OSError):
            self.store.begin_reset(old, self.continuity.owner)
        self.assertIsNone(self.continuity.reset)
        self.continuity.hook = self.crash("reset_pending")
        with self.assertRaises(OSError):
            self.store.begin_reset(old, self.continuity.owner)
        marker = self.restart().resume_reset(old, self.continuity.owner)
        self.continuity.hook = no_op
        self.assertFalse(self.restart().retire_reset(marker))
        resume.set()
        thread.join(3)
        self.assertEqual(errors, [])
        self.assertEqual(finished, [None])
        self.assertEqual(self.effects, [rule.key])
        self.deny(rule, store=self.restart())
        self.continuity.hook = self.crash("before_retire")
        fresh = self.restart()
        with self.assertRaises(OSError):
            fresh.retire_reset(marker)
        self.deny(rule, store=self.restart())
        self.continuity.hook = self.crash("retired")
        fresh = self.restart()
        with self.assertRaises(OSError):
            fresh.retire_reset(marker)
        self.continuity.hook = no_op
        self.assertTrue(self.restart().retire_reset(marker))
        self.deny(rule, store=self.restart())
        self.policy = self.root / "reset-successor"
        self.policy.mkdir(mode=0o700)
        self.store = self.restart()
        self.provision()
        self.deny(rule)

    def test_admission_and_revocation_serialize_in_both_orders(self):
        self.provision()
        rule = self.rule()
        self.approve(rule)
        entered = threading.Event()
        proceed = threading.Event()
        self.addCleanup(proceed.set)

        def effect():
            entered.set()
            if not proceed.wait(4):
                raise RuntimeError("test synchronization timed out")
            self.effects.append(rule.key)

        worker, _, errors = self._parallel(lambda: self.store.synthetic_use(self.request(rule), effect))
        self.assertTrue(entered.wait(3))

        def revoke():
            tx = self.removal(rule)
            return self.store.accept(tx, foreground=self.continuity.owner)

        owner, outcomes, revoke_errors = self._parallel(revoke)
        proceed.set()
        worker.join(3)
        owner.join(3)
        self.assertEqual(errors + revoke_errors, [])
        self.assertEqual(len(outcomes), 1)
        self.assertEqual(self.effects, [rule.key])
        self.deny(rule, store=self.restart())
        self.approve(rule)
        tx = self.removal(rule)
        self.deny(rule, store=self.restart())
        self.store.accept(tx, foreground=self.continuity.owner)
        self.deny(rule)


    def test_intent_at_its_digest_must_still_decode(self):
        head = self.provision()
        proposal = Proposal("publish", head, _control((), 1), ("key",))
        for raw in (b"{}", b"not json", b"[]"):
            with self.subTest(raw=raw), self.assertRaisesRegex(PolicyError, "policy_corrupt_intent"):
                _Intent.decode(raw, Transaction(proposal, "nonce", None, digest(raw)))

    def test_provisioning_reports_storage_and_integrity_failures_as_policy_errors(self):
        for error, code in ((OSError("injected"), "policy_storage_unavailable"),
                            (ProviderIntegrityError("injected_integrity"), "injected_integrity")):
            with self.subTest(code=code), patch.object(PinnedStore, "open", side_effect=error), \
                    self.assertRaises(PolicyError) as raised:
                self.provision()
            self.assertEqual(str(raised.exception), code)

    def test_an_unreadable_config_denies_and_retires_the_rule(self):
        self.provision()
        rule = self.rule()
        self.approve(rule)
        with patch.object(self.store._config, "read", side_effect=OSError("injected")):
            self.deny(rule)
        self.assertTrue(self.store.snapshot().head.control.no_grants)

    def test_explicit_config_retirement_removes_rules_for_an_older_config(self):
        self.provision()
        rule = self.rule()
        self.approve(rule)
        self.store.retire_stale_config()
        self.assertEqual(self.store.snapshot().rules, (rule,))
        self.configure(OPENAI_CONFIG + b"\n# edited\n")
        self.store.retire_stale_config()
        self.assertTrue(self.store.snapshot().head.control.no_grants)

    def test_billing_retirement_for_a_scope_without_rules_observes_nothing(self):
        self.provision()
        rule = self.rule()
        self.approve(rule)
        seen = []
        self.observations.hook = seen.append
        self.store.retire_stale_billing("billing-scope-without-rules")
        self.assertEqual((seen, self.store.snapshot().rules), ([], (rule,)))

    def test_an_unknown_payload_during_a_pending_transaction_blocks_recovery(self):
        self.provision()
        rule = self.rule()
        self.prepare(rule)
        payload = self.policy / PAYLOAD
        replacement = self.policy / "replacement"
        replacement.write_bytes(payload.read_bytes())
        replacement.chmod(0o600)
        replacement.replace(payload)
        with self.assertRaisesRegex(PolicyError, "policy_recovery_record_unverified"):
            self.restart().recover()

    def test_repair_interrupted_after_its_control_is_staged_resumes(self):
        self.provision()
        rule = self.rule()
        self.continuity.hook = self.crash("prefix")
        with self.assertRaises(PolicyError):
            self.prepare(rule)
        self.continuity.hook = no_op
        with self.interrupt_rename_of(REPAIR_STAGING[CONTROL]), self.assertRaises(PolicyError):
            self.restart().recover()
        self.assertTrue((self.policy / REPAIR_STAGING[CONTROL]).exists())
        self.assertTrue(self.restart().recover().repaired)
        self.assertFalse((self.policy / REPAIR_STAGING[CONTROL]).exists())
        self.deny(rule, store=self.restart())

    def interrupt_rename_of(self, staging):
        rename = os.replace

        def interrupt(source, target, **kwargs):
            if source == staging:
                raise OSError(f"{staging} rename interrupted")
            return rename(source, target, **kwargs)

        return patch("oc_providers.standing_policy_fs.os.replace", side_effect=interrupt)

    def accepted_with_control_rename_lost(self, rule):
        """Accept a publication whose payload was installed but whose control rename failed."""
        transaction = self.prepare(rule)
        with self.interrupt_rename_of(STAGING[CONTROL]), self.assertRaises(PolicyError):
            self.store.accept(transaction, foreground=self.continuity.owner)
        return transaction

    def test_installed_records_without_a_recorded_acceptance_are_not_completed(self):
        self.provision()
        rule = self.rule()
        transaction = self.prepare(rule)
        self.continuity.hook = self.crash("before_finish")
        with self.assertRaises(PolicyError):
            self.store.accept(transaction, foreground=self.continuity.owner)
        self.continuity.hook = no_op
        self.assertFalse((self.policy / INTENT).exists())
        current = self.continuity.current
        self.continuity.current = replace(current, pending=replace(current.pending, decision=Decision.OPEN))
        with self.assertRaisesRegex(PolicyError, "policy_recovery_unresolved"):
            self.restart().recover()
        self.deny(rule, store=self.restart())

    def test_a_lost_intent_and_lost_staged_control_leave_recovery_unresolved(self):
        self.provision()
        rule = self.rule()
        self.accepted_with_control_rename_lost(rule)
        (self.policy / INTENT).unlink()
        (self.policy / STAGING[CONTROL]).unlink()
        with self.assertRaisesRegex(PolicyError, "policy_recovery_unresolved"):
            self.restart().recover()
        self.deny(rule, store=self.restart())

    def test_a_staged_repair_payload_completes_recovery_after_the_intent_is_lost(self):
        self.provision()
        rule = self.rule()
        transaction = self.accepted_with_control_rename_lost(rule)
        with self.interrupt_rename_of(REPAIR_STAGING[PAYLOAD]), self.assertRaises(PolicyError):
            self.restart().recover(transaction)
        self.assertTrue((self.policy / REPAIR_STAGING[PAYLOAD]).exists())
        (self.policy / INTENT).unlink()
        self.assertTrue(self.restart().recover(transaction).repaired)
        self.assertFalse((self.policy / REPAIR_STAGING[PAYLOAD]).exists())
        self.deny(rule, store=self.restart())


class PolicyRecordDecodingTests(unittest.TestCase):
    def test_corrupt_rule_payloads_are_one_refusal(self):
        for raw in (b"{}", b'{"rules": [{"kind": "openai"}]}', b'{"rules": 5}', b"[" * 100_000, b"\xff"):
            with self.subTest(raw=raw[:24]), self.assertRaises(PolicyError) as caught:
                decode_rules(raw)
            self.assertEqual(str(caught.exception), "policy_corrupt_payload")
