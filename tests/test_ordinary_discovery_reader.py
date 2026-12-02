"""Exercise the reader with real protected files and simulated local authorities."""

from collections import Counter
from contextlib import contextmanager
from dataclasses import asdict, replace
import fcntl
import json
import os
from pathlib import Path
import tempfile
from threading import Event
import time
from typing import cast
import unittest
from unittest.mock import patch

from oc_providers import ordinary_discovery_config as discovery_config
from oc_providers.catalog import (
    DiscoveryBilling, DiscoveryCatalog, DiscoveryExclusion, DiscoveryExclusionReason, DiscoveryRow, DiscoveryPlacement, DiscoveryReadiness, DiscoverySuggestionStatus,
    DiscoveryTarget, DiscoveryUiMode, LaunchRefusedError,
)
from oc_providers.config import (
    ProviderConfigError, _parse_standing_policy_config, load_managed_provider_config_with_digest,
)
from oc_providers.contracts import PersistedSelection, ProviderIntegrityError, SelectionState
from oc_providers.exposure_accounting import OutstandingDebit, PoolBinding, PoolSnapshot, project_exposure
from oc_providers.ordinary_discovery_reader import (
    CanonicalScopeBinding, DiscoveryReadAuthority, OrdinaryDiscoveryReader, ProfileReadback,
)
from oc_providers.standing_approval import _LOCK
from oc_providers.standing_policy import Proposal, StandingPolicyStore, _control
from oc_providers.standing_policy_fs import ProtectedConfig, StoreIdentity
from oc_providers.standing_policy_records import (
    Billing, BillingConsent, ChargeTerms, ConfigObservation, ConfigSeal, CredentialIdentity,
    ExposureLimits, ExposureObservation, PolicyError, Registration, RouteRule, canonical, digest,
)
from tests.test_standing_policy import Assent, FakeContinuity, FakeObservations, no_op

PLACEMENT = DiscoveryPlacement(DiscoveryUiMode.FULL, "isolated-worker")
PERSONAL = DiscoveryTarget("openai", "personal")
WORK = DiscoveryTarget("openai", "work")
GOOGLE = DiscoveryTarget("google", "personal")
CLAUDE = DiscoveryTarget("claude", "work")
MODEL = "model-common"
OBSERVATION_ID = "a" * 64
OTHER_SCOPE = "other-account-scope"
PERSONAL_FILTER = "openai/personal"
BILLING_SCOPE = "shared-billing-scope"
EXPOSURE_SCOPE = "shared-exposure-scope"
UNAVAILABLE = "ordinary_discovery_unavailable"
OPENAI_PERSONAL_SCOPE = "openai--personal"
OPENAI_WORK_SCOPE = "openai--work"
GOOGLE_PERSONAL_SCOPE = "google--personal"
STOCK_REQUEST_INVALID = "invalid_stock_discovery_request"
STOCK_CATALOG_INVALID = "invalid_stock_discovery_catalog"
STOCK_CANCELLED = "stock_discovery_cancelled"
STOCK_EXPIRED = "stock_discovery_expired"
CONFIG = b"""
[providers.openai.personal]
enabled = true
auth_mode = "subscription"
[providers.openai.work]
enabled = true
auth_mode = "subscription"
[providers.openai.disabled]
enabled = false
auth_mode = "subscription"
[providers.openai.machine]
enabled = true
auth_mode = "api_key"
credential_ref = "private-machine-ref"
[providers.google.personal]
enabled = true
auth_mode = "subscription"
[providers.claude.work]
enabled = true
auth_mode = "subscription"
cli_path = "/usr/bin/claude-fixture"
[provider_defaults]
openai = "personal"
"""
DORMANT = b"""
[profile_sets.daily]
default_provider = "openai/personal"
default_model = "model-common"
[profile_sets.daily.members]
"openai/personal" = ["model-common"]
"""

SELECTED_SET = b'\n[launch]\nprofile_set = "daily"\n' + DORMANT


class LocalReadback:
    def __init__(self, *, policy, continuity, epoch):
        self.policy = policy
        self.policy_binding = continuity.binding
        self.observation_id = OBSERVATION_ID
        self.expected_epoch = epoch
        self.selection_state = PersistedSelection(SelectionState.UNSET)
        self.profiles = {}
        self.mappings = {}
        self.bills = {}
        self.exposures = {}
        self.calls = []
        self.opened_scopes = []
        self.hook = no_op
        self.mapping_epoch = 0
        self.config_transitions = 0
        self.started_config_transitions = None
        self.fail_exit = None
        self.suppress = False
        self.started_epoch = None

    @contextmanager
    def open_read(self, placement, deadline):
        self.started_epoch = self.mapping_epoch
        self.started_config_transitions = self.config_transitions
        self._event("open", placement)
        try:
            yield self
        except (Exception, KeyboardInterrupt, SystemExit):
            if not self.suppress:
                raise
        finally:
            self._event("exit", None)
            if self.fail_exit is not None:
                raise self.fail_exit

    def _event(self, name, value):
        with (self.policy / _LOCK).open("rb") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        self.calls.append((name, value))
        self.hook(name, value)

    def _check_mapping_epoch(self):
        if self.mapping_epoch != self.started_epoch:
            raise PolicyError("fixture_mapping_changed")

    def config_epoch(self):
        self._event("epoch", None)
        return self.expected_epoch

    def selection(self, kind):
        self._event("selection", kind)
        return self.selection_state

    def local_profile(self, target):
        self._event("profile", target)
        return self.profiles.get(target)

    def canonical_scopes(self, target):
        self._event("mapping", target)
        self._check_mapping_epoch()
        return self.mappings.get(target)

    def _scope(self, kind, scope, records):
        self._event(kind, scope)
        self._check_mapping_epoch()
        self.opened_scopes.append((kind, scope))
        return records[scope]

    def billing(self, scope):
        return self._scope("billing", scope, self.bills)

    def exposure(self, scope):
        return self._scope("exposure", scope, self.exposures)

    def verify_unchanged(self):
        self._event("verify", None)
        self._check_mapping_epoch()
        if self.config_transitions != self.started_config_transitions:
            raise PolicyError("fixture_config_transition")

    def values(self, name):
        return [value for called, value in self.calls if called == name]

    def scope_calls(self):
        return [(called, value) for called, value in self.calls if called in ("billing", "exposure")]

    def add_profile(self, target, registration):
        inventory = tuple(sorted(registration.qualified_models))
        self.profiles[target] = ProfileReadback(target, PLACEMENT, DiscoveryReadiness.QUALIFIED, registration, inventory)
        self.mappings[target] = CanonicalScopeBinding(
            target, PLACEMENT, OBSERVATION_ID, registration.credential,
            registration.billing_scope, registration.exposure_scope,
        )


class OrdinaryDiscoveryReaderTests(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.root = Path(scratch.name)
        self.config_root = self.root / "configuration"
        self.config_dir = self.config_root / "profiles"
        self.config_dir.mkdir(parents=True, mode=0o700)
        self.config_file = self.config_dir / "providers.toml"
        self.config_file.write_bytes(CONFIG)
        self.sandbox = self.root / "sandbox"
        self.config = ProtectedConfig(self.config_root, self.config_dir, self.sandbox)
        self.policy_dir, self.continuity, self.standing, self.store = self.provision("policy")
        epoch = ConfigObservation(self.standing.config_epoch, self.standing.config_stamp)
        self.local = LocalReadback(policy=self.policy_dir, continuity=self.continuity, epoch=epoch)
        self.reader = OrdinaryDiscoveryReader(config=self.config, policy=self.store, authority=self.local)

    def provision(self, name):
        policy = self.root / name
        policy.mkdir(mode=0o700)
        continuity = FakeContinuity()
        self.addCleanup(continuity.close)
        observations = FakeObservations(self.config.read().evidence)
        assent = object()
        fd = os.open(policy, os.O_PATH | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            continuity.allowed_roots[policy] = (assent, continuity.measure(fd))
        finally:
            os.close(fd)
        store = StandingPolicyStore(
            root=policy, config_root=self.config_root, config_dir=self.config_dir, sandbox=self.sandbox,
            continuity=continuity, observations=observations,
        )
        store.provision(assent)
        return policy, continuity, observations, store

    def configure(self, raw):
        self.config_file.write_bytes(raw)
        sample = self.config.read()
        self.standing.managed_config(sample.evidence)
        self.local.expected_epoch = ConfigObservation(self.standing.config_epoch, sample.evidence)

    def make_rule(self, target, *, route="sandbox/full/isolated-worker", models=(MODEL,)):
        epoch = self.local.expected_epoch
        seal = ConfigSeal(epoch.epoch, epoch.evidence.digest, epoch.evidence.ancestry)
        credential = CredentialIdentity(f"private-{target.kind}-{target.label}", "private-account-id", "private-lineage-id", 1)
        no_charge = ChargeTerms("private-charge-terms", False)
        billing = Billing(BILLING_SCOPE, 1, no_charge, no_charge)
        exposure = ExposureLimits(EXPOSURE_SCOPE, "tokens", "window-1", 5, 2, 20, 4, 1)
        rule = RouteRule(
            seal, target.kind, target.label, credential, "subscription", route, models, None, None,
            billing, BillingConsent(False, False, False, False), exposure,
        )
        registration = Registration(credential, "subscription", frozenset(models), billing.scope, exposure.scope)
        available = ExposureObservation(exposure, False, 5, 2, 20)
        self.standing.registrations[target.kind, target.label, route] = registration
        self.standing.bills[billing.scope] = self.local.bills[billing.scope] = billing
        self.standing.exposures[exposure.scope] = self.local.exposures[exposure.scope] = available
        self.local.add_profile(target, registration)
        return rule

    def prepare(self, *rules):
        snapshot = self.store.snapshot()
        by_key = {rule.key: rule for rule in (*snapshot.rules, *rules)}
        candidate = tuple(by_key[key] for key in sorted(by_key))
        control = _control(candidate, snapshot.head.control.revision + 1)
        proposal = Proposal("publish", snapshot.head, control, tuple(sorted(rule.key for rule in rules)))
        return self.store.prepare_publication(
            snapshot.head, tuple(sorted(rules, key=lambda rule: rule.key)),
            assent=Assent(proposal, self.continuity.owner),
        )

    def approve(self, *rules):
        transaction = self.prepare(*rules)
        self.store.accept(transaction, foreground=self.continuity.owner)

    def read(self, **options):
        return self.reader.read(**{"placement": PLACEMENT, "deadline": time.monotonic() + 10, **options})

    def assert_refusal(self, code=UNAVAILABLE, **options):
        with self.assertRaises(LaunchRefusedError) as caught:
            self.read(**options)
        self.assertEqual(caught.exception.code, code)
        self.assertNotIn("private", str(caught.exception))
        return caught.exception

    def assert_no_scope_calls(self):
        self.assertEqual(self.local.scope_calls(), [])
        self.assertEqual(self.local.opened_scopes, [])

    def install_projected_pool(self, limits, *, outstanding=(), held=False, revision=7):
        pool_limits = limits[0]
        snapshot_digest = digest(canonical([held, [asdict(debit) for debit in outstanding]]))
        binding = PoolBinding(pool_limits.scope, pool_limits.units, pool_limits.window, 2, revision, snapshot_digest)
        snapshot = PoolSnapshot(binding, (), outstanding, held)

        def observe(name, scope):
            if (name, scope) == ("exposure", pool_limits.scope):
                self.local.exposures[scope] = project_exposure(
                    pool_limits, expected=binding, rule_limits=limits, snapshot=snapshot,
                )

        self.local.hook = observe

    def test_projection_supplies_one_debited_shared_scope_to_both_aliases(self):
        personal, work = self.make_rule(PERSONAL), self.make_rule(WORK)
        self.approve(personal, work)
        for target in GOOGLE, CLAUDE:
            self.local.profiles[target] = ProfileReadback(target, PLACEMENT, DiscoveryReadiness.UNQUALIFIED, None, ())
        active = OutstandingDebit("a" * 64, 2, 4, 12, False)
        limits = (personal.exposure, work.exposure)
        self.install_projected_pool(limits, outstanding=(active,))
        catalog = self.read()
        self.assertEqual({row.target for row in catalog.rows}, {
            replace(PERSONAL, model=MODEL), replace(WORK, model=MODEL),
        })
        self.assertEqual(self.local.values("exposure"), [EXPOSURE_SCOPE])
        self.assertEqual(self.local.exposures[EXPOSURE_SCOPE], ExposureObservation(personal.exposure, False, 1, 1, 8))

        self.local.calls.clear()
        self.install_projected_pool(limits, outstanding=(replace(active, attempts=5),), revision=8)
        self.assert_refusal("no_discovery_rows")
        self.assertEqual(self.local.values("exposure"), [EXPOSURE_SCOPE])
        self.assertEqual(self.local.exposures[EXPOSURE_SCOPE], ExposureObservation(personal.exposure, False, 0, 1, 8))

    def test_narrowed_alias_observes_projected_sibling_hold_and_refuses_absent_scope(self):
        personal, work = self.make_rule(PERSONAL), self.make_rule(WORK)
        self.approve(personal, work)
        # The unselected sibling has an unresolved claim in the canonical pool.
        unresolved = OutstandingDebit("a" * 64, 2, 1, 4, True)
        self.install_projected_pool((personal.exposure, work.exposure), outstanding=(unresolved,))
        self.assert_refusal("discovery_target_unavailable", provider_filter=PERSONAL_FILTER)
        self.assertEqual(self.local.values("profile"), [PERSONAL])
        self.assertEqual(self.local.values("exposure"), [EXPOSURE_SCOPE])
        self.assertEqual(self.local.exposures[EXPOSURE_SCOPE], ExposureObservation(personal.exposure, True, 0, 0, 0))

        self.local.calls.clear()
        self.local.hook = no_op
        del self.local.exposures[EXPOSURE_SCOPE]
        self.assert_refusal(provider_filter=PERSONAL_FILTER)
        self.assertEqual(self.local.values("exposure"), [EXPOSURE_SCOPE])

    def test_mixed_catalog_uses_shared_scopes_and_hides_private_evidence(self):
        self.configure(CONFIG + b'\n[launch]\ndefault_provider = "google/personal"\n' + DORMANT)
        self.approve(*(self.make_rule(target) for target in (PERSONAL, GOOGLE, WORK)))
        self.local.profiles[CLAUDE] = ProfileReadback(CLAUDE, PLACEMENT, DiscoveryReadiness.UNQUALIFIED, None, ())
        catalog = self.read()
        self.assertEqual({row.target for row in catalog.rows}, {
            replace(target, model=MODEL) for target in (PERSONAL, GOOGLE, WORK)
        })
        self.assertEqual(catalog.suggestion_status, DiscoverySuggestionStatus.INCOMPLETE)
        self.assertIsNone(catalog.suggestion)
        self.assertEqual(
            Counter(item.reason for item in catalog.exclusions),
            Counter({DiscoveryExclusionReason.DISABLED: 1, DiscoveryExclusionReason.API_KEY: 1,
                     DiscoveryExclusionReason.UNQUALIFIED: 1}),
        )
        self.assertEqual(self.local.values("profile"), [CLAUDE, GOOGLE, PERSONAL, WORK])
        self.assertEqual(self.local.values("mapping"), [GOOGLE, PERSONAL, WORK])
        self.assertEqual(self.local.scope_calls(), [("billing", BILLING_SCOPE), ("exposure", EXPOSURE_SCOPE)])
        self.assertEqual(len(self.local.values("epoch")), 2)
        self.assertEqual(self.local.calls[-2:], [("verify", None), ("exit", None)])
        self.assertNotIn("private", repr(catalog))

    def test_exact_and_bare_filter_resolve_only_one_target(self):
        self.approve(self.make_rule(PERSONAL), self.make_rule(WORK), self.make_rule(GOOGLE))
        self.assertEqual(self.read(provider_filter="google/personal").rows[0].target, replace(GOOGLE, model=MODEL))
        self.assertEqual(self.local.values("profile"), [GOOGLE])
        self.assertEqual(self.local.values("selection"), [])
        self.local.calls.clear()

        self.assertEqual(self.read(provider_filter="openai").rows[0].target, replace(PERSONAL, model=MODEL))
        self.assertEqual(self.local.values("selection"), ["openai"])
        self.assertEqual(self.local.values("profile"), [PERSONAL])

        self.local.calls.clear()
        self.local.selection_state = PersistedSelection(SelectionState.SELECTED, "work")
        self.assertEqual(self.read(provider_filter="openai").rows[0].target, replace(WORK, model=MODEL))
        self.assertEqual(self.local.values("profile"), [WORK])
        self.local.calls.clear()
        self.local.selection_state = PersistedSelection(SelectionState.DISCONNECTED)
        self.assert_refusal("discovery_target_unavailable", provider_filter="openai")
        self.assertEqual(self.local.values("profile"), [])
        self.assertEqual(self.local.scope_calls(), [])

    def test_bad_second_target_scope_never_reaches_either_accessor(self):
        self.approve(self.make_rule(GOOGLE), self.make_rule(PERSONAL), self.make_rule(WORK))
        self.local.profiles[CLAUDE] = ProfileReadback(CLAUDE, PLACEMENT, DiscoveryReadiness.UNQUALIFIED, None, ())
        original = self.local.profiles[PERSONAL]
        self.local.bills[OTHER_SCOPE] = replace(self.local.bills[BILLING_SCOPE], scope=OTHER_SCOPE)
        other_limits = replace(self.local.exposures[EXPOSURE_SCOPE].limits, scope=OTHER_SCOPE)
        self.local.exposures[OTHER_SCOPE] = replace(self.local.exposures[EXPOSURE_SCOPE], limits=other_limits)
        for field in ("billing_scope", "exposure_scope"):
            with self.subTest(field=field):
                self.local.profiles[PERSONAL] = replace(
                    original, registration=replace(original.registration, **{field: OTHER_SCOPE}),
                )
                self.local.calls.clear()
                self.assert_refusal()
                self.assert_no_scope_calls()
                self.assertEqual(self.local.values("mapping"), [GOOGLE, PERSONAL])

    def test_rule_scope_mismatch_refuses_even_when_other_sources_agree(self):
        self.approve(self.make_rule(PERSONAL))
        profile = self.local.profiles[PERSONAL]
        mapping = self.local.mappings[PERSONAL]
        for field in ("billing_scope", "exposure_scope"):
            with self.subTest(field=field):
                self.local.profiles[PERSONAL] = replace(
                    profile, registration=replace(profile.registration, **{field: OTHER_SCOPE}),
                )
                self.local.mappings[PERSONAL] = replace(mapping, **{field: OTHER_SCOPE})
                self.local.calls.clear()
                self.local.opened_scopes.clear()
                self.assert_refusal(provider_filter=PERSONAL_FILTER)
                self.assert_no_scope_calls()

    def test_mapping_rejects_wrong_identity_placement_and_session(self):
        self.approve(self.make_rule(PERSONAL))
        mapping = self.local.mappings[PERSONAL]
        for changes in (
            {"credential": replace(mapping.credential, generation=2)},
            {"credential": replace(mapping.credential, lineage_id="other-account-lineage")},
            {"credential": replace(mapping.credential, account_id="different-account-id")},
            {"target": WORK},
            {"placement": DiscoveryPlacement(DiscoveryUiMode.MINI, PLACEMENT.topology)},
            {"observation_id": "b" * 64},
        ):
            with self.subTest(changes=changes):
                self.local.mappings[PERSONAL] = replace(mapping, **changes)
                self.assert_refusal(provider_filter=PERSONAL_FILTER)
                self.assert_no_scope_calls()

    def test_qualified_without_applicable_rule_still_needs_mapping(self):
        self.approve(self.make_rule(PERSONAL), self.make_rule(WORK, route="sandbox/mini/isolated-worker"))
        self.make_rule(GOOGLE)
        self.local.profiles[CLAUDE] = ProfileReadback(CLAUDE, PLACEMENT, DiscoveryReadiness.DISCONNECTED, None, ())
        catalog = self.read()
        self.assertEqual([row.target for row in catalog.rows], [replace(PERSONAL, model=MODEL)])
        self.assertEqual({(entry.kind, entry.label) for entry in catalog.exclusions
                          if entry.reason is DiscoveryExclusionReason.UNAPPROVED},
                         {(GOOGLE.kind, GOOGLE.label), (WORK.kind, WORK.label)})
        del self.local.mappings[GOOGLE]
        self.local.calls.clear()
        self.local.opened_scopes.clear()
        self.assert_refusal()
        self.assert_no_scope_calls()

    def test_dormant_named_rule_never_becomes_an_applicable_ordinary_rule(self):
        self.configure(CONFIG + SELECTED_SET)
        _, sets = _parse_standing_policy_config(self.config.read().raw.data, sandbox=self.sandbox)
        self.approve(replace(
            self.make_rule(PERSONAL), set_name=sets.selected.name, declaration_digest=sets.selected.declaration_digest,
        ))
        self.configure(CONFIG + DORMANT)
        self.assert_refusal("discovery_target_unavailable", provider_filter=PERSONAL_FILTER)
        self.assertEqual(self.local.values("mapping"), [PERSONAL])
        self.assertEqual(self.local.scope_calls(), [("billing", BILLING_SCOPE), ("exposure", EXPOSURE_SCOPE)])

    def test_local_unknown_and_unqualified_are_distinct(self):
        self.approve(self.make_rule(PERSONAL))
        for state in (None, DiscoveryReadiness.UNCERTAIN, DiscoveryReadiness.UNQUALIFIED):
            with self.subTest(state=state):
                self.local.profiles[GOOGLE] = (
                    ProfileReadback(GOOGLE, PLACEMENT, state, None, ()) if state is not None else None
                )
                code = "discovery_target_unavailable" if state is DiscoveryReadiness.UNQUALIFIED else (
                    UNAVAILABLE
                )
                self.assert_refusal(code, provider_filter="google/personal")
                self.assert_no_scope_calls()

    def test_wrong_identity_scope_data_and_unknown_shared_hold_refuse(self):
        rule = self.make_rule(PERSONAL)
        self.approve(rule)
        self.local.exposures[rule.exposure.scope] = replace(
            self.local.exposures[rule.exposure.scope], limits=replace(rule.exposure, scope=OTHER_SCOPE),
        )
        self.assert_refusal(provider_filter=PERSONAL_FILTER)

        def unknown_scope(name, _value):
            if name == "exposure":
                raise PolicyError("private-unresolved-sibling-authority")

        self.local.hook = unknown_scope
        self.assert_refusal(provider_filter=PERSONAL_FILTER)

    def test_narrowing_uses_verified_hold_from_out_of_scope_sibling(self):
        personal, work = self.make_rule(PERSONAL), self.make_rule(WORK)
        self.approve(personal, work)
        scope = personal.exposure.scope
        self.local.exposures[scope] = replace(self.local.exposures[scope], held=True)
        self.assert_refusal("discovery_target_unavailable", provider_filter=PERSONAL_FILTER)
        self.assertEqual(self.local.values("profile"), [PERSONAL])
        self.assertEqual(self.local.values("exposure"), [scope])

    def test_mapping_drift_during_read_never_opens_stale_scope(self):
        self.approve(self.make_rule(PERSONAL))

        def drift(name, _value):
            if name == "billing":
                self.local.mapping_epoch += 1

        self.local.hook = drift
        self.assert_refusal(provider_filter=PERSONAL_FILTER)
        self.assertEqual(self.local.opened_scopes, [])

    def test_final_lifetime_recheck_refuses_even_after_scope_reads(self):
        self.approve(self.make_rule(PERSONAL))

        def drift(name, _value):
            if name == "verify":
                self.local.mapping_epoch += 1

        self.local.hook = drift
        self.assert_refusal(provider_filter=PERSONAL_FILTER)
        self.assertEqual(self.local.opened_scopes, [("billing", BILLING_SCOPE), ("exposure", EXPOSURE_SCOPE)])
        self.assertEqual(self.local.calls[-2:], [("verify", None), ("exit", None)])

    def test_final_lifetime_recheck_refuses_restored_config_after_store_readbacks(self):
        self.approve(self.make_rule(PERSONAL))
        original = self.config_file.read_bytes()

        def restore_after_rechecks(name, _value):
            if name == "verify":
                self.config_file.write_bytes(original + b"\n# temporary change\n")
                self.config_file.write_bytes(original)
                self.local.config_transitions += 2

        self.local.hook = restore_after_rechecks
        self.assert_refusal(provider_filter=PERSONAL_FILTER)
        self.assertEqual(self.config_file.read_bytes(), original)
        self.assertEqual(len(self.local.values("epoch")), 2)
        self.assertEqual(self.local.calls[-2:], [("verify", None), ("exit", None)])

    def test_wrong_pinned_store_and_type_never_enter_continuity(self):
        _other_dir, other, _standing, wrong_store = self.provision("other")
        self.assertEqual(self.store.snapshot().head.control, wrong_store.snapshot().head.control)
        self.assertEqual(self.store.snapshot(), self.store.snapshot(expected_binding=self.continuity.binding))
        events = []
        other.hook = events.append
        binding = self.continuity.binding
        for wrong in (binding, StoreIdentity(binding.root, object()), True):
            with self.subTest(wrong=type(wrong)), self.assertRaisesRegex(PolicyError, "policy_store_identity_changed"):
                wrong_store.snapshot(expected_binding=wrong)
        self.assertEqual(events, [])

    def test_pending_policy_refuses(self):
        personal = self.make_rule(PERSONAL)
        self.prepare(personal)
        self.assert_refusal(provider_filter=PERSONAL_FILTER)
        self.assertEqual(self.local.values("profile"), [])
        self.assert_no_scope_calls()

    def test_pending_reset_refuses_without_local_profile_access(self):
        self.store.begin_reset(self.continuity.binding, self.continuity.owner)
        self.assert_refusal(provider_filter=PERSONAL_FILTER)
        self.assertEqual(self.local.values("profile"), [])
        self.assert_no_scope_calls()

    def test_absent_binding_or_committed_config_epoch_refuses(self):
        binding = self.local.policy_binding
        self.local.policy_binding = None
        self.assert_refusal(provider_filter=PERSONAL_FILTER)
        self.assertEqual(self.local.values("epoch"), [])
        self.local.policy_binding = binding
        self.local.expected_epoch = ConfigObservation(self.local.expected_epoch.epoch, None)
        self.assert_refusal(provider_filter=PERSONAL_FILTER)
        self.assertEqual(self.local.values("profile"), [])
        self.assert_no_scope_calls()

    def test_policy_revocation_during_reads_refuses_old_catalog(self):
        personal = self.make_rule(PERSONAL)
        self.approve(personal)

        def revoke(name, _value):
            if name == "exposure":
                snapshot = self.store.snapshot()
                control = _control((), snapshot.head.control.revision + 1)
                proposal = Proposal("revoke", snapshot.head, control, (personal.key,))
                transaction = self.store.prepare_revocation(
                    snapshot.head, (personal.key,), assent=Assent(proposal, self.continuity.owner),
                )
                self.store.accept(transaction, foreground=self.continuity.owner)

        self.local.hook = revoke
        self.assert_refusal(provider_filter=PERSONAL_FILTER)
        self.assertEqual(self.store.snapshot().rules, ())
        self.assertEqual(self.local.values("verify"), [])

    def test_same_bytes_config_replacement_refuses_after_scope_reads(self):
        self.approve(self.make_rule(PERSONAL))
        digest_before = load_managed_provider_config_with_digest(config_dir=self.config_dir, sandbox_dir=self.sandbox)[1]

        def replace_config(name, _value):
            if name == "exposure":
                replacement = self.config_file.with_suffix(".next")
                replacement.write_bytes(CONFIG)
                replacement.replace(self.config_file)

        self.local.hook = replace_config
        self.assert_refusal(provider_filter=PERSONAL_FILTER)
        digest_after = load_managed_provider_config_with_digest(config_dir=self.config_dir, sandbox_dir=self.sandbox)[1]
        self.assertEqual(digest_before, digest_after)
        self.assertEqual(self.local.values("verify"), [])

    def test_final_epoch_mismatch_with_same_config_bytes_refuses(self):
        self.approve(self.make_rule(PERSONAL))

        def advance_epoch(name, _value):
            if name == "exposure":
                self.local.expected_epoch = replace(self.local.expected_epoch, epoch=2)

        self.local.hook = advance_epoch
        self.assert_refusal(provider_filter=PERSONAL_FILTER)
        self.assertEqual(self.local.values("verify"), [])

    def assert_no_provider_reads(self):
        for name in ("selection", "profile", "mapping"):
            self.assertEqual(self.local.values(name), [])
        self.assert_no_scope_calls()

    def test_invalid_sibling_and_missing_config_refuse_before_provider_reads(self):
        invalid_sibling = b'\n[providers.openai.broken]\nenabled = "yes"\nauth_mode = "subscription"\n'
        for selected in (b"", SELECTED_SET):
            with self.subTest(selected=bool(selected)):
                self.configure(CONFIG + selected + invalid_sibling)
                self.assert_refusal(provider_filter=PERSONAL.kind)
        self.config_file.unlink()
        self.assert_refusal(provider_filter=PERSONAL.kind)
        self.assert_no_provider_reads()

    def test_selected_set_refusal_verifies_policy_config_and_session_without_provider_reads(self):
        self.configure(CONFIG + SELECTED_SET)
        events = []
        self.continuity.hook = events.append
        with patch.object(self.config, "recheck", wraps=self.config.recheck) as recheck:
            self.assert_refusal("named_profile_set_unavailable", provider_filter=PERSONAL.kind)
        self.assertEqual(events.count("before_entry"), 2)
        self.assertEqual(recheck.call_count, 2)
        self.assertEqual(self.local.calls, [
            ("open", PLACEMENT), ("epoch", None), ("epoch", None), ("verify", None), ("exit", None),
        ])
        with self.assertRaises(ProviderConfigError) as caught:
            load_managed_provider_config_with_digest(config_dir=self.config_dir, sandbox_dir=self.sandbox)
        self.assertEqual(caught.exception.code, "named_profile_set_unavailable")

    def test_selected_set_refusal_rejects_wrong_policy_store(self):
        self.configure(CONFIG + SELECTED_SET)
        _other_dir, other, _standing, wrong_store = self.provision("other")
        events = []
        other.hook = events.append
        self.reader = OrdinaryDiscoveryReader(config=self.config, policy=wrong_store, authority=self.local)
        self.assert_refusal(provider_filter=PERSONAL.kind)
        self.assertEqual(events, [])
        self.assert_no_provider_reads()

    def test_selected_set_refusal_rejects_pending_policy_reset(self):
        self.configure(CONFIG + SELECTED_SET)
        self.store.begin_reset(self.continuity.binding, self.continuity.owner)
        self.assert_refusal(provider_filter=PERSONAL.kind)
        self.assert_no_provider_reads()

    def test_selected_set_refusal_rejects_same_byte_replacement(self):
        original = CONFIG + SELECTED_SET
        self.configure(original)
        swaps = []

        def swap_after_initial_config(name):
            if name == "before_entry" and not swaps:
                replacement = self.config_file.with_suffix(".next")
                replacement.write_bytes(original)
                replacement.replace(self.config_file)
                swaps.append(name)

        self.continuity.hook = swap_after_initial_config
        self.assert_refusal(provider_filter=PERSONAL.kind)
        self.assertEqual(swaps, ["before_entry"])
        self.assertEqual(self.config_file.read_bytes(), original)
        self.assertEqual(self.local.values("verify"), [])
        self.assert_no_provider_reads()

    def test_selected_set_refusal_rejects_changed_config_epoch(self):
        self.configure(CONFIG + SELECTED_SET)

        def change_epoch(name, _value):
            if name == "epoch" and len(self.local.values("epoch")) == 2:
                self.local.expected_epoch = replace(self.local.expected_epoch, epoch=self.local.expected_epoch.epoch + 1)

        self.local.hook = change_epoch
        self.assert_refusal(provider_filter=PERSONAL.kind)
        self.assertEqual(len(self.local.values("epoch")), 2)
        self.assertEqual(self.local.values("verify"), [])
        self.assert_no_provider_reads()

    def test_selected_set_refusal_rejects_config_restored_after_readbacks(self):
        original = CONFIG + SELECTED_SET
        self.configure(original)

        def restore_after_readbacks(name, _value):
            if name == "verify":
                self.config_file.write_bytes(original + b"\n# temporary change\n")
                self.config_file.write_bytes(original)
                self.local.config_transitions += 2

        self.local.hook = restore_after_readbacks
        self.assert_refusal(provider_filter=PERSONAL.kind)
        self.assertEqual(self.local.config_transitions, 2)
        self.assertEqual(self.config_file.read_bytes(), original)
        self.assert_no_provider_reads()

    def test_invalid_construction_or_missing_authority_refuses(self):
        bad_config = cast(ProtectedConfig, object())
        bad_policy = cast(StandingPolicyStore, object())
        with self.assertRaises(ProviderIntegrityError):
            OrdinaryDiscoveryReader(config=bad_config, policy=self.store, authority=self.local)
        with self.assertRaises(ProviderIntegrityError):
            OrdinaryDiscoveryReader(config=self.config, policy=bad_policy, authority=self.local)
        missing_authority = cast(DiscoveryReadAuthority, None)
        self.reader = OrdinaryDiscoveryReader(config=self.config, policy=self.store, authority=missing_authority)
        refusal = self.assert_refusal(provider_filter=PERSONAL.kind)
        self.assertIsNone(refusal.__context__)
        self.assertIsNone(refusal.__cause__)
        self.assertEqual(self.local.calls, [])

    def test_invalid_request_never_opens_authority(self):
        for options in (
            {"placement": DiscoveryPlacement(DiscoveryUiMode.FULL, "private/invalid")},
            {"deadline": time.monotonic() - 1},
            {"deadline": float("inf")},
            {"provider_filter": []},
            {"provider_filter": "x" * 40},
            {"saved_row": DiscoveryTarget("openai", "invalid/label")},
        ):
            with self.subTest(options=options), self.assertRaises(ProviderIntegrityError):
                self.read(**options)
        self.assert_refusal("invalid_provider_filter", provider_filter="private-invalid")
        self.assertEqual(self.local.calls, [])

    def test_scope_failure_cannot_masquerade_as_a_known_refusal_or_be_suppressed(self):
        self.approve(self.make_rule(PERSONAL))

        def refuse(name, _value):
            if name == "billing":
                raise LaunchRefusedError("no_discovery_rows", "private-dependency-diagnostic")

        self.local.hook = refuse
        refusal = self.assert_refusal(provider_filter=PERSONAL_FILTER)
        self.assertIsNone(refusal.__context__)
        self.local.suppress = True
        self.assert_refusal(provider_filter=PERSONAL_FILTER)

    def test_exit_failure_and_deadline_after_exit_discard_an_evaluated_catalog(self):
        self.approve(self.make_rule(PERSONAL))
        self.local.fail_exit = OSError("private-exit-custody-diagnostic")
        self.assert_refusal(provider_filter=PERSONAL_FILTER)
        self.local.fail_exit = None
        deadline = time.monotonic() + 10

        def expire(name, _value):
            if name == "exit":
                monotonic.return_value = deadline + 1

        with patch("oc_providers.ordinary_discovery_reader.time.monotonic", wraps=time.monotonic) as monotonic:
            self.local.hook = expire
            self.assert_refusal(provider_filter=PERSONAL_FILTER, deadline=deadline)

    def test_interrupt_is_propagated_after_context_cleanup(self):
        self.approve(self.make_rule(PERSONAL))
        self.local.suppress = True
        self.local.fail_exit = OSError("private-cleanup-interrupted")

        def interrupt(name, _value):
            if name == "mapping":
                raise KeyboardInterrupt

        self.local.hook = interrupt
        with self.assertRaises(KeyboardInterrupt):
            self.read(provider_filter=PERSONAL_FILTER)
        self.assertEqual(self.local.calls[-1], ("exit", None))
        self.assert_no_scope_calls()

    def build_stock_config(self, **options):
        return discovery_config.build_stock_discovery_config(
            self.reader, **{"placement": PLACEMENT, "deadline": time.monotonic() + 10, **options},
        )

    def assert_config_refusal(self, code, **options):
        with self.assertRaises(LaunchRefusedError) as caught:
            self.build_stock_config(**options)
        self.assertEqual(caught.exception.code, code)
        self.assertNotIn("private", str(caught.exception))

    def test_stock_config_groups_all_scoped_models_in_one_protected_read(self):
        self.approve(
            self.make_rule(PERSONAL, models=("Model-common", MODEL)),
            self.make_rule(WORK),
            self.make_rule(GOOGLE),
            self.make_rule(CLAUDE),
        )

        with (
            patch.object(self.reader, "read", wraps=self.reader.read) as read,
            patch("socket.socket", side_effect=AssertionError("stock config opened a socket")),
            patch("subprocess.Popen", side_effect=AssertionError("stock config started a process")),
        ):
            deadline = time.monotonic() + 10
            result = self.build_stock_config(deadline=deadline)
        read.assert_called_once_with(placement=PLACEMENT, deadline=deadline, provider_filter="", saved_row=None)
        self.assertEqual(self.local.values("open"), [PLACEMENT])
        self.assertEqual(self.local.calls[-2:], [("verify", None), ("exit", None)])
        self.assertEqual(self.local.values("profile"), [CLAUDE, GOOGLE, PERSONAL, WORK])

        stock = json.loads(result.config_bytes)
        expected = {
            "claude--work": {MODEL: f"{MODEL} - claude/work"},
            GOOGLE_PERSONAL_SCOPE: {MODEL: f"{MODEL} - google/personal"},
            OPENAI_PERSONAL_SCOPE: {"Model-common": "Model-common - openai/personal", MODEL: f"{MODEL} - openai/personal"},
            OPENAI_WORK_SCOPE: {MODEL: f"{MODEL} - openai/work"},
        }
        self.assertEqual(
            stock["providers"],
            {
                scope: {
                    "name": scope.replace("--", "/", 1),
                    "package": "@opencode/ai/providers/openai-compatible",
                    "settings": {"baseURL": "http://127.0.0.1:8421/v1"},
                    "models": {
                        model: {
                            "name": label,
                            "capabilities": {"tools": False, "input": ["text"], "output": ["text"]},
                            "limit": {"context": 65536, "output": 2048},
                        }
                        for model, label in models.items()
                    },
                }
                for scope, models in expected.items()
            },
        )
        self.assertEqual(result.catalog.suggestion_status, DiscoverySuggestionStatus.ABSENT)
        self.assertIsNone(result.catalog.suggestion)
        self.assertNotIn("model", stock)
        self.assertEqual(
            [policy["resource"] for policy in stock["policies"] if policy["effect"] == "allow"],
            sorted(expected),
        )
        self.assertEqual(
            {row.credit for row in result.catalog.rows} | {row.overage for row in result.catalog.rows},
            {DiscoveryBilling.NO_CHARGE},
        )
        self.assertEqual(
            {exclusion.reason for exclusion in result.catalog.exclusions},
            {DiscoveryExclusionReason.DISABLED, DiscoveryExclusionReason.API_KEY},
        )
        self.assertEqual(self.build_stock_config().config_bytes, result.config_bytes)
        for forbidden in (
            b"private-", BILLING_SCOPE.encode(), EXPOSURE_SCOPE.encode(),
            b"no_charge_observed", b"apiKey", b"credential", b"authorization",
        ):
            self.assertNotIn(forbidden, result.config_bytes)

    def test_stock_config_has_only_fixed_keyless_policy_and_agents(self):
        self.approve(self.make_rule(PERSONAL), self.make_rule(GOOGLE))
        for target in (WORK, CLAUDE):
            self.local.profiles[target] = ProfileReadback(target, PLACEMENT, DiscoveryReadiness.UNQUALIFIED, None, ())

        result = self.build_stock_config()
        stock = json.loads(result.config_bytes)
        self.assertEqual(result.config_bytes, (
            json.dumps(stock, ensure_ascii=True, sort_keys=True, separators=(",", ":"), allow_nan=False) + "\n"
        ).encode("ascii"))
        deny = [{"action": "*", "resource": "*", "effect": "deny"}]
        policies = [
            {"action": action, "resource": "*", "effect": "deny"}
            for action in ("provider.use", "integration.connect", "mcp.use", "skill.use", "websearch.use")
        ]
        policies.extend([
            {"action": "provider.use", "resource": GOOGLE_PERSONAL_SCOPE, "effect": "allow"},
            {"action": "provider.use", "resource": OPENAI_PERSONAL_SCOPE, "effect": "allow"},
        ])
        self.assertEqual(
            {key: value for key, value in stock.items() if key != "providers"},
            {
                "defaultAgent": "discovery",
                "update": "disable",
                "share": "disabled",
                "snapshots": False,
                "permissions": deny,
                "plugins": ["-opencode.tool.*"],
                "policies": policies,
                "agents": {
                    "discovery": {"mode": "primary", "permissions": deny},
                    **{name: {"disabled": True} for name in
                       ("build", "plan", "general", "explore", "title", "summary", "compaction")},
                },
            },
        )

    def test_stock_config_sets_only_exact_retained_suggestion(self):
        self.configure(CONFIG + b'\n[launch]\ndefault_provider = "openai/personal"\ndefault_model = "model-common"\n')
        self.approve(self.make_rule(PERSONAL), self.make_rule(WORK))
        for target in (GOOGLE, CLAUDE):
            self.local.profiles[target] = ProfileReadback(target, PLACEMENT, DiscoveryReadiness.UNQUALIFIED, None, ())

        cases = (
            (None, DiscoverySuggestionStatus.SELECTED),
            (replace(PERSONAL, model=MODEL), DiscoverySuggestionStatus.SELECTED),
            (PERSONAL, DiscoverySuggestionStatus.INCOMPLETE),
            (replace(PERSONAL, model="missing-model"), DiscoverySuggestionStatus.UNAVAILABLE),
            (replace(WORK, model=MODEL), DiscoverySuggestionStatus.CONFLICT),
        )
        for saved, status in cases:
            with self.subTest(saved=saved, status=status):
                result = self.build_stock_config(saved_row=saved)
                self.assertIs(result.catalog.suggestion_status, status)
                config = json.loads(result.config_bytes)
                self.assertEqual(set(config["providers"]), {OPENAI_PERSONAL_SCOPE, OPENAI_WORK_SCOPE})
                if status is DiscoverySuggestionStatus.SELECTED:
                    self.assertEqual(config["model"], f"{OPENAI_PERSONAL_SCOPE}/{MODEL}")
                else:
                    self.assertNotIn("model", config)

    def test_stock_config_retains_exact_and_bare_reader_scope(self):
        self.approve(self.make_rule(PERSONAL), self.make_rule(WORK), self.make_rule(GOOGLE))
        result = self.build_stock_config(provider_filter="google/personal")
        self.assertEqual(set(json.loads(result.config_bytes)["providers"]), {GOOGLE_PERSONAL_SCOPE})
        self.assertEqual(self.local.values("selection"), [])
        self.assertEqual(self.local.values("profile"), [GOOGLE])

        self.local.calls.clear()
        self.local.selection_state = PersistedSelection(SelectionState.SELECTED, "work")
        result = self.build_stock_config(provider_filter="openai")
        self.assertEqual(set(json.loads(result.config_bytes)["providers"]), {OPENAI_WORK_SCOPE})
        self.assertEqual(self.local.values("selection"), ["openai"])
        self.assertEqual(self.local.values("profile"), [WORK])

        self.local.selection_state = PersistedSelection(SelectionState.DISCONNECTED)
        self.assert_config_refusal("discovery_target_unavailable", provider_filter="openai")

    def test_stock_config_bad_request_and_pre_cancel_never_open_authority(self):
        cancelled = Event()
        cancelled.set()
        absent_reader = cast(OrdinaryDiscoveryReader, None)
        future = time.monotonic() + 10
        with self.assertRaises(LaunchRefusedError) as wrong_reader:
            discovery_config.build_stock_discovery_config(absent_reader, placement=PLACEMENT, deadline=future)
        self.assertEqual(wrong_reader.exception.code, STOCK_REQUEST_INVALID)
        for options in (
            {"placement": "private-placement"},
            {"deadline": 1},
            {"deadline": float("inf")},
            {"deadline": float("nan")},
            {"provider_filter": []},
            {"saved_row": object()},
            {"cancelled": object()},
        ):
            with self.subTest(options=options):
                self.assert_config_refusal(STOCK_REQUEST_INVALID, **options)
        deadline = time.monotonic() - 1
        self.assert_config_refusal(STOCK_EXPIRED, deadline=deadline)
        self.assert_config_refusal(STOCK_CANCELLED, cancelled=cancelled)
        self.assert_config_refusal("invalid_provider_filter", provider_filter="private-filter")
        self.assertEqual(self.local.values("open"), [])

    def test_stock_config_cancellation_after_read_or_serialization_yields_no_artifact(self):
        self.approve(self.make_rule(PERSONAL))
        cancelled = Event()

        def cancel_on_exit(name, _value):
            if name == "exit":
                cancelled.set()

        self.local.hook = cancel_on_exit
        with patch.object(discovery_config, "_encode_config") as encode:
            self.assert_config_refusal(STOCK_CANCELLED, provider_filter=PERSONAL_FILTER, cancelled=cancelled)
        encode.assert_not_called()
        self.assertEqual(self.local.calls[-1], ("exit", None))

        cancelled = Event()
        self.local.hook = no_op
        real_encode = discovery_config._encode_config

        def cancel_after_encoding(catalog):
            encoded = real_encode(catalog)
            cancelled.set()
            return encoded

        with patch.object(discovery_config, "_encode_config", side_effect=cancel_after_encoding):
            self.assert_config_refusal(STOCK_CANCELLED, provider_filter=PERSONAL_FILTER, cancelled=cancelled)

    def test_stock_config_deadline_after_read_or_serialization_yields_no_artifact(self):
        self.approve(self.make_rule(PERSONAL))
        now = time.monotonic()
        deadline = now + 10
        real_read = self.reader.read
        real_encode = discovery_config._encode_config

        with patch.object(discovery_config.time, "monotonic", return_value=now) as clock:
            def expire_after_read(**options):
                result = real_read(**options)
                clock.return_value = deadline
                return result

            with (
                patch.object(self.reader, "read", side_effect=expire_after_read),
                patch.object(discovery_config, "_encode_config") as encode,
            ):
                self.assert_config_refusal(STOCK_EXPIRED, provider_filter=PERSONAL_FILTER, deadline=deadline)
            encode.assert_not_called()
            clock.return_value = now

            def expire_after_encode(catalog):
                result = real_encode(catalog)
                clock.return_value = deadline
                return result

            with patch.object(discovery_config, "_encode_config", side_effect=expire_after_encode):
                self.assert_config_refusal(STOCK_EXPIRED, provider_filter=PERSONAL_FILTER, deadline=deadline)

    def test_stock_config_propagates_empty_stale_refused_and_interrupted_reads(self):
        for target in (PERSONAL, WORK, GOOGLE, CLAUDE):
            self.local.profiles[target] = ProfileReadback(target, PLACEMENT, DiscoveryReadiness.UNQUALIFIED, None, ())
        with patch.object(discovery_config, "_encode_config") as encode:
            self.assert_config_refusal("no_discovery_rows")
            self.assert_config_refusal("discovery_target_unavailable", provider_filter=PERSONAL_FILTER)

            self.approve(self.make_rule(PERSONAL))

            def drift(name, _value):
                if name == "verify":
                    self.local.mapping_epoch += 1

            self.local.hook = drift
            self.assert_config_refusal(UNAVAILABLE, provider_filter=PERSONAL_FILTER)
            self.local.hook = no_op
            self.local.fail_exit = OSError("private-exit-proof")
            self.assert_config_refusal(UNAVAILABLE, provider_filter=PERSONAL_FILTER)

            for interruption in (KeyboardInterrupt, SystemExit):
                def interrupt(name, _value, control=interruption):
                    if name == "mapping":
                        raise control

                self.local.hook = interrupt
                with self.subTest(interruption=interruption), self.assertRaises(interruption):
                    self.build_stock_config(provider_filter=PERSONAL_FILTER)
            encode.assert_not_called()
        self.assertEqual(self.local.calls[-1], ("exit", None))

    def test_stock_config_rejects_malformed_or_ambiguous_catalog_before_json(self):
        self.approve(self.make_rule(PERSONAL))
        catalog = self.read(provider_filter=PERSONAL_FILTER)
        row = catalog.rows[0]
        other = replace(row, target=replace(WORK, model=MODEL), scoped_provider_id=OPENAI_WORK_SCOPE)
        cases = (
            replace(catalog, rows=()),
            replace(catalog, rows=cast(tuple[DiscoveryRow, ...], [row])),
            replace(catalog, rows=(row, row)),
            replace(catalog, rows=(row, other)),
            replace(catalog, rows=(replace(row, scoped_provider_id=GOOGLE_PERSONAL_SCOPE),)),
            replace(catalog, rows=(replace(row, target=replace(row.target, model="has/slash")),)),
            replace(catalog, rows=(replace(row, display_label="bad\x1b"),)),
            replace(catalog, rows=(replace(row, display_label="x" * 107),)),
            replace(catalog, rows=(replace(row, display_label="private-unrelated-label-marker"),)),
            replace(catalog, rows=(replace(row, credit=cast(DiscoveryBilling, "no_charge_observed")),)),
            replace(catalog, suggestion_status=cast(DiscoverySuggestionStatus, "selected")),
            replace(catalog, suggestion_status=DiscoverySuggestionStatus.SELECTED),
            replace(catalog, suggestion_status=DiscoverySuggestionStatus.SELECTED, suggestion=other.target),
            replace(catalog, suggestion=row.target),
            replace(catalog, exclusions=(cast(DiscoveryExclusion, None),)),
        )
        for malformed in cases:
            with self.subTest(malformed=malformed):
                with patch.object(self.reader, "read", return_value=malformed):
                    self.assert_config_refusal(STOCK_CATALOG_INVALID, provider_filter=PERSONAL_FILTER)

    def test_stock_config_checks_row_group_and_serialized_size_bounds(self):
        def row(provider, model):
            label = f"profile-{provider:02}"
            target = DiscoveryTarget("openai", label, f"model-{model:058}")
            return DiscoveryRow(
                target, f"openai--{label}", f"{target.model} - {label}",
                DiscoveryBilling.NO_CHARGE, DiscoveryBilling.NO_CHARGE,
            )

        rows = tuple(row(provider, model) for provider in range(16) for model in range(64))
        catalog = DiscoveryCatalog(rows, (), None, DiscoverySuggestionStatus.ABSENT)
        with patch.object(self.reader, "read", return_value=catalog):
            result = self.build_stock_config()
        self.assertLessEqual(len(result.config_bytes), 512 * 1024)
        providers = json.loads(result.config_bytes)["providers"]
        self.assertEqual(len(providers), 16)
        self.assertTrue(all(len(entry["models"]) == 64 for entry in providers.values()))

        violations = (
            rows + (row(16, 0),),
            tuple(row(provider, 0) for provider in range(17)),
            tuple(row(0, model) for model in range(65)),
        )
        for malformed in violations:
            with (
                self.subTest(row_count=len(malformed)),
                patch.object(self.reader, "read", return_value=replace(catalog, rows=malformed)),
            ):
                self.assert_config_refusal(STOCK_CATALOG_INVALID)
        with patch.object(self.reader, "read", return_value=catalog):
            with patch.object(discovery_config, "_MAX_BYTES", len(result.config_bytes)):
                self.assertEqual(self.build_stock_config(), result)
            with patch.object(discovery_config, "_MAX_BYTES", len(result.config_bytes) - 1):
                self.assert_config_refusal(STOCK_CATALOG_INVALID)
