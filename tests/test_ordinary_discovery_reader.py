"""Exercise the reader with real protected files and simulated local authorities."""

from collections import Counter
from copy import copy
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from dataclasses import asdict, fields, replace
import fcntl
from hashlib import sha256
import json
import os
from pathlib import Path
import socket
import tempfile
from threading import Event, Lock, Thread, current_thread
import time
from types import SimpleNamespace
from typing import cast
import unittest
from unittest.mock import Mock, patch

from oc_providers import ordinary_discovery_config as discovery_config
from oc_providers import ordinary_entry_transport as entry_transport
from oc_providers import ordinary_initial_authorization as initial_auth
from oc_providers import ordinary_installed_acquisition as acquisition
from oc_providers import ordinary_installed_client as installed_client
from oc_providers import ordinary_parent_entry as parent_entry
from oc_providers.ordinary_entry_codec import encode_ordinary_launch_intent, parse_ordinary_launch_args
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
from tests import test_prepared_provider_route as fixture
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


def matched_command(now, argv=()):
    return acquisition._MatchedCommand(
        origin=acquisition._ActionOrigin.INDEPENDENT,
        issuer_identity_sha256="22" * 32, issuer_generation=13, event_ordinal=8,
        operator_id="operator", session_id="session", seat_id="seat-fixture",
        foreground_generation="foreground-fixture", boot_id="boot-fixture", resume_epoch="resume-fixture",
        currentness_epoch="current", workspace_id="workspace-fixture",
        workspace_sha256="55" * 32, effective_policy_sha256="11" * 32, continuity_sha256="66" * 32,
        render_sha256="77" * 32, input_epoch_sha256="88" * 32,
        peer_sha256="99" * 32, connection_sha256="aa" * 32,
        intent_record=encode_ordinary_launch_intent(parse_ordinary_launch_args(argv)),
        submitted_ns=now, authority_expiry_ns=now + 300_000_000_000, matched_ns=now,
    )


class IssuerLedger:
    """Simulate only the protected outside owners. No durable or physical evidence."""

    def __init__(self, test, expected, raw):
        self.test = test
        self.expected = expected
        self.policy = (acquisition._ActionOrigin.INDEPENDENT, "11" * 32)
        self.raw = raw
        self.audit = []
        self.fence = Lock()
        self.live = True
        self.spent = False
        self.binding = None
        self.pair = None
        self.failed = None

    def origin_policy(self):
        return self.policy

    def current(self, observed):
        return self.live and self.expected is observed

    def consume(self, observed, raw, action, cutoff):
        with self.fence:
            if self.spent or not self.current(observed) or self.raw != raw:
                return False
            self.audit.append("consume")
            self.spent = True
            self.action = action
            return True

    def allocate(self, observed, cutoff):
        with self.fence:
            self.test.assertTrue(self.spent and self.current(observed))
            self.test.assertIsNone(self.pair)
            self.audit.append("allocate")
            self.reservation = "attempt-fixture"
            return self.reservation

    def adopt(self, pair):
        self.test.assertTrue(self.fence.locked())
        self.test.assertIsNone(self.pair)
        self.test.assertEqual(pair.attempt_id, self.reservation)
        self.audit.append("adopt")
        self.pair = pair
        self.test.addCleanup(lambda: pair.retained.close())
        self.test.addCleanup(self.cleanup_client)
        return self.live

    def cleanup_client(self):
        if self.pair.client.fileno() != -1:
            self.pair.client.close()

    def authorize(self, binding, pair):
        self.test.assertTrue(self.fence.locked())
        self.audit.append("authorize")
        self.binding = binding
        return self.live and self.action == binding.frontend_action_sha256 and pair is self.pair

    def publish(self, binding, pair):
        self.test.assertTrue(self.fence.locked())
        self.audit.append("publish")
        return self.live and self.binding is binding and pair is self.pair

    def abort(self, state, pending):
        self.test.assertFalse(self.fence.locked())
        self.pending = pending
        self.failed = state
        self.audit.append("abort")
        self.live = False


class IssuerTests(unittest.TestCase):
    endpoint = fixture.OrdinaryInstalledAcquisitionControlTests.endpoint
    packet = fixture.OrdinaryInstalledAcquisitionControlTests.packet
    _filesystem_pin = fixture.OrdinaryInstalledAcquisitionControlTests._filesystem_pin
    _self_issuer_policy = fixture.OrdinaryInstalledAcquisitionControlTests._self_issuer_policy
    observe_live_terminal = fixture.OrdinaryInstalledAcquisitionControlTests.observe_live_terminal

    def setUp(self):
        fixture.OrdinaryInstalledAcquisitionControlTests.setUp(self)
        self.control, self.remote = fixture.OrdinaryEntryClientTests.pair(self)
        self.pin = acquisition._DescriptorPin.capture(self.control.fileno())
        self.action = matched_command(acquisition._boottime())
        self.ledger = IssuerLedger(self, self.action, self.request)

    def continuation(self):
        return acquisition._IssuerContinuation(
            self.action, self.control, self.pin, self.ledger, self.ledger.fence,
        )

    def issuer_binding(self):
        return acquisition._IssuerBootstrapBinding(
            request_wire=self.request, request_nonce="11" * 32, approval=self.approval,
            expected_attempt_id=self.approval.attempt_id,
            workspace_id="workspace-fixture", seat_id="seat-fixture", foreground_generation="foreground-fixture",
            boot_id="boot-fixture", resume_epoch="resume-fixture", currentness_epoch="currentness-fixture",
            issuer_identity_sha256="33" * 32, frontend_action_sha256="44" * 32,
            workspace_sha256="55" * 32, continuity_sha256="66" * 32,
            grant_sha256="e017357409614e2597f5269be5f163e9d603332bb25028a6fb30c56b9548770f",
            state_sequence=4, lease_deadline_boottime_ns=900, issued_boottime_ns=80, cutoff_boottime_ns=950,
        )

    def issuer_matches(self, binding, *, request=None, grant=None, observed=90):
        return acquisition._issuer_bootstrap_matches(
            binding, self.request if request is None else request,
            self.grant_wire if grant is None else grant, observed,
        )

    def test_retained_bare_bootstrap_is_a_repeatable_comparison(self):
        binding = self.issuer_binding()
        self.assertNotIn(binding.expected_attempt_id, repr(binding))
        self.assertNotIn(binding.grant_sha256, repr(binding))
        with patch.object(acquisition, "_boottime", side_effect=AssertionError):
            for _ in range(2):
                self.assertIs(self.issuer_matches(binding), True)
        with patch.object(acquisition, "_invocation_fields_digest", side_effect=KeyboardInterrupt):
            with self.assertRaises(KeyboardInterrupt):
                self.issuer_matches(binding)
        with patch.object(acquisition, "_invocation_fields_digest", side_effect=AttributeError):
            with self.assertRaises(AttributeError):
                self.issuer_matches(binding)

    def test_issuer_compares_each_recommitted_grant_field(self):
        binding = self.issuer_binding()
        alternate = encode_ordinary_launch_intent(parse_ordinary_launch_args(("--mini",))).decode("ascii")
        for name, original in self.grant_fields.items():
            if name == "version":
                continue
            with self.subTest(field=name):
                if name == "intent_record":
                    value = alternate
                elif type(original) is int:
                    value = original + 1
                elif name.endswith("_sha256") or name == "request_nonce":
                    value = "da" * 32
                else:
                    value = "alternate"
                wire = self.packet(acquisition._BOOTSTRAP_GRANT, self.grant_fields | {name: value})
                rebound = replace(binding, grant_sha256=json.loads(wire)[acquisition._BOOTSTRAP_GRANT.commitment])
                self.assertIs(self.issuer_matches(rebound, grant=wire), False)

    def test_issuer_requires_original_request_and_approved_intent(self):
        binding = self.issuer_binding()
        narrowed = parse_ordinary_launch_args(("--mini",))
        other = replace(self.approval, intent=narrowed)
        self.assertFalse(self.issuer_matches(replace(binding, approval=other)))
        nonce = "ba" * 32
        request = self.packet(acquisition._BOOTSTRAP_REQUEST, {
            "version": 1, "request_nonce": nonce, "intent_record": self.intent_bytes.decode("ascii"),
        })
        wire = self.packet(acquisition._BOOTSTRAP_GRANT, {
            **self.grant_fields, "request_nonce": nonce, "request_sha256": json.loads(request)["request_sha256"],
        })
        rebound = replace(binding, grant_sha256=json.loads(wire)[acquisition._BOOTSTRAP_GRANT.commitment])
        self.assertFalse(self.issuer_matches(rebound, request=request, grant=wire))
        rebound = replace(rebound, request_wire=request)
        self.assertFalse(self.issuer_matches(rebound, request=request, grant=wire))
        self.assertTrue(self.issuer_matches(replace(rebound, request_nonce=nonce), request=request, grant=wire))
        wrong_domain = replace(binding, grant_sha256=sha256(self.grant_wire).hexdigest())
        self.assertFalse(self.issuer_matches(wrong_domain))
        self.assertFalse(self.issuer_matches(replace(binding, approval=replace(self.approval, attempt_id="other"))))

    def test_issuer_only_accepts_exact_records(self):
        binding = self.issuer_binding()
        for invalid in (
            None, object.__new__(type(binding)), replace(binding, request_wire=bytearray(self.request)),
            replace(binding, approval=object.__new__(type(self.approval))), replace(binding, approval=None),
            replace(binding, approval=replace(self.approval, intent=object.__new__(type(self.approval.intent)))),
            replace(binding, approval=replace(self.approval, attempt_id=None)),
            replace(binding, approval=replace(self.approval, device=True)),
            replace(binding, approval=replace(self.approval, inode=0)),
            replace(binding, request_nonce=None), replace(binding, state_sequence=True),
            replace(binding, workspace_id=type("Alias", (str,), {})(binding.workspace_id)),
        ):
            self.assertIs(self.issuer_matches(invalid), False)
        for raw in (self.request, self.grant_wire):
            for invalid in (
                bytearray(raw), raw + b" ", b"x" * 4097, b'{"version":1,' + raw[1:], raw[:-1] + b',"extra":1}',
                raw.replace(b'"version":1', b'"version":true', 1), raw.replace(b'default', b'unknown'),
                json.dumps(json.loads(raw), sort_keys=True, separators=(",", ":")).encode("ascii"),
            ):
                kwargs = {"request": invalid} if raw is self.request else {"grant": invalid}
                self.assertIs(self.issuer_matches(binding, **kwargs), False)

    def test_issuer_checks_every_clock_bound(self):
        binding = self.issuer_binding()
        for invalid in (True, 0, -1, acquisition._U64_MAX + 1):
            for name in ("issued_boottime_ns", "cutoff_boottime_ns", "lease_deadline_boottime_ns"):
                self.assertFalse(self.issuer_matches(replace(binding, **{name: invalid})))
            approval = replace(self.approval, deadline_boottime_ns=invalid)
            self.assertFalse(self.issuer_matches(replace(binding, approval=approval)))
            self.assertFalse(self.issuer_matches(binding, observed=invalid))
        self.assertFalse(self.issuer_matches(binding, observed=79))
        self.assertTrue(self.issuer_matches(binding, observed=80))
        self.assertTrue(self.issuer_matches(binding, observed=899))
        self.assertFalse(self.issuer_matches(binding, observed=900))
        self.assertFalse(self.issuer_matches(replace(binding, cutoff_boottime_ns=90)))
        self.assertTrue(self.issuer_matches(replace(binding, cutoff_boottime_ns=91)))
        for lease, expected in ((1000, True), (1001, False)):
            wire = self.packet(acquisition._BOOTSTRAP_GRANT, self.grant_fields | {"lease_deadline_boottime_ns": lease})
            retained = replace(
                binding, lease_deadline_boottime_ns=lease,
                grant_sha256=json.loads(wire)[acquisition._BOOTSTRAP_GRANT.commitment],
            )
            self.assertIs(self.issuer_matches(retained, grant=wire), expected)

    def test_issuer_checks_sequence_headroom_and_device_zero(self):
        for sequence, expected in ((acquisition._U64_MAX - 2, True), (acquisition._U64_MAX - 1, False)):
            wire = self.packet(acquisition._BOOTSTRAP_GRANT, {
                **self.grant_fields, "state_sequence": sequence, "data_socket_device": 0,
            })
            binding = replace(
                self.issuer_binding(), state_sequence=sequence,
                grant_sha256=json.loads(wire)[acquisition._BOOTSTRAP_GRANT.commitment],
                approval=replace(self.approval, device=0),
            )
            self.assertIs(self.issuer_matches(binding, grant=wire), expected)
            bad_device = replace(binding.approval, device=False)
            self.assertFalse(self.issuer_matches(replace(binding, approval=bad_device), grant=wire))

    def test_installed_driver_takes_the_issuer_grant(self):
        policy = self._self_issuer_policy(acquisition._ControlNative())
        receipt = Mock(side_effect=lambda _: acquisition._NativePeerPidfdReceipt(
            acquisition._PidfdState.INSTALLED, os.pidfd_open(os.getpid()), 4,
        ))
        bootstrap = acquisition._InstalledAcquisition(policy, receipt)
        def issue():
            self.control.settimeout(2)
            raw = self.control.recv(1025)
            self.control.setblocking(False)
            self.ledger.raw = raw
            self.continuation().run(raw)
            binding = self.ledger.binding
            peer = self.ledger.pair.retained
            self.assertEqual(self.ledger.pair.client.fileno(), -1)
            self.control.settimeout(2)
            peer.settimeout(2)
            self.receipt = parent_entry._EntryTransferReceipt(
                binding.expected_attempt_id, binding.approval.approval_sha256,
            )
            self.authorize_transfer(peer, binding)

        with patch.object(acquisition, "_PROCESS_USED", False), patch.object(
            acquisition, "_connect_protected_issuer", return_value=self.remote,
        ), ThreadPoolExecutor(max_workers=1) as pool:
            pending = pool.submit(issue)
            handoff = bootstrap.acquire(())
            try:
                scope = handoff.entry_scope()
                self.assertEqual(scope.approval, self.ledger.binding.approval)

                def observe(receipt, *, invocation_sha256):
                    self.assertEqual(receipt.attempt_id, scope.expected_attempt_id)
                    self.assertEqual(invocation_sha256, scope.invocation_sha256)
                    self.assertEqual(scope.connection.fileno(), -1)
                    return fixture._driver_completion(scope, acquisition._boottime())

                owner = SimpleNamespace(
                    require_current=handoff.currentness.require_current,
                    confirm_transfer=handoff.currentness.confirm_transfer,
                    observe_terminal=Mock(side_effect=observe),
                    confirm_terminal=Mock(return_value=None),
                )
                driver = fixture._joined_driver(self, scope, owner, handoff.currentness)
                self.assertEqual(driver.run(()).completion.status, "completed")
                pending.result(timeout=3)
                self.assertEqual(self.ledger.audit, ["consume", "allocate", "adopt", "authorize", "publish"])
                self.assertEqual(self.ledger.pair.retained.recv(1), b"")
                owner.confirm_terminal.assert_called_once()
            finally:
                self.assertTrue(handoff.currentness.close())

    def authorize_transfer(self, data_peer, binding):
        issuer = self.control
        request = json.loads(self.ledger.raw)
        grant = {
            "request_nonce": binding.request_nonce, "request_sha256": request["request_sha256"],
            "grant_sha256": binding.grant_sha256, "attempt_id": binding.expected_attempt_id,
            "approval_sha256": binding.approval.approval_sha256,
            "issuer_identity_sha256": binding.issuer_identity_sha256, "currentness_epoch": binding.currentness_epoch,
            "resume_epoch": binding.resume_epoch, "data_socket_device": binding.approval.device,
            "data_socket_inode": binding.approval.inode, "intent_record": request["intent_record"],
            "invocation_sha256": installed_client._invocation_fields_digest(
                self.intent_bytes, binding.expected_attempt_id, binding.approval.approval_sha256,
                (binding.workspace_id, binding.seat_id, binding.foreground_generation, binding.boot_id, binding.resume_epoch),
            ),
            "lease_deadline_boottime_ns": binding.lease_deadline_boottime_ns,
        }
        pre = acquisition._decode_wire(acquisition._PRE_CHALLENGE, issuer.recv(2049))
        self.assertIsNotNone(pre)
        lineage = {key: grant[key] for key in acquisition._LINEAGE}
        evaluated = acquisition._boottime()
        current = {
            "version": 1, "kind": "current", "phase": "pre_transfer", **lineage,
            "challenge_nonce": pre["challenge_nonce"], "state_sequence": 2, "evaluated_boottime_ns": evaluated,
            "lease_deadline_boottime_ns": grant["lease_deadline_boottime_ns"], "send_fence_id": "fence-fixture",
        }
        current["send_fence_sha256"] = acquisition._expected_fence(grant, current)
        issuer.sendall(self.packet(acquisition._CURRENT, current))
        accepted = data_peer.recv(129)
        consumed_at = acquisition._boottime()
        self.assertEqual(accepted, self.intent_bytes)
        post = acquisition._decode_wire(acquisition._POST_CHALLENGE, issuer.recv(2049))
        self.assertIsNotNone(post)
        self.assertEqual(post["consumed_send_fence_sha256"], current["send_fence_sha256"])
        self.assertEqual(post["transfer_receipt_sha256"], acquisition._transfer_commitment(grant, current, self.receipt))
        info = os.fstat(data_peer.fileno())
        issuer.sendall(self.packet(acquisition._CONSUMED, {
            "version": 1, "kind": "consumed", "phase": "post_transfer", **lineage,
            "challenge_nonce": post["challenge_nonce"], "state_sequence": 3,
            "evaluated_boottime_ns": acquisition._boottime(), "lease_deadline_boottime_ns": current["lease_deadline_boottime_ns"],
            "consumed_send_fence_sha256": current["send_fence_sha256"], "consumed_at_boottime_ns": consumed_at,
            "client_endpoint_device": grant["data_socket_device"], "client_endpoint_inode": grant["data_socket_inode"],
            "issuer_data_peer_device": info.st_dev, "issuer_data_peer_inode": info.st_ino,
            "accepted_request_sha256": sha256(accepted).hexdigest(), "transfer_receipt_sha256": post["transfer_receipt_sha256"],
        }))

    def test_missing_origin_policy_refuses_before_consume(self):
        with patch.object(self.ledger, "origin_policy", None, create=True), self.assertRaises(
            installed_client.OrdinaryInstalledClientRefused,
        ):
            self.continuation()
        self.assertFalse(self.ledger.audit)

    def test_origin_policy_must_be_read_again_before_consume(self):
        owner = self.continuation()
        with patch.object(self.ledger, "origin_policy", return_value=None, create=True), self.assertRaises(
            installed_client.OrdinaryInstalledClientRefused,
        ):
            owner.run(self.request)
        self.assertEqual(self.ledger.audit, ["abort"])

    def test_origin_policy_requires_exact_pair_and_registration(self):
        class TupleAlias(tuple):
            pass

        class DigestAlias(str):
            pass

        origin, digest = self.ledger.policy
        for policy in (
            None, (), (origin,), (origin, digest, 1), [origin, digest], TupleAlias(self.ledger.policy),
            ("INDEPENDENT", digest), (origin.value, digest), (None, digest),
            (origin, DigestAlias(digest)), (origin, "FF" * 32), (origin, digest[:-1]),
            (origin, "22" * 32), (acquisition._ActionOrigin.ENROLLED_DESKTOP, digest),
        ):
            with self.subTest(policy=policy), patch.object(self.ledger, "policy", policy), self.assertRaises(
                installed_client.OrdinaryInstalledClientRefused,
            ):
                self.continuation()
        for change in ({"origin": None}, {"effective_policy_sha256": DigestAlias(digest)}):
            with self.subTest(change=change), patch.object(self, "action", replace(self.action, **change)), self.assertRaises(
                installed_client.OrdinaryInstalledClientRefused,
            ):
                self.continuation()
        self.assertFalse(self.ledger.audit)
        self.assertTrue(self.pin.live())

    def test_enrolled_action_requires_the_matching_policy_through_publication(self):
        self.action = replace(self.action, origin=acquisition._ActionOrigin.ENROLLED_DESKTOP)
        self.ledger = IssuerLedger(self, self.action, self.request)
        with self.assertRaises(installed_client.OrdinaryInstalledClientRefused):
            self.continuation()
        self.ledger.policy = (acquisition._ActionOrigin.ENROLLED_DESKTOP, "11" * 32)
        with self.assertRaises(installed_client.OrdinaryInstalledClientRefused):
            self.action.bind(self.request, json.loads(self.request), (acquisition._ActionOrigin.INDEPENDENT, "11" * 32))
        self.continuation().run(self.request)
        self.assertEqual(self.ledger.audit, ["consume", "allocate", "adopt", "authorize", "publish"])
        self.assertEqual(self.ledger.binding.frontend_action_sha256, self.ledger.action)
        self.assertEqual(json.loads(self.remote.recv(4096))["frontend_action_sha256"], self.ledger.action)

    def test_policy_change_at_each_checkpoint_stops_without_retry(self):
        # Before consume, allocation, pair creation, issue, adoption, approval, send and publication.
        effects = ["consume", "allocate", "adopt", "authorize"]
        origin, digest = self.ledger.policy
        for replacement in ((acquisition._ActionOrigin.ENROLLED_DESKTOP, digest), (origin, "33" * 32)):
            for index, count in enumerate((0, 1, 2, 2, 2, 3, 4, 4)):
                with self.subTest(replacement=replacement, index=index):
                    self.ledger = IssuerLedger(self, self.action, self.request)
                    owner = self.continuation()
                    reads = [self.ledger.policy] * index + [replacement]
                    with patch.object(self.ledger, "origin_policy", side_effect=reads) as reader:
                        with self.assertRaises(installed_client.OrdinaryInstalledClientRefused):
                            owner.run(self.request)
                        self.assertEqual(reader.call_count, index + 1)
                    self.assertEqual(self.ledger.audit, effects[:count] + ["abort"])
                    self.assertEqual(self.ledger.failed.name, "SENT" if index == 7 else "UNSENT")
                    with self.assertRaises(installed_client.OrdinaryInstalledClientRefused):
                        owner.run(self.request)
                    if index == 7:
                        self.assertTrue(self.remote.recv(4096))
                    with self.assertRaises(BlockingIOError):
                        self.remote.recv(1, socket.MSG_DONTWAIT)

    def test_matching_replacements_cannot_repin_registration(self):
        owner = self.continuation()
        other = replace(self.action, effective_policy_sha256="aa" * 32)
        self.ledger.expected = other
        self.ledger.policy = (acquisition._ActionOrigin.INDEPENDENT, "aa" * 32)
        with patch.object(owner, "_command", other), self.assertRaises(installed_client.OrdinaryInstalledClientRefused):
            owner.run(self.request)
        self.assertEqual(self.ledger.audit, ["abort"])

    def test_recomputed_action_must_equal_consumed_action(self):
        action = self.action.bind(self.request, json.loads(self.request), self.ledger.policy)
        for reads, effects in ((2, ["consume", "allocate"]), (3, ["consume", "allocate", "adopt"])):
            self.ledger = IssuerLedger(self, self.action, self.request)
            with self.subTest(reads=reads), patch.object(
                acquisition._MatchedCommand, "bind", side_effect=[action] * (reads - 1) + ["aa" * 32],
            ) as bind, self.assertRaises(installed_client.OrdinaryInstalledClientRefused):
                self.continuation().run(self.request)
            self.assertEqual(bind.call_count, reads)
            self.assertEqual(self.ledger.audit, effects + ["abort"])

    def test_distinct_binary_commitments(self):
        action = matched_command(1)
        record = json.loads(self.request)
        policy = self.ledger.policy
        digest = action.bind(self.request, record, policy)
        self.assertEqual(digest, "e74618892e25f1593d85ca8abcd4a9d376d568a838a4c86aafc2963699a285ac")
        pair = acquisition._IssuerPair(
            "attempt-fixture", self.control, self.remote, replace(self.pin, device=3, inode=71), self.pin,
        )
        self.assertEqual(pair.approve(action, digest).approval_sha256,
                         "9ee72ef38fd5bd6f23b787a4b6b672b95d1e86f391156921c08f26d54aebe1de")
        enrolled = replace(action, origin=acquisition._ActionOrigin.ENROLLED_DESKTOP)
        desktop = enrolled.bind(self.request, record, (acquisition._ActionOrigin.ENROLLED_DESKTOP, policy[1]))
        self.assertEqual(desktop, "e1c30e4935a3fd0f2d70434f2d576a9e32bfa8182c5a68c1c0566920b182e818")
        self.assertEqual(pair.approve(enrolled, desktop).approval_sha256,
                         "14b68da7639699b0bcbabcfe58b68bcf985a50efc9d96ba95e6dd9ea06d95c0b")
        for field in fields(action):
            name = field.name
            if name in ("matched_ns", "intent_record", "origin"):
                continue
            value = getattr(action, name)
            if type(value) is int:
                changed = value + 1
            else:
                changed = "cc" * 32 if name.endswith("_sha256") else value + "x"
            with self.subTest(name=name):
                other = replace(action, **{name: changed})
                self.assertNotEqual(other.bind(self.request, record, (policy[0], other.effective_policy_sha256)), digest)
        for name in ("request_nonce", "request_sha256"):
            self.assertNotEqual(action.bind(self.request, {**record, name: "00" * 32}, policy), digest)
        self.assertNotEqual(action.bind(self.request + b" ", record, policy), digest)

    def test_no_authority_from_wire(self):
        for argv in (("--no-mini",), ("--mini",), ("--provider", "google")):
            with self.subTest(argv=argv):
                raw = acquisition._bootstrap_request(argv)
                self.ledger = IssuerLedger(self, self.action, raw)
                with patch.object(self.ledger, "consume", wraps=self.ledger.consume) as consume, self.assertRaises(
                    installed_client.OrdinaryInstalledClientRefused,
                ):
                    self.continuation().run(raw)
                consume.assert_not_called()
                self.assertEqual(self.ledger.audit, ["abort"])
                self.assertIsNone(self.ledger.pair)
        for raw in (b"", b"x" * 1025, self.request + self.request, self.request, acquisition._bootstrap_request(())):
            with self.subTest(length=len(raw)):
                self.ledger = IssuerLedger(self, self.action, b"")
                with self.assertRaises(installed_client.OrdinaryInstalledClientRefused):
                    self.continuation().run(raw)
                self.assertEqual(self.ledger.audit, ["abort"])
                self.assertIsNone(self.ledger.pair)

    def test_attempt_spent_and_no_unrelated_data_before_adoption(self):
        owner = self.continuation()
        owner.run(self.request)
        self.assertEqual(self.ledger.binding.state_sequence, 1)
        self.assertEqual(self.ledger.binding.approval.deadline_boottime_ns, self.action.submitted_ns + 285_000_000_000)
        self.assertEqual(self.ledger.binding.lease_deadline_boottime_ns,
                         self.ledger.binding.issued_boottime_ns + 2_000_000_000)
        self.assertNotIn(self.action.workspace_id, repr(self.action))
        with self.assertRaises(BlockingIOError):
            self.ledger.pair.retained.recv(1)
        with self.assertRaises(installed_client.OrdinaryInstalledClientRefused):
            owner.run(self.request)
        self.assertEqual(self.ledger.audit, ["consume", "allocate", "adopt", "authorize", "publish"])

    def test_before_consume_rejections(self):
        now = self.action.submitted_ns
        for changes in (
            dict(issuer_generation=True), dict(event_ordinal=0), dict(operator_id=""), dict(peer_sha256="x"),
            dict(matched_ns=now - 1), dict(authority_expiry_ns=now), dict(submitted_ns=2**64 - 2),
        ):
            with self.subTest(changes=changes):
                self.action = replace(matched_command(now), **changes)
                self.ledger = IssuerLedger(self, self.action, self.request)
                with self.assertRaises(installed_client.OrdinaryInstalledClientRefused):
                    self.continuation().run(self.request)
                self.assertEqual(self.ledger.audit, ["abort"])

    def test_strict_time_at_each_effect(self):
        for index, limit in ((0, 250_000_000), (1, 5_000_000_000), (2, 5_000_000_000),
                             (3, 5_000_000_000), (4, 2_000_000_000), (5, 2_000_000_000),
                             (6, 2_000_000_000), (7, 2_000_000_000), (2, -1)):
            now = self.action.submitted_ns
            self.ledger = IssuerLedger(self, self.action, self.request)
            with self.subTest(index=index, limit=limit), patch.object(
                acquisition, "_boottime", side_effect=[now] * index + [now + limit],
            ), self.assertRaises(installed_client.OrdinaryInstalledClientRefused):
                self.continuation().run(self.request)
            self.assertEqual(self.ledger.failed.name, "SENT" if index == 7 else "UNSENT")
            self.assertNotIn("publish", self.ledger.audit)

    def test_expiry_clamps_all_terms(self):
        expiry = self.action.submitted_ns + 1_000_000_000
        self.action = replace(self.action, authority_expiry_ns=expiry)
        self.ledger.expected = self.action
        self.continuation().run(self.request)
        bound = self.ledger.binding
        self.assertEqual(bound.approval.deadline_boottime_ns, expiry)
        self.assertEqual(bound.lease_deadline_boottime_ns, expiry)
        self.assertEqual(bound.cutoff_boottime_ns, expiry)

    def test_crossed_registration_and_competing_owner(self):
        for key in ("peer_sha256", "render_sha256", "currentness_epoch", "effective_policy_sha256"):
            with self.subTest(key=key):
                self.ledger = IssuerLedger(self, replace(self.action, **{key: "00" * 32}), self.request)
                with self.assertRaises(installed_client.OrdinaryInstalledClientRefused):
                    self.continuation().run(self.request)
                self.assertEqual(self.ledger.audit, ["abort"])
        self.ledger = IssuerLedger(self, self.action, self.request)
        owner = self.continuation()
        with ThreadPoolExecutor(max_workers=1) as pool:
            future = pool.submit(owner.run, self.request)
            self.assertIsInstance(future.exception(timeout=2), installed_client.OrdinaryInstalledClientRefused)
        self.assertFalse(self.ledger.audit)
        owner.run(self.request)
        self.assertEqual(self.ledger.audit.count("publish"), 1)

    def test_reentrant_consumer_cannot_publish(self):
        owner = self.continuation()
        consume = self.ledger.consume

        def nested(*args):
            with self.assertRaises(installed_client.OrdinaryInstalledClientRefused):
                owner.run(self.request)
            return consume(*args)

        with patch.object(self.ledger, "consume", side_effect=nested), self.assertRaises(
            installed_client.OrdinaryInstalledClientRefused,
        ):
            owner.run(self.request)
        self.assertEqual(self.ledger.audit, ["consume", "abort"])

    def test_interrupt_at_each_effect_preserves_first_failure(self):
        for step in ("origin_policy", "current", "consume", "allocate", "adopt", "authorize", "publish"):
            self.ledger = IssuerLedger(self, self.action, self.request)
            first = KeyboardInterrupt()
            owner = self.continuation()
            with self.subTest(step=step), patch.object(self.ledger, step, side_effect=first), patch.object(
                self.ledger, "abort", side_effect=SystemExit(),
            ) as abort, self.assertRaises(KeyboardInterrupt) as raised:
                owner.run(self.request)
            self.assertIs(raised.exception, first)
            expected = {"adopt": "PAIR_UNCERTAIN", "publish": "PUBLISH_UNCERTAIN"}
            self.assertEqual(abort.call_args.args[0].name, expected.get(step, "UNSENT"))
            if step == "adopt":
                for endpoint in abort.call_args.args[1]:
                    endpoint.close()
            with self.assertRaises(installed_client.OrdinaryInstalledClientRefused):
                owner.run(self.request)

    def test_send_uncertainty_never_retried(self):
        for outcome in (0, -1, InterruptedError(), KeyboardInterrupt()):
            self.ledger = IssuerLedger(self, self.action, self.request)
            send = Mock(side_effect=[outcome])
            owner = self.continuation()
            with self.subTest(outcome=outcome), patch.object(acquisition, "_prepare_issuer_grant", return_value=send):
                with self.assertRaises((installed_client.OrdinaryInstalledClientRefused, InterruptedError, KeyboardInterrupt)):
                    owner.run(self.request)
                self.assertEqual(self.ledger.failed.name, "UNCERTAIN")
                with self.assertRaises(installed_client.OrdinaryInstalledClientRefused):
                    owner.run(self.request)
                send.assert_called_once_with()
                self.assertNotIn("publish", self.ledger.audit)

    def test_revoke_during_send_keeps_data_gate_shut(self):
        original = acquisition._prepare_issuer_grant

        def interpose(*args):
            send = original(*args)

            def revoke():
                self.assertFalse(self.ledger.fence.locked())
                self.ledger.live = False
                return send()

            return revoke

        with patch.object(acquisition, "_prepare_issuer_grant", side_effect=interpose), self.assertRaises(
            installed_client.OrdinaryInstalledClientRefused,
        ):
            self.continuation().run(self.request)
        self.assertEqual(self.ledger.failed.name, "SENT")
        self.assertNotIn("publish", self.ledger.audit)
        self.assertEqual(self.ledger.pair.client.fileno(), -1)

    def test_immediate_fd_reuse_is_unrelated(self):
        close = socket.socket.close
        reused = []

        def reuse(endpoint):
            number = endpoint.fileno()
            close(endpoint)
            if endpoint is self.ledger.pair.client:
                other = os.open(os.devnull, os.O_RDONLY)
                self.addCleanup(os.close, other)
                self.assertEqual(number, other)
                reused.append(other)

        with patch.object(socket.socket, "close", reuse):
            self.continuation().run(self.request)
        self.assertEqual(self.ledger.audit[-1], "publish")
        self.assertEqual(len(reused), 1)
        self.assertEqual(os.read(reused[0], 1), b"")

    def test_close_uncertainty_retains_hold(self):
        close = socket.socket.close
        for error in (OSError(), KeyboardInterrupt()):
            self.ledger = IssuerLedger(self, self.action, self.request)
            calls = []

            def fault(endpoint):
                calls.append(endpoint)
                close(endpoint)
                raise error

            with self.subTest(error=error), patch.object(socket.socket, "close", fault), self.assertRaises(
                KeyboardInterrupt if isinstance(error, KeyboardInterrupt) else installed_client.OrdinaryInstalledClientRefused,
            ):
                self.continuation().run(self.request)
            self.assertEqual(calls, [self.ledger.pair.client])
            self.assertEqual(self.ledger.failed.name, "SENT_CUSTODY_UNCERTAIN")
            self.assertNotIn("publish", self.ledger.audit)

    def test_endpoint_confusion_stops_before_send(self):
        capture = acquisition._IssuerPair.capture
        for crossed in ("client_pin", "retained_pin"):
            self.ledger = IssuerLedger(self, self.action, self.request)

            def wrong_pair(*args):
                return replace(capture(*args), **{crossed: self.pin})

            with self.subTest(pin=crossed), patch.object(
                acquisition._IssuerPair, "capture", side_effect=wrong_pair,
            ), self.assertRaises(installed_client.OrdinaryInstalledClientRefused):
                self.continuation().run(self.request)
            self.assertEqual(self.ledger.audit, ["consume", "allocate", "abort"])
            self.assertIsNone(self.ledger.pending)

    def test_recomputed_grant_terms_before_send(self):
        issue = acquisition._issue_bootstrap
        for changed in ("lease_deadline_boottime_ns", "issued_boottime_ns", "cutoff_boottime_ns", "state_sequence",
                        "grant_sha256", "frontend_action_sha256"):
            self.ledger = IssuerLedger(self, self.action, self.request)

            def tamper(*args):
                binding, wire = issue(*args)
                value = getattr(binding, changed)
                return replace(binding, **{changed: value + 1 if type(value) is int else "dd" * 32}), wire

            with self.subTest(changed=changed), patch.object(
                acquisition, "_issue_bootstrap", side_effect=tamper,
            ), self.assertRaises(installed_client.OrdinaryInstalledClientRefused):
                self.continuation().run(self.request)
            self.assertEqual(self.ledger.audit, ["consume", "allocate", "adopt", "abort"])

    def test_canonical_modes_and_narrowing(self):
        grants = set()
        for argv in ((), ("--no-mini",), ("--mini",), ("--provider", "google")):
            self.action = matched_command(acquisition._boottime(), argv)
            raw = acquisition._bootstrap_request(argv)
            self.ledger = IssuerLedger(self, self.action, raw)
            self.continuation().run(raw)
            grants.add(self.ledger.binding.frontend_action_sha256)
            self.assertEqual(self.ledger.binding.approval.intent, parse_ordinary_launch_args(argv))
        self.assertEqual(len(grants), 4)

    def test_replay_loses_atomic_consume(self):
        self.ledger.spent = True
        with self.assertRaises(installed_client.OrdinaryInstalledClientRefused):
            self.continuation().run(self.request)
        self.assertEqual(self.ledger.audit, ["abort"])

    def test_privately_held_readback_differs(self):
        self.ledger.raw = acquisition._bootstrap_request(())
        with self.assertRaises(installed_client.OrdinaryInstalledClientRefused):
            self.continuation().run(self.request)
        self.assertFalse(self.ledger.spent)

    def test_wrong_control_socket_is_inert(self):
        self.pin = acquisition._DescriptorPin.capture(self.remote.fileno())
        with self.assertRaises(installed_client.OrdinaryInstalledClientRefused):
            self.continuation().run(self.request)
        self.assertEqual(self.ledger.audit, ["abort"])

    def test_only_complete_ledger_and_native_fence(self):
        for name in ("adopt", "consume", "abort", "publish", "current", "authorize", "allocate", "fence"):
            with self.subTest(name=name), patch.object(self.ledger, name, None), self.assertRaises(
                installed_client.OrdinaryInstalledClientRefused,
            ):
                self.continuation()
        for attr in ("action", "pin"):
            empty = object.__new__(type(getattr(self, attr)))
            with patch.object(self, attr, empty), self.assertRaises(installed_client.OrdinaryInstalledClientRefused):
                self.continuation()
        self.assertFalse(self.ledger.audit)

    def test_full_horizon_checked_before_consume(self):
        expired = replace(self.action, authority_expiry_ns=self.action.submitted_ns)
        with self.assertRaises(installed_client.OrdinaryInstalledClientRefused):
            expired.deadline(5_000_000_000)
        now = 2**64 - 100_000_000_000
        self.action = replace(self.action, submitted_ns=now, matched_ns=now, authority_expiry_ns=2**64 - 1)
        self.ledger.expected = self.action
        with patch.object(acquisition, "_boottime", return_value=now), self.assertRaises(
            installed_client.OrdinaryInstalledClientRefused,
        ):
            self.continuation().run(self.request)
        self.assertEqual(self.ledger.audit, ["abort"])

    def test_only_an_attempt_id_enters_pair_creation(self):
        for invalid in (None, "", (self.control, self.remote), True):
            self.ledger = IssuerLedger(self, self.action, self.request)
            with self.subTest(value=invalid), patch.object(self.ledger, "allocate", return_value=invalid), patch.object(
                socket, "socketpair",
            ) as create, self.assertRaises(installed_client.OrdinaryInstalledClientRefused):
                self.continuation().run(self.request)
            create.assert_not_called()
            self.assertIsNone(self.ledger.pair)

    def test_local_close_must_actually_detach(self):
        with patch.object(socket.socket, "close", autospec=True) as close, self.assertRaises(
            installed_client.OrdinaryInstalledClientRefused,
        ):
            self.continuation().run(self.request)
        close.assert_called_once_with(self.ledger.pair.client)
        self.assertGreaterEqual(self.ledger.pair.client.fileno(), 3)
        self.assertEqual(self.ledger.failed.name, "SENT_CUSTODY_UNCERTAIN")
        self.assertNotIn("publish", self.ledger.audit)

    def test_pre_adoption_cleanup_attempts_both_ends_once(self):
        close = socket.socket.close
        calls = []
        first = KeyboardInterrupt()
        abort = self.ledger.abort

        def interrupt_abort(state, pending):
            abort(state, pending)
            raise SystemExit(12)

        def interrupted(endpoint):
            calls.append(endpoint)
            close(endpoint)
            raise first if len(calls) == 1 else SystemExit()

        with patch.object(acquisition._IssuerPair, "capture", side_effect=OSError("private")), patch.object(
            socket.socket, "close", interrupted,
        ), patch.object(self.ledger, "abort", side_effect=interrupt_abort), self.assertRaises(KeyboardInterrupt) as raised:
            self.continuation().run(self.request)
        self.assertIs(raised.exception, first)
        self.assertIsNone(raised.exception.__context__)
        self.assertEqual(self.ledger.failed.name, "PAIR_UNCERTAIN")
        self.assertEqual(tuple(calls), self.ledger.pending)
        self.assertEqual([endpoint.fileno() for endpoint in calls], [-1, -1])
        self.assertIsNone(self.ledger.pair)

    def test_abort_interruption_propagates_after_ordinary_failure(self):
        owner = self.continuation()
        interruption = SystemExit(19)
        abort = self.ledger.abort

        def interrupt(state, pending):
            abort(state, pending)
            raise interruption

        with patch.object(self.ledger, "abort", side_effect=interrupt), self.assertRaises(SystemExit) as raised:
            owner.run(b"")
        self.assertIs(raised.exception, interruption)
        self.assertIsNone(raised.exception.__context__)
        self.assertEqual(self.ledger.failed.name, "UNSENT")
        self.assertEqual(self.ledger.audit, ["abort"])
        with self.assertRaises(installed_client.OrdinaryInstalledClientRefused):
            owner.run(self.request)
        self.assertNotIn("consume", self.ledger.audit)

    def test_ordinary_cleanup_failures_still_give_a_fixed_refusal(self):
        with patch.object(self.ledger, "current", side_effect=ValueError("private")), patch.object(
            self.ledger, "abort", side_effect=OSError("private"),
        ) as abort, self.assertRaises(installed_client.OrdinaryInstalledClientRefused) as raised:
            self.continuation().run(self.request)
        abort.assert_called_once()
        self.assertIsNone(raised.exception.__context__)
        self.assertNotIn("private", str(raised.exception))

    def test_unknown_adoption_never_closes_a_possible_ledger_handle(self):
        for result in (False, 1, None):
            self.ledger = IssuerLedger(self, self.action, self.request)
            adopt = self.ledger.adopt

            def uncertain(pair):
                adopt(pair)
                return result

            with self.subTest(result=result), patch.object(self.ledger, "adopt", side_effect=uncertain), self.assertRaises(
                installed_client.OrdinaryInstalledClientRefused,
            ):
                self.continuation().run(self.request)
            self.assertEqual(self.ledger.failed.name, "PAIR_UNCERTAIN")
            self.assertEqual(self.ledger.pending, (self.ledger.pair.client, self.ledger.pair.retained))
            self.assertTrue(all(sock.fileno() >= 3 for sock in self.ledger.pending))
            self.assertNotIn("authorize", self.ledger.audit)

    def test_pair_requires_quiet_live_local_ends(self):
        for case in ("client", "retained", "shutdown", "closed", "credentials"):
            self.ledger = IssuerLedger(self, self.action, self.request)
            adopt = self.ledger.adopt

            def changed(pair):
                adopt(pair)
                if case == "shutdown":
                    pair.client.shutdown(socket.SHUT_WR)
                elif case == "closed":
                    pair.retained.close()
                elif case == "credentials":
                    self.enterContext(patch.object(os, "getuid", return_value=os.getuid() + 1))
                else:
                    getattr(pair, case).send(b"x")
                return True

            with self.subTest(case=case), patch.object(self.ledger, "adopt", side_effect=changed), self.assertRaises(
                installed_client.OrdinaryInstalledClientRefused,
            ):
                self.continuation().run(self.request)
            self.assertEqual(self.ledger.audit, ["consume", "allocate", "adopt", "abort"])

    def test_staged_sender_rejects_bad_frames_and_native_slots(self):
        send = acquisition._prepare_issuer_grant
        for control, wire, data in ((2, self.grant_wire, 4), (3, self.grant_wire, 3), (3, self.grant_wire, False),
                                    (3, self.grant_wire + b" ", 4), (3, bytes(4097), 4)):
            with self.subTest(control=control, data=data), self.assertRaises(installed_client.OrdinaryInstalledClientRefused):
                send(control, wire, data)
        with patch.object(socket, "CMSG_SPACE", return_value=32), self.assertRaises(
            installed_client.OrdinaryInstalledClientRefused,
        ):
            self.continuation().run(self.request)
        self.assertEqual(self.ledger.audit, ["consume", "allocate", "abort"])

    def test_publish_ambiguity_or_reentry_preserves_known_delivery(self):
        for result in (False, None, 1, True):
            self.ledger = IssuerLedger(self, self.action, self.request)
            owner = self.continuation()
            publish = self.ledger.publish

            def callback(binding, pair):
                publish(binding, pair)
                if result is True:
                    with self.assertRaises(installed_client.OrdinaryInstalledClientRefused):
                        owner.run(self.request)
                return result

            with self.subTest(result=result), patch.object(self.ledger, "publish", side_effect=callback), self.assertRaises(
                installed_client.OrdinaryInstalledClientRefused,
            ):
                owner.run(self.request)
            self.assertEqual(self.ledger.failed.name, "PUBLISHED" if result is True else "PUBLISH_UNCERTAIN")
            with self.assertRaises(installed_client.OrdinaryInstalledClientRefused):
                owner.run(self.request)
            self.assertEqual(self.ledger.audit.count("publish"), 1)

    def test_known_send_stopped_before_publication(self):
        policy = self._self_issuer_policy(acquisition._ControlNative())
        receipt = Mock(side_effect=lambda _: acquisition._NativePeerPidfdReceipt(
            acquisition._PidfdState.INSTALLED, os.pidfd_open(os.getpid()), 4,
        ))
        bootstrap = acquisition._InstalledAcquisition(policy, receipt)
        acquired = Event()
        prepare = acquisition._prepare_issuer_grant

        def issue():
            self.control.settimeout(2)
            raw = self.control.recv(1025)
            self.control.setblocking(False)
            self.ledger.raw = raw
            grant = {}

            def stage(control, wire, client):
                grant.update(json.loads(wire))
                send = prepare(control, wire, client)

                def revoke():
                    self.ledger.live = False
                    return send()

                return revoke

            with patch.object(acquisition, "_prepare_issuer_grant", side_effect=stage), self.assertRaises(
                installed_client.OrdinaryInstalledClientRefused,
            ):
                self.continuation().run(raw)
            self.assertEqual(self.ledger.failed.name, "SENT")
            self.assertNotIn("publish", self.ledger.audit)
            self.assertTrue(acquired.wait(2))
            self.control.sendall(self.packet(acquisition._STOP, {
                "version": 1, "kind": "stop", "phase": "async_stop",
                **{key: grant[key] for key in acquisition._LINEAGE},
                "state_sequence": 2, "stopped_boottime_ns": acquisition._boottime(),
                "reason_code": "approval_revoked", "retired_send_fence_sha256": acquisition._NO_FENCE,
            }))

        with patch.object(acquisition, "_PROCESS_USED", False), patch.object(
            acquisition, "_connect_protected_issuer", return_value=self.remote,
        ), ThreadPoolExecutor(max_workers=1) as pool:
            pending = pool.submit(issue)
            handoff = bootstrap.acquire(())
            try:
                acquired.set()
                pending.result(timeout=3)
                self.assertTrue(handoff.stop.wait(1))
                self.assertIs(handoff.currentness._state.phase, acquisition._ControlPhase.STOPPED)
            finally:
                self.assertTrue(handoff.currentness.close_parent(handoff.connection, handoff.approval, None, False))
                self.assertTrue(handoff.currentness.close())
            self.assertIsNone(acquisition._PROCESS_OWNED)


class ControllerTests(unittest.TestCase):
    """Only protected port doubles. No real enrollment, exec or service."""

    refused = installed_client.OrdinaryInstalledClientRefused
    endpoint = IssuerTests.endpoint
    packet = IssuerTests.packet

    def setUp(self):
        fixture.OrdinaryInstalledAcquisitionControlTests.setUp(self)
        self.now = 100
        self.enterContext(patch.object(acquisition, "_boottime", side_effect=lambda: self.now))

    def make(self):
        self.now = 100
        left, right = fixture.OrdinaryEntryClientTests.pair(self)
        self.remote = right
        right.send(self.request)
        self.owner = ControllerLedger(self, left)
        return self.owner.controller()

    def test_run_one_and_reject_repeat(self):
        controller = self.make()
        self.assertIsNone(controller.run(()))
        grant = acquisition._decode_wire(acquisition._BOOTSTRAP_GRANT, self.remote.recv(4096))
        ledger = self.owner
        self.assertEqual(grant["frontend_action_sha256"], ledger.action)
        self.assertEqual(ledger.binding.cutoff_boottime_ns, 5_000_000_100)
        self.assertEqual(ledger.expected, replace(matched_command(100), origin=ledger.policy[0]))
        self.assertEqual(ledger.audit, ["begin", "display", "seal", "create", "arm", "exec", "take",
                                        "match", "read", "attach", "confirm", "consume", "allocate",
                                        "adopt", "authorize", "publish", "reconcile", "finish"])
        with self.assertRaises(self.refused):
            controller.run(())
        self.assertEqual(ledger.audit.count("finish"), 1)
        self.assertTrue(ledger.live)

    def test_expiry_clamped_before_render(self):
        for now in (109, 110, 111):
            controller = self.make()
            self.owner.snapshot = replace(self.owner.snapshot, authority_expiry_ns=110)
            self.owner.effects["begin"] = lambda n=now: setattr(self, "now", n)
            with self.subTest(now=now):
                if now == 109:
                    controller.run(())
                    self.assertEqual(self.owner.binding.cutoff_boottime_ns, 110)
                else:
                    with self.assertRaises(self.refused):
                        controller.run(())
                    self.assertEqual(self.owner.audit, ["begin", "deny", "reconcile", "finish"])

    def test_deny_fault_still_finishes_and_preserves_interruption(self):
        for primary, denial, raised in (
            (ValueError, KeyboardInterrupt, KeyboardInterrupt),
            (KeyboardInterrupt, SystemExit, KeyboardInterrupt),
            (ValueError, ValueError, self.refused),
        ):
            controller = self.make()
            self.owner.effects.update(begin=Mock(side_effect=primary), deny=Mock(side_effect=denial))
            with self.subTest(primary=primary, denial=denial), self.assertRaises(raised) as caught:
                controller.run(())
            self.assertIsNone(caught.exception.__context__)
            self.assertEqual(self.owner.audit, ["begin", "deny", "reconcile", "finish"])


    def test_foreign_attempt_cannot_preempt_the_owner(self):
        controller = self.make()
        with ThreadPoolExecutor(max_workers=1) as pool, self.assertRaises(self.refused):
            pool.submit(controller.run, ()).result()
        with patch.object(acquisition.os, "getpid", return_value=-1), self.assertRaises(self.refused):
            controller.run(())
        self.assertFalse(self.owner.audit)
        controller.run(())
        self.assertTrue(self.owner.published)

    def test_reentry_denial_reconfirms_the_same_cell_once_on_fault(self):
        for point in ("display", "arm", "reconcile", "finish"):
            for fault in (False, 1, RuntimeError):
                controller = self.make()
                owner = self.owner
                calls = []

                def reenter():
                    with self.assertRaises((self.refused, RuntimeError)):
                        controller.run(())

                def fail_first():
                    calls.append(owner.live)
                    reenter()
                    if len(calls) == 1:
                        if fault is RuntimeError:
                            raise RuntimeError
                        return fault
                    return True

                owner.effects.update({point: reenter, "deny": fail_first})
                with self.subTest(point=point, fault=fault), self.assertRaises(self.refused):
                    controller.run(())
                self.assertEqual(calls, [True, True])
                self.assertFalse(owner.live)
                self.assertEqual(owner.published, point in ("reconcile", "finish"))
                self.assertEqual(owner.audit.count("finish"), 1)
                self.assertEqual(owner.audit.count("reconcile"), 1)
                order = [s for s in owner.audit if s in ("deny", "reconcile", "finish")]
                first = {"reconcile": 1, "finish": 2}.get(point, 0)
                self.assertEqual(order[first:first + 2], ["deny", "deny"])

    def test_reentry_denial_confirmation_is_bounded_on_second_failure(self):
        for retry, expected in ((False, self.refused), (SystemExit, SystemExit)):
            controller = self.make()

            def reenter():
                with self.assertRaises(self.refused):
                    controller.run(())

            self.owner.effects.update(display=reenter, deny=Mock(side_effect=[False, retry]))
            with self.subTest(retry=retry), self.assertRaises(expected):
                controller.run(())
            self.assertEqual(self.owner.audit[-4:], ["deny", "deny", "reconcile", "finish"])
            self.assertEqual(self.owner.audit.count("deny"), 2)
            self.assertFalse(self.owner.published)

    def test_active_reentry_denies_only_the_winner(self):
        for point in ("display", "arm", "confirm", "reconcile", "finish"):
            controller = self.make()

            def repeat():
                with self.assertRaises(self.refused):
                    controller.run(())

            self.owner.effects.update({point: repeat, "deny": repeat})
            with self.subTest(point=point), self.assertRaises(self.refused):
                controller.run(())
            self.assertEqual(self.owner.audit.count("deny"), 1)
            self.assertEqual(self.owner.audit.count("reconcile"), 1)
            self.assertEqual(self.owner.audit.count("finish"), 1)
            self.assertEqual(self.owner.published, point in ("reconcile", "finish"))

    def test_failure_or_interruption_after_each_effect(self):
        steps = ("begin", "display", "seal", "create", "arm", "exec", "take", "match",
                 "read", "attach", "confirm", "consume", "reconcile", "finish")
        for point in steps:
            for fault, expected in ((RuntimeError, self.refused), (SystemExit, SystemExit)):
                controller = self.make()
                self.owner.effects[point] = Mock(side_effect=fault)
                with self.subTest(point=point, fault=fault), self.assertRaises(expected):
                    controller.run(())
                self.assertEqual(self.owner.audit.count("reconcile"), 1)
                self.assertEqual(self.owner.audit.count("finish"), 1)
                if point in ("reconcile", "finish"):
                    self.assertTrue(self.owner.published)
                    self.assertEqual(self.owner.closed, [])
                else:
                    self.assertNotIn("allocate", self.owner.audit)
                    self.assertEqual(self.owner.closed, ["ledger" if self.owner.claimed else "ingress"])
                self.assertLessEqual(self.owner.audit.count("abort"), 1)

    def test_lost_return_after_committed_consumption(self):
        for fault, expected in ((ConnectionAbortedError, self.refused), (KeyboardInterrupt, KeyboardInterrupt)):
            with self.subTest(fault=fault):
                controller = self.make()
                owner = self.owner
                consume = owner.consume

                def lose_return(*args):
                    self.assertIs(consume(*args), True)
                    raise fault

                with (patch.object(owner, "consume", lose_return),
                      patch.object(owner, "allocate", wraps=owner.allocate) as allocate,
                      patch.object(owner, "publish", wraps=owner.publish) as publish):
                    with self.assertRaises(expected):
                        controller.run(())
                    self.assertTrue(owner.spent)
                    audit = owner.audit.copy()
                    self.assertEqual(audit[-5:], ["consume", "abort", "deny", "reconcile", "finish"])
                    for step in ("consume", "reconcile", "finish"):
                        self.assertEqual(audit.count(step), 1)
                    with self.assertRaises(self.refused):
                        controller.run(())
                    self.assertEqual(owner.audit, audit)
                    self.assertTrue(owner.spent)
                    self.assertFalse(owner.published)
                    self.assertEqual(owner.closed, ["ledger"])
                    allocate.assert_not_called()
                    publish.assert_not_called()

    def test_no_rollback_at_any_live_sample(self):
        controller = self.make()
        with patch.object(acquisition, "_boottime", return_value=100) as clock:
            controller.run(())
        for index in range(clock.call_count):
            controller = self.make()
            samples = [100] * clock.call_count
            samples[index] = 99
            with self.subTest(index=index), patch.object(acquisition, "_boottime", side_effect=samples), self.assertRaises(
                self.refused,
            ):
                controller.run(())
            self.assertFalse(self.owner.published)
            self.assertEqual(self.owner.audit[-2:], ["reconcile", "finish"])

    def test_advance_in_attach_survives_handoff(self):
        controller = self.make()
        self.owner.effects["attach"] = lambda: setattr(self, "now", 120)
        original = acquisition._IssuerContinuation.run

        def regress(owner, raw):
            # A later ledger sample has recovered. Only the first handoff sample regresses.
            first = [115]
            with patch.object(acquisition, "_boottime", side_effect=lambda: first.pop() if first else self.now):
                return original(owner, raw)

        with patch.object(acquisition._IssuerContinuation, "run", regress), self.assertRaises(self.refused):
            controller.run(())
        self.assertNotIn("confirm", self.owner.audit)

    def test_advance_in_confirmation_survives_consume(self):
        controller = self.make()
        owner = self.owner
        original = owner.consume

        def regress(*args):
            result = original(*args)
            self.now = 110
            return result

        owner.effects["confirm"] = lambda: setattr(self, "now", 120)
        with patch.object(owner, "consume", regress), self.assertRaises(self.refused):
            controller.run(())
        self.assertTrue(owner.spent)
        self.assertNotIn("allocate", owner.audit)

    def test_revocation_at_attach_stops_before_construction(self):
        controller = self.make()
        self.owner.effects["attach"] = lambda: setattr(self.owner, "live", False)
        with patch.object(acquisition, "_IssuerContinuation") as continuation, self.assertRaises(self.refused):
            controller.run(())
        continuation.assert_not_called()
        self.assertEqual(self.owner.closed, ["ledger"])

    def test_early_policy_mismatch_before_constructor_consume(self):
        controller = self.make()
        real = acquisition._IssuerContinuation

        def substitute(command, *args):
            return real(replace(command, effective_policy_sha256="00" * 32), *args)

        with patch.object(acquisition, "_IssuerContinuation", side_effect=substitute), self.assertRaises(self.refused):
            controller.run(())
        self.assertNotIn("confirm", self.owner.audit)
        self.assertEqual(self.owner.closed, ["ledger"])

    def test_post_publication_cleanup_refusal_preserves_transfer(self):
        for operation in ("reconcile", "finish_invocation"):
            controller = self.make()
            port = self.owner.ingress if operation == "reconcile" else self.owner
            original = getattr(port, operation)

            def fail_cleanup(cell):
                original(cell)
                return 1

            with patch.object(port, operation, fail_cleanup), self.assertRaises(self.refused):
                controller.run(())
            self.assertTrue(self.owner.published)
            self.assertEqual(self.owner.closed, [])
            self.assertEqual(self.owner.audit[-2:], ["reconcile", "finish"])
            self.assertNotIn("abort", self.owner.audit)

    def test_rejected_begin_only_finalizes_its_own_handle(self):
        controller = self.make()
        retired = []
        with patch.object(self.owner, "begin", side_effect=self.refused), patch.object(
            self.owner, "finish_invocation", side_effect=lambda cell: retired.append(cell) or True,
        ), self.assertRaises(self.refused):
            controller.run(())
        self.assertEqual(retired, [self.owner.cell])
        self.assertFalse(self.owner.spent)

    def test_publication_return_lost_and_abort_is_not_repeated(self):
        controller = self.make()
        publish = self.owner.publish

        def lost(binding, pair):
            publish(binding, pair)
            raise RuntimeError

        with patch.object(self.owner, "publish", lost), self.assertRaises(self.refused):
            controller.run(())
        self.assertTrue(self.owner.published)
        self.assertEqual(self.owner.closed, [])
        self.assertIs(self.owner.failed, acquisition._IssuerDisposition.PUBLISH_UNCERTAIN)
        self.assertEqual(self.owner.audit[-5:], ["publish", "abort", "deny", "reconcile", "finish"])

    def test_match_cutoff_is_exclusive_through_confirmation(self):
        for point in ("take", "match", "read", "attach", "confirm"):
            controller = self.make()
            self.owner.effects[point] = lambda: setattr(self, "now", 250_000_100)
            with self.subTest(point=point), self.assertRaises(self.refused):
                controller.run(())
            self.assertFalse(self.owner.spent)
            self.assertNotIn("allocate", self.owner.audit)

    def test_clock_and_handoff_cannot_reopen(self):
        for invalid in (0, True, acquisition._U64_MAX - 285_000_000_000 + 1):
            with self.assertRaises(self.refused):
                acquisition._IngressClock(invalid)
        clock = acquisition._IngressClock(100)
        clock.constrain(120)
        with self.assertRaises(self.refused):
            clock.constrain(130)
        with self.assertRaises(self.refused):
            clock.matched(99)
        with self.assertRaises(self.refused):
            clock.consumed(matched_command(100))
        with self.assertRaises(AttributeError):
            clock.limit = 121
        clock.matched(100)
        with self.assertRaises(self.refused):
            clock.matched(100)
        self.assertEqual(clock.limit, 120)

    def test_malformed_start_and_wrong_authority(self):
        for bad in ([], ("--invalid",), (None,), ("--mini",) * 4):
            controller = self.make()
            with self.subTest(argv=bad), self.assertRaises(self.refused):
                controller.run(bad)
            self.assertNotIn("display", self.owner.audit)
            self.assertEqual(self.owner.audit[-2:], ["reconcile", "finish"])
        for change in (dict(origin=acquisition._ActionOrigin.INDEPENDENT), dict(event_ordinal=True),
                       dict(submitted_ns=99), dict(authority_expiry_ns=100), dict(workspace_id=""),
                       dict(continuity_sha256=None), dict(effective_policy_sha256="33" * 32)):
            controller = self.make()
            self.owner.snapshot = replace(self.owner.snapshot, **change)
            with self.subTest(change=change), self.assertRaises(self.refused):
                controller.run(())
            self.assertNotIn("display", self.owner.audit)
        controller = self.make()
        self.owner.policy = (acquisition._ActionOrigin.INDEPENDENT, "11" * 32)
        with self.assertRaises(self.refused):
            controller.run(())
        self.assertNotIn("display", self.owner.audit)

    def test_missing_and_crossed_producers(self):
        self.make()
        ledger = self.owner
        for port, name in ((ledger, "consume"), (ledger, "cell_current"), (ledger.ingress, "reconcile"),
                           (ledger.association, "confirm"), (ledger.supervisor, "release_exec")):
            with patch.object(port, name, None), self.assertRaises(self.refused):
                ledger.controller()
        with patch.object(ledger, "bound", return_value=1), self.assertRaises(self.refused):
            ledger.controller()
        self.assertFalse(ledger.audit)

    def test_no_reuse_of_child_or_display_ack(self):
        for change in (lambda ack: replace(ack), lambda ack: replace(ack, cell=acquisition._InvocationCell()),
                       lambda ack: replace(ack, child=replace(ack.child)), lambda ack: ack.seal.display,
                       lambda ack: replace(ack, creation_handle=acquisition._CreationHandle())):
            controller = self.make()
            arm = self.owner.arm
            with patch.object(self.owner, "arm", side_effect=lambda *args: change(arm(*args))), self.assertRaises(
                self.refused,
            ):
                controller.run(())
            self.assertNotIn("exec", self.owner.audit)
            self.assertNotIn("take", self.owner.audit)

    def test_lost_currentness_or_changed_policy(self):
        for point in ("display", "seal", "create", "arm", "exec", "read", "attach"):
            controller = self.make()
            self.owner.effects[point] = lambda: setattr(self.owner, "policy", None)
            with self.subTest(point=point), self.assertRaises(self.refused):
                controller.run(())
            self.assertEqual(self.owner.audit[-4:], [point, "deny", "reconcile", "finish"])
        controller = self.make()
        self.owner.effects["take"] = lambda: setattr(self.owner, "live", False)
        with self.assertRaises(self.refused):
            controller.run(())
        self.assertNotIn("read", self.owner.audit)

    def test_unrelated_or_substituted_match_does_not_read(self):
        for change in (lambda m: replace(m, child=replace(m.child)), lambda m: replace(m, matched_ns=99),
                       lambda m: replace(m, pin=replace(m.pin, inode=0)), lambda m: replace(m, peer_sha256=""),
                       lambda m: replace(m, connection_sha256=None)):
            controller = self.make()
            take = self.owner.take
            with patch.object(self.owner.ingress, "take_registered", side_effect=lambda *args: change(take(*args))), self.assertRaises(
                self.refused,
            ):
                controller.run(())
            self.assertNotIn("match", self.owner.audit)
            self.assertNotIn("read", self.owner.audit)

    def test_refuse_bad_packet_or_pending_data(self):
        other = self.packet(acquisition._BOOTSTRAP_REQUEST, {
            "version": 1, "request_nonce": "11" * 32,
            "intent_record": encode_ordinary_launch_intent(parse_ordinary_launch_args(("--mini",))).decode(),
        })
        for raw in (other, b"", b"x" * 1025, self.request + b" ", bytearray(self.request)):
            controller = self.make()
            self.owner.control.recv(1025)
            with patch.object(self.owner.ingress, "read_once", return_value=raw), self.assertRaises(self.refused):
                controller.run(())
            self.assertNotIn("attach", self.owner.audit)
        for change in (lambda: self.remote.send(b"x"), lambda: self.remote.close()):
            controller = self.make()
            self.owner.effects["read"] = change
            with self.assertRaises(self.refused):
                controller.run(())
            self.assertNotIn("attach", self.owner.audit)
            self.assertEqual(self.owner.closed, ["ledger"])

    def test_crossed_confirmation_cannot_spend(self):
        for change in (dict(action="00" * 32), dict(request_nonce="ee" * 32), dict(raw=b"x"),
                       dict(match=None), dict(request_sha256="dd" * 32)):
            controller = self.make()
            confirm = self.owner.confirm
            with patch.object(self.owner.association, "confirm", side_effect=lambda *args: replace(
                confirm(*args), **change,
            )), self.assertRaises(self.refused):
                controller.run(())
            self.assertNotIn("consume", self.owner.audit)
            self.assertEqual(self.owner.audit[-5:], ["confirm", "abort", "deny", "reconcile", "finish"])


class ControllerLedger(IssuerLedger):
    def __init__(self, test, control):
        self.cell = acquisition._InvocationCell()
        action = replace(matched_command(test.now), origin=acquisition._ActionOrigin.ENROLLED_DESKTOP)
        super().__init__(test, action, test.request)
        self.policy = (action.origin, action.effective_policy_sha256)
        self.snapshot = acquisition._InvocationSnapshot(cell=self.cell, **{
            f.name: getattr(action, f.name) for f in fields(acquisition._InvocationSnapshot) if f.name != "cell"
        })
        self.control = control
        self.effects = {}
        self.claimed = self.published = False
        self.closed = []
        self.association = SimpleNamespace(acknowledge=self.display, confirm=self.confirm)
        self.supervisor = SimpleNamespace(create_held=self.create, release_exec=self.release)
        self.ingress = SimpleNamespace(take_registered=self.take, read_once=self.read, reconcile=self.reconcile)

    def controller(self):
        return acquisition._EnrolledController(
            self.association, self.supervisor, self.ingress, self, self.fence, self.cell, 100,
        )

    def bound(self, cell, association, supervisor, ingress, fence, submitted):
        return (cell is self.cell and association is self.association and supervisor is self.supervisor
                and ingress is self.ingress and fence is self.fence and submitted == 100)

    def step(self, name, result=True):
        self.test.assertEqual(self.fence.locked(), name in ("begin", "seal", "arm", "match", "consume"))
        self.audit.append(name)
        if name in self.effects:
            self.effects[name]()
        return result

    def cell_current(self, cell):
        return cell is self.cell and self.live

    def begin(self, cell, submitted, cursor):
        self.cursor = cursor
        self.test.assertIs(cell, self.cell)
        self.test.assertEqual(submitted, 100)
        return self.step("begin", self.snapshot)

    def display(self, snapshot, intent, cutoff):
        self.test.assertIs(snapshot, self.snapshot)
        self.test.assertEqual(cutoff, min(5_000_000_100, snapshot.authority_expiry_ns))
        self.receipt = acquisition._InvocationDisplay(snapshot, intent, "77" * 32, "88" * 32)
        return self.step("display", self.receipt)

    def seal(self, cell, snapshot, display, intent):
        self.test.assertIs(display, self.receipt)
        self.sealed = acquisition._InvocationSeal(snapshot, display)
        return self.step("seal", self.sealed)

    def create(self, cell, seal, argv, cutoff):
        self.test.assertIs(seal, self.sealed)
        self.test.assertEqual(argv, ())
        self.child = acquisition._HeldChild(seal, acquisition._CreationHandle())
        return self.step("create", self.child)

    def arm(self, cell, child):
        self.test.assertIs(child, self.child)
        self.ack = acquisition._RegistrationAck(cell, 13, 8, self.sealed, child, child.creation_handle)
        return self.step("arm", self.ack)

    def release(self, child, ack, cutoff):
        if child is not self.child or ack is not self.ack:
            return False
        self.ack = None
        return self.step("exec")

    def take(self, cell, child, cutoff):
        pin = acquisition._DescriptorPin.capture(self.control.fileno())
        self.candidate = acquisition._RegisteredMatch(
            cell, child, self.control, pin, "99" * 32, "aa" * 32, self.test.now,
        )
        return self.step("take", self.candidate)

    def match(self, cell, child, match, deadline):
        self.test.assertIs(match, self.candidate)
        self.test.assertEqual(deadline, min(self.snapshot.authority_expiry_ns, self.test.now + 250_000_000))
        self.claimed = True
        return self.step("match")

    def read(self, match, deadline):
        self.test.assertTrue(self.claimed)
        return self.step("read", match.control.recv(1025))

    def attach(self, cell, match, command, raw):
        self.test.assertEqual(self.raw, raw)
        self.expected = command
        return self.step("attach")

    def confirm(self, seal, child, match, raw, action, deadline):
        request = json.loads(raw)
        return self.step("confirm", acquisition._ActionConfirmation(
            seal, child, match, raw, request["request_sha256"], request["request_nonce"], action,
        ))

    def consume(self, observed, raw, action, cutoff):
        proof = acquisition._ActionConfirmation.read(
            self.association, self.sealed, self.child, self.candidate, raw, action, self.cursor,
        )
        with self.fence:
            if self.spent or not self.current(observed):
                return False
            proof.verify(self.sealed, self.child, self.candidate, raw, action)
            self.cursor.sample()
            self.step("consume")
            self.spent = True
            self.action = action
            return True

    def publish(self, binding, pair):
        self.published = super().publish(binding, pair)
        return self.published

    def deny(self, cell):
        self.test.assertIs(cell, self.cell)
        self.audit.append("deny")
        if "deny" in self.effects:
            result = self.effects["deny"]()
            if result is not None and result is not True:
                return result
        self.live = False
        return True

    def close_control(self, owner):
        self.closed.append(owner)
        self.control.close()

    def reconcile(self, cell):
        if not self.claimed:
            self.close_control("ingress")
        return self.step("reconcile")

    def finish_invocation(self, cell):
        if self.claimed and not self.published:
            self.close_control("ledger")
        return self.step("finish")


class InitialAuthorizationTests(fixture._InitialCutoverFixture, unittest.TestCase):
    """Exercise the retaining parent through fixed diagnostic delivery."""

    def setup_owner(self, kind="google"):
        args = self.cutover_inputs(kind)
        self.job = fixture.first_dispatch._FirstDispatch(require_current=self.route_currentness)
        fixture.text_delivery._compose_initial(
            self.job, args["collected"], args["held"], args["owner"], args["opening"], args["first_pins"],
            args["ports"],
        )
        self.addCleanup(self.job.close)
        self.cutover_started = started = self.job._state
        pins = started.pins
        self.scope = fixture.initial_cutover._Scope(
            pins.owner_instance, pins.workspace, pins.selection, pins.composer_pins.proposal_epoch,
            started.submission.draft.digest,
        )
        self.setup_slot(kind, pins)

    def setup_slot(self, kind, pins):
        self.outer, self.fence, self.canonical = Lock(), Lock(), Lock()
        self.slot = initial_auth._InitialAuthorization(
            stop=self.stop, io_deadline=self.deadline, admission_digest=self.services.admission_digest,
            outer_guard=self.outer, grant_fence=self.fence, canonical_guard=self.canonical,
        )
        self.addCleanup(self.retire_slot, self.slot)
        self.activation = fixture.first_dispatch._FirstWriteScopeState(True, self.operation, self.approval.binding)
        self.cell = fixture.first_dispatch._FirstWriteScopeCell(self.activation)
        self.snapshot = fixture.text_delivery._Authority(
            pins.owner_instance, "holder-a", "attempt-a", self.operation, self.approval.binding,
            sha256(b"owned endpoint").hexdigest(), self.approval.binding.registration.generation,
            "approval-revision-a", "policy-revision-a", "token-revision-a", self.deadline, True,
        )
        google = kind == "google"
        native = None if google else fixture.text_delivery._ClaudeNative("2" * 32, self.claude_sdk_sha256)
        ports = self.cutover_ports
        self.reader = Mock(side_effect=self.read_owner)
        self.inputs = initial_auth._Inputs(
            approval=self.approval, target=self.target, transfer_id=self.transfer_id, expected=replace(self.snapshot),
            cell=self.cell, session="session-a" if google else "1" * 32,
            packet_sha256=sha256(self.native_wire(kind, self.prompt.encode())).hexdigest(),
            application_observer="app-observer", native_observer="native-observer", usage_observer="charge-observer",
            disposal_observer="disposal-observer", association="fallback-free-response",
            usage_policy=fixture.text_result._UsagePolicy("tokens", 4, 4, google), claude=native,
            prepare=ports.prepare, accepted_spend=ports.accepted_spend, observe_turn=ports.observe_turn,
            complete=ports.complete, observe_submission=self.cutover_submission, clock=self.observe_current_moment,
            read_before_issue=self.reader,
        )

    @staticmethod
    def retire_slot(slot):
        if slot.grant is not None:
            slot.grant.retire()

    def read_owner(self, scope, released):
        if (scope is not self.scope or released is not self.released or self.job._state is not self.cutover_started
                or released.empty_generation_sha256 != "f" * 64 or self.inputs.transfer_id != self.transfer_id
                or self.inputs.target != self.target):
            raise ValueError("owner mismatch")
        return replace(self.snapshot)

    def bind(self):
        retired = self.retire_discovery(self.scope)
        self.released = self.prepare_worker(self.job, self.scope, retired)
        self.slot.bind(self.job, self.scope, self.released, self.inputs)

    def issue(self):
        return self.slot(self.job, self.scope, self.released)

    def assert_quiet(self):
        for op in (self.services.publish, self.services.submit, self.inputs.prepare, self.inputs.accepted_spend,
                   self.inputs.observe_turn, self.inputs.complete, self.inputs.observe_submission):
            op.assert_not_called()
        self.assertEqual(self.effects, [])

    def prepare_bound(self, job, scope, retired):
        self.scope = scope
        self.released = self.prepare_worker(job, scope, retired)
        self.slot.bind(job, scope, self.released, self.inputs)
        self.assertIsNone(self.slot.grant)
        return self.released

    def bound_cutover(self, read_current):
        services = replace(self.services, prepare=self.prepare_bound, authorize=self.slot, read_authority=read_current)
        started = self.cutover_started
        return fixture.initial_cutover._InitialCutover(
            started.pins, started.collected, started.held, services, self.stop, self.deadline,
        )

    def test_crossed_identity_burns_before_issue_even_with_shared_pins(self):
        for field in ("job", "scope", "released"):
            with self.subTest(field=field):
                self.setup_owner()
                self.bind()
                args = dict(job=self.job, scope=self.scope, released=self.released)
                other = copy(self.job) if field == "job" else replace(args[field])
                self.assertIsNot(other, args[field])
                if field == "job":
                    self.assertIs(other._state, self.cutover_started)
                args[field] = other
                with patch.object(self.slot, "_issue", wraps=self.slot._issue) as issue:
                    with self.assertRaises(ProviderIntegrityError):
                        self.slot(**args)
                    issue.assert_not_called()
                self.assert_burned()
                self.assertIsNone(self.slot.grant)
                self.reader.assert_not_called()

    def test_parent_retires_populated_grant_after_lost_return(self):
        self.setup_owner()
        consumer = self.bound_cutover(self.services.read_authority)
        call = consumer._call

        def lose(callback, *args):
            result = call(callback, *args)
            if callback is self.slot:
                self.assertIs(result.grant, self.slot.grant)
                raise InterruptedError
            return result

        with patch.object(consumer, "_call", side_effect=lose):
            with self.assertRaises(ProviderIntegrityError):
                consumer(self.job)
        self.assertIs(self.slot._state, initial_auth._State.ISSUED)
        self.services.read_authority.assert_not_called()
        self.assert_quiet()
        self.assertFalse(self.slot.grant._spent)
        self.retire_slot(self.slot)
        self.assertTrue(self.slot.grant._spent)
        with self.assertRaises(ProviderIntegrityError):
            self.issue()

    def retain_worker(self, scope, issued):
        self.assertIs(scope, self.scope)
        self.assertIs(issued.released, self.released)
        self.assertIs(issued.grant, self.slot.grant)
        self.issued = issued
        self.raw = self.wire(self.request_body(), port=self.target.port)
        started = self.cutover_started
        case = self.delivery_case = fixture._FirstDispatchCase(
            self.composed, self.approval, started.submission.submitted_at, self.target, self.raw,
            dispatch=self.job, pins=started.pins, standalone=False,
        )
        case.grant = issued.grant
        case.grant_deadline = self.snapshot.grant_deadline
        self.guards = (self.fence, self.outer, self.canonical, issued.context.fence_current, self.cell, self.stop)
        self.grants.append(case.grant)
        self.session = self.inputs.session
        self.correlation = "3" if self.kind == "google" else "2" * 32
        self.packet = self.inputs.packet_sha256
        self.cutover_clock = self.inputs.clock
        self.cutover_authority = self.snapshot
        self.launch = fixture.initial_cutover._Launch(
            scope, self.released, self.transfer_id, self.binding, self.receiver, self.control.st_dev, self.control.st_ino,
            self.key, self.peer, self.namespace, self.approval.binding.placement_digest, self.target, True,
        )

    def read_after_issue(self, scope, issued):
        if self.issued is None:
            self.retain_worker(scope, issued)
        self.assertIs(issued, self.issued)
        return self.read_cutover_authority(scope, issued)

    def test_fixed_diagnostic_through_retained_slot_and_original_worker(self):
        for kind in ("google", "claude"):
            with self.subTest(kind=kind):
                args = self.cutover_inputs(kind)
                self.setup_slot(kind, args["first_pins"])
                services = replace(self.services, prepare=self.prepare_bound, authorize=self.slot,
                                   read_authority=self.read_after_issue)
                self.cutover = fixture.initial_cutover._InitialCutover(
                    args["first_pins"], args["collected"], args["held"], services, self.stop, self.deadline,
                )
                with self.observe_route() as observed:
                    result = fixture.text_delivery._run_initial_text_route(**args)
                    self.relay_task.result(timeout=3)
                    for method in (observed.take, observed.start, observed.ready, observed.construct,
                                   observed.run, observed.settle, observed.cleanup, services.submit, services.publish):
                        method.assert_called_once()
                    self.assertIs(observed.ready.call_args.args[0], self.slot._bound.job)
                    self.assertIs(observed.run.call_args.args[1], self.acquisition.peer)
                self.assertEqual(self.events[:6], ["display", "edit", "show", "enter", "start", "cutover"])
                self.assertEqual(self.composed.consume_calls, 1)
                self.assertEqual(self.reader.call_count, 2)
                self.assertEqual(self.grants, [self.slot.grant])
                self.assertTrue(self.slot.grant._spent)
                self.assert_initial_effects()
                self.assertEqual(self.publication.exchange_count, 1)
                response = bytearray()
                while len(response) < result.byte_count:
                    chunk = self.worker.recv(result.byte_count - len(response))
                    self.assertTrue(chunk)
                    response.extend(chunk)
                self.assert_stock_reply(bytes(response))
                self.parent_close()
                self.assertEqual(self.acquisition.peer.fileno(), -1)
                self.assertEqual(self.worker.recv(1), b"")

    def test_both_providers_issue_one_retained_unspent_grant_at_cutover(self):
        for kind in ("google", "claude"):
            with self.subTest(kind=kind):
                self.setup_owner(kind)

                def read_current(scope, issued):
                    self.issued = issued
                    return self.read_owner(scope, issued.released)

                consumer = self.bound_cutover(read_current)
                with patch.object(consumer, "_publish", side_effect=InterruptedError) as boundary:
                    with self.assertRaises(ProviderIntegrityError):
                        consumer(self.job)
                boundary.assert_called_once_with(self.released)
                issued = self.issued
                self.assertIs(self.slot.grant, issued.grant)
                self.assertIs(self.slot._state, initial_auth._State.ISSUED)
                self.assertIs(issued.context.ports.complete, self.cutover_ports.complete)
                self.assertIs(issued.context.clock, self.inputs.clock)
                self.assertEqual(self.reader.call_count, 2)
                self.assertFalse(issued.grant._spent)
                self.assertEqual(len({id(a.plan.acknowledged_digests) for a in (
                    issued.approval, self.approval, self.slot._bound.approval,
                )}), 3)
                with self.assertRaises(ProviderIntegrityError):
                    self.issue()
                self.assert_quiet()
                self.retire_slot(self.slot)
                self.assertTrue(issued.grant._spent)

    def test_crossed_packet_refuses_without_minting(self):
        for kind in ("google", "claude"):
            with self.subTest(kind=kind):
                self.setup_owner(kind)
                self.inputs = replace(self.inputs, packet_sha256="0" * 64)
                self.bind()
                with patch.object(initial_auth, "PreparedRouteGrant") as constructor:
                    with self.assertRaises(ProviderIntegrityError) as caught:
                        self.issue()
                self.assertEqual(caught.exception.args, ("ordinary_initial_authorization_refused",))
                self.assertIsNone(caught.exception.__context__)
                self.assertIsNone(caught.exception.__cause__)
                constructor.assert_not_called()
                self.reader.assert_not_called()
                self.assert_quiet()

    def assert_burned(self):
        self.assertIs(self.slot._state, initial_auth._State.FAILED)
        with self.assertRaises(ProviderIntegrityError):
            self.issue()
        self.assert_quiet()

    def test_crossed_or_unavailable_input_never_creates_a_grant(self):
        changes = {
            "event": lambda i: replace(i, approval=replace(i.approval, event_id="other-event")),
            "placement": lambda i: replace(i, approval=replace(i.approval, prepared_placement_digest="0" * 64)),
            "transfer": lambda i: replace(i, transfer_id="other-transfer"),
            "target": lambda i: replace(i, target=replace(i.target, output_limit=0)),
            "observer": lambda i: replace(i, native_observer=i.application_observer),
            "lease": lambda i: replace(i, cell=fixture.first_dispatch._FirstWriteScopeCell(
                replace(self.activation, lease=object()))),
            "alias": lambda i: replace(i, observe_submission=i.prepare),
            "expired": lambda i: replace(i, expected=replace(i.expected, grant_deadline=0.0)),
            "revision": lambda i: replace(i, expected=replace(i.expected, approval_revision="other-revision")),
            "generation": lambda i: replace(i, expected=replace(i.expected, credential_generation="other")),
            "usage": lambda i: replace(i, usage_policy=replace(i.usage_policy, require_total=False)),
            "unavailable": lambda i: replace(i, read_before_issue=Mock(side_effect=RuntimeError("unavailable"))),
        }
        for case, change in changes.items():
            with self.subTest(case=case):
                self.setup_owner()
                self.inputs = change(self.inputs)
                with patch.object(initial_auth, "PreparedRouteGrant") as constructor:
                    with self.assertRaises(ProviderIntegrityError):
                        self.bind()
                        self.issue()
                    self.assert_burned()
                    constructor.assert_not_called()

    def test_scope_release_and_started_state_are_identity_bound(self):
        for case in ("scope", "release", "activation", "job", "ack", "stop", "held", "duplicate"):
            with self.subTest(case=case):
                self.setup_owner()
                self.bind()
                if case == "scope":
                    self.scope = replace(self.scope)
                elif case == "release":
                    self.released = replace(self.released)
                elif case == "activation":
                    self.cell.state = replace(self.activation)
                elif case == "job":
                    self.job._state = replace(self.cutover_started)
                elif case == "ack":
                    self.approval.plan.acknowledged_digests["extra"] = "c" * 64
                elif case == "stop":
                    self.stop.set()
                elif case == "held":
                    self.enterContext(self.outer)
                else:
                    with self.assertRaises(ProviderIntegrityError):
                        self.slot.bind(self.job, self.scope, self.released, self.inputs)
                with self.assertRaises(ProviderIntegrityError):
                    self.issue()
                self.reader.assert_not_called()
                self.assertIsNone(self.slot.grant)
                self.assert_burned()

    def test_reader_reentry_even_if_caught_and_post_mint_loss(self):
        for case in ("rebind", "retry", "post", "stop", "ack"):
            with self.subTest(case=case):
                self.setup_owner()
                self.bind()

                def changed(scope, released):
                    if case == "rebind":
                        with self.assertRaises(ProviderIntegrityError):
                            self.slot.bind(self.job, scope, released, self.inputs)
                    elif case == "retry":
                        with self.assertRaises(ProviderIntegrityError):
                            self.issue()
                    elif case == "post" and self.reader.call_count == 2:
                        return replace(self.snapshot, authorized=False)
                    elif case == "stop":
                        self.stop.set()
                    elif case == "ack":
                        self.approval.plan.acknowledged_digests["crossed"] = "c" * 64
                    return self.read_owner(scope, released)

                self.reader.side_effect = changed
                with self.assertRaises(ProviderIntegrityError):
                    self.issue()
                self.assert_burned()
                if case == "post":
                    self.assertFalse(self.slot.grant._spent)
                    self.retire_slot(self.slot)
                    self.assertTrue(self.slot.grant._spent)
                else:
                    self.assertIsNone(self.slot.grant)

    def test_foreign_attempt_before_and_during_issue_cannot_poison_owner(self):
        self.setup_owner()
        with ThreadPoolExecutor(max_workers=1) as pool:
            with self.assertRaises(ProviderIntegrityError):
                pool.submit(self.slot.bind, self.job, self.scope, None, self.inputs).result(timeout=2)
            self.bind()

            def foreign(scope, released):
                with self.assertRaises(ProviderIntegrityError):
                    pool.submit(self.issue).result(timeout=2)
                return self.read_owner(scope, released)

            self.reader.side_effect = foreign
            self.assertIs(self.issue().grant, self.slot.grant)
        self.assert_quiet()

    def test_constructor_or_prepared_check_interruption_never_loses_custody(self):
        for method in ("__init__", "require_prepared"):
            with self.subTest(method=method):
                self.setup_owner()
                self.bind()
                interrupt = KeyboardInterrupt()
                with patch.object(initial_auth.PreparedRouteGrant, method, side_effect=interrupt):
                    with self.assertRaises(KeyboardInterrupt) as caught:
                        self.issue()
                self.assertIs(caught.exception, interrupt)
                self.assert_burned()
                self.assertEqual(self.reader.call_count, 1)
                if method == "__init__":
                    self.assertIsNone(self.slot.grant)
                else:
                    self.assertFalse(self.fence.locked())
                    self.retire_slot(self.slot)
                    self.assertTrue(self.slot.grant._spent)

    def test_shared_and_local_clock_floors(self):
        for case in ("shared", "local", "reentry"):
            with self.subTest(case=case):
                self.setup_owner()
                if case == "shared":
                    self.current_floor = 300
                elif case == "local":
                    readings = iter((200, 199))
                    self.inputs = replace(self.inputs, clock=lambda: replace(self.composed.now, nanoseconds=next(readings)))
                else:
                    def reentry():
                        with self.assertRaises(ProviderIntegrityError):
                            self.issue()
                        return self.clock()
                    self.inputs = replace(self.inputs, clock=reentry)
                self.bind()
                with self.assertRaises(ProviderIntegrityError):
                    self.issue()
                self.assert_burned()
                self.assertIsNone(self.slot.grant)
                self.assertEqual(self.reader.call_count, int(case == "local"))

    def test_no_early_call_or_aliased_guards_and_redacted_diagnostics(self):
        self.setup_owner()
        with self.assertRaises(ProviderIntegrityError):
            self.slot(self.job, self.scope, None)
        with self.assertRaises(ProviderIntegrityError):
            self.bind()
        self.assert_burned()
        with self.assertRaises(ProviderIntegrityError):
            initial_auth._InitialAuthorization(
                stop=self.stop, io_deadline=self.deadline, admission_digest=self.services.admission_digest,
                outer_guard=self.outer, grant_fence=self.outer, canonical_guard=self.canonical,
            )
        self.assertEqual(repr(self.slot), "_InitialAuthorization(<redacted>)")
        self.assertEqual(repr(self.inputs), "_Inputs(<redacted>)")
        self.setup_owner()
        self.bind()
        self.assertEqual(repr(self.slot._bound), "_Bound(<redacted>)")

    def test_crossed_binding_records_refuse_before_issuer_callbacks(self):
        for case in ("workspace", "epoch", "digest", "selection", "retirement", "worker",
                     "empty", "release", "admission", "grant-deadline", "different-prompt"):
            with self.subTest(case=case):
                self.setup_owner()
                scope = self.scope
                retired = self.retire_discovery(scope)
                released = self.prepare_worker(self.job, scope, retired)
                if case == "workspace":
                    scope = replace(scope, workspace="other-workspace")
                elif case == "epoch":
                    scope = replace(scope, proposal_epoch="other-proposal")
                elif case == "digest":
                    scope = replace(scope, prompt_sha256="1" * 64)
                elif case == "selection":
                    scope = replace(scope, selection=replace(scope.selection))
                elif case == "retirement":
                    retired = replace(retired, complete=False)
                elif case == "worker":
                    released = replace(released, worker_incarnation="other-worker")
                elif case == "empty":
                    released = replace(released, empty_generation_sha256="invalid")
                elif case == "release":
                    released = replace(released, guard_release_sha256="")
                elif case == "admission":
                    self.slot = initial_auth._InitialAuthorization(
                        stop=self.stop, io_deadline=self.deadline, admission_digest="0" * 64,
                        outer_guard=self.outer, grant_fence=self.fence, canonical_guard=self.canonical,
                    )
                elif case == "grant-deadline":
                    self.inputs = replace(self.inputs, expected=replace(self.snapshot, grant_deadline=float("nan")))
                else:
                    started = self.job._state
                    prompt = b"a different prompt"
                    draft = replace(started.submission.draft, prompt=prompt, digest=sha256(prompt).hexdigest())
                    self.job._state = replace(started, submission=replace(started.submission, draft=draft))
                    scope = replace(scope, prompt_sha256=draft.digest)
                self.scope = scope
                self.released = replace(released, scope=scope, retired=replace(retired, scope=scope))
                with self.assertRaises(ProviderIntegrityError):
                    self.slot.bind(self.job, scope, self.released, self.inputs)
                    self.issue()
                self.assert_burned()
                self.assertIsNone(self.slot.grant)
                self.reader.assert_not_called()

    def test_claude_wrong_challenge_session_or_sdk_never_mints(self):
        for case in ("challenge", "session", "sdk", "alias"):
            with self.subTest(case=case):
                self.setup_owner("claude")
                native = self.inputs.claude
                if case == "challenge":
                    self.inputs = replace(self.inputs, claude=replace(native, challenge="4" * 32))
                elif case == "session":
                    self.inputs = replace(self.inputs, session=native.challenge)
                elif case == "sdk":
                    self.inputs = replace(self.inputs, claude=replace(native, sdk_sha256="not-a-digest"))
                else:
                    self.inputs = replace(self.inputs, claude=replace(native, sdk_sha256=self.inputs.packet_sha256))
                self.bind()
                with self.assertRaises(ProviderIntegrityError):
                    self.issue()
                self.reader.assert_not_called()
                self.assertIsNone(self.slot.grant)
                self.assert_burned()


class ExchangeTests(unittest.TestCase):
    """Use real disposable channels and the client state machine, with no launch."""

    refused = ControllerTests.refused
    endpoint = ControllerTests.endpoint
    packet = ControllerTests.packet
    make = ControllerTests.make

    def setUp(self):
        ControllerTests.setUp(self)
        self.enterContext(patch("oc_providers.ordinary_entry_transport.time.clock_gettime_ns",
                                side_effect=lambda _: self.now))

    def prepare(self):
        controller = self.make()
        ledger = self.owner
        self.ledger_stop = Mock(return_value=True)
        self.registered = self.alive = True
        ledger.stop_exchange = self.ledger_stop
        ledger.allocate_fence = Mock(return_value="unique-fence")
        ledger.ingress.registered = lambda c, m: self.registered and c is ledger.cell and m is ledger.candidate
        ledger.supervisor.held = lambda child, handle: (
            self.alive and child is ledger.child and handle is ledger.child.creation_handle
        )

        def current(holder, transfer, committed):
            self.assertTrue(ledger.fence.locked())
            return (holder is self.exchange and transfer is self.stage and transfer.binding is ledger.binding
                    and transfer.pair is ledger.pair and (not committed or ledger.published and "finish" in ledger.audit))

        def authorize(binding, pair):
            if not IssuerLedger.authorize(ledger, binding, pair):
                return False
            self.exchange = acquisition._IssuerExchange(
                controller, ledger.candidate, ledger.expected, ledger.raw, binding, pair,
            )
            self.stage = self.exchange._transfer
            return True

        def publish(binding, pair):
            self.assertTrue(ledger.fence.locked())
            return self.exchange.stage(binding, pair) and ControllerLedger.publish(ledger, binding, pair)

        ledger.authorize, ledger.publish, ledger.exchange_current = authorize, publish, current
        return controller

    def start(self):
        self.prepare().run(())
        ledger = self.owner
        packet = acquisition._ControlNative().receive_record(
            self.remote.fileno(), acquisition._ReceiveCustody(), frozenset(), grant=True,
        )
        self.assertEqual(packet.payload, self.stage.wire)
        self.data = packet.adopt()
        self.addCleanup(self.data.close)
        self.binding = ledger.binding
        self.allowed = ledger.binding.approval
        self.endpoint = self.allowed.device, self.allowed.inode
        self.client = acquisition._CurrentnessState(self.allowed, json.loads(packet.payload),
                                                    self.binding.cutoff_boottime_ns, self.now)
        self.pre = self.client.begin_pre(self.allowed, "77" * 32, self.now)
        self.writes = []
        self.raw = self.intent_bytes
        self.now = 101
        return self.exchange

    def respond(self, raw):
        self.assertEqual(raw, self.remote.recv(2049))
        self.client.accept_packet(raw, self.now)
        self.assertTrue(self.client.publish_armed(self.now))
        self.assertTrue(self.client.finish_pre(self.endpoint, self.now))
        self.proof = parent_entry._EntryTransferReceipt(self.allowed.attempt_id, self.allowed.approval_sha256)
        self.post = self.client.begin_post(self.allowed, self.proof, "88" * 32, self.now)
        self.now += 1

    def both(self):
        self.data.send(self.raw)
        self.remote.send(self.post)

    def run_exchange(self, *, pre=None, armed=None, before=None, after=None):
        send = acquisition._ControlNative.send_record

        def write(native, fd, raw):
            self.assertFalse(self.owner.fence.locked())
            kind = json.loads(raw)["kind"]
            self.writes.append(kind)
            if before is not None:
                before(kind)
            result = send(native, fd, raw)
            if kind == "current":
                self.respond(raw)
                (armed or self.both)()
            if after is not None:
                after(kind)
            return result

        self.remote.send(self.pre if pre is None else pre)
        with patch.object(acquisition._ControlNative, "send_record", write):
            self.exchange.serve()

    def deny(self, error=None, **kwargs):
        with self.assertRaises(error or self.refused) as caught:
            self.run_exchange(**kwargs)
        self.assertIsNone(self.exchange._confirmation)
        self.assertFalse(self.exchange._staged)
        self.ledger_stop.assert_called_once()
        self.assertTrue(self.owner.spent)
        if error is None:
            self.assertIsNone(caught.exception.__context__)
        with self.assertRaises(self.refused):
            self.exchange.serve()
        self.ledger_stop.assert_called_once()

    def test_real_channels_and_client_confirmation(self):
        for together in (True, False):
            exchange = self.start()
            receive = acquisition.receive_ordinary_request

            def read(endpoint, *, deadline_boottime_ns):
                self.assertFalse(self.owner.fence.locked())
                self.assertIs(self.stage.retained, endpoint)
                self.assertEqual(deadline_boottime_ns, self.binding.lease_deadline_boottime_ns)
                self.assertIs(exchange._loan, acquisition._DataDisposition.UNKNOWN)
                result = receive(endpoint, deadline_boottime_ns=deadline_boottime_ns)
                if not together:
                    self.remote.send(self.post)
                return result

            with patch.object(acquisition, "receive_ordinary_request", side_effect=read) as reader:
                self.run_exchange(armed=self.both if together else lambda: self.data.send(self.raw))
            reader.assert_called_once()
            self.owner.allocate_fence.assert_called_once_with(self.owner.cell)
            self.assertEqual(self.writes, ["current", "consumed"])
            reply = self.remote.recv(2049)
            self.assertEqual(reply, exchange._confirmation)
            self.client.accept_packet(reply, self.now)
            self.assertTrue(self.client.finish_post(self.proof, self.endpoint, self.now))
            self.assertEqual(json.loads(reply)["issuer_data_peer_inode"], self.stage.retained_pin.inode)
            exchange.stop()
            self.client.accept_packet(self.remote.recv(2049), self.now)
            self.assertIs(self.client.phase, acquisition._ControlPhase.STOPPED)
            self.assertIsNone(exchange._confirmation)
            self.assertIsNotNone(exchange._consumption)
            self.ledger_stop.assert_called_once()
            exchange.stop()
            self.ledger_stop.assert_called_once()

    def test_successful_finish_does_not_prove_custody(self):
        for lost in ("registration", "child", "control", "retained", "commit", "current", "policy"):
            exchange = self.start()
            if lost == "registration":
                self.registered = False
            elif lost == "child":
                self.alive = False
            elif lost == "control":
                self.owner.control.close()
                with self.assertRaises(self.refused):
                    exchange.serve()
                self.ledger_stop.assert_called_once()
                continue
            elif lost == "retained":
                self.stage.retained.close()
            elif lost == "commit":
                self.owner.published = False
            elif lost == "current":
                self.owner.live = False
            else:
                self.owner.policy = (self.owner.policy[0], "00" * 32)
            with self.subTest(lost=lost):
                self.deny()
                self.assertNotIn("current", self.writes)
                self.owner.allocate_fence.assert_not_called()

    def test_failed_controller_publication_or_finish_stops_pending_slot(self):
        for effect in ("lost", "finish", "copied", "pair", "early", "repeat"):
            controller = self.prepare()
            ledger = self.owner
            publish = ledger.publish

            def changed(binding, pair):
                if effect == "copied":
                    return publish(replace(binding), pair)
                if effect == "pair":
                    return publish(binding, replace(pair))
                publish(binding, pair)
                if effect == "lost":
                    raise ValueError()
                if effect == "early":
                    with self.assertRaises(self.refused):
                        self.exchange.serve()
                if effect == "repeat":
                    return publish(binding, pair)
                return True

            ledger.publish = changed
            if effect == "finish":
                ledger.effects["finish"] = Mock(side_effect=RuntimeError)
            with self.subTest(effect=effect), self.assertRaises(self.refused):
                controller.run(())
            self.assertFalse(self.exchange._staged)
            self.assertFalse(controller._accepted)
            self.assertTrue(controller._denied)
            self.assertTrue(controller._clock._denied)
            self.ledger_stop.assert_called_once()
            with self.assertRaises(self.refused):
                self.exchange.serve()
            self.ledger_stop.assert_called_once()
            ledger.allocate_fence.assert_not_called()

    def test_control_rejects_malformed_extra_and_crossed(self):
        for layout in (acquisition._PRE_CHALLENGE, acquisition._POST_CHALLENGE):
            for field, value in (
                ("expected_state_sequence", 9), ("sent_boottime_ns", 99), ("sent_boottime_ns", 103),
                ("grant_sha256", "03" * 32), ("noncanonical", None), ("extra", None),
                ("challenge_nonce", "77" * 32), ("transfer_receipt_sha256", "03" * 32),
                ("consumed_send_fence_sha256", "12" * 32),
            ):
                post = layout is acquisition._POST_CHALLENGE
                if not post and (field not in layout.fields or field == "challenge_nonce") and value is not None:
                    continue
                self.start()

                def alter(raw):
                    if field == "noncanonical":
                        return raw + b" "
                    if field == "extra":
                        self.remote.send(raw)
                        return raw
                    record = json.loads(raw)
                    del record[layout.commitment]
                    return self.packet(layout, record | {field: value})

                def send_post():
                    self.data.send(self.raw)
                    self.remote.send(alter(self.post))

                with self.subTest(post=post, field=field):
                    self.deny(pre=None if post else alter(self.pre), armed=send_post)
                    self.assertEqual(self.exchange._consumption is not None, post)
                    self.assertNotIn("consumed", self.writes)

    def test_data_must_be_independently_ready_and_exact(self):
        for mode in ("early", "late", "extra", "wrong", "malformed", "disconnected"):
            self.start()
            if mode == "early":
                self.data.send(self.raw)

            def data():
                if mode == "disconnected":
                    self.data.close()
                    return
                self.remote.send(self.post)
                if mode != "late":
                    self.data.send({
                        "wrong": encode_ordinary_launch_intent(parse_ordinary_launch_args(("--mini",))),
                        "malformed": self.raw + b" ",
                    }.get(mode, self.raw))
                if mode == "extra":
                    self.data.send(self.raw)

            with self.subTest(mode=mode), patch.object(
                acquisition, "receive_ordinary_request", wraps=acquisition.receive_ordinary_request,
            ) as read:
                self.deny(armed=data)
                self.assertEqual(read.call_count, int(mode in ("wrong", "malformed", "extra")))
                self.assertIsNone(self.exchange._consumption)
                if mode == "malformed":
                    self.assertIs(self.exchange._loan, acquisition._DataDisposition.SOCKET_CLOSED)

    def test_lost_receive_return_stop_and_interruption(self):
        for problem in ("closed", "returned", "lost", "reentered", "interrupt", "before"):
            self.start()
            real = acquisition.receive_ordinary_request

            def receive(endpoint, **deadline):
                if problem == "closed":
                    raise acquisition.OrdinaryEntryTransportRefused()
                if problem == "before":
                    self.exchange.stop()
                result = real(endpoint, **deadline)
                if problem == "interrupt":
                    raise KeyboardInterrupt()
                if problem == "lost":
                    raise ValueError()
                if problem == "returned":
                    return self.data, result[1]
                if problem == "reentered":
                    with self.assertRaises(self.refused):
                        self.exchange.serve()
                return result

            with self.subTest(problem=problem), patch.object(acquisition, "receive_ordinary_request", receive):
                self.ledger_stop.side_effect = SystemExit
                self.deny(KeyboardInterrupt if problem == "interrupt" else SystemExit)
                self.assertIsNone(self.exchange._consumption)
                expected = acquisition._DataDisposition
                self.assertIs(self.exchange._loan, expected.LIVE if problem in ("before", "reentered") else expected.UNKNOWN)
                self.assertGreaterEqual(self.stage.retained.fileno(), 0)

    def test_sticky_denial_while_fenced(self):
        for point in ("fence", "held", "register", "callback"):
            exchange = self.start()

            def denied(*_):
                self.assertTrue(self.owner.fence.locked())
                with self.assertRaises(self.refused):
                    exchange.serve()
                return True

            if point == "fence":
                self.owner.allocate_fence.side_effect = denied
            elif point == "held":
                exchange._held = denied
            elif point == "register":
                exchange._registered = denied
            else:
                exchange._current_attempt = denied
            self.deny()
            self.assertEqual(self.writes, ["stop"])

    def after_data_verification(self, action):
        exchange = self.exchange
        receive = exchange._receive
        verify = acquisition._IssuerPair.verify_retained
        observed = []

        def check(pair):
            verify(pair)
            if not observed:
                self.assertIs(pair, self.stage.pair)
                self.assertTrue(self.owner.fence.locked())
                self.assertFalse(exchange._decision.locked())
                observed.append(pair)
                action()

        def received():
            raw = receive()
            self.enterContext(patch.object(acquisition._IssuerPair, "verify_retained", check))
            return raw

        self.enterContext(patch.object(exchange, "_receive", received))
        return observed

    def assert_stopped_fence(self, expected):
        self.assertEqual(self.writes, ["current", "stop"])
        raw = self.remote.recv(2049, socket.MSG_DONTWAIT)
        stopped = json.loads(raw)
        self.assertEqual(stopped["state_sequence"], 3)
        self.assertEqual(stopped["retired_send_fence_sha256"], expected)
        self.client.accept_packet(raw, self.now)
        self.assertIs(self.client.phase, acquisition._ControlPhase.STOPPED)

    def test_supervisor_stop_wins_at_final_peer_check(self):
        exchange = self.start()
        stopped = []

        def stop():
            with ThreadPoolExecutor(max_workers=1) as worker:
                worker.submit(exchange.stop).result(timeout=1)
            stopped.append(exchange._consumption)

        observed = self.after_data_verification(stop)
        self.deny()
        self.assertEqual(observed, [self.stage.pair])
        self.assertEqual(stopped, [None])
        self.assertIsNone(exchange._consumption)
        self.assert_stopped_fence(exchange._current["send_fence_sha256"])

    def test_lease_expires_during_final_peer_check(self):
        exchange = self.start()

        def expire():
            self.now = self.binding.lease_deadline_boottime_ns

        observed = self.after_data_verification(expire)
        self.deny()
        self.assertEqual(observed, [self.stage.pair])
        self.assertIsNone(exchange._consumption)
        self.assertEqual(self.writes, ["current"])

    def test_consumption_wins_before_supervisor_stop_at_sequence_two(self):
        exchange = self.start()
        confirm = exchange._confirm
        history = []
        samples = []

        def sample():
            samples.append((self.owner.fence.locked(), exchange._decision.locked()))
            return self.now

        def advance():
            self.now += 1
            self.enterContext(patch.object(acquisition, "_boottime", side_effect=sample))

        def stop():
            history.append(exchange._consumption)
            with ThreadPoolExecutor(max_workers=1) as worker:
                worker.submit(exchange.stop).result(timeout=1)
            confirm()

        observed = self.after_data_verification(advance)
        with patch.object(exchange, "_confirm", stop):
            self.deny()
        self.assertEqual(observed, [self.stage.pair])
        self.assertIsNotNone(exchange._consumption)
        self.assertIs(exchange._consumption, history[0])
        self.assertEqual(exchange._consumption["consumed_send_fence_sha256"], exchange._current["send_fence_sha256"])
        self.assert_stopped_fence("0" * 64)
        self.assertEqual(exchange._consumption["consumed_at_boottime_ns"], self.now)
        self.assertEqual(samples[0], (True, True))

    def test_ordered_stop_at_writes_and_ambiguous_send(self):
        for kind in ("current", "consumed"):
            for moment in ("before", "after", "lost", "expired"):
                exchange = self.start()

                def stop(observed):
                    if observed == kind:
                        with ThreadPoolExecutor(max_workers=1) as worker:
                            worker.submit(exchange.stop).result(timeout=1)
                        if moment == "lost":
                            raise OSError()
                        if moment == "expired":
                            self.now = self.binding.lease_deadline_boottime_ns

                with self.subTest(kind=kind, moment=moment):
                    self.deny(**{"before" if moment == "before" else "after": stop})
                    prefix = ["current"] if kind == "current" else ["current", "consumed"]
                    uncertain = moment in ("lost", "expired")
                    self.assertEqual(self.writes, prefix if uncertain else prefix + ["stop"])
                    self.assertEqual(exchange._write_uncertain, uncertain)
                    self.assertEqual(exchange._consumption is not None, kind == "consumed")
                    if kind == "consumed":
                        self.client.accept_packet(self.remote.recv(2049), self.now)
                    if not uncertain:
                        self.client.accept_packet(self.remote.recv(2049), self.now)
                        self.assertIs(self.client.phase, acquisition._ControlPhase.STOPPED)

    def test_clock_and_entry_boundaries(self):
        for point in ("equal", "post", "pre", "regression", "bool", "lease", "late", "fence"):
            exchange = self.start()
            if point == "pre":
                self.now = 100 + acquisition._CALLBACK_NS
            if point == "bool":
                self.now = True
            if point == "regression":
                self.now = 99
            if point == "lease":
                self.now = self.binding.lease_deadline_boottime_ns
            if point == "fence":
                self.owner.allocate_fence.return_value = True
            if point == "late":
                self.owner.allocate_fence.side_effect = lambda _: setattr(self, "alive", False) or "fence"

            def timing():
                self.now = 101 if point == "equal" else 102
                self.both()

            with self.subTest(point=point):
                original = exchange._consume

                def consume():
                    original()
                    self.now = 101 + acquisition._CALLBACK_NS

                with patch.object(exchange, "_consume", consume):
                    self.deny(armed=timing)
                self.assertNotIn("consumed", self.writes)
                self.assertEqual(exchange._consumption is not None, point == "post")
                if point in ("pre", "post"):
                    self.assertEqual(self.writes, ["stop"] if point == "pre" else ["current", "stop"])
                    self.assertFalse(exchange._write_uncertain)
                    self.client.accept_packet(self.remote.recv(2049), self.now)
                    self.assertIs(self.client.phase, acquisition._ControlPhase.STOPPED)

    def test_first_stop_and_stop_notification_fault(self):
        exchange = self.start()
        self.ledger_stop.side_effect = KeyboardInterrupt
        with self.assertRaises(KeyboardInterrupt):
            exchange.stop()
        self.assertTrue(exchange._stopped)
        self.ledger_stop.assert_called_once()
        exchange.stop()
        self.ledger_stop.assert_called_once()

    def test_poll_heartbeat_and_stop_before_final_release(self):
        exchange = self.start()
        poll = acquisition._ControlNative.poll_once
        first = True

        def heartbeat(native, interests, limit):
            nonlocal first
            self.assertFalse(self.owner.fence.locked())
            if first:
                first = False
                self.now += 1
                return 0, 0
            return poll(native, interests, limit)

        original = exchange._exchange_once

        def late_stop():
            original()
            exchange.stop()

        with patch.object(acquisition._ControlNative, "poll_once", heartbeat), patch.object(
            exchange, "_exchange_once", late_stop,
        ):
            with self.assertRaises(self.refused):
                self.run_exchange()
        self.assertFalse(first)
        self.assertEqual(self.writes, ["current", "consumed", "stop"])
        self.assertIsNone(exchange._confirmation)
        self.ledger_stop.assert_called_once()

    def test_pending_data_identity_deadline_and_premature_registration_loss(self):
        for effect in ("before", "bound", "pending", "clock", "cross", "peer", "copied"):
            exchange = self.start()
            if effect == "before":
                exchange.stop()
            if effect == "bound":
                exchange._controller._accepted = False
            if effect == "pending":
                exchange._staged = False
            if effect == "clock":
                exchange._controller._clock = copy(exchange._clock)
            if effect == "cross":
                exchange._transfer = replace(self.stage, binding=replace(self.binding))
            if effect == "peer":
                self.owner.candidate = replace(self.owner.candidate)
            if effect == "copied":
                self.owner.binding = replace(self.binding)
            with self.subTest(effect=effect):
                self.deny()
                self.owner.allocate_fence.assert_not_called()

    def test_independent_registration_must_survive_fence_allocation(self):
        self.start()

        def allocate(_):
            self.registered = False
            return "fence"

        self.owner.allocate_fence.side_effect = allocate
        self.deny()
        self.assertEqual(self.writes, ["stop"])

    def test_lost_shutdown_ack_and_short_write_keep_custody(self):
        exchange = self.start()
        self.ledger_stop.side_effect = RuntimeError
        sender = Mock(return_value=False)
        self.remote.send(self.pre)
        with patch.object(acquisition._ControlNative, "send_record", sender), self.assertRaises(self.refused):
            exchange.serve()
        sender.assert_called_once()
        self.assertTrue(exchange._settlement_pending)
        self.assertTrue(exchange._write_uncertain)
        exchange.stop()
        self.ledger_stop.assert_called_once()
        self.assertGreaterEqual(self.stage.retained.fileno(), 0)

    def test_consumed_does_not_authorize_second_exchange(self):
        exchange = self.start()
        self.run_exchange()
        self.assertTrue(exchange._confirmation)
        with self.assertRaises(self.refused):
            exchange.serve()
        self.assertIsNone(exchange._confirmation)
        self.ledger_stop.assert_called_once()
        self.owner.allocate_fence.assert_called_once()

    def test_reject_data_descriptor_and_extra_control_at_arm(self):
        self.start()
        self.owner.allocate_fence.side_effect = lambda _: self.remote.send(self.pre) and "fence"
        self.deny()
        self.assertNotIn("current", self.writes)
        self.start()
        with patch.object(acquisition._ControlNative, "receive_record", return_value=None):
            self.deny()
        self.owner.allocate_fence.assert_not_called()

    def test_stop_before_transport_keeps_original_wrapper(self):
        exchange = self.start()
        receive = exchange._receive

        def stop_before_call():
            self.assertFalse(self.owner.fence.locked())
            exchange.stop()
            return receive()

        with patch.object(exchange, "_receive", stop_before_call), patch.object(
            acquisition, "receive_ordinary_request",
        ) as transport:
            self.deny()
        transport.assert_not_called()
        self.assertIs(self.ledger_stop.call_args.args[2], acquisition._DataDisposition.LIVE)
        self.assertTrue(self.stage.retained_pin.live())
        self.assertEqual(self.stage.retained.fileno(), self.stage.retained_pin.number)

    def test_only_owner_can_enter_or_settle(self):
        for operation in ("stop", "stage", "serve"):
            for changed in ("process", "controller", "thread"):
                exchange = self.start()
                action = getattr(exchange, operation)
                args = (self.binding, self.stage.pair) if operation == "stage" else ()
                with self.subTest(operation=operation, changed=changed), patch.object(
                    acquisition._ControlNative, "send_record",
                ) as send:
                    if changed == "thread":
                        with ThreadPoolExecutor(max_workers=1) as pool:
                            call = pool.submit(action, *args)
                            if operation == "stop":
                                call.result(timeout=1)
                            else:
                                with self.assertRaises(self.refused):
                                    call.result(timeout=1)
                    else:
                        target = exchange if changed == "process" else exchange._controller
                        with patch.object(target, "_pid", -1), self.assertRaises(self.refused):
                            action(*args)
                    send.assert_not_called()
                    self.ledger_stop.assert_not_called()
                    self.assertFalse(exchange._used)
                    self.assertTrue(exchange._staged)
                    self.assertEqual(exchange._denied, operation == "stop" and changed == "thread")
                exchange.stop()
                self.ledger_stop.assert_called_once()

    def test_missing_ports_refuse_before_grant(self):
        for method in ("registered", "held", "stop_exchange", "exchange_current", "allocate_fence"):
            controller = self.prepare()
            ledger = self.owner
            port = {"registered": ledger.ingress, "held": ledger.supervisor}.get(method, ledger)
            setattr(port, method, None)
            with self.subTest(method=method), self.assertRaises(self.refused):
                controller.run(())
            self.assertIsNone(controller._transfer)
            self.assertNotIn("publish", ledger.audit)
            self.assertIs(ledger.failed, acquisition._IssuerDisposition.UNSENT)

    def test_nested_handles_are_exact_before_issuance(self):
        for name in ("child", "seal", "creation_handle"):
            controller = self.prepare()
            ledger = self.owner
            authorize = ledger.authorize

            def substitute(binding, pair):
                child = ledger.child
                if name == "child":
                    child = SimpleNamespace(seal=child.seal, creation_handle=child.creation_handle)
                elif name == "seal":
                    seal = SimpleNamespace(snapshot=child.seal.snapshot, display=child.seal.display)
                    child = replace(child, seal=seal)
                else:
                    child = replace(child, creation_handle=object())
                ledger.candidate = replace(ledger.candidate, child=child)
                return authorize(binding, pair)

            ledger.authorize = substitute
            with self.subTest(name=name), self.assertRaises(self.refused):
                controller.run(())
            self.assertIsNone(controller._transfer)
            self.assertNotIn("publish", ledger.audit)

    def test_supervisor_stop_at_controller_finish(self):
        for point in ("reconcile", "finish"):
            controller = self.prepare()
            ledger = self.owner
            active = []

            def deny():
                with ThreadPoolExecutor(max_workers=1) as worker:
                    worker.submit(self.exchange.stop).result(timeout=1)
                self.ledger_stop.assert_not_called()

            def settle(*_):
                active.append(controller._active)
                return True

            ledger.effects[point] = deny
            self.ledger_stop.side_effect = settle
            with self.subTest(point=point), self.assertRaises(self.refused):
                controller.run(())
            self.assertEqual(active, [True])
            self.assertFalse(controller._accepted)
            self.assertFalse(controller._active)
            self.assertTrue(controller._denied)
            self.assertTrue(controller._clock._denied)
            self.assertEqual(ledger.audit.count("deny"), 1)
            if point == "reconcile":
                self.assertLess(ledger.audit.index("deny"), ledger.audit.index("finish"))
            self.assertEqual(self.remote.recv(4096), self.stage.wire)
            self.assertEqual(json.loads(self.remote.recv(2049))["kind"], "stop")

    def test_latched_stop_settles_inside_reader_before_interrupt(self):
        exchange = self.start()
        original = exchange._exchange_once
        held = []

        def completed():
            original()
            with ThreadPoolExecutor(max_workers=1) as worker:
                worker.submit(exchange.stop).result(timeout=1)
            self.ledger_stop.assert_not_called()

        def settle(*_):
            held.append(exchange._reader.locked())
            raise KeyboardInterrupt()

        self.ledger_stop.side_effect = settle
        with patch.object(exchange, "_exchange_once", completed):
            self.deny(KeyboardInterrupt)
        self.assertEqual(held, [True])
        self.assertFalse(exchange._reader.locked())
        self.assertEqual(self.writes, ["current", "consumed", "stop"])

    def test_immediate_retirement_after_definite_consumed(self):
        exchange = self.start()
        accepted = []

        def retire(kind):
            if kind == "consumed":
                reply = self.remote.recv(2049)
                self.client.accept_packet(reply, self.now)
                self.assertTrue(self.client.finish_post(self.proof, self.endpoint, self.now))
                self.data.close()
                self.remote.close()
                accepted.append(reply)

        self.run_exchange(after=retire)
        self.assertEqual(accepted, [exchange._confirmation])
        self.assertEqual(self.writes, ["current", "consumed"])
        self.ledger_stop.assert_not_called()

    def test_uncertain_close_remains_quarantined_even_with_negative_fileno(self):
        exchange = self.start()

        def lose_return(endpoint, **_):
            endpoint.close()
            raise entry_transport.OrdinaryEntryTransportCloseUncertain()

        with patch.object(acquisition, "receive_ordinary_request", lose_return):
            self.deny()
        self.assertEqual(self.stage.retained.fileno(), -1)
        self.assertIs(exchange._loan, acquisition._DataDisposition.UNKNOWN)
        self.assertIs(self.ledger_stop.call_args.args[2], exchange._loan)

    def test_expired_committed_head_is_never_skipped_or_retried(self):
        exchange = self.start()
        flush = exchange._flush

        def expire():
            self.now = exchange._limit
            flush()

        with patch.object(exchange, "_flush", expire):
            self.deny()
        self.assertEqual(self.writes, [])
        self.assertFalse(exchange._write_uncertain)
        self.assertEqual(len(exchange._outbox), 1)


class InstalledBridgeTests(unittest.TestCase):
    """Only in-memory records, simulated custody and synchronous reader scheduling."""

    BASE = 10_000_000_000  # Realistic CLOCK_BOOTTIME uptime for the scaled fixtures

    def setUp(self):
        self.vector = fixture.OrdinaryInstalledAcquisitionControlTests()
        self.vector.setUp()
        self.addCleanup(self.vector.doCleanups)
        self.enterContext(patch.object(acquisition, "_PROCESS_USED", False))
        self.now = 150
        self.enterContext(patch.object(acquisition, "_boottime", side_effect=lambda: self.now))
        self.closed = []
        self.enterContext(patch.object(acquisition, "_pinned_socket", return_value=True))
        self.enterContext(patch.object(acquisition, "_current_bound_peer", return_value=True))
        self.enterContext(patch.object(acquisition, "_close_raw", side_effect=self.close_raw))
        self.enterContext(patch.object(acquisition, "_close_adopted", side_effect=self.close_socket))
        self.enterContext(patch.object(acquisition, "_closed_fd", side_effect=AssertionError("historical probe")))
        self.native_type = acquisition._ControlNative
        self.enterContext(patch.object(acquisition, "_ControlNative", side_effect=AssertionError("native")))
        self.owner = SimpleNamespace(version=object(), expectation=object(), current=Mock(return_value=True),
                                     corroborate=Mock(return_value=True), adopted=Mock(return_value=True),
                                     terminal_seal=Mock(), final_boundary=Mock(return_value=(True, True)))
        self.latch, self.bind, self.unbind = (Mock(return_value=0) for _ in range(3))
        self.binding = acquisition._InstalledBinding((), self.owner, Mock(), self.bind, self.unbind, self.latch)
        self.native = Mock()
        self.native.wake_once.return_value = self.native.drain_wake.return_value = True
        self.resources = SimpleNamespace(
            data=Mock(), control=Mock(), data_pin=self.pin(41), data_peer=self.pin(42),
            control_pin=self.pin(43), control_peer=self.pin(44), wake=self.pin(45),
            control_identity=object(), expectation=object(),
        )
        self.resources.data.fileno.return_value = 41
        self.state = self.vector.state()
        self.custody = acquisition._ReceiveCustody()
        self.bridge = acquisition._RemoteEntryCurrentness(
            self.native, self.resources, self.custody, self.state, guarded_data=True, binding=self.binding,
        )
        self.monitor = self.bridge._monitor = Mock(ident=None)
        self.monitor.join.return_value = None
        self.monitor.is_alive.return_value = False
        self.owned = acquisition._BootstrapOwned(bridge=self.bridge, binding=self.binding, custody=self.custody)
        acquisition._PROCESS_OWNED = self.owned
        self.invocation = self.vector.grant["invocation_sha256"]
        self.receipt = self.vector.receipt
        self.refused = installed_client.OrdinaryInstalledClientRefused
        self.uncertain = installed_client.OrdinaryInstalledClientCloseUncertain
        self.terminal_error = installed_client.OrdinaryInstalledClientTerminalUncertain

    @staticmethod
    def pin(number):
        return SimpleNamespace(number=number, live=Mock(return_value=True))

    def close_raw(self, fd, _custody, **_):
        self.assertNotIn(fd, self.closed)
        self.closed.append(fd)

    def close_socket(self, connection, fd, custody, **options):
        self.close_raw(fd, custody, **options)
        connection.fileno.return_value = -1

    def started(self):
        self.binding.bind(self.resources.wake, 800)
        self.bridge._started = self.bridge._returned = self.bridge._start_attempted = True
        self.monitor.ident = 11
        self.bridge.begin_parent()

    def retired(self):
        self.started()
        self.state = self.bridge._state = self.vector.post_challenge()
        self.state.accept_packet(self.vector.consumed(), 145)
        self.assertTrue(self.state.finish_post(self.receipt, self.vector.endpoint, 146))
        self.assertTrue(self.bridge.close_parent(self.resources.data, self.vector.approval, self.receipt, True))
        self.assertTrue(self.bridge.normally_retired(self.resources.data))
        self.assertEqual(self.closed, [41, 42])
        self.scope = acquisition._ForegroundScope(
            self.owner.version, self.resources.control_identity, self.state._confirmation,
            "11" * 32, "12" * 32, 1500, 1400, 80, 300, 2000, 1900,
        )
        self.enterContext(patch.object(acquisition, "_retained_foreground", side_effect=lambda *_: self.scope))
        self.native.send_record.side_effect = self.reply
        self.sent = []

    def packet(self, layout, **extra):
        phase = self.bridge._foreground
        return acquisition._exchange_packet(layout, {
            **phase.common, "version": 1, **dict(layout.labels),
            "candidate_sha256": "ab" * 32, "previous_sha256": phase.previous,
            "state_sequence": phase.sequence + 1, "observed_boottime_ns": self.now, **extra,
        })

    def reply(self, fd, raw):
        self.assertEqual(fd, 43)
        phase = self.bridge._foreground
        self.assertIsNone(phase.adoption)
        self.assertFalse(self.bridge._condition._is_owned())
        self.assertFalse(self.bridge._inspection.locked())
        self.sent.append(json.loads(raw)["kind"])
        self.now += 10
        packet = self.packet(phase.expected, issuer_data_retirement_sha256="13" * 32,
                             active_cutoff_boottime_ns=1400, activation_acceptance_sha256="14" * 32)
        self.deliver(packet)
        self.assertIsNone(phase.adoption)
        return True

    def deliver(self, raw):
        self.native.receive_record.return_value = SimpleNamespace(payload=raw)
        with patch.object(type(self.bridge), "_is_monitor", return_value=True):
            self.bridge._monitor_record()

    def activate(self):
        self.retired()
        return self.bridge.adopt_foreground(self.receipt, invocation_sha256=self.invocation)

    def observed(self):
        adoption = self.activate()
        self.assertEqual((adoption.adopted_ns, adoption.short_cutoff_ns, adoption.active_cutoff_ns), (180, 800, 1400))
        self.assertEqual(self.sent, ["ready", "accept", "active_ack"])
        self.assertTrue(self.bridge._handle_ready((0, 0, acquisition.select.POLLIN)))
        self.now = 1150
        self.assertTrue(self.bridge._handle_ready((0, 0, 0)))
        completion = installed_client._TerminalCompletion(
            self.receipt.attempt_id, self.receipt.approval_sha256, self.invocation, "workspace-fixture",
            "seat-fixture", "foreground-fixture", "boot-fixture", "resume-fixture",
            "completion-fixture", "completed", 1100, "0" * 64,
        )
        completion = replace(completion, terminal_commitment=installed_client._terminal_digest(completion))
        phase = self.bridge._foreground
        self.seal = acquisition._TerminalSeal(self.scope, adoption, phase.candidate, phase.issuer_digest,
                                               object(), completion, "15" * 32, "16" * 32)
        self.owner.terminal_seal.return_value = self.seal
        self.deliver(self.packet(acquisition._TERMINAL, terminal_kind="completed",
                                  terminal_evidence_sha256="15" * 32, foreground_retirement_sha256="16" * 32))
        self.assertIs(self.bridge.observe_terminal(self.receipt, invocation_sha256=self.invocation), completion)
        return completion

    def confirmed(self):
        result = self.observed()
        self.now = 1300
        terminal = self.bridge.confirm_terminal(result, observed_floor_ns=1200)
        self.assertEqual((terminal.confirmed_ns, terminal.cleanup_cutoff_ns), (1300, 1600))
        self.assertIs(self.bridge._foreground.terminal, terminal)
        self.now = 1450
        self.monitor.join.side_effect = self.orderly_join

    def orderly_join(self, _timeout):
        self.bridge._handle_ready((0, 0, acquisition.select.POLLIN))

    def test_missing_registration_refuses_before_any_native_or_process_claim(self):
        ports = Mock(), self.bind, self.unbind, self.latch
        with self.assertRaises(self.refused):
            acquisition._installed_acquisition((), *ports)
        ports[0].assert_not_called()
        self.bind.assert_not_called()
        self.assertFalse(acquisition._PROCESS_USED)

    def test_marker_precedes_failed_or_lost_begin_and_blocks_direct_close(self):
        self.bridge._started = True
        self.latch.side_effect = KeyboardInterrupt()
        with self.assertRaises(KeyboardInterrupt):
            self.bridge.begin_parent()
        self.latch.side_effect = None
        with self.assertRaises(self.uncertain):
            self.bridge.settle_entry()
        self.assertNotIn(41, self.closed)
        self.assertTrue(self.custody.quarantined)
        self.assertIs(acquisition._PROCESS_OWNED, self.owned)

    def test_no_start_or_bind_has_no_join_or_orderly_or_unbind_credit(self):
        result = self.bridge.settle_entry()
        self.assertFalse(any((result.joined, result.orderly_ack, result.unbound, result.wake_quiescent)))
        self.assertEqual(self.closed, [41, 42, 45, 43, 44])
        self.unbind.assert_called_once_with(900)
        self.assertIsNone(acquisition._PROCESS_OWNED)
        with self.assertRaises(self.uncertain):
            self.bridge.settle_entry()
        self.unbind.assert_called_once()

    def test_uncertain_start_keeps_all_identities(self):
        self.bridge._start_uncertain = True
        with self.assertRaises(self.uncertain):
            self.bridge.settle_entry()
        self.assertEqual(self.closed, [])
        self.assertIs(acquisition._PROCESS_OWNED, self.owned)

    def test_unreadable_latch_after_known_disposal_is_terminal_uncertainty(self):
        self.latch.return_value = True
        with self.assertRaises(self.terminal_error):
            self.bridge.settle_entry()
        self.assertIsNone(acquisition._PROCESS_OWNED)
        self.assertFalse(self.custody.quarantined)

    def test_consumed_evidence_and_success_after_active_end(self):
        self.confirmed()
        retained = self.state._confirmation
        self.assertEqual(retained.raw_sha256, sha256(self.vector.consumed()).hexdigest())
        self.assertEqual(retained.challenge, "88" * 32)
        self.assertEqual(retained.fence, self.vector.fence)
        self.assertIs(retained.receipt, self.receipt)
        result = self.bridge.settle_entry()
        self.assertEqual(result.final_ns, 1450)
        self.assertIs(result.data, acquisition._DataDisposition.VOID)
        self.assertEqual(len(fields(result)), 12)
        self.assertTrue(all(getattr(result, f.name) is True for f in fields(result)[1:10]))
        self.assertFalse(result.cancelled)
        self.assertEqual(self.closed, [41, 42, 45, 43, 44])
        self.unbind.assert_called_once_with(1600)
        self.assertFalse(self.bridge.stop.is_set())
        self.assertIsNone(acquisition._PROCESS_OWNED)

    def test_copied_receipt_fails_before_ready(self):
        self.retired()
        with self.assertRaises(self.refused):
            self.bridge.adopt_foreground(replace(self.receipt), invocation_sha256=self.invocation)
        self.native.send_record.assert_not_called()

    def test_scope_version_cannot_be_replaced(self):
        self.retired()
        self.owner.version = object()
        with self.assertRaises(self.refused):
            self.bridge.adopt_foreground(self.receipt, invocation_sha256=self.invocation)
        self.native.send_record.assert_not_called()

    def test_short_cutoff_includes_creator_return_from_send(self):
        self.retired()
        def late(*args):
            self.reply(*args)
            self.now = 800
            return True

        self.native.send_record.side_effect = late
        with self.assertRaises(self.refused):
            self.bridge.adopt_foreground(self.receipt, invocation_sha256=self.invocation)
        self.assertEqual(self.sent, ["ready"])
        self.assertIsNone(self.bridge._foreground.adoption)

    def test_lost_send_denies_early_reply_and_replay(self):
        self.retired()
        def lost(*args):
            self.reply(*args)
            return False

        self.native.send_record.side_effect = lost
        for _ in range(2):
            with self.assertRaises(self.refused):
                self.bridge.adopt_foreground(self.receipt, invocation_sha256=self.invocation)
        self.assertEqual(self.sent, ["ready"])
        self.assertIsNone(self.bridge._foreground.active_end)

    def test_stop_uses_provisional_issuer_cursor_without_adoption(self):
        self.retired()
        def stop(*args):
            self.reply(*args)
            phase = self.bridge._foreground
            self.deliver(self.packet(acquisition._FOREGROUND_STOP, previous_sha256=phase.issuer_digest,
                                     retired_send_fence_sha256="0" * 64, reason_code="seat_lost",
                                     foreground_retirement_sha256="93" * 32))
            return True

        self.native.send_record.side_effect = stop
        with self.assertRaises(self.refused):
            self.bridge.adopt_foreground(self.receipt, invocation_sha256=self.invocation)
        self.assertIs(self.state.phase, acquisition._ControlPhase.STOPPED)
        self.assertEqual(self.sent, ["ready"])

    def test_inactive_cutoff_and_boolean_and_overflow_refuse(self):
        for value in (0, True, 2**64, -1, None):
            with self.subTest(value=value), self.assertRaises(self.refused):
                acquisition._bounded_end(100, value, 150)
        with self.assertRaises(self.refused):
            acquisition._bounded_end(2**64 - 1, 1, 100)

    def test_observation_floor_never_advances_the_commit_clock(self):
        result = self.observed()
        with self.assertRaises(self.refused):
            self.bridge.confirm_terminal(result, observed_floor_ns=self.now + 1)
        self.assertIsNone(self.bridge._foreground.terminal)

    def test_active_cutoff_equality_rejects_confirmation(self):
        result = self.observed()
        self.now = 1400
        with self.assertRaises(self.refused):
            self.bridge.confirm_terminal(result, observed_floor_ns=1200)

    def test_cleanup_cutoff_equality_rejects_without_reset(self):
        self.confirmed()
        self.now = 1600
        with self.assertRaises(self.terminal_error):
            self.bridge.settle_entry()
        self.unbind.assert_called_once_with(1600)

    def terminal_settlement(self, *samples):
        # Entry, the control check, the final boundary, join, the monitor's orderly acknowledgement, then final.
        self.confirmed()
        pending = self.clock(*samples)
        outcome = self.settle_outcome()
        self.assertEqual(pending, [samples[-1]])
        self.unbind.assert_called_once_with(1600)  # The frozen terminal cutoff still bounds disposal
        return outcome, self.monitor.join.call_args.args[0]

    def test_terminal_cutoff_samples_equal_to_the_entry_are_accepted(self):
        outcome, timeout = self.terminal_settlement(1450, 1450, 1450, 1450, 1450, 1450)
        self.assertEqual(timeout, 0.001)  # 150 ns, rounded up to the poll granularity
        self.assertEqual(outcome.final_ns, 1450)
        self.assertTrue(outcome.orderly_ack)

    def test_terminal_cutoff_join_regression_after_equality_grants_no_wait_and_fails(self):
        outcome, timeout = self.terminal_settlement(1450, 1450, 1450, 1440, 1450, 1450)
        self.assertEqual(timeout, 0)  # Not a wait measured from a sample before the entry
        self.assertIsInstance(outcome, self.terminal_error)

    def test_terminal_cutoff_regression_below_the_entry_is_never_a_final_sample(self):
        # The previous observation is 1300. After the 1450 entry and an equal control check, every sample regresses
        # to 1440, still above that observation.
        outcome, timeout = self.terminal_settlement(1450, 1450, 1440, 1440, 1440, 1440)
        self.assertEqual(timeout, 0)
        self.assertIsInstance(outcome, self.terminal_error)

    def test_terminal_boundary_regression_alone_is_rejected(self):
        # Only the final boundary's sample regresses; every later sample is back at the entry.
        outcome, timeout = self.terminal_settlement(1450, 1450, 1440, 1450, 1450, 1450)
        self.assertEqual(timeout, 0)
        self.assertIsInstance(outcome, self.terminal_error)

    def test_terminal_final_sample_below_the_monitor_acknowledgement_is_rejected(self):
        # The monitor's orderly acknowledgement at 1460 is an observation too; a final sample before it regressed.
        outcome, timeout = self.terminal_settlement(1450, 1450, 1450, 1450, 1460, 1455)
        self.assertEqual(timeout, 0.001)
        self.assertIsInstance(outcome, self.terminal_error)

    def inspected(self):
        inspection = self.bridge._inspection = Mock()
        inspection.acquire.return_value = True
        return inspection

    def test_terminal_control_check_regression_waits_for_no_inspection(self):
        self.confirmed()
        inspection = self.inspected()
        self.clock(1450, 1440, 1440)
        self.assertIsInstance(self.settle_outcome(), self.terminal_error)
        inspection.acquire.assert_not_called()  # Not a wait sized from 1440 against the 1600 cutoff
        self.unbind.assert_called_once_with(1600)

    def test_control_check_before_settlement_rejects_a_regressed_sample(self):
        self.activate()
        inspection = self.inspected()
        self.clock(self.now, self.now - 1)
        self.bridge._check_control()  # The first sample is the lower bound for the next one
        with self.assertRaises(self.refused):
            self.bridge._check_control()
        self.assertEqual(inspection.acquire.call_count, 1)

    def test_control_check_with_equal_samples_keeps_its_inspection_wait(self):
        self.activate()
        inspection = self.inspected()
        self.clock(self.now)
        self.bridge._check_control()
        self.bridge._check_control()
        self.assertEqual(inspection.acquire.call_count, 2)

    def test_terminal_settlement_entry_below_the_confirmed_observation_is_rejected(self):
        # R11: the entry is checked against the bound kept so far, so a recovered clock cannot mask it.
        self.confirmed()
        self.clock(1299, 1450, 1450, 1450, 1450, 1450)
        outcome = self.settle_outcome()
        self.assertIsInstance(outcome, self.terminal_error)
        self.assertEqual(self.monitor.join.call_args.args[0], 0)
        self.unbind.assert_called_once_with(1600)  # The frozen cutoff still bounds disposal

    def test_terminal_settlement_entry_equal_to_the_confirmed_observation_is_accepted(self):
        self.confirmed()
        self.clock(1300, 1450, 1450, 1450, 1450, 1450)
        outcome = self.settle_outcome()
        self.assertEqual(outcome.final_ns, 1450)
        self.assertTrue(outcome.orderly_ack)

    def test_confirmation_below_the_preceding_inspection_sample_is_not_committed(self):
        # R11: retained 1150, caller floor 1200, inspection 1350, then a confirmation sample of 1300.
        result = self.observed()
        self.clock(1350, 1300)
        with self.assertRaises(self.refused):
            self.bridge.confirm_terminal(result, observed_floor_ns=1200)
        self.assertIsNone(self.bridge._foreground.terminal)

    def test_confirmation_equal_to_the_preceding_inspection_sample_is_committed(self):
        result = self.observed()
        self.clock(1300, 1300)
        terminal = self.bridge.confirm_terminal(result, observed_floor_ns=1200)
        self.assertEqual((terminal.confirmed_ns, terminal.cleanup_cutoff_ns), (1300, 1600))

    def test_foreground_sample_below_an_accepted_inspection_sample_is_refused(self):
        # The inspection sample is an observation for every later foreground step: reserve, accept, adopt, observe.
        self.activate()
        mark = self.state._observed_at + 10
        self.clock(mark, mark - 1)
        self.bridge._check_control()
        self.assertEqual(self.state._observed_at, mark)
        with self.bridge._condition, self.assertRaises(self.refused):
            self.bridge._foreground.sample()

    def awaited(self, sample):
        # One condition wait at most: the replaced wait records its timeout, then stops the loop.
        self.activate()
        mark = self.state._observed_at
        self.clock(mark + sample)
        waits = []

        def wait(timeout):
            waits.append(timeout)
            self.state.stop.set()

        self.bridge._condition.wait = wait
        with self.bridge._condition:
            self.assertFalse(self.bridge._await(lambda: False, mark + 1_500_000))
        return waits

    def test_condition_wait_from_a_regressed_sample_waits_for_nothing(self):
        self.assertEqual(self.awaited(-100), [])  # Not 1.6 ms from a sample before the retained observation

    def test_condition_wait_from_a_current_sample_keeps_its_wait(self):
        self.assertEqual(self.awaited(0), [0.002])  # 1.5 ms of fixture time, rounded up to the poll unit

    def test_crossed_finalizer_refuses(self):
        result = self.observed()
        self.owner.terminal_seal.return_value = replace(self.seal, finalizer=object())
        with self.assertRaises(self.refused):
            self.bridge.confirm_terminal(result, observed_floor_ns=1120)

    def test_finalizer_crossed_during_the_last_check_leaves_confirmation_uncommitted(self):
        result = self.observed()
        crossed = replace(self.owner.terminal_seal.return_value, finalizer=object())
        calls = []

        def current():
            calls.append(None)
            if len(calls) == 2:  # The trailing currentness check, after the seal was already compared once
                self.owner.terminal_seal.return_value = crossed
            return True

        self.owner.current.side_effect = current
        with self.assertRaises(self.refused):
            self.bridge.confirm_terminal(result, observed_floor_ns=1120)
        self.assertIsNone(self.bridge._foreground.terminal)
        self.native.wake_once.assert_called_once()  # Only the adoption notice: no confirmation was published

    def test_post_void_ancillary_quarantine_beats_indeterminate_latch(self):
        self.confirmed()
        self.custody.arm()
        self.latch.return_value = -1
        with self.assertRaises(self.uncertain):
            self.bridge.settle_entry()
        self.assertIs(self.bridge._data_disposition, acquisition._DataDisposition.VOID)
        self.assertIs(acquisition._PROCESS_OWNED, self.owned)
        self.assertEqual(self.closed.count(42), 1)

    def test_live_reader_forbids_unbind_and_close(self):
        self.confirmed()
        self.monitor.is_alive.return_value = True
        with self.assertRaises(self.uncertain):
            self.bridge.settle_entry()
        self.unbind.assert_not_called()
        self.assertEqual(self.closed, [41, 42])

    def test_lost_unbind_return_retains_only_unresolved_wake(self):
        self.confirmed()
        self.unbind.side_effect = RuntimeError()
        with self.assertRaises(self.uncertain):
            self.bridge.settle_entry()
        self.assertEqual(self.closed, [41, 42, 43, 44])
        self.unbind.assert_called_once_with(1600)
        self.assertIs(acquisition._PROCESS_OWNED, self.owned)

    def test_final_currentness_loss_after_closes_forbids_settlement(self):
        self.confirmed()
        self.owner.current.side_effect = lambda: 44 not in self.closed
        with self.assertRaises(self.terminal_error):
            self.bridge.settle_entry()
        self.assertIsNone(acquisition._PROCESS_OWNED)
        self.assertFalse(self.custody.quarantined)

    def test_first_monitor_interruption_wins_over_unbind_interruption(self):
        self.confirmed()
        self.bridge._interruption = primary = KeyboardInterrupt()
        self.unbind.side_effect = SystemExit()
        with self.assertRaises(KeyboardInterrupt) as caught:
            self.bridge.settle_entry()
        self.assertIs(caught.exception, primary)
        self.assertTrue(self.custody.quarantined)

    def generation(self):
        directory = acquisition._FilesystemPin(1, 3, 1, 0o40755, 0, 0)
        path = acquisition._IssuerPathPolicy(
            (directory, replace(directory, inode=4), replace(directory, inode=5)),
            replace(directory, inode=6, mode=0o140600), frozenset(),
        )
        expectation = acquisition._IssuerExpectation(
            path, replace(directory, inode=7), replace(directory, inode=8, mode=0o100555),
            (5, 8), (5, 9), 21, 22, "45" * 32, "33" * 32, b"fixture",
        )
        self.owner.expectation = expectation
        self.owner.boot_id = "00112233-4455-6677-8899-aabbccddeeff"
        self.owner.service_epoch = "78" * 32
        data = acquisition._fixed_generation(expectation, self.owner.boot_id, self.owner.service_epoch)
        self.owner.read_generation = Mock(return_value=data)
        self.owner.generation_sha256 = sha256(data).hexdigest()
        self.enterContext(patch.object(acquisition, "_independent_registration", return_value=self.owner))
        return data

    def configured(self):
        return acquisition._installed_acquisition((), self.binding.new_peerfd, self.bind, self.unbind, self.latch)

    def test_exact_registered_projection_and_rechecks(self):
        data = self.generation()
        original = self.configured()
        self.assertIs(type(original), acquisition._InstalledAcquisition)
        self.assertIs(original._expectation, self.owner.expectation)
        self.assertIsNot(original, self.configured())
        for raw in (data + b"\n", data + b" " * 4096, data.replace(b'"uid":21', b'"uid":true'),
                    data.replace(b'"version":1', b'"version":1,"version":1')):
            self.owner.read_generation.return_value = raw
            self.owner.generation_sha256 = sha256(raw).hexdigest()
            with self.assertRaises(self.refused):
                self.configured()
        self.owner.current.return_value = False
        self.owner.read_generation.reset_mock()
        with self.assertRaises(self.refused):
            self.configured()
        self.owner.read_generation.assert_not_called()

    def test_crossed_version_during_generation_read_never_claims(self):
        data = self.generation()
        def replace_version():
            self.owner.version = object()
            return data

        self.owner.read_generation.side_effect = replace_version
        with self.assertRaises(self.refused):
            self.configured()
        self.assertFalse(acquisition._PROCESS_USED)

    def test_fresh_retained_peer_per_authentication_with_no_reuse(self):
        holders = [fixture.OrdinaryIssuerPeerBindingTests._bind(Mock())[0] for _ in range(2)]
        self.binding.new_peerfd.side_effect = holders
        self.assertIs(self.binding.peer(), holders[0])
        self.assertIs(self.binding.peer(), holders[1])
        with self.assertRaises(self.refused):
            self.binding.peer()
        self.assertEqual(self.binding.holders, holders)

    def test_interrupt_recovers_installed_peer_once_and_never_closes_alias(self):
        for number in (43, 63):
            with self.subTest(number=number):
                primary = KeyboardInterrupt()
                def interrupted(_fd, pointer):
                    record = pointer._obj
                    record.state, record.fd, record.returned_size = 2, number, 4
                    raise primary

                holder, function = fixture.OrdinaryIssuerPeerBindingTests._bind(interrupted)
                custody = acquisition._ReceiveCustody()
                with patch.object(acquisition._DescriptorPin, "capture", side_effect=self.pin):
                    with self.assertRaises(KeyboardInterrupt) as raised:
                        acquisition._acquire_peer_pidfd(43, holder, frozenset({43}), custody)
                self.assertIs(raised.exception, primary)
                self.assertIs(custody.quarantined, number == 43)
                function.assert_called_once()
                with self.assertRaises(ValueError):
                    holder._take_receipt()
        self.assertEqual(self.closed, [63])

    def test_partial_bind_interrupted_after_writer_install_needs_detach(self):
        self.owned.bridge = None
        self.owned.wake, self.owned.deadline = self.resources.wake, 800
        self.bind.side_effect = KeyboardInterrupt()
        with self.assertRaises(KeyboardInterrupt):
            self.binding.bind(self.owned.wake, self.owned.deadline)
        self.assertFalse(self.binding.bound)
        self.owned.retire(self.custody)
        self.unbind.assert_called_once_with(800)
        self.assertEqual(self.closed, [45])

    def test_signal_at_bind_never_starts_monitor(self):
        self.latch.side_effect = (0, 15, 15, 15)
        with self.assertRaises(self.refused):
            self.binding.bind(self.resources.wake, 800)
        self.monitor.start.assert_not_called()
        result = self.bridge.settle_entry()
        self.assertTrue(result.cancelled)
        self.assertTrue(result.unbound and result.wake_quiescent)
        self.assertFalse(result.joined)

    def test_failed_acquire_delegates_once_preserves_primary_and_quarantine(self):
        self.generation()
        bootstrap = self.configured()
        acquisition._PROCESS_OWNED = None
        primary = KeyboardInterrupt()
        def assembly(_words, owned):
            owned.bridge = self.bridge
            self.bridge._custody = bootstrap._custody
            raise primary

        self.unbind.side_effect = SystemExit()
        with patch.object(type(bootstrap), "_assemble", side_effect=assembly):
            with self.assertRaises(KeyboardInterrupt) as caught:
                bootstrap.acquire(())
        self.assertIs(caught.exception, primary)
        self.unbind.assert_called_once_with(900)
        self.assertIs(acquisition._PROCESS_OWNED.bridge, self.bridge)
        self.assertTrue(bootstrap._custody.quarantined)
        self.assertNotIn(45, self.closed)

    def test_failed_acquire_preserves_refusal_over_known_terminal_uncertainty(self):
        self.generation()
        bootstrap = self.configured()
        acquisition._PROCESS_OWNED = None
        def assembly(_words, owned):
            owned.bridge = self.bridge
            self.bridge._custody = bootstrap._custody
            self.latch.return_value = None
            return None

        with patch.object(type(bootstrap), "_assemble", side_effect=assembly):
            with self.assertRaises(self.refused):
                bootstrap.acquire(())
        self.unbind.assert_called_once()
        self.assertIsNone(acquisition._PROCESS_OWNED)

    def test_unexpected_disposition_error_or_malformed_return_holds_custody(self):
        for error in (None, ValueError()):
            custody = acquisition._ReceiveCustody()
            owned = acquisition._BootstrapOwned(bridge=Mock(), custody=custody)
            owned.bridge.settle_entry.side_effect = error
            with self.assertRaises(self.uncertain):
                owned.retire(custody)
            self.assertTrue(custody.quarantined)
            owned.bridge.settle_entry.assert_called_once_with()

    def test_wake_counter_is_a_notification_only(self):
        native = object.__new__(self.native_type)
        for count, size, valid in ((2, 8, True), (2**64 - 2, 8, True), (0, 8, False),
                                   (2**64 - 1, 8, False), (1, 7, False)):
            def read(_fd, value, _size):
                value._obj.value = count
                return size

            native._read = read
            self.assertIs(native.drain_wake(45), valid)
        with self.assertRaises(self.refused):
            self.bridge._handle_ready((0, 0, acquisition.select.POLLIN))
        self.assertFalse(self.bridge._ack)

    def test_wake_cannot_hide_simultaneous_peer_loss(self):
        self.confirmed()
        def peer_lost(_timeout):
            self.bridge._handle_ready((0, acquisition.select.POLLIN, acquisition.select.POLLIN))

        self.monitor.join.side_effect = peer_lost
        with self.assertRaises(self.terminal_error):
            self.bridge.settle_entry()
        self.assertFalse(self.bridge._ack)
        self.assertFalse(self.custody.quarantined)

    def test_lost_confirm_return_uses_original_terminal_cutoff(self):
        result = self.observed()
        self.now = 1350
        self.native.wake_once.side_effect = KeyboardInterrupt()
        with self.assertRaises(KeyboardInterrupt):
            self.bridge.confirm_terminal(result, observed_floor_ns=1200)
        self.native.wake_once.side_effect = None
        self.now = 1401
        with self.assertRaises(self.terminal_error):
            self.bridge.settle_entry()
        self.unbind.assert_called_once_with(1650)

    def test_unconfirmed_active_failure_does_not_restart_deadline(self):
        self.activate()
        self.now = 1230
        self.bridge.settle_entry()
        self.unbind.assert_called_once_with(1400)

    def test_false_writer_proof_cannot_turn_wake_into_ack(self):
        self.confirmed()
        self.owner.final_boundary.return_value = False, True
        with self.assertRaises(self.terminal_error):
            self.bridge.settle_entry()
        self.assertFalse(self.bridge._ack)
        self.assertIsNone(acquisition._PROCESS_OWNED)

    def test_foreground_without_independent_registration_refuses_before_ready(self):
        with patch.object(acquisition, "_retained_foreground", wraps=acquisition._retained_foreground) as original:
            self.retired()
            with patch.object(acquisition, "_retained_foreground", original), self.assertRaises(self.refused):
                self.bridge.adopt_foreground(self.receipt, invocation_sha256=self.invocation)
        self.native.send_record.assert_not_called()

    def test_early_terminal_cannot_precede_independent_adoption(self):
        self.retired()

        def early(*_):
            self.deliver(self.packet(acquisition._TERMINAL, terminal_kind="completed",
                                     terminal_evidence_sha256="15" * 32, foreground_retirement_sha256="16" * 32))
            return True

        self.owner.adopted.side_effect = early
        with self.assertRaises(self.refused):
            self.bridge.adopt_foreground(self.receipt, invocation_sha256=self.invocation)
        self.assertTrue(self.bridge.stop.is_set())
        self.assertIsNone(self.bridge._foreground.staged)

    def test_false_join_result_quarantines_and_suppresses_detach(self):
        self.retired()
        self.monitor.join.return_value = False
        with self.assertRaises(self.uncertain):
            self.bridge.settle_entry()
        self.unbind.assert_not_called()
        self.assertEqual(self.closed, [41, 42])
        self.assertIs(acquisition._PROCESS_OWNED, self.owned)

    def test_replaced_expectation_blocks_activation(self):
        self.retired()
        self.owner.expectation = object()
        with self.assertRaises(self.refused):
            self.bridge.adopt_foreground(self.receipt, invocation_sha256=self.invocation)
        self.native.send_record.assert_not_called()

    def test_settlement_rejects_malformed_fields_even_after_reported_void(self):
        result = self.bridge.settle_entry()
        for name, value in (("cancelled", 0), ("final_ns", True), ("unbound", True), ("joined", True),
                            ("control_closed", 1), ("orderly_ack", True), ("final_read", 1)):
            with self.subTest(name=name):
                custody = acquisition._ReceiveCustody()
                bridge = Mock(_start_attempted=False, _closed=False)
                bridge.settle_entry.return_value = replace(result, **{name: value})
                with self.assertRaises(self.uncertain):
                    acquisition._BootstrapOwned(bridge=bridge).retire(custody)
                self.assertTrue(custody.quarantined)
                bridge.settle_entry.assert_called_once_with()

    def test_no_boolean_or_overflow_start_bound(self):
        for bad in (True, -1, 0, 2**64):
            with self.subTest(bad=bad), self.assertRaises(self.refused):
                acquisition._CurrentnessState(self.vector.approval, self.vector.grant, bad, 90)
            with self.subTest(bad=bad), self.assertRaises(self.refused):
                acquisition._CurrentnessState(self.vector.approval, self.vector.grant, 900, bad)

    def test_cleanup_interruption_before_join_keeps_priority(self):
        self.confirmed()
        self.owner.final_boundary.side_effect = first = KeyboardInterrupt()
        self.monitor.join.side_effect = SystemExit()
        with self.assertRaises(KeyboardInterrupt) as caught:
            self.bridge.settle_entry()
        self.assertIs(caught.exception, first)
        self.assertTrue(self.custody.quarantined)
        self.assertIs(acquisition._PROCESS_OWNED, self.owned)

    def test_control_and_peer_loss_still_drain_stop_on_coalesced_wake(self):
        self.activate()
        phase = self.bridge._foreground
        packet = self.packet(acquisition._FOREGROUND_STOP, previous_sha256=phase.issuer_digest,
                             retired_send_fence_sha256="0" * 64, reason_code="seat_lost",
                             foreground_retirement_sha256="89" * 32)
        self.native.receive_record.return_value = SimpleNamespace(payload=packet)
        with patch.object(type(self.bridge), "_is_monitor", return_value=True):
            self.assertFalse(self.bridge._handle_ready((acquisition.select.POLLIN,) * 3))
        self.assertIs(self.state.phase, acquisition._ControlPhase.STOPPED)
        self.assertFalse(self.bridge._ack)

    def test_retirement_blocks_endpoint_before_inspection(self):
        self.bridge._retiring_data = True
        self.assertIsNone(self.bridge._endpoint())
        self.resources.wake.live.assert_not_called()

    def test_failed_pin_marks_unknown_before_unlock(self):
        self.resources.data_peer.live.return_value = False
        self.started()
        self.state = self.bridge._state = self.vector.post_challenge()
        self.state.accept_packet(self.vector.consumed(), 145)
        self.assertTrue(self.state.finish_post(self.receipt, self.vector.endpoint, 146))
        actual = self.bridge._inspection
        seen = []

        def release():
            seen.append((self.bridge._data_disposition, self.custody.quarantined))
            actual.release()

        self.bridge._inspection = SimpleNamespace(acquire=actual.acquire, release=release)
        self.assertFalse(self.bridge.close_parent(self.resources.data, self.vector.approval, self.receipt, True))
        self.assertEqual(seen, [(acquisition._DataDisposition.UNKNOWN, True)])
        self.assertEqual(self.closed, [41])

    def test_peer_receipt_recovery_cannot_replace_first_interruption(self):
        first = KeyboardInterrupt()
        holder, native = fixture.OrdinaryIssuerPeerBindingTests._bind(Mock(side_effect=first))
        with patch.object(type(holder), "_take_receipt", side_effect=SystemExit()) as recover:
            with self.assertRaises(KeyboardInterrupt) as caught:
                acquisition._acquire_peer_pidfd(43, holder, frozenset({43}), self.custody)
        self.assertIs(caught.exception, first)
        self.assertTrue(self.custody.quarantined)
        native.assert_called_once()
        recover.assert_called_once_with()
        self.assertEqual(self.closed, [])

    def test_old_stop_still_revokes_before_foreground_candidate_exists(self):
        self.retired()

        def decline_ready(*_):
            self.assertIsNone(self.bridge._foreground.candidate)
            layout = acquisition._STOP
            record = json.loads(self.vector.stop_packet(7, acquisition._NO_FENCE))
            del record[layout.commitment]
            record["stopped_boottime_ns"] = self.now
            self.deliver(self.vector.packet(layout, record))
            return True

        self.native.send_record.side_effect = decline_ready
        with self.assertRaises(self.refused):
            self.bridge.adopt_foreground(self.receipt, invocation_sha256=self.invocation)
        self.assertIs(self.state.phase, acquisition._ControlPhase.STOPPED)
        self.assertIsNone(self.bridge._foreground.staged)
        self.owner.adopted.assert_not_called()
        self.assertEqual(self.closed, [41, 42])

    def test_started_monitor_requires_bound_original_wake(self):
        for bind_original in (False, True):
            with self.subTest(bind_original=bind_original):
                if bind_original:
                    self.binding.bind(self.pin(46), 800)
                with patch.object(type(self.bridge), "_endpoint", return_value=self.vector.endpoint), self.assertRaises(self.refused):
                    self.bridge.start()
                self.monitor.start.assert_not_called()
                self.assertFalse(self.bridge._start_attempted)
        self.assertEqual(self.closed, [])

    def test_reader_expiry_and_rejected_currentness_precede_poll(self):
        self.activate()
        self.owner.current.return_value = False
        with patch.object(type(self.bridge), "_is_monitor", return_value=True), self.assertRaises(self.refused):
            self.bridge._monitor_step()
        self.native.poll_once.assert_not_called()

        self.owner.current.return_value = True
        self.now = self.bridge._foreground.active_end
        with patch.object(type(self.bridge), "_is_monitor", return_value=True):
            self.assertFalse(self.bridge._monitor_step())
        self.native.poll_once.assert_not_called()
        self.assertFalse(self.bridge._ack)

    def test_monitor_refusal_stops_only_the_original_reader(self):
        for remains_monitor in (False, True):
            with self.subTest(remains_monitor=remains_monitor), patch.object(
                type(self.bridge), "_is_monitor", side_effect=(True, remains_monitor, remains_monitor),
            ), patch.object(type(self.bridge), "_monitor_pins_live", side_effect=self.refused):
                self.bridge._monitor_body()
            self.assertIs(self.state.stop.is_set(), remains_monitor)
            self.native.poll_once.assert_not_called()
            self.assertFalse(self.custody.quarantined)

    def test_bound_transfer_callback_refuses_bypassed_begin_or_lost_currentness(self):
        self.started()
        with patch.object(type(self.bridge), "_exchange", return_value=True) as exchange:
            self.bridge._parent_begun = False
            with self.assertRaises(self.refused):
                self.bridge.require_current(self.vector.approval)
            exchange.assert_not_called()

            self.bridge._state = self.vector.state()
            self.bridge._parent_begun = True
            self.owner.current.side_effect = (True, False)
            with self.assertRaises(self.refused):
                self.bridge.require_current(self.vector.approval)
            exchange.assert_called_once_with(self.vector.approval, None)
        self.assertTrue(self.bridge.stop.is_set())
        self.assertFalse(self.bridge._active)

    def test_foreign_begin_interrupt_leaves_creator_state_and_error_intact(self):
        self.bridge._started = True
        interruption = KeyboardInterrupt()
        with patch.object(type(self.bridge), "_is_creator", side_effect=(True, False)), patch.object(
            type(self.bridge), "_live_binding", side_effect=interruption,
        ):
            with self.assertRaises(KeyboardInterrupt) as caught:
                self.bridge.begin_parent()
        self.assertIs(caught.exception, interruption)
        self.assertTrue(self.bridge._parent_begun)
        self.assertFalse(self.bridge.stop.is_set())

    def test_advance_without_retirement_refuses_before_ready(self):
        self.started()
        with self.assertRaises(self.refused):
            self.bridge.adopt_foreground(self.receipt, invocation_sha256=self.invocation)
        self.assertTrue(self.bridge.stop.is_set())
        self.native.send_record.assert_not_called()

    def test_foreign_advance_unwind_leaves_creator_fence_and_void_intact(self):
        self.retired()
        interruption = KeyboardInterrupt()
        with patch.object(type(self.bridge), "_is_creator", side_effect=(True, False, False)), patch.object(
            type(self.bridge), "_live_binding", side_effect=interruption,
        ):
            with self.assertRaises(KeyboardInterrupt) as caught:
                self.bridge.adopt_foreground(self.receipt, invocation_sha256=self.invocation)
        self.assertIs(caught.exception, interruption)
        self.assertTrue(self.bridge._active)
        self.assertFalse(self.bridge.stop.is_set())
        self.assertIs(self.bridge._data_disposition, acquisition._DataDisposition.VOID)
        self.native.send_record.assert_not_called()

    def test_malformed_wake_quarantines_and_never_acknowledges(self):
        self.native.drain_wake.return_value = False
        self.assertFalse(self.bridge._installed_ready(0, 0, acquisition.select.POLLIN))
        self.assertTrue(self.custody.quarantined)
        self.assertFalse(self.bridge._ack)
        self.owner.current.assert_not_called()

    def test_cancelled_poll_drains_wake_without_protected_currentness_or_ack(self):
        self.latch.return_value = 15
        self.assertFalse(self.bridge._installed_ready(0, 0, acquisition.select.POLLIN))
        self.native.drain_wake.assert_called_once_with(45)
        self.owner.current.assert_not_called()
        self.assertTrue(self.bridge.stop.is_set())
        self.assertFalse(self.bridge._ack)

    def test_join_without_a_ready_wake_cannot_confirm_orderly_shutdown(self):
        self.confirmed()
        self.native.poll_once.return_value = (0, 0, 0)
        steps = []

        def join_without_wake(_timeout):
            # A quiet poll keeps the monitor waiting, but never past the close cutoff and never as an ack.
            steps.append(self.bridge._installed_ready(0, 0, 0))
            self.now = self.bridge._close_deadline
            with patch.object(type(self.bridge), "_is_monitor", return_value=True):
                steps.append(self.bridge._monitor_step())

        self.monitor.join.side_effect = join_without_wake
        with self.assertRaises(self.terminal_error):
            self.bridge.settle_entry()
        self.assertEqual(steps, [True, False])
        self.native.poll_once.assert_not_called()
        self.assertFalse(self.bridge._ack)
        self.assertFalse(self.custody.quarantined)
        self.assertIsNone(acquisition._PROCESS_OWNED)

    def test_quiet_poll_racing_orderly_shutdown_still_receives_the_wake(self):
        self.confirmed()
        self.native.poll_once.return_value = (0, 0, acquisition.select.POLLIN)

        def racing_join(_timeout):
            # The quiet interval expired before shutdown began; the monitor sees it only once closing.
            with patch.object(type(self.bridge), "_is_monitor", return_value=True):
                if self.bridge._handle_ready((0, 0, 0)):
                    self.bridge._monitor_step()

        self.monitor.join.side_effect = racing_join
        result = self.settle_outcome()
        self.assertIsInstance(result, acquisition._EntrySettlement)
        self.assertEqual(self.native.poll_once.call_args.args[1], 1)  # Bounded by C, not by the quiet interval
        self.assertTrue(result.orderly_ack)
        self.assertTrue(self.bridge._ack)
        self.assertFalse(self.custody.quarantined)
        self.assertIsNone(acquisition._PROCESS_OWNED)

    def test_orderly_shutdown_keeps_a_terminal_staged_before_it(self):
        # The reader stages TERMINAL, then pauses in its currentness check. Meanwhile the creator observes and
        # confirms it, proves the final boundary and requests orderly shutdown. Then the reader resumes.
        for coready in (False, True):
            with self.subTest(coready=coready):
                self.setUp()
                self.activate()
                self.now = 1150
                completion = installed_client._TerminalCompletion(
                    self.receipt.attempt_id, self.receipt.approval_sha256, self.invocation, "workspace-fixture",
                    "seat-fixture", "foreground-fixture", "boot-fixture", "resume-fixture",
                    "completion-fixture", "completed", 1100, "0" * 64,
                )
                completion = replace(completion, terminal_commitment=installed_client._terminal_digest(completion))
                phase = self.bridge._foreground
                self.owner.terminal_seal.return_value = acquisition._TerminalSeal(
                    self.scope, phase.adoption, phase.candidate, phase.issuer_digest, object(), completion,
                    "15" * 32, "16" * 32,
                )
                self.native.receive_record.return_value = SimpleNamespace(payload=self.packet(
                    acquisition._TERMINAL, terminal_kind="completed", terminal_evidence_sha256="15" * 32,
                    foreground_retirement_sha256="16" * 32,
                ))
                reader, paused, resume, outcomes = [], Event(), Event(), []

                def current():
                    if reader and current_thread() is reader[0] and not paused.is_set():
                        paused.set()
                        resume.wait(5)
                    return True

                def run():
                    try:
                        wake = acquisition.select.POLLIN if coready else 0
                        outcomes.append(self.bridge._installed_ready(acquisition.select.POLLIN, 0, wake))
                        if outcomes[-1]:
                            self.native.poll_once.return_value = (0, 0, acquisition.select.POLLIN)
                            outcomes.append(self.bridge._monitor_step())
                    except BaseException as error:  # noqa: BLE001 - recorded and asserted below
                        outcomes.append(error)

                def join(_timeout):
                    resume.set()
                    reader[0].join(5)

                self.owner.current.side_effect = current
                with patch.object(type(self.bridge), "_is_monitor", new=lambda _self: current_thread() is reader[0]):
                    reader.append(Thread(target=run))
                    reader[0].start()
                    self.addCleanup(reader[0].join, 5)
                    self.addCleanup(resume.set)
                    self.assertTrue(paused.wait(5))
                    observed = self.bridge.observe_terminal(self.receipt, invocation_sha256=self.invocation)
                    self.now = 1300
                    self.bridge.confirm_terminal(observed, observed_floor_ns=1200)
                    self.now = 1450
                    self.monitor.join.side_effect = join
                    result = self.settle_outcome()
                self.assertFalse(any(isinstance(outcome, BaseException) for outcome in outcomes), outcomes)
                self.assertIsInstance(result, acquisition._EntrySettlement)
                self.assertTrue(result.orderly_ack)
                self.assertFalse(self.custody.quarantined)
                self.doCleanups()

    def test_record_arriving_during_orderly_shutdown_still_disqualifies(self):
        self.confirmed()
        self.bridge._start_shutdown(True)
        self.native.receive_record.return_value = SimpleNamespace(payload=self.packet(
            acquisition._TERMINAL, terminal_kind="completed", terminal_evidence_sha256="15" * 32,
            foreground_retirement_sha256="16" * 32,
        ))
        with patch.object(type(self.bridge), "_is_monitor", return_value=True):
            with self.assertRaises(self.refused):  # Nothing stages over the confirmed TERMINAL
                self.bridge._installed_ready(acquisition.select.POLLIN, 0, acquisition.select.POLLIN)
        self.assertFalse(self.bridge._ack)

    def test_quiet_poll_during_refusing_shutdown_exits_without_waiting(self):
        self.started()
        with self.bridge._condition:
            self.bridge._closing = True
        self.assertFalse(self.bridge._installed_ready(0, 0, 0))
        with self.bridge._condition:
            self.bridge._orderly = True
        self.assertFalse(self.bridge._installed_ready(acquisition.select.POLLIN, 0, acquisition.select.POLLIN))
        self.assertFalse(self.bridge._ack)

    def settle_outcome(self):
        try:
            return self.bridge.settle_entry()
        except (self.refused, self.uncertain, self.terminal_error) as error:
            return error

    def scaled_started(self):
        """The control fixture at realistic CLOCK_BOOTTIME magnitudes: 10 s uptime, a 2 s lease, a 3 s approval."""
        vector, base = self.vector, self.BASE
        self.unbind.side_effect = lambda deadline: 0 if deadline > self.now else -1  # E1 quiesce on its deadline
        self.base = base
        self.scaled_approval = replace(vector.approval, deadline_boottime_ns=base + 3_000_000_000)
        self.scaled_grant = acquisition._decode_wire(acquisition._BOOTSTRAP_GRANT, vector.packet(
            acquisition._BOOTSTRAP_GRANT, {**vector.grant_fields, "deadline_boottime_ns": base + 3_000_000_000,
                                           "lease_deadline_boottime_ns": base + 2_000_000_000},
        ))
        self.state = self.bridge._state = acquisition._CurrentnessState(
            self.scaled_approval, self.scaled_grant, base + 3_000_000_000, base,
        )
        self.now = base + 50_000_000
        self.binding.bind(self.resources.wake, base + 2_000_000_000)
        self.bridge._started = self.bridge._returned = self.bridge._start_attempted = True
        self.monitor.ident = 11
        self.bridge.begin_parent()

    def scaled(self):
        self.scaled_started()
        vector, base, approval, grant = self.vector, self.base, self.scaled_approval, self.scaled_grant
        lease = {"lease_deadline_boottime_ns": base + 2_000_000_000}
        lineage = {key: grant[key] for key in acquisition._LINEAGE}
        current = {**lineage, "evaluated_boottime_ns": base + 110_000_000, **lease}
        # The fence and the receipt commitment are derived from the grant, so they are recomputed for it.
        fence = acquisition._expected_fence(grant, acquisition._decode_wire(acquisition._CURRENT, vector.current(**current)))
        raw = vector.current(send_fence_sha256=fence, **current)
        commitment = acquisition._transfer_commitment(grant, acquisition._decode_wire(acquisition._CURRENT, raw),
                                                      self.receipt)
        self.scaled_fields = {**lineage, **lease, "consumed_send_fence_sha256": fence,
                              "transfer_receipt_sha256": commitment}
        self.assertIsNotNone(self.state.begin_pre(approval, "77" * 32, base + 100_000_000))
        self.state.accept_packet(raw, base + 115_000_000)
        self.assertTrue(self.state.publish_armed(base + 116_000_000))
        self.assertTrue(self.state.finish_pre(vector.endpoint, base + 117_000_000))
        return approval, lease

    def scaled_retired(self):
        approval, _ = self.scaled()
        base = self.base
        self.assertIsNotNone(self.state.begin_post(approval, self.receipt, "88" * 32, base + 130_000_000))
        self.state.accept_packet(self.vector.consumed(
            evaluated_boottime_ns=base + 140_000_000, consumed_at_boottime_ns=base + 120_000_000, **self.scaled_fields,
        ), base + 145_000_000)
        self.assertTrue(self.state.finish_post(self.receipt, self.vector.endpoint, base + 146_000_000))
        self.now = base + 150_000_000
        self.assertTrue(self.bridge.close_parent(self.resources.data, approval, self.receipt, True))
        self.assertTrue(self.bridge.normally_retired(self.resources.data))

    def test_unfinished_challenge_cutoff_still_bounds_cleanup(self):
        approval, _ = self.scaled()
        self.assertIsNotNone(self.state.begin_post(approval, self.receipt, "88" * 32, self.base + 130_000_000))
        self.now = self.base + 200_000_000
        self.assertEqual(self.bridge._cleanup_cutoff(self.now), self.base + 600_000_000)
        self.now = self.base + 700_000_000
        self.assertEqual(self.bridge._cleanup_cutoff(self.now), self.base + 600_000_000)

    def test_confirmed_step_cutoff_still_bounds_bootstrap_cleanup(self):
        # R4: before foreground adoption cleanup keeps every earlier limit. A spent step is not a reset.
        self.scaled_retired()
        self.now = self.base + 700_000_000  # After the retained callback cutoff, inside lease and approval.
        with self.assertRaises(self.refused):
            self.bridge.adopt_foreground(self.receipt, invocation_sha256=self.invocation)
        self.assertIsInstance(self.settle_outcome(), self.uncertain)
        self.unbind.assert_called_once_with(self.base + 600_000_000)  # Expired: quiescence stays uncertain.
        self.assertNotIn(45, self.closed)
        self.assertTrue(self.custody.quarantined)

    def scaled_adoption(self, decision):
        """Adopt at realistic scale with the creator's ACTIVATED decision at `decision`."""
        self.scaled_retired()
        base = self.base
        self.cutoff = base + 600_000_000  # The retained pre-transfer callback cutoff: the post step never extends it.
        self.scope = acquisition._ForegroundScope(
            self.owner.version, self.resources.control_identity, self.state._confirmation, "11" * 32, "12" * 32,
            base + 2_500_000_000, 2_000_000_000, 250_000_000, 500_000_000, base + 2_900_000_000,
            base + 2_800_000_000,
        )
        self.enterContext(patch.object(acquisition, "_retained_foreground", side_effect=lambda *_: self.scope))
        times = iter(((base + 200_000_000, base + 210_000_000), (base + 300_000_000, base + 310_000_000),
                      (self.cutoff - 1, decision)))

        def reply(fd, raw):
            staged, after = next(times)
            self.now = staged
            self.deliver(self.packet(self.bridge._foreground.expected, issuer_data_retirement_sha256="13" * 32,
                                     active_cutoff_boottime_ns=base + 2_100_000_000,
                                     activation_acceptance_sha256="14" * 32))
            self.now = after
            return True

        self.native.send_record.side_effect = reply
        try:
            return self.bridge.adopt_foreground(self.receipt, invocation_sha256=self.invocation)
        except self.refused as error:
            return error

    def test_original_callback_cutoff_bounds_creator_adoption(self):
        for offset, adopted in ((-1, True), (0, False), (50_000_000, False)):
            with self.subTest(offset=offset):
                self.setUp()
                result = self.scaled_adoption(self.BASE + 600_000_000 + offset)
                if adopted:
                    self.assertIsInstance(result, acquisition._ForegroundAdoption)
                    # S is exactly the earliest original step cutoff.
                    self.assertEqual((result.adopted_ns, result.short_cutoff_ns), (self.cutoff - 1, self.cutoff))
                    self.owner.adopted.assert_called_once()
                else:
                    self.assertIsInstance(result, self.refused)  # At the original cutoff is late.
                    self.assertIsNone(self.bridge._foreground.adoption)
                    self.owner.adopted.assert_not_called()
                self.doCleanups()

    def quiet_step(self, delay, ready=(0, 0, 0), record=None, begin=None, before=0):
        """One active-phase monitor step: owner currentness takes `before` ns, then the poll `delay` ns."""
        self.assertIsInstance(self.scaled_adoption(self.BASE + 599_999_999), acquisition._ForegroundAdoption)
        self.now = self.base + (700_000_000 if begin is None else begin)  # Active phase, A = +2.1 s
        self.native.poll_once.reset_mock()
        self.native.receive_record.reset_mock()
        if before:
            def current():
                self.now += before
                return True

            self.owner.current.side_effect = current

        def poll(_watch, _timeout):
            self.owner.current.side_effect = None
            self.now += delay
            if record is not None:
                self.native.receive_record.side_effect = record
            return ready

        self.native.poll_once.side_effect = poll
        with patch.object(type(self.bridge), "_is_monitor", return_value=True):
            try:
                return self.bridge._monitor_step()
            except self.refused as error:
                return error

    def regressed_quiet_step(self, final_ms):
        # R11: the read starts at +700 ms and its checks see +700 ms; then the poll is sized from `final_ms`.
        ms, base = 1_000_000, self.BASE
        self.assertIsInstance(self.scaled_adoption(base + 599_999_999), acquisition._ForegroundAdoption)
        self.clock(base + 700 * ms, base + 700 * ms, base + 700 * ms, base + final_ms * ms)
        self.native.poll_once.reset_mock()
        self.native.poll_once.return_value = (0, 0, 0)
        with patch.object(type(self.bridge), "_is_monitor", return_value=True):
            try:
                return self.bridge._monitor_step()
            except self.refused as error:
                return error

    def test_quiet_poll_sized_from_a_regressed_final_sample_never_polls(self):
        for final in (600, 0):
            with self.subTest(final=final):
                self.setUp()
                result = self.regressed_quiet_step(final)
                self.native.poll_once.assert_not_called()  # Not a 300 or 900 ms poll in a 250 ms read
                self.assertIsNot(result, True)
                self.doCleanups()

    def test_quiet_read_starting_before_the_retained_observation_never_polls(self):
        self.assertIsInstance(self.scaled_adoption(self.BASE + 599_999_999), acquisition._ForegroundAdoption)
        observed = self.state._observed_at
        self.clock(observed - 1, observed + 100_000_000)  # Only the read's start regresses
        self.native.poll_once.reset_mock(side_effect=True)
        self.native.poll_once.return_value = (0, 0, 0)
        with patch.object(type(self.bridge), "_is_monitor", return_value=True):
            try:
                outcome = self.bridge._monitor_step()
            except self.refused as error:
                outcome = error
        self.assertIs(outcome, False)  # Ends as an expiry would, before any later check or poll
        self.native.poll_once.assert_not_called()
        self.assertIsNone(self.bridge._read_end)

    def sized_then_answered(self, post_ms):
        # R12: the read starts at +700 ms, its final sizing sample is +800 ms (a 120 ms poll), then the quiet answer.
        ms, base = 1_000_000, self.BASE
        self.assertIsInstance(self.scaled_adoption(base + 599_999_999), acquisition._ForegroundAdoption)
        self.clock(*(base + sample * ms for sample in (700, 700, 700, 800, post_ms)))
        self.native.poll_once.reset_mock(side_effect=True)
        self.native.poll_once.return_value = (0, 0, 0)
        with patch.object(type(self.bridge), "_is_monitor", return_value=True):
            try:
                outcome = self.bridge._monitor_step()
            except self.refused as error:
                outcome = error
        self.assertEqual(self.native.poll_once.call_args.args[1], 120)
        return outcome

    def test_quiet_answer_before_the_accepted_sizing_sample_is_refused(self):
        self.assertIsInstance(self.sized_then_answered(750), self.refused)
        self.assertEqual(self.state._observed_at, self.BASE + 800_000_000)  # The sizing sample was retained

    def test_quiet_answer_after_the_accepted_sizing_sample_is_healthy(self):
        self.assertIs(self.sized_then_answered(801), True)

    def test_quiet_poll_sized_from_an_equal_final_sample_keeps_its_reserve(self):
        self.regressed_quiet_step(700)
        self.assertEqual(self.native.poll_once.call_args.args[1], 200)

    def test_active_quiet_read_end_bounds_post_poll_observations(self):
        # A 250 ms read polls 200 ms: the reserve is local. The original read end stays the strict bound.
        for delay, accepted in ((200_000_000, True), (249_999_999, True), (250_000_000, False), (350_000_000, False)):
            with self.subTest(delay=delay):
                self.setUp()
                result = self.quiet_step(delay)
                self.assertEqual(self.native.poll_once.call_args.args[1], 200)
                if accepted:
                    self.assertIs(result, True)
                else:
                    self.assertIsInstance(result, self.refused)  # At or after the read end is late.
                self.doCleanups()

    def test_quiet_interval_starts_before_blocking_pre_poll_checks(self):
        # A 350 ms currentness check exhausts the 250 ms quiet interval: refused before any poll, nothing staged.
        staged = []
        for ready, record in (((0, 0, 0), None),
                              ((acquisition.select.POLLIN, 0, 0), lambda *_, **__: staged.append(1))):
            with self.subTest(record=record is not None):
                self.setUp()
                result = self.quiet_step(200_000_000, ready, record, before=350_000_000)
                self.assertIsInstance(result, self.refused)
                self.native.poll_once.assert_not_called()
                self.native.receive_record.assert_not_called()
                self.assertIsNone(self.bridge._foreground.staged)
                self.doCleanups()
        self.assertEqual(staged, [])

    def test_stop_or_expiry_during_pre_poll_checks_ends_the_step_without_a_poll(self):
        # Active phase: STOP arrives while the owner is checked. Before adoption: the checks reach the cutoff.
        self.assertIsInstance(self.scaled_adoption(self.BASE + 599_999_999), acquisition._ForegroundAdoption)
        self.now = self.base + 700_000_000
        self.native.poll_once.reset_mock()
        self.native.poll_once.return_value = (0, 0, 0)  # A quiet poll, if the step wrongly still polls
        self.owner.current.side_effect = lambda: self.state.stop.set() or True
        with patch.object(type(self.bridge), "_is_monitor", return_value=True):
            self.assertFalse(self.bridge._monitor_step())
        self.native.poll_once.assert_not_called()
        self.doCleanups()
        self.setUp()
        self.scaled_retired()
        self.now = self.base + 590_000_000
        self.native.poll_once.return_value = (0, 0, 0)

        def slow_current():
            self.now += 20_000_000  # Past the retained 600 ms cutoff
            return True

        self.owner.current.side_effect = slow_current
        with patch.object(type(self.bridge), "_is_monitor", return_value=True):
            self.assertFalse(self.bridge._monitor_step())
        self.native.poll_once.assert_not_called()

    def test_quiet_poll_reserve_is_taken_from_the_time_left_after_pre_poll_checks(self):
        # 50 ms of checks leave 200 ms: a 40 ms reserve, a 160 ms poll, and the original 250 ms end still holds.
        for delay, accepted in ((160_000_000, True), (199_999_999, True), (200_000_000, False)):
            with self.subTest(delay=delay):
                self.setUp()
                result = self.quiet_step(delay, before=50_000_000)
                self.assertEqual(self.native.poll_once.call_args.args[1], 160)
                if accepted:
                    self.assertIs(result, True)
                else:
                    self.assertIsInstance(result, self.refused)
                self.doCleanups()

    def test_quiet_reserve_scales_with_a_read_window_shortened_by_the_active_cutoff(self):
        # 100 ms before A the read window is 100 ms: a 20 ms reserve, not a 50 ms one that would spin at zero.
        self.assertIs(self.quiet_step(80_000_000, begin=2_000_000_000), True)
        self.assertEqual(self.native.poll_once.call_args.args[1], 80)

    def test_post_step_stays_before_the_pre_transfer_callback_cutoff(self):
        for offset, started in ((-1, True), (0, False), (50_000_000, False)):
            with self.subTest(offset=offset):
                self.setUp()
                approval, _ = self.scaled()
                pre = self.state._cutoff
                self.assertEqual(pre, self.base + 600_000_000)
                wire = self.state.begin_post(approval, self.receipt, "88" * 32, pre + offset)
                if started:
                    self.assertIsNotNone(wire)
                    self.assertEqual(self.state._cutoff, pre)  # Narrowed only, never replaced or extended
                else:
                    self.assertIsNone(wire)
                    self.assertTrue(self.state.stop.is_set())
                self.doCleanups()

    def test_delayed_record_bearing_quiet_read_is_refused_before_staging(self):
        terminal = []

        def record(*_args, **_kwargs):
            terminal.append(self.packet(acquisition._TERMINAL, terminal_kind="completed",
                                        terminal_evidence_sha256="15" * 32, foreground_retirement_sha256="16" * 32))
            return SimpleNamespace(payload=terminal[-1])

        self.assertIsInstance(self.quiet_step(350_000_000, (acquisition.select.POLLIN, 0, 0), record), self.refused)
        self.assertEqual(len(terminal), 1)
        self.assertIsNone(self.bridge._foreground.staged)

    def latch_during_last_check(self, when):
        """Latch cancellation inside the owner call of the last currentness check before `when` holds."""
        original = acquisition._RemoteEntryCurrentness._check_control

        def check(bridge):
            if not when(bridge._foreground):
                return original(bridge)
            calls = []

            def current():
                calls.append(None)
                if len(calls) == 2:  # The trailing check, after its own latch sample.
                    self.latch.return_value = 15
                return True

            self.owner.current.side_effect = current
            try:
                return original(bridge)
            finally:
                self.owner.current.side_effect = None

        return patch.object(acquisition._RemoteEntryCurrentness, "_check_control", check)

    def test_cancellation_latched_during_last_check_leaves_adoption_uncommitted(self):
        self.retired()
        with self.latch_during_last_check(
                lambda phase: phase is not None and phase.expected is acquisition._ACTIVATED
                and phase.staged is not None):
            try:
                self.bridge.adopt_foreground(self.receipt, invocation_sha256=self.invocation)
            except self.refused:
                pass
        self.assertIsNone(self.bridge._foreground.adoption)
        self.owner.adopted.assert_not_called()
        self.assertTrue(self.bridge._cancel and self.bridge.stop.is_set())

    def test_cancellation_latched_during_last_check_leaves_confirmation_uncommitted(self):
        result = self.observed()
        self.now = 1300
        with self.latch_during_last_check(
                lambda phase: phase is not None and phase.completion is not None and phase.terminal is None):
            try:
                self.bridge.confirm_terminal(result, observed_floor_ns=1200)
            except self.refused:
                pass
        self.assertIsNone(self.bridge._foreground.terminal)
        self.assertTrue(self.bridge._cancel and self.bridge.stop.is_set())

    def slow_inspection(self, delay):
        """Replace the inspection lock with one whose timed acquire takes `delay` ns; record each requested wait."""
        real, test, waits = self.bridge._inspection, self, []

        class Slow:
            def acquire(self, blocking=True, timeout=-1):
                waits.append(timeout)
                test.now += delay
                return real.acquire()

            def release(self):
                real.release()

            def locked(self):
                return real.locked()

            def __enter__(self):
                return real.__enter__()

            def __exit__(self, *exc):
                return real.__exit__(*exc)

        self.bridge._inspection = Slow()
        return waits

    def test_pre_adoption_close_never_waits_or_retires_past_the_retained_cutoff(self):
        # Cleanup starts 10 ms before the retained 600 ms callback cutoff; inspection then takes 100 ms.
        for receipt in (True, False):
            with self.subTest(normal=receipt):
                self.setUp()
                approval, _ = self.scaled()
                self.assertIsNotNone(self.state.begin_post(approval, self.receipt, "88" * 32, self.base + 130_000_000))
                self.state.accept_packet(self.vector.consumed(
                    evaluated_boottime_ns=self.base + 140_000_000, consumed_at_boottime_ns=self.base + 120_000_000,
                    **self.scaled_fields,
                ), self.base + 145_000_000)
                self.assertTrue(self.state.finish_post(self.receipt, self.vector.endpoint, self.base + 146_000_000))
                self.now = self.base + 590_000_000
                waits = self.slow_inspection(100_000_000)
                self.assertTrue(self.bridge.close_parent(
                    self.resources.data, approval, self.receipt if receipt else None, receipt,
                ))
                self.assertFalse(self.bridge.normally_retired(self.resources.data))
                self.assertEqual(waits[0], 0.01)  # Only the 10 ms left before the retained cutoff
                # Late: the local close is still safe disposal, but the peer is not retired as a normal close.
                self.assertEqual(self.closed, [41])
                self.assertFalse(self.custody.quarantined)
                self.doCleanups()

    def confirmed_at_590(self):
        # Confirmed normal transfer; cleanup starts 10 ms before the retained 600 ms callback cutoff.
        approval, _ = self.scaled()
        self.assertIsNotNone(self.state.begin_post(approval, self.receipt, "88" * 32, self.base + 130_000_000))
        self.state.accept_packet(self.vector.consumed(
            evaluated_boottime_ns=self.base + 140_000_000, consumed_at_boottime_ns=self.base + 120_000_000,
            **self.scaled_fields,
        ), self.base + 145_000_000)
        self.assertTrue(self.state.finish_post(self.receipt, self.vector.endpoint, self.base + 146_000_000))
        self.now = self.base + 590_000_000
        retired = []
        close_socket = self.close_socket

        def timed(connection, fd, custody, **options):
            retired.append((fd, self.now - self.base))
            close_socket(connection, fd, custody, **options)

        def timed_raw(fd, custody, **options):
            retired.append((fd, self.now - self.base))
            self.close_raw(fd, custody, **options)

        self.enterContext(patch.object(acquisition, "_close_adopted", side_effect=timed))
        self.enterContext(patch.object(acquisition, "_close_raw", side_effect=timed_raw))
        return approval, retired

    def test_condition_contention_never_blocks_inside_inspection_or_retires_the_peer_late(self):
        # Another thread takes the condition while the creator holds inspection and holds it for 100 ms. The creator
        # must not wait for it under inspection: it closes in time from its snapshot and credits nothing late.
        approval, retired = self.confirmed_at_590()
        inspection, held, release, during, actors = self.bridge._inspection, Event(), Event(), [], []

        def holder():
            with self.bridge._condition:
                held.set()
                release.wait(2)

        def auditor():
            if held.wait(2):
                release.wait(0.05)  # Long enough for the creator to block on the condition if it ever does
                during.append((inspection.locked(), list(self.closed)))
                self.now += 100_000_000
            release.set()

        def clock():
            if inspection.locked() and not actors and current_thread() is not actors:
                actors.extend((Thread(target=holder), Thread(target=auditor)))
                for actor in actors:
                    actor.start()
                self.assertTrue(held.wait(2))
            return self.now

        self.enterContext(patch.object(acquisition, "_boottime", side_effect=clock))
        try:
            closed = self.bridge.close_parent(self.resources.data, approval, self.receipt, True)
        finally:
            release.set()
            for actor in actors:
                actor.join(2)
        self.assertEqual(len(actors), 2)
        self.assertFalse(any(actor.is_alive() for actor in actors))
        self.assertTrue(closed)
        self.assertEqual(during, [(False, [41, 42])])  # Inspection was already released while the condition was held
        self.assertEqual(retired, [(41, 590_000_000), (42, 590_000_000)])  # Both before the 600 ms cutoff
        self.assertEqual(self.now - self.base, 690_000_000)
        self.assertFalse(self.bridge.normally_retired(self.resources.data))  # The credit check ran after the cutoff
        self.assertFalse(self.custody.quarantined)

    def test_cutoff_crossed_while_closing_the_socket_keeps_the_peer_unretired(self):
        # The eligibility snapshot was taken in time, but closing the socket crosses the retained cutoff: the peer is
        # not retired from that earlier snapshot, and the socket close alone is the safe local disposal.
        approval, retired = self.confirmed_at_590()
        close_socket = self.close_socket

        def slow(connection, fd, custody, **options):
            retired.append((fd, self.now - self.base))
            close_socket(connection, fd, custody, **options)
            self.now += 20_000_000

        self.enterContext(patch.object(acquisition, "_close_adopted", side_effect=slow))
        self.assertTrue(self.bridge.close_parent(self.resources.data, approval, self.receipt, True))
        self.assertEqual(retired, [(41, 590_000_000)])
        self.assertEqual(self.closed, [41])
        self.assertFalse(self.bridge.normally_retired(self.resources.data))
        self.assertFalse(self.custody.quarantined)

    def regressed_data_close(self, *samples):
        # R11: abnormal cleanup enters at 590 ms, 10 ms before the retained 600 ms callback cutoff.
        approval, _ = self.confirmed_at_590()
        waits = self.slow_inspection(0)
        self.clock(*(self.base + sample for sample in samples))
        closed = self.bridge.close_parent(self.resources.data, approval, None, False)
        return closed, waits

    def test_data_close_wait_from_a_sample_before_its_entry_waits_for_nothing(self):
        closed, waits = self.regressed_data_close(590_000_000, 200_000_000)
        self.assertEqual(waits, [])  # Not 400 ms measured from a sample before the entry
        self.assertFalse(closed)
        self.assertTrue(self.custody.quarantined)

    def test_data_close_eligibility_from_a_sample_before_the_wait_is_lost(self):
        closed, waits = self.regressed_data_close(590_000_000, 590_000_000, 200_000_000)
        self.assertEqual(waits, [0.01])
        self.assertFalse(closed)  # The close is not attempted on a regressed clock
        self.assertTrue(self.custody.quarantined)

    def normal_data_close(self, credit):
        # Entry, currentness, wait, inspected close, socket close and currentness at 590 ms; then the credit sample,
        # and a recovered 595 ms for the later check.
        approval, _ = self.confirmed_at_590()
        ms = 1_000_000
        self.clock(*(self.base + sample * ms for sample in (590,) * 6 + (credit, 595)))
        self.assertTrue(self.bridge.close_parent(self.resources.data, approval, self.receipt, True))
        return self.bridge.normally_retired(self.resources.data)

    def test_normal_retirement_credit_from_a_regressed_sample_is_withheld(self):
        self.assertFalse(self.normal_data_close(200))  # Not credited from a sample before the close
        self.assertEqual(self.closed, [41, 42])  # The close itself is still safe local disposal

    def retained_data_close(self, inspected, later):
        # R12: entry, currentness and wait at 590 ms; the inspected eligibility sample; then the peer decision,
        # currentness and credit at `later`, and 595 ms for the check after the close.
        approval, _ = self.confirmed_at_590()
        ms = 1_000_000
        self.clock(*(self.base + sample * ms for sample in (590, 590, 590, inspected, later, later, later, 595)))
        self.assertTrue(self.bridge.close_parent(self.resources.data, approval, self.receipt, True))
        return self.bridge.normally_retired(self.resources.data)

    def test_data_close_decisions_after_an_accepted_eligibility_sample_never_regress(self):
        self.assertFalse(self.retained_data_close(595, 591))  # No credit from 591 after accepting 595
        self.assertEqual(self.closed, [41])  # The socket close alone, as for a late decision; never the peer from 591
        self.assertFalse(self.custody.quarantined)

    def test_data_close_decisions_equal_to_the_eligibility_sample_keep_the_credit(self):
        self.assertTrue(self.retained_data_close(595, 595))
        self.assertEqual(self.closed, [41, 42])

    def steps_after_data_close(self, samples, normal, probe):
        """R15: a data close over `samples` (ms), then what each later step makes of one `probe` sample: the
        retirement check, a creator observation (reserve to confirm, and adoption) and a settlement or close entry.
        Each step runs after its own fresh close; the close outcomes must agree."""
        ms, outcomes, closes = 1_000_000, {}, set()
        for step in ("retired", "observed", "entry"):
            self.setUp()
            approval, _ = self.confirmed_at_590()
            self.clock(*(self.base + sample * ms for sample in samples))
            closed = self.bridge.close_parent(self.resources.data, approval, self.receipt if normal else None, normal)
            closes.add((closed, tuple(self.closed), self.custody.quarantined))
            self.clock(self.base + probe * ms)
            if step == "retired":
                outcomes[step] = self.bridge.normally_retired(self.resources.data)
            elif step == "observed":
                with self.bridge._condition:
                    outcomes[step] = self.bridge._creator_observation() is not None
            else:
                self.bridge._entry_sample()  # The shared settlement and standalone-close entry
                outcomes[step] = self.bridge._clock_floor is not None
            self.doCleanups()
        self.assertEqual(len(closes), 1)
        return closes.pop(), outcomes

    def test_a_credited_later_sample_bounds_every_later_step(self):
        # Entry, currentness, wait, inspected close, decision and currentness at 590 ms, then the credit at 595 ms.
        credited = (590,) * 6 + (595,)
        for probe, accepted in ((591, False), (594, False), (595, True), (599, True)):
            with self.subTest(probe=probe):
                close, outcomes = self.steps_after_data_close(credited, True, probe)
                self.assertEqual(close, (True, (41, 42), False))
                self.assertEqual(outcomes, dict.fromkeys(("retired", "observed", "entry"), accepted))

    def test_an_abnormal_close_bounds_every_later_step_by_its_last_sample(self):
        # Entry 595, wait 596 and inspected close 598 ms: no credit, but no later step may accept a sample before 598.
        for probe, accepted in ((591, False), (597, False), (598, True)):
            with self.subTest(probe=probe):
                close, outcomes = self.steps_after_data_close((595, 596, 598), False, probe)
                self.assertEqual(close, (True, (41,), False))
                self.assertEqual(outcomes, {"retired": False, "observed": accepted, "entry": accepted})

    def test_a_regressed_decision_keeps_the_sample_accepted_before_it(self):
        # R12's 595 -> 591 decision still closes only the socket and credits nothing, and 595 stays the bound.
        for probe, accepted in ((592, False), (595, True)):
            with self.subTest(probe=probe):
                close, outcomes = self.steps_after_data_close((590, 590, 590, 595, 591), True, probe)
                self.assertEqual(close, (True, (41,), False))
                self.assertEqual(outcomes, {"retired": False, "observed": accepted, "entry": accepted})

    def test_a_data_close_entry_before_the_retained_observation_is_a_lost_window(self):
        # The entry sample is checked like every later one: before the retained observation (146 ms after
        # confirmation, or 590 ms once a monitor step published it), non-positive or past the clock's range, it sizes
        # no wait, closes nothing, credits nothing and loses custody, even when every later sample recovers.
        ms = 1_000_000
        for retained, entries in ((None, (100 * ms, 146 * ms - 1)), (590 * ms, (200 * ms, 590 * ms - 1))):
            for entry in (*entries, 0, -1, 2**64):
                for normal in (True, False):
                    with self.subTest(retained=retained, entry=entry, normal=normal):
                        self.setUp()
                        approval, _ = self.confirmed_at_590()
                        if retained:  # Published the way a monitor step does: an accepted live observation
                            with self.bridge._condition:
                                self.assertTrue(self.state._live(self.base + retained))
                        waits = self.slow_inspection(0)
                        self.clock(self.base + entry if 0 < entry < 2**64 else entry, *(self.base + 590 * ms,) * 6)
                        try:
                            closed = self.bridge.close_parent(
                                self.resources.data, approval, self.receipt if normal else None, normal,
                            )
                        except Exception as error:
                            self.fail(f"The close raised instead of losing its window: {error!r}")
                        self.assertEqual((closed, waits, self.closed), (False, [], []))
                        self.assertTrue(self.custody.quarantined)
                        self.assertFalse(self.bridge.normally_retired(self.resources.data))
                        self.doCleanups()

    def test_a_data_close_entry_at_the_retained_observation_keeps_its_window(self):
        for normal in (True, False):
            with self.subTest(normal=normal):
                self.setUp()
                approval, _ = self.confirmed_at_590()
                waits = self.slow_inspection(0)
                self.clock(*(self.base + 590_000_000,) * 7)
                receipt = self.receipt if normal else None
                closed = self.bridge.close_parent(self.resources.data, approval, receipt, normal)
                self.assertEqual((closed, waits, self.closed), (True, [0.01], [41, 42] if normal else [41]))
                self.assertEqual(self.bridge.normally_retired(self.resources.data), normal)
                self.doCleanups()

    def test_initial_currentness_never_regresses_below_the_close_entry(self):
        # R16: entry 595 ms, initial currentness 591 ms, then 595 ms again. The close is still safe local disposal of
        # the socket, but the regressed currentness withholds the peer retirement and the credit for this close.
        for currentness, closed, retired in ((591, [41], False), (594, [41], False), (595, [41, 42], True)):
            with self.subTest(currentness=currentness):
                self.setUp()
                approval, _ = self.confirmed_at_590()
                ms = 1_000_000
                self.clock(self.base + 595 * ms, self.base + currentness * ms, *(self.base + 595 * ms,) * 6)
                self.assertTrue(self.bridge.close_parent(self.resources.data, approval, self.receipt, True))
                self.assertEqual((self.closed, self.bridge.normally_retired(self.resources.data)), (closed, retired))
                self.assertFalse(self.custody.quarantined)
                self.doCleanups()

    def final_handoff(self, observed, checkpoint, begin, callback=None):
        """R16: the bridge retains `observed`; the acquisition's final checkpoint samples `checkpoint`; the parent then
        begins at `begin`. R17: with `callback`, the owner's currentness callback inside the final checkpoint publishes
        that bridge observation first, as an owner may. Returns whether acquire and then begin_parent accepted."""
        self.generation()
        bootstrap = self.configured()
        # The configured acquisition shares this bridge's binding, custody and expectation, as an assembled one does.
        self.owner.expectation = bootstrap._expectation = self.binding.expectation
        bootstrap._binding, bootstrap._custody = self.binding, self.custody
        self.binding.floor = self.state._observed_at
        with self.bridge._condition:  # Published the way the bridge's monitor does
            self.assertTrue(self.state._live(observed))
        self.owned.deadline = 800

        def claim(owner=bootstrap):
            owner._active = True
            return self.owned

        calls = []

        def current():
            calls.append(self.now)
            if callback is not None and len(calls) == 2:  # acquire's opening check, then the final checkpoint's
                with self.bridge._condition:
                    self.assertTrue(self.state._live(callback))
            return True

        self.owner.current.side_effect = current
        sentinel = object()
        self.now = checkpoint
        with (
            patch.object(type(bootstrap), "_claim", side_effect=claim),
            patch.object(type(bootstrap), "_assemble", return_value=sentinel),
            patch.object(type(bootstrap), "_check_candidate"),
        ):
            try:
                acquired = bootstrap.acquire(self.binding.words) is sentinel
            except self.refused:
                return False, None
        self.bridge._started = True
        self.now = begin
        try:
            self.bridge.begin_parent()
        except self.refused:
            return acquired, False
        return acquired, True

    def test_the_final_checkpoint_and_the_bridge_keep_one_clock(self):
        # Both directions of the reviewed counterexamples, and the equality controls.
        self.assertLessEqual(self.state._observed_at, 90)
        cases = (((100, 150, 140), (True, False)),  # The bridge never begins before the final checkpoint
                 ((160, 150, 170), (False, None)),  # The final checkpoint never samples before the bridge
                 ((100, 150, 150), (True, True)), ((150, 150, 150), (True, True)), ((160, 160, 170), (True, True)),
                 ((100, 150, 90), (True, False)))
        for (observed, checkpoint, begin), expected in cases:
            with self.subTest(observed=observed, checkpoint=checkpoint, begin=begin):
                self.setUp()
                self.assertEqual(self.final_handoff(observed, checkpoint, begin), expected)
                self.doCleanups()

    def test_an_observation_published_during_the_final_checkpoint_bounds_it(self):
        # R17: the owner's callback inside the final checkpoint publishes a bridge observation after any earlier read
        # and before the sample. A newer one refuses the checkpoint; an older, equal or unchanged one keeps it.
        cases = (((100, 160, 150, 170), (False, None)),
                 ((100, 151, 150, 170), (False, None)),
                 ((100, 140, 150, 150), (True, True)), ((100, 150, 150, 150), (True, True)),
                 ((100, 100, 150, 150), (True, True)), ((100, 150, 160, 170), (True, True)),
                 ((100, 140, 150, 145), (True, False)))
        for (observed, callback, checkpoint, begin), expected in cases:
            with self.subTest(observed=observed, callback=callback, checkpoint=checkpoint, begin=begin):
                self.setUp()
                self.assertEqual(self.final_handoff(observed, checkpoint, begin, callback), expected)
                # The latest accepted step: the parent's begin, else the checkpoint, else the callback's observation
                latest = begin if expected[1] else checkpoint if expected[0] else callback
                self.assertEqual(self.state._observed_at, latest)
                self.doCleanups()

    def test_normal_retirement_credit_from_an_equal_sample_is_kept(self):
        self.assertTrue(self.normal_data_close(590))

    def test_data_close_wait_from_an_equal_sample_keeps_its_window(self):
        closed, waits = self.regressed_data_close(590_000_000)
        self.assertEqual(waits, [0.01])
        self.assertTrue(closed)
        self.assertEqual(self.closed, [41])

    def test_contended_limit_snapshot_never_extends_the_inspection_wait(self):
        # Abnormal cleanup at 590 ms: another thread holds the condition for 100 ms as the creator starts cleanup. The
        # inspection wait is measured from after that wait, so nothing is left of the retained 600 ms cutoff.
        approval, _ = self.confirmed_at_590()
        waits = self.slow_inspection(0)
        held, release = Event(), Event()

        def holder():
            with self.bridge._condition:
                held.set()
                release.wait(2)

        def auditor():
            release.wait(0.05)  # Long enough for the creator to block on the condition
            self.now += 100_000_000
            release.set()

        actors = (Thread(target=holder), Thread(target=auditor))
        actors[0].start()
        self.assertTrue(held.wait(2))
        actors[1].start()
        try:
            self.assertTrue(self.bridge.close_parent(self.resources.data, approval, None, False))
        finally:
            release.set()
            for actor in actors:
                actor.join(2)
        self.assertFalse(any(actor.is_alive() for actor in actors))
        self.assertEqual(self.now - self.base, 690_000_000)
        self.assertEqual(waits, [0])  # Not the 10 ms measured from before the condition wait
        self.assertEqual(self.closed, [41])
        self.assertFalse(self.bridge.normally_retired(self.resources.data))

    def test_condition_contention_never_restarts_the_first_local_cleanup_window(self):
        # Abnormal cleanup enters at 590 ms and another thread holds the condition for 600 ms. The first 500 ms local
        # window started at entry, so at 1,190 ms it has expired: no late close, the uncertainty is quarantined.
        approval, _ = self.confirmed_at_590()
        entry = self.now
        waits = self.slow_inspection(0)
        held, release = Event(), Event()

        def holder():
            with self.bridge._condition:
                held.set()
                release.wait(2)

        def auditor():
            release.wait(0.05)  # Long enough for the creator to block on the condition
            self.now += 600_000_000
            release.set()

        actors = (Thread(target=holder), Thread(target=auditor))
        actors[0].start()
        self.assertTrue(held.wait(2))
        actors[1].start()
        try:
            self.assertFalse(self.bridge.close_parent(self.resources.data, approval, None, False))
        finally:
            release.set()
            for actor in actors:
                actor.join(2)
        self.assertFalse(any(actor.is_alive() for actor in actors))
        self.assertEqual(self.now - entry, 600_000_000)
        self.assertEqual(self.bridge._cleanup_end, entry + 500_000_000)  # Frozen from entry, not restarted
        self.assertEqual(waits, [0])
        self.assertEqual(self.closed, [])
        self.assertTrue(self.custody.quarantined)
        self.assertFalse(self.bridge.normally_retired(self.resources.data))

    def contend_once(self, bridge, delay):
        # R5: the next condition acquisition first waits `delay` behind another holder, as contention would.
        pending = [delay]

        class Contended(type(bridge._condition)):
            def __enter__(inner):
                if pending:
                    self.now += pending.pop()
                return super().__enter__()

        bridge._condition = Contended()
        return pending

    def standalone(self):
        # A bootstrap control user: no installed binding, the same scaled lease and a started reader.
        self.scaled_started()
        bridge = acquisition._RemoteEntryCurrentness(self.native, self.resources, self.custody, self.state)
        bridge._monitor = monitor = Mock(ident=11)
        monitor.join.return_value = None
        monitor.is_alive.return_value = False
        bridge._started = bridge._start_attempted = True
        return bridge, monitor

    def test_contended_settlement_entry_never_restarts_the_pre_parent_cleanup_window(self):
        # Settlement enters at 100 ms, before begin_parent, and waits 600 ms for the condition. Its 500 ms window
        # started at entry: the unbind keeps entry + 500 ms and the join gets nothing more, no fresh allowance.
        with patch.object(type(self.bridge), "begin_parent"):
            self.scaled_started()
        self.assertFalse(self.bridge._parent_begun)
        self.now = entry = self.base + 100_000_000
        pending = self.contend_once(self.bridge, 600_000_000)
        outcome = self.settle_outcome()
        self.assertEqual(pending, [])
        self.unbind.assert_called_once_with(entry + 500_000_000)
        self.assertEqual(self.monitor.join.call_args.args[0], 0)
        self.assertIsInstance(outcome, self.uncertain)
        self.assertTrue(self.custody.quarantined)

    def test_contended_settlement_entry_never_restarts_the_active_unwind_window(self):
        self.activate()
        phase, entry = self.bridge._foreground, self.now
        self.assertIsNone(phase.terminal)
        self.assertLess(entry + 2 * phase.cleanup + 600, phase.deadline())  # Room for a restarted window to show
        pending = self.contend_once(self.bridge, 600)
        self.settle_outcome()
        self.assertEqual(pending, [])
        self.unbind.assert_called_once_with(entry + phase.cleanup)
        self.assertEqual(self.monitor.join.call_args.args[0], 0)

    def test_uncontended_settlement_keeps_the_whole_window_from_entry(self):
        # Positive control: with no wait the same entry gets the full 500 ms for unbind and join.
        with patch.object(type(self.bridge), "begin_parent"):
            self.scaled_started()
        self.now = entry = self.base + 100_000_000
        self.settle_outcome()
        self.unbind.assert_called_once_with(entry + 500_000_000)
        self.assertEqual(self.monitor.join.call_args.args[0], 0.5)

    def test_contended_standalone_close_never_restarts_its_window(self):
        bridge, monitor = self.standalone()
        self.now = entry = self.base + 100_000_000
        pending = self.contend_once(bridge, 600_000_000)
        bridge.close()
        self.assertEqual(pending, [])
        self.assertEqual(bridge._close_deadline, entry + 500_000_000)
        self.assertEqual(monitor.join.call_args.args[0], 0)

    def test_uncontended_standalone_close_keeps_the_whole_window(self):
        bridge, monitor = self.standalone()
        self.now = entry = self.base + 100_000_000
        bridge.close()
        self.assertEqual(bridge._close_deadline, entry + 500_000_000)
        self.assertEqual(monitor.join.call_args.args[0], 0.5)

    def clock(self, *samples):
        # R10: the clock returns these samples in order, then repeats the last one. The list holds what is unread.
        pending = list(samples)

        def sample():
            return pending.pop(0) if len(pending) > 1 else pending[0]

        self.enterContext(patch.object(acquisition, "_boottime", side_effect=sample))
        return pending

    def regressed_settlement(self, bridge, monitor, join_ms, final_ms):
        # The reported sequence: a previous observation at or before 50 ms, entry at 100 ms, the synchronized sample
        # at 110 ms and a 600 ms cutoff, then the join and final samples.
        ms, base = 1_000_000, self.base
        self.assertLessEqual(self.state._observed_at, base + 50 * ms)  # Every regressed sample stays above it
        pending = self.clock(base + 100 * ms, base + 110 * ms, base + join_ms * ms, base + final_ms * ms)
        result = bridge.settle_entry()
        self.assertEqual(pending, [base + final_ms * ms])
        self.assertEqual(bridge._close_deadline, base + 600 * ms)
        self.assertFalse(self.custody.quarantined)
        self.assertEqual(monitor.join.call_count, 1)
        return result, monitor.join.call_args.args[0]

    def guarded_standalone(self):
        # As constructed in production: guarded data and no installed binding.
        self.scaled_started()
        bridge = acquisition._RemoteEntryCurrentness(self.native, self.resources, self.custody, self.state,
                                                     guarded_data=True)
        bridge._monitor = monitor = Mock(ident=11)
        monitor.join.return_value = None
        monitor.is_alive.return_value = False
        bridge._started = bridge._start_attempted = True
        return bridge, monitor

    def test_standalone_settlement_third_sample_regression_grants_no_wait_and_no_final(self):
        bridge, monitor = self.guarded_standalone()
        result, timeout = self.regressed_settlement(bridge, monitor, 50, 60)
        self.assertEqual(timeout, 0)  # Not 550 ms: the 500 ms ceiling from entry is never extended
        self.assertIsNone(result.final_ns)
        self.assertEqual(self.closed, [41, 42, 43, 44, 45])  # Disposal is still complete and safe

    def test_standalone_settlement_with_a_monotonic_clock_keeps_its_window_and_final(self):
        bridge, monitor = self.guarded_standalone()
        result, timeout = self.regressed_settlement(bridge, monitor, 120, 130)
        self.assertEqual(timeout, 0.48)
        self.assertEqual(result.final_ns, self.base + 130_000_000)

    def test_standalone_settlement_final_regression_below_the_join_is_rejected(self):
        bridge, monitor = self.guarded_standalone()
        result, timeout = self.regressed_settlement(bridge, monitor, 120, 115)
        self.assertEqual(timeout, 0.48)
        self.assertIsNone(result.final_ns)

    def test_acquired_settlement_third_sample_regression_grants_no_wait_and_no_final(self):
        with patch.object(type(self.bridge), "begin_parent"):
            self.scaled_started()
        result, timeout = self.regressed_settlement(self.bridge, self.monitor, 50, 60)
        self.assertEqual(timeout, 0)
        self.unbind.assert_called_once_with(self.base + 600_000_000)  # The disposal deadline is unchanged
        self.assertIsNone(result.final_ns)

    def test_acquired_settlement_with_a_monotonic_clock_keeps_its_window_and_final(self):
        with patch.object(type(self.bridge), "begin_parent"):
            self.scaled_started()
        result, timeout = self.regressed_settlement(self.bridge, self.monitor, 120, 130)
        self.assertEqual(timeout, 0.48)
        self.unbind.assert_called_once_with(self.base + 600_000_000)
        self.assertEqual(result.final_ns, self.base + 130_000_000)

    def test_standalone_settlement_entry_below_the_retained_observation_grants_no_wait(self):
        bridge, monitor = self.guarded_standalone()
        observed = self.state._observed_at
        self.clock(observed - 1, observed, observed, observed + 1_000_000)
        result = bridge.settle_entry()
        self.assertEqual(monitor.join.call_args.args[0], 0)  # Not 0.5 s from an entry before the observation
        self.assertIsNone(result.final_ns)
        self.assertEqual(self.closed, [41, 42, 43, 44, 45])
        self.assertFalse(self.custody.quarantined)

    def test_standalone_settlement_entry_equal_to_the_retained_observation_keeps_its_window(self):
        bridge, monitor = self.guarded_standalone()
        observed = self.state._observed_at
        self.clock(observed, observed, observed, observed + 1_000_000)
        result = bridge.settle_entry()
        self.assertEqual(monitor.join.call_args.args[0], 0.5)
        self.assertEqual(result.final_ns, observed + 1_000_000)

    def test_standalone_close_third_sample_regression_grants_no_wait(self):
        bridge, monitor = self.standalone()
        ms, base = 1_000_000, self.base
        self.clock(base + 100 * ms, base + 110 * ms, base + 50 * ms)
        bridge.close()
        self.assertEqual(bridge._close_deadline, base + 600 * ms)
        self.assertEqual(monitor.join.call_args.args[0], 0)

    @staticmethod
    def raised(action):
        # Interruptions are caught here, so a wrong one fails the assertion instead of stopping the runner.
        try:
            action()
        except BaseException as error:
            return error
        return None

    def test_monitor_interruption_recorded_before_the_final_boundary_stays_first(self):
        # The reader's SystemExit is recorded, and only then does the creator's final-boundary callback raise.
        self.confirmed()
        early, later = SystemExit(), KeyboardInterrupt()

        def boundary(_seal):
            self.bridge._note_interruption(early)  # The monitor's own exit record
            raise later

        self.owner.final_boundary.side_effect = boundary
        caught = self.raised(lambda: self.bridge.settle_entry())
        self.assertIs(caught, early)
        self.assertIs(self.bridge._first_interruption, early)
        self.assertEqual(self.closed, [41, 42, 45, 43, 44])  # Every cleanup still ran before either was raised

    def test_monitor_interruption_recorded_after_the_final_boundary_stays_second(self):
        # Positive control: the creator's interruption came first, so the reader's later record never displaces it.
        self.confirmed()
        self.owner.final_boundary.side_effect = first = KeyboardInterrupt()
        late = SystemExit()
        self.monitor.join.side_effect = lambda _timeout: self.bridge._note_interruption(late)
        caught = self.raised(lambda: self.bridge.settle_entry())
        self.assertIs(caught, first)
        self.assertIs(self.bridge._interruption, late)
        self.assertEqual(self.closed, [41, 42, 45, 43, 44])

    def test_unwrapped_settlement_interruption_still_yields_to_an_earlier_record(self):
        self.confirmed()
        early, later = SystemExit(), KeyboardInterrupt()
        start_shutdown = self.bridge._start_shutdown

        def shutdown(orderly):
            self.bridge._note_interruption(early)
            start_shutdown(orderly)
            raise later

        with patch.object(type(self.bridge), "_start_shutdown", side_effect=shutdown):
            caught = self.raised(lambda: self.bridge.settle_entry())
        self.assertIs(caught, early)
        self.assertTrue(self.custody.quarantined)

    def test_standalone_close_keeps_an_earlier_monitor_interruption_first(self):
        bridge, monitor = self.standalone()
        early, later = SystemExit(), KeyboardInterrupt()

        def wake(_fd):
            bridge._note_interruption(early)
            raise later

        self.native.wake_once.side_effect = wake
        caught = self.raised(lambda: bridge.close())
        self.assertIs(caught, early)
        self.assertTrue(self.custody.quarantined)

    def test_standalone_close_keeps_its_own_earlier_interruption_first(self):
        bridge, monitor = self.standalone()
        self.native.wake_once.side_effect = first = KeyboardInterrupt()
        monitor.join.side_effect = lambda _timeout: bridge._note_interruption(SystemExit())
        caught = self.raised(lambda: bridge.close())
        self.assertIs(caught, first)
        self.assertTrue(self.custody.quarantined)

    def test_standalone_close_failure_is_not_replaced_by_a_recorded_interruption(self):
        # Positive control: only an interruption competes with the record; a close failure stays the close failure.
        bridge, monitor = self.standalone()
        bridge._note_interruption(SystemExit())
        self.native.wake_once.side_effect = failure = OSError()
        caught = self.raised(lambda: bridge.close())
        self.assertIs(caught, failure)
        self.assertTrue(self.custody.quarantined)

    def test_failed_acquire_reports_an_earlier_monitor_interruption_first(self):
        self.generation()
        bootstrap = self.configured()
        acquisition._PROCESS_OWNED = None
        early, primary = SystemExit(), KeyboardInterrupt()

        def assembly(_words, owned):
            owned.bridge = self.bridge
            self.bridge._custody = bootstrap._custody
            self.bridge._note_interruption(early)
            raise primary

        with patch.object(type(bootstrap), "_assemble", side_effect=assembly):
            caught = self.raised(lambda: bootstrap.acquire(()))
        self.assertIs(caught, early)
        self.assertIs(self.bridge._first_interruption, early)

    def test_failed_acquire_keeps_its_earlier_primary_over_a_later_monitor_record(self):
        self.generation()
        bootstrap = self.configured()
        acquisition._PROCESS_OWNED = None
        primary = KeyboardInterrupt()

        def assembly(_words, owned):
            owned.bridge = self.bridge
            self.bridge._custody = bootstrap._custody
            raise primary

        def unbind(_deadline):
            self.bridge._note_interruption(SystemExit())
            return 0

        self.unbind.side_effect = unbind
        with patch.object(type(bootstrap), "_assemble", side_effect=assembly):
            caught = self.raised(lambda: bootstrap.acquire(()))
        self.assertIs(caught, primary)

    def interrupt_first_sample(self, error):
        # R6: the entry's own first clock sample raises; every later sample reads the test clock.
        calls = []

        def clock():
            calls.append(self.now)
            if len(calls) == 1:
                raise error
            return self.now

        return patch.object(acquisition, "_boottime", side_effect=clock)

    def test_monitor_records_before_waiting_for_a_condition_the_creator_holds(self):
        # The real reader body catches SystemExit while the creator holds the condition; only after that does the
        # creator's in-condition sample raise KeyboardInterrupt. The earlier record wins by identity.
        self.confirmed()
        earlier, later = SystemExit("earlier monitor"), KeyboardInterrupt("later creator")
        stepping, holding = Event(), Event()
        reader = Thread(target=self.bridge._monitor_body)

        def step():
            stepping.set()
            self.assertTrue(holding.wait(2))
            raise earlier

        def clock():
            if self.bridge._condition._is_owned() and not holding.is_set():
                holding.set()
                for _ in range(200):  # Up to 2 s for the caught SystemExit to be recorded
                    if self.bridge._first_interruption is not None:
                        break
                    Event().wait(0.01)
                raise later
            return self.now

        with patch.object(type(self.bridge), "_is_monitor", side_effect=lambda: current_thread() is reader), \
                patch.object(type(self.bridge), "_monitor_pins_live", return_value=True), \
                patch.object(type(self.bridge), "_monitor_step", side_effect=step):
            reader.start()
            self.assertTrue(stepping.wait(2))
            with patch.object(acquisition, "_boottime", side_effect=clock):
                caught = self.raised(lambda: self.bridge.settle_entry())
            reader.join(2)
        self.assertFalse(reader.is_alive())
        self.assertTrue(holding.is_set())
        self.assertIs(caught, earlier)
        self.assertIs(self.bridge._first_interruption, earlier)

    def test_creator_interruption_before_the_monitor_stays_first(self):
        # Positive control, opposite order: the creator's interruption is recorded before the reader's is raised.
        self.confirmed()
        first, late = KeyboardInterrupt("creator"), SystemExit("monitor")
        stepping, holding = Event(), Event()
        reader = Thread(target=self.bridge._monitor_body)

        def step():
            stepping.set()
            self.assertTrue(holding.wait(2))
            for _ in range(200):
                if self.bridge._first_interruption is not None:
                    break
                Event().wait(0.01)
            raise late

        def clock():
            if self.bridge._condition._is_owned() and not holding.is_set():
                holding.set()
                raise first
            return self.now

        with patch.object(type(self.bridge), "_is_monitor", side_effect=lambda: current_thread() is reader), \
                patch.object(type(self.bridge), "_monitor_pins_live", return_value=True), \
                patch.object(type(self.bridge), "_monitor_step", side_effect=step):
            reader.start()
            self.assertTrue(stepping.wait(2))
            with patch.object(acquisition, "_boottime", side_effect=clock):
                caught = self.raised(lambda: self.bridge.settle_entry())
            reader.join(2)
        self.assertFalse(reader.is_alive())
        self.assertIs(caught, first)

    def test_interrupted_settlement_sample_keeps_the_earlier_record_and_the_frozen_cutoff(self):
        self.confirmed()
        earlier, later = SystemExit(), KeyboardInterrupt()
        self.bridge._note_interruption(earlier)
        with self.interrupt_first_sample(later):
            caught = self.raised(lambda: self.bridge.settle_entry())
        self.assertIs(caught, earlier)
        self.assertEqual(self.bridge._close_deadline, 1600)  # The terminal cutoff C, not reset by the lost sample
        self.unbind.assert_called_once_with(1600)
        self.assertFalse(self.bridge._ack)  # A lost sample is never an orderly close

    def test_interrupted_settlement_sample_still_disposes_inside_an_expired_window(self):
        with patch.object(type(self.bridge), "begin_parent"):
            self.scaled_started()
        self.now = self.base + 100_000_000
        later = KeyboardInterrupt()
        with self.interrupt_first_sample(later):
            caught = self.raised(lambda: self.bridge.settle_entry())
        self.assertIs(caught, later)
        self.unbind.assert_called_once_with(1)  # No refreshed allowance
        self.assertEqual([c.args[0] for c in self.monitor.join.call_args_list], [0])
        self.assertTrue(self.custody.quarantined)

    def test_failed_settlement_sample_is_an_expired_window_not_an_escape(self):
        with patch.object(type(self.bridge), "begin_parent"):
            self.scaled_started()
        self.now = self.base + 100_000_000
        with self.interrupt_first_sample(OSError()):
            outcome = self.raised(lambda: self.bridge.settle_entry())
        self.assertIsInstance(outcome, self.uncertain)  # Never the raw sample failure
        self.unbind.assert_called_once_with(1)
        self.assertTrue(self.custody.quarantined)

    def test_refused_settlement_still_raises_an_interrupted_sample(self):
        self.bridge.settle_entry()
        later = KeyboardInterrupt()
        with self.interrupt_first_sample(later):
            caught = self.raised(lambda: self.bridge.settle_entry())
        self.assertIs(caught, later)
        self.unbind.assert_called_once()

    def test_interrupted_standalone_close_sample_keeps_the_earlier_record(self):
        bridge, monitor = self.standalone()
        earlier, later = SystemExit(), KeyboardInterrupt()
        bridge._note_interruption(earlier)
        self.now = self.base + 100_000_000
        with self.interrupt_first_sample(later):
            caught = self.raised(lambda: bridge.close())
        self.assertIs(caught, earlier)
        self.assertEqual(bridge._close_deadline, 1)  # No refreshed allowance
        self.assertEqual([c.args[0] for c in monitor.join.call_args_list], [0])
        self.assertTrue(bridge._closing)

    def test_interrupted_standalone_close_sample_is_raised_after_the_close(self):
        bridge, monitor = self.standalone()
        later = KeyboardInterrupt()
        self.now = self.base + 100_000_000
        with self.interrupt_first_sample(later):
            caught = self.raised(lambda: bridge.close())
        self.assertIs(caught, later)
        self.assertEqual([c.args[0] for c in monitor.join.call_args_list], [0])
        self.assertIn(43, self.closed)  # The control retirement was still attempted before raising

    def test_interrupted_standalone_close_sample_outranks_a_later_close_failure(self):
        bridge, monitor = self.standalone()
        later = KeyboardInterrupt()
        self.native.wake_once.side_effect = OSError()
        with self.interrupt_first_sample(later):
            caught = self.raised(lambda: bridge.close())
        self.assertIs(caught, later)
        self.assertTrue(self.custody.quarantined)

    def test_refused_standalone_close_still_raises_an_interrupted_sample(self):
        bridge, monitor = self.standalone()
        bridge._active = True
        later = KeyboardInterrupt()
        with self.interrupt_first_sample(later):
            caught = self.raised(lambda: bridge.close())
        self.assertIs(caught, later)
        self.assertFalse(bridge._closing)

    def test_refused_standalone_close_raises_the_earlier_record_over_its_sample_interruption(self):
        bridge, monitor = self.standalone()
        bridge._active = True
        earlier, later = SystemExit(), KeyboardInterrupt()
        bridge._note_interruption(earlier)
        with self.interrupt_first_sample(later):
            caught = self.raised(lambda: bridge.close())
        self.assertIs(caught, earlier)
        self.assertFalse(bridge._closing)

    def test_refused_settlement_raises_the_earlier_record_over_its_sample_interruption(self):
        self.bridge._settling = True  # A settlement already in progress refuses this one
        earlier, later = SystemExit(), KeyboardInterrupt()
        self.bridge._note_interruption(earlier)
        with self.interrupt_first_sample(later):
            caught = self.raised(lambda: self.bridge.settle_entry())
        self.assertIs(caught, earlier)
        self.unbind.assert_not_called()

    def fail_entry_condition(self, bridge, error):
        # R7: the entry's own blocking condition acquisition raises once; later acquisitions are ordinary.
        pending = [error]

        class Failing(type(bridge._condition)):
            def __enter__(inner):
                if pending:
                    raise pending.pop()
                return super().__enter__()

        bridge._condition = Failing()
        return pending

    def test_interrupted_settlement_entry_wait_keeps_the_earlier_record_and_fails_closed(self):
        self.confirmed()
        earlier, later = SystemExit(), KeyboardInterrupt()
        self.bridge._note_interruption(earlier)
        pending = self.fail_entry_condition(self.bridge, later)
        caught = self.raised(lambda: self.bridge.settle_entry())
        self.assertEqual(pending, [])
        self.assertIs(caught, earlier)
        self.assertTrue(self.custody.quarantined)
        self.assertIs(acquisition._PROCESS_OWNED, self.owned)
        # The lost entry is never retried with a fresh window: a later call is a busy refusal with no disposal.
        self.assertIsInstance(self.settle_outcome(), self.uncertain)
        self.unbind.assert_not_called()
        self.monitor.join.assert_not_called()

    def test_interrupted_settlement_entry_wait_without_a_record_still_quarantines(self):
        self.confirmed()
        later = KeyboardInterrupt()
        self.fail_entry_condition(self.bridge, later)
        caught = self.raised(lambda: self.bridge.settle_entry())
        self.assertIs(caught, later)
        self.assertIs(self.bridge._first_interruption, later)
        self.assertTrue(self.custody.quarantined)

    def test_busy_settlement_refusal_stays_unquarantined(self):
        # Positive control: only a lost entry fails closed; a busy refusal keeps its original outcome.
        self.bridge._active = True
        self.assertIsInstance(self.settle_outcome(), self.uncertain)
        self.assertFalse(self.custody.quarantined)
        self.assertFalse(self.bridge._settling)
        self.unbind.assert_not_called()

    def test_interrupted_standalone_close_entry_wait_keeps_the_earlier_record_and_fails_closed(self):
        bridge, monitor = self.standalone()
        earlier, later = SystemExit(), KeyboardInterrupt()
        bridge._note_interruption(earlier)
        pending = self.fail_entry_condition(bridge, later)
        caught = self.raised(lambda: bridge.close())
        self.assertEqual(pending, [])
        self.assertIs(caught, earlier)
        self.assertTrue(self.custody.quarantined)
        self.assertFalse(bridge._closing)
        self.assertFalse(bridge.close())  # Never retried with a fresh window
        monitor.join.assert_not_called()
        self.assertEqual(bridge._close_deadline, 0)

    def test_interrupted_standalone_close_entry_wait_without_a_record_still_quarantines(self):
        bridge, monitor = self.standalone()
        later = KeyboardInterrupt()
        self.fail_entry_condition(bridge, later)
        caught = self.raised(lambda: bridge.close())
        self.assertIs(caught, later)
        self.assertTrue(self.custody.quarantined)

    def test_failed_standalone_close_entry_wait_keeps_its_ordinary_failure(self):
        # An ordinary failure at the entry stays that failure; it is never replaced by a recorded interruption.
        bridge, monitor = self.standalone()
        bridge._note_interruption(SystemExit())
        failure = RuntimeError()
        self.fail_entry_condition(bridge, failure)
        caught = self.raised(lambda: bridge.close())
        self.assertIs(caught, failure)
        self.assertTrue(self.custody.quarantined)

    def test_interrupted_entry_wait_after_a_completed_close_keeps_its_custody(self):
        # Positive control: a close that already retired everything is known custody, not unknown disposal.
        bridge, monitor = self.standalone()
        with patch.object(type(bridge), "_retire_control"):
            self.assertTrue(bridge.close())
        later = KeyboardInterrupt()
        self.fail_entry_condition(bridge, later)
        caught = self.raised(lambda: bridge.close())
        self.assertIs(caught, later)
        self.assertTrue(bridge._closed)
        self.assertFalse(self.custody.quarantined)
        monitor.join.assert_called_once()

    def test_busy_standalone_close_refusal_stays_unquarantined(self):
        bridge, monitor = self.standalone()
        bridge._active = True
        self.assertFalse(bridge.close())
        self.assertFalse(self.custody.quarantined)
        self.assertFalse(bridge._settling)

    def scaled_standalone(self, guarded=False):
        # A bootstrap control user on the scaled fixture, optionally still guarding its data pair.
        bridge, monitor = self.standalone()
        if guarded:
            bridge = acquisition._RemoteEntryCurrentness(self.native, self.resources, self.custody, self.state,
                                                         guarded_data=True)
            bridge._monitor = monitor
            bridge._started = bridge._start_attempted = True
        return bridge, monitor

    def test_monitor_hand_off_after_an_interrupted_close_sample_stays_second(self):
        # The close sample is interrupted first; only later, during the join, does the reader record SystemExit.
        bridge, monitor = self.scaled_standalone()
        first, later = KeyboardInterrupt(), SystemExit()
        monitor.join.side_effect = lambda _timeout: bridge._note_interruption(later)
        with self.interrupt_first_sample(first):
            caught = self.raised(lambda: bridge.close())
        self.assertIs(caught, first)
        self.assertIs(bridge._first_interruption, first)
        self.assertTrue(bridge._closed)

    def test_monitor_hand_off_alone_is_still_raised_by_close(self):
        # Mixed-order control: with no earlier record the reader's own interruption is what close reports.
        bridge, monitor = self.scaled_standalone()
        late = SystemExit()
        monitor.join.side_effect = lambda _timeout: bridge._note_interruption(late)
        caught = self.raised(lambda: bridge.close())
        self.assertIs(caught, late)

    def test_interruption_at_close_release_yields_to_the_record_and_keeps_closed_custody(self):
        bridge, monitor = self.scaled_standalone()
        earlier, later = KeyboardInterrupt(), SystemExit()
        bridge._note_first(earlier)  # An earlier creator cleanup interruption, e.g. from the data close
        with patch.object(type(bridge), "_retire_control"), \
                patch.object(acquisition, "_release_process_owner", side_effect=later):
            caught = self.raised(lambda: bridge.close())
        self.assertIs(caught, earlier)
        self.assertTrue(bridge._closed)
        self.assertFalse(self.custody.quarantined)

    def test_ordinary_entry_failure_after_an_interrupted_settlement_sample_keeps_the_interruption(self):
        self.confirmed()
        later = KeyboardInterrupt()
        self.fail_entry_condition(self.bridge, RuntimeError())
        with self.interrupt_first_sample(later):
            caught = self.raised(lambda: self.bridge.settle_entry())
        self.assertIs(caught, later)
        self.assertTrue(self.custody.quarantined)
        self.assertTrue(self.bridge._settling)

    def test_ordinary_entry_failure_after_an_interrupted_sample_keeps_the_earlier_record(self):
        self.confirmed()
        earlier, later = SystemExit(), KeyboardInterrupt()
        self.bridge._note_interruption(earlier)
        self.fail_entry_condition(self.bridge, RuntimeError())
        with self.interrupt_first_sample(later):
            caught = self.raised(lambda: self.bridge.settle_entry())
        self.assertIs(caught, earlier)
        self.assertTrue(self.custody.quarantined)

    def test_ordinary_entry_failure_alone_stays_ordinary_even_with_an_earlier_record(self):
        # Mixed-order control: no interruption was caught by this call, so the ordinary failure is not replaced.
        self.confirmed()
        self.bridge._note_interruption(SystemExit())
        self.fail_entry_condition(self.bridge, RuntimeError())
        caught = self.raised(lambda: self.bridge.settle_entry())
        self.assertIsInstance(caught, self.uncertain)
        self.assertTrue(self.custody.quarantined)

    def test_data_close_interruption_yields_to_an_earlier_monitor_record(self):
        self.scaled_started()
        self.now = self.base + 100_000_000
        earlier, later = SystemExit(), KeyboardInterrupt()
        self.bridge._note_interruption(earlier)
        with patch.object(acquisition, "_close_adopted", side_effect=later):
            caught = self.raised(lambda: self.bridge.close_parent(self.resources.data, self.scaled_approval,
                                                                  None, False))
        self.assertIs(caught, earlier)
        self.assertTrue(self.custody.quarantined)

    def test_data_close_interruption_recorded_ahead_of_a_later_monitor_interruption(self):
        self.scaled_started()
        self.now = self.base + 100_000_000
        first, late = KeyboardInterrupt(), SystemExit()
        with patch.object(acquisition, "_close_adopted", side_effect=first):
            caught = self.raised(lambda: self.bridge.close_parent(self.resources.data, self.scaled_approval,
                                                                  None, False))
        self.assertIs(caught, first)
        self.bridge._note_interruption(late)
        caught = self.raised(lambda: self.bridge.settle_entry())
        self.assertIs(caught, first)
        self.assertIs(self.bridge._first_interruption, first)

    def test_standalone_close_keeps_the_frozen_first_cleanup_end(self):
        bridge, monitor = self.scaled_standalone(guarded=True)
        self.now = entry = self.base + 100_000_000
        bridge.close_parent(self.resources.data, self.scaled_approval, None, False)
        self.assertEqual(bridge._cleanup_end, entry + 500_000_000)
        self.now = self.base + 300_000_000
        bridge.close()
        self.assertEqual(bridge._close_deadline, entry + 500_000_000)  # Not a fresh 500 ms from the close
        self.assertEqual([c.args[0] for c in monitor.join.call_args_list], [0.3])  # What is left of it

    def test_standalone_close_keeps_an_earlier_step_cutoff(self):
        bridge, monitor = self.scaled_standalone()
        self.state._cutoff = self.base + 400_000_000  # A retained challenge cutoff before the lease
        self.now = self.base + 100_000_000
        bridge.close()
        self.assertEqual(bridge._close_deadline, self.base + 400_000_000)

    def test_standalone_close_with_a_backwards_sample_gets_no_window(self):
        bridge, monitor = self.scaled_standalone()
        samples = [self.base + 100_000_000, self.base + 99_000_000]
        with patch.object(acquisition, "_boottime", side_effect=lambda: samples.pop(0) if samples else self.now):
            self.now = self.base + 99_000_000
            bridge.close()
        self.assertEqual(bridge._close_deadline, 1)
        self.assertEqual([c.args[0] for c in monitor.join.call_args_list], [0])

    def test_monitor_hand_off_to_a_later_request_yields_to_the_record(self):
        # An earlier creator cleanup interruption is recorded; the reader's later one is handed off at the next
        # request, which reports the chronological first by identity.
        self.started()
        earlier, later = KeyboardInterrupt(), SystemExit()
        self.bridge._note_first(earlier)
        self.bridge._note_interruption(later)
        caught = self.raised(lambda: self.bridge.require_current(self.vector.approval))
        self.assertIs(caught, earlier)
        self.assertIsNone(self.bridge._interruption)  # The hand-off is consumed once

    def test_monitor_hand_off_slot_is_written_once(self):
        first, second = SystemExit(), KeyboardInterrupt()
        self.bridge._note_interruption(first)
        self.bridge._note_interruption(second)
        self.assertIs(self.bridge._interruption, first)
        self.assertIs(self.bridge._first_interruption, first)

    def test_wake_interruption_is_recorded_without_the_condition_or_the_hand_off_slot(self):
        self.started()
        first = KeyboardInterrupt()
        self.native.wake_once.side_effect = first
        self.fail_entry_condition(self.bridge, RuntimeError("condition taken"))
        caught = self.raised(self.bridge._wake_and_join)
        self.assertIs(caught, first)
        self.assertIs(self.bridge._first_interruption, first)
        self.assertIsNone(self.bridge._interruption)
        self.monitor.join.assert_called_once()

    def data_close_with_reader(self, first, later, disposal_error=None, reader_first=False):
        # R9: the real reader body runs beside a data close. With reader_first False, the creator's close fails with
        # `first`, then its disposal condition step waits until the reader has caught `later`, recorded it and
        # exited; that step then enters, or raises `disposal_error`. With reader_first True the reader finishes
        # before the close fails.
        self.scaled_started()
        self.now = self.base + 100_000_000
        stepping, go, armed = Event(), Event(), []
        reader = Thread(target=self.bridge._monitor_body)

        class Waiting(type(self.bridge._condition)):
            def __enter__(inner):
                if armed and current_thread() is not reader:
                    armed.clear()
                    go.set()
                    reader.join(2)
                    if disposal_error is not None:
                        raise disposal_error
                return super().__enter__()

        self.bridge._condition = Waiting()

        def step():
            stepping.set()
            self.assertTrue(go.wait(2))
            raise later

        def fail(*_args, **_kwargs):
            if reader_first:
                go.set()
                reader.join(2)
            else:
                armed.append(True)
            raise first

        with patch.object(type(self.bridge), "_is_monitor", side_effect=lambda: current_thread() is reader), \
                patch.object(type(self.bridge), "_monitor_pins_live", return_value=True), \
                patch.object(type(self.bridge), "_monitor_step", side_effect=step), \
                patch.object(acquisition, "_close_adopted", side_effect=fail):
            reader.start()
            self.assertTrue(stepping.wait(2))
            caught = self.raised(lambda: self.bridge.close_parent(self.resources.data, self.scaled_approval,
                                                                  None, False))
            reader.join(2)
        self.assertFalse(reader.is_alive())
        self.assertTrue(go.is_set())
        self.assertIs(self.bridge._interruption, later)  # The reader really caught and handed off `later`
        self.assertTrue(self.custody.quarantined)
        return caught

    def test_reader_interruption_during_data_close_disposal_stays_second(self):
        first, later = KeyboardInterrupt("data close"), SystemExit("reader")
        caught = self.data_close_with_reader(first, later)
        self.assertIs(caught, first)
        self.assertIs(self.bridge._first_interruption, first)

    def test_reader_interruption_during_a_failing_data_close_disposal_stays_second(self):
        first, later = KeyboardInterrupt("data close"), SystemExit("reader")
        caught = self.data_close_with_reader(first, later, disposal_error=RuntimeError("disposal condition"))
        self.assertIs(caught, first)
        self.assertIs(self.bridge._first_interruption, first)

    def test_reader_interruption_before_a_data_close_interruption_stays_first(self):
        # Mixed-order control with the real reader: it records first, so the data close yields to it.
        earlier, later = SystemExit("reader"), KeyboardInterrupt("data close")
        caught = self.data_close_with_reader(later, earlier, reader_first=True)
        self.assertIs(caught, earlier)
        self.assertIs(self.bridge._first_interruption, earlier)

    def test_ordinary_data_close_failure_beside_a_reader_interruption_is_not_recorded(self):
        # Ordinary-only control: an ordinary close failure is never recorded, so the reader's interruption is first.
        later = SystemExit("reader")
        caught = self.data_close_with_reader(RuntimeError("close"), later)
        self.assertIsInstance(caught, RuntimeError)
        self.assertIs(self.bridge._first_interruption, later)

    def test_start_interruption_is_recorded_at_catch_time(self):
        first = KeyboardInterrupt("start")
        bridge, monitor = self.standalone()
        bridge._started = bridge._start_attempted = False
        bridge._monitor = monitor = Mock(ident=None)
        monitor.start.side_effect = first
        with patch.object(type(bridge), "_endpoint", return_value=object()):
            caught = self.raised(bridge.start)
        self.assertIs(caught, first)
        self.assertIs(bridge._first_interruption, first)
        self.assertTrue(self.custody.quarantined)

    def test_pre_adoption_monitor_wait_keeps_the_retained_cutoff_after_confirmation(self):
        self.scaled_retired()
        self.now = self.base + 590_000_000
        self.native.poll_once.return_value = (0, 0, 0)
        with patch.object(type(self.bridge), "_is_monitor", return_value=True):
            self.bridge._monitor_step()
        self.assertEqual(self.native.poll_once.call_args.args[1], 10)  # Not the 1.41 s left of the lease

    def test_abnormal_bootstrap_cleanup_never_restarts_its_ceiling(self):
        self.scaled_started()
        self.now = self.base + 100_000_000
        close_socket = self.close_socket

        def slow_close(connection, fd, custody, **options):
            close_socket(connection, fd, custody, **options)
            if fd == 41:
                self.now += 400_000_000  # Retiring the data socket consumes 400 ms of the first cleanup.

        with patch.object(acquisition, "_close_adopted", side_effect=slow_close):
            self.bridge.close_parent(self.resources.data, self.scaled_approval, None, False)
        self.settle_outcome()
        self.unbind.assert_called_once_with(self.base + 600_000_000)
        self.assertEqual(self.monitor.join.call_args.args[0], 0.1)  # Only the remaining 100 ms

    def test_confirmation_notification_during_previous_wake_is_not_lost(self):
        self.activate()
        self.now = 1150
        completion = installed_client._TerminalCompletion(
            self.receipt.attempt_id, self.receipt.approval_sha256, self.invocation, "workspace-fixture",
            "seat-fixture", "foreground-fixture", "boot-fixture", "resume-fixture",
            "completion-fixture", "completed", 1100, "0" * 64,
        )
        completion = replace(completion, terminal_commitment=installed_client._terminal_digest(completion))
        phase = self.bridge._foreground
        self.owner.terminal_seal.return_value = acquisition._TerminalSeal(
            self.scope, phase.adoption, phase.candidate, phase.issuer_digest, object(), completion,
            "15" * 32, "16" * 32,
        )
        self.native.receive_record.return_value = SimpleNamespace(payload=self.packet(
            acquisition._TERMINAL, terminal_kind="completed", terminal_evidence_sha256="15" * 32,
            foreground_retirement_sha256="16" * 32,
        ))
        confirmed = []

        def creator_confirms():
            # The reader has staged TERMINAL and drained the adoption wake but not yet consumed its notice.
            self.owner.current.side_effect = None
            with patch.object(type(self.bridge), "_is_monitor", return_value=False):
                observed = self.bridge.observe_terminal(self.receipt, invocation_sha256=self.invocation)
                self.now = 1300
                confirmed.append(self.bridge.confirm_terminal(observed, observed_floor_ns=1200))
            return True

        self.owner.current.side_effect = creator_confirms
        outcomes = []
        with patch.object(type(self.bridge), "_is_monitor", return_value=True):
            for ready in ((acquisition.select.POLLIN, 0, acquisition.select.POLLIN), (0, 0, acquisition.select.POLLIN)):
                try:
                    outcomes.append(self.bridge._installed_ready(*ready))
                except self.refused:
                    outcomes.append("refused")
        self.assertEqual(len(confirmed), 1)
        self.assertEqual(self.native.wake_once.call_count, 2)
        self.assertEqual(outcomes, [True, True])  # The second wake is the confirmation's own notice.

    def test_first_wake_interruption_survives_a_later_monitor_interruption(self):
        self.started()
        first, later = KeyboardInterrupt(), SystemExit()
        self.native.wake_once.side_effect = first
        monitor = []

        def monitor_step():
            raise later  # The reader is interrupted while the creator waits in the fallback join.

        def join(_timeout):
            monitor.append(Thread(target=self.bridge._monitor_body))
            monitor[0].start()
            monitor[0].join(5)

        self.monitor.join.side_effect = join
        raised = None
        with patch.object(type(self.bridge), "_is_monitor", new=lambda _self: bool(monitor) and current_thread() is monitor[0]), \
                patch.object(type(self.bridge), "_monitor_pins_live", return_value=True), \
                patch.object(type(self.bridge), "_monitor_step", side_effect=monitor_step):
            try:
                self.bridge.settle_entry()
            except BaseException as error:  # noqa: BLE001 - the identity is the assertion
                raised = error
        self.assertIs(raised, first)
        self.assertTrue(self.custody.quarantined)

    def test_first_interruption_survives_a_refilled_monitor_hand_off(self):
        # Whatever refills the monitor's hand-off slot during the fallback join, the first record stays first.
        self.started()
        first, later = KeyboardInterrupt(), SystemExit()
        self.native.wake_once.side_effect = first

        def join(_timeout):
            self.bridge._interruption = later

        self.monitor.join.side_effect = join
        raised = None
        try:
            self.bridge.settle_entry()
        except BaseException as error:  # noqa: BLE001 - the identity is the assertion
            raised = error
        self.assertIs(raised, first)
        self.assertTrue(self.custody.quarantined)

    def test_an_earlier_monitor_interruption_stays_first_over_a_later_wake_interruption(self):
        self.started()
        earlier, later = SystemExit(), KeyboardInterrupt()
        self.bridge._interruption = earlier  # Handed off by the monitor before settlement began
        self.native.wake_once.side_effect = later
        raised = None
        try:
            self.bridge.settle_entry()
        except BaseException as error:  # noqa: BLE001 - the identity is the assertion
            raised = error
        self.assertIs(raised, earlier)
        self.assertTrue(self.custody.quarantined)

    def test_join_interruption_survives_an_ordinary_wake_error(self):
        self.started()
        self.native.wake_once.side_effect = RuntimeError("controlled wake failure")
        interruption = KeyboardInterrupt()
        self.monitor.join.side_effect = interruption
        raised = None
        try:
            self.bridge.settle_entry()
        except BaseException as error:
            raised = error
        self.assertIs(raised, interruption)
        self.assertTrue(self.custody.quarantined)

    def test_cleanup_sample_excludes_a_concurrent_monitor_observation(self):
        self.scaled_started()
        ticked, tried = Event(), Event()
        sample = self.now

        def monitor_tick():
            tried.set()
            with self.bridge._condition:
                self.now = self.bridge._state._observed_at = sample + 5_000_000
            ticked.set()

        def clock():
            if not tried.is_set():
                worker = Thread(target=monitor_tick)
                worker.start()
                self.addCleanup(worker.join, 5)
                tried.wait(5)
                ticked.wait(0.2)
            return sample

        with patch.object(acquisition, "_boottime", side_effect=clock):
            try:
                close_deadline = self.bridge._cleanup_cutoff(sample)
            except self.refused:
                close_deadline = None  # A sample ordered before the tick was read after it, as a backwards clock.
        self.assertTrue(ticked.wait(5))
        self.assertEqual(close_deadline, sample + 500_000_000)
        self.assertEqual(self.state._observed_at, sample + 5_000_000)

    def test_pre_foreground_idle_poll_rechecks_original_lease(self):
        self.now = self.state._lease_deadline()
        with self.assertRaises(self.refused):
            self.bridge._installed_ready(0, 0, 0)
        self.owner.current.assert_called_once()
        self.assertTrue(self.bridge.stop.is_set())
        self.assertFalse(self.bridge._ack)

    def test_missing_final_sample_keeps_safe_disposal_without_reporting_a_time(self):
        self.now = self.state._lease_deadline()
        result = self.bridge.settle_entry()
        self.assertIsNone(result.final_ns)
        self.assertIs(result.data, acquisition._DataDisposition.VOID)
        self.assertFalse(result.orderly_ack)
        self.assertFalse(self.custody.quarantined)

    def test_unknown_settle_failure_keeps_original_process_custody(self):
        with patch.object(type(self.bridge), "_settle", side_effect=ValueError("controlled fixture failure")):
            with self.assertRaises(self.uncertain):
                self.bridge.settle_entry()
        self.assertTrue(self.custody.quarantined)
        self.assertIs(acquisition._PROCESS_OWNED, self.owned)
        self.assertEqual(self.closed, [])

    def test_start_attempt_without_reader_identity_cannot_release_custody(self):
        self.bridge._start_attempted = True
        with self.assertRaises(self.uncertain):
            self.bridge.settle_entry()
        self.monitor.join.assert_not_called()
        self.unbind.assert_not_called()
        self.assertEqual(self.closed, [])
        self.assertIs(acquisition._PROCESS_OWNED, self.owned)

    def test_data_disposal_uncertainty_cannot_relabel_already_void_data(self):
        self.retired()
        self.assertFalse(self.bridge._lose_data_custody())
        self.assertIs(self.bridge._data_disposition, acquisition._DataDisposition.VOID)
        self.assertTrue(self.custody.quarantined)
        self.assertEqual(self.closed, [41, 42])

    def test_bound_bootstrap_stops_after_bind_before_monitor_and_disposes_under_original_lease(self):
        self.generation()
        bootstrap = self.configured()
        acquisition._PROCESS_OWNED = None
        self.resources.control.fileno.return_value = 43
        control_peer = SimpleNamespace(socket_pin=self.resources.control_pin, process_pin=self.resources.control_peer)
        data_peer = SimpleNamespace(socket_pin=self.resources.data_pin, process_pin=self.resources.data_peer)
        data_peer.socket_pin.device, data_peer.socket_pin.inode = self.vector.endpoint
        record = Mock(_raw_fd=41)
        record.adopt.return_value = self.resources.data
        self.native.poll_once.return_value = (0, 0)

        def cancel_after_bind(_fd):
            self.latch.return_value = 15
            return 0

        self.bind.side_effect = cancel_after_bind
        with (
            patch.object(acquisition, "_ControlNative", return_value=self.native),
            patch.object(acquisition, "_connect_protected_issuer", return_value=self.resources.control),
            patch.object(type(bootstrap), "_authenticate", side_effect=(control_peer, data_peer)),
            patch.object(acquisition, "_request_issuer_grant", return_value=(self.vector.grant, record)),
            patch.object(acquisition, "_bootstrap_wake", return_value=self.resources.wake),
            patch.object(type(self.bridge), "start") as start,
        ):
            with self.assertRaises(self.refused):
                bootstrap.acquire(())
        start.assert_not_called()
        self.bind.assert_called_once_with(45)
        self.unbind.assert_called_once_with(900)
        self.assertCountEqual(self.closed, [41, 42, 43, 44, 45])
        self.assertFalse(bootstrap._custody.quarantined)
        self.assertIsNone(acquisition._PROCESS_OWNED)

    def test_registered_bootstrap_without_endpoint_releases_without_detaching_unacquired_wake(self):
        self.generation()
        bootstrap = self.configured()
        acquisition._PROCESS_OWNED = None
        with (
            patch.object(acquisition, "_ControlNative", return_value=self.native),
            patch.object(acquisition, "_connect_protected_issuer", return_value=None),
        ):
            with self.assertRaises(self.refused):
                bootstrap.acquire(())
        self.assertEqual(bootstrap._binding.floor, self.now)
        self.bind.assert_not_called()
        self.unbind.assert_not_called()
        self.assertIsNone(acquisition._PROCESS_OWNED)

    def test_bootstrap_disposal_failure_keeps_wake_and_still_retires_held_control(self):
        self.owned.bridge = None
        self.owned.control = self.resources.control
        self.owned.control_fd = 43
        self.owned.wake = self.resources.wake
        self.owned.deadline = 800
        self.binding.bind(self.owned.wake, 800)
        self.unbind.side_effect = OSError("fixture unbind uncertainty")
        with self.assertRaises(self.uncertain):
            self.owned.retire(self.custody)
        self.assertEqual(self.closed, [43])
        self.assertTrue(self.custody.quarantined)
        self.assertIs(acquisition._PROCESS_OWNED, self.owned)
        with self.assertRaises(self.uncertain):
            self.owned.retire(self.custody)
        self.unbind.assert_called_once_with(800)
        self.assertEqual(self.closed, [43])

    def test_failing_bootstrap_close_stays_quarantined_without_releasing_owner(self):
        self.owned.bridge = None
        self.owned.control = self.resources.control
        self.owned.control_fd = 43
        with patch.object(acquisition, "_close_adopted", side_effect=OSError("fixture close uncertainty")) as close:
            with self.assertRaises(self.uncertain):
                self.owned.retire(self.custody)
        close.assert_called_once_with(self.resources.control, 43, self.custody)
        self.unbind.assert_not_called()
        self.assertTrue(self.custody.quarantined)
        self.assertIs(acquisition._PROCESS_OWNED, self.owned)

    def test_failed_acquisition_preserves_definitive_close_uncertainty(self):
        self.generation()
        bootstrap = self.configured()
        acquisition._PROCESS_OWNED = None
        original = self.uncertain()
        with patch.object(type(bootstrap), "_assemble", side_effect=original):
            with self.assertRaises(self.uncertain) as caught:
                bootstrap.acquire(())
        self.assertIs(caught.exception, original)
        self.assertFalse(bootstrap._active)
        self.assertIsNone(acquisition._PROCESS_OWNED)

    def test_failed_acquisition_does_not_turn_disposal_error_into_admission_refusal(self):
        self.generation()
        bootstrap = self.configured()
        acquisition._PROCESS_OWNED = None

        def fail_after_bound_wake(_words, owned):
            owned.wake = self.resources.wake
            owned.deadline = 800
            bootstrap._binding.bind(owned.wake, owned.deadline)
            raise self.refused()

        self.unbind.side_effect = OSError("fixture unbind uncertainty")
        with patch.object(type(bootstrap), "_assemble", side_effect=fail_after_bound_wake):
            with self.assertRaises(self.uncertain):
                bootstrap.acquire(())
        self.unbind.assert_called_once_with(800)
        self.assertTrue(bootstrap._custody.quarantined)
        self.assertIs(acquisition._PROCESS_OWNED.wake, self.resources.wake)
        self.assertEqual(self.closed, [])


class InstalledUnwindRankingTest(unittest.TestCase):
    """A deferred failure is raised where it is caught only when nothing outranks it, as `raise ... from None` was."""

    class Custody:
        def __init__(self, fault=None):
            self.fault, self.quarantines, self.quarantined = fault, 0, False

        def arm(self):
            return True

        def quarantine(self):
            self.quarantines += 1
            self.quarantined = True
            fault, self.fault = self.fault, None
            if fault is not None:
                raise fault

    class Acquisition(acquisition._InstalledAcquisition):
        def _claim(self):
            self._active = True
            return self.owned

        def _assemble(self, argv, owned):
            raise self.primary

        def _is_creator(self):
            return self.creator

    def assert_from_none(self, error):
        self.assertIsNone(error.__cause__)
        self.assertTrue(error.__suppress_context__)

    def test_a_receipt_cleanup_interruption_outranks_only_an_ordinary_native_failure(self):
        for primary in (ValueError("native"), KeyboardInterrupt()):
            with self.subTest(primary=type(primary).__name__):
                cleanup, custody = SystemExit(), self.Custody()
                custody.fault = cleanup

                def native(_fd, primary=primary):
                    raise primary

                with self.assertRaises(BaseException) as caught:
                    acquisition._acquire_peer_pidfd(3, native, frozenset(), custody)
                expected = cleanup if isinstance(primary, Exception) else primary
                self.assertIs(caught.exception, expected)
                self.assert_from_none(caught.exception)
                self.assertIs(cleanup.__context__, primary)
                self.assertEqual(custody.quarantines, 2)

    def test_a_join_failure_replaces_only_an_ordinary_wake_failure_with_its_interruption(self):
        for wake_type, joined in ((ValueError, ValueError("join")), (ValueError, RuntimeError("join")),
                                  (ValueError, KeyboardInterrupt()), (SystemExit, KeyboardInterrupt()),
                                  (SystemExit, ValueError("join"))):
            with self.subTest(wake=wake_type.__name__, joined=type(joined).__name__):
                wake, joins = wake_type("wake"), []

                def join(joined=joined):
                    joins.append(True)
                    raise joined

                bridge = SimpleNamespace(
                    _resources=SimpleNamespace(wake=SimpleNamespace(live=lambda: True, number=7)),
                    _native=SimpleNamespace(wake_once=Mock(side_effect=wake)), _custody=self.Custody(),
                    _note_first=Mock(), _join_monitor=join)
                with self.assertRaises(BaseException) as caught:
                    acquisition._RemoteEntryCurrentness._wake_and_join(bridge)
                expected = joined if isinstance(wake, Exception) and not isinstance(joined, Exception) else wake
                self.assertIs(caught.exception, expected)
                self.assertEqual(joins, [True])
                self.assertEqual(bridge._note_first.call_count, 0 if isinstance(wake, Exception) else 1)
                if expected is not wake or not isinstance(wake, Exception):
                    self.assert_from_none(expected)

    def test_an_unreturned_cleanup_interruption_is_raised_only_with_nothing_ahead_of_it(self):
        earlier = KeyboardInterrupt()
        for record, primary in ((None, ValueError("assemble")), (earlier, ValueError("assemble")),
                                (None, SystemExit())):
            with self.subTest(record=record is not None, primary=type(primary).__name__):
                cleanup = KeyboardInterrupt()

                def retire(_custody, cleanup=cleanup):
                    raise cleanup

                bridge = object.__new__(acquisition._RemoteEntryCurrentness)
                bridge._record, bridge._first_interruption, bridge._returned = Lock(), record, False
                owner = object.__new__(self.Acquisition)
                owner._binding, owner._custody, owner._active, owner.creator = None, self.Custody(), False, True
                owner.owned, owner.primary = SimpleNamespace(bridge=bridge, retire=retire), primary
                with self.assertRaises(BaseException) as caught:
                    owner.acquire(("argv",))
                expected = record or (cleanup if isinstance(primary, Exception) else primary)
                self.assertIs(caught.exception, expected)
                self.assert_from_none(caught.exception)
                self.assertFalse(owner._active)
                self.assertEqual(owner._custody.quarantines, 0)
                recorded = record or (None if isinstance(primary, Exception) else primary)
                self.assertIs(bridge._first_interruption, recorded)

    def test_a_foreign_unwind_retires_nothing_and_refuses_an_ordinary_failure(self):
        for primary in (ValueError("assemble"), installed_client.OrdinaryInstalledClientCloseUncertain(), SystemExit()):
            with self.subTest(primary=type(primary).__name__):
                retired = []
                bridge = object.__new__(acquisition._RemoteEntryCurrentness)
                bridge._record, bridge._first_interruption, bridge._returned = Lock(), None, False
                owner = object.__new__(self.Acquisition)
                owner._binding, owner._custody, owner._active, owner.creator = None, self.Custody(), False, False
                owner.owned, owner.primary = SimpleNamespace(bridge=bridge, retire=retired.append), primary
                with self.assertRaises(BaseException) as caught:
                    owner.acquire(("argv",))
                if isinstance(primary, ValueError):
                    self.assertIs(type(caught.exception), installed_client.OrdinaryInstalledClientRefused)
                    self.assertIs(caught.exception.__context__, None)
                else:
                    self.assertIs(caught.exception, primary)
                    self.assert_from_none(primary)
                self.assertEqual((retired, owner._active, owner._custody.quarantines), ([], True, 0))
                self.assertIsNone(bridge._first_interruption)

    def test_a_failure_before_any_handoff_is_raised_alone_and_settles_nothing(self):
        for primary in (ValueError("acquire"), KeyboardInterrupt()):
            with self.subTest(primary=type(primary).__name__):
                primary.__cause__, primary.__context__ = LookupError("private cause"), LookupError("context")
                primary.__suppress_context__ = False
                acquire = Mock(side_effect=primary)
                with patch.object(installed_client, "_settle_entry") as settle, \
                        self.assertRaises(BaseException) as caught:
                    installed_client._run_installed(SimpleNamespace(acquire=acquire), ("words",), Mock())
                self.assertIs(caught.exception, primary)
                self.assert_from_none(primary)
                settle.assert_not_called()

    def test_nested_receipt_cleanup_retains_the_original_primary_context(self):
        primary = ValueError("native failure")
        cleanup, nested = SystemExit("cleanup interruption"), LookupError("nested cleanup failure")
        cleanup.__cause__ = RuntimeError("previous cause")
        events = []

        class NestedCustody(self.Custody):
            def arm(self):
                events.append("arm")
                return super().arm()

            def quarantine(self):
                super().quarantine()
                events.append("quarantine")
                if self.quarantines == 1:
                    try:
                        raise nested
                    except LookupError:
                        raise cleanup

        def native(_fd):
            events.append("native")
            raise primary

        custody = NestedCustody()
        with self.assertRaises(SystemExit) as caught:
            acquisition._acquire_peer_pidfd(3, native, frozenset(), custody)
        self.assertIs(caught.exception, cleanup)
        self.assert_from_none(cleanup)
        self.assertIs(cleanup.__context__, primary)
        self.assertIs(nested.__context__, primary)
        self.assertIsNone(primary.__context__)
        self.assertEqual(events, ["arm", "native", "quarantine", "quarantine"])
        self.assertEqual(custody.quarantines, 2)
        self.assertTrue(custody.quarantined)
