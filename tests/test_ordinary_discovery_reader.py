"""Exercise the reader with real protected files and simulated local authorities."""

import array
import ctypes
from collections import Counter
from copy import copy
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, contextmanager, suppress
from dataclasses import asdict, fields, replace
from functools import partial
import fcntl
from hashlib import sha256
import json
import os
import signal
from pathlib import Path
import socket
import sys
import stat
import tempfile
from threading import Event, Lock, Thread, current_thread
import time
from types import SimpleNamespace
from typing import cast
import unittest
from unittest.mock import Mock, patch

from oc_providers import ordinary_desktop_manager as desktop_manager
from oc_providers import ordinary_discovery_config as discovery_config
from oc_providers import ordinary_entry_transport as entry_transport
from oc_providers import ordinary_initial_authorization as initial_auth
from oc_providers import ordinary_installed_acquisition as acquisition
from oc_providers import ordinary_installed_client as installed_client
from oc_providers import ordinary_manager_status as manager_status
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
        ledger.fetch_retirement = Mock(return_value=None)
        self.ready_source = ledger.foreground_inputs = Mock(return_value=None)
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

    def bootstrap_only(self, **kwargs):
        # Stop the original Unit A tests at their handoff boundary. All
        # foreground cases below exercise the unmodified serve path.
        with patch.object(self.exchange, "_foreground_once") as handoff:
            self.run_exchange(**kwargs)
        handoff.assert_called_once_with(self.exchange._pending_foreground)

    def ready_peer(self, **changes):
        reply = self.remote.recv(2049)
        self.client.accept_packet(reply, self.now)
        self.assertTrue(self.client.finish_post(self.proof, self.endpoint, self.now))
        self.data.close()
        binding = SimpleNamespace(version=object())
        resources = SimpleNamespace(control_identity=object())
        scope = acquisition._ForegroundScope(
            binding.version, resources.control_identity, self.client._confirmation,
            "a1" * 32, "b2" * 32, 5000, 4000, 200, 300, 6000, 7000,
        )
        state = acquisition._ForegroundExchange(self.client, resources, binding, scope)
        raw = state.reserve(acquisition._READY, acquisition._COMMIT)
        if changes:
            raw = acquisition._exchange_packet(acquisition._READY, {**json.loads(raw), **changes})
        self.remote.send(raw)
        return raw

    def exercise_ready(self, *, fault="", changes=None, probe=None):
        exchange = self.start()
        seen, checks, requests, sent = [], [], [], []
        compare = acquisition._issuer_foreground_request

        def inspect(*args, **kwargs):
            checks.append((args[1], kwargs["observed"]))
            record = compare(*args, **kwargs)
            requests.append(record)
            return record

        def inputs(holder, pending):
            seen.append((holder is exchange, holder._reader.locked(), self.owner.fence.locked(),
                         pending is holder._pending_foreground, pending.registration is self.owner.candidate,
                         pending.transfer is self.stage, holder._loan is acquisition._DataDisposition.LIVE))
            if probe is not None:
                probe(holder, pending)
            if fault == "missing":
                return None
            if fault == "crossed":
                pending = copy(pending)
            return acquisition._ReadyInputs(pending, "a1" * 32, "b2" * 32)

        self.ready_source.side_effect = inputs

        def after(kind):
            if kind == "consumed":
                raw = self.ready_peer(**(changes or {}))
                sent.append(raw)
                if fault == "extra":
                    self.remote.send(raw)

        with patch.object(acquisition, "_issuer_foreground_request", inspect):
            self.deny(KeyboardInterrupt if fault == "interrupt" else None, after=after)
        self.assertEqual(len(sent), 1)
        self.assertEqual(self.writes, ["current", "consumed", "stop"])
        self.assertFalse(exchange._reader.locked())
        self.assertIsNotNone(exchange._consumption)
        stop = json.loads(self.remote.recv(2049))
        self.assertEqual((stop["state_sequence"], stop["retired_send_fence_sha256"]), (4, acquisition._NO_FENCE))
        self.assertEqual(seen, [(True,) * 7] if seen else [])
        return sent[0], seen, checks, requests

    def test_ready_comparison_has_no_commit_or_retirement_authority(self):
        wire, seen, checks, requests = self.exercise_ready()
        self.assertEqual(len(seen), 1)
        self.assertEqual(checks, [(wire, self.now)])
        self.assertEqual(requests, [json.loads(wire)])
        self.assertEqual(self.stage.retained.fileno(), self.stage.retained_pin.number)
        self.assertIs(self.exchange._loan, acquisition._DataDisposition.LIVE)
        self.assertTrue(self.exchange._ready_started)

    def test_ready_missing_or_crossed_evidence_and_extra_input(self):
        for fault in ("missing", "crossed", "extra"):
            with self.subTest(fault=fault):
                _, seen, checks, requests = self.exercise_ready(fault=fault)
                self.assertEqual(len(seen), int(fault != "extra"))
                self.assertEqual((checks, requests), ([], []))

    def test_ready_recommitted_peer_claims_are_not_evidence(self):
        for key, value in (
            ("foreground_scope_sha256", "aa" * 32), ("client_data_retirement_sha256", "bb" * 32),
            ("previous_sha256", "cc" * 32), ("confirmation_sha256", "dd" * 32),
            ("state_sequence", 4), ("observed_boottime_ns", 101), ("observed_boottime_ns", 103),
        ):
            with self.subTest(key=key, value=value):
                wire, _, checks, requests = self.exercise_ready(changes={key: value})
                self.assertEqual(checks, [(wire, self.now)])
                self.assertEqual(requests, [])

    def test_ready_observation_precedes_owner_callback(self):
        def advance(holder, pending):
            self.now += 1

        wire, _, checks, requests = self.exercise_ready(changes={"observed_boottime_ns": 103}, probe=advance)
        self.assertEqual(checks, [(wire, 102)])
        self.assertEqual(self.now, 103)
        self.assertEqual(requests, [])

    def test_ready_owner_loss_precedes_codec(self):
        for fault in ("interrupt", "stop", "expiry", "unregistered", "crossed", "loan"):
            with self.subTest(fault=fault):
                def change(holder, pending):
                    if fault == "interrupt":
                        raise KeyboardInterrupt()
                    if fault == "stop":
                        holder.stop()
                    if fault == "expiry":
                        self.now = pending.short_end_ns
                    if fault == "unregistered":
                        self.registered = False
                    if fault == "crossed":
                        holder._pending_foreground = copy(pending)
                    if fault == "loan":
                        holder._loan = acquisition._DataDisposition.UNKNOWN

                _, seen, checks, requests = self.exercise_ready(fault=fault, probe=change)
                self.assertEqual(len(seen), 1)
                self.assertEqual((checks, requests), ([], []))

    def test_ready_poll_retains_reader_across_idle_tick(self):
        poll = acquisition._ControlNative.poll_once
        ticks = []

        def tick(native, interests, limit):
            if len(interests) == 1:
                ticks.append((self.exchange._reader.locked(), self.owner.fence.locked(), limit))
                if len(ticks) == 1:
                    self.now += 1
                    return (0,)
            return poll(native, interests, limit)

        with patch.object(acquisition._ControlNative, "poll_once", tick):
            wire, _, checks, requests = self.exercise_ready()
        self.assertEqual(ticks, [(True, False, 10)] * 2)
        self.assertEqual(checks, [(wire, 103)])
        self.assertEqual(requests, [json.loads(wire)])

    def test_ready_poll_and_receive_recheck_before_evidence(self):
        poll = acquisition._ControlNative.poll_once
        receive = acquisition._ControlNative.receive_record
        for fault in ("stalled", "hangup", "poll_stop", "read_late", "read_stop", "read_lost"):
            with self.subTest(fault=fault):
                boundaries = []

                def wait(native, interests, limit):
                    if len(interests) == 1:
                        boundaries.append("poll")
                        if fault == "stalled":
                            return (0,)
                        if fault == "hangup":
                            return (acquisition.select.POLLIN | acquisition.select.POLLHUP,)
                        if fault == "poll_stop":
                            self.exchange.stop()
                    return poll(native, interests, limit)

                def take(native, fd, custody, known, *, grant):
                    packet = receive(native, fd, custody, known, grant=grant)
                    if not grant and self.exchange._pending_foreground is not None:
                        boundaries.append("read")
                        if fault == "read_late":
                            self.now = self.exchange._pending_foreground.short_end_ns
                        if fault == "read_stop":
                            self.exchange.stop()
                        if fault == "read_lost":
                            raise OSError()
                    return packet

                with patch.object(acquisition._ControlNative, "poll_once", wait), patch.object(
                    acquisition._ControlNative, "receive_record", take,
                ):
                    _, seen, checks, requests = self.exercise_ready()
                self.assertEqual(boundaries, ["poll", "read"] if fault.startswith("read") else ["poll"])
                self.assertEqual((seen, checks, requests), ([], [], []))

    def test_ready_post_send_sample_can_trail_client_stamp(self):
        send = acquisition._ControlNative.send_record

        def ack(native, fd, raw):
            result = send(native, fd, raw)
            if json.loads(raw)["kind"] == "consumed":
                self.now += 1
            return result

        with patch.object(acquisition._ControlNative, "send_record", ack):
            wire, _, checks, requests = self.exercise_ready(changes={"observed_boottime_ns": 102})
        self.assertEqual(checks, [(wire, 103)])
        self.assertEqual(requests, [json.loads(wire)])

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
                self.bootstrap_only(armed=self.both if together else lambda: self.data.send(self.raw))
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

    def test_definite_consumed_retains_original_pending_foreground(self):
        exchange = self.start()
        self.bootstrap_only()
        wire = self.remote.recv(2049)
        self.client.accept_packet(wire, self.now)
        self.assertTrue(self.client.finish_post(self.proof, self.endpoint, self.now))
        proof = self.client._confirmation
        pending = getattr(exchange, "_pending_foreground", None)
        self.assertIsNotNone(pending)
        self.assertIs(pending.transfer, self.stage)
        self.assertIs(pending.registration, self.owner.candidate)
        self.assertIs(pending.registration.cell, self.owner.cell)
        self.assertIs(pending.wire, exchange._confirmation)
        self.assertEqual(wire, pending.wire)
        self.assertEqual(pending.raw_sha256, sha256(wire).hexdigest())
        self.assertEqual(pending.raw_sha256, proof.raw_sha256)
        self.assertEqual(pending.confirmation_sha256, proof.confirmation_sha256)
        self.assertNotEqual(pending.raw_sha256, pending.confirmation_sha256)
        self.assertEqual(pending.sequence, proof.sequence)
        self.assertEqual(pending.fence, proof.fence)
        self.assertEqual(pending.short_end_ns, self.client._cutoff)
        self.assertLess(pending.short_end_ns, exchange._lease)
        self.assertEqual(pending.sent_ns, self.now)
        self.assertIs(exchange._loan, acquisition._DataDisposition.LIVE)
        self.assertIsNotNone(exchange._consumption)
        self.assertEqual(self.writes, ["current", "consumed"])
        self.owner.allocate_fence.assert_called_once_with(self.owner.cell)
        with self.assertRaises(self.refused):
            exchange.serve()
        self.assertIsNone(exchange._pending_foreground)
        self.assertIsNotNone(exchange._consumption)
        self.ledger_stop.assert_called_once()

    def test_issuer_preserves_first_callback_end_across_both_sends(self):
        for point in ("data", "return"):
            with self.subTest(point=point):
                exchange = self.start()

                def advance():
                    self.now = 100 + acquisition._CALLBACK_NS
                    self.assertEqual(self.now, self.client._cutoff)
                    self.assertLess(self.now, exchange._lease)

                arm = exchange._arm

                def after_arm():
                    arm()
                    if point == "data":
                        advance()

                def after_send(kind):
                    if point == "return" and kind == "consumed":
                        advance()

                with patch.object(exchange, "_arm", after_arm):
                    self.deny(after=after_send)
                self.assertIsNone(exchange._pending_foreground)
                if point == "data":
                    self.assertEqual(self.writes, ["current", "stop"])
                    self.assertIsNone(exchange._consumption)
                else:
                    self.assertEqual(self.writes, ["current", "consumed"])
                    self.assertTrue(exchange._write_uncertain)
                    self.assertIsNotNone(exchange._consumption)

    def test_no_pending_foreground_after_crossed_registration_or_cell(self):
        for fault in ("registration", "cell"):
            with self.subTest(fault=fault):
                exchange = self.start()

                def cross(kind):
                    if kind == "consumed":
                        controller = exchange._controller
                        if fault == "registration":
                            controller._registration = replace(controller._registration)
                        else:
                            controller._cell = acquisition._InvocationCell()

                self.deny(after=cross)
                self.assertIsNone(exchange._pending_foreground)
                self.assertIsNotNone(exchange._consumption)
                self.assertEqual(self.writes, ["current", "consumed", "stop"])

    def test_pending_foreground_records_send_before_final_currentness(self):
        exchange = self.start()
        flush = exchange._flush
        observations = []

        def observe():
            delivered = flush()
            if exchange._sequence == 3:
                observations.append((self.now, exchange._pending_foreground))
                self.now += 1
            return delivered

        with patch.object(exchange, "_flush", observe):
            self.bootstrap_only()
        self.assertEqual(observations, [(self.now - 1, None)])
        self.assertEqual(exchange._pending_foreground.sent_ns, self.now - 1)
        self.assertEqual(exchange._clock.last, self.now)
        exchange.stop()
        self.assertIsNone(exchange._pending_foreground)

    def test_confirmed_handoff_requires_exact_ack_and_live_original_reader(self):
        for fault in ("ack", "late", "stop", "loan", "lost", "replay"):
            with self.subTest(fault=fault):
                exchange = self.start()
                flush, retain = exchange._flush, exchange._retain_pending
                observed = []

                def acknowledge():
                    wire, presend, sent = flush()
                    if exchange._sequence == 3 and fault == "ack":
                        return memoryview(wire).tobytes(), presend, sent
                    return wire, presend, sent

                def boundary(pending):
                    observed.append((exchange._reader.locked(), self.owner.fence.locked()))
                    if fault == "late":
                        self.now = pending.short_end_ns
                    if fault == "stop":
                        with ThreadPoolExecutor(max_workers=1) as worker:
                            worker.submit(exchange.stop).result(timeout=1)
                    if fault == "loan":
                        exchange._loan = acquisition._DataDisposition.UNKNOWN
                    retain(pending)
                    if fault == "lost":
                        raise KeyboardInterrupt()
                    if fault == "replay":
                        retain(pending)

                with patch.object(exchange, "_flush", acknowledge), patch.object(exchange, "_retain_pending", boundary):
                    self.deny(KeyboardInterrupt if fault == "lost" else None)
                self.assertEqual(observed, [] if fault == "ack" else [(True, True)])
                self.assertIsNone(exchange._pending_foreground)
                self.assertIsNotNone(exchange._consumption)
                self.assertEqual(self.writes, ["current", "consumed", "stop"])
                self.assertFalse(exchange._reader.locked())
                self.owner.allocate_fence.assert_called_once_with(self.owner.cell)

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
        self.bootstrap_only()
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
        for method in ("registered", "held", "stop_exchange", "exchange_current", "allocate_fence", "foreground_inputs",
                       "fetch_retirement"):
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

        self.bootstrap_only(after=retire)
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


# Registered-child status with injected OS observations.
_StatusRefused = acquisition.OrdinaryInstalledClientRefused
_STATUS_BOOT = "12345678-1234-1234-1234-123456789abc"
_STATUS_EPOCH = "ab" * 32


def _status_label(name):
    return f"system_u:system_r:{name}:s0".encode("ascii")


def _status_pin(ino, mode, gid=0):
    return acquisition._FilesystemPin(1, ino, 2, mode, 0, gid)


def _status_generation():
    policy = manager_status._Policy(
        18, 19, 20, "11" * 32, _status_label("manager_t"), _status_label("manager_status_sock_t"),
        _status_label("issuer_sock_t"), _status_label("issuer_t"), ((9, 7),),
    )
    image = manager_status._Image("12" * 32, "13" * 32, "14" * 32, "15" * 32, "16" * 32, 3,
                          (1, 2, 100), ((1, 3), (1, 4), (1, 5), (1, 6)))
    raw = policy.render()
    projection = image.render(sha256(raw).hexdigest())
    files = {"/etc/oc-sandbox/ordinary-launch.toml": raw, "/etc/oc-sandbox/ordinary-runtime": projection}
    installation = manager_status._Installation.read(policy, image, lambda path, cap: files[path][:cap + 1])
    directories = tuple(_status_pin(i, stat.S_IFDIR | 0o755) for i in (1, 2, 3))
    issuer = manager_status._Node(_status_pin(4, stat.S_IFSOCK | 0o620, 20), policy.issuer_endpoint_security + b"\0", 1, True, True)
    manager = replace(issuer, pin=replace(issuer.pin, inode=5), label=policy.manager_status_endpoint_security + b"\0")
    return manager_status._Generation(
        installation, _STATUS_BOOT, _STATUS_EPOCH, (3, 1), directories, issuer, manager,
        _status_pin(6, stat.S_IFDIR | 0o555), _status_pin(7, stat.S_IFREG | 0o755), (7, 8), (7, 9),
    ), files, image


class _StartupCustody:
    """Injected custody for the disabled startup unit. No process, socket or file is touched."""

    acquisition = ("incumbents", "placement", "boot", "pin_directories", "bind_issuer", "listen_status",
                   "desktop_endpoint", "channel", "channel", "manager_lifetime", "spawn_issuer")

    def __init__(self, generation):
        self.g = generation
        self.calls = []
        self.change = {}
        self.server, self.listener = object(), object()
        self.ends = {role: (object(), object()) for role in manager_status._STARTUP_ROLES}
        self.issuer_pidfd, self.manager_pidfd = object(), object()
        self.desktop = _status_pin(40, stat.S_IFSOCK | 0o620, 20)
        self.transferred = []
        policy = generation.installation.policy
        self.observed = manager_status._IssuerObservation(
            self.issuer_pidfd, generation.issuer_pidfs, generation.proc, generation.executable,
            generation.pid_namespace, generation.user_namespace, policy.issuer_peer_security, True, 0)

    def _result(self, name, value):
        self.calls.append(name)
        change = self.change.get(name)
        return value if change is None else change(value)

    def incumbents(self):
        return self._result("incumbents", ())

    def placement(self, installation):
        return self._result("placement", installation is self.g.installation)

    def boot(self):
        return self._result("boot", self.g.boot)

    def pin_directories(self):
        return self._result("pin_directories", self.g.directories)

    def bind_issuer(self):
        return self._result("bind_issuer", (self.server, self.g.issuer))

    def listen_status(self):
        return self._result("listen_status", (self.listener, self.g.manager))

    def channel(self, role):
        return self._result("channel", self.ends[role])

    def manager_lifetime(self):
        return self._result("manager_lifetime", self.manager_pidfd)

    def spawn_issuer(self, installation):
        return self._result("spawn_issuer", self.observed)

    def desktop_endpoint(self):
        return self._result("desktop_endpoint", self.desktop)

    def transfer(self, inheritance):
        self.transferred.append(inheritance)
        return self._result("transfer", True)

    def live(self, pidfd):
        return self._result("live", pidfd is self.issuer_pidfd)

    def listening(self, listener):
        return self._result("listening", listener is self.listener)


class _StatusKernel:
    version = 1
    effective_policy_sha256 = 'ff' * 32
    clock = 110
    revoked = False

    def __init__(self, generation):
        self.generation = generation
        self.child = manager_status._Process((3, 2), 30, 31, _status_label("fixed_client_t"))
        self.manager = manager_status._Process((3, 3), 0, 0, _status_label("manager_t") + b"\0")
        self.connection = object()
        self.control = manager_status._Process(generation.issuer_pidfs, 18, 19, _status_label("issuer_t"))
        self.data = self.control
        self.confirmation = None
        self.exclusive = True
        self.roles = []
        self.retired = {}
        self.record = generation.records()[1]

    def now(self):
        return self.clock

    def current(self, generation):
        return self.generation == generation and not self.revoked

    def live(self, generation, snapshot):
        return self.current(generation)

    def placed(self, generation, arm):
        return self.current(generation) and self.child.pidfs == arm.child_pidfs

    def child_peer(self, connection):
        return self.child if connection is self.connection else None

    def self_pidfs(self):
        return self.child.pidfs

    def retirement(self, arm, role):
        return self.retired.get(role)

    def issuer_peer(self, role):
        if role in self.retired:
            raise AssertionError("retired peer touched")
        self.roles.append(role)
        return {"CONTROL": self.control, "DATA": self.data}[role]

    def single_control(self, arm):
        return self.exclusive and arm.child_pidfs == self.child.pidfs

    def exclusive_control(self, arm, child, connection):
        held = self.single_control(arm) or "CONTROL" in self.retired
        return held and child == self.child and connection == "aa" * 32

    def manager_peer(self):
        return self.manager

    def read_generation(self, cap, deadline):
        return self.record[:cap + 1]


class ManagerStatusTests(unittest.TestCase):
    def setUp(self):
        self.g, self.files, self.image = _status_generation()
        self.os = _StatusKernel(self.g)
        self.arm = manager_status._Arm(_STATUS_EPOCH, 5, self.os.child.pidfs, "12" * 32, 2000)
        self.snapshot = acquisition._InvocationSnapshot(
            cell=acquisition._InvocationCell(), origin=acquisition._ActionOrigin.ENROLLED_DESKTOP,
            issuer_identity_sha256="11" * 32, issuer_generation=1, event_ordinal=5,
            operator_id="operator", session_id="session", seat_id="seat", foreground_generation="fg",
            boot_id=_STATUS_BOOT, resume_epoch="resume", currentness_epoch="epoch", workspace_id="workspace",
            workspace_sha256="33" * 32, effective_policy_sha256=self.os.effective_policy_sha256,
            continuity_sha256="44" * 32, submitted_ns=100, authority_expiry_ns=1000,
        )
        self.events = []
        self.errors = []
        self.replies = []
        self.association = SimpleNamespace(acknowledge=self.display, confirm=self.unexpected,
                                           creator=os.getpid(), owner=current_thread(), clock=object(),
                                           snapshot=self.snapshot)
        self.association.manager_rpc = self.os.manager_rpc = SimpleNamespace(
            record_spend=self.record_spend, confirm_action=self.unexpected)
        self.supervisor = SimpleNamespace(create_held=self.create, release_exec=self.release, retire=self.retire)
        self.ingress = SimpleNamespace(candidate=None, take_registered=self.stop_before_issuer, read_once=self.unexpected,
                                       reconcile=self.reconcile)
        self.slot = manager_status._IssuerSlot(self.snapshot)
        self.ledger = manager_status._RegistrationLedger(self.g, self.slot, self.association,
                                                 self.supervisor, self.ingress, self.os)
        self.controller = self.ledger.controller()
        self.during_release = self.round_trip

    def unexpected(self, *args):
        self.events.append("unexpected")
        raise AssertionError()

    def record_spend(self, wire, limit):
        """The manager's staging, ACK and publication, without the desktop supervisor."""
        self.events.append("consumed")
        self.assertFalse(self.ledger._fence.locked())
        staged = self.server.stage_spend(wire, self.os.now())
        ack = staged.received, staged.digest
        self.server.publish_spend(staged)
        return ack

    def display(self, snapshot, intent, cutoff):
        self.events.append("display")
        self.association.display = acquisition._InvocationDisplay(snapshot, intent, "11" * 32, "22" * 32)
        return self.association.display

    def create(self, cell, seal, argv, cutoff):
        self.events.append("held")
        self.supervisor.child = acquisition._HeldChild(seal, acquisition._CreationHandle())
        self.supervisor.registration = self.arm
        self.supervisor.creation_pidfs = self.os.child.pidfs
        return self.supervisor.child

    def release(self, child, ack, cutoff):
        self.events.append("armed")
        try:
            self.assertFalse(self.ledger._fence.locked())
            self.assertIs(ack, self.ledger._ack)
            ack.verify(child)
            self.server = manager_status._ManagerStatus(self.g, self.os.child, self.arm, self.os, self.snapshot)
            self.server.accept(self.os.connection)
            self.client = manager_status._StatusClient(self.g, self.os, self.transport)
            self.during_release()
        except Exception as error:
            self.errors.append(error)
            raise
        return True

    def transport(self, raw, cutoff):
        self.assertFalse(self.ledger._fence.locked())
        reply = self.server.exchange(self.os.connection, raw)
        self.assertFalse(self.ledger._fence.locked())
        self.replies.append((raw, reply))
        return reply

    def round_trip(self):
        self.assertEqual(self.client.check_generation(500), self.arm)
        self.assertEqual(self.client.query("pre_connect", 500), self.arm)
        self.events.append("observed")

    def stop_before_issuer(self, *args):
        self.events.append("no-issuer-connection")
        raise _StatusRefused()

    def reconcile(self, cell):
        self.events.append("reconcile")
        return True

    def retire(self, cell, child, floor, cutoff):
        self.events.append("retire")
        return True

    def drive(self):
        with patch.object(acquisition, "_boottime", self.os.now):
            with self.assertRaises(_StatusRefused):
                self.controller.run(())
        if self.errors:
            raise self.errors[0]
        if self.slot.winner is self.ledger:
            self.assertEqual(self.events[-2:], ["reconcile", "retire"])
        self.assertFalse(self.ledger.cell_current(self.snapshot.cell))

    def test_original_issuer_registration_to_client(self):
        self.drive()
        self.assertEqual(self.events, ["display", "held", "armed", "observed", "no-issuer-connection",
                                       "reconcile", "retire"])
        self.assertEqual([json.loads(q)["stage"] for q, _ in self.replies],
                         ["pre_g3", "post_g3", "pre_connect"])
        self.assertEqual(len({json.loads(q)["query_nonce"] for q, _ in self.replies}), 3)
        for q, r in self.replies:
            self.assertLessEqual(len(q), 256)
            self.assertLessEqual(len(r), 4096)
            result = json.loads(r)
            self.assertEqual(result["query_nonce"], json.loads(q)["query_nonce"])
            self.assertEqual(result["validity"]["arm_state"], "ARMED")
            self.assertEqual(result["validity"]["valid_until_boottime_ns"], 1000)
            self.assertEqual(result["invocation"]["child_pidfs"], [3, 2])
        with self.assertRaises(_StatusRefused):
            self.ledger.controller()
        # No issuer callback exists for the manager to call.
        self.assertFalse(hasattr(self.ledger, "observe"))

    def test_bad_static_input_or_projection(self):
        for key in self.files:
            for bad in (b"", b"x" * 8193, self.files[key] + b"\n", self.files[key][1:]):
                with self.subTest(key=key, length=len(bad)), self.assertRaises(_StatusRefused):
                    manager_status._Installation.read(self.g.installation.policy, self.image,
                                              lambda path, cap: bad if key == path else self.files[path])
        changed = replace(self.g.installation.policy, issuer_uid=55)
        with self.assertRaises(_StatusRefused):
            manager_status._Installation.read(changed, self.image, lambda p, n: self.files[p])

    def test_distinct_socket_and_filesystem_roles(self):
        policy = self.g.installation.policy
        for field, label in (("manager_peer_security", policy.manager_status_endpoint_security),
                             ("issuer_peer_security", policy.issuer_endpoint_security),
                             ("issuer_endpoint_security", policy.issuer_peer_security)):
            with self.assertRaises(_StatusRefused):
                replace(policy, **{field: label}).render()
        for suffix in (b"\0\0", b"\0x", b"\xff", b"a" * 256):
            with self.assertRaises(_StatusRefused):
                replace(self.os.manager, label=self.os.manager.label[:-1] + suffix).manager(policy)
        replace(self.os.manager, label=self.os.manager.label[:-1]).manager(policy)
        node = self.g.issuer
        for other in (replace(node, acl_absent=False), replace(node, default_acl_absent=False),
                      replace(node, links=2), replace(node, label=node.label + b"\0"),
                      replace(node, label=node.label[:-1]),
                      replace(node, pin=replace(node.pin, gid=0)),
                      replace(node, pin=replace(node.pin, mode=stat.S_IFSOCK | 0o600))):
            with self.assertRaises(_StatusRefused):
                replace(self.g, issuer=other).records()

    def test_wrong_child_or_extra_connection_leaves_original_usable(self):
        def check():
            with self.assertRaises(_StatusRefused):
                self.server.accept(object())
            with self.assertRaises(_StatusRefused):
                self.server.exchange(object(), manager_status._query("45" * 32, "pre_g3"))
            self.assertEqual(self.replies, [])
            self.round_trip()
        self.during_release = check
        self.drive()
        self.assertEqual(len(self.replies), 3)

    def test_child_swapped_before_reply(self):
        def check():
            original = self.os.live

            def swap(generation, snapshot):
                result = original(generation, snapshot)
                self.os.child = replace(self.os.child, pidfs=(3, 88))
                return result

            self.os.live = swap
            self.client.check_generation(500)
        self.during_release = check
        with self.assertRaises(_StatusRefused):
            self.drive()
        self.assertEqual(self.replies, [])
        self.assertIn("retire", self.events)

    def test_nonrenewing_client_pins(self):
        def check():
            self.client.query("pre_g3", 500)
            self.os.version += 1
            self.client.query("post_g3", 500)
        self.during_release = check
        with self.assertRaises(_StatusRefused):
            self.drive()
        self.assertEqual(len(self.replies), 1)

    def test_generation_and_projection_must_match(self):
        self.os.record += b"\n"
        with self.assertRaises(_StatusRefused):
            self.drive()
        self.assertEqual(len(self.replies), 1)
        self.assertNotIn("observed", self.events)

    def test_lost_reply_cannot_retry(self):
        def check():
            def lost(raw, cutoff):
                self.transport(raw, cutoff)
                raise InterruptedError()
            self.client._transport = lost
            with self.assertRaises(InterruptedError):
                self.client.check_generation(500)
            with self.assertRaises(_StatusRefused):
                self.client.check_generation(500)
        self.during_release = check
        self.drive()
        self.assertEqual(len(self.replies), 1)

    def test_wrong_manager_does_not_reach_query(self):
        self.os.manager = replace(self.os.manager, label=self.g.manager.label)
        with self.assertRaises(_StatusRefused):
            self.drive()
        self.assertFalse(self.replies)

    def test_deadline_rechecked_after_receive(self):
        def check():
            def late(raw, cutoff):
                result = self.transport(raw, cutoff)
                self.os.clock = cutoff
                return result
            self.client._transport = late
            self.client.check_generation(500)
        self.during_release = check
        with self.assertRaises(_StatusRefused):
            self.drive()
        self.assertEqual(len(self.replies), 1)
        self.assertIsNone(self.client._original)

    def test_registration_is_checked_independently(self):
        def check():
            def edited(raw, cutoff):
                reply = json.loads(self.transport(raw, cutoff))
                reply["registration"]["issuer_pidfs"][1] += 1
                return manager_status._json(reply)
            self.client._transport = edited
            self.client.check_generation(500)
        self.during_release = check
        with self.assertRaises(_StatusRefused):
            self.drive()
        self.assertIsNone(self.client._original)

    def test_manager_rejects_repeated_query(self):
        def check():
            q = manager_status._query("45" * 32, "pre_g3")
            self.transport(q, 500)
            with self.assertRaises(_StatusRefused):
                self.transport(q, 500)
            with self.assertRaises(_StatusRefused):
                self.transport(manager_status._query("56" * 32, "post_g3"), 500)
        self.during_release = check
        self.drive()
        self.assertEqual(len(self.replies), 1)

    def test_noncanonical_wire(self):
        for raw in (b"{}\n", b'{"a":1,"a":2}', b'{"a":1.0}', b'{"a":NaN}', b'[]',
                    b'{"x":"\\u0061"}', b'{"x":001}', b"x" * 257, b"", b"\xff"):
            with self.subTest(raw=raw), self.assertRaises(_StatusRefused):
                manager_status._decode(raw, 256)
        for nonce in (None, True, "12", "AA" * 32, "00" * 32):
            with self.assertRaises(_StatusRefused):
                manager_status._query(nonce, "monitor")
        for value in (True, -1, 0, 1 << 64):
            with self.assertRaises(_StatusRefused):
                replace(self.arm, ordinal=value).fields()
        with self.assertRaises(_StatusRefused):
            manager_status._status_reply("44" * 32, {}, self.arm, 1, manager_status._MAX - manager_status._FRESH + 1,
                                 manager_status._MAX, manager_status._ARMED)

    def test_early_loss_never_releases(self):
        self.os.revoked = True
        self.drive()
        self.assertEqual(self.events, ["reconcile"])

    def test_denial_after_provisional_arm_does_not_release(self):
        def live(generation, snapshot):
            if self.ledger._phase == "ARMED":
                self.ledger.deny(snapshot.cell)
            return True
        self.os.live = live
        self.drive()
        self.assertEqual(self.events, ["display", "held", "reconcile", "retire"])
        self.assertIs(self.ledger._child, self.supervisor.child)

    def test_rejected_begin_never_retires_incumbent(self):
        incumbent = object()
        self.slot.winner = incumbent
        self.drive()
        self.assertIs(self.slot.winner, incumbent)
        self.assertEqual(self.events, ["reconcile"])

    def test_effective_scope_change_before_arm(self):
        def changed(cell, seal, argv, cutoff):
            self.os.effective_policy_sha256 = "88" * 32
            return self.create(cell, seal, argv, cutoff)
        self.supervisor.create_held = changed
        self.drive()
        self.assertEqual(self.events, ["display", "held", "reconcile", "retire"])

    def _consume_once(self, *, before=None, matched=None, confirmed=None, spent=None, revoked=False, guarded=None):
        class Endpoint:
            pass

        endpoint = Endpoint()
        pin = acquisition._DescriptorPin(8, 101, 202, stat.S_IFSOCK)
        raw = acquisition._encode_wire(acquisition._BOOTSTRAP_REQUEST, {
            "version": 1, "request_nonce": "77" * 32,
            "intent_record": acquisition.encode_ordinary_launch_intent(acquisition.parse_ordinary_launch_args(())).decode("ascii"),
        })
        request = acquisition._decode_wire(acquisition._BOOTSTRAP_REQUEST, raw)

        def take(cell, child, cutoff):
            self.events.append("take")
            self.ledger.consume_registration(child, self.ledger._ack)
            if before:
                before(raw)
            self.ingress.candidate = acquisition._RegisteredMatch(
                cell, child, endpoint, pin, "99" * 32, "aa" * 32, self.os.now(),
            )
            return self.ingress.candidate

        def confirm(seal, child, match, record, action, cutoff):
            self.events.append("confirm")
            self.assertFalse(self.ledger._fence.locked())
            self.assertIs(record, raw)
            self.assertEqual(self.ledger._phase, "MATCHING")
            self.os.confirmation = request["request_sha256"], request["request_nonce"]
            proof = acquisition._ActionConfirmation(
                seal, child, match, raw, request["request_sha256"], request["request_nonce"], action,
            )
            self.server.retain_confirmation(self.arm, match.connection_sha256, *self.os.confirmation, cutoff)
            if confirmed:
                # The manager publishes MATCHING only at its own CONFIRM.
                confirmed(raw)
            return proof
        self.association.confirm = confirm
        self.ingress.take_registered = take

        def read_once(match, deadline):
            if matched:
                matched(raw)
            return raw

        allocate = self.ledger.allocate

        def before_allocation(command, cutoff):
            if guarded:
                guarded(raw)
            if spent:
                # Status protocol simulation only. The injected role source
                # cannot deliver a real grant or enable the refusing allocator.
                self.assertEqual(self.client.query("guarded", 500), self.arm)
                self.assertEqual(self.client.query("guarded", 500), self.arm)
                self.assertNotIn("DATA", self.os.roles)
                spent(raw)
            return allocate(command, cutoff)

        self.ledger.allocate = before_allocation
        self.ingress.read_once = read_once
        socket_api = SimpleNamespace(socket=Endpoint, socketpair=self.unexpected)
        with (patch.object(acquisition, "socket", socket_api),
              patch.object(acquisition, "_pinned_socket", side_effect=lambda e, p: e is endpoint and p is pin),
              patch.object(acquisition.select, "poll") as poll):
            poll.return_value.poll.return_value = []
            self.drive()
        self.assertIs(self.slot.winner, self.ledger)
        if revoked:
            return
        self.assertEqual(self.ledger._phase, "CONSUMED")
        self.assertTrue(self.ledger._denied)
        self.assertTrue(self.ledger._cursor._consumed)
        self.assertEqual(self.events, ["display", "held", "armed", "observed", "take", "confirm", "consumed",
                                       "reconcile", "retire"])
        self.assertFalse(self.ledger.adopt(None))
        self.assertFalse(self.ledger.authorize(None, None))
        self.assertFalse(self.ledger.publish(None, None))

    def test_lost_reservation_return_retains_winner_for_cleanup(self):
        original = self.slot.reserve

        def lose(ledger):
            original(ledger)
            raise InterruptedError()
        self.slot.reserve = lose
        self.drive()
        self.assertIs(self.slot.winner, self.ledger)
        self.assertEqual(self.events, ["reconcile", "retire"])

    def test_short_local_window_is_not_sent_to_manager(self):
        def check():
            self.assertEqual(self.client.check_generation(111), self.arm)
            self.assertEqual(self.client.query("pre_connect", 111), self.arm)
        self.during_release = check
        self.drive()
        self.assertEqual(len(self.replies), 3)
        for query, reply in self.replies:
            self.assertEqual(tuple(json.loads(query)), ("version", "query_nonce", "stage"))
            self.assertEqual(json.loads(reply)["validity"]["valid_until_boottime_ns"], 1000)

    def test_query_reentrancy_latches_even_when_error_is_swallowed(self):
        def check():
            def reenter(raw, deadline):
                with self.assertRaises(_StatusRefused):
                    self.client.query("pre_g3", deadline)
                return self.transport(raw, deadline)
            self.client._transport = reenter
            self.client.check_generation(500)
        self.during_release = check
        with self.assertRaises(_StatusRefused):
            self.drive()
        self.assertFalse(self.client._active)
        self.assertIsNone(self.client._original)

    def test_swapped_child_and_nonnumeric_ids(self):
        for pidfs in ((False, 2), (3, True), (3, 0), (3, 1 << 64)):
            with self.assertRaises(_StatusRefused):
                replace(self.arm, child_pidfs=pidfs).fields()
        for gid in (0, 20, (1 << 32) - 1, True):
            with self.assertRaises(_StatusRefused):
                replace(self.os.child, gid=gid).child(self.g.installation.policy)
        with self.assertRaises(_StatusRefused):
            manager_status._ManagerStatus(self.g, self.os.child, replace(self.arm, child_pidfs=(3, 88)),
                                  self.os, self.snapshot)

    def test_later_pre_connect_cannot_renew_acquisition(self):
        def check():
            self.assertEqual(self.client.check_generation(111), self.arm)
            self.os.clock = 112
            self.client.query("pre_connect", 500)
        self.during_release = check
        with self.assertRaises(_StatusRefused):
            self.drive()
        self.assertEqual(len(self.replies), 2)
        self.assertFalse(self.client._active)

    def test_exact_confirmation_reaches_same_cell_but_cannot_allocate(self):
        self._consume_once()

    def _pre_send(self, raw):
        self.assertEqual(self.client.query("post_control_auth", 500), self.arm)
        self.assertEqual(self.client.query("pre_send", 500, request=raw), self.arm)

    def _post_grant_observations(self, raw):
        self.assertTrue(self.ledger._cursor._consumed)
        self.assertEqual(self.client.query("post_grant", 500), self.arm)
        self.assertEqual(self.client.query("monitor", 500), self.arm)
        self.assertEqual(self.client.query("monitor", 500), self.arm)

    def _assert_history(self, initial):
        rows = [json.loads(r)["validity"] for _, r in self.replies]
        self.assertEqual([r["arm_state"] for r in rows],
                         ["ARMED"] * 3 + [initial] * 2 + ["SPENT_LINEAGE"] * 5)
        for req, _ in self.replies:
            self.assertEqual(tuple(json.loads(req)), ("version", "query_nonce", "stage"))
        for row in rows[:-5]:
            self.assertEqual((row["spent_request_sha256"], row["spent_request_nonce"]), ("", ""))
        for row in rows[-5:]:
            self.assertEqual(row["match_connection_sha256"], "aa" * 32)
            self.assertEqual((row["spent_request_sha256"], row["spent_request_nonce"]), self.os.confirmation)
        self.assertEqual(self.os.roles, ["CONTROL"] * 8 + ["CONTROL", "DATA"] * 6)

    def test_match_first_then_spent(self):
        self._consume_once(confirmed=self._pre_send, spent=self._post_grant_observations)
        self._assert_history("MATCHING")

    def test_issuer_match_alone_never_publishes_matching(self):
        self._consume_once(matched=self._pre_send, spent=self._post_grant_observations)
        self._assert_history("ARMED")

    def test_first_connection_commitment_after_consume(self):
        self._consume_once(before=self._pre_send, spent=self._post_grant_observations)
        self._assert_history("ARMED")

    def test_refuse_crossed_spend(self):
        for field in ("match_connection_sha256", "spent_request_sha256", "spent_request_nonce"):
            with self.subTest(field=field):
                self.setUp()

                def crossed(raw):
                    def edit(wire, deadline):
                        reply = json.loads(self.transport(wire, deadline))
                        reply["validity"][field] = "cd" * 32
                        return manager_status._json(reply)
                    self.client._transport = edit
                    with self.assertRaises(_StatusRefused):
                        self.client.query("post_grant", 500)
                    self.assertFalse(self.client._active)
                self._consume_once(matched=self._pre_send, spent=crossed)
                self.assertEqual(len(self.replies), 8)

    def test_refuse_status_regression(self):
        def reverse(raw):
            self.client.query("post_grant", 500)
            spent = self.server._lineage
            # The manager's own lineage cannot be republished or regressed.
            with self.assertRaises(_StatusRefused):
                self.server.retain_confirmation(self.arm, "aa" * 32, *self.os.confirmation, 500)
            with self.assertRaises(_StatusRefused):
                self.server.publish_spend(self.server._spend)
            self.assertIs(self.server._lineage, spent)

            def edit(wire, deadline):
                reply = json.loads(self.transport(wire, deadline))
                reply["validity"].update(arm_state="MATCHING", spent_request_sha256="", spent_request_nonce="")
                return manager_status._json(reply)
            self.client._transport = edit
            with self.assertRaises(_StatusRefused):
                self.client.query("monitor", 500)
        self._consume_once(confirmed=self._pre_send, spent=reverse)
        self.assertEqual(len(self.replies), 9)
        self.assertFalse(self.client._active)

    def test_refuse_no_independent_receipt(self):
        def missing(raw):
            self.server._confirmation = None
            with self.assertRaises(_StatusRefused):
                self.client.query("post_grant", 500)
            self.assertTrue(self.server._closed)
        self._consume_once(matched=self._pre_send, spent=missing)
        self.assertEqual(len(self.replies), 7)
        self.assertFalse(self.client._active)

    def test_refuse_swapped_data_peer(self):
        def swap(raw):
            self.os.data = replace(self.os.control, pidfs=(3, 4))
            with self.assertRaises(_StatusRefused):
                self.client.query("post_grant", 500)
        self._consume_once(before=self._pre_send, spent=swap)
        self.assertEqual(len(self.replies), 7)
        self.assertFalse(self.client._active)

    def test_refuse_changed_label_bytes_on_same_process(self):
        def swap(raw):
            self.os.data = replace(self.os.control, label=self.os.control.label + bytes(1))
            with self.assertRaises(_StatusRefused):
                self.client.query("post_grant", 500)
        self._consume_once(before=self._pre_send, spent=swap)
        self.assertEqual(len(self.replies), 7)
        self.assertFalse(self.client._active)

    def test_claimed_spend_cannot_precede_send(self):
        def premature(raw):
            self.client.query("post_control_auth", 500)

            def edit(wire, deadline):
                reply = json.loads(self.transport(wire, deadline))
                reply["validity"].update(arm_state="SPENT_LINEAGE", spent_request_sha256="12" * 32,
                                         spent_request_nonce="77" * 32)
                return manager_status._json(reply)
            self.client._transport = edit
            with self.assertRaises(_StatusRefused):
                self.client.query("pre_send", 500, request=raw)
        self._consume_once(matched=premature)
        self.assertEqual(len(self.replies), 5)
        self.assertFalse(self.client._active)

    def test_revoke_after_match_before_observation(self):
        def revoke(raw):
            self.os.revoked = True
            with self.assertRaises(_StatusRefused):
                self.client.query("post_control_auth", 500)
        self._consume_once(matched=revoke, revoked=True)
        self.assertEqual(self.ledger._phase, "MATCHING")
        self.assertTrue(self.ledger._denied)
        self.assertNotIn("confirm", self.events)
        self.assertFalse(self.client._active)

    def test_shorter_single_step_preserves_original_ceiling(self):
        def check():
            self.client.check_generation(500)
            self.client.query("pre_connect", 111)
            self.os.clock = 112
            self.assertEqual(self.client.query("post_control_auth", 900), self.arm)
            self.assertEqual(self.client._until, 500)
        self.during_release = check
        self.drive()
        self.assertEqual(len(self.replies), 4)

    def _retire_role(self, role):
        self.os.retired[role] = manager_status._Retirement(self.arm, role, self.os.control, self.client._lineage)

    def test_retired_handles_are_never_sampled_again(self):
        def settle(raw):
            self.client.query("post_grant", 500)
            self.os.roles.clear()
            self._retire_role("DATA")
            self.client.query("monitor", 500)
            self.assertEqual(self.os.roles, ["CONTROL", "CONTROL"])
            self.os.roles.clear()
            self._retire_role("CONTROL")
            self.os.exclusive = False
            self.client.query("monitor", 500)
            self.assertEqual(self.os.roles, [])
            self.os.revoked = True
            with self.assertRaises(_StatusRefused):
                self.client.query("monitor", 500)
        self._consume_once(matched=self._pre_send, spent=settle)
        self.assertEqual(len(self.replies), 10)
        self.assertFalse(self.client._active)

    def test_retirement_is_positive_immutable_and_bound(self):
        for failure in ("lost", "new", "wrong-arm", "wrong-order"):
            with self.subTest(failure=failure):
                self.setUp()

                def settle(raw):
                    self.client.query("post_grant", 500)
                    if failure == "wrong-order":
                        self._retire_role("CONTROL")
                    else:
                        self._retire_role("DATA")
                        self.client.query("monitor", 500)
                        if failure == "lost":
                            self.os.retired.clear()
                        elif failure == "new":
                            self._retire_role("DATA")
                        else:
                            self._retire_role("CONTROL")
                            proof = self.os.retired["CONTROL"]
                            self.os.retired["CONTROL"] = replace(proof, arm=replace(self.arm, ordinal=8))
                    with self.assertRaises(_StatusRefused):
                        self.client.query("monitor", 500)
                self._consume_once(matched=self._pre_send, spent=settle)
                self.assertFalse(self.client._active)

    def test_lost_consumption_observation_never_retries(self):
        def lose(raw):
            def dropped(query, deadline):
                self.transport(query, deadline)
                raise InterruptedError()
            self.client._transport = dropped
            with self.assertRaises(InterruptedError):
                self.client.query("guarded", 500)
            with self.assertRaises(_StatusRefused):
                self.client.query("guarded", 500)
        self._consume_once(confirmed=self._pre_send, guarded=lose)
        self.assertEqual(len(self.replies), 6)
        self.assertEqual(self.ledger._lineage.state, "SPENT_LINEAGE")
        self.assertEqual(self.client._lineage.state, "MATCHING")

    def test_missing_exclusive_manager_witness(self):
        def check(raw):
            self.os.exclusive_control = lambda *args: False
            with self.assertRaises(_StatusRefused):
                self.client.query("post_control_auth", 500)
            self.assertTrue(self.server._closed)
            raise _StatusRefused()
        self._consume_once(confirmed=check, revoked=True)
        self.assertFalse(self.client._active)
        self.assertTrue(self.ledger._denied)
        self.assertEqual(self.ledger._phase, "MATCHING")
        self.assertNotIn("consumed", self.events)
        self.assertEqual(len(self.replies), 3)

    def test_manager_record_does_not_authorize_early_use(self):
        def wait(raw):
            self._pre_send(raw)
            with self.assertRaises(_StatusRefused):
                self.client.query("guarded", 500)
            self.assertEqual(self.client._lineage.state, "MATCHING")
            raise _StatusRefused()
        self._consume_once(matched=wait, revoked=True)
        self.assertFalse(self.client._active)
        self.assertNotIn("confirm", self.events)
        self.assertNotIn("DATA", self.os.roles)
        self.assertEqual(len(self.replies), 6)

    def test_query_limit_refuses_before_another_exchange(self):
        def check():
            with patch.object(manager_status, "_MAX_QUERIES", 2):
                self.client.check_generation(500)
                with self.assertRaises(_StatusRefused):
                    self.client.query("pre_connect", 500)
        self.during_release = check
        self.drive()
        self.assertEqual(len(self.replies), 2)
        self.assertFalse(self.client._active)


class _LocalManagerChannel:
    """Test-only in-memory stand-in for the unimplemented B2 codec. Plain values both ways."""

    def __init__(self, link, lookup=None):
        self.link = link
        self.lookup = lookup
        self.calls = []
        self.cutoffs = []
        self.after_send = []

    def confirm_action(self, raw, connection, peer, matched, action, cutoff):
        self.calls.append("CONFIRM")
        self.cutoffs.append(cutoff)
        return self.link.answer_confirm(bytes(raw), connection, peer, matched, action)

    def record_spend(self, wire, limit):
        self.calls.append("CONSUMED")
        sent = []

        def send(ack):
            sent.append(ack)
            return True

        try:
            self.link.supervisor.serve_spend(tuple(wire), send)
        except BaseException as error:
            if not sent:
                raise
            # Row 8a-2: the full ACK already left the manager before its after-send check.
            self.after_send.append(error)
        return sent[0]

    def retirement_record(self, cutoff):
        if self.lookup is not None:
            return self.lookup(cutoff)
        return self.link.supervisor.retirement_record(cutoff)


class _DesktopHarness:
    """In-memory protected enrollment and a single complete-record peer."""

    mode = "full"
    provider_filter = None
    challenge = bytes(range(32))
    epoch = "12" * 32
    reserved = None
    live = True
    start = b"\x01\x01\x00"

    def __init__(self):
        self.u2 = ManagerStatusTests()
        self.u2.setUp()
        self.snapshot = self.u2.snapshot
        self.effective_policy_sha256 = self.snapshot.effective_policy_sha256
        self.labels = {"workspace": "A B%|"}
        self.u2.os.clock = self.snapshot.submitted_ns
        self.outbound = []
        self.received = []
        self.frames = [self.start]

    def reserve(self, association):
        if self.reserved is not None:
            raise _StatusRefused()
        self.reserved = association
        return self

    def resolve(self, peer, submitted, cutoff):
        self.u2.assertIs(peer, self)
        self.u2.assertEqual(submitted, 100)
        self.u2.assertEqual(cutoff, 5_000_000_100)
        return self.snapshot

    def current(self, peer, snapshot):
        self.u2.assertFalse(self.u2.slot.fence.locked())
        return self.live and peer is self and snapshot is self.snapshot

    def empty(self):
        return not self.frames

    def receive(self, size, cutoff):
        self.received.append((size, cutoff))
        return self.frames.pop(0)

    def fresh_challenge(self, peer):
        return self.challenge

    def send(self, raw, cutoff):
        self.u2.assertFalse(self.u2.slot.fence.locked())
        self.outbound.append(raw)
        self.frames.append(b"\x01\x03" + self.challenge + sha256(raw).digest())
        return len(raw)

    def take_input_epoch(self, peer, snapshot, digest):
        self.u2.assertIs(peer, self)
        self.u2.assertIs(snapshot, self.snapshot)
        self.u2.assertEqual(digest, sha256(self.outbound[0]).digest())
        return self.epoch

    def accept(self, budget=None):
        h = self.u2
        with patch.object(acquisition, "_boottime", h.os.now):
            self.link = desktop_manager._accept_desktop(self, self)
        self.channel = self.link.manager_rpc = h.os.manager_rpc = _LocalManagerChannel(self.link)
        h.os.clock = 110
        h.slot = manager_status._IssuerSlot(self.snapshot, budget=budget)
        h.ledger = manager_status._RegistrationLedger(
            h.g, h.slot, self.link, h.supervisor, h.ingress, h.os)
        self.session = desktop_manager._RetainedForeground(self.link, h.ledger)

    def drive(self, error=_StatusRefused):
        h = self.u2
        with patch.object(acquisition, "_boottime", h.os.now), h.assertRaises(error):
            self.session._run_enrolled_invocation()
        if h.errors:
            raise h.errors[0]
        h.assertIs(self.reserved, self.link)
        h.assertEqual(self.link.phase, "reconciling")
        h.assertIsNone(self.session.final_disposition)
        h.assertIs(self.session.cell, self.snapshot.cell)
        h.assertIs(self.session.fence, h.slot.fence)
        h.assertFalse(h.slot.fence.locked())
        h.assertTrue(all(frame.startswith(b"\x01\x02") for frame in self.outbound))


class _DesktopKernel:
    """Synthetic process observations. No system wait, process or FD operations."""

    def __init__(self, h):
        self.h = h
        self.calls = []
        self.creation = None
        self.wait_result = os.waitid_result((42, h.os.child.uid, int(signal.SIGCHLD), 0, os.CLD_EXITED))

    def event(self, name):
        self.h.assertFalse(self.h.slot.fence.locked())
        self.calls.append(name)

    def create(self, cell, handle, cutoff):
        self.event("create")
        self.h.assertIs(cell, self.h.snapshot.cell)
        self.h.assertIsNone(self.creation)
        self.creation = desktop_manager._Creation(handle, self.h.os.child, 42, 17, self.h.arm)
        return self.creation

    def pinned_creation(self, pidfd):
        self.event("pin")
        self.h.assertEqual(pidfd, self.creation.pidfd)
        return self.creation

    def consume_registration(self, creation, child, ack, cutoff):
        self.event("consume")
        self.h.assertIs(creation, self.creation)
        return self.h.ledger.consume_registration(child, ack)

    def release(self, creation, child, ack, cutoff):
        self.event("release")
        self.h.assertIs(creation, self.creation)
        self.h.assertIs(ack, self.h.slot.released)
        return self.h.release(child, ack, cutoff)

    def stop(self, cell, handle):
        self.event("stop")
        self.h.assertIs(cell, self.h.snapshot.cell)
        self.h.assertIs(handle, self.creation.handle)
        return True

    def waitid(self, kind, pidfd, flags):
        self.event("wait")
        self.h.assertEqual((kind, pidfd, flags), (os.P_PIDFD, 17, os.WEXITED | os.WNOHANG))
        self.h.os.clock = 118
        return self.wait_result


def _supervised_desktop(budget=None):
    trial = _DesktopHarness()
    h = trial.u2
    trial.kernel = _DesktopKernel(h)
    h.supervisor = desktop_manager._ChildSupervisor(h.g, h.snapshot, trial.kernel)
    trial.accept(budget)
    return trial



class ForegroundPolicyTests(unittest.TestCase):
    @staticmethod
    def desktop():
        d = _DesktopHarness()
        h = d.u2
        d.kernel = k = _DesktopKernel(h)
        profile = manager_status._LaunchPolicy(
            1, "ab" * 32, "cd" * 32, manager_status._Limits(980, 700, 50, 90, 990, 999))
        k.version = h.os.version
        k.foreground_policy = copy(profile)
        h.os.foreground_policy = profile
        d.effective_policy_sha256 = h.os.effective_policy_sha256 = k.effective_policy_sha256 = sha256(
            profile.preimage(h.g, h.snapshot)).hexdigest()
        d.snapshot = h.snapshot = replace(h.snapshot, effective_policy_sha256=d.effective_policy_sha256)
        h.supervisor = desktop_manager._ChildSupervisor(h.g, d.snapshot, k)

        def consume(creation, child, ack, cutoff, *, enrollment):
            k.event("consume")
            return h.ledger.consume_registration(child, ack, enrollment=enrollment)
        k.consume_registration = consume
        check = h.during_release

        def attach():
            h.supervisor.retain_status(h.server)
            check()

        h.during_release = attach
        d.accept()
        return d

    def test_original_registration_compares_independent_protected_terms_before_release(self):
        d = self.desktop()
        d.drive()
        h = d.u2
        self.assertIn("release", d.kernel.calls)
        self.assertIs(h.slot.released, h.ledger._ack)
        left, right = h.ledger._enrollment, h.supervisor._enrollment
        self.assertIsNot(left, right)
        self.assertIsNot(left.limits, right.limits)
        self.assertEqual(left.commitment(), right.commitment())
        self.assertEqual(left.limits.values(), (980, 700, 50, 90, 990, 999))
        self.assertIsNone(d.session.final_disposition)
        self.assertFalse(h.ledger.publish(None, None))

    def test_policy_bounds_and_every_earlier_expiry(self):
        cap = 1_800_000_000_000
        maximum = 2**64 - 1
        original = manager_status._Limits(maximum, cap, 125_000_000, 500_000_000, maximum, maximum)
        self.assertEqual(original.resolve(100, maximum, maximum).values(), (
            cap + 100, cap, 125_000_000, 500_000_000, cap + 500_000_100, cap + 500_000_100))
        for arm, expiry in ((999, 700), (700, 999)):
            result = original.resolve(100, expiry, arm)
            self.assertEqual((result.active_end_ns, result.custody_end_ns, result.shutdown_ns), (700,) * 3)
        for name in ("active_end_ns", "custody_end_ns", "shutdown_ns"):
            short = replace(original, **{name: 800})
            self.assertEqual(short.resolve(100, 1000, 999).active_end_ns, 800)
        for field in fields(original):
            for bad in (False, True, 0, -1, getattr(original, field.name) + 1, 1.0, None):
                with self.subTest(field=field.name, bad=bad), self.assertRaises(_StatusRefused):
                    replace(original, **{field.name: bad}).resolve(100, maximum, maximum)
        with self.assertRaises(_StatusRefused):
            original.resolve(maximum - cap, maximum, maximum)
        with self.assertRaises(_StatusRefused):
            original.resolve(100, maximum, 100)

    def test_registration_lost_or_crossed_manager_confirmation_cannot_retry(self):
        for fault in ("omitted", "corrupt", "crossed", "revoked", "lost", "duplicate"):
            d = self.desktop()
            h, k = d.u2, d.kernel
            original = k.consume_registration

            def consume(*args, enrollment):
                self.assertIs(type(enrollment), bytes)
                if fault == "omitted":
                    return original(*args, enrollment=None)
                if fault == "corrupt":
                    return original(*args, enrollment=enrollment + b" ")
                if fault == "crossed":
                    h.os.foreground_policy = copy(h.os.foreground_policy)
                result = original(*args, enrollment=enrollment)
                if fault == "revoked":
                    k.version += 1
                if fault == "lost":
                    raise InterruptedError()
                if fault == "duplicate":
                    return original(*args, enrollment=enrollment)
                return result

            k.consume_registration = consume
            d.drive()
            self.assertNotIn("release", k.calls)
            self.assertTrue(h.ledger._release_attempted)
            with self.assertRaises(_StatusRefused):
                h.ledger.consume_registration(h.supervisor.child, h.ledger._ack,
                                              enrollment=h.ledger._enrollment.commitment())

    def test_preimage_rejects_crossed_owner_snapshot_generation_and_arm(self):
        h = self.desktop().u2
        owner, snapshot, generation, arm = h.os, h.snapshot, h.g, h.arm
        profile = owner.foreground_policy
        for field in fields(profile.limits):
            bad = replace(profile.limits, **{field.name: getattr(profile.limits, field.name) - 1})
            owner.foreground_policy = replace(profile, limits=bad)
            with self.assertRaises(_StatusRefused):
                manager_status._Enrollment.resolve(owner, generation, snapshot, arm)
        for other in (None, replace(profile, version=True), replace(profile, clock_sha256="ac" * 32),
                      replace(profile, recipient_sha256="00" * 32), replace(profile, limits=None)):
            owner.foreground_policy = other
            with self.assertRaises(_StatusRefused):
                manager_status._Enrollment.resolve(owner, generation, snapshot, arm)
        owner.foreground_policy = profile
        for changes in (dict(boot_id="x"), dict(issuer_identity_sha256="98" * 32), dict(event_ordinal=8),
                        dict(operator_id="unknown"), dict(authority_expiry_ns=900), dict(submitted_ns=90)):
            with self.assertRaises(_StatusRefused):
                manager_status._Enrollment.resolve(owner, generation, replace(snapshot, **changes), arm)
        for changes in (dict(epoch="aa" * 32), dict(ordinal=True), dict(expires=100)):
            with self.assertRaises(_StatusRefused):
                manager_status._Enrollment.resolve(owner, generation, snapshot, replace(arm, **changes))



class StartupGenerationTests(unittest.TestCase):
    """Disabled B1 startup: two separate custody records, one adoption, nothing published."""

    def setUp(self):
        self.g = _status_generation()[0]
        self.custody = _StartupCustody(self.g)
        self.now = 1_000
        self.step = 1
        for module, name in ((desktop_manager, "_MANAGER_STARTUP"), (manager_status, "_ISSUER_STARTUP")):
            patcher = patch.object(module, name, None)
            patcher.start()
            self.addCleanup(patcher.stop)
        patcher = patch.object(acquisition, "_boottime", self.boottime)
        patcher.start()
        self.addCleanup(patcher.stop)

    def boottime(self):
        self.now += self.step
        return self.now

    def start(self, cutoff=60_000):
        return desktop_manager._start_manager_generation(self.g.installation, self.custody, cutoff)

    def adopt(self, inherited, cutoff=50_000):
        return manager_status._receive_issuer_generation(_status_generation()[0].installation, inherited, cutoff)

    def refused_start(self, error=_StatusRefused, cutoff=60_000):
        with self.assertRaises(error) as caught:
            self.start(cutoff)
        record = desktop_manager._MANAGER_STARTUP
        self.assertEqual(self.custody.transferred, [] if record is False or record.phase == "closed"
                         else self.custody.transferred)
        with self.assertRaises(_StatusRefused):
            self.start(cutoff)
        return record, caught.exception

    def handles(self, record):
        return [handle for _, handle in record.holds]

    def test_injected_path_ends_with_two_separate_disabled_records(self):
        manager = self.start()
        self.assertIs(desktop_manager._MANAGER_STARTUP, manager)
        self.assertEqual(manager.phase, "disabled")
        self.assertEqual(self.custody.calls, [*_StartupCustody.acquisition, "transfer", "live", "listening",
                                              "incumbents"])
        inherited = manager.inheritance
        self.assertEqual(self.custody.transferred, [inherited])
        c = self.custody
        self.assertEqual(self.handles(manager), [
            c.server, c.listener, *c.ends["manager_rpc"], *c.ends["manager_revoke"], c.manager_pidfd,
            c.issuer_pidfd])
        self.assertEqual([kind for kind, _ in manager.holds], [
            "issuer_server", "status_listener", "manager_rpc:manager", "manager_rpc:issuer",
            "manager_revoke:manager", "manager_revoke:issuer", "manager_lifetime", "issuer_lifetime"])
        self.assertFalse(manager.relinquished)
        self.assertEqual(inherited.bound_ns, manager.clock.limit)
        self.assertEqual(manager.generation.records()[0]["issuer_pidfs"], self.g.issuer_pidfs)
        self.assertNotEqual(manager.generation.epoch, self.g.epoch)

        issuer = self.adopt(inherited)
        self.assertIs(manager_status._ISSUER_STARTUP, issuer)
        self.assertEqual(issuer.phase, "disabled")
        self.assertTrue(inherited.adopted)
        self.assertEqual(issuer.generation.records(), manager.generation.records())
        self.assertEqual(issuer.clock.limit, 50_000)
        self.assertEqual(issuer.budget.holds, {})
        self.assertEqual((issuer.rpc.side, issuer.revoke.side, manager.rpc[0].side), ("issuer", "issuer", "manager"))
        # No object is shared between the two processes' own custody.
        own = (manager.rpc[0], manager.revoke[0], manager.rpc[0].handle, manager.revoke[0].handle,
               manager.listener, manager.issuer.pidfd, manager.clock, manager)
        theirs = (issuer.rpc, issuer.revoke, issuer.rpc.handle, issuer.revoke.handle, issuer.server,
                  issuer.manager_lifetime, issuer.clock, issuer.budget, issuer)
        self.assertEqual({id(x) for x in own} & {id(x) for x in theirs}, set())
        self.assertEqual(len({id(x) for x in own}), len(own))
        self.assertEqual(len({id(x) for x in theirs}), len(theirs))
        # Disabled: no listen, no publication and no second effect.
        for refused in (issuer.listen, manager.publish, manager.start, lambda: self.start(),
                        lambda: self.adopt(inherited)):
            with self.assertRaises(_StatusRefused):
                refused()
        self.assertEqual(self.custody.transferred, [inherited])
        self.assertEqual(self.custody.calls.count("transfer"), 1)
        self.assertEqual(len(self.custody.calls), len(_StartupCustody.acquisition) + 4)
        # B2: listening without a decoded RELINQUISHED closes the issuer record.
        self.assertEqual((manager.phase, issuer.phase), ("disabled", "closed"))

    def test_each_clock_samples_only_on_its_own_thread(self):
        manager = self.start()
        issuer = self.adopt(manager.inheritance)
        with ThreadPoolExecutor(1) as pool:
            for clock in (manager.clock, issuer.clock):
                with self.assertRaises(_StatusRefused):
                    pool.submit(clock.sample).result()
        self.assertIsNot(manager.clock, issuer.clock)

    def test_issuer_cutoff_is_its_own_and_only_shortened_by_the_manager(self):
        manager = self.start(cutoff=40_000)
        self.assertEqual(manager.inheritance.bound_ns, 40_000)
        issuer = self.adopt(manager.inheritance, cutoff=50_000)
        self.assertEqual(issuer.clock.limit, 40_000)
        for bound, cutoff, limit in ((60_000, 50_000, 50_000), (None, 45_000, 45_000)):
            with self.subTest(bound=bound):
                self.setUp()
                manager = self.start()
                manager.inheritance.bound_ns = bound
                self.assertEqual(self.adopt(manager.inheritance, cutoff).clock.limit, limit)
        for bound in (True, 0, self.now, -1, 1 << 64):
            with self.subTest(expired=bound):
                self.setUp()
                manager = self.start()
                manager.inheritance.bound_ns = bound
                with self.assertRaises(_StatusRefused):
                    self.adopt(manager.inheritance)
                self.assertTrue(manager.inheritance.adopted)
                self.assertEqual(manager_status._ISSUER_STARTUP.phase, "adopting")

    def test_missing_expired_unbounded_or_regressing_time_refuses(self):
        for cutoff in (None, True, 1_001, 900, 1 << 64, 1_001 + manager_status._STARTUP_HORIZON_NS + 1):
            with self.subTest(cutoff=cutoff):
                self.setUp()
                record, _ = self.refused_start(cutoff=cutoff)
                self.assertIs(record, False)
                self.assertEqual(self.custody.calls, [])
        for stage in range(len(_StartupCustody.acquisition)):
            with self.subTest(regress=stage):
                self.setUp()
                calls = self.custody.calls

                def back(value, calls=calls, stage=stage):
                    if len(calls) == stage + 1:
                        self.now -= 5
                    return value

                for name in set(_StartupCustody.acquisition):
                    self.custody.change[name] = back
                record, _ = self.refused_start()
                self.assertEqual(record.phase, "closed")
                self.assertEqual(len(calls), stage + 1)
        self.setUp()
        self.custody.change["bind_issuer"] = lambda value: (setattr(self, "now", 60_000), value)[1]
        record, _ = self.refused_start()
        # The late handle is still held.
        self.assertEqual((record.phase, self.handles(record)), ("closed", [self.custody.server]))

    def acquired(self, stage):
        """Handles held once the first `stage` acquisition calls have returned."""
        c = self.custody
        steps = {4: [c.server], 5: [c.listener], 7: list(c.ends["manager_rpc"]),
                 8: list(c.ends["manager_revoke"]), 9: [c.manager_pidfd], 10: [c.issuer_pidfd]}
        return [handle for step in range(stage) for handle in steps.get(step, [])]

    def test_interruption_at_each_acquisition_keeps_every_earlier_hold(self):
        for stage, name in enumerate(_StartupCustody.acquisition):
            for after in (False, True):
                with self.subTest(stage=stage, name=name, late=after):
                    self.setUp()
                    first = KeyboardInterrupt()
                    calls = self.custody.calls

                    def interrupt(value, calls=calls, stage=stage, first=first, after=after):
                        if len(calls) == stage + 1:
                            if not after:
                                raise first
                            # A late return: the handle arrives, then the trailing check fails.
                            self.now = 60_000
                        return value

                    self.custody.change[name] = interrupt
                    record, error = self.refused_start(_StatusRefused if after else KeyboardInterrupt)
                    if not after:
                        self.assertIs(error, first)
                    self.assertEqual(record.phase, "closed")
                    self.assertEqual(len(self.custody.calls), stage + 1)
                    self.assertEqual(self.handles(record), self.acquired(stage + after))
                    self.assertIsNone(record.inheritance)
                    self.assertEqual(self.custody.transferred, [])

    def test_stale_incumbent_or_placement_refuses_before_acquiring(self):
        for name, value in (("incumbents", (object(),)), ("incumbents", None), ("placement", False),
                            ("placement", 1)):
            with self.subTest(name=name, value=value):
                self.setUp()
                self.custody.change[name] = lambda _, value=value: value
                record, _ = self.refused_start()
                self.assertEqual((record.phase, record.holds), ("closed", []))

    def test_invalid_or_aliased_resources_refuse_before_transfer(self):
        g = self.g
        cases = {
            "fd number": ("bind_issuer", lambda c, v: (7, v[1])),
            "same listener": ("listen_status", lambda c, v: (c.server, v[1])),
            "same end": ("channel", lambda c, v: (v[0], v[0])),
            "not a pair": ("channel", lambda c, v: (v[0],)),
            "digest end": ("channel", lambda c, v: (v[0], "ab" * 32)),
            "aliased issuer": ("spawn_issuer", lambda c, v: replace(v, aliases=1)),
            "unverified exec": ("spawn_issuer", lambda c, v: replace(v, exec_verified=False)),
            "wrong label": ("spawn_issuer", lambda c, v: replace(
                v, peer_label=g.installation.policy.manager_peer_security)),
            "flag observation": ("spawn_issuer", lambda c, v: True),
            "reused pidfd": ("spawn_issuer", lambda c, v: replace(v, pidfd=c.manager_pidfd)),
            "excluded proc": ("spawn_issuer", lambda c, v: replace(v, proc=replace(v.proc, device=9, inode=7))),
            "bad boot": ("boot", lambda c, v: v.upper()),
            "status is issuer": ("listen_status", lambda c, v: (v[0], replace(g.manager, pin=g.issuer.pin))),
            "desktop is issuer": ("desktop_endpoint", lambda c, v: g.issuer.pin),
            "desktop is status": ("desktop_endpoint", lambda c, v: g.manager.pin),
            "desktop node": ("desktop_endpoint", lambda c, v: g.issuer),
            "one directory": ("pin_directories", lambda c, v: v[:2]),
        }
        for label, (name, change) in cases.items():
            with self.subTest(label):
                self.setUp()
                custody = self.custody
                custody.change[name] = lambda v, change=change, custody=custody: change(custody, v)
                record, _ = self.refused_start()
                self.assertEqual(record.phase, "closed")
                self.assertIsNone(record.inheritance)
                self.assertEqual(len({id(handle) for handle in self.handles(record)}), len(record.holds))

    def test_issuer_independent_prerequisites_refuse_before_any_spawn(self):
        g = self.g
        group_writable = replace(g.directories[1], mode=stat.S_IFDIR | 0o775)
        cases = {
            "bad boot": ("boot", lambda c, v: v.upper()),
            "zero boot": ("boot", lambda c, v: "00000000-0000-0000-0000-000000000000"),
            "one directory": ("pin_directories", lambda c, v: v[:2]),
            "writable directory": ("pin_directories", lambda c, v: (v[0], group_writable, v[2])),
            "status is issuer": ("listen_status", lambda c, v: (v[0], replace(g.manager, pin=g.issuer.pin))),
            "desktop is issuer": ("desktop_endpoint", lambda c, v: g.issuer.pin),
            "desktop is status": ("desktop_endpoint", lambda c, v: g.manager.pin),
            "desktop node": ("desktop_endpoint", lambda c, v: g.issuer),
        }
        for label, (name, change) in cases.items():
            with self.subTest(label):
                self.setUp()
                custody = self.custody
                custody.change[name] = lambda v, change=change, custody=custody: change(custody, v)
                record, _ = self.refused_start()
                self.assertEqual(record.phase, "closed")
                # No issuer process, channel or manager lifetime exists for a refused layout.
                self.assertNotIn("spawn_issuer", custody.calls)
                self.assertNotIn("channel", custody.calls)
                self.assertEqual([kind for kind, _ in record.holds], ["issuer_server", "status_listener"])

    def test_lost_or_uncertain_transfer_keeps_custody_and_is_never_repeated(self):
        for name, value in (("transfer", False), ("transfer", None), ("live", False), ("listening", False),
                            ("incumbents", (object(),))):
            with self.subTest(name=name, value=value):
                self.setUp()
                calls = self.custody.calls
                acquiring = len(_StartupCustody.acquisition)

                def after(v, value=value, calls=calls):
                    return value if len(calls) > acquiring else v

                self.custody.change[name] = after
                with self.assertRaises(_StatusRefused):
                    self.start()
                record = desktop_manager._MANAGER_STARTUP
                self.assertEqual(record.phase, "uncertain")
                self.assertEqual(len(record.holds), 8)
                self.assertEqual(len(self.custody.transferred), 1)
                self.assertFalse(record.relinquished)
                for retry in (record.start, record.publish, lambda: self.start()):
                    with self.assertRaises(_StatusRefused):
                        retry()
                self.assertEqual(self.custody.calls.count("transfer"), 1)
        self.setUp()
        lost = SystemExit()
        self.custody.change["transfer"] = lambda v: (_ for _ in ()).throw(lost)
        with self.assertRaises(SystemExit) as caught:
            self.start()
        self.assertIs(caught.exception, lost)
        self.assertEqual(desktop_manager._MANAGER_STARTUP.phase, "uncertain")

    def test_issuer_refuses_crossed_substituted_or_duplicate_bundles(self):
        def crossed(i, m):
            i.rpc, i.revoke = i.revoke, i.rpc

        cases = {
            "duplicate adoption": lambda i, m: setattr(i, "adopted", True),
            "manager end": lambda i, m: setattr(i, "rpc", m.rpc[0]),
            "crossed roles": crossed,
            "substituted holder": lambda i, m: setattr(i, "rpc", manager_status._StartupEnd(
                "manager_rpc", "issuer", m.creator, i.revoke.handle)),
            "fd number": lambda i, m: setattr(i, "rpc", manager_status._StartupEnd(
                "manager_rpc", "issuer", m.creator, 9)),
            "no owner": lambda i, m: setattr(i, "rpc", manager_status._StartupEnd(
                "manager_rpc", "issuer", 0, i.rpc.handle)),
            "shared server": lambda i, m: setattr(i, "server", i.rpc.handle),
            "no manager lifetime": lambda i, m: setattr(i, "manager_lifetime", None),
            "other installation": lambda i, m: setattr(i, "installation", replace(
                i.installation, policy_sha256="23" * 32)),
            "stale generation": lambda i, m: setattr(i, "generation", replace(
                i.generation, installation=replace(i.installation, policy_sha256="23" * 32))),
            "bad generation": lambda i, m: setattr(i, "generation", replace(i.generation, boot="0")),
            "not a bundle": None,
        }
        for label, change in cases.items():
            with self.subTest(label):
                self.setUp()
                manager = self.start()
                inherited = manager.inheritance
                if change is None:
                    inherited = SimpleNamespace(**vars(inherited))
                else:
                    change(inherited, manager)
                with self.assertRaises(_StatusRefused):
                    self.adopt(inherited)
                record = manager_status._ISSUER_STARTUP
                self.assertIn(record.phase, ("adopting",))
                self.assertIsNone(record.budget)
                if change is not None:
                    self.assertTrue(inherited.adopted)
                with self.assertRaises(_StatusRefused):
                    self.adopt(manager.inheritance)

    def test_issuer_checks_inherited_ends_by_class_not_by_a_supplied_method(self):
        # A bundle field supplying its own check() never vouches for itself.
        for field in ("rpc", "revoke"):
            for returned in ("original", "copy"):
                with self.subTest(field=field, returned=returned):
                    self.setUp()
                    manager = self.start()
                    inherited = manager.inheritance
                    end = getattr(inherited, field)
                    calls = []

                    def check(role, side, _end=end, _r=returned):
                        calls.append((role, side))
                        return _end if _r == "original" else SimpleNamespace(handle=_end.handle)

                    setattr(inherited, field, SimpleNamespace(check=check, handle=end.handle))
                    with self.assertRaises(_StatusRefused):
                        self.adopt(inherited)
                    self.assertEqual(calls, [])
                    record = manager_status._ISSUER_STARTUP
                    self.assertEqual(record.phase, "adopting")
                    self.assertIsNone(record.budget)
                    self.assertIsNone(record.rpc)
                    # The bundle stays burned.
                    self.assertTrue(inherited.adopted)
                    setattr(inherited, field, end)
                    with self.assertRaises(_StatusRefused):
                        self.adopt(inherited)

    def test_adoption_is_on_the_creator_thread_and_bounded_by_the_issuer_clock(self):
        manager = self.start()
        record = manager_status._IssuerGeneration()
        with ThreadPoolExecutor(1) as pool:
            with self.assertRaises(_StatusRefused):
                pool.submit(record.adopt, self.g.installation, manager.inheritance, 50_000).result()
        self.assertFalse(manager.inheritance.adopted)
        self.now = 49_999
        with self.assertRaises(_StatusRefused):
            record.adopt(self.g.installation, manager.inheritance, 50_000)
        self.assertTrue(manager.inheritance.adopted)
        self.assertIsNone(record.budget)


class ManagerReportTests(unittest.TestCase):
    def setUp(self):
        d = _DesktopHarness()
        h = d.u2
        self.h, self.k, self.arm = h, h.os, h.arm
        self.peer = self.k.connection
        self.lineage = manager_status._Lineage("SPENT_LINEAGE", "aa" * 32, "33" * 32, "44" * 32)
        self.raw = b'{"version":2,"query_nonce":"' + b"18" * 32 + (
            b'","stage":"retired","client_data_retirement_sha256":"' + b"cd" * 32 + b'"}')
        self.responses = []
        policy = manager_status._LaunchPolicy(
            1, "cd" * 32, "cc" * 32, manager_status._Limits(900, 600, 100, 90, 950, 1000))
        self.k.foreground_policy = policy
        self.k.effective_policy_sha256 = sha256(policy.preimage(h.g, h.snapshot)).hexdigest()
        self.snapshot = replace(h.snapshot, effective_policy_sha256=self.k.effective_policy_sha256)
        self.server = manager_status._ManagerStatus(h.g, self.k.child, h.arm, self.k, self.snapshot)
        self.server.accept(self.peer)

    def spend(self, until=780):
        """The manager's own CONFIRM, staged receipt and publication."""
        lineage, arm = self.lineage, self.arm
        self.server.retain_confirmation(arm, lineage.connection, lineage.digest, lineage.nonce, until)
        wire = (arm.epoch, arm.ordinal, arm.arm_id, arm.expires, 1, lineage.connection, lineage.digest,
                lineage.nonce, self.k.now(), until)
        self.server.publish_spend(self.server.stage_spend(wire, self.k.now()))

    def enroll(self, spend=True):
        self.profile = manager_status._Enrollment.resolve(self.k, self.h.g, self.snapshot, self.arm)
        self.server.enroll(self.h.g, self.snapshot, self.arm, self.profile)
        if spend:
            self.spend()

    def ready(self):
        self.enroll()
        self.server.exchange(self.peer, manager_status._query("ab" * 32, "post_grant"))
        self.k.clock = 130

    def send(self, raw, cutoff):
        self.assertIsNone(self.server._reported)
        self.assertTrue(self.server._querying)
        self.assertLess(self.k.now(), cutoff)
        self.responses.append(raw)
        self.k.clock += 1
        return len(raw)

    def report(self, send=None):
        return self.server.exchange(self.peer, self.raw, send=send or self.send, cutoff=500)

    def confirm(self, cutoff):
        if self.server._enrolled is None:
            self.enroll(spend=False)
        lineage = self.lineage
        self.server.retain_confirmation(self.arm, lineage.connection, lineage.digest, lineage.nonce, cutoff)

    def wire(self, consumed, until):
        lineage, arm = self.lineage, self.arm
        return (arm.epoch, arm.ordinal, arm.arm_id, arm.expires, 1, lineage.connection, lineage.digest,
                lineage.nonce, consumed, until)

    def refused_at(self, now):
        self.k.clock = now
        last = self.server._last
        with self.assertRaises(_StatusRefused):
            self.server._observe()
        self.assertEqual(self.server._last, last)

    def test_manager_ceiling_for_each_published_state(self):
        self.assertEqual((self.server._bootstrap, self.arm.expires), (1000, 2000))
        self.enroll(spend=False)
        self.k.clock = 999
        self.assertEqual(self.server._observe()[2], 1000)
        self.server._last = 0
        self.confirm(700)
        self.k.clock = 699
        self.assertEqual(self.server._observe()[1:], (699, 700))
        self.refused_at(700)
        self.k.clock = 699
        self.server.publish_spend(self.server.stage_spend(self.wire(699, 780), 699))
        self.k.clock = 779
        self.assertEqual(self.server._observe()[1:], (779, 780))
        # Never the bootstrap ceiling, and never extended by a later sample.
        self.refused_at(780)
        self.refused_at(999)

    def test_staging_is_bounded_by_the_manager_match_deadline(self):
        self.confirm(700)
        for received in (700, 779):
            with self.assertRaises(_StatusRefused):
                self.server.stage_spend(self.wire(650, 780), received)
            self.assertIsNone(self.server._staged)
        self.assertEqual(self.server.stage_spend(self.wire(650, 780), 699).limit, 700)

    def test_matching_publication_caps_and_query_exclusion(self):
        self.enroll(spend=False)
        with self.assertRaises(_StatusRefused):
            self.confirm(1001)
        self.server._querying = True
        with self.assertRaises(_StatusRefused):
            self.confirm(700)
        self.server._querying = False
        self.assertFalse(self.server._serial.locked())
        self.assertIs(self.server._lineage, manager_status._ARMED)
        self.assertIsNone(self.server._confirmation)
        self.confirm(1000)
        self.assertEqual(self.server._matching_until, 1000)

    def test_revoked_manager_never_observes_again(self):
        self.confirm(700)
        self.k.clock = 200
        self.server.revoke()
        self.refused_at(200)
        self.assertTrue(self.server._closed)

    def test_publish_after_definite_send_then_one_fetch(self):
        self.ready()
        self.assertIsNone(self.report())
        report = self.server._reported
        self.assertEqual((report.received, report.observed, report.sent, report.until), (130, 130, 131, 500))
        expected = sha256(b"oc-sandbox g4 retirement query v1\0[" + self.raw + b"]").hexdigest()
        self.assertEqual(report.query, expected)
        terms = json.loads(self.responses[0])["terms"]
        self.assertEqual(terms["retirement_query_sha256"], expected)
        self.assertEqual(terms["effective_policy_sha256"], self.k.effective_policy_sha256)
        self.assertEqual(terms["scope_pins_sha256"], self.profile.pins)
        self.assertLessEqual(len(self.responses[0]), 4096)
        observed = self.server.take_report(self.peer, 490)
        self.assertEqual(json.loads(observed), [
            self.profile.pins, "aa" * 32, "33" * 32, "44" * 32, "cd" * 32, expected, 130, 130, 131, 500])
        with self.assertRaises(_StatusRefused):
            self.server.take_report(self.peer, 490)
        self.assertTrue(self.server._closed)
        self.assertIs(self.server._reported, report)

    def test_first_missing_premature_and_invalid_reports(self):
        self.enroll()
        with self.assertRaises(_StatusRefused):
            self.report()
        for mutation in (lambda r: r + b" ", lambda r: b" " * 257,
                         lambda r: r.replace(b'"retired"', b'"monitor"'),
                         lambda r: r.replace(b"cd" * 32, b"00" * 32),
                         lambda r: r.replace(b"18" * 32, b"ab" * 32),
                         lambda r: r.replace(b'2,', b'true,', 1)):
            self.setUp()
            self.ready()
            self.raw = mutation(self.raw)
            with self.assertRaises(_StatusRefused):
                self.report()
            self.assertFalse(self.responses)
            self.assertTrue(self.server._closed)
        self.setUp()
        self.ready()
        with self.assertRaises(_StatusRefused):
            self.server.take_report(self.peer, 300)
        with self.assertRaises(_StatusRefused):
            self.report()

    def test_missing_or_interrupted_send_and_control_loss(self):
        for fault in ("partial", "raise", "reenter", "regress", "late", "version", "pid", "placement",
                      "control", "revoked", "policy", "lost"):
            self.setUp()
            self.ready()

            def change(raw, cutoff):
                size = self.send(raw, cutoff)
                if fault == "partial":
                    return size - 1
                if fault == "raise":
                    raise KeyboardInterrupt()
                if fault == "reenter":
                    with self.assertRaises(_StatusRefused):
                        self.server.take_report(self.peer, 450)
                elif fault == "regress":
                    self.k.clock = 120
                elif fault == "late":
                    self.k.clock = cutoff
                elif fault == "version":
                    self.k.version += 1
                elif fault == "pid":
                    self.k.child = replace(self.k.child, pidfs=(7, 99))
                elif fault == "placement":
                    self.k.placed = lambda *_: False
                elif fault == "control":
                    self.k.exclusive = False
                elif fault == "revoked":
                    self.k.live = lambda *_: False
                elif fault == "policy":
                    self.k.foreground_policy = copy(self.k.foreground_policy)
                elif fault == "lost":
                    raise InterruptedError()
                return size

            error = {"raise": KeyboardInterrupt, "lost": InterruptedError}.get(fault, _StatusRefused)
            with self.subTest(fault=fault), self.assertRaises(error):
                self.report(change)
            self.assertIsNone(self.server._reported)
            self.assertTrue(self.server._closed)

    def test_immutable_record_never_reopened(self):
        for fault in ("duplicate", "replay", "expiry", "revoked", "connection"):
            self.setUp()
            self.ready()
            self.report()
            saved = self.server._reported
            with self.subTest(fault=fault), self.assertRaises(_StatusRefused):
                if fault in ("duplicate", "replay"):
                    if fault == "duplicate":
                        self.raw = self.raw.replace(b"18" * 32, b"19" * 32)
                    self.report()
                if fault == "expiry":
                    self.k.clock = saved.until
                if fault == "revoked":
                    self.k.revoked = True
                self.server.take_report(object() if fault == "connection" else self.peer, 800)
            self.assertIs(self.server._reported, saved)
            self.assertTrue(self.server._closed)
            self.assertEqual(len(self.responses), 1)


class ClientReportTests(unittest.TestCase):
    def setUp(self):
        self.case = fixture.OrdinaryInstalledAcquisitionControlTests()
        self.case.setUp()
        self.control = DesktopConfirmationTests()
        self.control.setUp()
        self.desktop = self.control.d = ForegroundPolicyTests.desktop()
        h = self.control.h = self.desktop.u2
        h.os.control_peer_digest = self.control.peer_digest
        h.ingress.take_registered = self.control.take
        h.ingress.read_once = self.control.read_once
        self.h = h
        self.calls = []

    def confirmation(self):
        c = self.case
        h = self.h
        request = json.loads(self.control.raw)
        original = c.grant_fields | dict(request_nonce=request["request_nonce"], request_sha256=request["request_sha256"],
                                         boot_id=h.g.boot, issuer_identity_sha256=h.snapshot.issuer_identity_sha256)
        layout = acquisition._BOOTSTRAP_GRANT
        c.grant = json.loads(c.packet(layout, original))
        c.lineage = {name: c.grant[name] for name in acquisition._LINEAGE}
        state = c.state()
        self.assertIsNotNone(state.begin_pre(c.approval, "77" * 32, 100))
        current = json.loads(c.current())
        fence = acquisition._expected_fence(c.grant, current)
        state.accept_packet(c.current(send_fence_sha256=fence), 115)
        self.assertTrue(state.publish_armed(116))
        self.assertTrue(state.finish_pre(c.endpoint, 117))
        post = json.loads(state.begin_post(c.approval, c.receipt, "88" * 32, 130))
        consumed = c.consumed(consumed_send_fence_sha256=fence, transfer_receipt_sha256=post["transfer_receipt_sha256"])
        state.accept_packet(consumed, 145)
        self.assertTrue(state.finish_post(c.receipt, c.endpoint, 146))
        self.assertEqual(state._confirmation.raw_sha256, sha256(consumed).hexdigest())
        return state._confirmation, acquisition._CreatorRetirement(state._confirmation, tuple(c.grant.values()), 500)

    def transport(self, raw, deadline):
        h = self.h
        self.assertFalse(h.slot.fence.locked())
        self.calls.append(raw)
        frames = []

        def send(reply, limit):
            self.assertLessEqual(limit, deadline)
            frames.append(reply)
            return len(reply)

        h.server.exchange(h.os.connection, raw, send=send, cutoff=deadline)
        reply, = frames
        return reply

    def exercise(self, operation):
        h = self.h
        original = h.ledger.allocate
        completed = []

        def spent(command, cutoff):
            for stage in ("guarded", "guarded", "post_grant"):
                self.assertEqual(h.client.query(stage, 500), h.arm)
            h.os.clock = 146
            confirmation, retirement = self.confirmation()
            h._retire_role("DATA")
            h.os.roles.clear()
            h.client._transport = self.transport
            operation(h, confirmation, retirement)
            self.assertNotIn("DATA", h.os.roles)
            completed.append(True)
            return original(command, cutoff)

        h.ledger.allocate = spent
        self.control.drive()
        self.assertEqual(completed, [True])

    def test_confirmed_retirement_reports_once_on_original_status(self):
        def run(h, confirmation, retirement):
            scope, digest, *terms = h.client.report_retirement(confirmation, retirement, 500)
            self.assertEqual(terms, [980, 700, 50, 90, 990, 999])
            self.assertNotEqual(scope, digest)
            self.assertEqual(json.loads(self.calls[0])["client_data_retirement_sha256"], digest)
            self.assertEqual(json.loads(h.supervisor.retirement_record(500))[4], digest)
            with self.assertRaises(_StatusRefused):
                h.client.report_retirement(confirmation, retirement, 500)
            self.assertFalse(h.client._active)
            self.assertEqual(len(self.calls), 1)
        self.exercise(run)

    def test_bad_receipt_and_replayed_or_missing_local_evidence_never_send(self):
        def run(h, confirmation, retirement):
            retirement, confirmation = change(h, retirement, confirmation)
            with self.assertRaises(_StatusRefused):
                h.client.report_retirement(confirmation, retirement, 500)
            self.assertFalse(self.calls)
            self.assertFalse(h.client._active)

        for change in (
                lambda h, r, c: (r, copy(c)),
                lambda h, r, c: (replace(r, cutoff_ns=501), c),
                lambda h, r, c: (replace(r, grant_fields=r.grant_fields[:-1]), c),
                lambda h, r, c: (replace(r, grant_fields=r.grant_fields[:-1] + ("cc" * 32,)), c),
                lambda h, r, c: (h.os.retired.clear() or r, c),
                lambda h, r, c: (h._retire_role("CONTROL") or r, c),
                lambda h, r, c: (h.client._lock.acquire() and r, c),
                lambda h, r, c: (setattr(h.os, "clock", 500) or r, c),
                lambda h, r, c: (setattr(h.os, "exclusive", False) or r, c)):
            self.setUp()
            self.exercise(run)

    def test_malformed_lost_or_late_replies_never_retry(self):
        def run(h, confirmation, retirement):
            def transport(raw, limit):
                reply = self.transport(raw, limit)
                if fault == "interrupted":
                    raise KeyboardInterrupt()
                if fault == "late":
                    h.os.clock = limit
                if fault == "revoked":
                    h.os.revoked = True
                if fault == "lost":
                    return None
                if fault == "frame":
                    return reply + b" "
                decoded = json.loads(reply)
                if fault == "observed":
                    decoded["validity"]["observed_boottime_ns"] -= 1
                if fault == "expiry":
                    decoded["validity"]["valid_until_boottime_ns"] += 1
                if fault == "query":
                    decoded["terms"]["retirement_query_sha256"] = "aa" * 32
                if fault == "limit":
                    decoded["terms"]["quiet_ns"] = 125_000_001
                if fault == "version":
                    decoded["version"] = 1
                if fault == "order":
                    decoded["version"] = decoded.pop("version")
                return manager_status._json(decoded)
            h.client._transport = transport
            error = KeyboardInterrupt if fault == "interrupted" else _StatusRefused
            with self.assertRaises(error):
                h.client.report_retirement(confirmation, retirement, 500)
            with self.assertRaises(_StatusRefused):
                h.client.query("monitor", 500)
            self.assertEqual(len(self.calls), 1)

        for fault in ("late", "interrupted", "revoked", "lost", "frame", "observed", "expiry",
                      "query", "limit", "version", "order"):
            self.setUp()
            with self.subTest(fault=fault):
                self.exercise(run)

    def test_original_owner_port_yields_corroborated_scope_before_ready_only(self):
        def run(h, confirmation, retirement):
            version = h.client._original[1]
            owner = SimpleNamespace(version=version, foreground_scope=getattr(h.client, "foreground_scope", None))
            binding = SimpleNamespace(owner=owner, version=version)
            resources = SimpleNamespace(control_identity=h.client._control)
            with patch.object(acquisition, "_boottime", return_value=146):
                scope = acquisition._retained_foreground(binding, resources, confirmation, retirement)
            self.assertIs(scope.confirmation, confirmation)
            self.assertIs(scope.control, resources.control_identity)
            saved = json.loads(h.supervisor.retirement_record(500))
            self.assertEqual(scope.client_retirement_sha256, saved[4])
            self.assertEqual(scope.active_end_ns, 980)
            self.assertEqual(len(self.calls), 1)
        self.exercise(run)

    def test_changed_evidence_is_refused_before_manager_io(self):
        def run(h, confirmation, retirement):
            modified = replace(confirmation, **{field: change(confirmation)})
            local = replace(retirement, confirmation=modified)
            with self.assertRaises(_StatusRefused):
                h.client.report_retirement(modified, local, 500)
            self.assertFalse(self.calls)

        for field, change in (
                ("received_ns", lambda c: 147),
                ("endpoint", lambda c: (0, 99999)),
                ("issuer_endpoint", lambda c: c.endpoint),
                ("sequence", lambda c: c.sequence + 1),
                ("transfer_receipt_sha256", lambda c: "11" * 32),
                ("confirmation_sha256", lambda c: "00" * 32),
                ("fence", lambda c: "23" * 32),
                ("raw_sha256", lambda c: "xyz"),
                ("receipt", lambda c: replace(c.receipt, attempt_id="88" * 32))):
            self.setUp()
            with self.subTest(field=field):
                self.exercise(run)


class IssuerReportTests(unittest.TestCase):
    """Disposable channels. Only initial authorization, platform and RPC transport are fixtures."""

    refused = _StatusRefused
    endpoint = ExchangeTests.endpoint
    packet = ExchangeTests.packet
    start = ExchangeTests.start
    respond = ExchangeTests.respond
    both = ExchangeTests.both
    run_exchange = ExchangeTests.run_exchange
    deny = ExchangeTests.deny

    def setUp(self):
        ExchangeTests.setUp(self)
        self.fault = ""
        self.lookups = []
        self.matches = []

    def prepare(self):
        self.now = 100
        h = self.status = ManagerStatusTests()
        h.setUp()
        h.os.now = lambda: self.now
        h.os.manager_rpc = None if self.fault == "absent" else SimpleNamespace(
            retirement_record=self.lookup, record_spend=self.record_spend)
        h.association = desktop_manager._DesktopAssociation(object(), 100)
        h.association.snapshot = h.snapshot
        h.association.phase, h.association.start = "started", desktop_manager._START
        h.association.quiet, h.association.acknowledge = Mock(), h.display
        h.association.manager_rpc = h.os.manager_rpc
        h.os.foreground_policy = manager_status._LaunchPolicy(
            1, "41" * 32, "42" * 32, manager_status._Limits(2_000_000_000, 700, 50, 90, 2_000_000_000, 2_000_000_000))
        h.arm = replace(h.arm, expires=2_000_000_000)
        h.snapshot = replace(h.snapshot, authority_expiry_ns=3_000_000_000)
        h.os.effective_policy_sha256 = sha256(h.os.foreground_policy.preimage(h.g, h.snapshot)).hexdigest()
        h.snapshot = replace(h.snapshot, effective_policy_sha256=h.os.effective_policy_sha256)
        h.association.snapshot = h.snapshot
        h.slot = manager_status._IssuerSlot(h.snapshot, budget=manager_status._AdmissionBudget())
        self.owner = ledger = h.ledger = manager_status._RegistrationLedger(
            h.g, h.slot, h.association, h.supervisor, h.ingress, h.os)
        self.session = desktop_manager._RetainedForeground(h.association, ledger)
        controller = self.session.controller
        ledger.fence = h.slot.fence
        self.left, self.remote = fixture.OrdinaryEntryClientTests.pair(self)

        def take(cell, child, cutoff):
            h.ingress.candidate = acquisition._RegisteredMatch(
                cell, child, self.left, acquisition._DescriptorPin.capture(self.left.fileno()),
                "99" * 32, "aa" * 32, self.now)
            return h.ingress.candidate

        def release():
            enrollment = manager_status._Enrollment.resolve(h.os, h.g, h.snapshot, h.arm)
            h.server.enroll(h.g, h.snapshot, h.arm, enrollment)
            h.supervisor.ack, h.supervisor.status_owner = ledger._ack, h.server
            h.supervisor.phase, h.supervisor.status_connection = "released", h.os.connection
            h.supervisor.creation = SimpleNamespace(process=h.os.child, pidfd=object())
            h.supervisor.last, h.supervisor.cutoff = self.now, h.arm.expires
            h.supervisor.kernel = SimpleNamespace(pinned_creation=lambda _: h.supervisor.creation)
            ledger.consume_registration(ledger._child, ledger._ack, enrollment=enrollment.commitment())
            h.client.check_generation(2_000_000_000)
            h.client.query("pre_connect", 2_000_000_000)

        def read(match, cutoff):
            h.client.query("post_control_auth", cutoff)
            h.client.query("pre_send", cutoff, request=self.request)
            return self.request

        def confirm(seal, child, match, raw, action, cutoff):
            request = json.loads(raw)
            nonce, digest = request["request_nonce"], request["request_sha256"]
            h.association.phase, h.association.confirmation = "confirmed", action
            h.server.retain_confirmation(h.arm, match.connection_sha256, digest, nonce, cutoff)
            return acquisition._ActionConfirmation(seal, child, match, raw, digest, nonce, action)

        def spend_current(wire):
            # The manager's own synchronous check of its published spend.
            spend = h.server._spend
            self.assertEqual(manager_status._spent_digest(wire), spend.digest)
            h.server._authenticate(h.supervisor.status_connection)
            h.server._check_pair(spend.lineage)
            return True

        def spend_held(wire):
            spend = h.server._spend
            self.assertEqual(manager_status._spent_digest(wire), spend.digest)
            self.assertIs(h.server._connection, h.supervisor.status_connection)
            self.assertFalse(h.server._closed)
            return h.server._lineage is spend.lineage

        h.during_release = release
        h.ingress.take_registered, h.ingress.read_once = take, read
        h.association.confirm = confirm
        h.supervisor.held = lambda child, handle: child is ledger._child and handle is child.creation_handle
        h.supervisor.spend_current, h.supervisor.spend_held = spend_current, spend_held
        self.install_transfer(controller, ledger)
        return controller

    def install_transfer(self, controller, ledger):
        adopt = ledger.adopt

        def retain_pair(pair):
            self.addCleanup(pair.retained.close)
            self.addCleanup(pair.client.close)
            return adopt(pair)

        def authorize(binding, pair):
            ledger.binding = ledger._binding = binding
            self.exchange = ledger._exchange = acquisition._IssuerExchange(
                controller, ledger._match, ledger._command, ledger._raw, binding, pair)
            self.stage = ledger._transfer = self.exchange._transfer
            ledger._custody = self.exchange._custody
            ledger._exchange_started = True
            ledger.spent = ledger._lineage.state == "SPENT_LINEAGE"
            return True

        ledger.adopt, ledger.authorize = retain_pair, authorize
        self.ledger_stop = ledger.stop_exchange = Mock(wraps=ledger.stop_exchange)

    def record_spend(self, wire, limit):
        h = self.status
        self.assertFalse(h.slot.fence.locked())
        staged = h.server.stage_spend(wire, self.now)
        h.server.publish_spend(staged)
        return staged.received, staged.digest

    def lookup(self, cutoff):
        h = self.status
        self.lookups.append((h.slot.fence.locked(), self.exchange._reader.locked(), cutoff))
        self.pending = self.exchange._pending_foreground
        wire = h.server.take_report(h.os.connection, cutoff)
        fault = self.fault
        if fault == "budget":
            h.slot.budget.holds.clear()
        if fault == "handoff":
            h.ledger._ingress.reconciled_match = None
        if fault == "drift":
            h.ledger._confirmation = replace(h.ledger._confirmation, action="81" * 32)
        if fault == "changed":
            self.exchange._pending_foreground = copy(self.pending)
        if fault == "withdrawn":
            h.slot.registration = None
        if fault == "revoked":
            h.os.revoked = True
        if fault == "crossed":
            h.association.manager_rpc = copy(h.os.manager_rpc)
        if fault == "policy":
            h.os.foreground_policy = copy(h.os.foreground_policy)
        if fault == "reentered":
            with self.assertRaises(_StatusRefused):
                self.owner.fetch_retirement(self.exchange, self.pending, self.now)
        if fault == "lost_after_send":
            raise _StatusRefused()
        if fault == "after":
            check = self.owner._report_binding

            def final(holder, pending):
                now = check(holder, pending)
                if self.owner._compared:
                    self.now = h.server._reported.until
                return now
            self.owner._report_binding = final
        invalid = {"lost": None, "truncated": wire[:-1], "object": b"{}", "padded": wire + b" ",
                   "too_big": b"x" * 1025}
        if fault in invalid:
            return invalid[fault]
        row = json.loads(wire)
        if fault == "order":
            row[0], row[2] = row[2], row[0]
        if fault == "new":
            self.now += 5
        changes = {
            "old": (6, row[6] - 1), "new": (6, self.now), "regressed": (7, row[6] - 1),
            "future": (8, self.now + 1), "expired": (9, self.now), "extended": (9, cutoff + 1),
            "bool": (6, True), "spent": (3, "44" * 32), "pins": (0, "ba" * 32),
            "query": (5, "00" * 32), "digest": (4, "bc" * 32),
        }
        if fault in changes:
            index, value = changes[fault]
            row[index] = value
        return manager_status._json(row)

    def reply(self, raw, cutoff):
        h = self.status
        frames = []

        def send(wire, limit):
            frames.append(wire)
            return len(wire)

        h.server.exchange(h.os.connection, raw, send=send, cutoff=cutoff)
        return frames[0]

    def after(self, kind):
        if kind != "consumed":
            return
        h = self.status
        self.client.accept_packet(self.remote.recv(2049), self.now)
        self.assertTrue(self.client.finish_post(self.proof, self.endpoint, self.now))
        self.data.close()
        h._retire_role("DATA")
        h.client._transport = self.reply
        proof = self.client._confirmation
        cutoff = self.client._cutoff
        retirement = acquisition._CreatorRetirement(proof, tuple(json.loads(self.stage.wire).values()), cutoff)
        terms = h.client.report_retirement(proof, retirement, cutoff)
        binding = SimpleNamespace(version=object())
        resources = SimpleNamespace(control_identity=object())
        scope = acquisition._ForegroundScope(binding.version, resources.control_identity, proof, *terms)
        state = acquisition._ForegroundExchange(self.client, resources, binding, scope)
        raw = state.reserve(acquisition._READY, acquisition._COMMIT)
        self.remote.send(raw)
        self.now += 1

    def check_join(self):
        self.start()
        h = self.status
        for stage in ("guarded", "guarded", "post_grant"):
            h.client.query(stage, self.client._cutoff)
        check = acquisition._issuer_foreground_request

        def compare(*args, **kwargs):
            record = check(*args, **kwargs)
            self.matches.append(record)
            return record

        with patch.object(acquisition, "_issuer_foreground_request", compare):
            self.deny(after=self.after)
        self.assertEqual(self.writes, ["current", "consumed", "stop"])
        stop = json.loads(self.remote.recv(2049))
        self.assertEqual((stop["state_sequence"], stop["retired_send_fence_sha256"]), (4, acquisition._NO_FENCE))
        self.assertIs(self.exchange._loan, acquisition._DataDisposition.LIVE)

    def test_handoff_keeps_original_custody_through_unsettled_stop(self):
        self.check_join()
        owner = self.owner
        self.assertIs(owner._handback, self.stage)
        self.assertIs(owner._published, self.stage)
        self.assertIs(owner._hold.transfer, self.stage)
        self.assertIs(owner._hold.loan, acquisition._DataDisposition.LIVE)
        self.assertIs(owner._hold.custody, self.exchange._custody)
        self.assertTrue(self.exchange._settlement_pending)
        self.assertEqual(owner._issued_fence, owner._reserved_fence)
        self.assertIsNotNone(owner._issued_fence)
        self.assertIs(owner._slot.registration, owner._ack)
        self.assertNotIn("retire", self.status.events)
        self.assertIsNone(owner._closed_control)
        self.assertIsNone(owner._stop_receipt)
        with self.assertRaises(_StatusRefused):
            owner.allocate_fence(owner._snapshot.cell)

    def test_lost_handoff_never_reaps_or_returns_to_unsent(self):
        for fault in ("reconcile", "post_publish", "lost_publish", "entropy", "closed", "handoff"):
            with self.subTest(fault=fault):
                controller = self.prepare()
                owner = self.owner
                if fault == "reconcile":
                    self.status.ingress.reconcile = Mock(return_value=False)
                original = owner.publish

                def publish(binding, pair):
                    if fault == "lost_publish":
                        raise OSError()
                    result = original(binding, pair)
                    if fault == "closed":
                        pair.retained.close()
                    if fault == "post_publish":
                        raise OSError()
                    if fault == "handoff":
                        self.exchange._handoff = Mock(return_value=False)
                    return result

                owner.publish = publish
                entropy = manager_status.secrets.token_hex

                def reserve(n):
                    if fault == "entropy" and owner._published is not None:
                        self.assertFalse(owner._fence.locked())
                        raise KeyboardInterrupt()
                    return entropy(n)

                with patch.object(manager_status.secrets, "token_hex", reserve):
                    with self.assertRaises(KeyboardInterrupt if fault == "entropy" else _StatusRefused):
                        controller.run(())
                self.assertNotIn("retire", self.status.events)
                self.assertIs(owner._slot.registration, owner._ack)
                self.assertIsNone(owner._closed_control)
                self.assertIsNone(owner._issued_fence)
                self.assertTrue(owner._denied)
                self.assertFalse(controller._accepted)
                self.assertFalse(owner._fence.locked())
                with self.assertRaises(_StatusRefused):
                    owner.serve_transfer(controller)

    def test_retained_session_serves_once_outside_lock_even_if_reader_returns(self):
        controller = self.prepare()
        observations = []

        def unexpected_return(holder):
            observations.append((holder, controller._active, controller._accepted, holder._fence.locked()))

        with patch.object(acquisition._IssuerExchange, "serve", unexpected_return):
            with self.assertRaises(_StatusRefused):
                self.session._run_enrolled_invocation()
            self.assertEqual(observations, [(self.exchange, False, True, False)])
            with self.assertRaises(_StatusRefused):
                self.owner.serve_transfer(controller)
        self.assertEqual(len(observations), 1)
        self.assertTrue(self.owner._denied)
        self.assertIsNone(self.session.retirement)
        self.assertIsNone(self.session.final_disposition)
        self.assertNotIn("retire", self.status.events)

    def test_first_reader_interruption_survives_failed_stop(self):
        self.start()
        with patch.object(self.exchange, "serve", side_effect=KeyboardInterrupt()), patch.object(
                self.exchange, "stop", side_effect=SystemExit()) as stopping:
            with self.assertRaises(KeyboardInterrupt):
                self.owner.serve_transfer(self.owner._controller)
        stopping.assert_called_once_with()
        self.assertTrue(self.owner._denied)
        self.assertIsNone(self.owner._stop_receipt)

    def test_reentry_during_reservation_burns_handoff_without_releasing_registration(self):
        controller = self.prepare()
        owner = self.owner
        entropy = manager_status.secrets.token_hex
        attempts = []

        def reserve(n):
            if owner._published is not None:
                attempts.append(n)
                with self.assertRaises(_StatusRefused):
                    owner.finish_invocation(owner._snapshot.cell)
            return entropy(n)

        with patch.object(manager_status.secrets, "token_hex", reserve):
            with self.assertRaises(_StatusRefused):
                controller.run(())
        self.assertEqual(attempts, [32])
        self.assertFalse(controller._accepted)
        self.assertIsNone(owner._handback)
        self.assertIsNotNone(owner._hold)
        self.assertIs(owner._slot.registration, owner._ack)

    def test_crossed_publication_retains_the_slot_even_after_successful_send(self):
        controller = self.prepare()
        owner = self.owner
        publish = owner.publish
        sent = []

        def cross(binding, pair):
            sent.append((pair.client.fileno(), owner._fence.locked()))
            return publish(replace(binding), pair)

        owner.publish = cross
        with self.assertRaises(_StatusRefused):
            controller.run(())
        self.assertEqual(sent, [(-1, True)])
        self.assertNotIn("retire", self.status.events)
        self.assertIs(owner._slot.registration, owner._ack)
        self.assertIsNone(owner._published)
        self.assertTrue(owner._denied)
        self.assertIsNone(owner._closed_control)
        self.assertIs(owner._uncertain[0], acquisition._IssuerDisposition.PUBLISH_UNCERTAIN)

    def test_receipt_during_send_uses_original_reader_and_remains_provisional(self):
        self.check_join()
        self.assertEqual(self.lookups, [(False, True, self.client._cutoff)])
        self.assertEqual(len(self.matches), 1)
        report = self.owner._issuer_report
        self.assertIs(report.pending, self.pending)
        self.assertEqual(report.report.received, self.pending.presend_ns)
        self.assertLess(report.report.received, self.pending.sent_ns)

    def test_corrupted_or_late_rpc_witness_has_no_ready_comparison(self):
        for fault in ("lost", "truncated", "object", "order", "padded", "too_big", "old", "new", "regressed",
                      "future", "expired", "extended", "bool", "spent", "pins", "query", "digest", "changed",
                      "withdrawn", "revoked", "crossed", "policy", "reentered", "lost_after_send",
                      "budget", "handoff", "drift"):
            with self.subTest(fault=fault):
                self.lookups.clear()
                self.fault = fault
                self.check_join()
                self.assertFalse(self.matches)
                self.assertEqual(len(self.lookups), 1)
                self.assertTrue(self.owner._denied)
                self.assertFalse(self.owner._fence.locked())

    def test_absent_channel_refuses_before_any_spend(self):
        self.fault = "absent"
        with self.assertRaises(_StatusRefused):
            self.prepare().run(())
        self.assertEqual(self.owner._phase, "MATCHING")
        self.assertIsNone(self.owner._spent_receipt)
        self.assertIsNone(self.owner._spend_ack)
        self.assertFalse(self.lookups)
        self.assertIsNone(self.status.server._confirmation)

    def test_expiry_at_final_local_comparison_check_is_late(self):
        self.fault = "after"
        self.check_join()
        self.assertEqual(len(self.lookups), 1)
        self.assertFalse(self.matches)

    def test_no_second_report_or_second_comparison_after_provisional_stop(self):
        self.check_join()
        for call, args in ((self.owner.foreground_inputs, (self.exchange, self.pending)),
                           (self.owner.fetch_retirement, (self.exchange, self.pending, self.now))):
            with self.assertRaises(_StatusRefused):
                call(*args)
        self.assertEqual(len(self.lookups), 1)


class CreatorIssuerReportTests(fixture._ClientIssuerReadyJoin, unittest.TestCase):
    """Use the real creator and authenticated status exchange, with injected platform and transport."""

    install_transfer = IssuerReportTests.install_transfer
    reply = IssuerReportTests.reply
    lookup = IssuerReportTests.lookup
    record_spend = IssuerReportTests.record_spend

    def _self_issuer_policy(self, native):
        observed = super()._self_issuer_policy(native)
        generation, _, _ = _status_generation()
        return replace(observed, issuer_identity_sha256=generation.installation.policy.issuer_identity_sha256,
                       policy_sha256=generation.installation.policy_sha256)

    def setUp(self):
        super().setUp()
        self.parked, self.ready_sent = Event(), Event()
        poll, send = acquisition._ControlNative.poll_once, acquisition._ControlNative.send_record

        # The issuer's READY wait briefly takes the shared fence on every poll, and the status transport double
        # asserts that fence is free. Park the issuer in its first READY poll, outside the fence, until the
        # client's READY is sent, so the client's status queries never meet an issuer step.
        def parked_poll(native, watched, timeout):
            if (current_thread() is self.issuer and self.exchange is not None and self.exchange._ready_started
                    and not self.parked.is_set()):
                self.parked.set()
                self.assertTrue(self.ready_sent.wait(5))
            return poll(native, watched, timeout)

        def ready_send(native, fd, raw):
            sent = send(native, fd, raw)
            if current_thread() is not self.issuer and json.loads(raw).get("kind") == "ready":
                self.ready_sent.set()
            return sent

        self.enterContext(patch.object(acquisition._ControlNative, "poll_once", parked_poll))
        self.enterContext(patch.object(acquisition._ControlNative, "send_record", ready_send))

    def client(self, *args):
        bootstrap = super().client(*args)
        self.registration.foreground_scope = self.retired
        return bootstrap

    def retired(self, confirmation, retirement, cutoff):
        self.assertTrue(self.parked.wait(5))
        bridge = self.adopting[-1]
        self.reports.append((confirmation, retirement, cutoff, bridge._condition._is_owned(),
                             bridge._inspection.locked(), bridge._creator_retirement))
        h = self.status
        for stage in ("guarded", "guarded", "post_grant"):
            h.client.query(stage, cutoff)
        h._retire_role("DATA")
        h.client._transport = self.reply
        return h.client.report_retirement(confirmation, retirement, cutoff)

    def serve(self, inputs):
        self.fault = ""
        self.lookups = []
        try:
            controller = IssuerReportTests.prepare(self)
            h = self.status
            read = h.ingress.read_once

            def read_once(match, limit):
                fixture.select.select([match.control], [], [], 5)
                self.request = match.control.recv(1025)
                return read(match, limit)
            h.ingress.read_once = read_once
            h.os.now = self.clock
            self.ingress.set()
            controller.run(())
            self.ticking = True
            self.owner.serve_transfer(controller)
        except BaseException as error:
            self.served = error
        finally:
            self.ingress.set()
            if self.exchange is not None:
                self.exchange.stop()

    def test_real_creator_status_exchange_original_reader_provisional_stop(self):
        settled = self.join(None)
        self.assert_refused_join(settled)
        consumed = json.loads(self.wire("consumed"))
        fixture.DesktopClientIssuerReadyJoinTests.assert_creator_report(self, settled[0], consumed)
        self.assertEqual(self.compared, [(self.wire("ready"), json.loads(self.wire("ready")))])
        self.assertEqual(len(self.lookups), 1)
        self.assertEqual(self.lookups[0][:2], (False, True))
        self.assertEqual(self.owner._issuer_report.report.digest, json.loads(
            self.wire("ready"))["client_data_retirement_sha256"])


class EnrolledReportTests(unittest.TestCase):
    def test_crossed_manager_policy_must_prevent_original_release(self):
        desktop = _DesktopHarness()
        h = desktop.u2
        desktop.kernel = _DesktopKernel(h)
        desktop.kernel.foreground_policy = object()
        h.supervisor = desktop_manager._ChildSupervisor(h.g, h.snapshot, desktop.kernel)
        desktop.accept()
        desktop.drive()
        self.assertNotIn("release", desktop.kernel.calls)
        self.assertIsNone(h.slot.released)

    def test_status_registration_precedes_child_sample(self):
        d = ForegroundPolicyTests.desktop()
        h = d.u2
        h.during_release = h.round_trip
        d.drive()
        self.assertNotIn("no-issuer-connection", h.events)
        self.assertIsNone(h.supervisor.status_owner)
        d = ForegroundPolicyTests.desktop()
        h = d.u2

        def late():
            h.round_trip()
            h.supervisor.retain_status(h.server)

        h.during_release = late
        with self.assertRaises(_StatusRefused):
            d.drive()
        self.assertIsNone(h.supervisor.status_owner)

    def exercise(self, operation):
        case = DesktopConfirmationTests()
        case.setUp()
        d = ForegroundPolicyTests.desktop()
        h = d.u2
        case.d, case.h = d, h
        h.os.control_peer_digest = case.peer_digest
        h.ingress.take_registered = case.take
        h.ingress.read_once = case.read_once
        original = h.ledger.allocate
        results = []

        def spent(command, cutoff):
            self.assertFalse(h.slot.fence.locked())
            for stage in ("guarded", "guarded", "post_grant"):
                self.assertEqual(h.client.query(stage, 500), h.arm)
            self.assertIs(h.supervisor.status_owner, h.server)
            self.assertIs(h.supervisor.status_connection, h.os.connection)
            h._retire_role("DATA")
            h.os.roles.clear()
            observation = manager_status._retired_query("cc" * 32, "bb" * 32)
            frames = []

            def send(reply, until):
                self.assertFalse(h.slot.fence.locked())
                frames.append(reply)
                return len(reply)

            h.server.exchange(h.os.connection, observation, send=send, cutoff=500)
            self.assertEqual(len(frames), 1)
            operation(h, observation, frames[0])
            self.assertNotIn("DATA", h.os.roles)
            results.append(True)
            return original(command, cutoff)

        h.ledger.allocate = spent
        case.drive()
        self.assertEqual(results, [True])

    def test_get_original_report_exactly_once_while_creator_held(self):
        def fetch(h, request, reply):
            wire = h.supervisor.retirement_record(500)
            self.assertEqual(json.loads(wire)[:6], [
                h.ledger._enrollment.pins, "aa" * 32, h.ledger._lineage.digest,
                "77" * 32, "bb" * 32, json.loads(reply)["terms"]["retirement_query_sha256"]])
            with self.assertRaises(_StatusRefused):
                h.supervisor.retirement_record(500)
            self.assertTrue(h.server._closed)
        self.exercise(fetch)

    def test_bad_handoff_retains_first_report_for_settlement_only(self):
        for fault in ("pin", "expiry", "connection", "lost"):
            def fetch(h, request, reply):
                supervisor = h.supervisor
                first = h.server._reported
                if fault == "pin":
                    supervisor.creation = copy(supervisor.creation)
                if fault == "connection":
                    supervisor.status_connection = object()
                if fault == "lost":
                    original = h.server.take_report

                    def lost(*args):
                        original(*args)
                        raise KeyboardInterrupt()

                    h.server.take_report = lost
                with self.assertRaises(KeyboardInterrupt if fault == "lost" else _StatusRefused):
                    supervisor.retirement_record(h.os.now() if fault == "expiry" else 500)
                self.assertTrue(h.server._closed)
                self.assertIs(h.server._reported, first)
            with self.subTest(fault=fault):
                self.exercise(fetch)


class DesktopManagerTests(unittest.TestCase):
    def test_original_status_and_foreground_retained_after_entry_retirement(self):
        d = _DesktopHarness()
        d.accept()
        d.drive()
        h = d.u2
        self.assertEqual(h.events, ["held", "armed", "observed", "no-issuer-connection", "reconcile", "retire"])
        self.assertEqual(len(h.replies), 3)
        self.assertIs(h.slot.winner, h.ledger)
        self.assertTrue(h.ledger._finished and h.ledger._denied)
        self.assertIs(d.session.registration, h.ledger._ack)
        d.session.registration.verify(h.supervisor.child)
        content = b"oc-sandbox | Workspace: A%20B%25%7C | Mode: Full | Providers: all eligible subscriptions"
        packet = b"\x01\x02" + d.challenge + len(content).to_bytes(2, "big") + content
        self.assertEqual(d.outbound, [packet])
        self.assertEqual(d.received, [(3, 1000), (66, 1000)])
        display = h.ledger._seal.display
        self.assertIs(display, d.link.display)
        self.assertEqual(display.render_sha256, sha256(packet).hexdigest())
        self.assertEqual(display.input_epoch_sha256, d.epoch)
        self.assertEqual(display.intent_record, encode_ordinary_launch_intent(parse_ordinary_launch_args(())))
        with self.assertRaises(_StatusRefused):
            d.link.confirm(None, None, None, None, None, None)
        with self.assertRaises(_StatusRefused):
            d.accept()
        d.drive()
        self.assertEqual(len(d.outbound), 1)
        self.assertEqual(h.events.count("retire"), 1)

    def test_exact_start_and_no_second_record(self):
        for frames in (["bad"], [b"\x01\x01"], [b"\x01\x01\x00\x00"], [b"\x01\x02\x00"],
                       [bytearray(_DesktopHarness.start)], [_DesktopHarness.start] * 2):
            d = _DesktopHarness()
            d.frames = frames
            with self.assertRaises(_StatusRefused):
                d.accept()
            self.assertEqual(d.reserved.phase, "pending")
            self.assertFalse(d.outbound or d.u2.events)

    def test_display_grammar_and_exact_boundaries(self):
        escape = desktop_manager._escape
        self.assertEqual(escape("A.\u00e9-_:~/%|"), b"A.%C3%A9-_%3A%7E%2F%25%7C")
        self.assertNotEqual(escape("e\u0301"), escape("\u00e9"))
        for size in (1, 4019):
            d = _DesktopHarness()
            d.labels["workspace"] = "a" * size
            d.accept()
            d.drive()
            self.assertEqual(len(d.outbound[0]), size + 113)
        for value in (None, b"a", "", "a" * 4020, " " * 1340, "\x00", "\x7f", "\n", "\u202e",
                      "\u2028", "\u2029", "\ud800"):
            with self.assertRaises(_StatusRefused):
                escape(value)

    def test_ambiguous_workspace_changed_scope_or_invalid_randomness(self):
        for field, bad in (("labels", {"workspace": "a", "b": "a"}), ("labels", {}),
                           ("mode", "mini"), ("provider_filter", "google"),
                           ("effective_policy_sha256", "ab" * 32), ("challenge", bytes(32)),
                           ("challenge", b"a" * 31), ("challenge", bytearray(32))):
            d = _DesktopHarness()
            setattr(d, field, bad)
            d.accept()
            d.drive()
            self.assertFalse(d.outbound)
            self.assert_burned(d)

    def assert_burned(self, d):
        h = d.u2
        self.assertIs(h.slot.winner, h.ledger)
        self.assertEqual(h.events, ["reconcile", "retire"])
        self.assertIsNone(d.session.registration)
        self.assertIsNone(h.ledger._seal)
        self.assertTrue(h.ledger._finished and h.ledger._denied)

    def test_wrong_challenge_digest_epoch_or_duplicate(self):
        def inject(raw, cutoff):
            sent = original(raw, cutoff)
            change(d.frames)
            return sent

        for change in (lambda q: q.append(q[0]), lambda q: q.__setitem__(0, q[0][:-1]),
                       lambda q: q.__setitem__(0, bytearray(q[0])),
                       lambda q: q.__setitem__(0, b"\x01\x04" + q[0][2:]),
                       lambda q: q.__setitem__(0, q[0][:2] + b"X" * 32 + q[0][34:]),
                       lambda q: q.__setitem__(0, q[0][:34] + sha256(d.outbound[0][36:]).digest()),
                       lambda q: setattr(d, "epoch", "00" * 32)):
            d = _DesktopHarness()
            original, d.send = d.send, inject
            d.accept()
            d.drive()
            self.assert_burned(d)

    def test_expiration_rollback_or_peer_loss_across_io(self):
        for hook in ("fresh_challenge", "send", "receive", "take_input_epoch"):
            for issue in (1000, 109, None):
                d = _DesktopHarness()
                d.accept()
                original = getattr(d, hook)

                def invalidate(*args):
                    result = original(*args)
                    if issue is None:
                        d.live = False
                    else:
                        d.u2.os.clock = issue
                    return result

                setattr(d, hook, invalidate)
                d.drive()
                self.assert_burned(d)

    def test_short_write_interrupt_and_prequeued_input(self):
        d = _DesktopHarness()
        d.accept()
        d.send = Mock(return_value=1)
        d.drive()
        self.assert_burned(d)
        d = _DesktopHarness()
        d.accept()
        d.send = Mock(side_effect=KeyboardInterrupt())
        d.drive(KeyboardInterrupt)
        self.assert_burned(d)
        d = _DesktopHarness()
        d.accept()
        d.frames.append(b"\x01\x03" + bytes(64))
        d.drive()
        self.assertFalse(d.u2.events or d.outbound)

    def test_crossed_original_rejected(self):
        d = _DesktopHarness()
        d.accept()
        with self.assertRaises(_StatusRefused):
            desktop_manager._RetainedForeground(_DesktopHarness(), d.u2.ledger)
        with self.assertRaises(_StatusRefused):
            desktop_manager._RetainedForeground(d.link, d.u2.ledger)
        d.link.start = b""
        d.drive()
        self.assertFalse(d.u2.events or d.outbound)

    def test_normal_entry_return_cannot_complete_desktop(self):
        d = _DesktopHarness()
        d.accept()
        with patch.object(d.session.controller, "run", return_value=None):
            d.drive()
        self.assertTrue(d.u2.ledger._denied)
        self.assertFalse(d.outbound)

    def test_first_reader_and_single_foreground(self):
        d = _DesktopHarness()
        d.accept()
        with ThreadPoolExecutor(max_workers=1) as pool:
            with self.assertRaises(_StatusRefused):
                pool.submit(d.session._run_enrolled_invocation).result()
        self.assertEqual(d.link.phase, "started")
        d.drive()
        self.assertEqual(len(d.outbound), 1)

    def _retiring(self):
        d = _DesktopHarness()
        d.accept()
        d.drive()
        h = d.u2
        child = h.supervisor.child
        h.os.clock = 130
        d.reap = desktop_manager._ChildReap(child, child.creation_handle, h.arm, h.arm.child_pidfs, 118)
        d.release = manager_status._WithdrawnRegistration(h.snapshot.cell, h.ledger._ack, h.arm, 120)

        def witness(name, cell):
            self.assertIs(cell, d.session.cell)
            self.assertFalse(h.slot.fence.locked())
            return getattr(d, name)

        h.supervisor.reaped_child = lambda cell: witness("reap", cell)
        h.ingress.withdrawn_registration = lambda cell: witness("release", cell)
        return d

    def test_retirement_of_original_entry_is_not_final_settlement(self):
        d = _supervised_desktop()
        d.drive()
        d.u2.os.clock = 130
        with patch.object(acquisition, "_boottime", d.u2.os.now):
            d.session.retain_entry_retirement()
            with self.assertRaises(_StatusRefused):
                d.session.retain_entry_retirement()
        h = d.u2
        self.assertEqual(d.session.retirement, (h.supervisor.reap, h.slot.withdrawal))
        self.assertEqual(h.slot.withdrawal.released_ns, 130)
        self.assertIs(h.slot.withdrawal.registration, h.ledger._ack)
        self.assertIsNone(h.slot.registration)
        self.assertIs(h.slot.released, h.ledger._ack)
        self.assertEqual(d.kernel.calls, ["create", "pin", "pin", "consume", "pin", "release",
                                          "stop", "pin", "wait"])
        self.assertIsNone(d.session.final_disposition)
        self.assertEqual(d.link.phase, "entry-retired")
        self.assertIs(d.reserved, d.link)
        self.assertEqual(len(d.outbound), 1)
        self.assertIs(d.u2.slot.winner, d.u2.ledger)

    def test_no_retirement_from_partial_or_crossed_evidence(self):
        for changes in (None, {"reaped_ns": 131}, {"reaped_ns": 109}, {"pidfs": (3, 10)},
                        {"child": object()}, {"creation": acquisition._CreationHandle()}, {"arm": object()}):
            d = _supervised_desktop()
            d.drive()
            supervisor = d.u2.supervisor
            old = supervisor.reap
            supervisor.reap = True if changes is None else replace(old, **changes)
            with patch.object(acquisition, "_boottime", d.u2.os.now):
                with self.assertRaises(_StatusRefused):
                    d.session.retain_entry_retirement()
                supervisor.reap = old
                with self.assertRaises(_StatusRefused):
                    d.session.retain_entry_retirement()
            self.assertIsNone(d.session.final_disposition)
            self.assertIsNone(d.session.retirement)
            self.assertIsNone(d.u2.slot.withdrawal)
            self.assertIs(d.reserved, d.link)
            self.assertEqual(len(d.outbound), 1)

    def test_one_original_deadline_and_no_clock_reset_at_dispatch(self):
        d = _DesktopHarness()
        d.snapshot = replace(d.snapshot, authority_expiry_ns=6_000_000_000)
        d.accept()
        d.drive()
        self.assertEqual(d.received, [(3, 5_000_000_100), (66, 5_000_000_100)])
        d = _DesktopHarness()
        original = d.receive

        def take_start(size, limit):
            result = original(size, limit)
            d.u2.os.clock = 140
            return result

        d.receive = take_start
        d.accept()
        d.drive()
        self.assertFalse(d.u2.events or d.outbound)
        self.assertIsNone(d.u2.slot.winner)
        self.assertTrue(d.u2.ledger._denied)

    def test_refuse_duplicate_while_original_is_held(self):
        d = _DesktopHarness()
        d.accept()
        original = d.send

        def contend(raw, cutoff):
            with self.assertRaises(_StatusRefused):
                desktop_manager._accept_desktop(d, d)
            with self.assertRaises(_StatusRefused):
                d.session._run_enrolled_invocation()
            with self.assertRaises(_StatusRefused):
                d.link.acknowledge(d.snapshot, b"", cutoff)
            return original(raw, cutoff)

        d.send = contend
        d.drive()
        self.assertEqual(d.u2.events.count("armed"), 1)
        self.assertEqual(len(d.outbound), 1)
        self.assertIs(d.reserved, d.link)


class DesktopRetirementTests(unittest.TestCase):
    def test_plausible_callback_pair_cannot_replace_owner_records(self):
        trial = DesktopManagerTests()._retiring()
        with patch.object(acquisition, "_boottime", trial.u2.os.now):
            with self.assertRaises(_StatusRefused):
                trial.session.retain_entry_retirement()
        self.assertIsNone(trial.session.retirement)
        self.assertIsNone(trial.session.final_disposition)

    def assert_held(self, d):
        with patch.object(acquisition, "_boottime", d.u2.os.now):
            with self.assertRaises(_StatusRefused):
                d.session.retain_entry_retirement()
        self.assertIsNone(d.session.retirement)
        self.assertIsNone(d.session.final_disposition)
        self.assertIsNone(d.u2.slot.withdrawal)
        self.assertIs(d.reserved, d.link)
        self.assertEqual(len(d.outbound), 1)

    def test_terminal_wait_results_do_not_select_the_outcome(self):
        for code, value in ((os.CLD_EXITED, 64), (os.CLD_KILLED, 15), (os.CLD_DUMPED, 6)):
            d = _supervised_desktop()
            h = d.u2
            d.kernel.wait_result = os.waitid_result((42, h.os.child.uid, int(signal.SIGCHLD), value, code))
            d.drive()
            with patch.object(acquisition, "_boottime", h.os.now):
                d.session.retain_entry_retirement()
                self.assertFalse(h.ledger.cell_current(h.snapshot.cell))
            self.assertEqual(d.session.retirement, (h.supervisor.reap, h.slot.withdrawal))
            self.assertIsNone(d.session.final_disposition)
            self.assertIsNone(h.slot.registration)
            self.assertIs(d.reserved, d.link)
            self.assertEqual(len(d.outbound), 1)
            with self.assertRaises(_StatusRefused):
                h.supervisor.retire(h.snapshot.cell, h.supervisor.child, 118, 1000)
            self.assertEqual(d.kernel.calls.count("wait"), 1)

    def test_no_registration_advance_on_bad_display(self):
        d = _supervised_desktop()
        d.epoch = "00" * 32
        d.drive()
        self.assertFalse(d.kernel.calls)
        self.assertIsNone(d.u2.slot.registration)
        self.assert_held(d)

    def test_ambiguous_waits_and_nonterminal_notifications_do_not_retire(self):
        original = (42, 30, int(signal.SIGCHLD), 0, os.CLD_EXITED)
        cases = [None, True, original]
        for column, value in ((0, 0), (0, 43), (0, True), (1, 31), (2, 1), (3, 256),
                              (4, os.CLD_STOPPED), (4, os.CLD_CONTINUED), (4, os.CLD_KILLED)):
            fields = list(original)
            fields[column] = value
            cases.append(os.waitid_result(tuple(fields)))
        for result in cases:
            d = _supervised_desktop()
            d.kernel.wait_result = result
            d.drive()
            self.assertEqual(d.kernel.calls.count("wait"), 1)
            self.assertIsNone(d.u2.supervisor.reap)
            self.assertIs(d.u2.slot.registration, d.u2.ledger._ack)
            self.assert_held(d)

    def test_lost_operation_return_never_retries_or_publishes(self):
        for name in ("create", "consume_registration", "release", "stop", "waitid"):
            d = _supervised_desktop()
            original = getattr(d.kernel, name)

            def lose(*args):
                original(*args)
                raise OSError()

            setattr(d.kernel, name, lose)
            d.drive()
            self.assertEqual(d.kernel.calls.count("stop"), 1)
            self.assertEqual(d.kernel.calls.count("wait"), int(name == "waitid"))
            self.assertIsNone(d.u2.supervisor.reap)
            self.assert_held(d)

    def test_replaced_creation_before_reap_never_waits(self):
        d = _supervised_desktop()
        original = d.kernel.pinned_creation

        def swapped(fd):
            record = original(fd)
            return replace(record) if "stop" in d.kernel.calls else record

        d.kernel.pinned_creation = swapped
        d.drive()
        self.assertNotIn("wait", d.kernel.calls)
        self.assert_held(d)

    def test_copied_ack_cannot_release_or_withdraw(self):
        d = _supervised_desktop()
        d.kernel.consume_registration = lambda creation, child, ack, cutoff: d.u2.ledger.consume_registration(
            child, replace(ack))
        d.drive()
        self.assertNotIn("release", d.kernel.calls)
        self.assertIsNone(d.u2.slot.released)
        self.assert_held(d)

    def test_precise_registration_and_original_clock_required(self):
        for alter in (
                lambda d, h: setattr(h.slot, "registration", replace(h.ledger._ack)),
                lambda d, h: setattr(d.session, "cell", acquisition._InvocationCell()),
                lambda d, h: setattr(h.slot, "released", None),
                lambda d, h: setattr(h.supervisor, "reap", replace(h.supervisor.reap, arm=replace(h.arm))),
                lambda d, h: setattr(h.supervisor, "reap", replace(h.supervisor.reap, child=replace(h.supervisor.child))),
                lambda d, h: setattr(h.ledger, "_phase", "MATCHING"),
                lambda d, h: setattr(h.ledger, "_match", object()),
                lambda d, h: setattr(h.slot, "winner", object()),
                lambda d, h: setattr(h.os, "clock", 117),
                lambda d, h: setattr(h.os, "clock", 1000),
                lambda d, h: setattr(h.ledger, "_retired", False)):
            d = _supervised_desktop()
            d.drive()
            alter(d, d.u2)
            self.assert_held(d)

    def test_no_second_wait_after_primary_interruption(self):
        d = _supervised_desktop()
        first = KeyboardInterrupt()
        d.u2.ingress.take_registered = Mock(side_effect=first)
        d.kernel.waitid = Mock(side_effect=SystemExit())
        with patch.object(acquisition, "_boottime", d.u2.os.now), self.assertRaises(KeyboardInterrupt) as caught:
            d.session._run_enrolled_invocation()
        self.assertIs(caught.exception, first)
        self.assert_held(d)
        d.kernel.waitid.assert_called_once()

    def test_ingress_reconciliation_failure_holds_even_after_reap(self):
        for missed in (False, None, 1, OSError()):
            d = _supervised_desktop()
            d.u2.ingress.reconcile = Mock(side_effect=[missed])
            d.drive()
            self.assertIsNotNone(d.u2.supervisor.reap)
            self.assert_held(d)

    def test_missing_take_return_cannot_hide_a_registered_candidate(self):
        d = _supervised_desktop()
        h = d.u2

        def lost(*args):
            h.ingress.candidate = object()
            raise OSError()

        h.ingress.take_registered = lost
        d.drive()
        self.assertIn("reconcile", h.events)
        self.assertIsNotNone(h.supervisor.reap)
        self.assert_held(d)

    def test_foreground_driver_retains_the_original_pair_and_refuses_reuse(self):
        d = _supervised_desktop()
        h = d.u2
        with patch.object(acquisition, "_boottime", h.os.now):
            for _ in range(2):
                with self.assertRaises(_StatusRefused) as caught:
                    d.session.run()
                self.assertIsNone(caught.exception.__context__)
        self.assertEqual(d.link.phase, "entry-retired")
        self.assertIsNotNone(h.slot.withdrawal)
        self.assertEqual(d.session.retirement, (h.supervisor.reap, h.slot.withdrawal))
        self.assertEqual(d.kernel.calls.count("wait"), 1)
        self.assertIsNone(d.session.final_disposition)
        self.assertIs(d.reserved, d.link)
        self.assertEqual(len(d.outbound), 1)

    def test_foreground_driver_preserves_primary_control(self):
        d = _supervised_desktop()
        h = d.u2
        first = KeyboardInterrupt()
        h.ingress.take_registered = Mock(side_effect=first)
        h.ingress.reconcile = Mock(side_effect=SystemExit())
        with patch.object(acquisition, "_boottime", h.os.now), self.assertRaises(KeyboardInterrupt) as caught:
            d.session.run()
        self.assertIs(caught.exception, first)
        self.assertIsNotNone(h.supervisor.reap)
        self.assert_held(d)

    def test_unconfirmed_candidate_absence_never_skips_cleanup(self):
        for change in ("missing", "new", "cleared"):
            d = _supervised_desktop()
            h = d.u2
            if change == "missing":
                del h.ingress.candidate
            elif change == "new":
                h.ingress.reconcile = Mock(side_effect=lambda cell: setattr(h.ingress, "candidate", object()) or True)
            else:
                h.ingress.candidate = object()
                h.ingress.reconcile = Mock(side_effect=lambda cell: setattr(h.ingress, "candidate", None) or True)
            h.ingress.reconcile = Mock(wraps=h.ingress.reconcile)
            d.drive()
            h.ingress.reconcile.assert_called_once_with(h.snapshot.cell)
            self.assertIsNotNone(h.supervisor.reap)
            self.assert_held(d)

    def test_deny_interruption_cannot_replace_primary_or_enable_retirement(self):
        d = _supervised_desktop()
        h = d.u2
        first = KeyboardInterrupt()
        d.empty = Mock(side_effect=first)
        h.ledger.deny = Mock(side_effect=SystemExit())
        with patch.object(acquisition, "_boottime", h.os.now), self.assertRaises(KeyboardInterrupt) as caught:
            d.session.run()
        self.assertIs(caught.exception, first)
        h.ledger.deny.assert_called_once_with(h.snapshot.cell)
        self.assertIsNone(h.slot.withdrawal)
        self.assertIsNone(d.session.retirement)
        self.assertIsNone(d.session.final_disposition)
        self.assertIs(d.reserved, d.link)
        self.assertFalse(d.outbound or d.kernel.calls)


def _unmatched_desktop():
    d = _supervised_desktop()
    h = d.u2
    d.closed = []
    h.ingress.take_registered = lambda *_: None
    prior = h.during_release

    def attach():
        prior()
        h.supervisor.retain_status(h.server)

    h.during_release = attach

    def close(name, owned, expected):
        h.assertFalse(h.slot.fence.locked())
        h.assertIs(owned, expected)
        d.closed.append(name)

    h.os.close_status = lambda connection: close("status", connection, h.os.connection)
    d.kernel.close_creation = lambda creation: close("creation", creation, d.kernel.creation)
    d.close = lambda: close("desktop", d.link.peer, d)
    present = d.send

    def write(raw, cutoff):
        if raw.startswith(b"\x01\x02"):
            return present(raw, cutoff)
        h.assertFalse(h.slot.fence.locked())
        h.assertEqual(d.closed, ["status", "creation"])
        h.assertEqual(cutoff, 1000)
        d.outbound.append(raw)
        return len(raw)

    d.send = write
    return d


class DesktopFinishTests(unittest.TestCase):
    def drive(self, d, error=_StatusRefused):
        with patch.object(acquisition, "_boottime", d.u2.os.now), self.assertRaises(error) as caught:
            d.session.run()
        self.assertFalse(d.u2.errors)
        self.assertFalse(d.u2.slot.fence.locked())
        return caught.exception

    def test_original_unmatched_refusal_settles_only_after_manager_reply(self):
        d = _unmatched_desktop()
        self.drive(d)
        self.assertEqual(d.closed, ["status", "creation", "desktop"])
        self.assertEqual(d.outbound[1:], [b"\x01\x04\x40"])
        self.assertEqual(d.link.phase, "finished")
        self.assertIs(d.session.finished.disposition, d.session.final_disposition)
        self.assertIs(d.session.final_disposition.withdrawal, d.u2.slot.withdrawal)
        self.assertIs(d.session.final_disposition.reap, d.u2.supervisor.reap)
        self.assertTrue(d.session.finished.delivered)
        self.assertIsNone(d.u2.server._connection)
        self.assertTrue(d.u2.ledger._denied)
        self.assertEqual(d.kernel.calls.count("wait"), 1)
        self.drive(d)
        self.assertEqual(len(d.outbound), 2)
        self.assertEqual(len(d.closed), 3)

    def test_definite_non_delivery_is_settled_separately(self):
        d = _unmatched_desktop()
        d.u2.ingress.take_registered = lambda *_: setattr(d, "live", False)
        self.drive(d)
        self.assertFalse(d.session.finished.delivered)
        self.assertEqual(len(d.outbound), 1)
        self.assertEqual(d.closed, ["status", "creation", "desktop"])

    def test_lost_or_ambiguous_completion_holds_even_after_send(self):
        real = desktop_manager._finish_desktop
        for result in ("lost", "copied", "stale", "revoked", "crossed", "candidate"):
            d = _unmatched_desktop()
            h = d.u2

            def intercept(link, decision):
                self.assertFalse(h.slot.fence.locked())
                receipt = real(link, decision)
                if result == "lost":
                    raise OSError()
                if result == "copied":
                    return replace(receipt)
                if result == "stale":
                    h.os.clock = 1000
                elif result == "revoked":
                    h.os.revoked = True
                elif result == "crossed":
                    h.slot.withdrawal = replace(h.slot.withdrawal)
                else:
                    h.ledger._ingress.candidate = object()
                return receipt

            with patch.object(desktop_manager, "_finish_desktop", intercept):
                self.drive(d)
            self.assertIsNone(d.session.finished)
            self.assertIsNotNone(d.session.final_disposition)
            self.assertIs(d.reserved, d.link)
            with self.assertRaises(_StatusRefused):
                real(d.link, d.session.final_disposition)
            self.drive(d)
            self.assertEqual(d.outbound[1:], [b"\x01\x04\x40"])
            self.assertEqual(d.closed.count("desktop"), 1)

    def test_creation_or_status_close_loss_keeps_unsettled(self):
        for which in ("creation", "status"):
            d = _unmatched_desktop()
            h = d.u2
            target = d.kernel if which == "creation" else h.os
            name = "close_" + which
            close = getattr(target, name)

            def lost(resource):
                close(resource)
                raise OSError()

            setattr(target, name, lost)
            self.drive(d)
            self.assertEqual(d.closed, ["status", "creation"])
            self.assertIsNone(d.session.final_disposition)
            self.assertIsNone(d.session.finished)
            self.assertEqual(len(d.outbound), 1)
            with self.assertRaises(_StatusRefused):
                h.supervisor.dispose_unmatched(h.ledger, h.slot.withdrawal)

    def test_first_close_interruption_preserved_and_other_close_attempted(self):
        d = _unmatched_desktop()
        first = KeyboardInterrupt()
        d.u2.os.close_status = Mock(side_effect=first)
        d.kernel.close_creation = Mock(side_effect=SystemExit())
        self.assertIs(self.drive(d, KeyboardInterrupt), first)
        d.kernel.close_creation.assert_called_once_with(d.kernel.creation)
        self.assertIsNone(d.session.final_disposition)

    def test_original_status_required_and_no_clock_restart_at_cleanup(self):
        for mutate in (
                lambda d, h: setattr(h.server, "_querying", True),
                lambda d, h: setattr(h.server, "_confirmation", ("aa" * 32, "33" * 32, "44" * 32)),
                lambda d, h: setattr(h.server, "_staged", object()),
                lambda d, h: setattr(h.server, "_spend", object()),
                lambda d, h: setattr(h.server, "_connection", object()),
                lambda d, h: setattr(h.server, "_version", 2),
                lambda d, h: setattr(h.os, "version", 2),
                lambda d, h: setattr(h.os, "clock", 117),
                lambda d, h: setattr(h.os, "clock", 1000),
                lambda d, h: setattr(h.os, "effective_policy_sha256", "11" * 32),
                lambda d, h: setattr(d.session.controller, "_transfer", object())):
            d = _unmatched_desktop()
            h = d.u2
            dispose = h.supervisor.dispose_unmatched

            def before(*args):
                mutate(d, h)
                dispose(*args)

            h.supervisor.dispose_unmatched = before
            self.drive(d)
            self.assertIsNotNone(h.slot.withdrawal)
            self.assertIsNone(d.session.final_disposition)
            self.assertEqual(len(d.outbound), 1)

    def test_missing_or_crossed_status_never_releases(self):
        d = _unmatched_desktop()
        d.u2.during_release = d.u2.round_trip
        self.drive(d)
        self.assertIsNone(d.session.final_disposition)
        self.assertEqual(d.closed, ["creation"])

    def test_manager_rechecks_after_commit_and_before_send(self):
        real = desktop_manager._finish_desktop
        for mutate in (
                lambda d, h: d.frames.append(b"extra"),
                lambda d, h: setattr(d.link, "peer", object()),
                lambda d, h: setattr(h.os, "clock", 117),
                lambda d, h: setattr(h.os, "clock", 1000),
                lambda d, h: setattr(h.os, "revoked", True),
                lambda d, h: setattr(h.os, "version", 2),
                lambda d, h: setattr(h.supervisor, "reap", replace(h.supervisor.reap)),
                lambda d, h: setattr(d, "live", None),
                lambda d, h: setattr(h.ledger, "_generation", replace(h.g))):
            d = _unmatched_desktop()

            def before(link, decision):
                mutate(d, d.u2)
                return real(link, decision)

            with patch.object(desktop_manager, "_finish_desktop", before):
                self.drive(d)
            self.assertIsNotNone(d.session.final_disposition)
            self.assertIsNone(d.session.finished)
            self.assertEqual(len(d.outbound), 1)

    def test_partial_lost_or_interrupted_send_never_retries(self):
        for result in (True, 2, OSError(), KeyboardInterrupt()):
            d = _unmatched_desktop()
            write = d.send

            def send(raw, cutoff):
                size = write(raw, cutoff)
                if size != 3:
                    return size
                if isinstance(result, BaseException):
                    raise result
                return result

            d.send = send
            if isinstance(result, KeyboardInterrupt):
                d.close = Mock(side_effect=SystemExit())
                self.assertIs(self.drive(d, KeyboardInterrupt), result)
                d.close.assert_called_once_with()
            else:
                self.drive(d)
                self.assertEqual(d.closed.count("desktop"), 1)
            self.drive(d)
            self.assertIsNone(d.session.finished)
            self.assertEqual(len(d.outbound), 2)

    def test_crossed_private_operation_or_copied_decision_cannot_send(self):
        real = desktop_manager._finish_desktop
        for changed in ("association", "receipt", "foreign"):
            d = _unmatched_desktop()

            def intercept(link, decision):
                if changed == "association":
                    return real(_supervised_desktop().link, decision)
                if changed == "foreign":
                    with ThreadPoolExecutor(max_workers=1) as pool:
                        return pool.submit(real, link, decision).result()
                return real(link, replace(decision))

            with patch.object(desktop_manager, "_finish_desktop", intercept):
                self.drive(d)
            self.assertIsNone(d.session.finished)
            self.assertEqual(len(d.outbound), 1)
            self.assertEqual(d.closed, ["status", "creation"])

    def test_terminal_send_or_close_cannot_mask_invalidated_binding(self):
        for changed in ("extra", "revoke", "lost-close"):
            d = _unmatched_desktop()
            write, close = d.send, d.close

            def send(raw, cutoff):
                size = write(raw, cutoff)
                if size == 3:
                    if changed == "extra":
                        d.frames.append(b"extra")
                    if changed == "revoke":
                        d.u2.os.revoked = True
                return size

            def closing():
                close()
                if changed == "lost-close":
                    raise OSError()

            d.send, d.close = send, closing
            self.drive(d)
            self.drive(d)
            self.assertEqual(len(d.outbound), 2)
            self.assertEqual(d.closed.count("desktop"), 1)
            self.assertIsNone(d.link.reply)
            self.assertIsNone(d.session.finished)

    def test_lost_request_cannot_arrive_after_issuer_unwinds(self):
        d = _unmatched_desktop()
        with patch.object(desktop_manager, "_finish_desktop", side_effect=OSError()) as call:
            self.drive(d)
        self.assertIsNone(d.session.finished)
        self.assertIsNone(d.link.request)
        self.assertIs(d.reserved, d.link)
        with self.assertRaises(_StatusRefused):
            desktop_manager._finish_desktop(*call.call_args.args)
        self.assertEqual(len(d.outbound), 1)
        self.assertEqual(d.closed, ["status", "creation"])


class DesktopConfirmationTests(unittest.TestCase):
    """Exercise the enrolled controller with synthetic endpoints and no grant path."""

    def setUp(self):
        self.d = _supervised_desktop(getattr(self, "budget", None))
        h = self.d.u2
        self.h = h
        self.raw = acquisition._encode_wire(acquisition._BOOTSTRAP_REQUEST, {
            "version": 1, "request_nonce": "77" * 32,
            "intent_record": encode_ordinary_launch_intent(parse_ordinary_launch_args(())).decode("ascii"),
        })
        self.endpoint = SimpleNamespace()
        self.pin = acquisition._DescriptorPin(8, 101, 202, stat.S_IFSOCK)
        self.allocations = []
        self.reads = []
        self.client_limit = 500
        h.os.control_peer_digest = self.peer_digest
        h.ingress.take_registered = self.take
        h.ingress.read_once = self.read_once
        h.during_release = self.release
        self.reserve = h.ledger.allocate
        h.ledger.allocate = self.on_consumed

    def release(self):
        h = self.h
        self.assertEqual(h.client.check_generation(self.client_limit), h.arm)
        self.assertEqual(h.client.query("pre_connect", self.client_limit), h.arm)
        h.supervisor.retain_status(h.server)

    def take(self, cell, child, cutoff):
        h = self.h
        h.ingress.candidate = acquisition._RegisteredMatch(
            cell, child, self.endpoint, self.pin, "99" * 32, "aa" * 32, h.os.now())
        return h.ingress.candidate

    def read_once(self, match, cutoff):
        h = self.h
        self.assertEqual(h.client.query("post_control_auth", self.client_limit), h.arm)
        self.assertEqual(h.client.query("pre_send", self.client_limit, request=self.raw), h.arm)
        return self.raw

    def peer_digest(self, generation, arm, child):
        self.reads.append((generation, arm, child, self.h.slot.fence.locked()))
        return "99" * 32

    def on_consumed(self, command, cutoff):
        h = self.h
        h.client.query("guarded", self.client_limit)
        self.allocations.append((command, cutoff))
        return self.reserve(command, cutoff)

    def drive(self, error=_StatusRefused):
        h = self.h
        socket_api = SimpleNamespace(socket=type(self.endpoint), socketpair=Mock(side_effect=AssertionError()))
        with (patch.object(acquisition, "socket", socket_api),
              patch.object(acquisition, "_boottime", h.os.now),
              patch.object(acquisition, "_pinned_socket", lambda e, p: e is self.endpoint and p is self.pin),
              patch.object(acquisition.select, "poll") as poll,
              self.assertRaises(error) as caught):
            poll.return_value.poll.return_value = []
            self.d.session.run()
        self.assertFalse(h.errors)
        socket_api.socketpair.assert_not_called()
        self.assertFalse(h.slot.fence.locked())
        self.assertTrue(h.ledger._denied)
        self.assertIsNone(self.d.session.final_disposition)
        self.assertIsNone(self.d.session.finished)
        self.assertEqual(len(self.d.outbound), 1)
        return caught.exception

    def test_original_manager_confirmation_precedes_consume(self):
        self.drive()
        h = self.h
        self.assertEqual(h.ledger._phase, "CONSUMED")
        self.assertEqual(self.allocations, [(h.ledger._command, 1000)])
        self.assertEqual(self.reads, [(h.g, h.arm, h.os.child, False)])
        proof = h.ledger._confirmation
        self.assertEqual(proof.action, self.d.link.confirmation)
        self.assertIs(proof.match, h.ingress.candidate)
        self.assertIs(proof.seal.display, self.d.link.display)
        self.assertEqual(proof.raw, self.raw)
        self.assertEqual(proof.request_nonce, "77" * 32)
        self.assertEqual(proof.request_sha256, json.loads(self.raw)["request_sha256"])
        self.assertEqual(json.loads(h.replies[-1][1])["validity"]["arm_state"], "SPENT_LINEAGE")
        self.assertEqual(h.server._lineage, h.ledger._lineage)
        self.assertEqual(h.events.count("reconcile"), 1)

    def assert_unspent(self):
        self.assertEqual(self.h.ledger._phase, "MATCHING")
        self.assertEqual(self.h.ledger._lineage.state, "MATCHING")
        self.assertFalse(self.h.ledger._cursor._consumed)
        self.assertIsNone(self.h.ledger._confirmation)
        self.assertEqual(self.allocations, [])

    def test_missing_independent_peer_or_changed_exclusivity(self):
        for failure in ("wrong", "missing", "late", "rollback", "replaced", "alias", "closed", "queued"):
            self.setUp()
            h, d = self.h, self.d

            def observe(*args):
                if failure == "wrong":
                    return "93" * 32
                if failure == "missing":
                    raise OSError()
                if failure == "late":
                    h.os.clock = 1000
                if failure == "rollback":
                    h.os.clock -= 1
                if failure == "replaced":
                    h.supervisor.status_connection = object()
                if failure == "alias":
                    h.os.exclusive = False
                if failure == "closed":
                    h.server._closed = True
                if failure == "queued":
                    d.frames.append(b"extra")
                return "99" * 32

            h.os.control_peer_digest = observe
            self.drive()
            self.assert_unspent()

    def test_current_presentation_and_original_child_required(self):
        for mutate in (
                lambda d, h: setattr(d, "live", False),
                lambda d, h: d.labels.update(workspace="crossed"),
                lambda d, h: setattr(d, "mode", "other"),
                lambda d, h: setattr(d.link, "display", replace(d.link.display)),
                lambda d, h: setattr(h.supervisor, "ack", replace(h.ledger._ack, event_ordinal=6)),
                lambda d, h: setattr(h.supervisor, "creation", replace(h.supervisor.creation)),
                lambda d, h: setattr(h.supervisor, "creator", -1),
                lambda d, h: setattr(h.server, "_last", 112),
                lambda d, h: setattr(h.server, "_querying", True)):
            self.setUp()

            def read(match, cutoff):
                raw = self.read_once(match, cutoff)
                mutate(self.d, self.h)
                return raw

            self.h.ingress.read_once = read
            self.drive()
            self.assert_unspent()
            self.assertFalse(self.reads)

    def test_corrupt_private_confirmation_never_consumes(self):
        for field in ("nonce", "bytes", "action", "cutoff", "peer", "connection", "child"):
            self.setUp()
            confirm = self.d.link.confirm

            def changed(seal, child, match, raw, action, cutoff):
                if field == "nonce":
                    raw = acquisition._encode_wire(acquisition._BOOTSTRAP_REQUEST, {
                        "version": 1, "request_nonce": "22" * 32,
                        "intent_record": json.loads(raw)["intent_record"]})
                if field == "bytes":
                    raw += b" "
                if field == "action":
                    action = "ab" * 32
                if field == "cutoff":
                    cutoff += 1
                if field == "peer":
                    match = replace(match, peer_sha256="ab" * 32)
                if field == "connection":
                    match = replace(match, connection_sha256="cb" * 32)
                if field == "child":
                    child = replace(child)
                return confirm(seal, child, match, raw, action, cutoff)

            self.d.link.confirm = changed
            self.drive()
            self.assert_unspent()
            self.assertIsNone(self.h.server._confirmation)

    def test_lost_readback_and_post_confirmation_changes_keep_match_held(self):
        for failure in ("lost", "revoked", "registration", "candidate", "seal", "clock", "generation"):
            self.setUp()
            h = self.h
            confirm = self.d.link.confirm

            def change(*args):
                receipt = confirm(*args)
                if failure == "lost":
                    raise OSError()
                if failure == "revoked":
                    h.os.revoked = True
                if failure == "registration":
                    h.slot.released = replace(h.slot.released)
                if failure == "candidate":
                    h.ledger._ingress.candidate = replace(h.ledger._match)
                if failure == "seal":
                    h.ledger._seal = replace(h.ledger._seal)
                if failure == "clock":
                    h.os.clock = 1000
                if failure == "generation":
                    h.os.version += 1
                return receipt

            self.d.link.confirm = change
            self.drive()
            self.assertIsNotNone(h.server._confirmation)
            self.assert_unspent()
            self.assertEqual(h.server._lineage.state, "MATCHING")
            self.assertIsNone(self.d.session.retirement)

    def test_consumption_and_manager_reentry_deny_outer_attempt(self):
        for which in ("manager", "issuer"):
            self.setUp()
            h = self.h

            def nested(*args):
                with self.assertRaises(_StatusRefused):
                    if which == "manager":
                        # The manager's own CONFIRM handler, re-entered on its thread.
                        self.d.link.answer_confirm(b"", "aa" * 32, "99" * 32, 110, "33" * 32)
                    else:
                        h.ledger.consume(h.ledger._command, self.raw, "33" * 32, 1000)
                return self.peer_digest(*args)

            h.os.control_peer_digest = nested
            self.drive()
            self.assert_unspent()

    def test_first_interruption_crosses_the_private_operation(self):
        first = KeyboardInterrupt()
        self.h.os.control_peer_digest = Mock(side_effect=first)
        self.h.ingress.reconcile = Mock(side_effect=SystemExit())
        self.assertIs(self.drive(KeyboardInterrupt), first)
        self.assert_unspent()
        self.h.ingress.reconcile.assert_called_once_with(self.h.snapshot.cell)

    def test_missing_original_ack_refuses_before_read(self):
        def take(*args):
            record = self.take(*args)
            self.h.slot.released = replace(self.h.slot.released)
            return record

        self.h.ingress.take_registered = take
        self.h.ingress.read_once = Mock(side_effect=AssertionError())
        self.drive()
        self.h.ingress.read_once.assert_not_called()
        self.assertIsNone(self.h.ledger._match)
        self.assertFalse(self.reads)

    def test_first_matching_deadline_is_exclusive_even_with_later_action_cutoff(self):
        for delta in (-1, 0):
            self.setUp()
            d, h = self.d, self.h
            self.client_limit = 600_000_000
            h.snapshot = d.snapshot = replace(d.snapshot, authority_expiry_ns=800_000_000)
            h.arm = replace(h.arm, expires=700_000_000)
            d.frames = [d.start]
            d.reserved = None
            h.os.clock = 100
            h.supervisor = desktop_manager._ChildSupervisor(h.g, h.snapshot, d.kernel)
            d.accept()
            self.reserve = h.ledger.allocate
            h.ledger.allocate = self.on_consumed
            deadline = 110 + acquisition._MATCH_WINDOW_NS

            def inspect(*args):
                self.assertEqual(h.ledger._cursor.limit, deadline)
                h.os.clock = deadline + delta
                return self.peer_digest(*args)

            h.os.control_peer_digest = inspect
            self.drive()
            self.assertEqual(len(self.reads), 1)
            if delta == 0:
                self.assert_unspent()
            else:
                self.assertTrue(h.ledger._cursor._consumed)
                self.assertEqual(self.allocations, [(h.ledger._command, 800_000_000)])
                self.assertEqual(h.ledger._cursor.limit, 800_000_000)

    def test_registration_can_be_armed_at_pre_send(self):
        def early(cell, child, cutoff):
            raw = self.read_once(None, cutoff)
            self.assertEqual(self.h.server._lineage.state, "ARMED")
            self.h.ingress.read_once = lambda *_: raw
            return self.take(cell, child, cutoff)

        self.h.ingress.take_registered = early
        self.drive()
        self.assertEqual(self.h.ledger._phase, "CONSUMED")
        self.assertEqual(self.h.server._lineage, self.h.ledger._lineage)
        self.assertEqual(len(self.allocations), 1)

    def test_confirmation_from_foreign_thread_rejected_before_any_manager_read(self):
        confirm = self.d.link.confirm

        def intercepted(*args):
            with ThreadPoolExecutor(max_workers=1) as pool:
                return pool.submit(confirm, *args).result()

        self.d.link.confirm = intercepted
        self.drive()
        self.assert_unspent()
        self.assertFalse(self.reads)

    def test_no_second_confirmation_or_read_after_successful_match(self):
        self.drive()
        h = self.h
        proof = h.ledger._confirmation
        with self.assertRaises(_StatusRefused):
            self.d.link.confirm(proof.seal, proof.child, proof.match, proof.raw, proof.action, 1000)
        with self.assertRaises(_StatusRefused):
            h.server.retain_confirmation(h.arm, proof.match.connection_sha256, proof.request_sha256,
                                         proof.request_nonce, 1000)
        self.assertEqual(len(self.reads), 1)
        self.assertEqual(len(self.allocations), 1)
        self.assertIsNone(self.d.session.retirement)


class ManagerClockTests(unittest.TestCase):
    window = desktop_manager.entry._MATCH_WINDOW_NS

    def clock(self, *samples):
        clock = desktop_manager._ManagerClock(100)
        clock.constrain(600_000_000)
        for now in samples:
            self.sample(clock, now)
        return clock

    def sample(self, clock, now):
        with patch.object(desktop_manager.entry, "_boottime", return_value=now):
            return clock.sample()

    def test_narrow_keeps_latest_floor_and_is_one_use(self):
        clock = self.clock(110, 150)
        clock.narrow(120, 120 + self.window)
        self.assertEqual((clock.last, clock.limit, clock._matched), (150, 120 + self.window, 120))
        with self.assertRaises(_StatusRefused):
            self.sample(clock, 140)
        self.assertEqual(self.sample(clock, 151), 151)
        for first in (120, 130):
            with self.assertRaises(_StatusRefused):
                clock.narrow(first, first + self.window)
        self.assertEqual((clock.limit, clock._matched), (120 + self.window, 120))
        with self.assertRaises(_StatusRefused):
            self.sample(clock, 120 + self.window)

    def test_narrow_requires_exact_window_and_order(self):
        w = self.window
        for first, cutoff in ((120, 120 + w - 1), (120, 120 + w + 1), (99, 99 + w), (151, 151 + w),
                              (150, 150), (120, True)):
            with self.subTest(first=first, cutoff=cutoff):
                clock = self.clock(150)
                with self.assertRaises(_StatusRefused):
                    clock.narrow(first, cutoff)
                self.assertEqual((clock.last, clock.limit, clock._matched), (150, 600_000_000, None))
        clock = desktop_manager._ManagerClock(100)
        with self.assertRaises(_StatusRefused):
            clock.narrow(100, 100 + w)
        clock = self.clock(500_000_000)
        clock.narrow(400_000_000, 600_000_000)
        self.assertEqual(clock.limit, 600_000_000)


def _check_fault(fault):
    if fault:
        raise _StatusRefused()


class _ManagerKernelView:
    """The manager process's own kernel port. Local reads override, every other port is shared."""

    def __init__(self, kernel):
        self._shared = kernel

    def __getattr__(self, name):
        return getattr(self._shared, name)


class CrossProcessHandoffTests(unittest.TestCase):
    """R7: separate clocks, the manager's own CONFIRM and the D-bounded CONSUMED receipt."""

    def setUp(self, budget=None):
        self.case = DesktopConfirmationTests()
        if budget is not None:
            self.case.budget = budget
        self.case.setUp()
        self.d, self.h = self.case.d, self.case.h
        self.link, self.channel = self.d.link, self.d.channel
        self.seen = {}

    def drive(self, error=_StatusRefused):
        return self.case.drive(error)

    def wrap_spend(self, change):
        serve = self.h.supervisor.serve_spend
        self.h.supervisor.serve_spend = lambda wire, send: serve(*change(wire, send))

    def assert_spent_without_ack(self):
        ledger = self.h.ledger
        self.assertEqual(ledger._phase, "CONSUMED")
        self.assertIsNotNone(ledger._spent_receipt)
        self.assertIsNone(ledger._spend_ack)
        self.assertTrue(ledger._denied)
        self.assertFalse(ledger._cursor._consumed)
        self.assertEqual(self.case.allocations, [])
        self.assertIsNone(ledger._attempt)

    def assert_manager_unpublished(self, revoked=False):
        server = self.h.server
        self.assertEqual(server._lineage.state, "MATCHING")
        self.assertIsNone(server._spend)
        self.assertIs(server._revoked, revoked)

    # Contract case 1b: a served query between the match and CONFIRM.

    def timeline(self):
        case, d, h = self.case, self.d, self.h
        case.client_limit = 600_000_000
        h.snapshot = d.snapshot = replace(d.snapshot, authority_expiry_ns=800_000_000)
        h.arm = replace(h.arm, expires=700_000_000)
        d.frames = [d.start]
        d.reserved = None
        h.os.clock = 100
        h.supervisor = desktop_manager._ChildSupervisor(h.g, h.snapshot, d.kernel)
        d.accept()
        self.link, self.channel = d.link, d.channel
        case.reserve = h.ledger.allocate
        h.ledger.allocate = self.at_allocation
        take, read = h.ingress.take_registered, h.ingress.read_once

        def matched(cell, child, cutoff):
            h.os.clock = 120
            return take(cell, child, cutoff)

        def served(match, cutoff):
            h.os.clock = 140
            raw = read(match, cutoff)
            self.seen["queried"] = h.server._last
            h.os.clock = 150
            return raw

        h.ingress.take_registered, h.ingress.read_once = matched, served

    def at_allocation(self, command, cutoff):
        clock = self.link.clock
        self.seen.update(floor=self.h.supervisor.release_floor_ns, last=clock.last, limit=clock.limit,
                         first=clock._matched, separate=clock is not self.h.ledger._cursor)
        return self.case.on_consumed(command, cutoff)

    def test_case_1b_query_between_match_and_confirm(self):
        self.timeline()
        self.drive()
        h = self.h
        self.assertEqual(self.seen["queried"], 140)
        self.assertEqual(self.seen["floor"], 110)
        self.assertEqual(self.seen["first"], 120)
        self.assertEqual(self.seen["limit"], 250_000_120)
        self.assertEqual(self.seen["last"], 150)
        self.assertTrue(self.seen["separate"])
        self.assertEqual(self.channel.calls, ["CONFIRM", "CONSUMED"])
        self.assertEqual(h.ledger._phase, "CONSUMED")
        self.assertEqual(h.server._lineage, h.ledger._lineage)
        self.assertEqual(len(self.case.allocations), 1)
        # A second match is refused on the manager clock and by the handler.
        with self.assertRaises(_StatusRefused):
            self.link.clock.narrow(120, 250_000_120)
        with self.assertRaises(_StatusRefused):
            self.link.answer_confirm(self.case.raw, "aa" * 32, "99" * 32, 120, h.ledger._confirmation.action)
        self.assertEqual(self.link.clock._matched, 120)

    def test_case_1b_contract_model_counterexamples(self):
        """Models of the two rejected readings. Not predecessor runtime failures."""
        self.timeline()
        self.drive()
        # r5's literal bound compared the match against the advancing query floor.
        self.assertGreater(self.seen["queried"], self.seen["first"])
        # Replaying the historical match into the issuer-side helper refuses the normal path.
        replay = acquisition._IngressClock(100)
        with patch.object(acquisition, "_boottime", lambda: 150):
            replay.constrain(800_000_000)
            replay.sample()
        with self.assertRaises(_StatusRefused):
            replay.matched(120)
        self.assertEqual(replay.last, 150)

    def test_match_claim_outside_the_release_floor_and_manager_now(self):
        for change in (lambda m: 109, lambda m: 151, lambda m: True, lambda m: 1 << 64, lambda m: None):
            with self.subTest(change=change):
                self.setUp()
                self.timeline()
                answer = self.channel.confirm_action
                self.channel.confirm_action = lambda raw, c, p, matched, a, cut: answer(
                    raw, c, p, change(matched), a, cut)
                self.drive()
                self.case.assert_unspent()
                self.assertIsNone(self.h.server._confirmation)
                self.assertIsNone(self.link.clock._matched)
                self.assertEqual(self.channel.calls, ["CONFIRM"])

    def test_missing_release_floor_refuses_confirmation(self):
        self.timeline()
        answer = self.channel.confirm_action

        def unfloored(*args):
            self.h.supervisor.release_floor_ns = None
            return answer(*args)

        self.channel.confirm_action = unfloored
        self.drive()
        self.case.assert_unspent()
        self.assertIsNone(self.h.server._confirmation)

    def test_release_floor_is_captured_once_before_release(self):
        release = self.d.kernel.release
        floors = []

        def observed(creation, child, ack, cutoff):
            floors.append(self.h.supervisor.release_floor_ns)
            return release(creation, child, ack, cutoff)

        self.d.kernel.release = observed
        self.drive()
        self.assertEqual(floors, [110])
        self.assertEqual(self.h.supervisor.release_floor_ns, 110)

    def test_release_floor_is_never_replaced(self):
        self.h.supervisor.release_floor_ns = 105
        self.drive()
        self.assertEqual(self.h.supervisor.release_floor_ns, 105)
        self.assertEqual(self.channel.calls, [])
        self.assertIsNone(self.h.ledger._confirmation)

    # Separate clocks and the manager's own MATCHING publication.

    def test_manager_and_issuer_clocks_are_separate(self):
        self.drive()
        ledger = self.h.ledger
        self.assertIs(type(self.link.clock), desktop_manager._ManagerClock)
        self.assertIs(ledger._cursor, self.d.session.controller._clock)
        self.assertIsNot(self.link.clock, ledger._cursor)
        self.link.clock = ledger._cursor
        with self.assertRaises(_StatusRefused):
            ledger._check_owner()

    def test_publication_refuses_a_query_without_waiting(self):
        self.drive()
        server = self.h.server
        for held in (False, True):
            with self.subTest(held=held):
                if held:
                    server._serial.acquire()
                server._querying = True
                with self.assertRaises(_StatusRefused):
                    server.publish_spend(server._staged)
                server._querying = False
                self.assertEqual(server._serial.locked(), held)
                if held:
                    server._serial.release()

    def test_matching_publication_refuses_during_a_query(self):
        observe = self.h.os.control_peer_digest

        def busy(*args):
            result = observe(*args)
            self.h.server._querying = True
            return result

        self.h.os.control_peer_digest = busy
        self.drive()
        self.case.assert_unspent()
        self.assertIsNone(self.h.server._confirmation)
        self.assertIs(self.h.server._lineage, manager_status._ARMED)

    # The CONSUMED receipt, ACK and publication (section 8 rows 5 to 9).

    def test_receipt_from_trailing_sample_and_publication_after_ack(self):
        self.drive()
        h = self.h
        ledger, server = h.ledger, h.server
        receipt, ack = ledger._spent_receipt, ledger._spend_ack
        self.assertIs(ack.receipt, receipt)
        self.assertIs(receipt.lineage, ledger._lineage)
        self.assertEqual((receipt.consumed, receipt.until), (110, 1000))
        self.assertIs(server._spend, server._staged)
        self.assertEqual(server._spend.digest, manager_status._spent_digest(receipt.wire()))
        self.assertEqual((server._spend.received, ack.received), (110, 110))
        self.assertEqual(server._spend.limit, 1000)
        self.assertEqual(server._lineage, ledger._lineage)
        self.assertEqual(self.channel.calls, ["CONFIRM", "CONSUMED"])

    def test_crossed_channel_refuses_before_any_spend(self):
        ledger = self.h.ledger
        for crossed in (_LocalManagerChannel(self.link), self.h.supervisor):
            with self.subTest(crossed=type(crossed).__name__):
                self.setUp()
                ledger = self.h.ledger
                answer = self.channel.confirm_action

                def cross(*args, ledger=ledger, crossed=crossed):
                    reply = answer(*args)
                    # Every handle agrees on the crossed channel. Only the original differs.
                    ledger._manager_rpc = ledger._association.manager_rpc = crossed
                    ledger._barrier.manager_rpc = crossed
                    return reply

                self.channel.confirm_action = cross
                self.drive()
                self.assertIsNone(ledger._spent_receipt)
                self.assertEqual(self.channel.calls, ["CONFIRM"])
                self.assert_manager_unpublished()

    def test_second_consumed_handoff_is_refused_and_denies(self):
        self.drive()
        ledger = self.h.ledger
        ack = ledger._spend_ack
        ledger._denied = False
        with self.assertRaises(_StatusRefused):
            ledger._hand_spend()
        self.assertTrue(ledger._denied)
        self.assertIs(ledger._spend_ack, ack)
        self.assertEqual(self.channel.calls, ["CONFIRM", "CONSUMED"])

    def test_failure_after_phase_store_is_ambiguous_without_receipt(self):
        ledger = self.h.ledger
        sample = ledger._sample

        def trailing(cell, limit):
            if ledger._phase == "CONSUMED" and ledger._spent_receipt is None:
                raise _StatusRefused()
            return sample(cell, limit)

        ledger._sample = trailing
        self.drive()
        self.assertEqual(ledger._phase, "CONSUMED")
        self.assertTrue(ledger._denied)
        self.assertIsNone(ledger._spent_receipt)
        self.assertEqual(self.channel.calls, ["CONFIRM"])
        self.assert_manager_unpublished()

    def test_send_failure_keeps_spend_and_unpublished_history(self):
        self.wrap_spend(lambda wire, send: (wire, lambda ack: False))
        self.drive()
        self.assert_spent_without_ack()
        self.assert_manager_unpublished()
        self.assertIsNotNone(self.h.server._staged)
        self.assertFalse(self.h.server._closed)

    def test_after_send_deadline_only_leaves_matching_without_revoke(self):
        def late(wire, send):
            def deliver(ack):
                result = send(ack)
                self.h.os.clock = 1000
                return result
            return wire, deliver

        self.wrap_spend(late)
        self.drive()
        self.assert_spent_without_ack()
        self.assert_manager_unpublished()
        self.assertFalse(self.h.server._closed)
        self.assertIsNotNone(self.h.server._staged)
        self.assertEqual(len(self.channel.after_send), 1)

    def test_accepted_ack_with_unpublished_manager_refuses_next_transition(self):
        calls = []

        def interrupted(staged):
            calls.append(staged)
            raise _StatusRefused()

        def pause(wire, send):
            # The full ACK leaves the manager, then it stops before publication.
            self.h.server.publish_spend = interrupted
            return wire, send

        self.wrap_spend(pause)
        self.drive()
        ledger = self.h.ledger
        self.assertIsNotNone(ledger._spend_ack)
        self.assertTrue(ledger._cursor._consumed)
        self.assertIsNone(ledger._attempt)
        self.assertEqual(self.case.allocations, [])
        self.assertEqual(len(calls), 1)
        self.assert_manager_unpublished()
        self.assertFalse(self.h.server._closed)
        self.assertEqual(len(self.channel.after_send), 1)

    def test_unpublished_spend_at_next_transition_refuses_without_revoke(self):
        budget = manager_status._AdmissionBudget()
        self.setUp(budget)
        checked = []
        held = self.h.supervisor.spend_held

        def observed(wire):
            checked.append(self.h.slot.fence.locked())
            return held(wire)

        def pause(wire, send):
            self.h.server.publish_spend = Mock(side_effect=_StatusRefused())
            return wire, send

        self.wrap_spend(pause)
        self.h.supervisor.spend_held = observed
        # No client query first, so the issuer's own next transition must refuse.
        self.h.ledger.allocate = self.case.reserve
        self.drive()
        ledger = self.h.ledger
        self.assertEqual(checked, [False])
        self.assertIsNotNone(ledger._spend_ack)
        self.assertIsNone(ledger._attempt)
        self.assertTrue(ledger._denied)
        self.assertFalse(budget.holds)
        self.assert_manager_unpublished()
        self.assertFalse(self.h.server._closed)

    def test_after_send_loss_revokes_before_any_change(self):
        for fault in ("exclusive", "connection", "revoked", "peer"):
            with self.subTest(fault=fault):
                self.setUp()
                h = self.h

                def lost(wire, send):
                    def deliver(ack):
                        result = send(ack)
                        if fault == "exclusive":
                            h.os.exclusive = False
                        if fault == "connection":
                            h.supervisor.status_connection = object()
                        if fault == "revoked":
                            h.os.revoked = True
                        if fault == "peer":
                            h.os.child = replace(h.os.child, pidfs=(3, 88))
                        return result
                    return wire, deliver

                self.wrap_spend(lost)
                self.drive()
                self.assert_manager_unpublished(revoked=True)
                self.assertTrue(h.server._closed)
                self.assertIsNone(h.ledger._attempt)
                self.assertEqual(self.case.allocations, [])

    # Successor: the covered loss set and the query-closure distinction (R7 §3.3, §3.4, (b)).

    def enroll(self):
        """A profiled release's enrolled triple, standing in for B1's separate-process build.

        The manager reads policy through its own kernel port, so the issuer's barrier is unchanged.
        """
        server = self.h.server
        policy = manager_status._LaunchPolicy(
            1, "ab" * 32, "cd" * 32, manager_status._Limits(980, 700, 50, 90, 990, 999))
        server._kernel = _ManagerKernelView(server._kernel)
        server._kernel.foreground_policy = policy
        server._kernel.effective_policy_sha256 = "ef" * 32
        server._enrolled = server._snapshot, SimpleNamespace(effective="ef" * 32), policy

    def observe_spend(self, change, at, profiled=False):
        """Record the manager's revoke and publication order around one injected change."""
        h, order = self.h, []

        def install(wire, send):
            # The server exists only from the release on, so hook it at the CONSUMED handoff.
            server = h.server
            if profiled:
                self.enroll()
            revoke, publish, stage = server.revoke, server.publish_spend, server.stage_spend

            def revoked():
                order.append(("revoke", server._lineage.state, server._spend, server._closed))
                revoke()

            def published(staged):
                order.append(("publish",))
                return publish(staged)

            def staged(wire, received):
                result = stage(wire, received)
                change()
                return result

            def deliver(ack):
                result = send(ack)
                change()
                return result

            server.revoke, server.publish_spend = revoked, published
            if at == "staged":
                server.stage_spend = staged
                return wire, send
            return wire, deliver

        self.wrap_spend(install)
        return order

    def test_profiled_and_unprofiled_normal_spend_publishes(self):
        for profiled in (False, True):
            with self.subTest(profiled=profiled):
                self.setUp()
                order = self.observe_spend(lambda: None, "staged", profiled)
                self.drive()
                self.assertEqual(order, [("publish",)])
                self.assertEqual(self.h.server._lineage.state, "SPENT_LINEAGE")
                self.assertFalse(self.h.server._revoked)
                self.assertEqual(len(self.case.allocations), 1)

    def test_policy_or_placement_loss_after_staging_or_send_revokes_first(self):
        for at in ("staged", "sent"):
            for fault in ("identity", "placement", "registration", "version", "appeared", "policy", "digest"):
                with self.subTest(at=at, fault=fault):
                    self.setUp()
                    h = self.h

                    def lose():
                        if fault == "identity":
                            # Another peer on the status connection, with placement and control unchanged.
                            other = replace(h.os.child, uid=h.os.child.uid + 1)
                            h.os.child_peer = lambda connection: other
                        elif fault == "registration":
                            h.os.live = lambda *_: False
                        elif fault == "placement":
                            h.os.placed = lambda *_: False
                        elif fault == "version":
                            h.os.version = h.server._version + 1
                        elif fault == "appeared":
                            # Unprofiled at release. A policy present later is a change.
                            h.os.foreground_policy = object()
                        elif fault == "policy":
                            h.server._kernel.foreground_policy = copy(h.server._kernel.foreground_policy)
                        else:
                            h.server._kernel.effective_policy_sha256 = "ee" * 32

                    order = self.observe_spend(lose, at, fault in ("policy", "digest"))
                    self.drive()
                    # The permanent revoke is the first manager change, and nothing publishes.
                    self.assertEqual(len(order), 1)
                    self.assertEqual(order[0][:3], ("revoke", "MATCHING", None))
                    self.assertFalse(order[0][3])
                    self.assert_manager_unpublished(revoked=True)
                    self.assertIsNone(h.ledger._attempt)
                    self.assertEqual(self.case.allocations, [])

    def test_unprofiled_effective_digest_loss_after_staging_revokes_first(self):
        self.unprofiled_digest_loss("staged")

    def test_unprofiled_effective_digest_loss_after_send_revokes_first(self):
        self.unprofiled_digest_loss("sent")

    def unprofiled_digest_loss(self, at):
        """The manager's own observation: only the effective digest changes, with no profile."""
        h = self.h

        def lose():
            self.assertIsNone(getattr(h.server._kernel, "foreground_policy", None))
            self.assertIsNone(h.server._enrolled)
            h.server._kernel.effective_policy_sha256 = "ee" * 32

        order = self.observe_spend(lose, at, False)
        self.drive()
        self.assertEqual(len(order), 1)
        self.assertEqual(order[0][:3], ("revoke", "MATCHING", None))
        self.assertFalse(order[0][3])
        self.assert_manager_unpublished(revoked=True)
        self.assertIsNone(h.ledger._attempt)
        self.assertEqual(self.case.allocations, [])

    def refuse_query(self):
        """A refused query closes the status connection. No loss is observed."""
        h = self.h
        with self.assertRaises(_StatusRefused):
            h.server.exchange(h.server._connection, b"{}")
        self.assertTrue(h.server._closed)

    def test_refused_query_after_staging_or_send_refuses_without_revoke(self):
        for at in ("staged", "sent"):
            with self.subTest(at=at):
                self.setUp()
                order = self.observe_spend(self.refuse_query, at)
                self.drive()
                # R7 (b): never a deadline-only or query-timing revoke.
                self.assertEqual(order, [])
                self.assert_manager_unpublished(revoked=False)
                self.assertIsNotNone(self.h.server._staged)
                self.assertEqual(self.case.allocations, [])

    def test_refused_query_before_next_transition_refuses_without_revoke(self):
        self.setUp(manager_status._AdmissionBudget())
        h = self.h
        checks = []
        held = h.supervisor.spend_held

        def observed(wire):
            checks.append(h.server._closed)
            return held(wire)

        def allocate(command, cutoff):
            # Published SPENT, then a refused query before the issuer's next transition.
            self.assertEqual(h.server._lineage.state, "SPENT_LINEAGE")
            self.refuse_query()
            return self.case.reserve(command, cutoff)

        h.supervisor.spend_held = observed
        h.ledger.allocate = allocate
        self.drive()
        self.assertEqual(checks, [True])
        self.assertFalse(h.server._revoked)
        self.assertEqual(h.server._lineage.state, "SPENT_LINEAGE")
        self.assertIsNone(h.ledger._attempt)
        self.assertTrue(h.ledger._denied)

    def test_every_confirmation_refusal_or_interruption_latches_the_denial(self):
        for fault in ("verify", "registration", "channel", "after_advance"):
            with self.subTest(fault=fault):
                self.setUp()
                ledger, seen = self.h.ledger, {}
                consume = ledger.consume
                registration, channel = ledger._registration_current, ledger._spend_channel
                calls = Counter()

                def registered():
                    calls["registration"] += 1
                    # The second check is the one under the fence.
                    _check_fault(fault == "registration" and calls["registration"] == 2)
                    return registration()

                def spend_channel():
                    calls["channel"] += 1
                    _check_fault(fault == "channel" and calls["channel"] == 2)
                    return channel()

                def observed(*args):
                    try:
                        return consume(*args)
                    except BaseException as error:
                        seen.update(denied=ledger._denied, phase=ledger._phase, error=type(error),
                                    receipt=ledger._spent_receipt, confirming=ledger._confirming)
                        raise

                ledger._registration_current, ledger._spend_channel = registered, spend_channel
                ledger.consume = observed
                verify = Mock(side_effect=_StatusRefused()) if fault == "verify" else None
                interrupted = Mock(side_effect=KeyboardInterrupt()) if fault == "after_advance" else None
                with (patch.object(acquisition._ActionConfirmation, "verify", verify) if verify
                      else suppress()), (patch.object(manager_status, "_SpentReceipt", interrupted)
                                         if interrupted else suppress()):
                    try:
                        self.drive()
                    except KeyboardInterrupt:
                        pass
                # Denied at the refusal itself, never later by an unrelated path.
                self.assertTrue(seen["denied"])
                self.assertTrue(seen["confirming"])
                self.assertIsNone(seen["receipt"])
                self.assertEqual(seen["phase"], "CONSUMED" if fault == "after_advance" else "MATCHING")
                self.assertIsNone(ledger._spend_ack)
                self.assertEqual(self.case.allocations, [])

    def test_loss_before_staging_refuses_without_revoke(self):
        for fault in ("exclusive", "querying", "closed"):
            with self.subTest(fault=fault):
                self.setUp()
                h = self.h

                def before(wire, send):
                    if fault == "exclusive":
                        h.os.exclusive = False
                    if fault == "querying":
                        h.server._querying = True
                    if fault == "closed":
                        h.server._closed = True
                    return wire, send

                self.wrap_spend(before)
                self.drive()
                self.assert_spent_without_ack()
                self.assertIsNone(h.server._staged)
                self.assertFalse(h.server._revoked)

    def test_late_or_malformed_ack_at_issuer_denies_before_allocation(self):
        for fault in ("late", "digest", "early", "shape"):
            with self.subTest(fault=fault):
                self.setUp()
                h = self.h
                record = self.channel.record_spend

                def reply(wire, limit):
                    received, digest = record(wire, limit)
                    if fault == "late":
                        h.os.clock = limit
                    if fault == "digest":
                        digest = "00" * 32
                    if fault == "early":
                        received = wire[8] - 1
                    if fault == "shape":
                        return received, digest, digest
                    return received, digest

                self.channel.record_spend = reply
                self.drive()
                self.assert_spent_without_ack()
                # The manager's history never proves the issuer received the ACK.
                self.assertIsNotNone(h.server._spend)
                self.assertEqual(h.server._lineage.state, "SPENT_LINEAGE")

    def test_tampered_receipt_is_refused_before_staging(self):
        for index, value in ((0, "cc" * 32), (1, 6), (2, "cc" * 32), (3, 1999), (4, 2), (5, "cb" * 32),
                             (6, "cc" * 32), (7, "cc" * 32), (8, 111), (9, 1001), (9, True)):
            with self.subTest(index=index, value=value):
                self.setUp()

                def tamper(wire, send):
                    changed = list(wire)
                    changed[index] = value
                    return tuple(changed), send

                self.wrap_spend(tamper)
                self.drive()
                self.assert_spent_without_ack()
                self.assertIsNone(self.h.server._staged)
                self.assertFalse(self.h.server._revoked)


class DesktopAllocationTests(unittest.TestCase):
    """Use the real controller and continuation, with only in-memory endpoints."""

    def setUp(self):
        self.case = DesktopConfirmationTests()
        self.budget = self.case.budget = manager_status._AdmissionBudget()
        self.case.setUp()
        self.h = self.case.h
        self.ledger = self.h.ledger
        self.pins = {}
        self.client, self.retained = self.endpoint(9), self.endpoint(10)
        self.socket_api = SimpleNamespace(**vars(socket))
        self.socket_api.socket = SimpleNamespace
        self.socket_api.socketpair = Mock(side_effect=self.pair)
        self.sender = Mock()
        self.stage = Mock(return_value=self.sender)
        self.authorize = self.ledger.authorize = Mock(wraps=self.ledger.authorize)

    def endpoint(self, number):
        self.pins[number] = acquisition._DescriptorPin(number, 101, 200 + number, stat.S_IFSOCK)
        credentials = acquisition._PEER_CREDENTIALS.pack(os.getpid(), os.getuid(), os.getgid())
        endpoint = SimpleNamespace(fileno=Mock(return_value=number), getsockopt=Mock(return_value=credentials))
        endpoint.close = Mock(side_effect=lambda: setattr(endpoint.fileno, "return_value", -1))
        return endpoint

    def pinned(self, endpoint, pin):
        if endpoint is self.case.endpoint:
            return pin is self.case.pin
        return self.pins.get(endpoint.fileno()) is pin

    def pair(self, family, flags):
        self.assertFalse(self.h.slot.fence.locked())
        self.assertEqual(self.ledger._phase, "ALLOCATED")
        self.assertEqual(self.h.client.query("guarded", 500), self.h.arm)
        return self.client, self.retained

    def drive(self, error=_StatusRefused):
        with (patch.object(acquisition, "socket", self.socket_api),
              patch.object(acquisition, "_boottime", self.h.os.now),
              patch.object(acquisition, "_pinned_socket", self.pinned),
              patch.object(acquisition._DescriptorPin, "capture", side_effect=self.pins.__getitem__),
              patch.object(acquisition, "_prepare_issuer_grant", self.stage),
              patch.object(acquisition, "_ControlNative", side_effect=AssertionError("unexpected native I/O")) as native,
              patch.object(acquisition.select, "poll") as poll,
              self.assertRaises(error) as caught):
            poll.return_value.poll.return_value = []
            self.case.d.session.run()
        self.assertFalse(self.h.errors)
        self.assertFalse(self.h.slot.fence.locked())
        self.assertTrue(self.ledger._denied)
        native.assert_not_called()
        self.sender.assert_not_called()
        self.assertIsNone(self.case.d.session.final_disposition)
        self.assertIsNone(self.case.d.session.finished)
        return caught.exception

    def test_owned_pair_before_grant_and_no_release_without_settlement(self):
        self.drive()
        self.socket_api.socketpair.assert_called_once_with(
            socket.AF_UNIX, socket.SOCK_SEQPACKET | socket.SOCK_NONBLOCK | socket.SOCK_CLOEXEC)
        self.assertEqual(self.ledger._lineage.state, "SPENT_LINEAGE")
        self.assertEqual(list(self.budget.holds.values()), [self.ledger])
        self.authorize.assert_called_once()
        binding, pair = self.authorize.call_args.args
        self.assertIs(pair, self.ledger._pair)
        self.assertIs(pair.client, self.client)
        self.assertIs(pair.retained, self.retained)
        self.assertEqual(binding.expected_attempt_id, self.ledger._attempt)
        self.assertEqual(binding.frontend_action_sha256, self.case.d.link.confirmation)
        self.assertEqual(binding.approval.inode, self.pins[9].inode)
        self.assertTrue(self.ledger._closed)
        self.assertIsNone(self.ledger._uncertain)
        with self.assertRaises(_StatusRefused):
            self.ledger.abort(acquisition._IssuerDisposition.UNSENT, None)
        self.client.close.assert_called_once_with()
        self.retained.close.assert_called_once_with()

    def test_either_capacity_limit_or_contention_refuses_before_pair(self):
        original = self.budget
        self.drive()
        self.assertEqual(len(original.holds), 1)
        first = self.ledger
        for kind in ("same", "busy", "other", "full"):
            with self.subTest(kind=kind):
                key = "operator" if kind == "same" else kind
                other = SimpleNamespace(_snapshot=replace(first._snapshot, operator_id=key))
                if kind == "other":
                    original.reserve(other, "44" * 32)
                    continue
                if kind == "busy":
                    original.lock.acquire()
                try:
                    with self.assertRaises(_StatusRefused):
                        original.reserve(other, "55" * 32)
                finally:
                    if kind == "busy":
                        original.lock.release()
        self.assertEqual(len(original.holds), 2)
        self.assertIs(original.holds["operator", "session"], first)

    def test_fresh_attempt_not_reused_or_exported_on_lost_reservation(self):
        other = SimpleNamespace(_snapshot=replace(self.h.snapshot, operator_id="second"))
        self.budget.reserve(other, "55" * 32)
        with self.assertRaises(_StatusRefused):
            self.budget.reserve(self.ledger, "55" * 32)
        reserve = self.budget.reserve

        def lost(ledger, attempt):
            reserve(ledger, attempt)
            raise RuntimeError()

        self.budget.reserve = lost
        self.drive()
        self.assertIs(self.budget.holds["operator", "session"], self.ledger)
        self.socket_api.socketpair.assert_not_called()

    def test_lost_owner_or_changed_evidence_before_commit(self):
        for fault in ("caller", "cutoff", "snapshot", "action", "spent", "clock", "epoch", "substitution",
                      "candidate", "custody", "budget", "busy", "recursive", "zero"):
            with self.subTest(fault=fault):
                self.setUp()
                self.original = self.case.reserve
                self.case.reserve = lambda command, cutoff: self.alter(fault, command, cutoff)
                self.drive()
                self.assertEqual(len(self.case.allocations), 1)
                self.socket_api.socketpair.assert_not_called()
                self.assertFalse(self.budget.holds)
                self.assertTrue(self.ledger._aborted)

    def alter(self, fault, command, cutoff):
        link = self.case.d.link
        ledger = self.ledger
        self.change_before_commit(fault, link, ledger, cutoff)
        if fault == "substitution":
            command = replace(command)
        if fault == "cutoff":
            cutoff += 1
        if fault == "busy":
            with self.budget.lock:
                return self.original(command, cutoff)

        def entropy(size):
            self.assertFalse(self.h.slot.fence.locked())
            if fault == "recursive":
                with self.assertRaises(_StatusRefused):
                    self.original(command, cutoff)
            return ("00" if fault == "zero" else "56") * size

        with patch.object(manager_status.secrets, "token_hex", entropy):
            return self.original(command, cutoff)

    def change_before_commit(self, fault, link, ledger, cutoff):
        if fault == "caller":
            link.creator += 1
        if fault == "snapshot":
            self.h.slot.snapshot = replace(self.h.snapshot)
        if fault == "spent":
            ledger._lineage = replace(ledger._lineage, nonce="88" * 32)
        if fault == "action":
            link.confirmation = "33" * 32
        if fault == "clock":
            self.h.os.clock = cutoff
        if fault == "epoch":
            self.h.os.version += 1
        if fault == "candidate":
            ledger._ingress.candidate = None
        if fault == "custody":
            self.case.d.live = False
        if fault == "budget":
            self.h.slot.budget = manager_status._AdmissionBudget()

    def test_original_status_required_even_after_confirmation(self):
        for change in (lambda h: setattr(h.server, "_closed", True),
                       lambda h: setattr(h.server, "_confirmation", None),
                       lambda h: setattr(h.os, "exclusive", False),
                       lambda h: setattr(h.supervisor, "status_owner", copy(h.server)),
                       lambda h: setattr(h.supervisor, "status_connection", object())):
            with self.subTest(change=change):
                self.setUp()
                reserve = self.case.reserve

                def replace_at_commit(command, cutoff):
                    change(self.h)
                    return reserve(command, cutoff)

                self.case.reserve = replace_at_commit
                self.drive()
                self.assertEqual(len(self.case.allocations), 1)
                self.socket_api.socketpair.assert_not_called()
                self.assertFalse(self.budget.holds)

    def test_pre_allocation_loss_is_the_managers_own_revocation(self):
        for fault in ("connection", "owner", "confirmation", "exclusive"):
            with self.subTest(fault=fault):
                self.setUp()
                h = self.h
                reserve = self.case.reserve

                def change(command, cutoff):
                    if fault == "connection":
                        h.supervisor.status_connection = object()
                    if fault == "owner":
                        h.supervisor.status_owner = copy(h.server)
                    if fault == "confirmation":
                        h.server._confirmation = None
                    if fault == "exclusive":
                        h.os.exclusive = False
                    return reserve(command, cutoff)

                self.case.reserve = change
                self.drive()
                self.assertTrue(h.server._revoked)
                self.assertTrue(h.server._closed)
                self.assertIsNotNone(self.ledger._spend_ack)
                self.assertIsNone(self.ledger._attempt)
                self.assertFalse(self.budget.holds)
                self.socket_api.socketpair.assert_not_called()

    def test_ambiguous_adoption_holds_original_objects_without_reclosing(self):
        for fault in ("lost", "attempt", "reservation", "denied", "again", "closed"):
            with self.subTest(fault=fault):
                self.setUp()
                adopt = self.ledger.adopt

                def interrupt(pair):
                    if fault == "closed":
                        self.h.server._closed = True
                    if fault == "reservation":
                        self.budget.holds["operator", "session"] = None
                    if fault == "attempt":
                        pair = replace(pair, attempt_id="67" * 32)
                    if fault == "denied":
                        self.ledger.deny(self.h.snapshot.cell)
                    adopt(pair)
                    if fault == "again":
                        return adopt(pair)
                    raise RuntimeError()

                self.ledger.adopt = interrupt
                self.drive()
                state, pending = self.ledger._uncertain
                self.assertIs(state, acquisition._IssuerDisposition.PAIR_UNCERTAIN)
                self.assertIs(pending[0], self.client)
                self.assertIs(pending[1], self.retained)
                self.authorize.assert_not_called()
                self.client.close.assert_not_called()
                self.retained.close.assert_not_called()
                self.assertFalse(self.ledger._closed)

    def test_fault_before_adoption_closes_in_continuation(self):
        self.stage.side_effect = ValueError()
        self.drive()
        self.assertIsNone(self.ledger._pair)
        self.client.close.assert_called_once_with()
        self.retained.close.assert_called_once_with()
        self.assertEqual(len(self.budget.holds), 1)

    def test_both_closes_outside_fence_and_first_interruption_retained(self):
        first = KeyboardInterrupt()
        locked = []

        def close_client():
            locked.append(self.h.slot.fence.locked())
            raise first

        self.client.close.side_effect = close_client
        self.retained.close.side_effect = SystemExit()
        self.assertIs(self.drive(KeyboardInterrupt), first)
        self.assertEqual(locked, [False])
        self.retained.close.assert_called_once_with()
        self.assertFalse(self.ledger._closed)
        self.assertEqual(len(self.budget.holds), 1)

    def test_changed_pin_is_not_closed_by_number(self):
        def revoke(*args):
            self.pins.pop(9)
            return False

        self.authorize.side_effect = revoke
        self.drive()
        self.client.close.assert_not_called()
        self.retained.close.assert_called_once_with()
        self.assertFalse(self.ledger._closed)
        self.assertEqual(len(self.budget.holds), 1)


class DesktopMatchedRetirementTests(unittest.TestCase):
    """The matched pre-grant refusal retires an entry, never the foreground."""

    def setUp(self):
        self.case = DesktopAllocationTests()
        self.case.setUp()
        self.h = self.case.h
        self.d = self.case.case.d
        self.control = self.case.case.endpoint
        self.control.fileno = Mock(return_value=8)
        self.control.close = Mock(side_effect=self.close_control)

    def close_control(self):
        self.d.kernel.event("control-close")
        self.control.fileno.return_value = -1

    def assert_held(self):
        self.assertIsNone(self.d.session.retirement)
        self.assertIsNone(self.h.slot.withdrawal)
        self.assertIs(self.h.slot.registration, self.h.ledger._ack)
        self.assertIsNone(self.d.session.finished)
        self.assertEqual(len(self.d.outbound), 1)

    def test_original_control_and_child_retire_without_releasing_capacity(self):
        self.case.drive()
        h, d = self.h, self.d
        self.control.close.assert_called_once_with()
        self.assertEqual([n for n in d.kernel.calls if n in ("stop", "wait", "control-close")],
                         ["control-close", "stop", "wait"])
        self.assertIsNotNone(d.session.retirement)
        self.assertIs(d.session.retirement[0], h.supervisor.reap)
        self.assertIs(d.session.retirement[1], h.slot.withdrawal)
        self.assertIs(h.slot.withdrawal.registration, h.ledger._ack)
        self.assertIsNone(h.slot.registration)
        self.assertIs(d.reserved, d.link)
        self.assertEqual(len(d.outbound), 1)
        self.assertEqual(list(self.case.budget.holds.values()), [h.ledger])
        with self.assertRaises(_StatusRefused):
            h.ledger.finish_invocation(h.snapshot.cell)
        self.control.close.assert_called_once_with()
        self.assertEqual(d.kernel.calls.count("wait"), 1)

    def test_matched_failure_before_attach_still_owns_control(self):
        self.h.ingress.read_once = Mock(side_effect=ValueError())
        self.case.drive()
        self.assertEqual(self.h.ledger._phase, "MATCHING")
        self.control.close.assert_called_once_with()
        self.assertEqual(self.d.kernel.calls.count("wait"), 1)
        self.assertIsNotNone(self.d.session.retirement)
        self.case.socket_api.socketpair.assert_not_called()

    def test_first_interruption_in_control_close_survives_wait_failure(self):
        first = KeyboardInterrupt()
        self.control.close.side_effect = first
        self.d.kernel.waitid = Mock(side_effect=SystemExit())
        self.assertIs(self.case.drive(BaseException), first)
        self.d.kernel.waitid.assert_called_once()
        self.assert_held()

    def test_uncertain_control_and_pair_preserve_holds_after_reap(self):
        for fault in ("lost", "open", "pair", "reconcile", "cross", "pin"):
            with self.subTest(fault=fault):
                self.setUp()
                if fault == "lost":
                    def lose():
                        self.close_control()
                        raise OSError()
                    self.control.close.side_effect = lose
                if fault == "open":
                    self.control.close.side_effect = None
                if fault == "pair":
                    self.case.client.close.side_effect = OSError()
                if fault == "reconcile":
                    self.h.ingress.reconcile = Mock(return_value=False)
                if fault == "cross":
                    def change(cell):
                        self.h.ingress.candidate = replace(self.h.ingress.candidate)
                        return True
                    self.h.ingress.reconcile = change
                if fault == "pin":
                    self.case.authorize.side_effect = lambda *_: setattr(self.case.case, "pin", None)
                self.case.drive()
                self.assertIsNotNone(self.h.supervisor.reap)
                self.assert_held()
                self.assertEqual(self.control.close.call_count, int(fault in ("open", "lost", "pair")))
                self.assertEqual(len(self.case.budget.holds), 1)

    def test_original_deadline_and_clock_floor_bind_the_consuming_wait(self):
        for stamp in (109, 1000):
            self.setUp()
            def close(stamp=stamp):
                self.close_control()
                self.h.os.clock = stamp
            self.control.close.side_effect = close
            self.case.drive()
            self.control.close.assert_called_once_with()
            self.assertIn("stop", self.d.kernel.calls)
            self.assertNotIn("wait", self.d.kernel.calls)
            self.assert_held()

    def test_lost_wait_and_revocation_keep_registration_held(self):
        for fault in ("lost", "revoked", "incarnation", "generation"):
            self.setUp()
            wait = self.d.kernel.waitid

            def finish(*args):
                result = wait(*args)
                if fault == "lost":
                    raise OSError()
                if fault == "revoked":
                    self.h.os.revoked = True
                if fault == "incarnation":
                    self.h.supervisor.creation = replace(self.d.kernel.creation)
                if fault == "generation":
                    self.h.os.version += 1
                return result

            self.d.kernel.waitid = finish
            self.case.drive()
            self.assertEqual(self.d.kernel.calls.count("wait"), 1)
            self.assert_held()

    def test_constructor_failure_after_attach_still_closes_matched_control(self):
        with patch.object(acquisition, "_IssuerContinuation", side_effect=ValueError()):
            self.case.drive()
        self.assertIsNotNone(self.h.ledger._command)
        self.assertFalse(self.h.ledger._aborted)
        self.control.close.assert_called_once_with()
        self.assertIsNotNone(self.d.session.retirement)

    def test_uncertain_adoption_does_not_release_registration_or_retry(self):
        real = self.h.ledger.adopt

        def lost(pair):
            real(pair)
            raise OSError()

        self.h.ledger.adopt = lost
        self.case.drive()
        self.assert_held()
        self.assertIsNotNone(self.h.supervisor.reap)
        self.control.close.assert_not_called()
        self.case.client.close.assert_not_called()
        self.case.retained.close.assert_not_called()

    def test_lost_abort_keeps_spent_registration_held(self):
        self.h.ledger.abort = Mock(side_effect=OSError())
        self.case.drive()
        self.assert_held()
        self.control.close.assert_not_called()
        self.assertIsNotNone(self.h.supervisor.reap)

    def test_issuer_floor_advanced_past_supervisor_blocks_rollback(self):
        def advance(*args):
            self.h.os.clock = 117
            self.h.ledger._cursor.sample()
            return False

        def regress():
            self.close_control()
            self.h.os.clock = 116

        self.case.authorize.side_effect = advance
        self.control.close.side_effect = regress
        self.case.drive()
        self.assert_held()
        self.assertEqual(self.h.ledger._cursor.last, 117)
        self.assertIn("stop", self.d.kernel.calls)
        self.assertNotIn("wait", self.d.kernel.calls)

    def test_unconsumed_match_deadline_stays_tighter_than_authority(self):
        case, h, d = self.case.case, self.h, self.d
        h.snapshot = d.snapshot = replace(d.snapshot, authority_expiry_ns=800_000_000)
        h.arm = replace(h.arm, expires=700_000_000)
        d.frames = [d.start]
        d.reserved = None
        h.os.clock = 100
        h.supervisor = desktop_manager._ChildSupervisor(h.g, h.snapshot, d.kernel)
        d.accept()
        h.ingress.read_once = Mock(side_effect=ValueError())

        def expire():
            self.close_control()
            h.os.clock = 110 + acquisition._MATCH_WINDOW_NS

        self.control.close.side_effect = expire
        case.drive()
        self.assert_held()
        self.control.close.assert_called_once_with()
        self.assertEqual(h.supervisor.cutoff, 110 + acquisition._MATCH_WINDOW_NS)
        self.assertIn("stop", d.kernel.calls)
        self.assertNotIn("wait", d.kernel.calls)


class _InjectedPicker(_DesktopHarness):
    """Scripted post-entry deposit, supervisor and peer. No live descriptors or route."""

    def __init__(self):
        super().__init__()
        self.supervisor = self
        self.accept()
        self.link.phase = "presenting"
        with patch.object(acquisition, "_boottime", self.u2.os.now):
            self.link.acknowledge(self.snapshot, encode_ordinary_launch_intent(parse_ordinary_launch_args(())), 1000)
        self.link.phase = "discovery-ready"
        self.session.source = self
        self.floor = self.now = 1500
        self.pins = desktop_manager._ForegroundPins(
            "owner", "seat", "endpoint", _STATUS_BOOT, "resume",
            desktop_manager.composer._BootMoment(180_000_000_000, _STATUS_BOOT, "resume"))
        self.require_current = self.current_picker
        self.instances = tuple(desktop_manager.DiscoveryInstance(t.kind, t.label, True, "subscription")
                               for t in (GOOGLE, CLAUDE, PERSONAL))
        rows = tuple(DiscoveryRow(
            replace(t, model=MODEL), f"{t.kind}--{t.label}", f"{MODEL} - {t.kind}/{t.label}",
            DiscoveryBilling.NO_CHARGE, DiscoveryBilling.NO_CHARGE,
        ) for t in (GOOGLE, CLAUDE, PERSONAL))
        self.catalog = DiscoveryCatalog(rows, (), None, DiscoverySuggestionStatus.ABSENT)
        raw = discovery_config._encode_config(self.catalog)
        self.collected = discovery_config.StockDiscoveryConfig(raw, self.catalog)
        self.placement_digest = "a" * 64
        self.context = desktop_manager.route.OrdinarySelectionContext(
            "picker", sha256(raw).hexdigest(), PLACEMENT, self.placement_digest)
        held = desktop_manager.route.HeldOrdinaryDiscovery(self.context, self.collected, self.catalog)
        self.original = desktop_manager._RetainedDiscovery(
            self.collected, held, self.instances, "workspace", self.snapshot.workspace_sha256,
            self.labels["workspace"], self.pins, self.require_current)
        self.created = desktop_manager._PaneCreation(object(), object())
        self.settlement = desktop_manager._PaneSettlement(
            self.created, self.created.child, self.created.master, (), False)
        self.outbound.clear()
        self.events = []
        self.traffic = [self.input(b"\x03")]
        self.keys = []
        self.sizes = []
        self.resets = []
        self.caps = []
        self.pane_output = b"".join(row.display_label.encode() + b"\n" for row in rows)
        self.prepare = Mock(side_effect=AssertionError)
        self.submit = Mock(side_effect=AssertionError)

    @staticmethod
    def input(data, flags=0, epoch=1):
        return bytes((1, 20, flags, 0)) + epoch.to_bytes(4, "big") + len(data).to_bytes(2, "big") + data

    def current_picker(self, pins):
        self.u2.assertIs(pins, self.pins)
        self.u2.assertFalse(self.session.fence.locked())
        self.now += 1
        return replace(pins.expiry, nanoseconds=self.now)

    def take(self, owner):
        self.u2.assertIs(owner, self.session)
        self.events.append("take")
        return self.original

    def create(self, claim, config, limit):
        self.u2.assertIs(config, self.collected)
        self.u2.assertIs(claim, self.session.pane)
        self.events.append("create")
        self.claim = claim
        return self.created

    def creation_for(self, claim):
        self.u2.assertIs(claim, self.claim)
        return self.created

    def alive(self, child):
        return child is self.created.child

    def abort(self, claim):
        self.events.append("abort")
        self.u2.assertIs(claim, self.claim)
        return self.settlement

    def read(self, master, size, limit):
        self.u2.assertIs(master, self.created.master)
        self.u2.assertEqual(size, 65536)
        return self.pane_output

    def resize(self, master, rows, cols, limit):
        self.u2.assertIs(master, self.created.master)
        self.sizes.append((rows, cols))

    def write(self, master, data, limit):
        self.u2.assertIs(master, self.created.master)
        self.keys.append(data)
        return len(data)

    def connected(self):
        return self.live

    def wait(self, master, limit):
        self.u2.assertIs(master, self.created.master)
        if self.frames:
            return "input"
        item = self.traffic.pop(0)
        if isinstance(item, bytes):
            self.frames.append(item)
            return "input"
        if item == "hangup":
            self.live = False
        if item == "timer":
            self.now = limit
        return item

    def send(self, raw, limit):
        if raw[1] == 2:
            return super().send(raw, limit)
        self.outbound.append(raw)
        self.caps.append(limit)
        if raw[1] == 18:
            self.resets.append(raw[2])
            self.frames.append(b"\x01\x13\0\0" + raw[4:12] + b"\0\x18\0\x50")
        return len(raw)

    def run(self):
        try:
            return self.session.run_picker()
        finally:
            self.prepare.assert_not_called()
            self.submit.assert_not_called()
            self.u2.assertIsNone(self.session.final_disposition)


class DesktopPickerProofTests(unittest.TestCase):
    def test_full_picker_preserves_all_rows_and_only_verified_cancel_finishes(self):
        d = _InjectedPicker()
        d.traffic.insert(0, "output")
        self.assertIs(d.run(), d.settlement)
        self.assertEqual(d.events, ["take", "create", "abort"])
        self.assertEqual([r[1] for r in d.outbound], [18, 16, 17, 18, 16])
        self.assertEqual(d.resets, [1, 5])
        self.assertEqual(d.outbound[2][10:], d.pane_output)
        self.assertEqual(len(d.original.held.catalog.rows), 3)
        self.assertEqual(d.outbound[4][:8], b"\x01\x10\x04\0\0\0\0\x02")
        self.assertEqual(d.caps[:2], [5_000_000_110] * 2)
        self.assertEqual(d.caps[2], d.session.exchange.f0 + 120_000_000_000)
        self.assertEqual(d.caps[-1], d.pins.expiry.nanoseconds)
        self.assertEqual(d.session.limit, 1000)
        self.assertEqual(d.session.exchange.reason, "tokenizer-cancel")
        self.assertEqual(d.link.phase, "picker-refused")
        self.assertFalse(d.keys)
        self.assertEqual([s for s, _ in d.received], [3, 66, 1034, 1034, 1034])
        for attempt in (d.run, d.session.take_discovery, d.session.pane.abort,
                        lambda: d.session.spawn_pane(d.original)):
            with self.assertRaises(_StatusRefused):
                attempt()
        self.assertEqual(d.events, ["take", "create", "abort"])

    def test_no_final_or_reset_after_disconnect_or_direct_user_cancel(self):
        for event in ("hangup", b"", b"\x01\x16\x01", b"\x01\x16\x02", b"\x01\x16\x03"):
            with self.subTest(event=event):
                d = _InjectedPicker()
                d.traffic = [event]
                with self.assertRaises(_StatusRefused):
                    d.run()
                self.assertEqual(d.events, ["take", "create", "abort"])
                self.assertEqual(d.session.pane.state, "aborted")
                self.assertEqual(d.session.exchange.lost, event in ("hangup", b""))
                self.assertEqual(d.resets, [1])
                self.assertEqual(len(d.outbound), 2)
                self.assertFalse(d.keys)

    def test_custody_loss_or_lost_creation_never_retries(self):
        for name in ("closed_master", "reaped_child", "creation", "remaining_handles", "relay_live"):
            with self.subTest(name=name):
                d = _InjectedPicker()
                d.settlement = replace(d.settlement, **{name: object()})
                with self.assertRaises(_StatusRefused):
                    d.run()
                self.assertEqual(d.session.pane.state, "uncertain")
                self.assertEqual(d.resets, [1])
                self.assertEqual(d.events.count("abort"), 1)
        d = _InjectedPicker()
        original = d.create
        first = KeyboardInterrupt()
        def lost(*args):
            original(*args)
            raise first
        d.create = lost
        with self.assertRaises(KeyboardInterrupt) as raised:
            d.run()
        self.assertIs(raised.exception, first)
        self.assertEqual(d.events, ["take", "create", "abort"])
        self.assertIs(d.session.pane.settlement, d.settlement)
        self.assertFalse(d.outbound)

    def test_expired_unmatched_or_changed_deposit_never_creates(self):
        for name in ("floor", "now", "phase", "pins", "workspace", "filter", "catalog", "placement",
                     "instances", "seat", "label", "current", "origin", "replay", "expiry"):
            with self.subTest(name=name):
                d = _InjectedPicker()
                if name == "floor":
                    d.now -= 1
                elif name == "now":
                    d.now = 5_000_000_109
                elif name == "phase":
                    d.link.phase = "entry-retired"
                elif name == "pins":
                    d.original = replace(d.original, pins=replace(d.pins))
                elif name == "workspace":
                    d.original = replace(d.original, workspace_id="other")
                elif name == "filter":
                    d.provider_filter = "google"
                elif name == "catalog":
                    d.catalog = replace(d.catalog)
                elif name == "placement":
                    d.placement_digest = "b" * 64
                elif name == "instances":
                    d.instances = d.instances[:1]
                    d.original = replace(d.original, instances=d.instances)
                elif name == "seat":
                    d.pins = replace(d.pins, seat="elsewhere")
                elif name == "label":
                    d.labels["workspace"] = "different"
                elif name == "current":
                    d.require_current = lambda pins: True
                elif name == "origin":
                    d.link.peer = object()
                elif name == "replay":
                    d.take = lambda *_: replace(d.original)
                else:
                    d.pins = replace(d.pins, expiry=replace(d.pins.expiry, nanoseconds=d.now + 1))
                with self.assertRaises(ProviderIntegrityError):
                    d.run()
                self.assertNotIn("create", d.events)
                self.assertFalse(d.outbound)

    def test_relay_and_resize_use_original_custody_and_ignore_stale_resize(self):
        d = _InjectedPicker()
        d.pane_output = b"x" * 16384 + b"\x07z"
        resize = b"\x01\x15\0\0\0\0\0\x01\0\x19\0\x51"
        d.traffic[:0] = ["output", d.input(b"a"), d.input(b"\r", 1),
                         resize, resize[:7] + b"\0" + resize[8:], d.input(b"\x1b", 2), "timer"]
        d.run()
        self.assertEqual(d.keys, [b"a", b"\r", b"\x1b"])
        self.assertEqual(d.sizes, [(25, 81)])
        self.assertEqual([len(p) for p in d.outbound if p[1] == 17], [16394, 11])
        self.assertEqual(d.outbound[3][-1:], b"z")

    def test_wire_bounds_and_bad_ack_do_not_authorize_any_effect(self):
        for record in (_InjectedPicker.input(b""), _InjectedPicker.input(b"x", 1),
                       _InjectedPicker.input(b"x", 2), _InjectedPicker.input(b"x", 3),
                       _InjectedPicker.input(b"x", epoch=2), _InjectedPicker.input(b"x" * 1025),
                       b"\x01\x15\0\0\0\0\0\x01\0\0\0\x51", b"\x01\x13" + bytes(14)):
            with self.subTest(record=record[:12]):
                d = _InjectedPicker()
                d.traffic.insert(0, record)
                with self.assertRaises(_StatusRefused):
                    d.run()
                self.assertEqual(d.events.count("abort"), 1)
                self.assertFalse(d.keys or d.sizes)
        d = _InjectedPicker()
        d.frames.append(b"\x01\x13" + bytes(14))
        with self.assertRaises(_StatusRefused):
            d.run()
        self.assertEqual(d.resets, [1])

    def exit_reset_with(self, stack, *frames, op=5):
        """Queue frames ahead of the answer to the reset with this op. Count tokenizer inputs."""
        d = _InjectedPicker()
        send, fed = d.send, []
        real = desktop_manager.interaction._ForegroundInteraction.on_input

        def counted(interaction, *args):
            fed.append(args)
            return real(interaction, *args)

        def queued(raw, limit):
            if raw[:3] == bytes((1, 0x12, op)):
                d.frames.extend(frames)
            return send(raw, limit)

        d.send = queued
        stack.enter_context(patch.object(desktop_manager.interaction._ForegroundInteraction, "on_input", counted))
        return d, fed

    def test_exit_reset_skips_cancelled_epoch_input_without_effect(self):
        resize = b"\x01\x15\0\0\0\0\0\x01\0\x18\0\x50"
        cases = {"resize, held picker CR": (resize, _InjectedPicker.input(b"\r", flags=1)),
                 "input": (_InjectedPicker.input(b"x"),),
                 "resize, input": (resize, _InjectedPicker.input(b"x"))}
        for case, frames in cases.items():
            with self.subTest(case=case), ExitStack() as stack:
                d, fed = self.exit_reset_with(stack, *frames)
                try:
                    outcome = d.run()
                except _StatusRefused as refusal:
                    outcome = refusal
                self.assertIs(outcome, d.settlement)
                # Only the cancel reached the tokenizer. The reset's input fed, forwarded and resized nothing.
                self.assertEqual(len(fed), 1)
                self.assertEqual(d.session.exchange.interaction.stage, "closed")
                self.assertEqual((d.keys, d.sizes, d.frames), ([], [], []))
                self.assertEqual(d.resets, [1, 5])
                self.assertEqual(d.session.exchange.reason, "tokenizer-cancel")
                self.assertEqual(d.link.phase, "picker-refused")

    def test_exit_reset_still_refuses_malformed_input_and_relay_reset_input(self):
        good = _InjectedPicker.input(b"x")
        cases = {
            "length": good[:8] + (2).to_bytes(2, "big") + b"x",
            "flags": _InjectedPicker.input(b"x", flags=3),
            "picker CR data": _InjectedPicker.input(b"x", flags=1),
            "escape data": _InjectedPicker.input(b"x", flags=2),
            "reserved": good[:3] + b"\x01" + good[4:],
            "future epoch": _InjectedPicker.input(b"x", epoch=2),
            "empty": good[:8] + b"\0\0",
        }
        for case, frame in cases.items():
            with self.subTest(case=case), ExitStack() as stack:
                d, fed = self.exit_reset_with(stack, frame)
                with self.assertRaises(_StatusRefused):
                    d.run()
                self.assertEqual((len(fed), d.keys, d.sizes, d.resets), (1, [], [], [1, 5]))
                self.assertNotEqual(d.link.phase, "picker-refused")
        with self.subTest(case="input before the relay reset's answer"), ExitStack() as stack:
            d, fed = self.exit_reset_with(stack, good, op=1)
            with self.assertRaises(_StatusRefused):
                d.run()
            self.assertEqual((fed, d.keys, d.resets), ([], [], [1]))

    def test_exit_reset_never_reuses_ack(self):
        d = _InjectedPicker()
        send = d.send
        def replay(raw, limit):
            if raw[:3] == b"\x01\x12\x05":
                d.frames.append(b"\x01\x13\0\0\0\0\0\0\0\0\0\x01\0\x18\0\x50")
            return send(raw, limit)
        d.send = replay
        with self.assertRaises(_StatusRefused):
            d.run()
        self.assertEqual([r[1] for r in d.outbound], [18, 16, 18])
        self.assertEqual(d.events.count("abort"), 1)

    def test_reentrant_current_poison_and_swapped_supervisor(self):
        for scenario in ("reenter", "swap", "revoke"):
            with self.subTest(scenario=scenario):
                d = _InjectedPicker()
                def change(pins):
                    if scenario == "reenter":
                        with self.assertRaises(_StatusRefused):
                            d.session.picker.sample(pins)
                    if scenario == "swap":
                        d.supervisor = object()
                    if scenario == "revoke":
                        d.u2.ledger._denied = True
                    return d.current_picker(pins)
                d.require_current = change
                d.original = replace(d.original, require_current=change)
                with self.assertRaises(_StatusRefused):
                    d.run()
                self.assertFalse(d.events)
                self.assertTrue(d.session.picker.failed)

    def test_timer_checks_readable_input_before_dispatching_escape(self):
        d = _InjectedPicker()
        d.traffic[:0] = [d.input(b"\x1b"), "timer"]
        wait = d.wait

        def pending(master, until):
            event = wait(master, until)
            if event == "timer":
                d.frames.append(d.input(b"[1;2R"))
            return event

        d.wait = pending
        d.run()
        self.assertFalse(d.keys)
        self.assertEqual(d.session.exchange.reason, "tokenizer-cancel")

    def test_late_callback_child_exit_and_lost_output_stop_the_relay(self):
        for scenario in ("deadline", "dead", "short", "missing", "hup"):
            with self.subTest(scenario=scenario):
                d = _InjectedPicker()
                d.traffic.insert(0, "output")
                read = d.read
                def read_once(*args):
                    result = read(*args)
                    if scenario == "deadline":
                        d.now = d.session.exchange.deadline
                    if scenario == "hup":
                        d.live = False
                    return result
                d.read = read_once
                if scenario == "dead":
                    d.alive = lambda *_: False
                if scenario == "short":
                    d.send = lambda *_: 1
                if scenario == "missing":
                    d.session.source = None
                with self.assertRaises(_StatusRefused):
                    d.run()
                self.assertEqual(d.events.count("abort"), int(scenario != "missing"))
                self.assertNotIn(17, [r[1] for r in d.outbound])

    def test_first_interrupt_survives_ambiguous_cleanup(self):
        d = _InjectedPicker()
        first = SystemExit(2)
        d.wait = Mock(side_effect=first)
        d.abort = Mock(side_effect=KeyboardInterrupt())
        with self.assertRaises(SystemExit) as raised:
            d.run()
        self.assertIs(raised.exception, first)
        d.abort.assert_called_once_with(d.session.pane)
        self.assertEqual(d.session.pane.state, "uncertain")
        with self.assertRaises(_StatusRefused):
            d.session.pane.abort()

    def test_join_real_stream_filters_split_reports_and_alternate_screen(self):
        d = _InjectedPicker()
        parts = iter((b"hi\x1b]52;c;", b"secret\x07\x1b[?1049", b"hbye"))
        d.read = lambda *_: next(parts)
        d.traffic[:0] = ["output", "output", "output", d.input(b"\x1b[12;"), d.input(b"40R"),
                         d.input(b"\x1b[200~a\r\nb\x1b[201~"), d.input(b"\x1b"), d.input(b"[A")]
        d.run()
        visible = b"".join(packet[10:] for packet in d.outbound if packet[1] == 17)
        self.assertEqual(visible, b"hi\x1b[?1049hbye")
        self.assertEqual(d.keys, [b"a  b", b"\x1b[A"])
        self.assertEqual(d.session.exchange.interaction.stage, "closed")
        self.assertEqual(d.events.count("abort"), 1)

    def test_partial_escape_discarded_on_disconnect_without_expiry(self):
        d = _InjectedPicker()
        d.traffic = [d.input(b"\x1b"), "hangup"]
        with self.assertRaises(_StatusRefused):
            d.run()
        self.assertFalse(d.keys)
        self.assertTrue(d.session.exchange.lost)
        self.assertEqual(d.session.exchange.interaction.stage, "closed")
        self.assertEqual(d.session.pane.state, "aborted")

    def test_oversized_paste_refuses_at_own_deadline_with_no_more_input(self):
        d = _InjectedPicker()
        d.traffic = [d.input(b"\x1b[200~" + b"x" * 513), "timer"]
        waits = []
        wait = d.wait
        def timed(master, until):
            waits.append((d.now, until))
            return wait(master, until)
        d.wait = timed
        with self.assertRaises(_StatusRefused):
            d.run()
        self.assertEqual(len(waits), 2)
        self.assertGreater(waits[1][1], waits[0][0] + 2_000_000_000)
        self.assertLess(waits[1][1], waits[1][0] + 2_000_000_000)
        self.assertEqual(d.events.count("abort"), 1)
        self.assertFalse(d.keys)
        self.assertEqual(d.resets, [1])

    def test_startup_input_context_and_stale_partial_never_spill(self):
        d = _InjectedPicker()
        d.frames.append(d.input(b"x", epoch=0))
        with self.assertRaises(_StatusRefused):
            d.run()
        self.assertIsNone(d.session.exchange.interaction)
        self.assertFalse(d.keys)
        for prefix in (b"ignored", b"\x1b", b"\x1b["):
            with self.subTest(prefix=prefix):
                d = _InjectedPicker()
                d.traffic[:0] = [d.input(prefix, epoch=0), d.input(b"A")]
                if prefix == b"ignored":
                    self.assertIs(d.run(), d.settlement)
                    self.assertEqual(d.keys, [b"A"])
                else:
                    with self.assertRaises(_StatusRefused):
                        d.run()
                    self.assertFalse(d.keys)
                self.assertEqual(d.events.count("abort"), 1)

    def test_disconnect_before_take_or_before_spawn_holds_no_pane(self):
        for early in (True, False):
            with self.subTest(early=early):
                d = _InjectedPicker()
                d.connected = Mock(side_effect=[not early, False])
                with self.assertRaises(_StatusRefused):
                    d.run()
                self.assertEqual(d.events, [] if early else ["take"])
                self.assertIsNone(d.session.pane)
                self.assertFalse(d.outbound)

    def test_expired_drain_wins_over_ready_pane_output(self):
        d = _InjectedPicker()
        d.traffic[:0] = [d.input(b"\x1b[200~" + b"x" * 513), "output"]
        wait = d.wait

        def due(master, until):
            event = wait(master, until)
            if event == "output":
                d.now = until
            return event

        d.wait = due
        with self.assertRaises(_StatusRefused):
            d.run()
        self.assertEqual([p[1] for p in d.outbound], [18, 16])
        self.assertEqual(d.events.count("abort"), 1)
        self.assertFalse(d.keys)

    def test_already_due_escape_dispatches_before_another_wait(self):
        d = _InjectedPicker()
        d.traffic.insert(0, d.input(b"\x1b"))
        alive = d.alive

        def late(child):
            if not d.keys and len(d.received) == 4:
                d.now += 50_000_000
            return alive(child)

        d.alive = late
        d.run()
        self.assertEqual(d.keys, [b"\x1b"])
        self.assertEqual(d.events.count("abort"), 1)


class DesktopRefusalBoundaryTests(unittest.TestCase):
    """Neither branch may borrow the other's settlement or final handoff."""

    def test_verified_picker_abort_with_no_registration_does_not_commit(self):
        d = _InjectedPicker()
        owner = d.session
        with patch.object(desktop_manager, "_finish_desktop", wraps=desktop_manager._finish_desktop) as finish:
            self.assertIs(owner.run_picker(), d.settlement)
            self.assertEqual(owner.exchange.reason, "tokenizer-cancel")
            self.assertEqual(d.link.phase, "picker-refused")
            self.assertIs(owner.pane.settlement, d.settlement)
            self.assertIsNone(owner.ledger._slot.winner)
            self.assertIsNone(owner.registration)
            self.assertIsNone(owner.retirement)
            with self.assertRaises(_StatusRefused):
                owner._settle_unmatched()
            finish.assert_not_called()
        self.assertIsNone(owner.final_disposition)
        self.assertIsNone(owner.finished)
        self.assertIsNone(d.link.request)
        self.assertIsNone(d.link.reply)
        self.assertEqual([record[1] for record in d.outbound], [18, 16, 18, 16])
        d.prepare.assert_not_called()
        d.submit.assert_not_called()

    def test_denial_stops_even_an_injected_deposit_before_use(self):
        d = _InjectedPicker()
        owner = d.session
        with owner.fence:
            self.assertTrue(owner.ledger.deny(owner.cell))
        with self.assertRaises(_StatusRefused):
            d.run()
        self.assertEqual(d.events, [])
        self.assertIsNone(owner.discovery)
        self.assertIsNone(owner.pane)
        self.assertIsNone(owner.finished)
        self.assertFalse(d.outbound)

    def test_no_discovery_from_matched_entry_even_with_definite_exit(self):
        for code, value in ((os.CLD_EXITED, 0), (os.CLD_EXITED, 1), (os.CLD_KILLED, int(signal.SIGTERM))):
            with self.subTest(code=code, value=value):
                case = DesktopMatchedRetirementTests()
                case.setUp()
                d = case.d
                owner = d.session
                original = d.kernel.wait_result
                d.kernel.wait_result = os.waitid_result(
                    (original.si_pid, original.si_uid, original.si_signo, value, code))
                case.case.drive()
                self.assertTrue(owner.ledger._unsent)
                self.assertIs(owner.retirement[1], case.h.slot.withdrawal)
                self.assertIs(owner.retirement[0], case.h.supervisor.reap)
                self.assertIsNone(owner.source)
                with self.assertRaises(_StatusRefused):
                    owner.run_picker()
                with owner.fence, self.assertRaises(_StatusRefused):
                    owner.ledger.check_unmatched_end(owner.retirement[1])
                self.assertEqual(d.kernel.calls.count("wait"), 1)
                self.assertEqual(list(case.case.budget.holds.values()), [owner.ledger])
                self.assertIsNone(owner.pane)
                self.assertIsNone(owner.final_disposition)
                self.assertIsNone(owner.finished)
                self.assertEqual([record[1] for record in d.outbound], [2])


class DesktopPairHandoffTests(unittest.TestCase):
    """The actual allocating controller keeps custody even if adoption loses its return."""

    def setUp(self):
        self.fixture = DesktopMatchedRetirementTests()
        self.fixture.setUp()
        self.case = self.fixture.case
        self.h = self.fixture.h
        self.ledger = self.h.ledger

    def check_uncertain(self):
        self.case.drive()
        self.case.authorize.assert_not_called()
        state, pending = self.ledger._uncertain
        self.assertIs(state, acquisition._IssuerDisposition.PAIR_UNCERTAIN)
        self.assertIs(pending[0], self.case.client)
        self.assertIs(pending[1], self.case.retained)
        self.case.client.close.assert_not_called()
        self.case.retained.close.assert_not_called()
        self.fixture.control.close.assert_not_called()
        self.fixture.assert_held()
        self.assertEqual(list(self.case.budget.holds.values()), [self.ledger])

    def test_equal_creation_or_reconciled_ingress_cannot_replace_live_owner(self):
        for fault in ("creation", "retiring", "ingress", "fence"):
            with self.subTest(fault=fault):
                self.setUp()

                def pair(*args):
                    result = self.case.pair(*args)
                    if fault == "creation":
                        self.h.supervisor.creation = replace(self.h.supervisor.creation)
                    if fault == "retiring":
                        self.h.supervisor.disposal_started = True
                    if fault == "ingress":
                        self.ledger._ingress.reconciling = True
                    if fault == "fence":
                        self.h.slot.fence = Lock()
                    return result

                self.case.socket_api.socketpair.side_effect = pair
                self.check_uncertain()
                self.assertIsNone(self.ledger._pair)

    def test_last_adoption_observation_cannot_lose_custody(self):
        for fault in ("pin", "owner", "registration", "capacity", "lost"):
            with self.subTest(fault=fault):
                self.setUp()
                ledger = self.ledger
                sample = ledger._sample

                def change(*args):
                    now = sample(*args)
                    if ledger._pair is not None:
                        if fault == "pin":
                            self.h.supervisor.creation = replace(self.h.supervisor.creation)
                        if fault == "owner":
                            self.h.supervisor.status_connection = object()
                        if fault == "registration":
                            ledger._ingress.candidate = replace(ledger._match)
                        if fault == "capacity":
                            self.case.budget.holds.clear()
                        if fault == "lost":
                            raise RuntimeError()
                    return now

                ledger._sample = change
                self.case.drive()
                self.case.authorize.assert_not_called()
                self.assertIsNotNone(ledger._pair)
                state, pending = ledger._uncertain
                self.assertIs(state, acquisition._IssuerDisposition.PAIR_UNCERTAIN)
                self.assertIs(ledger._pair.client, pending[0])
                self.assertIs(ledger._pair.retained, pending[1])
                self.case.client.close.assert_not_called()
                self.case.retained.close.assert_not_called()
                self.fixture.assert_held()

    def test_external_custody_rechecked_after_entropy_before_reservation(self):
        for fault in ("registration", "pin", "peer"):
            with self.subTest(fault=fault):
                self.setUp()
                observed = []

                def entropy(size):
                    observed.append(self.h.slot.fence.locked())
                    if fault == "registration":
                        self.h.ingress.candidate = replace(self.h.ingress.candidate)
                    if fault == "pin":
                        self.fixture.d.kernel.creation = replace(self.fixture.d.kernel.creation)
                    if fault == "peer":
                        self.h.os.child_peer = lambda _: None
                    return "56" * size

                reserve = self.case.case.reserve

                def allocate(command, cutoff):
                    with patch.object(manager_status.secrets, "token_hex", entropy):
                        return reserve(command, cutoff)

                self.case.case.reserve = allocate
                self.case.drive()
                self.assertEqual(observed, [False])
                self.assertFalse(self.case.budget.holds)
                self.case.socket_api.socketpair.assert_not_called()

    def test_original_snapshots_cross_real_adoption_without_a_grant(self):
        h = self.h
        ledger = self.ledger
        ingress = ledger._ingress
        supervisor = h.supervisor
        seen = []
        held = supervisor.held
        registered = ingress.registered

        def record(child, handle):
            result = held(child, handle)
            if h.slot.fence.locked() and ledger._phase == "ALLOCATED":
                seen.append((ledger._pair, child, handle))
            return result

        supervisor.held = record
        self.case.drive()
        self.case.authorize.assert_called_once()
        # Before and after adoption, then the original pre-send exchange snapshot.
        self.assertEqual([item[0] for item in seen], [None, ledger._pair, ledger._pair])
        for _, child, handle in seen:
            self.assertIs(child, ledger._child)
            self.assertIs(handle, supervisor.creation.handle)
        self.assertTrue(ledger._unsent and ledger._closed)
        self.assertIsNotNone(h.slot.withdrawal)
        with self.assertRaises(_StatusRefused):
            held(ledger._child, supervisor.creation.handle)
        # Reconciliation preserves the historical match, never a live child.
        self.assertIs(registered(h.snapshot.cell, ledger._match), True)
        for cell, match in ((acquisition._InvocationCell(), ledger._match),
                            (h.snapshot.cell, replace(ledger._match))):
            with self.assertRaises(_StatusRefused):
                registered(cell, match)
        ingress.reconciled_match = None
        with self.assertRaises(_StatusRefused):
            registered(h.snapshot.cell, ledger._match)

    def test_supervisor_does_not_accept_copied_child_or_other_creation(self):
        h = self.h
        rejected = []

        def pair(*args):
            child = self.ledger._child
            for other, handle in ((replace(child), child.creation_handle), (child, acquisition._CreationHandle())):
                try:
                    h.supervisor.held(other, handle)
                except _StatusRefused:
                    rejected.append(True)
            return self.case.pair(*args)

        self.case.socket_api.socketpair.side_effect = pair
        self.case.drive()
        self.assertEqual(rejected, [True, True])
        self.case.authorize.assert_called_once()


class DesktopExchangeFinishTests(unittest.TestCase):
    """The original controller must reconcile its own unsent exchange."""

    def setUp(self):
        self.owner = DesktopMatchedRetirementTests()
        self.owner.setUp()
        self.case = self.owner.case
        self.h = self.owner.h
        self.ledger = self.h.ledger
        self.controller = self.owner.d.session.controller

    def test_owner_stops_original_pending_transfer_before_retirement(self):
        self.case.drive()
        holder = self.controller._transfer
        self.assertIsInstance(holder, acquisition._IssuerExchange)
        binding, pair = self.case.authorize.call_args.args
        self.assertIs(holder._transfer.binding, binding)
        self.assertIs(holder._transfer.pair, pair)
        self.assertIs(holder._controller, self.controller)
        self.assertIs(holder._ledger, self.ledger)
        self.assertIs(holder._match, self.h.ingress.candidate)
        self.assertTrue(holder._stopped and holder._denied)
        self.assertFalse(holder._staged or holder._used or self.controller._accepted)
        self.assertIsNone(holder._current)
        self.assertIsNotNone(self.owner.d.session.retirement)
        self.assertTrue(self.ledger._closed and self.ledger._unsent)

    def test_unsent_ledger_cannot_supply_foreground_evidence(self):
        self.case.drive()
        holder = self.controller._transfer
        with self.assertRaises(acquisition.OrdinaryInstalledClientRefused):
            self.ledger.foreground_inputs(holder, None)
        self.assertTrue(self.ledger._denied)
        self.assertFalse(holder._ready_started)

    def test_lost_stop_return_or_crossed_loan_withholds_registration(self):
        for fault in ("lost", "loan", "custody", "holder", "pending", "unknown"):
            with self.subTest(fault=fault):
                self.setUp()
                original = getattr(self.ledger, "stop_exchange", None)
                calls = []

                def stop(cell, holder, loan, custody):
                    calls.append(self.h.slot.fence.locked())
                    if fault == "holder":
                        holder = copy(holder)
                    if fault == "loan":
                        loan = acquisition._DataDisposition.SOCKET_CLOSED
                    if fault == "custody":
                        custody = acquisition._ReceiveCustody()
                    if fault == "pending":
                        custody.arm()
                    if fault == "unknown":
                        holder._loan = loan = acquisition._DataDisposition.UNKNOWN
                    result = original(cell, holder, loan, custody)
                    if fault == "lost":
                        raise OSError()
                    return result

                self.ledger.stop_exchange = stop
                self.case.drive()
                self.owner.assert_held()
                self.assertEqual(calls, [False])
                self.assertTrue(self.controller._transfer._settlement_pending)
                self.assertIsNotNone(self.h.supervisor.reap)
                self.assertEqual(self.owner.d.kernel.calls.count("wait"), 1)
                self.case.client.close.assert_called_once_with()
                self.case.retained.close.assert_called_once_with()
                self.assertEqual(len(self.case.budget.holds), 1)

    def test_unsent_stop_rejects_residual_foreground_state(self):
        stop = self.ledger.stop_exchange

        def corrupt(cell, holder, loan, custody):
            holder._pending_foreground = object()
            return stop(cell, holder, loan, custody)

        self.ledger.stop_exchange = corrupt
        self.case.drive()
        self.owner.assert_held()
        self.assertTrue(self.controller._transfer._settlement_pending)
        self.assertIsNone(self.ledger._stop_receipt)
        self.assertIsNotNone(self.h.supervisor.reap)

    def test_reconciliation_cannot_replace_exchange_or_consuming_wait(self):
        for fault in ("holder", "reap", "pair"):
            with self.subTest(fault=fault):
                self.setUp()
                retire = self.h.supervisor.retire

                def replace_after_wait(*args):
                    result = retire(*args)
                    if fault == "holder":
                        self.controller._transfer = copy(self.controller._transfer)
                    if fault == "reap":
                        self.h.supervisor.reap = replace(self.h.supervisor.reap)
                    if fault == "pair":
                        self.ledger._pair = replace(self.ledger._pair)
                    return result

                self.h.supervisor.retire = replace_after_wait
                self.case.drive()
                self.owner.assert_held()
                self.assertEqual(self.owner.d.kernel.calls.count("wait"), 1)
                self.owner.control.close.assert_called_once_with()

    def test_no_committed_snapshot_staging_or_fence_during_original_call(self):
        current = self.ledger.exchange_current
        refused = []

        def snapshot(holder, transfer, committed):
            result = current(holder, transfer, committed)
            for name, call, args in (
                    ("committed", current, (holder, transfer, True)),
                    ("copy", current, (holder, replace(transfer), False)),
                    ("stage", holder.stage, (transfer.binding, transfer.pair)),
                    ("fence", self.ledger.allocate_fence, (holder._cell,))):
                try:
                    call(*args)
                except (_StatusRefused, acquisition.OrdinaryInstalledClientRefused):
                    refused.append(name)
            return result

        self.ledger.exchange_current = snapshot
        self.case.drive()
        self.assertEqual(refused, ["committed", "copy", "stage", "fence"])
        self.assertFalse(self.controller._accepted)
        self.assertIsNone(self.controller._transfer._native)
        self.assertIsNone(self.controller._transfer._consumption)

    def test_interrupted_stop_preserves_first_interruption_and_retirement_duties(self):
        first = KeyboardInterrupt()
        original = self.ledger.stop_exchange

        def interrupt(*args):
            original(*args)
            raise first

        self.ledger.stop_exchange = Mock(side_effect=interrupt)
        self.assertIs(self.case.drive(KeyboardInterrupt), first)
        self.ledger.stop_exchange.assert_called_once()
        self.owner.assert_held()
        self.assertTrue(self.controller._transfer._settlement_pending)
        self.assertEqual(self.owner.d.kernel.calls.count("wait"), 1)
        self.owner.control.close.assert_called_once_with()

    def test_lost_constructor_return_cannot_skip_stop_obligation(self):
        initialize = acquisition._IssuerExchange.__init__

        def lose(*args, **kwargs):
            initialize(*args, **kwargs)
            raise OSError()

        with patch.object(acquisition._IssuerExchange, "__init__", lose):
            self.case.drive()
        self.owner.assert_held()
        self.assertIsNone(self.ledger._exchange)
        self.assertTrue(self.controller._transfer._settlement_pending)
        self.assertTrue(self.ledger._closed)
        self.assertEqual(self.owner.d.kernel.calls.count("wait"), 1)

    def test_stop_refuses_occupied_fence_without_wait_or_second_attempt(self):
        original = self.ledger.stop_exchange

        def contend(*args):
            with self.h.slot.fence:
                return original(*args)

        self.ledger.stop_exchange = Mock(side_effect=contend)
        self.case.drive()
        self.ledger.stop_exchange.assert_called_once()
        self.owner.assert_held()
        self.assertTrue(self.controller._transfer._settlement_pending)
        self.assertIsNone(self.ledger._stop_receipt)
        self.assertEqual(self.owner.d.kernel.calls.count("wait"), 1)


# B2: the manager_rpc record codec on real in-process AF_UNIX pairs. No path is bound by the
# channel tests, and no host, service or Podman resource is touched.

_RPC_SOCKETS = []
# Bound once, before any test patches the module name.
_Namespace = SimpleNamespace


def _rpc_pair():
    pair = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET | socket.SOCK_NONBLOCK | socket.SOCK_CLOEXEC)
    _RPC_SOCKETS.extend(pair)
    return pair


def _close_rpc_sockets():
    while _RPC_SOCKETS:
        _RPC_SOCKETS.pop().close()


def _rpc_ends(generation, association=None):
    """Two framed ends over one real pair, with real witness sockets that stay quiet."""
    manager_sock, issuer_sock = _rpc_pair()
    revoke, revoke_peer = _rpc_pair()
    lifetime, lifetime_peer = _rpc_pair()
    issuer_pidfd, issuer_pidfd_peer = _rpc_pair()
    pid = os.getpid()
    manager = manager_status._RpcEnd(
        manager_status._StartupEnd("manager_rpc", "manager", pid, manager_sock), "manager", generation,
        (issuer_pidfd,))
    issuer = manager_status._RpcEnd(
        manager_status._StartupEnd("manager_rpc", "issuer", pid, issuer_sock), "issuer", generation,
        (revoke, lifetime))
    if association is not None:
        manager.association = issuer.association = association
        manager.stage = issuer.stage = "started"
    peers = SimpleNamespace(manager=manager_sock, issuer=issuer_sock, revoke=revoke_peer,
                            lifetime=lifetime_peer, issuer_pidfd=issuer_pidfd_peer)
    return manager, issuer, peers


def _enter_released(end, slot):
    """Test-only: enter the stage after the creation records. There is no production setter."""
    assert (end.stage, slot.stage, slot.terminal) == ("started", "started", False)
    end.stage = slot.stage = "released"


class _BridgedRpc:
    """Test-only bridge: the issuer's real end and the manager's real slot on one thread.

    Each issuer request is served by the manager slot before the issuer reads its reply,
    so both real codec directions and the real socket pair are exercised in order.
    """

    def __init__(self, link, lookup=None):
        self.link, self.lookup = link, lookup
        self.calls, self.cutoffs, self.after_send = [], [], []
        ordinal = link.snapshot.event_ordinal
        association = ("5a" * 32, ordinal)
        manager, self.end, self.peers = _rpc_ends(_status_generation()[0], association)
        self.slot = desktop_manager._ManagerSlot(
            manager, link, association[0], ordinal, partial(_raise, AssertionError("no creation over the bridge")))
        send = self.end.send

        def bridged(kind, values, limit):
            send(kind, values, limit)
            try:
                self.slot.serve_one()
            except BaseException as error:
                self.after_send.append(error)

        self.end.send = bridged

    def confirm_action(self, raw, connection, peer, matched, action, cutoff):
        self.calls.append("CONFIRM")
        self.cutoffs.append(cutoff)
        if self.end.stage == "started" and getattr(self.link.supervisor, "phase", None) == "released":
            # The in-process supervisor created and released the child. Creation over the
            # channel is covered by B3a U3 to U6 only.
            _enter_released(self.end, self.slot)
        return self.end.confirm_action(raw, connection, peer, matched, action, cutoff)

    def record_spend(self, wire, limit):
        self.calls.append("CONSUMED")
        return self.end.record_spend(tuple(wire), limit)

    def retirement_record(self, cutoff):
        if self.lookup is not None:
            return self.lookup(cutoff)
        return self.link.supervisor.retirement_record(cutoff)


class RpcHandoffTests(CrossProcessHandoffTests):
    """Every R7 cross-process case again, through the real B2 codec and one real channel."""

    def setUp(self, budget=None):
        patcher = patch.object(sys.modules[__name__], "_LocalManagerChannel", _BridgedRpc)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.addCleanup(_close_rpc_sockets)
        super().setUp(budget)

    def test_confirm_wait_is_the_callers_d(self):
        self.timeline()
        self.drive()
        # D = min(A + acquisition, E, match + window) = 120 + 250 ms here, passed through unchanged.
        self.assertEqual(self.channel.cutoffs, [250_000_120])

    def drive(self, error=_StatusRefused):
        # The harness stubs the acquisition socket module during a drive. The real native
        # record calls still need their flag constants, and nothing else from it.
        def namespace(**fields):
            if "socketpair" in fields:
                fields.update({name: getattr(socket, name) for name in (
                    "MSG_DONTWAIT", "MSG_NOSIGNAL", "MSG_CMSG_CLOEXEC", "MSG_EOR")})
            return _Namespace(**fields)

        with patch.object(sys.modules[__name__], "SimpleNamespace", namespace):
            return super().drive(error)


# B2 manager RPC unit tests. Real in-process AF_UNIX pairs, a scratch-bound server and injected
# custody only. The real /run/oc-sandbox path is never bound, listened on or touched.

_OLD_LAYOUTS = ("_BOOTSTRAP_REQUEST", "_BOOTSTRAP_GRANT", "_PRE_CHALLENGE", "_POST_CHALLENGE", "_CURRENT",
                "_CONSUMED", "_STOP")


def _legal_request():
    intent = acquisition.encode_ordinary_launch_intent(acquisition.parse_ordinary_launch_args(()))
    return acquisition._encode_wire(acquisition._BOOTSTRAP_REQUEST, {
        "version": 1, "request_nonce": "77" * 32, "intent_record": intent.decode("ascii")})


def _wire_value(name, index):
    if name == "version":
        return 1
    if name in acquisition._DEVICE_FIELDS:
        return 7 + index
    if name in acquisition._POSITIVE_INTEGER_FIELDS:
        return 1000 + index
    if name in acquisition._NONCE_FIELDS or name.endswith("_sha256"):
        return f"{index + 1:02x}" * 32
    if name == "intent_record":
        return acquisition.encode_ordinary_launch_intent(acquisition.parse_ordinary_launch_args(())).decode("ascii")
    if name == "bootstrap_request":
        return _legal_request().decode("ascii")
    if name == "reason_code":
        return "deadline"
    return f"id-{index}"


def _vector(layout):
    """One deterministic canonical record per layout. Labels keep their fixed values."""
    values = {name: _wire_value(name, index) for index, name in enumerate(layout.fields)}
    values.update(layout.labels)
    if "request_kind" in values:
        values["request_kind"] = "confirm"
    return acquisition._encode_wire(layout, values)


# Known bytes computed on 514245dd for the seven admitted layouts. B2 must leave them unchanged.
_BASE_VECTORS = {
    "_BOOTSTRAP_REQUEST": (287, "b2e338730fa8239d346d05e7b7278698a97960534659767a815b2432ad0bbbe4"),
    "_BOOTSTRAP_GRANT": (1189, "2760ee028723cfb449a28e72bb5e60e5e648cd0de0c7bfcb37e74ddcfb8808ed"),
    "_PRE_CHALLENGE": (777, "0ea6089b3ef2903989b969ce51d5fa7c75b5796b65043a20348d4b4bf1ba6503"),
    "_POST_CHALLENGE": (967, "2c9e01da3709710e48daa16db89b2c99e6c3a7ebcdb74244524fc498a7bd9ccf"),
    "_CURRENT": (912, "5c43b196f94a5b075a929cded1a28d8bddd78e2182cf744db4813f92119e8018"),
    "_CONSUMED": (1239, "7d26c76c672e3fc83ab45848d359d9a9bde59fd2903aa5e279a10a3b93ca1edf"),
    "_STOP": (794, "80371c446946629244074b3fc14ab89c9172c2922be0ac5c59e98fcf3278bbfc"),
}
_RPC_VECTORS = {
    "relinquished": (400, 512, "b0c40f33156da8c62cff7d9b39b5039b011c42503d4055b2c97fee0ea66e1881"),
    "listening": (344, 512, "846dee333d61555f4df8d59c7e5b81f3e61efe024fc57f0790546a78984a64fc"),
    "start": (694, 1024, "8ccc8eb88a35b96881865ca99fb529ad4809d0d967243aff6078d4725c2097e5"),
    "confirm": (1082, 2048, "9e66364a84aa90171a789138d038041876dc59742ea6fa38871ff5c8d5726ebd"),
    "confirmed": (717, 1024, "12ce6e1fd070b787db568be237f5f1b8f86fd0da48465adaad94e87f928a2094"),
    "consumed": (902, 1024, "a412f16b876970148b8eb9cfd60f000851c6d59d65f61344c2ebc2e97e1bf9d1"),
    "spent_ack": (576, 1024, "0b657f0201b2ae0808c1f2e898094ef1caeaee0204b0518f508e3febe03ed326"),
    "refused": (481, 1024, "9c7a5403cdde0c3114744c122bb991e0b6f4efbc065ce67d98e1e23818db81ae"),
    # B3a creation records (frozen design DATA, computed by B2's own vector method).
    "create_held": (541, 1024, "918097796f0cfdba8994b3ccc7bbaee766e47ab554991b5c28707ade13f675a3"),
    "held": (701, 1024, "783355c7c177ba712746297aea3a8a825fe638a8a2a64e54805fcfd050027b09"),
    "release_exec": (550, 1024, "9eea66cb7712d908867b384a52e7227818a3c324de430c45c711bf4dbe1a76e4"),
    "released": (574, 1024, "1c0c3cbad89161585c1eb9404912d7f27e14343478c66a31945a2cc5107f9b03"),
}
_RPC_NONCE = "5a" * 32


def _rpc_raw(layout, values):
    # A record built outside the codec: the codec's own commitment, canonical JSON, no validation.
    record = {**values, layout.commitment: acquisition._commitment(layout.domain, layout.fields, values)}
    return json.dumps(record, ensure_ascii=True, separators=(",", ":"), allow_nan=False).encode("ascii")


class _RpcClock:
    """A fake BOOTTIME that steps on every read, or replays scripted values first."""

    def __init__(self, now=1_000, step=1):
        self.now, self.step, self.script = now, step, []

    def __call__(self):
        if self.script:
            self.now = self.script.pop(0)
        else:
            self.now += self.step
        return self.now


class ManagerRpcCodecTests(unittest.TestCase):
    """T1 and T2: exact layouts, unchanged admitted vectors and codec refusals."""

    def test_admitted_layout_vectors_are_unchanged(self):
        for name, (size, digest) in _BASE_VECTORS.items():
            with self.subTest(layout=name):
                layout = getattr(acquisition, name)
                raw = _vector(layout)
                self.assertEqual((len(raw), sha256(raw).hexdigest()), (size, digest))
                self.assertEqual(acquisition._decode_wire(layout, raw), json.loads(raw))

    def test_rpc_layout_vectors_caps_and_commitment_domains(self):
        self.assertEqual(tuple(manager_status._RPC_LAYOUTS), tuple(_RPC_VECTORS))
        request = _legal_request()
        self.assertEqual(len(request), 287)
        for kind, (size, cap, digest) in _RPC_VECTORS.items():
            with self.subTest(kind=kind):
                layout = manager_status._RPC_LAYOUTS[kind]
                self.assertEqual((layout.limit, layout.domain), (cap, b"manager rpc " + kind.encode("ascii")))
                self.assertEqual(layout.labels[0], ("kind", kind))
                self.assertEqual(layout.commitment, "rpc_sha256")
                raw = _vector(layout)
                self.assertEqual((len(raw), sha256(raw).hexdigest()), (size, digest))
                decoded = acquisition._decode_wire(layout, raw)
                self.assertEqual(decoded, json.loads(raw))
                # Exactly one layout accepts each record.
                self.assertEqual([other for other, candidate in manager_status._RPC_LAYOUTS.items()
                                  if acquisition._decode_wire(candidate, raw) is not None], [kind])
        nested = json.loads(_vector(manager_status._RPC_LAYOUTS["confirm"]))["bootstrap_request"]
        self.assertEqual(nested.encode("ascii"), request)
        self.assertEqual(manager_status._RPC_LAYOUTS["relinquished"].fields[:6], manager_status._RPC_STARTUP)
        self.assertNotIn("association_nonce", manager_status._RPC_LAYOUTS["listening"].fields)
        for kind in ("start", "confirm", "confirmed", "consumed", "spent_ack", "refused"):
            self.assertEqual(manager_status._RPC_LAYOUTS[kind].fields[:8], manager_status._RPC_ASSOCIATION)

    def test_largest_values_stay_inside_each_cap(self):
        top = 2**64 - 1
        for kind, layout in manager_status._RPC_LAYOUTS.items():
            with self.subTest(kind=kind):
                values = json.loads(_vector(layout))
                del values[layout.commitment]
                for name in layout.fields:
                    if type(values[name]) is int and name != "version":
                        values[name] = top
                    elif name.endswith("_sha256") or name in acquisition._NONCE_FIELDS:
                        values[name] = "f" * 64
                    elif name == "request_kind":
                        values[name] = "consumed"
                raw = acquisition._encode_wire(layout, values)
                self.assertIsNotNone(raw)
                self.assertLessEqual(len(raw), layout.limit)

    def test_codec_refusals(self):
        for kind, layout in manager_status._RPC_LAYOUTS.items():
            raw = _vector(layout)
            values = json.loads(raw)
            del values[layout.commitment]
            with self.subTest(kind=kind):
                decode = partial(acquisition._decode_wire, layout)
                self.assertIsNone(decode(raw + b" "))
                self.assertIsNone(decode(b"{" + b" " * layout.limit))
                self.assertIsNone(decode(raw.replace(b'{"version":1,', b'{ "version":1,')))
                reordered = dict(reversed(list(json.loads(raw).items())))
                self.assertIsNone(decode(json.dumps(reordered, separators=(",", ":")).encode("ascii")))
                self.assertIsNone(decode(raw.replace(values["service_epoch_sha256"].encode(), b"ee" * 32)))
                for label, other in (("kind", "refused" if kind != "refused" else "start"),
                                     ("phase", "manager_to_issuer" if values["phase"] != "manager_to_issuer"
                                      else "issuer_to_manager")):
                    self.assertIsNone(decode(_rpc_raw(layout, {**values, label: other})))
                    self.assertIsNone(acquisition._encode_wire(layout, {**values, label: other}))
                self.assertIsNone(acquisition._encode_wire(layout, {**values, "version": 2}))
                self.assertIsNone(acquisition._encode_wire(layout, {**values, "rpc_sequence": 0}))
        # A record one byte over its cap is refused even when otherwise canonical.
        start = manager_status._RPC_LAYOUTS["start"]
        values = json.loads(_vector(start))
        del values[start.commitment]
        values["snapshot_sha256"] = "f" * 64
        raw = _rpc_raw(start, values)
        tight = replace(start, limit=len(raw) - 1)
        self.assertIsNone(acquisition._decode_wire(tight, raw))
        self.assertIsNone(acquisition._encode_wire(tight, values))

    def test_nested_request_must_be_one_whole_canonical_request(self):
        confirm = manager_status._RPC_LAYOUTS["confirm"]
        values = json.loads(_vector(confirm))
        del values[confirm.commitment]
        request = _legal_request().decode("ascii")
        for bad in (request + " ", request.replace('"version":1', '"version":2'), request[:-1], "",
                    request.encode("ascii"), 7, None, request.replace("7777", "é777"),
                    json.dumps(json.loads(request), indent=1)):
            with self.subTest(bad=repr(bad)[:40]):
                self.assertFalse(acquisition._valid_request(bad))
                self.assertIsNone(acquisition._encode_wire(confirm, {**values, "bootstrap_request": bad}))
                if type(bad) is str and bad.isascii():
                    self.assertIsNone(acquisition._decode_wire(
                        confirm, _rpc_raw(confirm, {**values, "bootstrap_request": bad})))
        self.assertTrue(acquisition._valid_request(request))

    def test_all_zero_association_nonce_passes_the_codec_so_i2_refuses_it(self):
        start = manager_status._RPC_LAYOUTS["start"]
        values = json.loads(_vector(start))
        del values[start.commitment]
        self.assertIsNotNone(acquisition._encode_wire(start, {**values, "association_nonce": "0" * 64}))

    def test_admitted_field_sets_only_grow(self):
        added = {"rpc_sequence", "association_ordinal", "submitted_boottime_ns", "authority_expiry_boottime_ns",
                 "matched_boottime_ns", "arm_expiry_boottime_ns", "policy_version", "spent_boottime_ns",
                 "spend_until_boottime_ns", "received_boottime_ns", "server_socket_inode"}
        old = set().union(*(getattr(acquisition, name).fields for name in _OLD_LAYOUTS))
        self.assertEqual(added & old, set())
        self.assertLessEqual(added, acquisition._POSITIVE_INTEGER_FIELDS)
        self.assertIn("server_socket_device", acquisition._DEVICE_FIELDS)
        self.assertIn("association_nonce", acquisition._NONCE_FIELDS)
        self.assertEqual(acquisition._valid_wire_field("server_socket_device", 0), True)
        self.assertEqual(acquisition._valid_wire_field("server_socket_inode", 0), False)


    def test_b3a_field_additions_tables_and_refused_maxima(self):
        self.assertLessEqual({"child_pidfs_device"}, acquisition._DEVICE_FIELDS)
        self.assertLessEqual({"child_pidfs_inode", "released_boottime_ns"}, acquisition._POSITIVE_INTEGER_FIELDS)
        old = set().union(*(getattr(acquisition, name).fields for name in _OLD_LAYOUTS))
        new = {"child_pidfs_device", "child_pidfs_inode", "released_boottime_ns", "seal_sha256",
               "placement_sha256", "registration_sha256"}
        self.assertEqual(new & old, set())
        self.assertEqual(manager_status._RPC_REPLIES["create_held"], ("held", "refused"))
        self.assertEqual(manager_status._RPC_REPLIES["release_exec"], ("released", "refused"))
        self.assertEqual(manager_status._RPC_INBOUND["issuer"], ("relinquished", "start"))
        self.assertEqual(manager_status._RPC_INBOUND["manager"][-2:], ("create_held", "release_exec"))
        layout = manager_status._RPC_LAYOUTS["refused"]
        values = json.loads(_vector(layout))
        del values[layout.commitment]
        for name in layout.fields:
            if type(values[name]) is int and name != "version":
                values[name] = 2**64 - 1
            elif name.endswith("_sha256") or name in acquisition._NONCE_FIELDS:
                values[name] = "f" * 64
        for kind, size in (("confirm", 513), ("consumed", 514), ("create_held", 517), ("release_exec", 518)):
            with self.subTest(kind=kind):
                self.assertEqual(len(acquisition._encode_wire(layout, {**values, "request_kind": kind})), size)
        for kind, size in (("create_held", 573), ("held", 783), ("release_exec", 582), ("released", 622)):
            with self.subTest(kind=kind):
                layout = manager_status._RPC_LAYOUTS[kind]
                values = json.loads(_vector(layout))
                del values[layout.commitment]
                for name in layout.fields:
                    if type(values[name]) is int and name != "version":
                        values[name] = 2**64 - 1
                    elif name.endswith("_sha256") or name in acquisition._NONCE_FIELDS:
                        values[name] = "f" * 64
                self.assertEqual(len(acquisition._encode_wire(layout, values)), size)


class ManagerRpcSyntaxTests(unittest.TestCase):
    """T2 continued: JSON forms the canonical codec never accepts, for every new layout."""

    def test_duplicate_float_nan_and_non_ascii_refuse(self):
        for kind, layout in manager_status._RPC_LAYOUTS.items():
            raw = _vector(layout)
            with self.subTest(kind=kind):
                decode = partial(acquisition._decode_wire, layout)
                self.assertIsNone(decode(raw.replace(b'{"version":1,', b'{"version":1,"version":1,')))
                self.assertIsNone(decode(raw.replace(b'"rpc_sequence":', b'"rpc_sequence":1.0,"x":')))
                self.assertIsNone(decode(raw.replace(b'"version":1', b'"version":1.0')))
                self.assertIsNone(decode(raw.replace(b'"version":1', b'"version":NaN')))
                self.assertIsNone(decode(raw.replace(b'"version":1', b'"version":true')))
                self.assertIsNone(decode(raw.replace(b'"kind":"', b'"kind":"\xc3\xa9')))
                self.assertIsNone(decode(raw.replace(b'"kind":"', '"kind":"\u00e9'.encode())))
                self.assertIsNone(decode(raw[:-1]))
                self.assertIsNone(decode(raw + raw))


class _Native:
    """Delegates to the real native calls, with one call replaceable per test."""

    def __init__(self, real, **overrides):
        self.real, self.overrides = real, overrides

    def __getattr__(self, name):
        return self.overrides.get(name, getattr(self.real, name))


class ManagerRpcEndTests(unittest.TestCase):
    """T3, T3a and T8 on one real in-process pair with quiet real witnesses."""

    def setUp(self):
        self.clock = _RpcClock()
        patcher = patch.object(acquisition, "_boottime", self.clock)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.addCleanup(_close_rpc_sockets)
        self.generation = _status_generation()[0]
        self.manager, self.issuer, self.peers = _rpc_ends(self.generation, (_RPC_NONCE, 9))
        self.limit = 50_000_000

    def forge(self, kind, sequence=1, **changes):
        end = self.issuer if manager_status._RPC_LAYOUTS[kind].labels[1][1] == "issuer_to_manager" else self.manager
        layout = manager_status._RPC_LAYOUTS[kind]
        values = json.loads(_vector(layout))
        del values[layout.commitment]
        values.update(service_epoch_sha256=end.epoch, generation_record_sha256=end._record, rpc_sequence=sequence)
        if "association_nonce" in values:
            values.update(association_nonce=_RPC_NONCE, association_ordinal=9)
        values.update(changes)
        return _rpc_raw(layout, values)

    def refused_receive(self, end, kinds=("confirm",)):
        with self.assertRaises(_StatusRefused):
            end.receive(kinds, self.limit)
        self.assertTrue(end.closed)
        with self.assertRaises(_StatusRefused):
            end.receive(kinds, self.limit)

    def confirm_values(self):
        values = json.loads(self.forge("confirm"))
        return {name: values[name] for name in manager_status._RPC_LAYOUTS["confirm"].fields[8:]}

    def test_one_ordered_exchange_in_each_direction(self):
        values = self.confirm_values()
        self.issuer.send("confirm", values, self.limit)
        self.assertEqual(self.issuer.owed, "confirm")
        record = self.manager.receive(("confirm",), self.limit)
        self.assertEqual({name: record[name] for name in values}, values)
        self.assertEqual((self.manager.owed, self.manager._next, self.issuer._next), ("confirm", 2, 2))
        self.manager.send("refused", dict(request_kind="confirm"), self.limit)
        reply = self.issuer.receive(("confirmed", "refused"), self.limit)
        self.assertEqual((reply["kind"], reply["rpc_sequence"]), ("refused", 2))
        self.assertEqual((self.manager.owed, self.issuer.owed, self.manager.closed, self.issuer.closed),
                         (None, None, False, False))
        # The witnesses were polled, never read.
        for peer in (self.peers.revoke, self.peers.lifetime, self.peers.issuer_pidfd):
            with self.assertRaises(BlockingIOError):
                peer.recv(1, socket.MSG_DONTWAIT)

    def test_sequence_skip_replay_and_cross_close_the_end(self):
        cases = {
            "skip": [self.forge("confirm", 2)],
            "zero": [self.forge("confirm", 1, rpc_sequence=1).replace(b'"rpc_sequence":1', b'"rpc_sequence":0')],
            "epoch": [self.forge("confirm", service_epoch_sha256="ee" * 32)],
            "record": [self.forge("confirm", generation_record_sha256="ee" * 32)],
            "nonce": [self.forge("confirm", association_nonce="5b" * 32)],
            "ordinal": [self.forge("confirm", association_ordinal=10)],
            "direction": [self.forge("confirmed")],
            "other kind": [self.forge("consumed")],
            "extra": [self.forge("confirm"), self.forge("confirm", 2)],
            "empty": [],
            "oversize": [b"x" * 2049],
            "garbage": [b"\xff" * 40],
        }
        for case, records in cases.items():
            with self.subTest(case=case):
                self.setUp()
                for raw in records:
                    self.peers.issuer.send(raw)
                self.refused_receive(self.manager)
        # A replayed record is refused at the next sequence.
        self.setUp()
        raw = self.forge("confirm")
        self.peers.issuer.send(raw)
        self.manager.receive(("confirm",), self.limit)
        self.manager.owed = None
        self.peers.issuer.send(raw)
        self.refused_receive(self.manager)

    def test_rights_are_quarantined_closed_and_refused(self):
        left, right = _rpc_pair()
        before = set(os.listdir("/proc/self/fd"))
        self.peers.issuer.sendmsg([self.forge("confirm")], [
            (socket.SOL_SOCKET, socket.SCM_RIGHTS, array.array("i", [left.fileno()]))])
        self.refused_receive(self.manager)
        self.assertEqual(set(os.listdir("/proc/self/fd")), before)

    def test_a_quarantined_receipt_refuses_even_with_a_record(self):
        real = self.manager._native
        returned = []

        def quarantined(fd, custody, known, *, grant):
            record = real.receive_record(fd, custody, known, grant=grant)
            returned.append(record)
            custody.quarantine()
            return record

        self.manager._native = _Native(real, receive_record=quarantined)
        self.peers.issuer.send(self.forge("confirm"))
        self.refused_receive(self.manager)
        self.assertIsNotNone(returned[0])

    def test_late_or_witness_readiness_refuses_without_reading_the_witness(self):
        for name in ("revoke", "lifetime"):
            with self.subTest(witness=name):
                self.setUp()
                raw = self.forge("refused", request_kind="confirm")
                self.peers.manager.send(raw)
                self.issuer.owed = "confirm"
                getattr(self.peers, name).send(b"!")
                self.refused_receive(self.issuer, ("confirmed", "refused"))
                # Readiness is seen before any read: the record is still queued.
                self.assertEqual(self.peers.issuer.recv(4096, socket.MSG_DONTWAIT), raw)
                # Revocation stays its own channel: the byte is still unread.
                fd = self.issuer._witnesses[("revoke", "lifetime").index(name)]
                ours = [s for s in _RPC_SOCKETS if s.fileno() == fd]
                self.assertEqual(ours[0].recv(1, socket.MSG_DONTWAIT), b"!")
        self.setUp()
        raw = self.forge("confirm")
        self.peers.issuer.send(raw)
        self.peers.issuer_pidfd.send(b"!")
        self.refused_receive(self.manager)
        self.assertEqual(self.peers.manager.recv(4096, socket.MSG_DONTWAIT), raw)
        self.setUp()
        self.peers.issuer.close()
        self.refused_receive(self.manager)

    def test_one_outstanding_record_and_owed_replies_only(self):
        values = self.confirm_values()
        refusals = [
            lambda: self.manager.send("confirmed", dict(
                request_sha256="aa" * 32, request_nonce="bb" * 32, expected_action_sha256="cc" * 32), self.limit),
            lambda: self.manager.send("relinquished", dict(server_socket_device=1, server_socket_inode=2),
                                      self.limit),
            lambda: self.issuer.send("listening", {}, self.limit),
            lambda: self.issuer.receive(("confirmed", "refused"), self.limit),
            lambda: self.manager.receive(("confirmed",), self.limit),
            lambda: self.issuer.receive(("listening",), self.limit),
            lambda: self.issuer.send("start", {}, self.limit),
            lambda: self.issuer.send("confirmed", {}, self.limit),
        ]
        for index, refused in enumerate(refusals):
            with self.subTest(index=index):
                with self.assertRaises(_StatusRefused):
                    refused()
                self.assertFalse(self.manager.closed or self.issuer.closed)
        self.issuer.send("confirm", values, self.limit)
        with self.assertRaises(_StatusRefused):
            self.issuer.send("confirm", values, self.limit)
        with self.assertRaises(_StatusRefused):
            self.issuer.receive(("start",), self.limit)
        self.manager.receive(("confirm",), self.limit)
        with self.assertRaises(_StatusRefused):
            self.manager.receive(("consumed",), self.limit)
        with self.assertRaises(_StatusRefused):
            self.manager.send("spent_ack", dict(received_boottime_ns=1, spent_receipt_sha256="aa" * 32),
                              self.limit)
        self.issuer.association = None
        self.issuer.owed = None
        with self.assertRaises(_StatusRefused):
            self.issuer.send("confirm", values, self.limit)

    def test_known_pre_send_failure_keeps_the_end_open(self):
        values = self.confirm_values()
        for case in ("encode", "permit", "expired", "regressed"):
            with self.subTest(case=case):
                self.setUp()
                sent = []
                self.issuer._native = _Native(self.issuer._native, send_record=lambda fd, raw: sent.append(raw))
                if case == "encode":
                    call = partial(self.issuer.send, "confirm", {**values, "peer_sha256": "00"}, self.limit)
                elif case == "permit":
                    self.issuer.owed = "confirm"
                    call = partial(self.issuer.send, "confirm", values, self.limit)
                elif case == "expired":
                    call = partial(self.issuer.send, "confirm", values, self.clock.now)
                else:
                    self.issuer._last = 1 << 40
                    call = partial(self.issuer.send, "confirm", values, self.limit)
                with self.assertRaises(_StatusRefused):
                    call()
                self.assertEqual((sent, self.issuer.closed, self.issuer._next), ([], False, 1))

    def test_attempted_send_failure_is_uncertain_and_closes_the_end(self):
        values = self.confirm_values()
        for case in ("false", "raised", "late"):
            with self.subTest(case=case):
                self.setUp()
                real = self.issuer._native
                if case == "false":
                    self.issuer._native = _Native(real, send_record=lambda fd, raw: False)
                elif case == "raised":
                    self.issuer._native = _Native(real, send_record=Mock(side_effect=OSError("boom")))
                else:
                    self.clock.script = [self.clock.now + 1, self.limit]
                with self.assertRaises((_StatusRefused, OSError)):
                    self.issuer.send("confirm", values, self.limit)
                self.assertTrue(self.issuer.closed)
                self.assertEqual(self.issuer._next, 1)
                with self.assertRaises(_StatusRefused):
                    self.issuer.send("confirm", values, self.limit)

    def test_receive_clock_rules(self):
        self.peers.issuer.send(self.forge("confirm"))
        self.clock.script = [self.clock.now + 1, self.limit]
        self.refused_receive(self.manager)
        self.setUp()
        self.peers.issuer.send(self.forge("confirm"))
        self.refused_receive_at(self.manager, self.clock.now)

    def refused_receive_at(self, end, limit):
        with self.assertRaises(_StatusRefused):
            end.receive(("confirm",), limit)
        self.assertTrue(end.closed)

    def test_owner_thread_and_process(self):
        with ThreadPoolExecutor(1) as pool:
            with self.assertRaises(_StatusRefused):
                pool.submit(self.manager.receive, ("confirm",), self.limit).result()
        with patch.object(manager_status.os, "getpid", return_value=os.getpid() + 1):
            with self.assertRaises(_StatusRefused):
                self.manager.receive(("confirm",), self.limit)
        self.assertFalse(self.manager.closed)

    def test_construction_requires_the_original_exclusive_end(self):
        g = self.generation
        pid = os.getpid()
        good, _ = _rpc_pair()
        witness, _ = _rpc_pair()
        blocking, _ = _rpc_pair()
        blocking.setblocking(True)
        inheritable, _ = _rpc_pair()
        inheritable.set_inheritable(True)
        # Nonblocking at the descriptor, but a Python timeout makes the socket object block.
        timed, _ = _rpc_pair()
        timed.settimeout(5)
        stream, _ = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM | socket.SOCK_NONBLOCK)
        _RPC_SOCKETS.extend((stream, _))
        unconnected = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET | socket.SOCK_NONBLOCK)
        _RPC_SOCKETS.append(unconnected)
        end = partial(manager_status._StartupEnd, "manager_rpc", "manager", pid)
        cases = [
            (end(object()), (witness,)),
            (end(blocking), (witness,)),
            (end(inheritable), (witness,)),
            (end(timed), (witness,)),
            (end(stream), (witness,)),
            (end(unconnected), (witness,)),
            (manager_status._StartupEnd("manager_revoke", "manager", pid, good), (witness,)),
            (end(good), (good,)),
            (end(good), (witness, witness)),
            (end(good), [witness]),
            (end(good), (object(),)),
        ]
        for index, (startup, witnesses) in enumerate(cases):
            with self.subTest(index=index):
                with self.assertRaises((_StatusRefused, AttributeError, OSError)):
                    manager_status._RpcEnd(startup, "manager", g, witnesses)
        with self.assertRaises(_StatusRefused):
            manager_status._RpcEnd(end(good), "other", g, (witness,))
        listening = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET | socket.SOCK_NONBLOCK | socket.SOCK_CLOEXEC)
        _RPC_SOCKETS.append(listening)
        with tempfile.TemporaryDirectory() as scratch:
            listening.bind(os.path.join(scratch, "x.sock"))
            listening.listen(1)
            with self.assertRaises(_StatusRefused):
                manager_status._RpcEnd(end(listening), "manager", g, (witness,))


class _RpcCustody(_StartupCustody):
    """Startup custody with real in-process sockets and the four injected B2 relinquish calls.

    The issuer server is bound in a scratch directory only. In one test process the manager's
    and the issuer's copies are the same object, so the injected close only reports its result.
    """

    def __init__(self, generation, server):
        super().__init__(generation)
        self.server = server
        self.ends = {role: _rpc_pair() for role in manager_status._STARTUP_ROLES}
        self.manager_pidfd, self.lifetime_peer = _rpc_pair()
        self.issuer_pidfd, self.pidfd_peer = _rpc_pair()
        self.observed = replace(self.observed, pidfd=self.issuer_pidfd)

    def identity(self):
        info = os.fstat(self.server.fileno())
        return info.st_dev, info.st_ino

    def accepting(self):
        return self.server.getsockopt(socket.SOL_SOCKET, socket.SO_ACCEPTCONN)

    def socket_identity(self, server):
        return self._result("socket_identity", self.identity() if server is self.server else None)

    def close_issuer_server(self, server):
        return self._result("close_issuer_server", server is self.server)

    def issuer_aliases(self, identity):
        return self._result("issuer_aliases", 0 if identity == self.identity() else 1)

    def listening_issuer(self, identity):
        return self._result("listening_issuer", identity == self.identity() and self.accepting() == 1)


def _unix_server(path, kind=socket.SOCK_SEQPACKET):
    server = socket.socket(socket.AF_UNIX, kind | socket.SOCK_NONBLOCK | socket.SOCK_CLOEXEC)
    _RPC_SOCKETS.append(server)
    server.bind(path)
    return server


def _raise(error, *_):
    raise error


def _fd_count():
    return len(os.listdir("/proc/self/fd"))


class _CreationKernel:
    """An injected manager kernel for B3a: create, pin and release. No process is created."""

    def __init__(self, build, **changes):
        self.build, self.changes = build, changes
        self.creation = None
        self.calls = []

    def create(self, cell, handle, cutoff):
        self.calls.append("create")
        self.creation = self.build(handle)
        return self.creation

    def pinned_creation(self, pidfd):
        self.calls.append("pin")
        if "pinned_creation" in self.changes:
            return self.changes["pinned_creation"](pidfd)
        return self.creation if pidfd == self.creation.pidfd else None

    def consume_registration(self, *args, **terms):
        raise AssertionError("the remote release consumes through the issuer's registration")

    def release(self, creation, child, ack, cutoff):
        self.calls.append("release")
        if "release" in self.changes:
            return self.changes["release"](creation)
        return creation is self.creation


class ManagerRpcStartupTests(unittest.TestCase):
    """T4 to T7: relinquish before listen, one START, and the served requests, all in-process."""

    def setUp(self, cutoffs=(60_000_000, 50_000_000)):
        self.cutoffs = cutoffs
        self.clock = _RpcClock()
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.scratch = scratch.name
        self.path = os.path.join(self.scratch, "issuer.sock")
        self.assertNotEqual(self.path, acquisition._ISSUER_ENDPOINT)
        # Both installations are read before the scratch path is patched in.
        self.g, self.issuer_installation = _status_generation()[0], _status_generation()[0].installation
        self.custody = _RpcCustody(self.g, _unix_server(self.path))
        for target in (patch.object(desktop_manager, "_MANAGER_STARTUP", None),
                       patch.object(manager_status, "_ISSUER_STARTUP", None),
                       patch.object(acquisition, "_boottime", self.clock),
                       patch.dict(manager_status._PATHS, issuer_path=self.path)):
            target.start()
            self.addCleanup(target.stop)
        self.addCleanup(_close_rpc_sockets)

    def start(self):
        manager = desktop_manager._start_manager_generation(self.g.installation, self.custody, self.cutoffs[0])
        issuer = manager_status._receive_issuer_generation(
            self.issuer_installation, manager.inheritance, self.cutoffs[1])
        return manager, issuer

    def ready(self):
        manager, issuer = self.start()
        manager.relinquish()
        issuer.listen()
        manager.await_listening()
        return manager, issuer

    def refused(self, call, *args):
        with self.assertRaises((_StatusRefused, OSError)):
            call(*args)

    # T4: RELINQUISHED before listen.

    def test_relinquish_listen_and_verified_listener(self):
        manager, issuer = self.start()
        manager.relinquish()
        self.assertEqual((manager.phase, manager.relinquished, self.custody.accepting()), ("relinquished", True, 0))
        self.assertIn(("issuer_server:relinquished", self.custody.server), manager.holds)
        self.assertNotIn("issuer_server", [kind for kind, _ in manager.holds])
        issuer.listen()
        self.assertEqual((issuer.phase, self.custody.accepting()), ("listening", 1))
        manager.await_listening()
        self.assertEqual(manager.phase, "listening-verified")
        self.assertEqual(self.custody.calls[-4:], [
            "socket_identity", "close_issuer_server", "issuer_aliases", "listening_issuer"])
        self.assertEqual(manager.identity, self.custody.identity())
        for end in (manager.rpc_end, issuer.rpc_end):
            self.assertEqual((end._next, end.owed, end.closed, end.stage), (3, None, False, "startup"))
        for refused in (manager.relinquish, issuer.listen, manager.await_listening, manager.publish):
            self.refused(refused)

    def test_listen_before_relinquished_closes_the_issuer(self):
        manager, issuer = self.start()
        self.refused(issuer.listen)
        self.assertEqual((issuer.phase, self.custody.accepting()), ("closed", 0))
        manager.relinquish()
        self.refused(issuer.listen)
        self.refused(manager.await_listening)
        self.assertEqual(manager.phase, "uncertain")

    def test_manager_custody_failures_never_send_relinquished(self):
        cases = {
            "alias": ("issuer_aliases", lambda value: 1),
            "unknown aliases": ("issuer_aliases", lambda value: None),
            "close false": ("close_issuer_server", lambda value: False),
            "close raised": ("close_issuer_server", partial(_raise, OSError("close"))),
            "identity shape": ("socket_identity", lambda value: (value[0],)),
            "identity type": ("socket_identity", lambda value: list(value)),
            "identity device": ("socket_identity", lambda value: (-1, value[1])),
            "identity inode": ("socket_identity", lambda value: (value[0], 0)),
        }
        for case, (name, change) in cases.items():
            with self.subTest(case=case):
                self.setUp()
                manager, issuer = self.start()
                self.custody.change[name] = change
                self.refused(manager.relinquish)
                self.assertEqual(manager.phase, "uncertain")
                self.assertEqual(manager.rpc_end._next, 1)
                self.refused(manager.relinquish)
                self.refused(issuer.listen)
                self.assertEqual((issuer.phase, self.custody.accepting()), ("closed", 0))

    def test_relinquished_send_failure_is_uncertain(self):
        manager, issuer = self.start()
        with patch.object(manager_status._RpcEnd, "send", partial(_raise, OSError("send"))):
            self.refused(manager.relinquish)
        self.assertEqual((manager.phase, manager.relinquished), ("uncertain", True))
        self.refused(issuer.listen)

    def substitute(self, server):
        # The manager names the substitute, so only the issuer's own checks can refuse it.
        info = os.fstat(server.fileno())
        self.custody.change.update(socket_identity=lambda value: (info.st_dev, info.st_ino),
                                   issuer_aliases=lambda value: 0)

    def test_issuer_refuses_any_server_other_than_the_named_unlistened_one(self):
        def other():
            return os.path.join(self.scratch, "other.sock")

        cases = {
            "inode": lambda issuer: self.custody.change.update(
                socket_identity=lambda value: (value[0], value[1] + 1), issuer_aliases=lambda value: 0),
            "device": lambda issuer: self.custody.change.update(
                socket_identity=lambda value: (value[0] + 1, value[1]), issuer_aliases=lambda value: 0),
            "not a socket": lambda issuer: setattr(issuer, "server", self.custody.lifetime_peer.dup()),
            "stream": lambda issuer: (setattr(issuer, "server", _unix_server(other(), socket.SOCK_STREAM)),
                                      self.substitute(issuer.server),
                                      manager_status._PATHS.update(issuer_path=other())),
            "datagram": lambda issuer: (setattr(issuer, "server", _unix_server(other(), socket.SOCK_DGRAM)),
                                        self.substitute(issuer.server),
                                        manager_status._PATHS.update(issuer_path=other())),
            "inet": lambda issuer: (setattr(issuer, "server", socket.socket(socket.AF_INET, socket.SOCK_STREAM)),
                                    _RPC_SOCKETS.append(issuer.server), self.substitute(issuer.server)),
            "listening": lambda issuer: self.custody.server.listen(1),
            "path": lambda issuer: manager_status._PATHS.update(issuer_path=other()),
        }
        for case, change in cases.items():
            with self.subTest(case=case):
                self.setUp()
                manager, issuer = self.start()
                change(issuer)
                if case == "not a socket":
                    _RPC_SOCKETS.append(issuer.server)
                    issuer.server = object()
                manager.relinquish()
                self.refused(issuer.listen)
                self.assertEqual(issuer.phase, "closed")
                self.assertEqual(self.custody.accepting(), 1 if case == "listening" else 0)
                self.refused(manager.await_listening)

    def test_witness_readiness_and_late_data_refuse_listen(self):
        cases = {
            "revoke": lambda: self.custody.ends["manager_revoke"][0].send(b"!"),
            "lifetime": lambda: self.custody.lifetime_peer.send(b"!"),
        }
        for case, ready in cases.items():
            with self.subTest(case=case):
                self.setUp()
                manager, issuer = self.start()
                manager.relinquish()
                ready()
                self.refused(issuer.listen)
                self.assertEqual((issuer.phase, self.custody.accepting()), ("closed", 0))

    def test_listening_send_failure_is_uncertain_after_listen(self):
        manager, issuer = self.start()
        manager.relinquish()
        send = manager_status._RpcEnd.send

        def failing(end, kind, values, limit):
            if kind == "listening":
                raise OSError("send")
            return send(end, kind, values, limit)

        with patch.object(manager_status._RpcEnd, "send", failing):
            self.refused(issuer.listen)
        self.assertEqual((issuer.phase, self.custody.accepting()), ("uncertain", 1))
        self.refused(manager.await_listening)
        self.assertEqual(manager.phase, "uncertain")

    def test_listening_alone_verifies_nothing(self):
        for case in ("observation", "pidfd", "late"):
            with self.subTest(case=case):
                self.setUp()
                manager, issuer = self.start()
                manager.relinquish()
                issuer.listen()
                if case == "observation":
                    self.custody.change["listening_issuer"] = lambda value: False
                elif case == "pidfd":
                    self.custody.pidfd_peer.send(b"!")
                else:
                    self.custody.ends["manager_rpc"][1].send(b"late")
                self.refused(manager.await_listening)
                self.assertEqual(manager.phase, "uncertain")
                self.refused(manager.send_start, None)

    def test_each_record_is_owned_by_its_creating_thread(self):
        manager, issuer = self.start()
        with ThreadPoolExecutor(1) as pool:
            for call in (manager.relinquish, issuer.listen):
                with self.assertRaises(_StatusRefused):
                    pool.submit(call).result()
        self.assertEqual((manager.phase, issuer.phase), ("disabled", "disabled"))

    # T5: one START.

    def association(self, ordinal=9, expiry=1_000_000_000, submitted=None):
        submitted = self.clock.now if submitted is None else submitted
        link = desktop_manager._DesktopAssociation(None, submitted)
        link.snapshot = acquisition._InvocationSnapshot(
            cell=acquisition._InvocationCell(), origin=acquisition._ActionOrigin.ENROLLED_DESKTOP,
            issuer_identity_sha256=self.g.installation.policy.issuer_identity_sha256, issuer_generation=3,
            event_ordinal=ordinal, operator_id="operator", session_id="session", seat_id="seat",
            foreground_generation="foreground", boot_id=_STATUS_BOOT, resume_epoch="resume",
            currentness_epoch="current", workspace_id="workspace", workspace_sha256="21" * 32,
            effective_policy_sha256="22" * 32, continuity_sha256="23" * 32, submitted_ns=submitted,
            authority_expiry_ns=submitted + expiry)
        link.phase, link.start = "started", desktop_manager._START
        return link

    def resolver(self, link, **changes):
        def resolve(generation, cell, ordinal):
            self.resolved = (generation, cell, ordinal)
            return replace(link.snapshot, cell=cell, **changes)
        return resolve

    def test_one_start_from_manager_to_issuer(self):
        manager, issuer = self.ready()
        link = self.association()
        slot = manager.send_start(link)
        start = issuer.await_start(self.resolver(link))
        self.assertEqual((issuer.phase, start.ordinal, start.nonce), ("started", 9, slot.nonce))
        self.assertIs(start.snapshot.cell, start.cell)
        self.assertIsNot(start.cell, link.snapshot.cell)
        self.assertEqual(self.resolved, (issuer.generation, start.cell, 9))
        self.assertEqual(replace(start.snapshot, cell=link.snapshot.cell), link.snapshot)
        self.assertEqual((manager.ordinal, issuer.ordinal, issuer.nonces), (9, 9, {slot.nonce}))
        self.assertEqual(manager.rpc_end.association, issuer.rpc_end.association)
        self.assertEqual((manager.rpc_end.stage, issuer.rpc_end.stage), ("started", "started"))
        self.assertNotEqual(int(slot.nonce, 16), 0)
        for refused in (partial(manager.send_start, link), partial(issuer.await_start, self.resolver(link)),
                        issuer.listen):
            self.refused(refused)

    def forge_start(self, manager, link, nonce="5c" * 32, ordinal=9, **changes):
        values = dict(desktop_start_sha256=sha256(desktop_manager._START).hexdigest(),
                      submitted_boottime_ns=link.submitted,
                      authority_expiry_boottime_ns=link.snapshot.authority_expiry_ns,
                      snapshot_sha256=manager_status._snapshot_commitment(link.snapshot))
        manager.rpc_end.association = (nonce, ordinal)
        manager.rpc_end.send("start", {**values, **changes}, manager.clock.limit)

    def refused_start(self, issuer, resolver):
        self.refused(issuer.await_start, resolver)
        self.assertEqual(issuer.phase, "closed")
        self.assertTrue(issuer.rpc_end.closed)
        self.refused(issuer.await_start, resolver)

    def test_start_refusals_close_the_issuer_end(self):
        def spent(issuer):
            issuer.nonces.add("5c" * 32)

        def ordinal(issuer):
            issuer.ordinal = 9

        cases = {
            "zero nonce": (dict(nonce="0" * 64), None, {}),
            "spent nonce": ({}, spent, {}),
            "spent ordinal": ({}, ordinal, {}),
            "desktop start": (dict(desktop_start_sha256="ee" * 32), None, {}),
            "commitment": (dict(snapshot_sha256="ee" * 32), None, {}),
            "expiry field": (dict(authority_expiry_boottime_ns=10**15), None, {}),
            "future": ("future", None, {}),
            "before adoption": ("early", None, {}),
            "expired": ("expired", None, {}),
            "at expiry": ("at expiry", None, {}),
            "resolver ordinal": ({}, None, dict(event_ordinal=10)),
            "resolver boot": ({}, None, dict(boot_id="other-boot")),
            "resolver identity": ({}, None, dict(issuer_identity_sha256="98" * 32)),
            "resolver origin": ({}, None, dict(origin=acquisition._ActionOrigin.ENROLLED_DESKTOP.__class__(
                next(iter(set(acquisition._ActionOrigin) - {acquisition._ActionOrigin.ENROLLED_DESKTOP}))))),
            "resolver submitted": ({}, None, dict(submitted_ns=1)),
            "resolver expiry": ({}, None, dict(authority_expiry_ns=10**15)),
        }
        for case, (changes, prepare, resolved) in cases.items():
            with self.subTest(case=case):
                self.setUp()
                manager, issuer = self.ready()
                # Window cases keep the snapshot, the record and the commitment consistent,
                # so only the window itself can refuse.
                window = {"future": dict(submitted=10**12), "early": dict(submitted=issuer.adopted_ns - 1),
                          "expired": dict(expiry=1), "at expiry": dict(expiry=3)}
                if type(changes) is str:
                    link, changes = self.association(**window[changes]), {}
                else:
                    link = self.association()
                if prepare is not None:
                    prepare(issuer)
                if resolved:
                    # START commits to the resolver's own snapshot, so only the named field refuses.
                    changes = dict(changes, snapshot_sha256=manager_status._snapshot_commitment(
                        replace(link.snapshot, **resolved)))
                self.forge_start(manager, link, **changes)
                self.refused_start(issuer, self.resolver(link, **resolved))
        for case, resolver in (("absent", None), ("other cell", lambda g, cell, o: self.association().snapshot),
                               ("not a snapshot", lambda g, cell, o: object()),
                               ("raised", partial(_raise, OSError("resolver")))):
            with self.subTest(case=case):
                self.setUp()
                manager, issuer = self.ready()
                self.forge_start(manager, self.association())
                self.refused_start(issuer, resolver)
                self.assertEqual((issuer.nonces, issuer.ordinal), ({"5c" * 32}, 9))

    def test_start_window_is_bounded_by_the_acquisition_horizon(self):
        acquisition_ns = acquisition._ACQUISITION_NS
        self.setUp(cutoffs=(4 * acquisition_ns, 3 * acquisition_ns))
        manager, issuer = self.ready()
        link = self.association(expiry=2 * acquisition_ns)
        self.forge_start(manager, link)
        self.clock.now = link.submitted + acquisition_ns
        self.refused_start(issuer, self.resolver(link))

    def test_resolution_is_bounded_by_the_earlier_cutoff(self):
        """The resolver is independent: its return is checked against the same earlier cutoff."""
        acquisition_ns = acquisition._ACQUISITION_NS
        for bound in ("acquisition", "expiry"):
            for offset, accepted in ((-1, True), (0, False)):
                with self.subTest(bound=bound, offset=offset):
                    # Both startup clocks reach well past either cutoff, so only the cutoff refuses.
                    self.setUp(cutoffs=(4 * acquisition_ns, 3 * acquisition_ns))
                    manager, issuer = self.ready()
                    link = self.association(expiry=2 * acquisition_ns if bound == "acquisition" else 10**9)
                    cutoff = min(link.submitted + acquisition_ns, link.snapshot.authority_expiry_ns)
                    self.assertEqual(cutoff, link.submitted + (acquisition_ns if bound == "acquisition" else 10**9))
                    slot = manager.send_start(link)
                    resolve = self.resolver(link)

                    def late(generation, cell, ordinal):
                        snapshot = resolve(generation, cell, ordinal)
                        # The issuer's next clock read is its trailing sample.
                        self.clock.now = cutoff + offset - 1
                        return snapshot

                    if accepted:
                        start = issuer.await_start(late)
                        self.assertEqual((issuer.phase, start.nonce), ("started", slot.nonce))
                        self.assertEqual(self.clock.now, cutoff - 1)
                        self.assertEqual(issuer.rpc_end.association, (slot.nonce, 9))
                        self.assertEqual(issuer.rpc_end.stage, "started")
                    else:
                        self.refused_start(issuer, late)
                        self.assertEqual(self.clock.now, cutoff)
                        self.assertEqual((issuer.rpc_end.association, issuer.rpc_end.stage), (None, "startup"))
                        # The nonce and ordinal are spent: no second START is accepted.
                        self.assertEqual((issuer.nonces, issuer.ordinal), ({slot.nonce}, 9))

    def test_listen_backlog_is_one(self):
        self.ready()
        connected = []
        for _ in range(4):
            client = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET | socket.SOCK_NONBLOCK | socket.SOCK_CLOEXEC)
            _RPC_SOCKETS.append(client)
            try:
                client.connect(self.path)
            except BlockingIOError:
                break
            connected.append(client)
        # Linux admits backlog + 1 pending connections.
        self.assertEqual(len(connected), 2)

    def test_idle_start_wait_expires_and_needs_a_fresh_incarnation(self):
        manager, issuer = self.ready()
        self.refused_start(issuer, None)
        self.refused(issuer.listen)

    def test_manager_start_refusals(self):
        manager, issuer = self.start()
        link = self.association()
        self.refused(manager.send_start, link)
        cases = {
            "type": lambda link: SimpleNamespace(**vars(link)),
            "phase": lambda link: setattr(link, "phase", "pending") or link,
            "start bytes": lambda link: setattr(link, "start", b"\x01\x01\x01") or link,
            "owner": lambda link: setattr(link, "owner", object()) or link,
            "ordinal": lambda link: setattr(link, "snapshot", replace(link.snapshot, event_ordinal=0)) or link,
            "boot": lambda link: setattr(link, "snapshot", replace(link.snapshot, boot_id="other-boot")) or link,
            "repeat ordinal": lambda link: setattr(self.manager, "ordinal", 9) or link,
        }
        for case, change in cases.items():
            with self.subTest(case=case):
                self.setUp()
                self.manager, issuer = self.ready()
                link = change(self.association())
                self.refused(self.manager.send_start, link)
                self.assertEqual((self.manager.phase, self.manager.slot), ("listening-verified", None))
                self.assertEqual((self.manager.rpc_end._next, self.manager.rpc_end.association), (3, None))
        self.setUp()
        manager, issuer = self.ready()
        with patch.object(desktop_manager.secrets, "token_hex", return_value="0" * 64):
            self.refused(manager.send_start, self.association())
        self.assertIsNone(manager.slot)

    def test_known_and_attempted_start_failures(self):
        manager, issuer = self.ready()
        link = self.association()
        link.clock._limit = self.clock.now
        self.refused(manager.send_start, link)
        self.assertEqual((manager.phase, manager.slot, manager.rpc_end.association, manager.rpc_end.closed),
                         ("listening-verified", None, None, False))
        self.refused_start(issuer, self.resolver(link))
        self.setUp()
        manager, issuer = self.ready()
        manager.rpc_end._native = _Native(manager.rpc_end._native, send_record=lambda fd, raw: False)
        self.refused(manager.send_start, self.association())
        self.assertEqual(manager.phase, "uncertain")
        self.assertTrue(manager.slot.terminal)
        self.assertEqual(manager.ordinal, 0)
        self.refused(manager.serve_one)
        self.refused(manager.slot.serve_one)

    # T6 and T7: served requests through the manager record.

    def started(self, prefix=True):
        manager, issuer = self.ready()
        link = self.association()
        slot = manager.send_start(link)
        issuer.await_start(self.resolver(link))
        end = issuer.rpc_end
        send = end.send

        self.manager_errors = []

        def bridged(kind, values, limit):
            send(kind, values, limit)
            # The manager is another process: its exception never reaches the issuer's call.
            try:
                manager.serve_one()
            except Exception as error:
                self.manager_errors.append(error)

        end.send = bridged
        if prefix:
            self.creation_prefix(manager, link, end)
        return manager, issuer, link, slot, end

    def test_confirm_before_the_creation_records_refuses(self):
        """B3a U4, the single credited behavioural old-red: CONFIRM in stage started."""
        manager, issuer, link, slot, end = self.started(prefix=False)
        answered = []
        link.answer_confirm = lambda *args: answered.append(args) or ("aa" * 32, "bb" * 32, "cc" * 32)
        self.refused(end.confirm_action, _legal_request(), "d1" * 32, "d2" * 32, self.clock.now, "d3" * 32,
                     end._last + 10**7)
        # Refused before CONFIRM is encoded: nothing was sent, answered or advanced.
        self.assertEqual((answered, end.stage, slot.stage, end._next, slot.terminal, end.closed),
                         ([], "started", "started", 4, False, False))
        self.assertIsNone(self.queued())

    def creation_prefix(self, manager, link, end):
        """B3a: the four creation records through the real issuer end and the manager's H2 and H6.

        Disclosed injections, after send_start and before any test body: the association is
        acknowledged with a display (B3-assoc), the manager supervisor runs on an injected kernel
        with no foreground profile, the placement attestation is injected custody, and the right is
        a real pipe end, not a pidfd, with injected pidfs validator results. The issuer port and
        ledger are not exercised: the test supplies the verify, the custody and the sink.
        """
        before = _fd_count()
        read, write = os.pipe2(os.O_CLOEXEC)
        info = os.fstat(read)
        pidfs = (info.st_dev, info.st_ino)
        process = manager_status._Process(pidfs, 30, 31, _status_label("fixed_client_t"))
        arm = manager_status._Arm(manager.generation.epoch, link.snapshot.event_ordinal, pidfs, "12" * 32,
                                  link.submitted + 900_000_000)
        kernel = _CreationKernel(lambda handle: desktop_manager._Creation(handle, process, 42, read, arm))
        intent = acquisition.encode_ordinary_launch_intent(acquisition.parse_ordinary_launch_args(()))
        link.phase = "acknowledged"
        link.display = acquisition._InvocationDisplay(link.snapshot, intent, "31" * 32, "32" * 32)
        link.supervisor = desktop_manager._ChildSupervisor(manager.generation, link.snapshot, kernel)
        self.custody.attest_placement = lambda creation: "33" * 32
        seal = manager_status._seal_commitment(acquisition._InvocationSeal(link.snapshot, link.display))

        def verify(decoded, record):
            # The same comparisons as the port's H3 check, against the injected objects.
            fd = record.unadopted_fd()
            observed = os.fstat(fd)
            manager_status._check((observed.st_dev, observed.st_ino) == (
                decoded["child_pidfs_device"], decoded["child_pidfs_inode"]) == pidfs)
            manager_status._check(end._native.poll_once(((fd, acquisition.select.POLLIN),), 0) == (0,))
            manager_status._check(acquisition._boottime() < decoded["arm_expiry_boottime_ns"] == arm.expires)

        sink = manager_status._IssuerCreation(acquisition._CreationHandle())
        with patch.object(acquisition, "_filesystem_magic", return_value=acquisition._PIDFS_MAGIC):
            end.create_held_request(seal, end._last + 10**7, verify, acquisition._ReceiveCustody(), sink)
        registration = manager_status._registration_commitment(arm, "33" * 32, seal, None)
        end.release_exec_request(registration, end._last + 10**7)
        self.assertEqual((end.stage, link.supervisor.phase, end._next, self.manager_errors),
                         ("released", "released", 8, []))
        # Exactly the pipe and the one received right are open: nothing else crossed or leaked.
        self.assertEqual(_fd_count(), before + 3)

        def teardown():
            # Tests may re-run setUp, so the count is checked across this teardown alone.
            opened = _fd_count()
            for fd in (sink.pidfd, read, write):
                os.close(fd)
            self.assertEqual(_fd_count(), opened - 3)

        self.addCleanup(teardown)

    def test_confirm_and_spend_through_the_manager_record(self):
        manager, issuer, link, slot, end = self.started()
        raw = _legal_request()
        answered, spent = [], []
        link.answer_confirm = lambda *args: answered.append(args) or ("aa" * 32, "bb" * 32, "cc" * 32)
        reply = end.confirm_action(raw, "d1" * 32, "d2" * 32, self.clock.now, "d3" * 32, end._last + 10**7)
        self.assertEqual(reply, ("aa" * 32, "bb" * 32, "cc" * 32))
        self.assertEqual(answered, [(raw, "d1" * 32, "d2" * 32, answered[0][3], "d3" * 32)])
        self.assertEqual((slot.stage, end.stage), ("confirmed", "confirmed"))
        cutoff = end._last + 10**7

        def serve(wire, send):
            spent.append(wire)
            return send((self.clock.now + 5, "f2" * 32))

        link.supervisor = SimpleNamespace(cutoff=cutoff, serve_spend=serve)
        wire = (end.epoch, 9, "e1" * 32, 777, 3, "d1" * 32, "aa" * 32, "bb" * 32, 40, 50)
        received, receipt = end.record_spend(wire, cutoff)
        self.assertEqual(receipt, "f2" * 32)
        self.assertEqual(spent, [wire])
        self.assertEqual((slot.stage, end.stage, slot.terminal), ("spent", "spent", False))
        self.refused(manager.serve_one)
        self.refused(end.record_spend, wire, cutoff)

    def test_refused_confirm_makes_the_slot_terminal(self):
        manager, issuer, link, slot, end = self.started()
        self.refused(end.confirm_action, _legal_request(), "d1" * 32, "d2" * 32, self.clock.now, "d3" * 32,
                     end._last + 10**7)
        self.assertTrue(slot.terminal)
        self.assertEqual(end.stage, "confirming")
        self.refused(manager.serve_one)
        self.refused(end.confirm_action, _legal_request(), "d1" * 32, "d2" * 32, self.clock.now, "d3" * 32,
                     end._last + 10**7)

    def test_spend_receipt_must_name_this_channel(self):
        manager, issuer, link, slot, end = self.started()
        link.answer_confirm = lambda *args: ("aa" * 32, "bb" * 32, "cc" * 32)
        end.confirm_action(_legal_request(), "d1" * 32, "d2" * 32, self.clock.now, "d3" * 32, end._last + 10**7)
        base = (end.epoch, 9, "e1" * 32, 777, 3, "d1" * 32, "aa" * 32, "bb" * 32, 40, 50)
        for wire in ((("ee" * 32,) + base[1:]), (base[0], 10) + base[2:], base[:9], list(base)):
            with self.subTest(wire=str(wire)[:20]):
                sequence = end._next
                self.refused(end.record_spend, wire, end._last + 10**7)
                # Refused before CONSUMED is encoded: nothing was sent and the manager saw nothing.
                self.assertEqual((end._next, end.closed, self.manager_errors), (sequence, False, []))
                self.assertIsNone(self.queued())
                end.stage = "confirmed"
        self.assertEqual(slot.stage, "confirmed")

    def test_served_receive_or_reply_failure_makes_the_slot_terminal(self):
        manager, issuer, link, slot, end = self.started()
        # Nothing is queued: the wait ends at the supervisor cutoff, here about 2 ms of fake time.
        link.supervisor = SimpleNamespace(cutoff=self.clock.now + 2_000_000)
        self.refused(manager.serve_one)
        self.assertTrue(slot.terminal and manager.rpc_end.closed)
        self.refused(manager.serve_one)
        self.setUp()
        manager, issuer, link, slot, end = self.started()
        answered = []
        link.answer_confirm = lambda *args: answered.append(args) or ("aa" * 32, "bb" * 32, "cc" * 32)
        manager.rpc_end._native = _Native(manager.rpc_end._native, send_record=lambda fd, raw: False)
        self.refused(end.confirm_action, _legal_request(), "d1" * 32, "d2" * 32, self.clock.now, "d3" * 32,
                     end._last + 10**7)
        self.assertEqual(len(answered), 1)
        self.assertTrue(slot.terminal and manager.rpc_end.closed)
        self.assertEqual(slot.stage, "released")
        self.refused(manager.serve_one)

    def test_late_custody_return_is_uncertain(self):
        def late(value):
            self.clock.now = 10**12
            return value

        for name in ("socket_identity", "close_issuer_server", "issuer_aliases"):
            with self.subTest(call=name):
                self.setUp()
                manager, issuer = self.start()
                self.custody.change[name] = late
                self.refused(manager.relinquish)
                self.assertEqual(manager.phase, "uncertain")
                self.assertEqual(manager.rpc_end._next, 1)

    def test_confirm_requires_the_caller_cutoff(self):
        manager, issuer, link, slot, end = self.started()
        with self.assertRaises(TypeError):
            end.confirm_action(_legal_request(), "d1" * 32, "d2" * 32, self.clock.now, "d3" * 32)
        self.assertEqual((end.stage, end._next, slot.stage), ("released", 8, "released"))

    def test_failed_refusal_keeps_the_first_exception_and_the_terminal_slot(self):
        for case in ("uncertain", "pre-send"):
            with self.subTest(case=case):
                self.setUp()
                manager, issuer, link, slot, end = self.started()
                first = ValueError("first")

                def answer(*args):
                    if case == "pre-send":
                        # The refusal's limit has passed, so nothing is sent at all.
                        link.supervisor = SimpleNamespace(cutoff=1)
                    raise first

                link.answer_confirm = answer
                if case == "uncertain":
                    manager.rpc_end._native = _Native(manager.rpc_end._native, send_record=lambda fd, raw: False)
                # The issuer request without the bridge, so serve_one is driven here.
                manager_status._RpcEnd.send(end, "confirm", dict(
                    bootstrap_request=_legal_request().decode("ascii"), connection_sha256="d1" * 32,
                    peer_sha256="d2" * 32, matched_boottime_ns=self.clock.now, action_sha256="d3" * 32),
                    end._last + 10**7)
                with self.assertRaises(ValueError) as caught:
                    manager.serve_one()
                self.assertIs(caught.exception, first)
                self.assertTrue(slot.terminal)
                # Failed or uncertain, the refusal closes the end, so no reply stays owed (B2 I4).
                self.assertTrue(manager.rpc_end.closed)
                self.assertEqual(manager.rpc_end._next, 9)
                self.refused(manager.serve_one)

    def unbridged(self, end, kind, values):
        # One issuer request without the bridge, so the manager is driven by the test.
        end.owed = None
        manager_status._RpcEnd.send(end, kind, values, end._last + 10**7)

    def consumed_values(self, end):
        return dict(arm_id_sha256="e1" * 32, arm_expiry_boottime_ns=777, policy_version=3,
                    connection_sha256="d1" * 32, request_sha256="aa" * 32, request_nonce="bb" * 32,
                    spent_boottime_ns=40, spend_until_boottime_ns=50)

    def confirmed(self):
        manager, issuer, link, slot, end = self.started()
        link.answer_confirm = lambda *args: ("aa" * 32, "bb" * 32, "cc" * 32)
        end.confirm_action(_legal_request(), "d1" * 32, "d2" * 32, self.clock.now, "d3" * 32, end._last + 10**7)
        return manager, issuer, link, slot, end

    def queued(self):
        # What the manager's end has not read, without reading anything else.
        theirs = self.custody.ends["manager_rpc"][0]
        try:
            return theirs.recv(4096, socket.MSG_DONTWAIT | socket.MSG_PEEK)
        except BlockingIOError:
            return None

    def issuer_queued(self):
        try:
            return self.custody.ends["manager_rpc"][1].recv(4096, socket.MSG_DONTWAIT | socket.MSG_PEEK)
        except BlockingIOError:
            return None

    def test_refused_consumed_settles_nothing_at_the_issuer(self):
        manager, issuer, link, slot, end = self.confirmed()
        link.supervisor = SimpleNamespace(cutoff=end._last + 10**7, serve_spend=partial(_raise, ValueError("spend")))
        wire = (end.epoch, 9, "e1" * 32, 777, 3, "d1" * 32, "aa" * 32, "bb" * 32, 40, 50)
        self.refused(end.record_spend, wire, end._last + 10**7)
        self.assertEqual((end.stage, slot.terminal, end.closed), ("spending", True, False))
        self.assertEqual([type(error) for error in self.manager_errors], [ValueError])
        self.refused(end.record_spend, wire, end._last + 10**7)

    def test_nothing_follows_an_attempted_spend_ack(self):
        manager, issuer, link, slot, end = self.confirmed()
        link.supervisor = SimpleNamespace(cutoff=end._last + 10**7,
                                          serve_spend=lambda wire, send: send((self.clock.now + 5, "not a digest")))
        self.unbridged(end, "consumed", self.consumed_values(end))
        with self.assertRaises(_StatusRefused):
            manager.serve_one()
        self.assertTrue(slot.terminal)
        # The ACK send was called and refused before sending. No refusal follows it, and the end closes.
        self.assertIsNone(self.issuer_queued())
        self.assertTrue(manager.rpc_end.closed)

    def test_every_failed_or_skipped_reply_closes_the_end(self):
        def confirmed_presend(manager, link, end):
            def answer(*args):
                # CONFIRMED's own limit has passed: it fails before any send.
                link.supervisor = SimpleNamespace(cutoff=1)
                return ("aa" * 32, "bb" * 32, "cc" * 32)

            link.answer_confirm = answer
            self.unbridged(end, "confirm", self.confirm_values())
            # B3a: CONFIRM follows the creation records, so the slot is in stage released.
            return ("released", None)

        def receive_presend(manager, link, end):
            self.unbridged(end, "confirm", self.confirm_values())
            # Crossed state: a manager that already owes a reply refuses before its end closes itself.
            manager.rpc_end.owed = "confirm"
            return ("released", None)

        def after_ack(manager, link, end):
            def serve(wire, send):
                send((self.clock.now + 5, "f2" * 32))
                raise ValueError("after the ACK")

            link.supervisor = SimpleNamespace(cutoff=end._last + 10**7, serve_spend=serve)
            self.unbridged(end, "consumed", self.consumed_values(end))
            return ("confirmed", "spent_ack")

        for case, arrange in (("confirmed pre-send", confirmed_presend), ("receive", receive_presend),
                              ("after an attempted ACK", after_ack)):
            with self.subTest(case=case):
                self.setUp()
                manager, issuer, link, slot, end = self.confirmed() if case.startswith("after") else self.started()
                stage, reply = arrange(manager, link, end)
                with self.assertRaises(Exception):
                    manager.serve_one()
                self.assertTrue(slot.terminal and manager.rpc_end.closed)
                self.assertEqual(slot.stage, stage)
                queued = self.issuer_queued()
                # Nothing follows the one attempted reply.
                self.assertEqual(None if queued is None else json.loads(queued)["kind"], reply)
                self.refused(manager.serve_one)

    def confirm_values(self):
        return dict(bootstrap_request=_legal_request().decode("ascii"), connection_sha256="d1" * 32,
                    peer_sha256="d2" * 32, matched_boottime_ns=self.clock.now, action_sha256="d3" * 32)

    def test_refusal_cleanup_keeps_the_first_interruption(self):
        first_ordinary, first_interrupt = ValueError("first"), KeyboardInterrupt("first")
        cases = {
            "ordinary primary, interrupted cleanup": (first_ordinary, KeyboardInterrupt("cleanup"), "cleanup"),
            "interrupted primary, ordinary cleanup": (first_interrupt, None, "primary"),
            "interrupted primary, interrupted cleanup": (first_interrupt, KeyboardInterrupt("cleanup"), "primary"),
            "ordinary primary, ordinary cleanup": (first_ordinary, None, "primary"),
        }
        for request in ("confirm", "consumed"):
            for case, (primary, cleanup, expected) in cases.items():
                with self.subTest(request=request, case=case):
                    self.setUp()
                    if request == "confirm":
                        manager, issuer, link, slot, end = self.started()
                        link.answer_confirm = partial(_raise, primary)
                        self.unbridged(end, "confirm", self.confirm_values())
                    else:
                        manager, issuer, link, slot, end = self.confirmed()
                        link.supervisor = SimpleNamespace(cutoff=end._last + 10**7,
                                                          serve_spend=partial(_raise, primary))
                        self.unbridged(end, "consumed", self.consumed_values(end))
                    fault = (lambda fd, raw: False) if cleanup is None else partial(_raise, cleanup)
                    manager.rpc_end._native = _Native(manager.rpc_end._native, send_record=fault)
                    with self.assertRaises(BaseException) as caught:
                        manager.serve_one()
                    self.assertIs(caught.exception, primary if expected == "primary" else cleanup)
                    self.assertTrue(slot.terminal and manager.rpc_end.closed)
                    self.assertIsNone(self.issuer_queued())

    def test_refusal_names_the_outstanding_request(self):
        cases = {("confirm", "confirm"): True, ("confirm", "consumed"): False, ("consumed", "confirm"): False,
                 ("confirm", "bogus"): False, ("consumed", "consumed"): True}
        for (request, named), valid in cases.items():
            with self.subTest(request=request, named=named):
                self.setUp()
                manager, issuer, link, slot, end = self.started() if request == "confirm" else self.confirmed()
                values = self.confirm_values() if request == "confirm" else self.consumed_values(end)
                self.unbridged(end, request, values)
                end.owed = request
                limit = end._last + 10**7
                manager.rpc_end.receive((request,), limit)
                manager.rpc_end.send("refused", dict(request_kind=named), limit)
                sequence = end._next
                if valid:
                    self.assertEqual(end.receive(("refused",), limit)["request_kind"], named)
                    self.assertEqual((end.closed, end.owed, end._next), (False, None, sequence + 1))
                else:
                    self.refused(end.receive, ("refused",), limit)
                    # Closed for the generation, with no sequence advance and the request still owed.
                    self.assertEqual((end.closed, end.owed, end._next), (True, request, sequence))
                    self.refused(end.receive, ("refused",), limit)

    def test_slot_checks_precede_any_read(self):
        manager, issuer, link, slot, end = self.started()
        manager.rpc_end.association = ("5d" * 32, 9)
        self.unbridged(end, "confirm", dict(
            bootstrap_request=_legal_request().decode("ascii"), connection_sha256="d1" * 32, peer_sha256="d2" * 32,
            matched_boottime_ns=self.clock.now, action_sha256="d3" * 32))
        with self.assertRaises(_StatusRefused):
            manager.serve_one()
        self.assertFalse(slot.terminal or manager.rpc_end.closed)
        self.assertIsNotNone(self.queued())

    def test_terminal_slot_reads_nothing_more(self):
        manager, issuer, link, slot, end = self.started()
        self.refused(end.confirm_action, _legal_request(), "d1" * 32, "d2" * 32, self.clock.now, "d3" * 32,
                     end._last + 10**7)
        self.assertTrue(slot.terminal)
        self.assertFalse(manager.rpc_end.closed)
        self.unbridged(end, "confirm", dict(
            bootstrap_request=_legal_request().decode("ascii"), connection_sha256="d1" * 32, peer_sha256="d2" * 32,
            matched_boottime_ns=self.clock.now, action_sha256="d3" * 32))
        with self.assertRaises(_StatusRefused):
            manager.serve_one()
        self.assertIsNotNone(self.queued())

    def test_served_wait_is_bounded_by_the_supervisor_cutoff(self):
        manager, issuer, link, slot, end = self.started()
        answered = []
        link.answer_confirm = lambda *args: answered.append(args) or ("aa" * 32, "bb" * 32, "cc" * 32)
        self.unbridged(end, "confirm", dict(
            bootstrap_request=_legal_request().decode("ascii"), connection_sha256="d1" * 32, peer_sha256="d2" * 32,
            matched_boottime_ns=self.clock.now, action_sha256="d3" * 32))
        link.supervisor = SimpleNamespace(cutoff=self.clock.now)
        with self.assertRaises(_StatusRefused):
            manager.serve_one()
        self.assertEqual(answered, [])
        self.assertTrue(slot.terminal)


# B3a: the rights-bearing creation handoff on the manager_rpc tables. The issuer's real port, ledger
# and controller, and the manager's real slot and supervisor, over one real in-process pair. The
# kernel and the placement attestation are injected. The right is a real pipe end, not a pidfd, and
# the pidfs filesystem check is an injected native result. No process is created.


class _Interrupt(BaseException):
    """An asynchronous interruption, as a signal handler or a thread interrupt would raise it."""


def _Sink(handle, plan=()):
    """The port's creation record, with interruptions injected at chosen pidfd stores."""
    return _sink_class()(handle, plan)


def _sink_class():
    # Built on first use, so the predecessor run imports this file without the B3a names.
    global _SINK
    if _SINK is None:
        class Sink(manager_status._IssuerCreation):
            __slots__ = ("plan", "stores")

            def __init__(self, handle, plan=()):
                object.__setattr__(self, "plan", {})
                object.__setattr__(self, "stores", 0)
                super().__init__(handle)
                object.__setattr__(self, "stores", 0)
                object.__setattr__(self, "plan", dict(plan))

            def __setattr__(self, name, value):
                if name != "pidfd":
                    return super().__setattr__(name, value)
                stores = self.stores + 1
                object.__setattr__(self, "stores", stores)
                when = self.plan.get(stores)
                if when == "before":
                    raise _Interrupt("before the store")
                super().__setattr__(name, value)
                if when == "after":
                    raise _Interrupt("after the store")

        _SINK = Sink
    return _SINK


_SINK = None


class _Closes:
    """Counts each close of a descriptor number through the custody's raw close."""

    def __init__(self, test):
        self.numbers = []
        real = acquisition._close_raw

        def counted(fd, custody, **options):
            self.numbers.append(fd)
            return real(fd, custody, **options)

        test.enterContext(patch.object(acquisition, "_close_raw", counted))


def _closed(fd):
    try:
        os.fstat(fd)
    except OSError:
        return True
    return False


def _pipe_end(fd):
    info = os.fstat(fd)
    return info.st_dev, info.st_ino, fcntl.fcntl(fd, fcntl.F_GETFL) & os.O_ACCMODE


def _bind_cleanup(test, fds):
    """Register a cleanup bound to these descriptors, not to fixture attributes.

    A fixture may run setUp again and replace its attributes. Each cleanup then still closes the
    descriptors its own setUp made, once each, and only while the number still names the same
    pipe end, so a number that is already closed, or that the kernel reused for another file, is
    left alone.
    """
    owned = [(fd, _pipe_end(fd)) for fd in fds]

    def close():
        for fd, end in owned:
            with suppress(OSError):
                if _pipe_end(fd) == end:
                    os.close(fd)

    test.addCleanup(close)


def _owned_pipe(test):
    ends = os.pipe2(os.O_CLOEXEC)
    _bind_cleanup(test, ends)
    return ends


def _owned_copy(test, fd):
    """A duplicate whose fallback cleanup runs after the test's own custody assertions.

    The code under test is expected to close the copy, and the tests check that it did before
    cleanup runs, so the fallback cannot hide a missing close. It only closes a copy that a test
    left undisposed, for example the one a repeated setUp replaced.
    """
    copy = os.dup(fd)
    _bind_cleanup(test, (copy,))
    return copy


# Absent before B3a: the predecessor run then fails only the tests that use it.
_REAL_FILESYSTEM_MAGIC = getattr(acquisition, "_filesystem_magic", None)


class B3aCreationTests(unittest.TestCase):
    """B3a U2 to U8 through the real issuer port and the real manager slot."""

    def setUp(self, expires=2000):
        _sink_class()  # before any test replaces the port's creation type
        self.addCleanup(_close_rpc_sockets)
        self.g = _status_generation()[0]
        self.os = _StatusKernel(self.g)
        self.snapshot = acquisition._InvocationSnapshot(
            cell=acquisition._InvocationCell(), origin=acquisition._ActionOrigin.ENROLLED_DESKTOP,
            issuer_identity_sha256="11" * 32, issuer_generation=1, event_ordinal=5,
            operator_id="operator", session_id="session", seat_id="seat", foreground_generation="fg",
            boot_id=_STATUS_BOOT, resume_epoch="resume", currentness_epoch="epoch", workspace_id="workspace",
            workspace_sha256="33" * 32, effective_policy_sha256=self.os.effective_policy_sha256,
            continuity_sha256="44" * 32, submitted_ns=100, authority_expiry_ns=1000,
        )
        self.events = []
        self.association = SimpleNamespace(acknowledge=self.display, confirm=self.unexpected,
                                           creator=os.getpid(), owner=current_thread(), clock=object(),
                                           snapshot=self.snapshot)
        self.association.manager_rpc = self.os.manager_rpc = SimpleNamespace(
            record_spend=self.unexpected, confirm_action=self.unexpected)
        self.ingress = SimpleNamespace(candidate=None, take_registered=self.stop, read_once=self.unexpected,
                                       reconcile=self.reconcile)
        self.manager_end, self.end, self.peers = _rpc_ends(self.g, (_RPC_NONCE, 5))
        self.read, self.write = _owned_pipe(self)
        info = os.fstat(self.read)
        self.pidfs = (info.st_dev, info.st_ino)
        self.arm = manager_status._Arm(_STATUS_EPOCH, 5, self.pidfs, "12" * 32, expires)
        self.process = manager_status._Process(self.pidfs, 30, 31, _status_label("fixed_client_t"))
        self.kernel = _CreationKernel(self.creation)
        self.link = desktop_manager._DesktopAssociation(None, 100)
        self.link.snapshot = replace(self.snapshot, cell=acquisition._InvocationCell())
        self.intent = acquisition.encode_ordinary_launch_intent(acquisition.parse_ordinary_launch_args(()))
        self.link.display = acquisition._InvocationDisplay(self.link.snapshot, self.intent, "11" * 32, "22" * 32)
        self.link.phase = "acknowledged"
        self.supervisor = self.link.supervisor = desktop_manager._ChildSupervisor(
            self.g, self.link.snapshot, self.kernel)
        self.placement = "33" * 32
        self.attested = []
        self.slot = desktop_manager._ManagerSlot(self.manager_end, self.link, _RPC_NONCE, 5, self.call)
        self.manager_errors = []
        self.serve = self.slot.serve_one
        send = self.end.send

        def bridged(kind, values, limit):
            send(kind, values, limit)
            try:
                self.serve()
            except Exception as error:
                self.manager_errors.append(error)

        self.end.send = bridged
        # Section 5.1's order: port, ledger, one bind, then the controller.
        self.port = manager_status._IssuerCreationPort(self.end, self.snapshot, self.end.epoch, 5, current_thread())
        self.islot = manager_status._IssuerSlot(self.snapshot)
        self.ledger = manager_status._RegistrationLedger(
            self.g, self.islot, self.association, self.port, self.ingress, self.os)
        self.port.bind_ledger(self.ledger)
        self.controller = self.ledger.controller()
        for target in (patch.object(acquisition, "_boottime", self.os.now),
                       patch.object(acquisition, "_filesystem_magic", return_value=acquisition._PIDFS_MAGIC)):
            target.start()
            self.addCleanup(target.stop)

    def creation(self, handle):
        return desktop_manager._Creation(handle, self.process, 42, self.read, self.arm)

    def call(self, name, creation):
        self.attested.append((name, creation))
        return self.placement

    def display(self, snapshot, intent, cutoff):
        self.events.append("display")
        self.association.display = acquisition._InvocationDisplay(snapshot, intent, "11" * 32, "22" * 32)
        return self.association.display

    def unexpected(self, *args):
        self.events.append("unexpected")
        raise AssertionError()

    def stop(self, *args):
        self.events.append("stop")
        raise _StatusRefused()

    def reconcile(self, cell):
        self.events.append("reconcile")
        return True

    def run_controller(self, error=_StatusRefused):
        with self.assertRaises(error) as caught:
            self.controller.run(())
        return caught.exception

    def received(self):
        return self.port.creation.pidfd

    def assert_disposed(self, before):
        """Refused or interrupted before phase held: the right is gone and nothing else changed."""
        creation = self.port.creation
        self.assertEqual(self.port.phase, "creating")
        self.assertIsNone(creation.pidfd)
        self.assertIsNone(self.port._custody.record)
        self.assertEqual(_fd_count(), before)
        self.assertIsNone(self.ledger._arm)
        self.assertFalse(_closed(self.read), "the manager keeps its own pidfd")

    # The whole exchange.

    def test_creation_and_release_over_the_channel(self):
        before = _fd_count()
        self.run_controller()
        port, end = self.port, self.end
        self.assertEqual((port.phase, end.stage, self.slot.stage, self.supervisor.phase),
                         ("released", "released", "released", "released"))
        self.assertEqual((end._next, self.manager_end._next, self.manager_errors), (5, 5, []))
        self.assertEqual(self.kernel.calls.count("create"), 1)
        self.assertEqual(self.kernel.calls.count("release"), 1)
        self.assertEqual(self.attested, [("attest_placement", self.supervisor.creation)])
        # The issuer holds one more descriptor, the received right, observed to be the same file.
        self.assertEqual(_fd_count(), before + 1)
        received = os.fstat(self.received())
        self.assertEqual((received.st_dev, received.st_ino), self.pidfs)
        self.assertNotEqual(self.received(), self.read)
        self.assertEqual((port.creation.pidfs, port.creation.placement), (self.pidfs, self.placement))
        self.assertEqual(port.registration, replace(self.arm, epoch=self.end.epoch))
        self.assertIs(self.ledger._arm, port.registration)
        self.assertIs(self.islot.released, self.ledger._ack)
        self.assertIs(port.ack, self.ledger._ack)
        self.assertIs(port.child.seal, self.ledger._seal)
        self.assertIs(port.creation_pidfs, port.creation.pidfs)
        self.assertEqual(port.cutoff, 1000)
        self.assertEqual(self.events[:2], ["display", "stop"])
        os.close(self.received())

    # U2 and U3: a forged manager answer, with the rights chosen by the test.

    def held_values(self, **changes):
        device, inode = self.pidfs
        return {**dict(child_pidfs_device=device, child_pidfs_inode=inode, arm_id_sha256=self.arm.arm_id,
                       arm_expiry_boottime_ns=self.arm.expires, placement_sha256=self.placement), **changes}

    def forged(self, kind="held", rights=None, raw=None, extra=None, **changes):
        """Serve CREATE_HELD with a forged answer. rights defaults to one right, the manager's own."""
        def serve():
            self.manager_end.receive(("create_held",), 10**6)
            layout = manager_status._RPC_LAYOUTS[kind]
            values = self.held_values(**changes) if kind == "held" else dict(request_kind="create_held")
            record = raw if raw is not None else acquisition._encode_wire(
                layout, self.manager_end._fields(layout, values))
            socket.send_fds(self.peers.manager, [record], [self.read] if rights is None else rights)
            if extra is not None:
                self.peers.manager.send(extra)

        self.serve = serve

    def refused_creation(self, error=_StatusRefused):
        before = _fd_count()
        self.run_controller(error)
        self.assert_disposed(before)
        self.assertTrue(self.end.closed)
        self.assertEqual(self.end.stage, "creating")
        return before

    def test_held_rights_refuse_before_adoption(self):
        alias = socket.socket(fileno=os.dup(self.peers.revoke.fileno()))
        self.addCleanup(alias.close)
        regular = tempfile.TemporaryFile()
        self.addCleanup(regular.close)
        cases = {
            "no right": dict(rights=[]),
            "two rights": dict(rights=[self.read, self.write]),
            "refused with a right": dict(kind="refused"),
            "socket right": dict(rights=[alias.fileno()]),
            "pipe right": dict(rights=[self.write]),
            "regular file right": dict(rights=[regular.fileno()]),
        }
        for case, forged in cases.items():
            with self.subTest(case=case):
                self.setUp()
                self.forged(**forged)
                with ExitStack() as stack:
                    if case.endswith(" right") and case != "refused with a right":
                        # The real filesystem check refuses each of these.
                        stack.enter_context(patch.object(acquisition, "_filesystem_magic", _REAL_FILESYSTEM_MAGIC))
                    self.refused_creation()

    def test_injected_pidfd_checks_refuse_before_adoption(self):
        def change(name, result):
            return lambda stack: stack.enter_context(patch.object(acquisition, name, return_value=result))

        def inheritable(stack):
            real = os.get_inheritable
            received = []

            def check(fd):
                # Only the received right reports inheritable. Every other descriptor is real.
                if fd > self.write and fd not in self.end._witnesses and fd != self.end._fd:
                    received.append(fd)
                    return True
                return real(fd)

            stack.enter_context(patch.object(acquisition.os, "get_inheritable", check))
            stack.callback(lambda: self.assertTrue(received))

        def alias(stack):
            self.forged(rights=[self.peers.revoke.fileno()])

        def mismatch(stack):
            self.forged(child_pidfs_inode=self.pidfs[1] + 1)

        def readable(stack):
            os.write(self.write, b"x")

        def expired(stack):
            self.forged(arm_expiry_boottime_ns=self.os.clock)

        cases = {"not pidfs": change("_filesystem_magic", acquisition._PROC_SUPER_MAGIC),
                 "no magic": change("_filesystem_magic", None),
                 "thread": change("_status_flags", os.O_EXCL),
                 "inheritable": inheritable, "protected alias": alias, "fstat mismatch": mismatch,
                 "readable": readable, "expired arm": expired}
        for case, inject in cases.items():
            with self.subTest(case=case):
                self.setUp()
                self.forged()
                with ExitStack() as stack:
                    inject(stack)
                    self.refused_creation()

    def test_malformed_held_disposes_its_right(self):
        layout = manager_status._RPC_LAYOUTS["held"]
        base = self.manager_end._fields(layout, self.held_values())
        base["rpc_sequence"] = 2
        raw = acquisition._encode_wire(layout, base)
        values = dict(base)
        cases = {
            "over the cap": raw[:-1] + b" " * (layout.limit + 1 - len(raw)) + b"}",
            "2049 byte probe": b"{" + b" " * 2048,
            "spacing": raw.replace(b'{"version":1,', b'{ "version":1,'),
            "key order": json.dumps(dict(reversed(list(json.loads(raw).items()))),
                                    separators=(",", ":")).encode("ascii"),
            "duplicate key": raw.replace(b'{"version":1,', b'{"version":1,"version":1,'),
            "float": raw.replace(b'"version":1', b'"version":1.0'),
            "nan": raw.replace(b'"version":1', b'"version":NaN'),
            "bool": raw.replace(b'"version":1', b'"version":true'),
            "non-ascii": raw.replace(b'"kind":"', '"kind":"\u00e9'.encode()),
            "truncated": raw[:-1],
            "doubled": raw + raw,
            "wrong kind label": _rpc_raw(layout, {**values, "kind": "refused"}),
            "wrong phase label": _rpc_raw(layout, {**values, "phase": "issuer_to_manager"}),
            "crossed sequence": acquisition._encode_wire(layout, {**base, "rpc_sequence": 3}),
            "other association": acquisition._encode_wire(layout, {**base, "association_ordinal": 6}),
        }
        for case, record in cases.items():
            with self.subTest(case=case):
                self.setUp()
                self.forged(raw=record)
                self.refused_creation()
        with self.subTest(case="queued extra record"):
            self.setUp()
            self.forged(extra=raw)
            self.refused_creation()

    def test_refused_answer_raises_without_a_right(self):
        self.link.phase = "started"
        before = _fd_count()
        self.run_controller()
        self.assert_disposed(before)
        self.assertTrue(self.slot.terminal and self.end.closed)
        self.assertEqual((self.end._next, self.supervisor.phase), (3, "empty"))

    # U3: interruptions at each boundary, all disposed through the port's custody.

    def interrupted(self, closes=1):
        counted = _Closes(self)
        before = _fd_count()
        self.run_controller(_Interrupt)
        self.assert_disposed(before)
        self.assertTrue(self.port._custody.quarantined)
        received = [fd for fd in counted.numbers if fd not in (self.read, self.write)]
        self.assertEqual(len(received), closes)
        self.assertEqual(len(set(received)), len(received))
        return received

    def test_interruption_at_each_boundary_closes_once(self):
        def in_verify(stack):
            stack.enter_context(patch.object(self.port, "_verify_held", side_effect=_Interrupt()))

        def wrap(name):
            def inject(stack):
                real = getattr(self.end, name)

                def interrupted(*args, **options):
                    real(*args, **options)
                    raise _Interrupt(name)

                stack.enter_context(patch.object(self.end, name, interrupted))
            return inject

        def sink(plan):
            return lambda stack: stack.enter_context(patch.object(
                manager_status, "_IssuerCreation", lambda handle: _Sink(handle, plan)))

        cases = {
            "inside verify": in_verify,
            "at receive_held's return": wrap("receive_held"),
            "adoption before the store": sink({1: "before"}),
            "adoption after the store": sink({1: "after"}),
            "at create_held_request's return": wrap("create_held_request"),
            "in the port's completion": self.interrupt_completion,
        }
        for case, inject in cases.items():
            with self.subTest(case=case):
                self.setUp()
                with ExitStack() as stack:
                    inject(stack)
                    self.interrupted()
                # Before create_held_request returns, its guard closes the end. After it, the end stays open.
                self.assertEqual(self.end.closed, not case.startswith(("at create_held", "in the port")))

    def interrupt_completion(self, stack):
        # The manager builds its own held child first. The port's completion builds the second.
        real, built = acquisition._HeldChild, []

        def held_child(*args):
            built.append(args)
            if len(built) == 2:
                raise _Interrupt("completion")
            return real(*args)

        stack.enter_context(patch.object(acquisition, "_HeldChild", held_child))

    def test_completion_failure_after_return_leaves_the_end_open_and_the_port_terminal(self):
        with ExitStack() as stack:
            self.interrupt_completion(stack)
            self.interrupted()
        self.assertEqual((self.end.stage, self.end.closed, self.port.phase), ("held", False, "creating"))
        self.assertTrue(self.port._custody.quarantined)
        with self.assertRaises(_StatusRefused):
            self.port.release_exec(None, None, self.port.bootstrap)

    def test_nested_interruption_inside_the_adoption_handler_closes_once(self):
        # The store lands, then the handler's own clear is interrupted: both holders are set.
        self.enterContext(patch.object(
            manager_status, "_IssuerCreation", lambda handle: _Sink(handle, {1: "after", 2: "before"})))
        self.interrupted()


    # U4: order.

    def held_port(self):
        """Run the issuer to phase held only: the controller stops at its ledger arm."""
        with patch.object(self.ledger, "arm", side_effect=_StatusRefused()):
            self.run_controller()
        self.assertEqual((self.port.phase, self.end.stage, self.slot.stage), ("held", "held", "held"))

    def test_create_held_before_acknowledged_refuses(self):
        self.link.phase = "started"
        self.run_controller()
        self.assertTrue(self.slot.terminal)
        self.assertEqual((self.supervisor.phase, self.kernel.calls, self.attested), ("empty", [], []))
        self.assertEqual([type(error) for error in self.manager_errors], [_StatusRefused])

    def test_second_create_held_and_early_release_refuse(self):
        self.held_port()
        self.refused_call(self.end.create_held_request, "11" * 32, 10**6, None, None, None)
        manager_status._RpcEnd.send(self.end, "create_held", dict(seal_sha256="11" * 32), 10**6)
        with self.assertRaises(_StatusRefused):
            self.slot.serve_one()
        self.assertTrue(self.slot.terminal)
        self.assertEqual(self.supervisor.phase, "held")
        self.assertNotIn("release", self.kernel.calls)

    def test_release_exec_before_held_refuses(self):
        self.refused_call(self.end.release_exec_request, "11" * 32, 10**6)
        self.assertEqual((self.end.stage, self.end._next), ("started", 1))
        self.end.owed = None
        manager_status._RpcEnd.send(self.end, "release_exec", dict(registration_sha256="11" * 32), 10**6)
        with self.assertRaises(_StatusRefused):
            self.slot.serve_one()
        self.assertTrue(self.slot.terminal)
        self.assertEqual((self.supervisor.phase, self.kernel.calls), ("empty", []))

    def test_confirm_in_stage_started_refuses(self):
        # The single intended old-red: CONFIRM before the creation records.
        self.refused_call(self.end.confirm_action, _legal_request(), "d1" * 32, "d2" * 32, 110, "d3" * 32, 10**6)
        self.assertEqual((self.end.stage, self.end._next, self.end.closed), ("started", 1, False))
        manager_status._RpcEnd.send(self.end, "confirm", dict(
            bootstrap_request=_legal_request().decode("ascii"), connection_sha256="d1" * 32, peer_sha256="d2" * 32,
            matched_boottime_ns=110, action_sha256="d3" * 32), 10**6)
        with self.assertRaises(_StatusRefused):
            self.slot.serve_one()
        self.assertTrue(self.slot.terminal)

    def test_release_exec_after_a_refused_create_held_refuses(self):
        self.link.phase = "started"
        self.run_controller()
        self.refused_call(self.port.release_exec, self.port.child, None, self.port.bootstrap)
        self.refused_call(self.end.release_exec_request, "11" * 32, 10**6)
        self.assertEqual((self.port.phase, self.end.stage), ("creating", "creating"))

    def refused_call(self, call, *args):
        with self.assertRaises(_StatusRefused):
            call(*args)

    # U5: commitments.

    def test_one_field_seal_mutation_refuses(self):
        cases = {
            "snapshot": lambda: setattr(self.link, "snapshot", replace(self.link.snapshot, seat_id="other")),
            "render": lambda: setattr(self.link, "display", replace(self.link.display, render_sha256="51" * 32)),
            "input epoch": lambda: setattr(self.link, "display", replace(
                self.link.display, input_epoch_sha256="52" * 32)),
            "intent": lambda: setattr(self.link, "display", replace(self.link.display, intent_record=b"{}")),
        }
        for case, change in cases.items():
            with self.subTest(case=case):
                self.setUp()
                change()
                self.supervisor.snapshot = self.link.snapshot
                self.run_controller()
                self.assertTrue(self.slot.terminal)
                self.assertEqual((self.supervisor.phase, self.kernel.calls), ("empty", []))
                self.assertEqual(self.port.phase, "creating")

    def registration_values(self, **changes):
        device, inode = self.pidfs
        seal = manager_status._seal_commitment(self.port._seal)
        values = dict(service_epoch_sha256=self.end.epoch, association_ordinal=5, arm_id_sha256=self.arm.arm_id,
                      child_pidfs_device=device, child_pidfs_inode=inode, arm_expiry_boottime_ns=self.arm.expires,
                      placement_sha256=self.placement, seal_sha256=seal, enrollment_sha256="0" * 64)
        values.update(changes)
        return acquisition._commitment(b"manager rpc registration", manager_status._REGISTRATION_FIELDS, values)

    def test_one_field_registration_mutation_refuses_without_release(self):
        self.held_port()
        self.assertEqual(self.registration_values(), manager_status._registration_commitment(
            self.port.registration, self.placement, self.port._seal_sha256, None))
        changes = dict(service_epoch_sha256="61" * 32, association_ordinal=6, arm_id_sha256="62" * 32,
                       child_pidfs_device=self.pidfs[0] + 1, child_pidfs_inode=self.pidfs[1] + 1,
                       arm_expiry_boottime_ns=self.arm.expires + 1, placement_sha256="63" * 32,
                       seal_sha256="64" * 32, enrollment_sha256="65" * 32)
        base = (self.end._next, self.end.stage)
        for name, value in changes.items():
            with self.subTest(field=name):
                self.setUp()
                self.held_port()
                self.refused_call(self.end.release_exec_request, self.registration_values(**{name: value}), 10**6)
                self.assertTrue(self.slot.terminal)
                self.assertNotIn("release", self.kernel.calls)
                self.assertIsNone(self.supervisor.release_floor_ns)
                self.assertEqual(self.supervisor.phase, "releasing")
        self.assertEqual(base, (3, "held"))

    def test_expired_arm_with_equal_commitments_refuses(self):
        self.setUp(expires=self.os.clock)
        self.run_controller()
        self.assertEqual(self.port.phase, "creating")

    # U6: release.

    def test_consumption_runs_once_before_the_send_and_outside_the_fence(self):
        order = []
        consume = self.ledger.consume_registration

        def consumed(*args, **terms):
            order.append("consume")
            self.assertFalse(self.ledger._fence.locked())
            return consume(*args, **terms)

        request = self.end.release_exec_request

        def released(*args):
            order.append("send")
            self.assertFalse(self.ledger._fence.locked())
            return request(*args)

        with patch.object(self.ledger, "consume_registration", consumed), \
                patch.object(self.end, "release_exec_request", released):
            self.run_controller()
        self.assertEqual(order, ["consume", "send"])
        self.assertEqual(self.port.phase, "released")
        os.close(self.received())

    def test_no_retry_after_consumption(self):
        self.supervisor.release_held_remote = Mock(side_effect=_StatusRefused())
        self.run_controller()
        self.assertEqual(self.port.phase, "releasing")
        self.assertTrue(self.ledger._release_attempted)
        self.refused_call(self.port.release_exec, self.port.child, self.ledger._ack, self.port.bootstrap)

    def test_remote_consume_receives_the_kernel_arguments_and_returns_own_ack(self):
        seen = []
        release = self.supervisor._release

        def spy(child, ack, cutoff, consume):
            def recorded(*args, **terms):
                result = consume(*args, **terms)
                seen.append((args, terms, result))
                return result
            return release(child, ack, cutoff, recorded)

        self.supervisor._release = spy
        self.run_controller()
        (args, terms, result), = seen
        self.assertEqual(len(args), 4)
        self.assertIs(args[0], self.supervisor.creation)
        self.assertIs(args[1], self.supervisor.child)
        self.assertIs(result, args[2])
        self.assertEqual((args[3], terms), (self.supervisor.cutoff, {}))
        os.close(self.received())

    def test_any_other_consume_result_refuses_before_release(self):
        self.held_port()
        supervisor = self.supervisor
        child = supervisor.child
        ack = acquisition._RegistrationAck(self.link.snapshot.cell, 1, 5, child.seal, child, child.creation_handle)
        self.refused_call(supervisor._release, child, ack, supervisor.bootstrap, lambda *args, **terms: object())
        self.assertNotIn("release", self.kernel.calls)
        self.assertIsNone(supervisor.release_floor_ns)

    def test_release_floor_is_captured_once(self):
        self.run_controller()
        floor = self.supervisor.release_floor_ns
        self.assertEqual(floor, self.os.clock)
        self.refused_call(self.supervisor.release_held_remote, self.supervisor.child, None, "11" * 32, 1000)
        self.assertEqual(self.supervisor.release_floor_ns, floor)
        os.close(self.received())

    def test_failure_after_kernel_release_sends_nothing(self):
        self.kernel.changes["release"] = lambda creation: None
        self.run_controller()
        self.assertTrue(self.slot.terminal)
        self.assertIsNotNone(self.supervisor.release_floor_ns)
        self.assertIsNone(_peek(self.peers.issuer))
        self.assertEqual((self.port.phase, self.end.closed), ("releasing", True))

    def test_attempted_or_lost_released_denies(self):
        self.manager_end._native = _Native(self.manager_end._native, send_record=lambda fd, raw: False)
        self.run_controller()
        self.assertEqual((self.port.phase, self.end.closed, self.slot.terminal), ("releasing", True, True))
        self.assertEqual(self.supervisor.phase, "released")
        os.close(self.received())

    def test_mismatched_or_late_released_claim_refuses(self):
        # The fake clock is fixed, so t0 == t1 == 110 and any other claim lies outside them.
        for case in ("registration", "early", "late"):
            with self.subTest(case=case):
                self.setUp()
                sent = []

                def serve():
                    if self.slot.stage == "started":
                        return self.slot.serve_one()
                    request = self.manager_end.receive(("release_exec",), 10**6)
                    registration = request["registration_sha256"] if case != "registration" else "71" * 32
                    claim = {"early": 109, "late": 111}.get(case, 110)
                    self.manager_end.send("released", dict(
                        registration_sha256=registration, released_boottime_ns=claim), 10**6)
                    sent.append(case)

                self.serve = serve
                self.run_controller()
                self.assertEqual((self.port.phase, sent, self.end.stage), ("releasing", [case], "released"))
                self.assertIsNone(self.port.ack)
                os.close(self.received())

    # U7: custody.

    def test_held_makes_no_syscall_and_b3c_operations_refuse(self):
        forbidden = Mock(side_effect=AssertionError("forbidden pidfd call"))
        with patch.object(os, "waitid", forbidden), patch.object(signal, "pidfd_send_signal", forbidden), \
                patch.object(os, "pidfd_open", forbidden):
            self.run_controller()
        port = self.port
        with patch.object(os, "fstat", side_effect=AssertionError("syscall")), \
                patch.object(os, "getpid", side_effect=AssertionError("syscall")), \
                patch.object(acquisition._ControlNative, "poll_once", side_effect=AssertionError("syscall")):
            self.assertTrue(port.held(port.child, port.creation.handle))
        for call in (partial(port.spend_held, None), partial(port.spend_current, None), port.retire,
                     port.dispose_unmatched, partial(getattr, port, "reap")):
            self.refused_call(call)
        self.refused_call(port.held, port.child, acquisition._CreationHandle())
        self.assertIs(port.pinned_creation(port.creation.pidfd), port.creation)
        self.refused_call(port.pinned_creation, self.read)
        self.assertFalse(_closed(self.read))
        os.write(self.write, b"x")
        self.refused_call(port.pinned_creation, port.creation.pidfd)
        os.close(self.received())

    def test_held_refuses_in_a_forked_child_without_a_syscall(self):
        self.run_controller()
        port = self.port
        handle = port.creation.handle
        with patch.object(manager_status, "_FORK_GENERATION", list(manager_status._FORK_GENERATION)):
            manager_status._count_fork()
            with patch.object(os, "getpid", side_effect=AssertionError("syscall")):
                self.refused_call(port.held, port.child, handle)
        self.assertTrue(port.held(port.child, handle))
        # A real fork runs the registered hook in the child, so the copied port refuses there.
        read, write = os.pipe2(os.O_CLOEXEC)
        pid = os.fork()
        if pid == 0:
            result = b"error"
            try:
                try:
                    port.held(port.child, handle)
                    result = b"held"
                except _StatusRefused:
                    result = b"refused"
            finally:
                os.write(write, result)
                os._exit(0)
        os.close(write)
        try:
            result = os.read(read, 16)
        finally:
            os.close(read)
            os.waitpid(pid, 0)
        self.assertEqual(result, b"refused")
        self.assertTrue(port.held(port.child, handle))
        os.close(self.received())

    def test_a_port_made_after_a_fork_is_held_in_that_process(self):
        with patch.object(manager_status, "_FORK_GENERATION", [manager_status._FORK_GENERATION[0] + 3]):
            self.setUp()
            self.run_controller()
            port = self.port
            self.assertTrue(port.held(port.child, port.creation.handle))
            os.close(self.received())

    def test_held_send_without_a_right_sends_nothing_and_does_not_advance(self):
        end = self.manager_end
        original = end.send_with_right
        native = type(end._native)
        seen = []

        def without_right(kind, values, limit, right_fd):
            # A missing right, a negative number and a bool are not descriptors.
            for bad in (None, -1, True):
                state = (end._next, end.owed, end.closed, end.stage)
                with patch.object(native, "send_record", side_effect=AssertionError("plain send")) as plain, \
                        patch.object(native, "send_record_with_right", side_effect=AssertionError("rights")) as rights:
                    with self.assertRaises(_StatusRefused):
                        original(kind, values, limit, bad)
                seen.append((kind, bad, plain.call_count, rights.call_count,
                             (end._next, end.owed, end.closed, end.stage) == state))
            raise _StatusRefused()

        before = _fd_count()
        with patch.object(end, "send_with_right", without_right):
            self.run_controller()
        self.assertEqual(seen, [("held", None, 0, 0, True), ("held", -1, 0, 0, True), ("held", True, 0, 0, True)])
        self.assertTrue(self.slot.terminal)
        self.assertEqual([type(error) for error in self.manager_errors], [_StatusRefused])
        self.assertEqual(self.port.phase, "creating")
        self.assertIsNone(self.port.creation.pidfd)
        self.assertEqual(_fd_count(), before)

    def test_changed_right_identity_after_creation_refuses_with_no_right_sent(self):
        self.kernel.changes["pinned_creation"] = lambda pidfd: (
            self.kernel.creation if self.kernel.calls.count("pin") < 2 else None)
        before = _fd_count()
        self.run_controller()
        self.assert_disposed(before)
        self.assertTrue(self.slot.terminal)
        self.assertEqual(self.supervisor.phase, "held")

    def test_construction_order_and_one_bind(self):
        self.refused_call(self.port.bind_ledger, self.ledger)
        port = manager_status._IssuerCreationPort(self.end, self.snapshot, self.end.epoch, 5, current_thread())
        self.refused_call(port.bind_ledger, self.ledger)
        self.refused_call(port.create_held, self.snapshot.cell, None, (), port.bootstrap)
        for args in ((self.end, self.snapshot, "ee" * 32, 5), (self.end, self.snapshot, self.end.epoch, 6),
                     (self.manager_end, self.snapshot, self.end.epoch, 5),
                     (self.end, replace(self.snapshot, event_ordinal=6), self.end.epoch, 6)):
            with self.subTest(args=str(args[2:])):
                self.refused_call(manager_status._IssuerCreationPort, *args, current_thread())
        self.refused_call(manager_status._IssuerCreationPort, self.end, self.snapshot, self.end.epoch, 5, object())

    # Each guard operand refuses on its own, before any effect.

    def foreign_thread(self, module=manager_status):
        return patch.object(module, "current_thread", return_value=object())

    def foreign_process(self):
        return patch.object(manager_status.os, "getpid", return_value=os.getpid() + 1)

    def forked(self):
        # held() reads no pid under the fence. A copy in a forked child is refused by the fork count.
        return patch.object(manager_status, "_FORK_GENERATION", [manager_status._FORK_GENERATION[0] + 1])

    def test_port_guards_refuse_each_operand(self):
        port, end = self.port, self.end
        make = partial(manager_status._IssuerCreationPort, end, self.snapshot, end.epoch, 5, current_thread())
        self.refused_call(manager_status._IssuerCreationPort, SimpleNamespace(side="issuer"), self.snapshot,
                          end.epoch, 5, current_thread())
        association, end.association = end.association, None
        self.refused_call(make)
        end.association = association
        fresh = make()
        own = manager_status._RegistrationLedger(self.g, self.islot, self.association, fresh, self.ingress, self.os)
        for guard in (self.foreign_thread, self.foreign_process):
            with self.subTest(bind=guard.__name__), guard():
                self.refused_call(fresh.bind_ledger, own)
        self.refused_call(fresh.bind_ledger, SimpleNamespace(_supervisor=fresh))
        self.assertIsNone(fresh._ledger)
        seal = acquisition._InvocationSeal(self.snapshot, self.display(self.snapshot, self.intent, 0))
        other = acquisition._InvocationSeal(replace(self.snapshot, cell=acquisition._InvocationCell()),
                                            self.association.display)
        cases = {
            "thread": (self.foreign_thread, (self.snapshot.cell, seal, (), 1000)),
            "process": (self.foreign_process, (self.snapshot.cell, seal, (), 1000)),
            "cell": (None, (acquisition._InvocationCell(), seal, (), 1000)),
            "seal snapshot": (None, (self.snapshot.cell, other, (), 1000)),
            "argv type": (None, (self.snapshot.cell, seal, [], 1000)),
            "argv": (None, (self.snapshot.cell, seal, ("x",), 1000)),
            "cutoff type": (None, (self.snapshot.cell, seal, (), 1000.0)),
            "narrowed": ("narrowed", (self.snapshot.cell, seal, (), 1000)),
        }
        for case, (guard, args) in cases.items():
            with self.subTest(create=case), ExitStack() as stack:
                if guard == "narrowed":
                    stack.callback(setattr, port, "cutoff", port.cutoff)
                    port.cutoff = 999
                elif guard is not None:
                    stack.enter_context(guard())
                self.refused_call(port.create_held, *args)
        self.assertEqual((port.phase, port.creation, end.stage, self.kernel.calls), ("empty", None, "started", []))
        self.refused_call(port.pinned_creation, self.read)
        for now in (port.last - 1, port.cutoff):
            with self.subTest(now=now), patch.object(acquisition, "_boottime", return_value=now):
                self.refused_call(port._now)
        self.assertEqual(port.last, self.snapshot.submitted_ns)
        self.held_port()
        received = self.received()
        port.creation.pidfd = None
        self.refused_call(port.pinned_creation, received)
        port.creation.pidfd = received
        child = port.child
        ack = acquisition._RegistrationAck(self.snapshot.cell, 1, 5, child.seal, child, child.creation_handle)
        self.refused_call(port.release_exec, acquisition._HeldChild(child.seal, child.creation_handle), ack, 1000)
        self.refused_call(port.release_exec, child, ack, 1000.0)
        for guard in (self.foreign_thread, self.foreign_process):
            with self.subTest(release=guard.__name__), guard():
                self.refused_call(port.release_exec, child, ack, 1000)
        self.assertEqual((port.phase, self.kernel.calls.count("release")), ("held", 0))
        self.refused_call(port.held, child, child.creation_handle)
        self.run_released(port)
        for guard in (self.foreign_thread, self.forked):
            with self.subTest(held=guard.__name__), guard():
                self.refused_call(port.held, child, child.creation_handle)
        self.refused_call(port.held, acquisition._HeldChild(child.seal, child.creation_handle), child.creation_handle)
        foreign = acquisition._HeldChild(child.seal, acquisition._CreationHandle())
        port.child = foreign
        self.refused_call(port.held, foreign, port.creation.handle)
        port.child = child
        self.assertTrue(port.held(child, child.creation_handle))
        os.close(received)

    def run_released(self, port):
        child = port.child
        ack = acquisition._RegistrationAck(self.snapshot.cell, 1, 5, child.seal, child, child.creation_handle)
        # held_port stops before the ledger arms, so the ledger's own consumption is stubbed here.
        with patch.object(self.ledger, "consume_registration",
                          lambda held, registration, *, enrollment=None: registration):
            self.assertTrue(port.release_exec(child, ack, port.bootstrap))
        self.assertEqual((port.phase, self.end.stage), ("released", "released"))

    def test_end_guards_refuse_each_operand(self):
        self.refused_call(self.manager_end.create_held_request, "aa" * 32, 1000, None, None, None)
        self.held_port()
        received = self.received()
        self.refused_call(self.end.create_held_request, "aa" * 32, 1000, None, None, None)
        self.assertEqual((self.end.stage, self.end.closed), ("held", False))
        self.run_released(self.port)
        for raw in ("text", b"\xe9"):
            with self.subTest(raw=raw):
                self.refused_call(self.end.confirm_action, raw, "d1" * 32, "d2" * 32, 1, "d3" * 32, 10**7)
                self.assertEqual(self.end.stage, "released")
        self.assertIsNone(_peek(self.peers.manager))
        os.close(received)

    def test_manager_guards_refuse_each_operand(self):
        cases = {
            "no supervisor": lambda: setattr(self.link, "supervisor", None),
            "other snapshot": lambda: setattr(self.supervisor, "snapshot", replace(self.link.snapshot)),
        }
        for case, change in cases.items():
            with self.subTest(create=case):
                self.setUp()
                change()
                before = _fd_count()
                self.run_controller()
                self.assert_disposed(before)
                self.assertTrue(self.slot.terminal)
                self.assertEqual((self.kernel.calls, self.attested), ([], []))
        with self.subTest(create="held send fails"):
            self.setUp()
            with patch.object(self.manager_end, "send_with_right", side_effect=OSError("send")):
                before = _fd_count()
                self.run_controller()
            # The manager created and holds its child. Nothing reached the issuer, and no refusal follows.
            self.assertTrue(self.slot.terminal)
            self.assertEqual((self.slot.stage, self.supervisor.phase), ("started", "held"))
            self.assertEqual([type(error) for error in self.manager_errors], [OSError])
            self.assertTrue(self.end.closed and self.manager_end.closed)
            self.assertEqual(_fd_count(), before)
        with self.subTest(release="released send fails"):
            self.setUp()
            self.held_port()
            received = self.received()
            child = self.port.child
            ack = acquisition._RegistrationAck(self.snapshot.cell, 1, 5, child.seal, child, child.creation_handle)
            send = self.manager_end.send

            def failing(kind, values, limit):
                if kind == "released":
                    raise OSError("released")
                return send(kind, values, limit)

            with patch.object(self.ledger, "consume_registration",
                              lambda held, registration, *, enrollment=None: registration), \
                    patch.object(self.manager_end, "send", failing):
                self.refused_call(self.port.release_exec, child, ack, self.port.bootstrap)
            # The kernel release ran. Its record failed, so nothing follows and the manager's end closes.
            self.assertEqual(self.kernel.calls.count("release"), 1)
            self.assertTrue(self.slot.terminal and self.manager_end.closed)
            self.assertEqual([type(error) for error in self.manager_errors], [OSError])
            self.assertIsNone(_peek(self.peers.issuer))
            os.close(received)
        for case in ("no supervisor", "not held"):
            with self.subTest(release=case):
                self.setUp()
                self.held_port()
                received = self.received()
                if case == "no supervisor":
                    self.link.supervisor = None
                else:
                    self.supervisor.phase = "releasing"
                child = self.port.child
                ack = acquisition._RegistrationAck(self.snapshot.cell, 1, 5, child.seal, child, child.creation_handle)
                with patch.object(self.ledger, "consume_registration",
                                  lambda held, registration, *, enrollment=None: registration):
                    self.refused_call(self.port.release_exec, child, ack, self.port.bootstrap)
                # Refused before any kernel release, so the manager answers REFUSED.
                self.assertTrue(self.slot.terminal)
                self.assertEqual((self.kernel.calls.count("release"), self.port.phase), (0, "releasing"))
                self.assertIsNone(self.port.ack)
                os.close(received)

    # The end on its own, without the port's second disposal.

    def end_create(self, verify=None):
        custody = acquisition._ReceiveCustody()
        creation = manager_status._IssuerCreation(acquisition._CreationHandle())
        verified = []

        def recorded(decoded, record):
            verified.append(decoded["kind"])
            if verify is not None:
                verify()

        return custody, creation, verified, partial(
            self.end.create_held_request, "aa" * 32, 1000, recorded, custody, creation)

    def test_pairing_and_kind_refuse_before_verify_or_adoption(self):
        cases = {"refused with a right": dict(kind="refused"), "held without a right": dict(rights=[]),
                 "refused without a right": dict(kind="refused", rights=[])}
        for case, forged in cases.items():
            with self.subTest(case=case):
                self.setUp()
                self.forged(**forged)
                custody, creation, verified, create = self.end_create()
                before = _fd_count()
                with patch.object(acquisition._ReceivedRecord, "adopt_pidfd", side_effect=AssertionError("adopted")):
                    self.refused_call(create)
                self.assertEqual(verified, [])
                self.assertEqual((creation.pidfd, custody.record, _fd_count()), (None, None, before))
                self.assertTrue(self.end.closed)

    def test_end_alone_disposes_on_refusal_and_quarantines_on_interruption(self):
        for case, error in (("refused", _StatusRefused), ("interrupted", _Interrupt)):
            with self.subTest(case=case):
                self.setUp()
                self.forged()
                custody, creation, verified, create = self.end_create(partial(_raise, error()))
                before = _fd_count()
                with self.assertRaises(error):
                    create()
                self.assertEqual(verified, ["held"])
                # The received right is closed by the end itself, and an interruption quarantines.
                self.assertEqual((creation.pidfd, custody.record, _fd_count()), (None, None, before))
                self.assertIs(custody.quarantined, case == "interrupted")
                self.assertTrue(self.end.closed)
                self.assertFalse(_closed(self.read))

    def test_plain_send_and_receive_refuse_the_held_exchange(self):
        self.serve = lambda: None
        self.end.send("create_held", dict(seal_sha256="aa" * 32), 1000)
        layout = manager_status._RPC_LAYOUTS["held"]
        self.manager_end.receive(("create_held",), 10**6)
        # HELD is now owed, and only the send with its one right may carry it.
        self.refused_call(self.manager_end.send, "held", self.held_values(), 10**6)
        self.assertIsNone(_peek(self.peers.issuer))
        self.peers.manager.send(acquisition._encode_wire(layout, self.manager_end._fields(layout, self.held_values())))
        # A plain receive cannot take HELD: the record stays queued, unread.
        self.refused_call(self.end.receive, ("held",), 1000)
        self.assertIsNotNone(_peek(self.peers.issuer))

    def replaced(self):
        """Put a different, quiet file at the received right's number. Its writer stays open."""
        received = self.received()
        other, writer = os.pipe2(os.O_CLOEXEC)
        os.dup2(other, received, inheritable=False)
        os.close(other)
        self.addCleanup(os.close, writer)
        return received

    def test_pin_refuses_a_replaced_number(self):
        self.held_port()
        received = self.replaced()
        self.refused_call(self.port.pinned_creation, received)
        os.close(received)

    def test_release_refuses_an_unpinned_right_before_consuming(self):
        for case in ("replaced", "readable"):
            with self.subTest(case=case):
                self.setUp()
                self.held_port()
                received = self.replaced() if case == "replaced" else self.received()
                if case == "readable":
                    os.write(self.write, b"x")
                child, consumed = self.port.child, []
                ack = acquisition._RegistrationAck(self.snapshot.cell, 1, 5, child.seal, child, child.creation_handle)
                with patch.object(self.ledger, "consume_registration",
                                  lambda held, registration, *, enrollment=None: consumed.append(1) or registration):
                    self.refused_call(self.port.release_exec, child, ack, self.port.bootstrap)
                self.assertEqual((consumed, self.kernel.calls.count("release"), self.port.phase), ([], 0, "held"))
                self.assertEqual(self.end.stage, "held")
                os.close(received)

    def test_placement_is_recorded_once_by_the_owner_in_phase_held(self):
        supervisor = self.supervisor
        self.refused_call(supervisor.record_placement, self.placement)
        self.held_port()
        self.assertEqual(supervisor.placement_sha256, manager_status._digest(self.placement))
        self.refused_call(supervisor.record_placement, "44" * 32)
        supervisor.placement_sha256 = None
        with self.foreign_thread(desktop_manager):
            self.refused_call(supervisor.record_placement, "44" * 32)
        self.assertIsNone(supervisor.placement_sha256)
        os.close(self.received())

    # U8: clocks.

    def test_cutoff_is_bootstrap_at_create_and_release(self):
        self.assertEqual(self.port.bootstrap, 1000)
        seal = acquisition._InvocationSeal(self.snapshot, self.display(self.snapshot, self.intent, 0))
        self.refused_call(self.port.create_held, self.snapshot.cell, seal, (), 999)
        self.assertEqual(self.port.phase, "empty")
        self.held_port()
        self.refused_call(self.port.release_exec, self.port.child, None, 999)

    def test_narrowed_cutoff_only_shortens(self):
        for expires, cutoff in ((900, 900), (2000, 1000)):
            with self.subTest(expires=expires):
                self.setUp(expires=expires)
                self.held_port()
                self.assertEqual(self.port.cutoff, cutoff)

    def test_profiled_registration_carries_the_enrollment_terms(self):
        self.held_port()
        terms = SimpleNamespace(commitment=lambda: b"terms")
        self.kernel.foreground_policy = self.supervisor._profile = object()
        self.ledger._profile, self.ledger._enrollment = object(), terms
        child = self.port.child
        ack = acquisition._RegistrationAck(self.snapshot.cell, 1, 5, child.seal, child, child.creation_handle)
        consumed = []

        def consume(held, registration, *, enrollment=None):
            # The ledger's own profiled consumption is unchanged B2 code. This records its terms.
            consumed.append(enrollment)
            return registration

        with patch.object(desktop_manager._ChildSupervisor, "_resolve_enrollment", return_value=terms), \
                patch.object(self.ledger, "consume_registration", consume):
            self.refused_call(self.port.release_exec, child, ack, self.port.bootstrap)
        # Equal terms on both sides: the kernel release runs. Without a status owner (B4) the
        # profiled release then refuses, and nothing follows it.
        self.assertEqual(consumed, [b"terms"])
        self.assertEqual(self.kernel.calls.count("release"), 1)
        # After the kernel release no record follows, and the manager's end closes.
        self.assertTrue(self.slot.terminal and self.manager_end.closed)
        self.assertIsNone(_peek(self.peers.issuer))
        self.assertEqual(self.port.phase, "releasing")
        os.close(self.received())


class B3aDisposalTests(unittest.TestCase):
    """B3a U3: one fd custody from the read to adoption, including nested interruptions."""

    def setUp(self):
        self.closes = _Closes(self)
        self.custody = acquisition._ReceiveCustody()
        self.fd = _owned_pipe(self)
        self.number = _owned_copy(self, self.fd[0])
        self.record = acquisition._ReceivedRecord(b"held", self.number, self.custody)
        self.custody.record = self.record
        self.before = _fd_count()

    def sink(self, plan=()):
        return _Sink(acquisition._CreationHandle(), plan)

    def dispose(self, sink):
        manager_status._dispose_held(self.custody, sink)

    def assert_closed_once(self, sink):
        self.assertEqual(self.closes.numbers, [self.number])
        self.assertTrue(_closed(self.number))
        self.assertEqual(_fd_count(), self.before - 1)
        self.assertIsNone(sink.pidfd)
        self.assertIsNone(self.custody.record)
        self.assertIsNone(self.record.unadopted_fd())

    def test_unadopted_fd_reads_only(self):
        self.assertEqual(self.record.unadopted_fd(), self.number)
        self.assertEqual(self.record.unadopted_fd(), self.number)
        self.assertFalse(self.custody.quarantined)
        self.assertIs(self.custody.record, self.record)
        self.assertEqual(self.closes.numbers, [])

    def test_adoption_preconditions_leave_no_pending_custody(self):
        taken = self.sink()
        taken.pidfd = 99
        self.assertFalse(self.record.adopt_pidfd(taken))
        empty = acquisition._ReceivedRecord(b"held", None, self.custody)
        self.assertFalse(empty.adopt_pidfd(self.sink()))
        other = acquisition._ReceivedRecord(b"held", self.number, self.custody)
        self.assertFalse(other.adopt_pidfd(self.sink()))
        self.assertFalse(self.custody.quarantined)
        self.assertEqual((taken.pidfd, self.record.unadopted_fd(), self.custody.record), (99, self.number, self.record))
        self.custody.quarantine()
        sink = self.sink()
        self.assertFalse(self.record.adopt_pidfd(sink))
        self.assertIsNone(sink.pidfd)

    def test_adoption_moves_the_number_and_settles(self):
        sink = self.sink()
        self.assertTrue(self.record.adopt_pidfd(sink))
        self.assertEqual((sink.pidfd, self.record.unadopted_fd(), self.custody.record), (self.number, None, None))
        self.assertFalse(self.custody.quarantined)
        self.assertFalse(self.record.adopt_pidfd(self.sink()))
        self.dispose(sink)
        self.assert_closed_once(sink)
        self.dispose(sink)
        self.assert_closed_once(sink)

    def test_unadopted_record_is_closed_through_close_unclaimed(self):
        sink = self.sink()
        self.dispose(sink)
        self.assert_closed_once(sink)
        self.assertFalse(self.custody.quarantined)

    def test_interrupted_adoption_leaves_exactly_one_holder(self):
        for when, holder in (("before", "record"), ("after", "record")):
            with self.subTest(when=when):
                self.setUp()
                sink = self.sink({1: when})
                with self.assertRaises(_Interrupt):
                    self.record.adopt_pidfd(sink)
                self.assertTrue(self.custody.quarantined)
                self.assertEqual((sink.pidfd, self.record.unadopted_fd()), (None, self.number))
                self.dispose(sink)
                self.assert_closed_once(sink)

    def test_adoption_interrupted_after_the_move_leaves_only_the_sink(self):
        sink = self.sink()
        with patch.object(acquisition._ReceiveCustody, "settled", side_effect=_Interrupt()), \
                self.assertRaises(_Interrupt):
            self.record.adopt_pidfd(sink)
        self.assertTrue(self.custody.quarantined)
        # The number already moved, so the handler leaves it with the sink alone.
        self.assertEqual((sink.pidfd, self.record.unadopted_fd(), self.custody.record), (self.number, None, None))
        self.dispose(sink)
        self.assert_closed_once(sink)

    def test_nested_handler_interruption_with_both_holders_closes_once(self):
        sink = self.sink({1: "after", 2: "before"})
        with self.assertRaises(_Interrupt):
            self.record.adopt_pidfd(sink)
        self.assertEqual((sink.pidfd, self.record.unadopted_fd()), (self.number, self.number))
        self.dispose(sink)
        self.assert_closed_once(sink)
        self.dispose(sink)
        self.assert_closed_once(sink)

    def both_holders(self):
        sink = self.sink()
        sink.pidfd = self.number
        self.custody.quarantine()
        return sink

    def test_identity_read_interrupted_then_second_disposal_closes_once(self):
        # Both holders N. Step 2 is interrupted before it records the identity: no close in step 3.
        sink = self.both_holders()
        with patch.object(acquisition._ReceivedRecord, "unadopted_fd", side_effect=[_Interrupt()]):
            self.dispose(sink)
        self.assertEqual(self.closes.numbers, [])
        self.assertFalse(_closed(self.number))
        self.assertEqual((sink.pidfd, self.record.unadopted_fd()), (None, self.number))
        self.assertTrue(self.custody.quarantined)
        # The port's second disposal closes N once, through close_unclaimed.
        self.dispose(sink)
        self.assert_closed_once(sink)
        self.assertTrue(self.custody.quarantined)

    def test_holder_clear_interrupted_then_second_disposal_closes_once(self):
        # Step 1 binds taken = N, and the clear of the sink is interrupted.
        for case in ("adopted", "both holders"):
            with self.subTest(case=case):
                self.setUp()
                if case == "adopted":
                    sink = self.sink()
                    self.assertTrue(self.record.adopt_pidfd(sink))
                    self.custody.quarantine()
                else:
                    sink = self.both_holders()
                stores = sink.stores
                object.__setattr__(sink, "plan", {stores + 1: "before"})
                self.dispose(sink)
                self.assertEqual(self.closes.numbers, [])
                self.assertFalse(_closed(self.number))
                self.assertEqual(sink.pidfd, self.number)
                self.assertTrue(self.custody.quarantined)
                self.dispose(sink)
                self.assert_closed_once(sink)
                self.dispose(sink)
                self.assert_closed_once(sink)

    def test_interrupted_close_inside_disposal_never_closes_twice(self):
        sink = self.sink()
        self.assertTrue(self.record.adopt_pidfd(sink))
        with patch.object(acquisition, "_close_raw", side_effect=_Interrupt()):
            self.dispose(sink)
        self.assertTrue(self.custody.quarantined)
        self.assertIsNone(sink.pidfd)
        # Left open under quarantine. A second disposal finds nothing to close.
        self.dispose(sink)
        self.assertEqual(self.closes.numbers, [])
        self.assertFalse(_closed(self.number))
        os.close(self.number)

    def test_uncertain_close_quarantines(self):
        sink = self.sink()
        self.assertTrue(self.record.adopt_pidfd(sink))
        with patch.object(acquisition, "_closed_fd", return_value=False):
            self.dispose(sink)
        self.assertTrue(self.custody.quarantined)
        self.assertTrue(_closed(self.number))


class B3aNativeTests(unittest.TestCase):
    """B3a native helpers: one kernel call each, refusing malformed arguments first."""

    def setUp(self):
        self.addCleanup(_close_rpc_sockets)
        self.native = acquisition._ControlNative()
        self.ours, self.theirs = _rpc_pair()
        self.read, self.write = _owned_pipe(self)

    def test_send_with_right_refuses_before_any_call(self):
        fd = self.ours.fileno()
        with patch.object(self.native, "_sendmsg", side_effect=AssertionError("called")):
            for args in ((-1, b"x", self.read), (fd, b"x", -1), (fd, b"x", fd), (fd, b"", self.read),
                         (fd, b"x" * 2049, self.read), (fd, "x", self.read), (fd, b"x", True)):
                with self.subTest(args=str(args)[:30]):
                    self.assertFalse(self.native.send_record_with_right(*args))
        self.assertIsNone(_peek(self.theirs))

    def test_one_right_crosses_with_the_record(self):
        self.assertTrue(self.native.send_record_with_right(self.ours.fileno(), b"record", self.read))
        custody = acquisition._ReceiveCustody()
        with patch.object(acquisition, "_filesystem_magic", return_value=acquisition._PIDFS_MAGIC):
            record = self.native.receive_pidfd_record(self.theirs.fileno(), custody, frozenset())
        self.assertEqual(record.payload, b"record")
        received = record.unadopted_fd()
        self.assertEqual(os.path.samestat(os.fstat(received), os.fstat(self.read)), True)
        self.assertFalse(os.get_inheritable(received))
        self.assertIs(custody.record, record)
        record.close_unclaimed()
        self.assertTrue(_closed(received))

    def test_record_without_a_right_and_refusals(self):
        custody = acquisition._ReceiveCustody()
        self.assertIsNone(self.native.receive_pidfd_record(self.theirs.fileno(), custody, frozenset()))
        self.assertFalse(custody.quarantined)
        self.ours.send(b"plain")
        record = self.native.receive_pidfd_record(self.theirs.fileno(), custody, frozenset())
        self.assertEqual((record.payload, record.unadopted_fd(), custody.record), (b"plain", None, None))
        self.assertIsNone(self.native.receive_pidfd_record(-1, custody, frozenset()))
        custody.quarantine()
        self.assertIsNone(self.native.receive_pidfd_record(self.theirs.fileno(), custody, frozenset()))
        pending = acquisition._ReceiveCustody()
        pending.record = object()
        self.assertIsNone(self.native.receive_pidfd_record(self.theirs.fileno(), pending, frozenset()))

    def test_received_pidfd_validator(self):
        pidfd = os.pidfd_open(os.getpid())
        self.addCleanup(os.close, pidfd)
        protected = frozenset({0, 1, 2})
        self.assertEqual(acquisition._filesystem_magic(pidfd), acquisition._PIDFS_MAGIC)
        self.assertTrue(acquisition._valid_received_pidfd(pidfd, protected))
        alias = os.dup(pidfd)
        self.addCleanup(os.close, alias)
        self.assertFalse(acquisition._valid_received_pidfd(pidfd, protected | {alias}))
        self.assertFalse(acquisition._valid_received_pidfd(self.read, protected))
        with patch.object(acquisition, "_status_flags", return_value=os.O_EXCL):
            self.assertFalse(acquisition._valid_received_pidfd(pidfd, protected))
        os.set_inheritable(pidfd, True)
        self.assertFalse(acquisition._valid_received_pidfd(pidfd, protected))
        self.assertIsNone(acquisition._filesystem_magic(-1))

    def test_interrupted_read_disposes_a_received_right(self):
        socket.send_fds(self.ours, [b"record"], [self.read])
        custody = acquisition._ReceiveCustody()
        closes = _Closes(self)
        before = _fd_count()
        with patch.object(acquisition, "_filesystem_magic", return_value=acquisition._PIDFS_MAGIC), \
                patch.object(acquisition, "_ReceivedRecord", side_effect=_Interrupt()), \
                self.assertRaises(_Interrupt):
            self.native.receive_pidfd_record(self.theirs.fileno(), custody, frozenset())
        self.assertTrue(custody.quarantined)
        self.assertEqual(len(closes.numbers), 1)
        self.assertEqual(_fd_count(), before)

    def test_truncated_or_named_or_failed_reads_refuse(self):
        custody = acquisition._ReceiveCustody()
        self.ours.send(b"x" * 2049)
        self.assertIsNone(self.native.receive_pidfd_record(self.theirs.fileno(), custody, frozenset()))
        with patch.object(self.native, "_recvmsg", return_value=-2):
            self.assertIsNone(self.native.receive_pidfd_record(self.theirs.fileno(), custody, frozenset()))
        self.assertTrue(custody.quarantined)
        for name, result in (("_collect_rights", None),):
            custody = acquisition._ReceiveCustody()
            socket.send_fds(self.ours, [b"record"], [self.read])
            with patch.object(acquisition, name, return_value=result):
                self.assertIsNone(self.native.receive_pidfd_record(self.theirs.fileno(), custody, frozenset()))
        custody = acquisition._ReceiveCustody()
        socket.send_fds(self.ours, [b"record"], [self.read, self.read])
        with patch.object(acquisition, "_filesystem_magic", return_value=acquisition._PIDFS_MAGIC):
            self.assertIsNone(self.native.receive_pidfd_record(self.theirs.fileno(), custody, frozenset()))
        custody = acquisition._ReceiveCustody()
        socket.send_fds(self.ours, [b"record"], [self.read])
        with patch.object(acquisition, "_filesystem_magic", return_value=acquisition._PIDFS_MAGIC):
            self.assertIsNone(self.native.receive_pidfd_record(
                self.theirs.fileno(), custody, frozenset({self.read})))
        with patch.object(acquisition, "_valid_received_pidfd", side_effect=OSError()):
            socket.send_fds(self.ours, [b"record"], [self.read])
            self.assertIsNone(self.native.receive_pidfd_record(
                self.theirs.fileno(), acquisition._ReceiveCustody(), frozenset()))

    def test_each_parse_refusal_retires_its_exposed_rights(self):
        """The pidfd reader's copied parse rules, each refusing on its own with no record."""
        fd = self.theirs.fileno()
        spare = os.dup(self.read)
        self.addCleanup(lambda: _closed(spare) or os.close(spare))

        def read(count=7, control_length=None, flags=0, name=0, name_length=0, rights=(), ancillary=True):
            def receive(_fd, record, _flags):
                header = ctypes.cast(record, ctypes.POINTER(acquisition._MessageHeader)).contents
                if control_length is not None:
                    header.control_length = control_length
                header.flags, header.name, header.name_length = flags, name, name_length
                return count

            def collect(_control, exposed):
                exposed.extend(rights)
                return ancillary

            return receive, collect

        cases = {
            "control beyond the buffer": read(control_length=acquisition._CONTROL_SPACE + 1),
            "out of range right": read(rights=(-1,)),
            "protected right": read(rights=(fd,)),
            "duplicate right": read(rights=(spare, spare)),
            "unsupported control": read(ancillary=False),
            "truncated flag": read(flags=socket.MSG_TRUNC),
            "named": read(name=1),
            "name length": read(name_length=1),
            "empty payload": read(count=0),
            "full payload": read(count=acquisition._CONTROL_RECORD_MAX + 1),
        }
        for case, (receive, collect) in cases.items():
            with self.subTest(case=case):
                custody = acquisition._ReceiveCustody()
                with patch.object(self.native, "_recvmsg", side_effect=receive), \
                        patch.object(acquisition, "_collect_rights", side_effect=collect):
                    self.assertIsNone(self.native.receive_pidfd_record(fd, custody, frozenset()))
                self.assertIsNone(custody.record)
                self.assertFalse(_closed(fd))
                if case == "duplicate right":
                    # The first copy is closed once, and the repeat quarantines.
                    self.assertTrue(_closed(spare) and custody.quarantined)
        self.assertFalse(_closed(self.read))

    def test_interruption_after_the_record_is_held_closes_its_right_once(self):
        class Custody(acquisition._ReceiveCustody):
            __slots__ = ()

            def __setattr__(self, name, value):
                super().__setattr__(name, value)
                if name == "record" and value is not None:
                    raise _Interrupt("after the record is held")

        closes = _Closes(self)
        for nested in (False, True):
            with self.subTest(nested=nested), ExitStack() as stack:
                socket.send_fds(self.ours, [b"record"], [self.read])
                custody = Custody()
                closes.numbers.clear()
                before = _fd_count()
                stack.enter_context(patch.object(acquisition, "_filesystem_magic", return_value=acquisition._PIDFS_MAGIC))
                if nested:
                    # A second interruption inside the handler, after the close, is absorbed.
                    stack.enter_context(patch.object(acquisition, "_retire_exposed", side_effect=_Interrupt("nested")))
                with self.assertRaises(_Interrupt) as caught:
                    self.native.receive_pidfd_record(self.theirs.fileno(), custody, frozenset())
                self.assertEqual(str(caught.exception), "after the record is held")
                self.assertTrue(custody.quarantined)
                self.assertEqual(len(closes.numbers), 1)
                self.assertIsNone(custody.record)
                self.assertEqual(_fd_count(), before)
                self.assertNotIn(self.read, closes.numbers)


class B3aFixtureCleanupTests(unittest.TestCase):
    """B3a fixtures that run setUp again close every pipe each setUp made, exactly once."""

    def test_repeated_setup_closes_each_original_pipe_once(self):
        cases = ((B3aCreationTests, "test_a_port_made_after_a_fork_is_held_in_that_process",
                  lambda case: (case.read, case.write), 4),
                 (B3aDisposalTests, "test_unadopted_fd_reads_only",
                  lambda case: (*case.fd, case.number), 6),
                 (B3aNativeTests, "test_send_with_right_refuses_before_any_call",
                  lambda case: (case.read, case.write), 4))
        real_close = os.close
        for fixture, name, owned, count in cases:
            with self.subTest(fixture=fixture.__name__):
                before = _fd_count()
                case = fixture(name)
                made = []
                for _ in range(2):
                    case.setUp()
                    made.extend(owned(case))
                ends = {fd: _pipe_end(fd) for fd in made}
                self.assertEqual(len(ends), count)
                closes = []

                def counted(fd):
                    closes.append(fd)
                    real_close(fd)

                with patch.object(os, "close", counted):
                    case.doCleanups()
                self.assertEqual(sorted(fd for fd in closes if fd in ends), sorted(made))
                self.assertTrue(all(_closed(fd) or _pipe_end(fd) != end for fd, end in ends.items()))
                self.assertEqual(_fd_count(), before)

    def test_disposal_copy_fallback_leaves_a_disposed_or_reused_number_alone(self):
        real_close = os.close
        for after in ("disposed", "disposed and reused"):
            with self.subTest(after=after):
                before = _fd_count()
                case = B3aDisposalTests("test_unadopted_fd_reads_only")
                case.setUp()
                number = case.number
                case.record.close_unclaimed()
                self.assertEqual(case.closes.numbers, [number])
                self.assertTrue(_closed(number))
                kept = ()
                if after == "disposed and reused":
                    other = os.pipe2(os.O_CLOEXEC)  # usually lands on the freed number already
                    if other[0] != number:
                        os.dup2(other[0], number, inheritable=False)
                        real_close(other[0])
                    kept = (number, other[1])
                expected = {fd: _pipe_end(fd) for fd in kept}
                closes = []

                def counted(fd):
                    closes.append(fd)
                    real_close(fd)

                with patch.object(os, "close", counted):
                    case.doCleanups()
                self.assertNotIn(number, closes)
                self.assertEqual({fd: _pipe_end(fd) for fd in kept}, expected)
                for fd in kept:
                    real_close(fd)
                self.assertEqual(_fd_count(), before)

    def test_cleanup_leaves_a_reused_number_alone(self):
        for reuse in ("another pipe", "the other end"):
            with self.subTest(reuse=reuse):
                case = B3aNativeTests("test_send_with_right_refuses_before_any_call")
                case.setUp()
                read, write = case.read, case.write
                if reuse == "another pipe":
                    other = os.pipe2(os.O_CLOEXEC)
                    os.dup2(other[0], read, inheritable=False)
                    os.dup2(other[1], write, inheritable=False)
                    for fd in other:
                        os.close(fd)
                    kept = (read, write)
                else:
                    os.dup2(write, read, inheritable=False)  # read now names the write end
                    kept = (read,)
                state = lambda: {fd: None if _closed(fd) else _pipe_end(fd) for fd in kept}
                expected = state()
                case.doCleanups()
                self.assertEqual(state(), expected)
                for fd in kept:
                    os.close(fd)
                if reuse == "the other end":
                    self.assertTrue(_closed(write))


def _peek(sock):
    try:
        return sock.recv(4096, socket.MSG_DONTWAIT | socket.MSG_PEEK)
    except BlockingIOError:
        return None
