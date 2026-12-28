"""Exercise the offline controller against a bounded, synthetic effect journal."""
from collections import deque
from concurrent.futures import ThreadPoolExecutor
from dataclasses import FrozenInstanceError, asdict, replace
from enum import Enum, auto
from hashlib import sha256
import json
from threading import Barrier
import unittest

import oc_controller
from oc_controller import (
    Attempt, Capability, CapacityExceeded, Conflict, Controller, Decision, Denied,
    Intent, InvalidRequest, Job, Operation, Outcome, Payload, Principal, ProbeResult,
    Proposal, Reason, Reference, Role, State, Subject, TYPED_KIND_CALIBRATION_REPLAY_GRANT,
    TYPED_KIND_RESUME_BATCH, TYPED_KIND_RUN_LEASE, TypedPayload, Unavailable, Worker,
    compute_controller_body_digest, default_boottime_wall_bracket_clock,
    default_boottime_wall_clock,
)


OPERATOR = Principal(Role.OPERATOR, "operator-session")
OTHER_OPERATOR = Principal(Role.OPERATOR, "other-session")
SAME_NAME_OPERATOR = Principal(Role.OPERATOR, "channel-one")
ORCHESTRATOR = Principal(Role.ORCHESTRATOR, "orchestrator-one")
OTHER_ORCHESTRATOR = Principal(Role.ORCHESTRATOR, "orchestrator-two")
WORKER_HOST = Principal(Role.WORKER_HOST, "worker-one")
SUBJECT = Subject("worker-one", "job-one", "channel-one")
SIBLING = Subject("worker-one", "job-two", "channel-two")
REENROLLED = Subject("worker-two", "job-one", "channel-three")
JOB = Principal(Role.JOB, SUBJECT.channel)
SIBLING_JOB = Principal(Role.JOB, SIBLING.channel)
REENROLLED_JOB = Principal(Role.JOB, REENROLLED.channel)

PROBE = Proposal(Intent.PROBE_GRANT, "alias-one", "probe-ref")
APPLY = Proposal(Intent.APPLY_ONCE, "alias-one", "apply-ref")
EQUIVALENT = replace(APPLY, alias="alias-two")


class Fault(Enum):
    LOST_APPLIED_REPLY = auto()
    LOST_ABSENT_REPLY = auto()
    TIMEOUT_UNKNOWN = auto()


class Clock:
    def __init__(self):
        self.ticks = 10
        self.failures = deque()

    def __call__(self):
        if self.failures and self.failures.popleft():
            raise RuntimeError("synthetic private clock diagnostic")
        return self.ticks


class Adapter:
    """A journal entry is the synthetic effect or definitive proof of absence."""

    def __init__(self):
        self.revisions = {"target-one": "rev-one"}
        self.reads = 0
        self.attempts = []
        self.journal = {}
        self.reconciliations = []
        self.outcomes = deque()
        self.lookup_failures = deque()
        self.fail_reconciliation = False

    def target_revision(self, target):
        self.reads += 1
        if self.lookup_failures and self.lookup_failures.popleft():
            raise RuntimeError("synthetic private target diagnostic")
        return self.revisions.get(target)

    def set_target_revision(self, target, revision):
        self.revisions[target] = revision

    def dispatch(self, attempt, payload):
        self.attempts.append((attempt, payload.pin))
        if self.revisions.get(payload.pin.target) != payload.pin.revision:
            return Outcome.DEFINITE_FAILURE
        if type(payload.operation) is not Operation:
            return Outcome.DEFINITE_FAILURE
        if payload.operation is Operation.APPLY and attempt in self.journal:
            recorded_payload, outcome = self.journal[attempt]
            return outcome if recorded_payload == payload else Outcome.UNKNOWN
        outcome = self.outcomes.popleft() if self.outcomes else Outcome.SUCCEEDED
        if outcome is Fault.TIMEOUT_UNKNOWN:
            raise TimeoutError("synthetic private diagnostic")
        if outcome in (Fault.LOST_APPLIED_REPLY, Fault.LOST_ABSENT_REPLY):
            recorded = (
                Outcome.SUCCEEDED
                if outcome is Fault.LOST_APPLIED_REPLY
                else Outcome.DEFINITE_FAILURE
            )
            if payload.operation is Operation.APPLY:
                self.journal[attempt] = (payload, recorded)
            raise TimeoutError("synthetic private diagnostic")
        if payload.operation is Operation.APPLY and outcome in (
            Outcome.SUCCEEDED, Outcome.DEFINITE_FAILURE
        ):
            self.journal[attempt] = (payload, outcome)
        return outcome

    def reconcile(self, attempt, payload):
        self.reconciliations.append(attempt)
        if self.fail_reconciliation:
            raise ValueError("synthetic private diagnostic")
        recorded_payload, outcome = self.journal.get(attempt, (None, Outcome.UNKNOWN))
        return outcome if recorded_payload == payload else Outcome.UNKNOWN

    def effects(self):
        return {attempt for attempt, (_, result) in self.journal.items()
                if result is Outcome.SUCCEEDED}


class ControllerTest(unittest.TestCase):
    def make_controller(self, *, incarnation="a" * 32, lifetime=5, budget=12,
                        jobs=None, workers=None, capabilities=None, references=None):
        self.clock = Clock()
        self.adapter = Adapter()
        defaults = (
            Job(SUBJECT, ORCHESTRATOR, budget),
            Job(SIBLING, OTHER_ORCHESTRATOR, budget),
            Job(REENROLLED, OTHER_ORCHESTRATOR, budget),
        )
        controller = Controller(
            incarnation=incarnation,
            clock=self.clock,
            lifetime=lifetime,
            workers=(
                Worker(SUBJECT.worker_enrollment, OPERATOR),
                Worker(REENROLLED.worker_enrollment, OTHER_OPERATOR),
            ) if workers is None else workers,
            jobs=defaults if jobs is None else jobs,
            capabilities=(
                Capability("probe-cap", Operation.PROBE, "target-one"),
                Capability("apply-cap", Operation.APPLY, "target-one"),
            ) if capabilities is None else capabilities,
            references=(Reference("probe-ref", "probe-cap"), Reference("apply-ref", "apply-cap"))
            if references is None else references,
            adapter=self.adapter,
        )
        controller._set_alias("alias-one", "target-one")
        controller._set_alias("alias-two", "target-one")
        controller._set_alias("alias-two", "target-one")
        return controller

    def setUp(self):
        self.core = self.make_controller()

    def test_constructor_rejects_invalid_incarnation_and_approval_lifetime(self):
        with self.assertRaisesRegex(ValueError, "^invalid fixture incarnation$"):
            self.make_controller(incarnation="invalid")
        for lifetime in (True, 0, -1, oc_controller._MAX_TICKS + 1):
            with self.subTest(lifetime=lifetime), self.assertRaisesRegex(ValueError, "^invalid approval lifetime$"):
                self.make_controller(lifetime=lifetime)
        self.assertEqual(self.adapter.attempts, [])

    def test_constructor_rejects_invalid_or_duplicate_capabilities_and_references(self):
        capability = Capability("probe-cap", Operation.PROBE, "target-one")
        reference = Reference("probe-ref", "probe-cap")
        for capabilities in (
            (None,), (replace(capability, identifier=""),),
            (replace(capability, operation="probe"),), (replace(capability, target=""),),
            (capability, capability),
        ):
            with self.subTest(capabilities=capabilities), \
                    self.assertRaisesRegex(ValueError, "^invalid or duplicate capability$"):
                self.make_controller(capabilities=capabilities)
            self.assertEqual(self.adapter.attempts, [])
        for references in (
            (None,), (replace(reference, identifier=""),),
            (replace(reference, capability=""),), (replace(reference, capability="unknown"),),
            (reference, reference),
        ):
            with self.subTest(references=references), \
                    self.assertRaisesRegex(ValueError, "^invalid or duplicate reference$"):
                self.make_controller(references=references)
            self.assertEqual(self.adapter.attempts, [])

    def test_fixture_rejects_invalid_mutations_and_preserves_other_alias_generations(self):
        self.core._set_alias("unrelated-alias", "unrelated-target")
        aliases = self.core._aliases.copy()
        revisions = self.adapter.revisions.copy()
        for args in (("", "target-one"), ("alias-one", "")):
            with self.subTest(alias=args), self.assertRaisesRegex(ValueError, "^invalid alias binding$"):
                self.core._set_alias(*args)
        for args in (("", "rev-two"), ("target-one", "")):
            with self.subTest(revision=args), self.assertRaisesRegex(ValueError, "^invalid target revision$"):
                self.core._set_target_revision(*args)
        for identifier in ("", "unknown-cap"):
            with self.subTest(capability=identifier), self.assertRaisesRegex(ValueError, "^invalid capability$"):
                self.core._withdraw_capability(identifier)
        self.core._set_target_revision("target-one", revisions["target-one"])
        self.assertEqual(self.core._aliases, aliases)
        self.assertEqual(self.adapter.revisions, revisions)
        self.assertEqual(self.core._withdrawn, set())
        self.core._set_target_revision("target-one", "rev-two")
        target, generation = aliases["alias-one"]
        self.assertEqual(self.core._aliases["alias-one"], (target, generation + 1))
        self.assertEqual(self.core._aliases["unrelated-alias"], aliases["unrelated-alias"])

    def test_invalid_event_subject_and_revocation_target_leave_the_existing_request_unchanged(self):
        request_id = self.propose()
        prior_events = self.core.events(JOB, SUBJECT)
        prior_status = self.core.status(JOB, request_id)
        for subject in ("wrong type", replace(SUBJECT, channel="nonexistent-channel")):
            with self.subTest(subject=subject), self.assertRaises(Denied):
                self.core.events(JOB, subject)
        with self.assertRaises(Denied):
            self.core.revoke_worker(OPERATOR, "")
        self.assertEqual(self.core.events(JOB, SUBJECT), prior_events)
        self.assertEqual(self.core.status(JOB, request_id), prior_status)
        self.assertEqual(self.adapter.attempts, [])

    def test_dispatch_preflight_never_invokes_an_approved_request_already_at_the_attempt_cap(self):
        request_id = self.propose()
        self.assertIs(self.core.status(JOB, request_id).state, State.PENDING)
        # The normal retry transition fails the request at the cap. Model an
        # otherwise dispatchable request to check the independent preflight.
        request = self.core._requests[request_id]
        request.attempts = oc_controller._PROBE_ATTEMPTS
        fences = self.core._fences.copy()
        approved = self.approve(request_id)
        self.assertEqual((approved.state, approved.reason, approved.eligible),
                         (State.APPROVED, Reason.ATTEMPTS_EXHAUSTED, False))
        self.assertEqual(self.core.status(JOB, request_id), approved)
        self.assertEqual(self.core.invoke(JOB, request_id), approved)
        self.assertEqual(request.attempts, oc_controller._PROBE_ATTEMPTS)
        self.assertEqual(self.core._fences, fences)
        self.assertEqual(self.adapter.attempts, [])
        self.assertEqual(self.adapter.journal, {})

    def propose(self, proposal=PROBE, actor=JOB):
        return self.core.propose(actor, proposal).request_id

    def decision_args(self, request_id, operator=OPERATOR):
        view = self.core.view(operator, request_id)
        return request_id, view.payload.revision, view.digest

    def approve(self, request_id, operator=OPERATOR):
        return self.core.decide(operator, *self.decision_args(request_id, operator), Decision.APPROVE)

    def test_exact_authority_matrix(self):
        request_id = self.propose()
        decision_args = self.decision_args(request_id)
        aliases = (
            Principal(Role.JOB, "worker-one"),
            Principal(Role.WORKER_HOST, SUBJECT.channel),
            Principal(Role.OPERATOR, "operator-session-copy"),
            SAME_NAME_OPERATOR,
            Principal("operator", OPERATOR.identifier),
            Principal(Role.JOB, ["channel-one"]),
        )
        for actor in (ORCHESTRATOR, OTHER_ORCHESTRATOR, WORKER_HOST, OPERATOR,
                      OTHER_OPERATOR, *aliases):
            with self.subTest(actor=actor), self.assertRaises(Denied):
                self.core.propose(actor, PROBE)

        owned_operator_ops = (
            lambda actor: self.core.view(actor, request_id),
            lambda actor: self.core.decide(actor, *decision_args, Decision.APPROVE),
            lambda actor: self.core.revoke(actor, request_id),
            lambda actor: self.core.revoke_worker(actor, SUBJECT.worker_enrollment),
        )
        for actor in (ORCHESTRATOR, OTHER_ORCHESTRATOR, WORKER_HOST, JOB, SIBLING_JOB,
                      REENROLLED_JOB, OTHER_OPERATOR, *aliases):
            for operation in owned_operator_ops:
                with self.subTest(actor=actor), self.assertRaises(Denied):
                    operation(actor)

        for actor in (ORCHESTRATOR, OTHER_ORCHESTRATOR, WORKER_HOST, OPERATOR, OTHER_OPERATOR,
                      SIBLING_JOB, REENROLLED_JOB, *aliases):
            with self.subTest(actor=actor), self.assertRaises(Denied):
                self.core.invoke(actor, request_id)

        for actor in (OTHER_ORCHESTRATOR, WORKER_HOST, OTHER_OPERATOR, SIBLING_JOB,
                      REENROLLED_JOB, *aliases):
            with self.subTest(actor=actor), self.assertRaises(Denied):
                self.core.status(actor, request_id)
            with self.subTest(actor=actor), self.assertRaises(Denied):
                self.core.events(actor, SUBJECT)

        for actor in (OPERATOR, ORCHESTRATOR, JOB):
            self.assertEqual(self.core.status(actor, request_id).state, State.PENDING)
            self.assertEqual(len(self.core.events(actor, SUBJECT)), 1)
        self.assertEqual(self.core.events(SIBLING_JOB, SIBLING), ())
        self.assertEqual(self.adapter.attempts, [])

    def test_fixture_rejects_ambiguous_ownership(self):
        workers = (
            Worker(SUBJECT.worker_enrollment, OPERATOR),
            Worker(SUBJECT.worker_enrollment, OTHER_OPERATOR),
        )
        with self.assertRaises(ValueError):
            self.make_controller(workers=workers)
        shared_channel = (
            Job(SUBJECT, ORCHESTRATOR, 1),
            Job(replace(SIBLING, channel=SUBJECT.channel), OTHER_ORCHESTRATOR, 1),
        )
        with self.assertRaises(ValueError):
            self.make_controller(jobs=shared_channel)
        shared_job = (
            Job(SUBJECT, ORCHESTRATOR, 1),
            Job(replace(SUBJECT, channel=SIBLING.channel), OTHER_ORCHESTRATOR, 1),
        )
        with self.assertRaises(ValueError):
            self.make_controller(jobs=shared_job)
        for job in (Job(SUBJECT, WORKER_HOST, 1), Job(SUBJECT, ORCHESTRATOR, True)):
            with self.subTest(job=job), self.assertRaises(ValueError):
                self.make_controller(jobs=(job,))

    def test_canonical_payload_and_projection(self):
        request_id = self.propose()
        view = self.core.view(OPERATOR, request_id)
        self.assertEqual(
            asdict(view.payload), {
                "format_version": 1, "incarnation": "a" * 32, "request_id": request_id,
                "revision": 1, "subject": asdict(SUBJECT), "operator_session": OPERATOR.identifier,
                "intent": Intent.PROBE_GRANT, "operation": Operation.PROBE, "alias": PROBE.alias,
                "pin": {"target": "target-one", "revision": "rev-one", "alias_generation": 1},
                "scope": "fixture:probe", "reference": "probe-ref", "capability": "probe-cap",
                "expires_at": 15,
            },
        )
        encoded = json.dumps(asdict(view.payload), sort_keys=True, separators=(",", ":"))
        self.assertEqual(view.digest, sha256(encoded.encode()).hexdigest())
        with self.assertRaises(FrozenInstanceError):
            view.payload.pin.revision = "different"
        newer = self.core.view(OPERATOR, request_id)
        self.assertIsNot(newer.payload, view.payload)
        self.assertIsNot(newer.payload.pin, view.payload.pin)
        self.assertIsNot(newer.payload.subject, view.payload.subject)

        self.assertTrue(self.approve(request_id).eligible)
        result = self.core.invoke(JOB, request_id)
        self.assertEqual((result.state, result.probe_result), (State.SUCCEEDED, ProbeResult.OK))
        self.assertFalse(result.eligible)
        audit = self.core.events(ORCHESTRATOR, SUBJECT)
        self.assertEqual([e.status.reason for e in audit],
                         [Reason.APPROVAL_NEEDED, Reason.APPROVED, Reason.SUCCEEDED])
        self.assertEqual([e.status.eligible for e in audit], [False, True, False])
        for private in (view.digest, PROBE.alias, "probe-ref", "probe-cap", "channel-one"):
            self.assertNotIn(private, repr(audit))
        self.assertTrue(all(e.status.probe_result is None for e in audit))
        with self.assertRaises(FrozenInstanceError):
            audit[0].status.state = State.FAILED
        with self.assertRaises(Conflict):
            self.core.invoke(JOB, request_id)

    def test_closed_proposal_and_decision_inputs(self):
        for invalid in (
            {"intent": Intent.PROBE_GRANT, "alias": "alias-one", "reference": "probe-ref"},
            replace(PROBE, intent="probe_grant"), replace(PROBE, alias="/etc/no"),
            replace(PROBE, alias="x" * 65), replace(PROBE, reference=["probe-ref"]),
            replace(PROBE, alias="missing"), replace(PROBE, reference="missing"),
            replace(PROBE, reference="apply-ref"),
        ):
            with self.subTest(invalid=invalid), self.assertRaises(InvalidRequest):
                self.core.propose(JOB, invalid)
        self.assertEqual(self.core.events(JOB, SUBJECT), ())
        request_id = self.propose()
        _, revision, digest = self.decision_args(request_id)
        self.clock.ticks = 15
        for bad_revision, bad_digest, bad_decision in (
            (True, digest, Decision.APPROVE), (2, digest, Decision.APPROVE),
            (10**200, digest, Decision.APPROVE), (revision, digest.upper(), Decision.APPROVE),
            (revision, ["a" * 64], Decision.APPROVE), (revision, "0" * 64, Decision.REJECT),
            (revision, "x" * 1000, Decision.REJECT), (revision, digest, "approve"),
        ):
            with self.subTest(bad_revision=bad_revision, bad_decision=bad_decision):
                with self.assertRaises(InvalidRequest):
                    self.core.decide(OPERATOR, request_id, bad_revision, bad_digest, bad_decision)
        for bad_id in ([request_id], request_id + "0", 1, "0" * 64):
            with self.subTest(bad_id=bad_id), self.assertRaises(Denied):
                self.core.status(JOB, bad_id)
        self.assertEqual(self.core.status(JOB, request_id).state, State.PENDING)
        self.assertEqual(len(self.core.events(JOB, SUBJECT)), 1)
        self.assertEqual(self.approve(request_id).state, State.EXPIRED)

    def test_rejection_and_repeat_decision(self):
        request_id = self.propose(APPLY)
        args = self.decision_args(request_id)
        result = self.core.decide(OPERATOR, *args, Decision.REJECT)
        self.assertEqual((result.state, result.eligible), (State.REJECTED, False))
        for decision in (Decision.REJECT, Decision.APPROVE):
            with self.assertRaises(Conflict):
                self.core.decide(OPERATOR, *args, decision)
        with self.assertRaises(Conflict):
            self.core.invoke(JOB, request_id)
        self.assertEqual(len(self.core.events(JOB, SUBJECT)), 2)
        self.assertEqual(self.adapter.attempts, [])

    def test_exclusive_expiry_and_read_only_projection(self):
        approved = self.propose()
        pending = self.propose()
        self.approve(approved)
        self.clock.ticks = 15
        for request_id, state in ((approved, State.APPROVED), (pending, State.PENDING)):
            status = self.core.status(ORCHESTRATOR, request_id)
            self.assertEqual((status.state, status.reason, status.eligible),
                             (state, Reason.EXPIRED, False))
        self.assertEqual(len(self.core.events(JOB, SUBJECT)), 3)
        self.assertEqual(self.core.invoke(JOB, approved).state, State.EXPIRED)
        self.assertEqual(self.approve(pending).state, State.EXPIRED)
        self.assertEqual(self.adapter.attempts, [])

    def test_alias_generation_and_pin_rechecked(self):
        before_decision = self.propose(APPLY)
        args = self.decision_args(before_decision)
        self.core._set_alias("alias-one", None)
        self.core._set_alias("alias-one", "target-one")
        self.assertEqual(self.core.decide(OPERATOR, *args, Decision.APPROVE).state, State.STALE)

        before_dispatch = self.propose(APPLY)
        self.approve(before_dispatch)
        self.core._set_alias("alias-one", "target-one")
        self.assertEqual(self.core.invoke(JOB, before_dispatch).state, State.STALE)

        for revision in ("rev-two", None):
            request_id = self.propose(APPLY)
            self.approve(request_id)
            self.core._set_target_revision("target-one", revision)
            self.assertEqual(self.core.status(JOB, request_id).reason, Reason.STALE)
            self.assertEqual(self.core.invoke(JOB, request_id).state, State.STALE)
            self.core._set_target_revision("target-one", "rev-one")
        restored = self.propose(APPLY)
        self.approve(restored)
        self.core._set_target_revision("target-one", "rev-two")
        self.core._set_target_revision("target-one", "rev-one")
        self.assertEqual(self.core.invoke(JOB, restored).state, State.STALE)
        self.assertEqual(self.adapter.attempts, [])

    def test_withdrawn_binding_and_new_incarnation(self):
        approved = self.propose(APPLY)
        pending = self.propose(APPLY)
        stale_args = self.decision_args(pending)
        self.approve(approved)
        self.core._withdraw_capability("apply-cap")
        self.core._withdraw_capability("apply-cap")
        self.assertEqual(self.core.invoke(JOB, approved).state, State.STALE)
        self.assertEqual(self.approve(pending).state, State.STALE)
        with self.assertRaises(InvalidRequest):
            self.propose(APPLY)
        self.assertEqual(self.adapter.attempts, [])

        self.core = self.make_controller(incarnation="b" * 32)
        fresh = self.propose(APPLY)
        self.assertNotEqual(fresh, approved)
        with self.assertRaises(Denied):
            self.core.invoke(JOB, approved)
        with self.assertRaises(Denied):
            self.core.decide(OPERATOR, *stale_args, Decision.APPROVE)
        _, prior_revision, prior_digest = stale_args
        with self.assertRaises(InvalidRequest):
            self.core.decide(OPERATOR, fresh, prior_revision, prior_digest, Decision.APPROVE)
        self.assertEqual(self.approve(fresh).state, State.APPROVED)

    def test_revocation_is_exact_and_idempotent(self):
        active = self.propose()
        pending = self.propose(actor=SIBLING_JOB)
        new_enrollment = self.propose(actor=REENROLLED_JOB)
        self.approve(active)
        self.approve(new_enrollment, OTHER_OPERATOR)
        self.core.revoke(OPERATOR, pending)
        self.core.revoke(OPERATOR, pending)
        self.assertEqual(len(self.core.events(SIBLING_JOB, SIBLING)), 2)
        self.core.revoke_worker(OPERATOR, SUBJECT.worker_enrollment)
        self.core.revoke_worker(OPERATOR, SUBJECT.worker_enrollment)
        self.assertEqual(len(self.core.events(SIBLING_JOB, SIBLING)), 2)
        self.assertEqual(len(self.core.events(JOB, SUBJECT)), 3)
        self.assertEqual(self.core.status(JOB, active).state, State.APPROVED)
        self.assertTrue(self.core.status(JOB, active).revoked)
        self.assertEqual(self.core.events(JOB, SUBJECT)[-1].status.reason, Reason.REVOKED)
        with self.assertRaises(Conflict):
            self.approve(pending)
        with self.assertRaises(Conflict):
            self.core.invoke(JOB, active)
        self.assertTrue(self.core.status(REENROLLED_JOB, new_enrollment).eligible)
        self.assertEqual(self.core.invoke(REENROLLED_JOB, new_enrollment).state, State.SUCCEEDED)

    def test_unavailable_liveness_keeps_decision_pending_and_scoped(self):
        for source in ("clock", "target"):
            with self.subTest(source=source):
                self.core = self.make_controller()
                request_id = self.propose()
                args = self.decision_args(request_id)
                failures = (self.clock.failures if source == "clock"
                            else self.adapter.lookup_failures)
                failures.extend((True, True))
                result = self.core.decide(OPERATOR, *args, Decision.APPROVE)
                self.assertEqual((result.state, result.reason, result.eligible),
                                 (State.PENDING, Reason.UNAVAILABLE, False))
                with self.assertRaises(Denied):
                    self.core.status(SIBLING_JOB, request_id)
                self.assertEqual(self.core.status(ORCHESTRATOR, request_id).reason,
                                 Reason.UNAVAILABLE)
                self.assertEqual(len(self.core.events(JOB, SUBJECT)), 1)
                self.assertEqual(self.core.events(SIBLING_JOB, SIBLING), ())
                with self.assertRaises(Conflict):
                    self.core.invoke(JOB, request_id)
                self.assertEqual(self.adapter.attempts, [])
                self.assertTrue(self.core.decide(OPERATOR, *args, Decision.APPROVE).eligible)

    def test_approval_audit_reuses_checked_liveness(self):
        for source in ("clock", "target"):
            with self.subTest(source=source):
                self.core = self.make_controller()
                request_id = self.propose()
                args = self.decision_args(request_id)
                failures = (self.clock.failures if source == "clock"
                            else self.adapter.lookup_failures)
                failures.extend((False, True))
                result = self.core.decide(OPERATOR, *args, Decision.APPROVE)
                self.assertTrue(result.eligible)
                audit = self.core.events(JOB, SUBJECT)
                self.assertEqual([event.status.reason for event in audit],
                                 [Reason.APPROVAL_NEEDED, Reason.APPROVED])
                self.assertTrue(audit[-1].status.eligible)
                # The next read fails independently without changing the audited decision.
                status = self.core.status(ORCHESTRATOR, request_id)
                self.assertEqual((status.state, status.reason, status.eligible),
                                 (State.APPROVED, Reason.UNAVAILABLE, False))
                self.assertEqual(self.core.events(JOB, SUBJECT), audit)

    def test_unavailable_post_attempt_check_audits_terminal_result(self):
        for source in ("clock", "target"):
            with self.subTest(source=source):
                self.core = self.make_controller()
                request_id = self.propose()
                self.approve(request_id)
                failures = (self.clock.failures if source == "clock"
                            else self.adapter.lookup_failures)
                failures.extend((False, True))
                self.adapter.outcomes.append(Outcome.TRANSIENT_FAILURE)
                result = self.core.invoke(JOB, request_id)
                self.assertEqual((result.state, result.reason, result.eligible),
                                 (State.FAILED, Reason.UNAVAILABLE, False))
                audit = self.core.events(ORCHESTRATOR, SUBJECT)
                self.assertEqual(audit[-1].status, result)
                self.assertNotIn("private", repr(audit))
                with self.assertRaises(Conflict):
                    self.core.invoke(JOB, request_id)
                self.assertEqual([attempt.number for attempt, _ in self.adapter.attempts], [1])

    def test_revoke_blocks_dispatch_when_clock_is_unavailable(self):
        request_id = self.propose(APPLY)
        self.approve(request_id)
        self.clock.failures.append(True)
        self.core.revoke_worker(OPERATOR, SUBJECT.worker_enrollment)
        result = self.core.status(JOB, request_id)
        self.assertEqual((result.state, result.revoked, result.eligible),
                         (State.APPROVED, True, False))
        self.assertEqual(self.core.events(JOB, SUBJECT)[-1].status.reason, Reason.REVOKED)
        with self.assertRaises(Conflict):
            self.core.invoke(JOB, request_id)
        self.assertEqual(self.adapter.attempts, [])

    def test_probe_reply_faults_leave_effect_journal_empty(self):
        for fault in Fault:
            with self.subTest(fault=fault):
                self.core = self.make_controller()
                request_id = self.propose()
                self.approve(request_id)
                self.adapter.outcomes.append(fault)
                self.assertEqual(self.core.invoke(JOB, request_id).state, State.ELIGIBLE_RETRY)
                self.assertEqual(self.adapter.journal, {})
                self.assertEqual(self.core.invoke(JOB, request_id).probe_result, ProbeResult.OK)
                self.assertEqual(self.adapter.journal, {})

    def test_probe_retry_budget_and_expiry(self):
        request_id = self.propose()
        self.approve(request_id)
        self.adapter.outcomes.extend(
            (Outcome.TRANSIENT_FAILURE, Fault.TIMEOUT_UNKNOWN, Outcome.UNKNOWN)
        )
        self.assertEqual(self.core.invoke(JOB, request_id).state, State.ELIGIBLE_RETRY)
        self.assertTrue(self.core.invoke(JOB, request_id).eligible)
        result = self.core.invoke(JOB, request_id)
        self.assertEqual((result.state, result.reason, result.eligible),
                         (State.FAILED, Reason.ATTEMPTS_EXHAUSTED, False))
        self.assertFalse(self.core.events(JOB, SUBJECT)[-1].status.eligible)
        self.assertNotIn("private diagnostic", repr(self.core.events(JOB, SUBJECT)))
        self.assertEqual([attempt.number for attempt, _ in self.adapter.attempts], [1, 2, 3])
        with self.assertRaises(Conflict):
            self.core.invoke(JOB, request_id)

        expiring = self.propose()
        self.approve(expiring)
        self.adapter.outcomes.append(Outcome.TRANSIENT_FAILURE)
        self.core.invoke(JOB, expiring)
        self.clock.ticks = 15
        self.assertFalse(self.core.status(JOB, expiring).eligible)
        self.assertEqual(self.core.invoke(JOB, expiring).state, State.EXPIRED)
        self.assertEqual(len(self.adapter.attempts), 4)

    def test_uncertain_effect_fences_equivalent_jobs_aliases_and_revisions(self):
        for revoke_all, fault, terminal in (
            (False, Fault.LOST_APPLIED_REPLY, State.SUCCEEDED),
            (True, Fault.LOST_ABSENT_REPLY, State.FAILED),
        ):
            with self.subTest(revoke_all=revoke_all):
                self.core = self.make_controller()
                original = self.propose(APPLY)
                preapproved = self.propose(EQUIVALENT, SIBLING_JOB)
                self.approve(original)
                self.approve(preapproved)
                self.adapter.outcomes.append(fault)
                result = self.core.invoke(JOB, original)
                self.assertEqual((result.state, result.consumed), (State.UNCERTAIN, True))
                blocked = self.core.invoke(SIBLING_JOB, preapproved)
                self.assertEqual((blocked.reason, blocked.eligible), (Reason.UNAVAILABLE, False))
                self.assertNotIn(original, repr(blocked))
                with self.assertRaises(Denied):
                    self.core.status(SIBLING_JOB, original)
                if revoke_all:
                    self.core.revoke_worker(OPERATOR, SUBJECT.worker_enrollment)
                else:
                    self.core.revoke(OPERATOR, original)
                self.core._set_target_revision("target-one", "rev-two")
                newer = self.propose(EQUIVALENT, actor=REENROLLED_JOB)
                self.assertFalse(self.approve(newer, OTHER_OPERATOR).eligible)
                self.assertEqual(self.core.invoke(REENROLLED_JOB, newer).reason, Reason.UNAVAILABLE)
                self.assertEqual(len(self.adapter.attempts), 1)
                self.adapter.fail_reconciliation = True
                result = self.core._reconcile(original)
                self.assertEqual((result.state, result.revoked), (State.UNCERTAIN, True))
                self.adapter.fail_reconciliation = False
                result = self.core._reconcile(original)
                self.assertEqual((result.state, result.revoked, result.consumed), (terminal, True, True))
                self.assertEqual(self.adapter.reconciliations, [Attempt(original, 1)] * 2)
                with self.assertRaises(Conflict):
                    self.core._reconcile(original)
                with self.assertRaises(Conflict):
                    self.core.invoke(JOB, original)
                self.assertEqual(len(self.adapter.attempts), 1)
                self.assertTrue(self.core.status(REENROLLED_JOB, newer).eligible)
                self.assertEqual(self.core.invoke(REENROLLED_JOB, newer).state, State.SUCCEEDED)
                self.assertEqual(len(self.adapter.effects()), 2 if terminal is State.SUCCEEDED else 1)

    def test_missing_journal_entry_cannot_settle_ambiguous_mutation(self):
        request_id = self.propose(APPLY)
        self.approve(request_id)
        self.adapter.outcomes.append(Fault.TIMEOUT_UNKNOWN)
        self.assertEqual(self.core.invoke(JOB, request_id).state, State.UNCERTAIN)
        self.assertEqual(self.adapter.effects(), set())
        before = self.core.events(JOB, SUBJECT)
        self.assertEqual(self.core._reconcile(request_id).state, State.UNCERTAIN)
        self.assertEqual(self.core.events(JOB, SUBJECT), before)
        another = self.propose(EQUIVALENT)
        self.assertFalse(self.approve(another).eligible)
        self.assertEqual(self.core.invoke(JOB, another).reason, Reason.UNAVAILABLE)
        self.assertEqual(len(self.adapter.attempts), 1)

    def test_subject_capacity_preserves_other_allocations_and_outcomes(self):
        self.core = self.make_controller(budget=1)
        request_id = self.propose(APPLY)
        self.approve(request_id)
        self.adapter.outcomes.append(Fault.LOST_APPLIED_REPLY)
        self.assertEqual(self.core.invoke(JOB, request_id).state, State.UNCERTAIN)
        attempts_before = len(self.adapter.attempts)
        reads_before = self.adapter.reads
        for _ in range(3):
            with self.assertRaises(CapacityExceeded):
                self.propose()
        self.assertEqual(len(self.adapter.attempts), attempts_before)
        self.assertEqual(self.adapter.reads, reads_before)

        self.propose(actor=SIBLING_JOB)
        self.propose(actor=REENROLLED_JOB)
        self.core.revoke_worker(OPERATOR, SUBJECT.worker_enrollment)
        result = self.core._reconcile(request_id)
        self.assertEqual((result.state, result.revoked), (State.SUCCEEDED, True))
        self.assertEqual([e.status.reason for e in self.core.events(JOB, SUBJECT)], [
            Reason.APPROVAL_NEEDED, Reason.APPROVED, Reason.UNCERTAIN,
            Reason.REVOKED, Reason.SUCCEEDED,
        ])

    def test_definite_failure_releases_fence_without_reusing_approval(self):
        rejected = self.propose(APPLY)
        self.approve(rejected)
        self.adapter.outcomes.append(Outcome.DEFINITE_FAILURE)
        result = self.core.invoke(JOB, rejected)
        self.assertEqual((result.state, result.consumed), (State.FAILED, True))
        with self.assertRaises(Conflict):
            self.core.invoke(JOB, rejected)
        fresh = self.propose(APPLY)
        self.assertTrue(self.approve(fresh).eligible)
        self.assertEqual(self.core.invoke(JOB, fresh).state, State.SUCCEEDED)
        self.assertEqual(self.adapter.effects(), {Attempt(fresh, 1)})

    def race(self, *actions):
        start = Barrier(len(actions))

        def run(action):
            start.wait(timeout=5)
            try:
                return action()
            except Conflict:
                return None

        with ThreadPoolExecutor(max_workers=len(actions)) as pool:
            futures = [pool.submit(run, action) for action in actions]
            return [future.result(timeout=5) for future in futures]

    def test_concurrent_repeat_decision_and_invoke(self):
        request_id = self.propose(APPLY)
        args = self.decision_args(request_id)
        decide = lambda: self.core.decide(OPERATOR, *args, Decision.APPROVE)
        invoke = lambda: self.core.invoke(JOB, request_id)
        self.assertEqual(sum(result is not None for result in self.race(decide, decide)), 1)
        self.assertEqual(sum(result is not None for result in self.race(invoke, invoke)), 1)
        self.assertEqual(self.adapter.effects(), {Attempt(request_id, 1)})
        self.assertEqual(len(self.adapter.attempts), 1)
        self.assertEqual([event.status.reason for event in self.core.events(JOB, SUBJECT)],
                         [Reason.APPROVAL_NEEDED, Reason.APPROVED, Reason.SUCCEEDED])

    def test_concurrent_revoke_and_invoke(self):
        request_id = self.propose(APPLY)
        self.approve(request_id)
        self.race(lambda: self.core.revoke(OPERATOR, request_id),
                  lambda: self.core.invoke(JOB, request_id))
        status = self.core.status(JOB, request_id)
        audit = self.core.events(JOB, SUBJECT)
        self.assertEqual(len(audit), 3)
        if status.revoked:
            self.assertEqual(status.state, State.APPROVED)
            self.assertEqual(audit[-1].status.reason, Reason.REVOKED)
            self.assertEqual(self.adapter.attempts, [])
        else:
            self.assertEqual(status.state, State.SUCCEEDED)
            self.assertEqual(audit[-1].status.reason, Reason.SUCCEEDED)
            self.assertEqual(self.adapter.effects(), {Attempt(request_id, 1)})
        self.assertFalse(status.eligible)

    def test_adapter_refuses_outside_pinned_revision_and_operation(self):
        request_id = self.propose(APPLY)
        payload = self.core.view(OPERATOR, request_id).payload
        wrong_pin = replace(payload, pin=replace(payload.pin, revision="different"))
        self.assertIs(self.adapter.dispatch(Attempt(request_id, 1), wrong_pin),
                      Outcome.DEFINITE_FAILURE)
        for operation in ("custom", "apply"):
            unsupported = replace(payload, operation=operation)
            self.assertIs(self.adapter.dispatch(Attempt(request_id, 2), unsupported),
                          Outcome.DEFINITE_FAILURE)
        self.assertEqual(self.adapter.effects(), set())


class TypedPayloadAndBoottimeClockTests(unittest.TestCase):
    """Cover Wave 1D TypedPayload, closed body validators, and bracketed CLOCK_BOOTTIME."""

    def setUp(self):
        self.clock = Clock()
        self.adapter = Adapter()
        self.core = Controller(
            incarnation="01" * 16,
            clock=self.clock,
            lifetime=10,
            workers=(Worker("worker-one", OPERATOR),),
            jobs=(Job(SUBJECT, ORCHESTRATOR, proposal_budget=8),),
            capabilities=(
                Capability("probe-cap", Operation.PROBE, "target-one"),
                Capability("apply-cap", Operation.APPLY, "target-one"),
            ),
            references=(
                Reference("probe-ref", "probe-cap"),
                Reference("apply-ref", "apply-cap"),
            ),
            adapter=self.adapter,
        )
        self.core._set_alias("alias-one", "target-one")

    def _make_run_lease_body(self):
        return {
            "allowed_orchestrator_signals": [],
            "autonomy": "nudge_bounded",
            "blind_check_caps": {"max_spend_microusd": 0},
            "decisions_caps": {"max_spend_microusd": 0},
            "expires_at_ms": 1_750_000_060_000,
            "inputs": {
                "base_commit_sha": "a" * 40,
                "instance_name": "lane-one",
                "repo_id": "oc-sandbox",
                "task_brief_md": "Run Wave 1D checks.",
                "task_title": "Wave 1D task",
            },
            "is_resume_batch": False,
            "lane_caps": {"max_review_rounds": 2, "max_spawns": 4, "max_turns": 12},
            "nudge_caps": {"max_total": 0},
            "owner_role": "operator",
            "reachable_effects": ["acquire_lane_lease", "spawn_lane"],
            "requested_by": "operator-session",
            "resume_from_run_id": None,
            "route_kind": "synthetic",
            "run_id": "run_core_1",
            "semantics_version": "wave1-statechart-v1",
            "spec_digest": "b" * 64,
            "target_scope": {
                "allow_remote_workers": False,
                "bound_targets": ["lane-one"],
                "target_selector": "bound_targets",
            },
            "workflow_id": "builtin/prd-delivery-pipeline",
            "workflow_plan_digest": "c" * 64,
        }

    def _make_resume_batch_body(self):
        return {
            "card_digest": "d" * 64,
            "card_expires_at_us": 1_750_000_060_000_000,
            "card_id": "card_core_1",
            "daemon_incarnation": "e" * 64,
            "eligible_entries": [
                {
                    "allowed_orchestrator_signals": [],
                    "autonomy": "nudge_bounded",
                    "fresh_lease_expires_at_us": 1_750_000_120_000_000,
                    "head_hash": "f" * 64,
                    "instance_name": "lane-one",
                    "last_event_seq": 3,
                    "reachable_effects": ["spawn_lane"],
                    "remaining_limits_json": "{}",
                    "reserved_grant_generation": 2,
                    "route_kind": "synthetic",
                    "run_id": "run_core_1",
                    "spec_digest": "b" * 64,
                    "started_by_role": "operator",
                    "state_version": 2,
                    "target_scope": {
                        "allow_remote_workers": False,
                        "bound_targets": ["lane-one"],
                        "target_selector": "bound_targets",
                    },
                    "workflow_id": "builtin/prd-delivery-pipeline",
                    "workflow_plan_digest": "c" * 64,
                }
            ],
            "excluded_runs_with_reasons": [
                {
                    "exclusion_reasons": ["needs_reconcile"],
                    "run_id": "run_ex_1",
                    "state_version": 1,
                    "workflow_id": "builtin/prd-delivery-pipeline",
                }
            ],
            "operator_session_id": "sess_core_1",
        }

    def _make_paired_controller(self, sample_box, *, lifetime=100):
        adapter = Adapter()
        core = Controller(
            incarnation="ab" * 16,
            clock=lambda: sample_box[0],
            lifetime=lifetime,
            workers=(Worker("worker-one", OPERATOR),),
            jobs=(Job(SUBJECT, ORCHESTRATOR, proposal_budget=32),),
            capabilities=(
                Capability("probe-cap", Operation.PROBE, "target-one"),
                Capability("apply-cap", Operation.APPLY, "target-one"),
            ),
            references=(
                Reference("probe-ref", "probe-cap"),
                Reference("apply-ref", "apply-cap"),
            ),
            adapter=adapter,
        )
        core._set_alias("alias-one", "target-one")
        return core, adapter

    def test_boottime_clocks_and_payload_digest_validation(self):
        b1, w1, b2 = default_boottime_wall_bracket_clock()
        self.assertLessEqual(b1, b2)
        self.assertGreater(w1, 0)
        tb, wb = default_boottime_wall_clock()
        self.assertGreaterEqual(tb, b1)
        self.assertGreater(wb, 0)

        req_id = self.core.propose(JOB, APPLY).request_id
        v1 = self.core.view(OPERATOR, req_id).payload
        with self.assertRaises(ValueError):
            replace(v1, format_version=2).digest()

        class _UnknownSub(Payload):
            pass

        sub = _UnknownSub(**asdict(v1))
        with self.assertRaises(ValueError):
            sub.digest()

        valid_v2 = TypedPayload(
            format_version=2,
            incarnation=v1.incarnation,
            request_id=v1.request_id,
            revision=1,
            subject=v1.subject,
            operator_session=v1.operator_session,
            intent=v1.intent,
            operation=v1.operation,
            alias=v1.alias,
            pin=v1.pin,
            scope="workflow_run_lease:run_core_1",
            reference=v1.reference,
            capability=v1.capability,
            expires_at=v1.expires_at,
            kind=TYPED_KIND_RUN_LEASE,
            expires_at_ms=1_750_000_000_100,
            body_digest="a" * 64,
        )
        self.assertEqual(len(valid_v2.digest()), 64)
        for bad in (
            replace(valid_v2, format_version=1),
            replace(valid_v2, kind="other"),
            replace(valid_v2, expires_at_ms=0),
            replace(valid_v2, body_digest="bad"),
        ):
            with self.assertRaises(ValueError):
                bad.digest()

    def test_propose_typed_lifecycle_clocks_and_body_digest_guards(self):
        sample_box = [(1_000, 1_750_000_000_000, 1_000)]
        core, _ = self._make_paired_controller(sample_box, lifetime=5_000)
        run_body = self._make_run_lease_body()
        resume_body = self._make_resume_batch_body()

        st_run = core.propose_typed(
            JOB, APPLY, kind=TYPED_KIND_RUN_LEASE, body=run_body, ttl_ms=1_000
        )
        self.assertEqual(core.boottime_deadline_ms(OPERATOR, st_run.request_id), 2_000)
        with self.assertRaises(Denied):
            core.boottime_deadline_ms(OTHER_OPERATOR, st_run.request_id)
        view_run = core.view(OPERATOR, st_run.request_id)
        self.assertEqual(view_run.body, run_body)
        view_run.body["inputs"]["task_title"] = "mutated"
        self.assertEqual(core.view(OPERATOR, st_run.request_id).body["inputs"]["task_title"], "Wave 1D task")

        st_res = core.propose_typed(
            JOB, APPLY, kind=TYPED_KIND_RESUME_BATCH, body=resume_body, ttl_ms=1_000
        )
        self.assertEqual(core.view(OPERATOR, st_res.request_id).body, resume_body)

        # Dual-clock _live: 2-tuple valid, trailing boot_after expired, wall expired, wall missing
        sample_box[0] = (1_500, 1_750_000_000_500)
        self.assertEqual(core.status(JOB, st_run.request_id).reason, Reason.APPROVAL_NEEDED)
        sample_box[0] = (1_999, 1_750_000_000_500, 2_000)
        self.assertEqual(core.status(JOB, st_run.request_id).reason, Reason.EXPIRED)
        sample_box[0] = (1_500, 1_750_000_001_000, 1_500)
        self.assertEqual(core.status(JOB, st_run.request_id).reason, Reason.EXPIRED)
        sample_box[0] = 1_500  # wall_ms is None -> EXPIRED for TypedPayload
        self.assertEqual(core.status(JOB, st_run.request_id).reason, Reason.EXPIRED)

        # propose_typed error paths: non-APPLY_ONCE, bad ttl, missing wall, overflow, bad clock samples
        sample_box[0] = (1_000, 1_750_000_000_000, 1_000)
        with self.assertRaises(InvalidRequest):
            core.propose_typed(JOB, PROBE, kind=TYPED_KIND_RUN_LEASE, body=run_body, ttl_ms=100)
        for bad_ttl in (0, 5_001, True, "100"):
            with self.assertRaises(InvalidRequest):
                core.propose_typed(JOB, APPLY, kind=TYPED_KIND_RUN_LEASE, body=run_body, ttl_ms=bad_ttl)
        for bad_sample in (
            1_000,
            (2_000, 1_750_000_000_000, 1_999),
            ("bad", 1),
            (1, "bad"),
            ((1 << 63) - 1, 1_750_000_000_000, (1 << 63) - 1),
            (1_000, (1 << 63) - 1, 1_000),
        ):
            sample_box[0] = bad_sample
            with self.assertRaises(Unavailable):
                core.propose_typed(JOB, APPLY, kind=TYPED_KIND_RUN_LEASE, body=run_body, ttl_ms=100)

        # propose overflow & _mint_request_id collision guard
        sample_box[0] = (1 << 63) - 1
        with self.assertRaises(Unavailable):
            core.propose(JOB, APPLY)
        sample_box[0] = (1_000, 1_750_000_000_000, 1_000)
        next_ordinal = core._admitted[SUBJECT] + 1
        colliding_id = sha256(f"{core._incarnation}:{SUBJECT.channel}:{next_ordinal}".encode("ascii")).hexdigest()
        core._requests[colliding_id] = object()
        with self.assertRaises(RuntimeError):
            core.propose(JOB, APPLY)
        del core._requests[colliding_id]

        # compute_controller_body_digest guard errors & non-JSON rejection
        for args in (
            ("bad_kind", run_body),
            (TYPED_KIND_RUN_LEASE, ["not-a-dict"]),
            (TYPED_KIND_RUN_LEASE, {1: "non-str-key"}),
            (TYPED_KIND_RUN_LEASE, {"f": 1.5}),
        ):
            with self.assertRaises(InvalidRequest):
                compute_controller_body_digest(*args)

    def test_typed_body_validator_rejections(self):
        sample_box = [(1_000, 1_750_000_000_000, 1_000)]
        core, _ = self._make_paired_controller(sample_box, lifetime=5_000)
        base_run = self._make_run_lease_body()
        base_res = self._make_resume_batch_body()

        with self.assertRaises(InvalidRequest):
            core.propose_typed(JOB, APPLY, kind="unknown", body=base_run, ttl_ms=100)
        with self.assertRaises(InvalidRequest):
            core.propose_typed(JOB, APPLY, kind=TYPED_KIND_RUN_LEASE, body="not-dict", ttl_ms=100)

        run_bad_patches = [
            {"extra_key": 1},
            {"semantics_version": "bad"},
            {"is_resume_batch": True},
            {"resume_from_run_id": "run_0"},
            {"route_kind": "invalid"},
            {"inputs": "not-dict"},
            {"inputs": {**base_run["inputs"], "task_title": ""}},
            {"target_scope": "not-dict"},
            {"target_scope": {**base_run["target_scope"], "allow_remote_workers": "no"}},
            {"target_scope": {**base_run["target_scope"], "target_selector": "bad"}},
            {"target_scope": {**base_run["target_scope"], "bound_targets": [""]}},
            {"lane_caps": "not-dict"},
            {"lane_caps": {**base_run["lane_caps"], "max_turns": -1}},
            {"nudge_caps": {}},
            {"nudge_caps": {"max_total": 0, "unknown": 1}},
            {"nudge_caps": {"max_total": -1}},
            {"decisions_caps": {}},
            {"blind_check_caps": {"max_spend_microusd": -1}},
            {"allowed_orchestrator_signals": "not-list"},
            {"allowed_orchestrator_signals": [""]},
            {"allowed_orchestrator_signals": ["b", "a"]},
            {"reachable_effects": [f"eff_{i:02d}" for i in range(17)]},
        ]
        for patch_dict in run_bad_patches:
            cand = {**base_run, **patch_dict}
            with self.assertRaises(InvalidRequest):
                core.propose_typed(JOB, APPLY, kind=TYPED_KIND_RUN_LEASE, body=cand, ttl_ms=100)

        base_entry = base_res["eligible_entries"][0]
        base_excl = base_res["excluded_runs_with_reasons"][0]
        res_bad_patches = [
            {"extra_key": 1},
            {"card_digest": "bad"},
            {"eligible_entries": "not-list"},
            {"eligible_entries": [base_entry] * 17},
            {"eligible_entries": ["not-dict"]},
            {"eligible_entries": [{**base_entry, "route_kind": "bad"}]},
            {"eligible_entries": [{**base_entry, "allowed_orchestrator_signals": ["b", "a"]}]},
            {"eligible_entries": [{**base_entry, "reachable_effects": [f"e{i:02d}" for i in range(17)]}]},
            {"excluded_runs_with_reasons": ["not-dict"]},
            {"excluded_runs_with_reasons": [{**base_excl, "exclusion_reasons": [""]}]},
        ]
        for patch_dict in res_bad_patches:
            cand = {**base_res, **patch_dict}
            with self.assertRaises(InvalidRequest):
                core.propose_typed(JOB, APPLY, kind=TYPED_KIND_RESUME_BATCH, body=cand, ttl_ms=100)

    def test_gp3_2_unhashable_enum_and_deep_nesting_and_public_reconcile(self):
        sample_box = [(1_000, 1_750_000_000_000, 1_000)]
        core, adapter = self._make_paired_controller(sample_box, lifetime=5_000)
        base_run = self._make_run_lease_body()
        base_res = self._make_resume_batch_body()
        base_entry = base_res["eligible_entries"][0]

        # G-P3-2: unhashable list/dict values on enum fields must raise InvalidRequest, not TypeError
        for patch_dict in (
            {"owner_role": []},
            {"route_kind": {}},
            {"autonomy": ["nudge_bounded"]},
        ):
            with self.assertRaises(InvalidRequest):
                core.propose_typed(
                    JOB, APPLY, kind=TYPED_KIND_RUN_LEASE, body={**base_run, **patch_dict}, ttl_ms=100
                )
        for patch_dict in (
            {"route_kind": {}},
            {"started_by_role": []},
            {"autonomy": []},
        ):
            cand = {**base_res, "eligible_entries": [{**base_entry, **patch_dict}]}
            with self.assertRaises(InvalidRequest):
                core.propose_typed(
                    JOB, APPLY, kind=TYPED_KIND_RESUME_BATCH, body=cand, ttl_ms=100
                )

        # G-P3-2: deeply nested JSON payload must raise InvalidRequest, not RecursionError
        nested: object = 1
        for _ in range(40):
            nested = [nested]
        with self.assertRaises(InvalidRequest):
            compute_controller_body_digest(TYPED_KIND_RUN_LEASE, {"deep": nested})

        # G-P3-1 / S-P2-1: public Controller.reconcile allows ONLY owning operator or job, denying ORCHESTRATOR & WORKER_HOST
        st = core.propose_typed(
            JOB, APPLY, kind=TYPED_KIND_RUN_LEASE, body=base_run, ttl_ms=1_000
        )
        view = core.view(OPERATOR, st.request_id)
        core.decide(OPERATOR, st.request_id, view.payload.revision, view.digest, Decision.APPROVE)
        adapter.outcomes.append(Fault.LOST_APPLIED_REPLY)
        inv = core.invoke(JOB, st.request_id)
        self.assertEqual(inv.state, State.UNCERTAIN)
        for bad_actor in (
            "not-a-principal",
            ORCHESTRATOR,
            Principal(Role.WORKER_HOST, "worker-one"),
            Principal(Role.OPERATOR, "other-op"),
        ):
            with self.assertRaises(Denied):
                core.reconcile(bad_actor, st.request_id)
        rec = core.reconcile(OPERATOR, st.request_id)
        self.assertEqual(rec.state, State.SUCCEEDED)
        with self.assertRaises(Conflict):
            core.reconcile(JOB, st.request_id)

        # Verify owning JOB can also reconcile an UNCERTAIN request
        st2 = core.propose_typed(
            JOB, APPLY, kind=TYPED_KIND_RUN_LEASE, body={**base_run, "run_id": "run_core_2"}, ttl_ms=1_000
        )
        view2 = core.view(OPERATOR, st2.request_id)
        core.decide(OPERATOR, st2.request_id, view2.payload.revision, view2.digest, Decision.APPROVE)
        adapter.outcomes.append(Fault.LOST_APPLIED_REPLY)
        self.assertEqual(core.invoke(JOB, st2.request_id).state, State.UNCERTAIN)
        self.assertEqual(core.reconcile(JOB, st2.request_id).state, State.SUCCEEDED)

    def _make_supervision_display_summary(
        self,
        *,
        workflow_id: str = "builtin/firstmate-supervisor",
        route_kind: str = "synthetic",
        is_metered: bool = False,
        dec_calls: int = 60,
        dec_spend: int = 0,
        bc_spend: int = 0,
        excerpt_mode: str = "none",
        auto_resume: bool = False,
        rubric: str = "Classify lane health.",
    ) -> str:
        lines = [
            f"workflow={workflow_id} mode=supervision autonomy=observe_only "
            f"route_kind={route_kind} is_metered={'true' if is_metered else 'false'}",
            f"limits: decisions_calls_per_hour={dec_calls} decisions_spend_microusd={dec_spend} "
            f"fleet_checks_per_hour=12 audit_checks_per_hour=4 blind_spend_microusd={bc_spend}",
            f'excerpt_disclosure: mode={excerpt_mode} routes=[] sources=[] uses=[] max_bytes=0',
            "system1_pool: decisions:local-rules-v1:none(max=none)",
            "blind_check_pool: verifier:synthetic-blind-v1:none(max=none)",
            "system1_policy: decision_type=choice healthy_choice=healthy_progress "
            "abstain_policy=fail_closed_abstain canary=false framing=decisions_v1 max_output_tokens=0",
            'system1_choices: {"healthy_progress":"none","suspected_stall":"check"}',
        ]
        if auto_resume:
            lines.append(oc_controller._METERED_AUTO_RESUME_WARNING)
        lines.append(f"rubric_json={json.dumps(rubric, ensure_ascii=False)}")
        return "\n".join(lines)

    def _make_supervision_run_lease_body(
        self,
        *,
        run_id: str = "sup_run_1",
        route_kind: str = "synthetic",
        is_metered: bool = False,
        effects: list[str] | None = None,
        dec_calls: int = 60,
        dec_spend: int = 0,
        bc_spend: int = 0,
        excerpt_mode: str = "none",
        auto_resume: bool = False,
        target_selector: str = "launched_targets",
        bound_targets: list[str] | None = None,
        rubric: str = "Classify lane health.",
    ) -> dict[str, object]:
        eff = (
            list(effects)
            if effects is not None
            else (
                [
                    "call_blind_check_model",
                    "call_decisions_model",
                    "post_advisory_inbox",
                    "read_metrics",
                    "update_health_projection",
                ]
                if is_metered
                else [
                    "call_local_decisions_offline",
                    "call_local_synthetic_verifier",
                    "post_advisory_inbox",
                    "read_metrics",
                    "update_health_projection",
                ]
            )
        )
        bt = [] if bound_targets is None else list(bound_targets)
        summary = self._make_supervision_display_summary(
            route_kind=route_kind,
            is_metered=is_metered,
            dec_calls=dec_calls,
            dec_spend=dec_spend,
            bc_spend=bc_spend,
            excerpt_mode=excerpt_mode,
            auto_resume=auto_resume,
            rubric=rubric,
        )
        return {
            "allowed_orchestrator_signals": [],
            "autonomy": "observe_only",
            "blind_check_caps": {"max_spend_microusd": bc_spend},
            "decisions_caps": {
                "max_calls_per_hour": dec_calls,
                "max_spend_microusd": dec_spend,
            },
            "display_summary": summary,
            "display_summary_sha256": sha256(summary.encode("utf-8")).hexdigest(),
            "excerpt_disclosure_mode": excerpt_mode,
            "expires_at_ms": 1_750_000_060_000,
            "instance_name": "default",
            "is_metered": is_metered,
            "is_resume_batch": False,
            "lane_caps": {"max_review_rounds": 0, "max_spawns": 0, "max_turns": 0},
            "nudge_caps": {"max_total": 0},
            "owner_role": "operator",
            "reachable_effects": sorted(eff),
            "requested_by": "op-one",
            "resume_from_run_id": None,
            "route_kind": route_kind,
            "run_id": run_id,
            "semantics_version": "wave2-supervision-v1",
            "spec_digest": "a" * 64,
            "supervision_digests": {
                "candidate_rubric_digest": "1" * 64,
                "limits_digest": "2" * 64,
                "route_pools_digest": "3" * 64,
                "supervision_policy_digest": "4" * 64,
            },
            "supervision_params": {
                "allow_remote_workers": False,
                "auto_resume_metered_observe_only": auto_resume,
                "bound_targets": bt,
                "schema": "supervision_run_parameters@1",
                "target_selector": target_selector,
            },
            "target_scope": {
                "allow_remote_workers": False,
                "bound_targets": bt,
                "target_selector": target_selector,
            },
            "workflow_id": "builtin/firstmate-supervisor",
            "workflow_plan_digest": "b" * 64,
        }

    def _make_supervision_resume_entry(
        self,
        *,
        run_id: str = "sup_resume_1",
        route_kind: str = "live",
        effects: list[str] | None = None,
        remaining_limits_json: str | None = None,
    ) -> dict[str, object]:
        eff = (
            list(effects)
            if effects is not None
            else (
                [
                    "call_decisions_model",
                    "post_advisory_inbox",
                    "read_metrics",
                    "update_health_projection",
                ]
                if route_kind == "live"
                else [
                    "call_local_decisions_offline",
                    "post_advisory_inbox",
                    "read_metrics",
                    "update_health_projection",
                ]
            )
        )
        rem_json = (
            remaining_limits_json
            if remaining_limits_json is not None
            else json.dumps(
                {
                    "remaining": {
                        "max_turns": 0,
                        "max_review_rounds": 0,
                        "max_spawns": 0,
                        "max_total_nudges_per_run": 0,
                        "max_nudges_per_target_per_hour": 0,
                        "max_decisions_spend_microusd": 10_000,
                    }
                },
                sort_keys=True,
                separators=(",", ":"),
            )
        )
        return {
            "allowed_orchestrator_signals": [],
            "autonomy": "observe_only",
            "fresh_lease_expires_at_us": 1_750_003_600_000_000,
            "head_hash": "d" * 64,
            "instance_name": "default",
            "last_event_seq": 3,
            "reachable_effects": sorted(eff),
            "remaining_limits_json": rem_json,
            "reserved_grant_generation": 2,
            "route_kind": route_kind,
            "run_id": run_id,
            "semantics_version": "wave2-supervision-v1",
            "spec_digest": "a" * 64,
            "started_by_role": "operator",
            "state_version": 2,
            "target_scope": {
                "allow_remote_workers": False,
                "bound_targets": [],
                "target_selector": "launched_targets",
            },
            "workflow_id": "builtin/firstmate-supervisor",
            "workflow_plan_digest": "b" * 64,
        }

    def test_wave2b_allowlists_and_forbidden_ranges_match_oc_workflow(self):
        from pathlib import Path
        import sys

        from oc_workflow import canonical as wf_canonical
        from oc_workflow.ports import (
            OBSERVE_ONLY_OFFLINE_ALLOWED_EFFECTS,
            SUPERVISION_METERED_EFFECTS,
            WAVE1_ALLOWED_EFFECTS,
        )

        spike_dir = str(Path(__file__).resolve().parent.parent / "docs/prds/spikes/m")
        if spike_dir not in sys.path:
            sys.path.insert(0, spike_dir)
        import oc_address

        self.assertEqual(oc_controller._WAVE1_ALLOWED_EFFECTS, WAVE1_ALLOWED_EFFECTS)
        self.assertEqual(
            oc_controller._SUPERVISION_OFFLINE_EFFECTS, OBSERVE_ONLY_OFFLINE_ALLOWED_EFFECTS
        )
        self.assertEqual(oc_controller._SUPERVISION_METERED_EFFECTS, SUPERVISION_METERED_EFFECTS)
        self.assertEqual(
            oc_controller._DISPLAY_FORBIDDEN_CODEPOINT_RANGES,
            wf_canonical._FORBIDDEN_CODEPOINT_RANGES,
        )
        self.assertEqual(
            oc_controller._DISPLAY_FORBIDDEN_CODEPOINT_RANGES,
            oc_address._FREE_TEXT_FORBIDDEN_CODEPOINT_RANGES,
        )
        self.assertEqual(
            oc_controller._DISPLAY_BLANK_CODEPOINTS,
            wf_canonical.CONTRACT_BLANK_CODEPOINTS,
        )
        self.assertEqual(
            oc_controller._DISPLAY_BLANK_CODEPOINTS,
            oc_address._FREE_TEXT_BLANK_CODEPOINTS,
        )
        self.assertEqual(
            oc_controller._DISPLAY_EMOJI_ZWJ_VS16_BASES,
            wf_canonical._EMOJI_ZWJ_VS16_BASES,
        )
        self.assertEqual(
            oc_controller._DISPLAY_EMOJI_ZWJ_VS16_BASES,
            oc_address._FREE_TEXT_EMOJI_ZWJ_VS16_BASES,
        )
        self.assertEqual(
            wf_canonical._EMOJI_ZWJ_VS16_BASES,
            frozenset({0x26D3, 0x26F9, 0x2764, 0x1F3CB, 0x1F3CC, 0x1F3F3, 0x1F441, 0x1F575}),
        )

        # Total sanitise set = 32 C0 controls + 6,339 non-C0 code points = 6,371.
        non_c0_count = sum(hi - lo + 1 for lo, hi in wf_canonical._FORBIDDEN_CODEPOINT_RANGES)
        self.assertEqual(non_c0_count, 6339)
        self.assertEqual(non_c0_count + 32, 6371)

        # Direct parity against unchanged unicode-policy.json blank, joiners, and reject lists.
        policy_path = (
            Path(__file__).resolve().parent.parent
            / "apps/dashboard/src/lib/contract/schema/unicode-policy.json"
        )
        policy = json.loads(policy_path.read_text(encoding="utf-8"))

        def _expand(entries: list[dict[str, str]]) -> frozenset[int]:
            cps: set[int] = set()
            for entry in entries:
                lo = int(entry["from"][2:], 16)
                hi = int(entry["to"][2:], 16)
                cps.update(range(lo, hi + 1))
            return frozenset(cps)

        self.assertEqual(_expand(policy["blank"]), wf_canonical.CONTRACT_BLANK_CODEPOINTS)
        self.assertEqual(_expand(policy["joiners"]), wf_canonical._CONTEXTUAL_JOINERS)
        json_reject = _expand(policy["reject"])
        for cp in json_reject:
            self.assertTrue(oc_address.has_forbidden_control_or_bidi(chr(cp)), hex(cp))
        # Narrow reject list excludes newly added free-text-only invisibles like U+E0100 and U+2800.
        self.assertFalse(oc_address.has_forbidden_control_or_bidi("\U000e0100"))
        self.assertFalse(oc_address.has_forbidden_control_or_bidi("\u2800"))

        # Newly added invisible/format/noncharacter ranges are forbidden across all Python modules.
        newly_forbidden = (
            0x034F, 0x17B4, 0x17B5, 0x180B, 0x180C, 0x180D, 0x180F,
            0x2065, 0x206A, 0x206F, 0x2800, 0xFDD0, 0xFDEF,
            0xFFF0, 0xFFFB, 0xFFFE, 0xFFFF, 0x13430, 0x1343F,
            0x1BCA0, 0x1BCA3, 0x1D173, 0x1D17A,
            0x1FFFE, 0x1FFFF, 0x2FFFE, 0xE0000, 0xE0100, 0xE01EF, 0xE0FFF,
            0xEFFFE, 0xFFFFE, 0x10FFFE, 0x10FFFF,
        )
        for cp in newly_forbidden:
            sample = f"ok{chr(cp)}ok"
            self.assertTrue(oc_controller._has_forbidden_display_char(sample), hex(cp))
            self.assertTrue(wf_canonical.has_forbidden_text(sample), hex(cp))
            self.assertTrue(oc_address.has_forbidden_free_text(sample), hex(cp))

        # Visible script signs remain allowed across all Python modules.
        visible_script_signs = (
            0x0600, 0x0605, 0x06DD, 0x070F, 0x0890, 0x0891, 0x08E2, 0x110BD, 0x110CD,
        )
        for cp in visible_script_signs:
            sample = f"ok{chr(cp)}ok"
            self.assertFalse(oc_controller._has_forbidden_display_char(sample), hex(cp))
            self.assertFalse(wf_canonical.has_forbidden_text(sample), hex(cp))
            self.assertFalse(oc_address.has_forbidden_free_text(sample), hex(cp))

    def test_display_unicode_contextual_joiner_and_emoji_rules(self):
        check = oc_controller._has_forbidden_display_char
        # C0 controls: only LF allowed in display text; NUL, TAB, CR rejected.
        self.assertFalse(check("line1\nline2"))
        for bad_c0 in ("\x00", "\t", "\r", "\x1b"):
            self.assertTrue(check(f"a{bad_c0}b"), repr(bad_c0))

        # Valid contextual joiners, variation selectors, and all 8 closed FE0F+200D bases.
        valid_samples = [
            "می\u200cخواهم",
            "\U0001f468\u200d\U0001f469\u200d\U0001f467",
            "\u26a0\ufe0f check",
            "\u2764\ufe0f",
            "\u26a0\ufe0e",
            *(
                f"{chr(base)}\ufe0f\u200d\U0001f308"
                for base in sorted(oc_controller._DISPLAY_EMOJI_ZWJ_VS16_BASES)
            ),
            "\U0001f469\u200d\u2764\ufe0f\u200d\U0001f468",
        ]
        for text in valid_samples:
            self.assertFalse(check(text), repr(text))

        # Rejected misplaced, chained, or disallowed-neighbor joiners and selectors.
        invalid_samples = [
            "\u200c",
            "\u200d",
            "\ufe0e",
            "\ufe0f",
            "a\u200cb",
            "a\u200db",
            "a\ufe0eb",
            "a\ufe0fb",
            "\u0645\u200c ",
            " \u200c\u0645",
            "\ufffd\u200d\U0001f469",
            "\U0001f468\u200d\ufffd",
            "\U0001f468\u200d\u00a0",
            "\U0001f468\u200d\u200d\U0001f469",
            "\U0001f468\ufe0f\ufe0f",
            "\u26a0\ufe0e\u200d\U0001f308",
            "\U0001f3f3\ufe0e\u200d\U0001f308",
            "\U0001f3f3\ufe0f\u200c\U0001f308",
            "\u26a0\ufe0f\u200d\U0001f308",
            "\U0001f3f3\ufe0f\u200d",
            "\U0001f3f3\ufe0f\u200da",
            "\U0001f3f3\ufe0f\u200d\ufffd",
            "\U0001f3f3\ufe0f\u200d\u2800",
            "\u2800\ufe0f",
            "\ufffd\ufe0f",
        ]
        for text in invalid_samples:
            self.assertTrue(check(text), repr(text))

    def test_wave2b_wave1_rejects_supervision_effect_smuggling(self):
        sample_box = [(1_000, 1_750_000_000_000, 1_000)]
        core, _ = self._make_paired_controller(sample_box, lifetime=5_000)
        base_run = self._make_run_lease_body()
        base_res = self._make_resume_batch_body()
        with self.assertRaises(InvalidRequest):
            core.propose_typed(
                JOB,
                APPLY,
                kind=TYPED_KIND_RUN_LEASE,
                body={**base_run, "reachable_effects": ["call_decisions_model"]},
                ttl_ms=100,
            )
        bad_entry = {**base_res["eligible_entries"][0], "reachable_effects": ["call_blind_check_model"]}
        with self.assertRaises(InvalidRequest):
            core.propose_typed(
                JOB,
                APPLY,
                kind=TYPED_KIND_RESUME_BATCH,
                body={**base_res, "eligible_entries": [bad_entry]},
                ttl_ms=100,
            )

    def test_wave2b_supervision_run_lease_valid_variants_and_rejections(self):
        sample_box = [(1_000, 1_750_000_000_000, 1_000)]
        core, _ = self._make_paired_controller(sample_box, lifetime=5_000)

        # Valid variants: offline with local decisions, offline without local decisions,
        # bound_targets, metered both, metered live-dec + offline-bc, metered offline-dec + live-bc,
        # metered live-bc only (dec_calls=0).
        valid_bodies = [
            self._make_supervision_run_lease_body(run_id="sup_v1"),
            self._make_supervision_run_lease_body(
                run_id="sup_v2",
                effects=["post_advisory_inbox", "read_metrics", "update_health_projection"],
                dec_calls=0,
                target_selector="bound_targets",
                bound_targets=["lane_a", "lane_b"],
            ),
            self._make_supervision_run_lease_body(
                run_id="sup_v3",
                route_kind="live",
                is_metered=True,
                dec_calls=60,
                dec_spend=50_000,
                bc_spend=100_000,
                excerpt_mode="error_excerpt",
                auto_resume=True,
                rubric="Line 1\nlimits: decisions_calls_per_hour=0",
            ),
            self._make_supervision_run_lease_body(
                run_id="sup_v4",
                route_kind="live",
                is_metered=True,
                effects=[
                    "call_decisions_model",
                    "call_local_synthetic_verifier",
                    "post_advisory_inbox",
                    "read_metrics",
                    "update_health_projection",
                ],
                dec_calls=60,
                dec_spend=50_000,
                bc_spend=0,
            ),
            self._make_supervision_run_lease_body(
                run_id="sup_v5",
                route_kind="live",
                is_metered=True,
                effects=[
                    "call_blind_check_model",
                    "call_local_decisions_offline",
                    "post_advisory_inbox",
                    "read_metrics",
                    "update_health_projection",
                ],
                dec_calls=60,
                dec_spend=0,
                bc_spend=100_000,
            ),
            self._make_supervision_run_lease_body(
                run_id="sup_v6",
                route_kind="live",
                is_metered=True,
                effects=[
                    "call_blind_check_model",
                    "post_advisory_inbox",
                    "read_metrics",
                    "update_health_projection",
                ],
                dec_calls=0,
                dec_spend=0,
                bc_spend=100_000,
            ),
        ]
        for body in valid_bodies:
            st = core.propose_typed(JOB, APPLY, kind=TYPED_KIND_RUN_LEASE, body=body, ttl_ms=1_000)
            view = core.view(OPERATOR, st.request_id)
            self.assertEqual(view.body["run_id"], body["run_id"])
            core.decide(OPERATOR, st.request_id, view.payload.revision, view.digest, Decision.APPROVE)
            inv = core.invoke(JOB, st.request_id)
            self.assertEqual(inv.state, State.SUCCEEDED)

        base_off = self._make_supervision_run_lease_body(run_id="sup_bad_off")
        base_live = self._make_supervision_run_lease_body(
            run_id="sup_bad_live",
            route_kind="live",
            is_metered=True,
            dec_calls=60,
            dec_spend=50_000,
            bc_spend=100_000,
            auto_resume=True,
        )

        def _with_summary(base: dict[str, object], new_summary: str) -> dict[str, object]:
            return {
                **base,
                "display_summary": new_summary,
                "display_summary_sha256": sha256(new_summary.encode("utf-8")).hexdigest(),
            }

        off_lines = str(base_off["display_summary"]).split("\n")
        live_lines = str(base_live["display_summary"]).split("\n")

        bad_bodies: list[dict[str, object]] = [
            # Closed key set
            {**base_off, "extra": 1},
            # Core field checks
            {**base_off, "is_resume_batch": True},
            {**base_off, "resume_from_run_id": "prev"},
            {**base_off, "owner_role": "orchestrator"},
            {**base_off, "autonomy": "nudge_bounded"},
            {**base_off, "route_kind": "invalid"},
            {**base_off, "requested_by": "bad id!"},
            {**base_off, "run_id": ""},
            {**base_off, "workflow_id": "bad"},
            {**base_off, "instance_name": "BAD_NAME"},
            {**base_off, "spec_digest": "short"},
            {**base_off, "workflow_plan_digest": "short"},
            {**base_off, "expires_at_ms": 0},
            {**base_off, "excerpt_disclosure_mode": "raw"},
            {**base_off, "is_metered": "no"},
            {**base_off, "allowed_orchestrator_signals": ["wake"]},
            # Target scope canonical bounds
            {**base_off, "target_scope": {**base_off["target_scope"], "bound_targets": ["a"]}},
            {
                **base_off,
                "target_scope": {
                    "allow_remote_workers": False,
                    "bound_targets": [],
                    "target_selector": "bound_targets",
                },
            },
            {
                **base_off,
                "target_scope": {
                    "allow_remote_workers": False,
                    "bound_targets": ["b", "a"],
                    "target_selector": "bound_targets",
                },
            },
            {
                **base_off,
                "target_scope": {
                    "allow_remote_workers": False,
                    "bound_targets": [f"t{i:02d}" for i in range(65)],
                    "target_selector": "bound_targets",
                },
            },
            # supervision_params & supervision_digests
            {**base_off, "supervision_params": "not-dict"},
            {**base_off, "supervision_params": {**base_off["supervision_params"], "schema": "v0"}},
            {
                **base_off,
                "supervision_params": {
                    **base_off["supervision_params"],
                    "allow_remote_workers": True,
                },
            },
            {
                **base_off,
                "supervision_params": {
                    **base_off["supervision_params"],
                    "auto_resume_metered_observe_only": "no",
                },
            },
            {**base_off, "supervision_digests": "not-dict"},
            {
                **base_off,
                "supervision_digests": {**base_off["supervision_digests"], "limits_digest": "bad"},
            },
            # Zero lane/nudge caps & decisions/blind caps
            {**base_off, "lane_caps": "not-dict"},
            {**base_off, "lane_caps": {"max_turns": 1, "max_review_rounds": 0, "max_spawns": 0}},
            {**base_off, "nudge_caps": {"max_total": 1}},
            {**base_off, "nudge_caps": {"max_total": 0, "max_per_target_per_hour": 1}},
            {**base_off, "decisions_caps": {"max_spend_microusd": 0}},
            {
                **base_off,
                "decisions_caps": {"max_spend_microusd": -1, "max_calls_per_hour": 60},
            },
            {**base_off, "blind_check_caps": {"max_spend_microusd": -1}},
            # reachable_effects
            {**base_off, "reachable_effects": ["spawn_lane"]},
            {**base_off, "reachable_effects": "not-list"},
            # Offline symmetry failures
            {**base_off, "route_kind": "live"},
            {
                **base_off,
                "reachable_effects": ["call_decisions_model", "read_metrics"],
            },
            {
                **base_off,
                "decisions_caps": {"max_spend_microusd": 100, "max_calls_per_hour": 60},
            },
            {**base_off, "blind_check_caps": {"max_spend_microusd": 100}},
            {
                **base_off,
                "decisions_caps": {"max_spend_microusd": 0, "max_calls_per_hour": 0},
            },
            {
                **base_off,
                "supervision_params": {
                    **base_off["supervision_params"],
                    "auto_resume_metered_observe_only": True,
                },
            },
            # Metered symmetry failures
            {**base_live, "route_kind": "synthetic"},
            {
                **base_live,
                "reachable_effects": ["call_local_decisions_offline", "read_metrics"],
            },
            {
                **base_live,
                "decisions_caps": {"max_spend_microusd": 0, "max_calls_per_hour": 60},
            },
            {
                **base_live,
                "decisions_caps": {"max_spend_microusd": 50_000, "max_calls_per_hour": 0},
            },
            {
                **base_live,
                "reachable_effects": ["call_blind_check_model", "read_metrics"],
                "decisions_caps": {"max_spend_microusd": 10, "max_calls_per_hour": 0},
            },
            {
                **base_live,
                "reachable_effects": [
                    "call_blind_check_model",
                    "call_local_decisions_offline",
                    "read_metrics",
                ],
                "decisions_caps": {"max_spend_microusd": 0, "max_calls_per_hour": 0},
            },
            {**base_live, "blind_check_caps": {"max_spend_microusd": 0}},
            {
                **base_live,
                "reachable_effects": ["call_decisions_model", "read_metrics"],
                "blind_check_caps": {"max_spend_microusd": 100},
            },
            # display_summary hygiene, digest & structure rejections
            {**base_off, "display_summary": ""},
            {**base_off, "display_summary_sha256": "0" * 64},
            {**base_off, "display_summary_sha256": "not-sha"},
            _with_summary(base_off, str(base_off["display_summary"]) + "\x1b[31m"),
            _with_summary(base_off, str(base_off["display_summary"]) + "\r"),
            _with_summary(base_off, str(base_off["display_summary"]) + "\t"),
            _with_summary(base_off, str(base_off["display_summary"]) + "\u202e"),
            {**base_off, "display_summary": str(base_off["display_summary"]) + "\ud800"},
            _with_summary(base_off, str(base_off["display_summary"]) + ("x" * 9000)),
            _with_summary(base_off, "\n".join(off_lines[:-1])),
            _with_summary(base_off, "\n".join(["workflow=other"] + off_lines[1:])),
            _with_summary(
                base_off,
                "\n".join(
                    [
                        off_lines[0],
                        "limits: decisions_calls_per_hour=999 decisions_spend_microusd=0 "
                        "fleet_checks_per_hour=12 audit_checks_per_hour=4 blind_spend_microusd=0",
                        *off_lines[2:],
                    ]
                ),
            ),
            _with_summary(
                base_off,
                "\n".join(
                    [
                        *off_lines[:2],
                        "excerpt_disclosure: mode=error_excerpt routes=[] sources=[] uses=[] max_bytes=0",
                        *off_lines[3:],
                    ]
                ),
            ),
            # S-P3-1 bracket smuggling inside excerpt_disclosure line must be rejected
            _with_summary(
                base_off,
                "\n".join(
                    [
                        *off_lines[:2],
                        "excerpt_disclosure: mode=none routes=[] sources=[] uses=[] max_bytes=0] sources=[] uses=[] max_bytes=9999",
                        *off_lines[3:],
                    ]
                ),
            ),
            _with_summary(
                base_off,
                "\n".join([*off_lines[:3], "forged_pool: x", *off_lines[4:]]),
            ),
            _with_summary(
                base_off,
                "\n".join([*off_lines[:6], "system1_choices: {bad-json", off_lines[7]]),
            ),
            _with_summary(
                base_off,
                "\n".join([*off_lines[:6], "system1_choices: {}", off_lines[7]]),
            ),
            _with_summary(
                base_live,
                "\n".join([*live_lines[:7], "WARNING: wrong warning", live_lines[8]]),
            ),
            _with_summary(
                base_off,
                "\n".join([*off_lines[:7], "not_rubric_json=1"]),
            ),
            _with_summary(
                base_off,
                "\n".join([*off_lines[:7], "rubric_json={not-json"]),
            ),
            _with_summary(
                base_off,
                "\n".join([*off_lines[:7], 'rubric_json={"forged":true}']),
            ),
        ]
        for idx, cand in enumerate(bad_bodies):
            with self.subTest(case=idx):
                with self.assertRaises(InvalidRequest):
                    core.propose_typed(
                        JOB, APPLY, kind=TYPED_KIND_RUN_LEASE, body=cand, ttl_ms=100
                    )

    def test_wave2b_supervision_resume_batch_entries_valid_and_rejected(self):
        sample_box = [(1_000, 1_750_000_000_000, 1_000)]
        core, _ = self._make_paired_controller(sample_box, lifetime=5_000)
        base_res = self._make_resume_batch_body()
        live_entry = self._make_supervision_resume_entry(run_id="sup_r1", route_kind="live")
        off_entry = self._make_supervision_resume_entry(run_id="sup_r2", route_kind="synthetic")
        # Mixed batch containing Wave 1 + Wave 2 live + Wave 2 offline supervision entries succeeds.
        mixed = {
            **base_res,
            "card_id": "card_mixed_1",
            "eligible_entries": [base_res["eligible_entries"][0], live_entry, off_entry],
        }
        st = core.propose_typed(JOB, APPLY, kind=TYPED_KIND_RESUME_BATCH, body=mixed, ttl_ms=1_000)
        view = core.view(OPERATOR, st.request_id)
        self.assertEqual(len(view.body["eligible_entries"]), 3)

        bad_entries = [
            {**live_entry, "semantics_version": "wave3-unknown"},
            {**live_entry, "extra_key": 1},
            {**live_entry, "autonomy": "nudge_bounded"},
            {**live_entry, "allowed_orchestrator_signals": ["wake"]},
            {
                **live_entry,
                "target_scope": {
                    "allow_remote_workers": False,
                    "bound_targets": ["lane_a"],
                    "target_selector": "launched_targets",
                },
            },
            {**off_entry, "reachable_effects": ["call_decisions_model"]},
            {**live_entry, "reachable_effects": ["call_local_decisions_offline"]},
            {**live_entry, "remaining_limits_json": "x" * 17000},
            {**live_entry, "remaining_limits_json": '{"remaining":"\ud800"}'},
            {**live_entry, "remaining_limits_json": "{bad-json"},
            {**live_entry, "remaining_limits_json": "[]"},
            {**live_entry, "remaining_limits_json": '{"remaining": "not-dict"}'},
            {
                **live_entry,
                "remaining_limits_json": json.dumps(
                    {"remaining": {"max_turns": 1, "max_review_rounds": 0, "max_spawns": 0}}
                ),
            },
            {
                **live_entry,
                "remaining_limits_json": json.dumps(
                    {
                        "remaining": {
                            "max_turns": 0,
                            "max_review_rounds": 0,
                            "max_spawns": 0,
                            "max_total_nudges_per_run": 2,
                        }
                    }
                ),
            },
            {
                **live_entry,
                "remaining_limits_json": json.dumps(
                    {
                        "remaining": {
                            "max_turns": 0,
                            "max_review_rounds": 0,
                            "max_spawns": 0,
                            "max_nudges_per_target_per_hour": True,
                        }
                    }
                ),
            },
        ]
        for idx, entry in enumerate(bad_entries):
            with self.subTest(case=idx):
                cand = {**base_res, "card_id": f"card_bad_{idx}", "eligible_entries": [entry]}
                with self.assertRaises(InvalidRequest):
                    core.propose_typed(
                        JOB, APPLY, kind=TYPED_KIND_RESUME_BATCH, body=cand, ttl_ms=100
                    )

    def _make_wave2_statechart_run_lease_body(
        self,
        *,
        run_id: str = "sc2_run_1",
        autonomy: str = "nudge_bounded",
        route_kind: str = "synthetic",
        worker_target: str = "workstation",
        task_inputs_provenance: str = "operator_input",
        target_selector: str = "launched_targets",
        bound_targets: list[str] | None = None,
        allow_remote_workers: bool = False,
        effects: list[str] | None = None,
        description: str = "Wave 2C delivery pipeline",
    ) -> dict[str, object]:
        eff = (
            sorted(effects)
            if effects is not None
            else (
                ["post_advisory_inbox", "read_metrics", "update_health_projection"]
                if autonomy == "observe_only"
                else [
                    "acquire_lane_lease",
                    "post_human_gate",
                    "read_metrics",
                    "run_safe_verify",
                    "spawn_lane",
                    "spawn_scout_lane",
                    "terminal_complete",
                    "update_health_projection",
                ]
            )
        )
        bt = list(bound_targets) if bound_targets is not None else []
        route_pools_digest = "c" * 64
        stage_contracts_digest = "d" * 64
        allow_rem_str = "true" if allow_remote_workers else "false"
        summary = "\n".join(
            [
                (
                    f"workflow=builtin/prd-delivery-pipeline-v2 mode=statechart "
                    f"autonomy={autonomy} route_kind={route_kind} worker={worker_target} "
                    f"task_inputs={task_inputs_provenance}"
                ),
                f"digests: route_pools={route_pools_digest} stage_contracts={stage_contracts_digest}",
                "caps: max_turns=32 max_review_rounds=3 max_spawns=8 parallel_max_branches=2 max_subagent_spawns=1",
                f"scope: selector={target_selector} allow_remote_workers={allow_rem_str} bound_count={len(bt)} lease_ttl_s=3600",
                "spend: worst_case_microusd=0 max_decisions_microusd=0 max_blind_check_microusd=0",
                "route_pools: policy=host_auto_fallback slots=[scout(synthetic:scout-v2@low)]",
                "worker_derived_prompt_bindings: [scout.task_brief<-run_inputs.task_brief_md]",
                f"authored_description_json={json.dumps(description, ensure_ascii=True)}",
            ]
        )
        summary_sha = sha256(summary.encode("utf-8")).hexdigest()
        return {
            "allowed_orchestrator_signals": [],
            "autonomy": autonomy,
            "blind_check_caps": {"max_spend_microusd": 0},
            "decisions_caps": {"max_spend_microusd": 0},
            "display_summary": summary,
            "display_summary_sha256": summary_sha,
            "expires_at_ms": 1_750_003_600_000,
            "inputs": {
                "base_commit_sha": "1" * 40,
                "instance_name": "default",
                "repo_id": "demo-repo",
                "task_brief_md": "Ship Wave 2C",
                "task_title": "Wave 2C",
            },
            "is_resume_batch": False,
            "lane_caps": {"max_review_rounds": 3, "max_spawns": 8, "max_turns": 32},
            "nudge_caps": {"max_total": 0},
            "owner_role": "operator",
            "reachable_effects": eff,
            "requested_by": "op-1",
            "resume_from_run_id": None,
            "route_kind": route_kind,
            "route_pools_digest": route_pools_digest,
            "run_id": run_id,
            "semantics_version": "wave2-statechart-v1",
            "spec_digest": "a" * 64,
            "stage_contracts_digest": stage_contracts_digest,
            "target_scope": {
                "allow_remote_workers": allow_remote_workers,
                "bound_targets": bt,
                "target_selector": target_selector,
            },
            "task_inputs_provenance": task_inputs_provenance,
            "worker_target": worker_target,
            "workflow_id": "builtin/prd-delivery-pipeline-v2",
            "workflow_plan_digest": "b" * 64,
        }

    def test_wave2c_allowlist_matches_oc_workflow_and_wave1_rejects_scout(self):
        from oc_workflow.ports import (
            OBSERVE_ONLY_ALLOWED_EFFECTS,
            WAVE2_STATECHART_ALLOWED_EFFECTS,
        )

        self.assertEqual(
            oc_controller._WAVE2_STATECHART_ALLOWED_EFFECTS,
            WAVE2_STATECHART_ALLOWED_EFFECTS,
        )
        self.assertEqual(
            oc_controller._WAVE2_STATECHART_OBSERVE_ONLY_EFFECTS,
            OBSERVE_ONLY_ALLOWED_EFFECTS,
        )
        sample_box = [(1_000, 1_750_000_000_000, 1_000)]
        core, _ = self._make_paired_controller(sample_box, lifetime=5_000)
        base_run = self._make_run_lease_body()
        with self.assertRaises(InvalidRequest):
            core.propose_typed(
                JOB,
                APPLY,
                kind=TYPED_KIND_RUN_LEASE,
                body={**base_run, "reachable_effects": ["spawn_scout_lane"]},
                ttl_ms=100,
            )

    def test_wave2c_statechart_run_lease_valid_variants_and_rejections(self):
        sample_box = [(1_000, 1_750_000_000_000, 1_000)]
        core, _ = self._make_paired_controller(sample_box, lifetime=5_000)
        valid_bodies = [
            self._make_wave2_statechart_run_lease_body(run_id="sc2_v1"),
            self._make_wave2_statechart_run_lease_body(
                run_id="sc2_v2",
                autonomy="observe_only",
                task_inputs_provenance="worker_derived",
                target_selector="bound_targets",
                bound_targets=["lane-a", "lane-b"],
            ),
            self._make_wave2_statechart_run_lease_body(
                run_id="sc2_v3",
                worker_target="gpu-box-1",
                allow_remote_workers=True,
                target_selector="bound_targets",
                bound_targets=["gpu-box-1 / lane-a"],
            ),
        ]
        for body in valid_bodies:
            st = core.propose_typed(JOB, APPLY, kind=TYPED_KIND_RUN_LEASE, body=body, ttl_ms=100)
            self.assertEqual(st.state, State.PENDING)

        base = self._make_wave2_statechart_run_lease_body(run_id="sc2_base")
        lines = str(base["display_summary"]).split("\n")

        def _with_summary(new_lines: list[str]) -> dict[str, object]:
            text = "\n".join(new_lines)
            return {
                **base,
                "display_summary": text,
                "display_summary_sha256": sha256(text.encode("utf-8")).hexdigest(),
            }

        bad_bodies: list[dict[str, object]] = [
            {k: v for k, v in base.items() if k != "worker_target"},
            {**base, "extra_key": 1},
            {**base, "is_resume_batch": True},
            {**base, "worker_target": "local"},
            {**base, "worker_target": "gpu-box-1"},  # allow_remote_workers is False
            {
                **base,
                "target_scope": {
                    "allow_remote_workers": False,
                    "bound_targets": ["bad@target"],
                    "target_selector": "bound_targets",
                },
            },
            {
                **base,
                "target_scope": {
                    "allow_remote_workers": False,
                    "bound_targets": ["gpu-box-1 / lane-a"],
                    "target_selector": "bound_targets",
                },
            },
            {
                **base,
                "worker_target": "gpu-box-1",
                "target_scope": {
                    "allow_remote_workers": True,
                    "bound_targets": ["gpu-box-2 / lane-a"],
                    "target_selector": "bound_targets",
                },
            },
            {
                **base,
                "target_scope": {
                    "allow_remote_workers": False,
                    "bound_targets": ["lane-b", "lane-a"],
                    "target_selector": "bound_targets",
                },
            },
            {
                **base,
                "target_scope": {
                    "allow_remote_workers": False,
                    "bound_targets": ["lane-a"],
                    "target_selector": "launched_targets",
                },
            },
            {**base, "allowed_orchestrator_signals": ["z", "a"]},
            {**base, "reachable_effects": ["z", "a"]},
            {**base, "reachable_effects": ["call_decisions_model"]},
            {
                **self._make_wave2_statechart_run_lease_body(
                    run_id="sc2_obs_bad",
                    autonomy="observe_only",
                    effects=["read_metrics", "spawn_scout_lane"],
                )
            },
            {**base, "task_inputs_provenance": "host_verified"},
            {**base, "display_summary_sha256": "0" * 64},
            _with_summary(lines[:7]),  # wrong line count
            _with_summary(["workflow=wrong", *lines[1:]]),  # wrong header
            _with_summary([lines[0], "digests: wrong", *lines[2:]]),  # wrong digests
            _with_summary(
                [
                    *lines[:2],
                    "caps: max_turns=99 max_review_rounds=3 max_spawns=8 parallel_max_branches=2 max_subagent_spawns=1",
                    *lines[3:],
                ]
            ),
            _with_summary(
                [
                    *lines[:5],
                    "route_pools: policy=orchestrator_pick_from_pool slots=[scout(synthetic:scout-v2@low)]",
                    *lines[6:],
                ]
            ),
            _with_summary([*lines[:7], "authored_description_json={bad-json"]),
            _with_summary([*lines[:7], "authored_description_json=123"]),
            # S-P2-5: Cyrillic homoglyph rejected in slots, bindings, and authored description
            _with_summary([*lines[:5], "route_pools: policy=host_auto_fallback slots=[scout(\u0430:v2@low)]", *lines[6:]]),
            _with_summary([*lines[:6], "worker_derived_prompt_bindings: [scout.task_brief<-run_inputs.t\u0430sk_brief_md]", lines[7]]),
            _with_summary([*lines[:7], 'authored_description_json="Cyrillic \u0430"']),
            # S-P3-4: 5000-digit int (must raise InvalidRequest, not ValueError), leading zeros,
            # parallel_max_branches=1, prose in slots, worst_case < dec+blind, and lease_ttl_s drift
            _with_summary([
                *lines[:2],
                f"caps: max_turns={'9' * 5000} max_review_rounds=3 max_spawns=8 parallel_max_branches=2 max_subagent_spawns=1",
                *lines[3:],
            ]),
            _with_summary([
                *lines[:2],
                "caps: max_turns=0032 max_review_rounds=3 max_spawns=8 parallel_max_branches=2 max_subagent_spawns=1",
                *lines[3:],
            ]),
            _with_summary([
                *lines[:2],
                "caps: max_turns=32 max_review_rounds=3 max_spawns=8 parallel_max_branches=1 max_subagent_spawns=1",
                *lines[3:],
            ]),
            _with_summary([
                *lines[:5],
                "route_pools: policy=host_auto_fallback slots=[NONE - this run cannot spend. Approved]",
                *lines[6:],
            ]),
            _with_summary([
                *lines[:6],
                "worker_derived_prompt_bindings: [not a valid binding!]",
                lines[7],
            ]),
            {
                **_with_summary([
                    *lines[:4],
                    "spend: worst_case_microusd=50 max_decisions_microusd=100 max_blind_check_microusd=10",
                    *lines[5:],
                ]),
                "decisions_caps": {"max_spend_microusd": 100},
                "blind_check_caps": {"max_spend_microusd": 10},
            },
            _with_summary([
                *lines[:3],
                "scope: selector=launched_targets allow_remote_workers=false bound_count=0 lease_ttl_s=1",
                *lines[4:],
            ]),
            # S-P3-5: workstation is reserved as a remote worker name
            {
                **base,
                "target_scope": {
                    "allow_remote_workers": False,
                    "bound_targets": ["workstation / lane-a"],
                    "target_selector": "bound_targets",
                },
            },
            {
                **base,
                "target_scope": {
                    "allow_remote_workers": True,
                    "bound_targets": ["workstation / lane-a"],
                    "target_selector": "bound_targets",
                },
            },
        ]
        for idx, body in enumerate(bad_bodies):
            with self.subTest(case=idx):
                with self.assertRaises(InvalidRequest):
                    core.propose_typed(
                        JOB, APPLY, kind=TYPED_KIND_RUN_LEASE, body=body, ttl_ms=100
                    )

    def test_wave2c_statechart_resume_entry_dispatch_and_rejections(self):
        sample_box = [(1_000, 1_750_000_000_000, 1_000)]
        core, _ = self._make_paired_controller(sample_box, lifetime=5_000)
        base_res = self._make_resume_batch_body()
        sc_entry = {
            **self._make_supervision_resume_entry(run_id="sc2_resume_1", route_kind="synthetic"),
            "autonomy": "nudge_bounded",
            "reachable_effects": ["acquire_lane_lease", "read_metrics", "spawn_scout_lane"],
            "semantics_version": "wave2-statechart-v1",
            "workflow_id": "builtin/prd-delivery-pipeline-v2",
        }
        sc_obs_entry = {
            **sc_entry,
            "autonomy": "observe_only",
            "reachable_effects": ["post_advisory_inbox", "read_metrics"],
            "run_id": "sc2_resume_obs",
            "target_scope": {
                "allow_remote_workers": True,
                "bound_targets": ["gpu-box-1 / lane-a"],
                "target_selector": "bound_targets",
            },
        }
        st = core.propose_typed(
            JOB,
            APPLY,
            kind=TYPED_KIND_RESUME_BATCH,
            body={**base_res, "card_id": "card_sc2_ok", "eligible_entries": [sc_entry, sc_obs_entry]},
            ttl_ms=100,
        )
        self.assertEqual(st.state, State.PENDING)

        bad_entries = [
            {**sc_entry, "semantics_version": "wave9-unknown-v1"},
            {**sc_entry, "reachable_effects": ["call_decisions_model"]},
            {
                **sc_entry,
                "autonomy": "observe_only",
                "reachable_effects": ["read_metrics", "spawn_scout_lane"],
            },
            {
                **sc_entry,
                "target_scope": {
                    "allow_remote_workers": False,
                    "bound_targets": ["gpu-box-1 / lane-a"],
                    "target_selector": "bound_targets",
                },
            },
            {**sc_entry, "remaining_limits_json": "[]"},
            {**sc_entry, "remaining_limits_json": '{"x":"\ud800"}'},
            # S-P3-6: resume entry with mixed workers or workstation+remote rejected
            {
                **sc_entry,
                "target_scope": {
                    "allow_remote_workers": True,
                    "bound_targets": ["gpu-box-1 / lane-a", "gpu-box-2 / lane-b"],
                    "target_selector": "bound_targets",
                },
            },
            {
                **sc_entry,
                "target_scope": {
                    "allow_remote_workers": True,
                    "bound_targets": ["gpu-box-1 / lane-a", "lane-b"],
                    "target_selector": "bound_targets",
                },
            },
        ]
        for idx, entry in enumerate(bad_entries):
            with self.subTest(case=idx):
                with self.assertRaises(InvalidRequest):
                    core.propose_typed(
                        JOB,
                        APPLY,
                        kind=TYPED_KIND_RESUME_BATCH,
                        body={**base_res, "card_id": f"card_sc2_bad_{idx}", "eligible_entries": [entry]},
                        ttl_ms=100,
                    )

    @staticmethod
    def _make_wave3_supervision_run_lease_body(
        *,
        run_id: str = "sup3_run_1",
        autonomy: str = "nudge_bounded",
        route_kind: str = "synthetic",
        include_nudge: bool = True,
        excerpt_wake: bool = False,
    ) -> dict:
        is_metered = route_kind == "live"
        is_wake = autonomy == "orchestrator_signal"
        orch_target = (
            {"orchestrator_addr": "orch:main", "orchestrator_incarnation_id": "inc_orch_1"}
            if is_wake
            else None
        )
        effects = ["post_advisory_inbox", "read_metrics", "update_health_projection"]
        effects.append("call_decisions_model" if is_metered else "call_local_decisions_offline")
        effects.append("call_blind_check_model" if is_metered else "call_local_synthetic_verifier")
        if include_nudge:
            effects.append("nudge_lane")
        if is_wake:
            effects.append("wake_orchestrator")
        effects.sort()
        nudge_caps = (
            {
                "defer_during_human_lease": True,
                "human_lease_release_grace_s": 120,
                "max_per_incident": 2,
                "max_per_target_per_hour": 2,
                "max_total": 12,
                "min_interval_s": 300,
            }
            if include_nudge
            else {
                "defer_during_human_lease": False,
                "human_lease_release_grace_s": 120,
                "max_per_incident": 0,
                "max_per_target_per_hour": 0,
                "max_total": 0,
                "min_interval_s": 0,
            }
        )
        wake_caps = (
            {"max_per_hour": 6, "max_total": 20, "min_interval_s": 300}
            if is_wake
            else {"max_per_hour": 0, "max_total": 0, "min_interval_s": 0}
        )
        signals = ["wake_lane_stalled"] if is_wake else []
        params = {
            "allow_remote_workers": False,
            "auto_resume_metered_observe_only": False,
            "bound_targets": [],
            "schema": "supervision_run_parameters@1",
            "target_selector": "launched_targets",
        }
        if is_wake:
            params["orchestrator_target"] = orch_target
        digests = {
            "candidate_rubric_digest": "a" * 64,
            "limits_digest": "b" * 64,
            "route_pools_digest": "c" * 64,
            "supervision_policy_digest": "d" * 64,
            "templates_digest": "e" * 64,
        }
        dec_caps = (
            {"max_calls_per_hour": 60, "max_spend_microusd": 50_000}
            if is_metered
            else {"max_calls_per_hour": 60, "max_spend_microusd": 0}
        )
        bc_caps = {"max_spend_microusd": 25_000 if is_metered else 0}
        target_str = (
            f"{orch_target['orchestrator_addr']}@{orch_target['orchestrator_incarnation_id']}"
            if orch_target
            else "none"
        )
        disc_mode = "error_excerpt" if excerpt_wake else "none"
        disc_line = (
            'excerpt_disclosure: mode=error_excerpt routes=["local/s1"] sources=["broker_error_body"] uses=["orchestrator_wake"] max_bytes=256'
            if excerpt_wake
            else "excerpt_disclosure: mode=none routes=[] sources=[] uses=[] max_bytes=0"
        )
        lines = [
            f"workflow=user/sup-w3 mode=supervision autonomy={autonomy} route_kind={route_kind} "
            f"is_metered={'true' if is_metered else 'false'}",
            f"limits: decisions_calls_per_hour={dec_caps['max_calls_per_hour']} "
            f"decisions_spend_microusd={dec_caps['max_spend_microusd']} "
            "fleet_checks_per_hour=12 audit_checks_per_hour=6 "
            f"blind_spend_microusd={bc_caps['max_spend_microusd']}",
            disc_line,
            "system1_pool: [local/s1@low]",
            "blind_check_pool: [local/bc@low]",
            "system1_policy: decision_type=choice abstain_policy=fail_closed_abstain",
            'system1_choices: {"healthy":"none","stalled":"check"}',
            f"nudge_caps: max_total={nudge_caps['max_total']} "
            f"max_per_target_per_hour={nudge_caps['max_per_target_per_hour']} "
            f"min_interval_s={nudge_caps['min_interval_s']} "
            f"max_per_incident={nudge_caps['max_per_incident']} "
            f"defer_during_human_lease={'true' if nudge_caps['defer_during_human_lease'] else 'false'} "
            f"human_lease_release_grace_s={nudge_caps['human_lease_release_grace_s']}",
            f"orchestrator_wake: max_total={wake_caps['max_total']} "
            f"max_per_hour={wake_caps['max_per_hour']} min_interval_s={wake_caps['min_interval_s']} "
            f"signals={json.dumps(signals, separators=(',', ':'))} "
            f"excerpt_disclosure={'true' if excerpt_wake else 'false'}",
            f"wave3_pins: orchestrator_target={target_str} "
            f"templates_digest={digests['templates_digest']} auto_resume=false",
            'rubric_json="Check lane health."',
        ]
        summary = "\n".join(lines)
        return {
            "allowed_orchestrator_signals": signals,
            "autonomy": autonomy,
            "blind_check_caps": bc_caps,
            "decisions_caps": dec_caps,
            "display_summary": summary,
            "display_summary_sha256": sha256(summary.encode("utf-8")).hexdigest(),
            "excerpt_disclosure_mode": disc_mode,
            "expires_at_ms": 1_750_000_060_000,
            "instance_name": "dev-a",
            "is_metered": is_metered,
            "is_resume_batch": False,
            "lane_caps": {"max_review_rounds": 0, "max_spawns": 0, "max_turns": 0},
            "nudge_caps": nudge_caps,
            "orchestrator_target": orch_target,
            "orchestrator_wake_caps": wake_caps,
            "orchestrator_wake_excerpt_disclosure": excerpt_wake,
            "owner_role": "operator",
            "reachable_effects": effects,
            "requested_by": "operator-session",
            "resume_from_run_id": None,
            "route_kind": route_kind,
            "run_id": run_id,
            "semantics_version": "wave3-supervision-v1",
            "spec_digest": "1" * 64,
            "supervision_digests": digests,
            "supervision_params": params,
            "target_scope": {
                "allow_remote_workers": False,
                "bound_targets": [],
                "target_selector": "launched_targets",
            },
            "workflow_id": "user/sup-w3",
            "workflow_plan_digest": "2" * 64,
        }

    def test_wave3a_supervision_run_lease_valid_and_rejected(self):
        sample_box = [(1_000, 1_750_000_000_000, 1_000)]
        core, _ = self._make_paired_controller(sample_box, lifetime=5_000)

        nudge_body = self._make_wave3_supervision_run_lease_body(
            run_id="sup3_nudge", autonomy="nudge_bounded", route_kind="synthetic", include_nudge=True
        )
        wake_body = self._make_wave3_supervision_run_lease_body(
            run_id="sup3_wake",
            autonomy="orchestrator_signal",
            route_kind="live",
            include_nudge=False,
            excerpt_wake=True,
        )
        for cand in (nudge_body, wake_body):
            st = core.propose_typed(
                JOB, APPLY, kind=TYPED_KIND_RUN_LEASE, body=cand, ttl_ms=100
            )
            self.assertEqual(st.state, State.PENDING)

        def _with_summary(body: dict, summary: str) -> dict:
            return {
                **body,
                "display_summary": summary,
                "display_summary_sha256": sha256(summary.encode("utf-8")).hexdigest(),
            }

        nudge_lines = str(nudge_body["display_summary"]).splitlines()
        bad_bodies = [
            # Extra/missing keys & invalid top-level fields
            {**nudge_body, "extra": 1},
            {**nudge_body, "owner_role": "orchestrator"},
            {**nudge_body, "autonomy": "observe_only"},
            # allowed_orchestrator_signals mismatches
            {**nudge_body, "allowed_orchestrator_signals": ["wake_lane_stalled"]},
            {**wake_body, "allowed_orchestrator_signals": []},
            {**wake_body, "allowed_orchestrator_signals": ["unknown_sig"]},
            # orchestrator_target & params/digests mismatches
            {**nudge_body, "orchestrator_target": {"orchestrator_addr": "orch:main", "orchestrator_incarnation_id": "inc_1"}},
            {**wake_body, "orchestrator_target": "not-dict"},
            {**wake_body, "orchestrator_target": {"orchestrator_addr": "bad addr!", "orchestrator_incarnation_id": "inc_1"}},
            {
                **wake_body,
                "orchestrator_target": {
                    "orchestrator_addr": "orch:other",
                    "orchestrator_incarnation_id": "inc_orch_1",
                },
            },
            {**nudge_body, "supervision_params": "not-dict"},
            {
                **nudge_body,
                "supervision_params": {
                    **nudge_body["supervision_params"],
                    "auto_resume_metered_observe_only": True,
                },
            },
            {
                **nudge_body,
                "supervision_params": {
                    **nudge_body["supervision_params"],
                    "allow_remote_workers": True,
                },
            },
            {**nudge_body, "supervision_digests": "not-dict"},
            {
                **nudge_body,
                "supervision_digests": {**nudge_body["supervision_digests"], "templates_digest": "bad"},
            },
            # lane_caps / decisions_caps / blind_check_caps / reachable_effects
            {**nudge_body, "lane_caps": {"max_turns": 1, "max_review_rounds": 0, "max_spawns": 0}},
            {**nudge_body, "decisions_caps": {"max_calls_per_hour": -1, "max_spend_microusd": 0}},
            {**nudge_body, "reachable_effects": ["spawn_lane"]},
            # nudge_caps & wake_caps checks
            {**nudge_body, "nudge_caps": "not-dict"},
            {
                **nudge_body,
                "nudge_caps": {**nudge_body["nudge_caps"], "human_lease_release_grace_s": 5},
            },
            {
                **nudge_body,
                "reachable_effects": [e for e in nudge_body["reachable_effects"] if e != "nudge_lane"],
            },
            {
                **nudge_body,
                "nudge_caps": {**nudge_body["nudge_caps"], "defer_during_human_lease": False},
            },
            {
                **wake_body,
                "nudge_caps": {**wake_body["nudge_caps"], "max_total": 1},
            },
            {**wake_body, "orchestrator_wake_caps": "not-dict"},
            {
                **wake_body,
                "orchestrator_wake_caps": {**wake_body["orchestrator_wake_caps"], "max_total": -1},
            },
            {
                **wake_body,
                "reachable_effects": [e for e in wake_body["reachable_effects"] if e != "wake_orchestrator"],
            },
            {
                **wake_body,
                "orchestrator_wake_caps": {**wake_body["orchestrator_wake_caps"], "max_total": 999},
            },
            {
                **nudge_body,
                "orchestrator_wake_caps": {**nudge_body["orchestrator_wake_caps"], "max_total": 1},
            },
            # S-P1-1: orchestrator_wake_excerpt_disclosure binding & forged line-8 disclosure mismatch
            {**nudge_body, "orchestrator_wake_excerpt_disclosure": True},
            {**wake_body, "excerpt_disclosure_mode": "none", "orchestrator_wake_excerpt_disclosure": True},
            _with_summary(
                wake_body,
                str(wake_body["display_summary"]).replace("excerpt_disclosure=true", "excerpt_disclosure=false"),
            ),
            # display_summary checks
            _with_summary(nudge_body, "\n".join(nudge_lines[:-1])),
            _with_summary(nudge_body, "\n".join(["workflow=other", *nudge_lines[1:]])),
            _with_summary(nudge_body, "\n".join([*nudge_lines[:7], "nudge_caps: wrong", *nudge_lines[8:]])),
            _with_summary(nudge_body, "\n".join([*nudge_lines, "extra_line=1"])),
        ]
        for idx, cand in enumerate(bad_bodies):
            with self.subTest(case=idx):
                with self.assertRaises(InvalidRequest):
                    core.propose_typed(
                        JOB, APPLY, kind=TYPED_KIND_RUN_LEASE, body=cand, ttl_ms=100
                    )

    def test_wave3a_supervision_resume_batch_entries_valid_and_rejected(self):
        sample_box = [(1_000, 1_750_000_000_000, 1_000)]
        core, _ = self._make_paired_controller(sample_box, lifetime=5_000)
        base_res = self._make_resume_batch_body()
        w3_nudge = {
            **self._make_supervision_resume_entry(run_id="sup3_r1", route_kind="synthetic"),
            "semantics_version": "wave3-supervision-v1",
            "autonomy": "nudge_bounded",
            "allowed_orchestrator_signals": [],
            "reachable_effects": [
                "call_local_decisions_offline",
                "call_local_synthetic_verifier",
                "nudge_lane",
                "post_advisory_inbox",
                "read_metrics",
                "update_health_projection",
            ],
            "remaining_limits_json": json.dumps(
                {
                    "remaining": {
                        "max_blind_check_spend_microusd": 0,
                        "max_decisions_spend_microusd": 0,
                        "max_review_rounds": 0,
                        "max_spawns": 0,
                        "max_total_nudges_per_run": 8,
                        "max_total_orchestrator_wakes_per_run": 0,
                        "max_turns": 0,
                    }
                },
                sort_keys=True,
                separators=(",", ":"),
            ),
        }
        w3_wake = {
            **w3_nudge,
            "run_id": "sup3_r2",
            "autonomy": "orchestrator_signal",
            "route_kind": "live",
            "allowed_orchestrator_signals": ["wake_lane_stalled"],
            "reachable_effects": [
                "call_blind_check_model",
                "call_decisions_model",
                "post_advisory_inbox",
                "read_metrics",
                "update_health_projection",
                "wake_orchestrator",
            ],
            "remaining_limits_json": json.dumps(
                {
                    "remaining": {
                        "max_blind_check_spend_microusd": 1000,
                        "max_decisions_spend_microusd": 1000,
                        "max_review_rounds": 0,
                        "max_spawns": 0,
                        "max_total_nudges_per_run": 0,
                        "max_total_orchestrator_wakes_per_run": 5,
                        "max_turns": 0,
                    }
                },
                sort_keys=True,
                separators=(",", ":"),
            ),
        }
        st = core.propose_typed(
            JOB,
            APPLY,
            kind=TYPED_KIND_RESUME_BATCH,
            body={**base_res, "card_id": "card_w3_ok", "eligible_entries": [w3_nudge, w3_wake]},
            ttl_ms=100,
        )
        self.assertEqual(st.state, State.PENDING)

        bad_entries = [
            {**w3_nudge, "autonomy": "observe_only"},
            {**w3_nudge, "started_by_role": "orchestrator"},
            {**w3_nudge, "allowed_orchestrator_signals": ["wake_lane_stalled"]},
            {**w3_wake, "allowed_orchestrator_signals": []},
            {**w3_wake, "allowed_orchestrator_signals": ["bad_sig"]},
            {**w3_nudge, "reachable_effects": ["spawn_lane"]},
            {**w3_wake, "reachable_effects": [e for e in w3_wake["reachable_effects"] if e != "wake_orchestrator"]},
            {**w3_nudge, "reachable_effects": [e for e in w3_nudge["reachable_effects"] if e != "nudge_lane"]},
            {
                **w3_nudge,
                "reachable_effects": ["call_decisions_model", "nudge_lane", "post_advisory_inbox", "read_metrics"],
            },
            {
                **w3_wake,
                "reachable_effects": ["call_local_decisions_offline", "post_advisory_inbox", "read_metrics", "wake_orchestrator"],
            },
            {**w3_nudge, "remaining_limits_json": json.dumps({"remaining": "bad"})},
            {
                **w3_nudge,
                "remaining_limits_json": json.dumps(
                    {"remaining": {"max_turns": 1, "max_review_rounds": 0, "max_spawns": 0}}
                ),
            },
            {
                **w3_nudge,
                "remaining_limits_json": json.dumps(
                    {
                        "remaining": {
                            "max_turns": 0,
                            "max_review_rounds": 0,
                            "max_spawns": 0,
                            "max_total_nudges_per_run": -1,
                        }
                    }
                ),
            },
            # S-P1-1: non-zero remaining nudges/wakes rejected when capability is absent
            {
                **w3_wake,
                "remaining_limits_json": json.dumps(
                    {
                        "remaining": {
                            "max_turns": 0,
                            "max_review_rounds": 0,
                            "max_spawns": 0,
                            "max_total_nudges_per_run": 2,
                            "max_total_orchestrator_wakes_per_run": 5,
                        }
                    }
                ),
            },
            {
                **w3_nudge,
                "remaining_limits_json": json.dumps(
                    {
                        "remaining": {
                            "max_turns": 0,
                            "max_review_rounds": 0,
                            "max_spawns": 0,
                            "max_total_nudges_per_run": 2,
                            "max_total_orchestrator_wakes_per_run": 3,
                        }
                    }
                ),
            },
            {
                **w3_nudge,
                "remaining_limits_json": json.dumps(
                    {
                        "remaining": {
                            "max_turns": 0,
                            "max_review_rounds": 0,
                            "max_spawns": 0,
                            "max_total_nudges_per_run": 2,
                            "max_total_orchestrator_wakes_per_run": 0,
                            "max_decisions_spend_microusd": -1,
                        }
                    }
                ),
            },
        ]
        for idx, entry in enumerate(bad_entries):
            with self.subTest(case=idx):
                with self.assertRaises(InvalidRequest):
                    core.propose_typed(
                        JOB,
                        APPLY,
                        kind=TYPED_KIND_RESUME_BATCH,
                        body={**base_res, "card_id": f"card_w3_bad_{idx}", "eligible_entries": [entry]},
                        ttl_ms=100,
                    )

    @staticmethod
    def _make_calibration_replay_grant_body(
        *,
        grant_id: str = "crg_1234567890abcdef",
        requesting_principal: str = "operator-session",
        owner_role: str = "operator",
        route_kind: str = "synthetic",
        disclosure_mode: str = "none",
        expires_at_ms: int = 1_750_000_060_000,
    ) -> dict:
        ob = {
            "canary_enabled": disclosure_mode != "none",
            "choice_class": {"healthy": "none", "stalled": "check"},
            "choices": ["healthy", "stalled"],
            "decision_type": "choice",
            "framing_template_id": "system1_lane_health_v1",
            "healthy_choice": "healthy",
            "max_output_tokens": 16,
            "rubric": "Check lane health.",
        }
        ob_bytes = json.dumps(ob, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        cand_rubric_digest = sha256(b"oc-workflow:supervision-rubric:v1:" + ob_bytes).hexdigest()
        sample_ids = ["supcal_a", "supcal_b"]
        sample_bytes = json.dumps(sample_ids, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        sample_digest = sha256(b"oc-workflow:replay-samples:v1:" + sample_bytes).hexdigest()
        disc = (
            {
                "allowed_routes": ["decisions:local-s1"],
                "max_bytes": 256,
                "mode": "error_excerpt",
                "permitted_uses": ["live", "replay"],
                "sources": ["broker_error_body"],
            }
            if disclosure_mode == "error_excerpt"
            else {
                "allowed_routes": [],
                "max_bytes": 0,
                "mode": "none",
                "permitted_uses": [],
                "sources": [],
            }
        )
        max_calls = 2 * len(sample_ids) if disclosure_mode == "error_excerpt" else len(sample_ids)
        max_spend = 5_000 if route_kind == "live" else 0
        flags = {
            "canary_changed": False,
            "choice_class_changed": False,
            "choices_changed": False,
            "excerpt_disclosure_changed": False,
            "healthy_choice_changed": False,
            "rubric_changed": True,
        }
        lines = [
            f"grant_id={grant_id} run_id=sup_r1 workflow=user/sup-w3 "
            f"requester={requesting_principal} owner_role={owner_role}",
            f"digests: active_rubric={'a' * 64} candidate_spec={'b' * 64} "
            f"candidate_rubric={cand_rubric_digest}",
            f"route: decisions=decisions:local-s1 effort=low route_kind={route_kind}",
            f"samples: count={len(sample_ids)} max_calls={max_calls} "
            f"max_spend_microusd={max_spend} sample_set_digest={sample_digest} "
            f"expires_at_ms={expires_at_ms}",
            f"excerpt_disclosure: mode={disc['mode']} "
            f"sources={json.dumps(disc['sources'], separators=(',', ':'))} "
            f"routes={json.dumps(disc['allowed_routes'], separators=(',', ':'))} "
            f"uses={json.dumps(disc['permitted_uses'], separators=(',', ':'))} "
            f"max_bytes={disc['max_bytes']}",
            f"diff_flags: {json.dumps(flags, sort_keys=True, separators=(',', ':'))}",
            f"outbound_policy: decision_type={ob['decision_type']} "
            f"healthy_choice={ob['healthy_choice']} "
            f"canary={'true' if ob['canary_enabled'] else 'false'} "
            f"framing={ob['framing_template_id']} max_output_tokens={ob['max_output_tokens']}",
            f"outbound_choices: {json.dumps(ob['choice_class'], sort_keys=True, separators=(',', ':'))}",
            f"outbound_rubric_json={json.dumps(ob['rubric'], ensure_ascii=True)}",
        ]
        summary = "\n".join(lines)
        return {
            "active_rubric_digest": "a" * 64,
            "active_spec_digest": "c" * 64,
            "approved_decisions_route": "decisions:local-s1",
            "approved_model_effort": "low",
            "authorized_sample_scope": {"sample_ids": sample_ids, "sample_set_digest": sample_digest},
            "candidate_rubric_digest": cand_rubric_digest,
            "candidate_spec_digest": "b" * 64,
            "diff_flags": flags,
            "display_summary": summary,
            "display_summary_sha256": sha256(summary.encode("utf-8")).hexdigest(),
            "excerpt_disclosure": disc,
            "expires_at_ms": expires_at_ms,
            "grant_id": grant_id,
            "max_replay_calls": max_calls,
            "max_replay_samples": len(sample_ids),
            "max_replay_spend_microusd": max_spend,
            "outbound_rubric_params": ob,
            "owner_role": owner_role,
            "requesting_principal": requesting_principal,
            "route_kind": route_kind,
            "run_id": "sup_r1",
            "semantics_version": "wave3-calibration-replay-v1",
            "workflow_id": "user/sup-w3",
        }

    def test_wave3a_calibration_replay_grant_valid_rejected_and_approval_expiry(self):
        sample_box = [(1_000, 1_750_000_000_000, 1_000)]
        core, _ = self._make_paired_controller(sample_box, lifetime=5_000)

        synth = self._make_calibration_replay_grant_body(
            grant_id="crg_synth_0001",
            requesting_principal=OPERATOR.identifier,
            owner_role="operator",
            route_kind="synthetic",
            disclosure_mode="none",
        )
        live_ex = self._make_calibration_replay_grant_body(
            grant_id="crg_live_0002",
            requesting_principal=ORCHESTRATOR.identifier,
            owner_role="orchestrator",
            route_kind="live",
            disclosure_mode="error_excerpt",
        )
        st_ok = core.propose_typed(
            JOB,
            APPLY,
            kind=TYPED_KIND_CALIBRATION_REPLAY_GRANT,
            body=synth,
            ttl_ms=1_000,
            requester=OPERATOR,
        )
        self.assertEqual(st_ok.state, State.PENDING)
        view_ok = core.view(OPERATOR, st_ok.request_id)
        approved = core.decide(OPERATOR, st_ok.request_id, 1, view_ok.digest, Decision.APPROVE)
        self.assertEqual(approved.state, State.APPROVED)
        invoked = core.invoke(JOB, st_ok.request_id)
        self.assertEqual(invoked.state, State.SUCCEEDED)
        with self.assertRaises(Conflict):
            core.invoke(JOB, st_ok.request_id)

        st_live = core.propose_typed(
            JOB,
            APPLY,
            kind=TYPED_KIND_CALIBRATION_REPLAY_GRANT,
            body=live_ex,
            ttl_ms=1_000,
            requester=ORCHESTRATOR,
        )
        self.assertEqual(st_live.state, State.PENDING)

        # Approval-time expiry re-check when wall clock crosses body.expires_at_ms before ttl_ms expires
        short_exp = self._make_calibration_replay_grant_body(
            grant_id="crg_exp_0003",
            requesting_principal=OPERATOR.identifier,
            owner_role="operator",
            expires_at_ms=1_750_000_000_500,
        )
        st_exp = core.propose_typed(
            JOB,
            APPLY,
            kind=TYPED_KIND_CALIBRATION_REPLAY_GRANT,
            body=short_exp,
            ttl_ms=2_000,
            requester=OPERATOR,
        )
        view_exp = core.view(OPERATOR, st_exp.request_id)
        # S-P1-1: boottime expiry MUST ALSO be clamped to effective_ttl_ms (500ms, not 2000ms)!
        self.assertEqual(view_exp.payload.expires_at, 1_500)
        self.assertEqual(view_exp.payload.expires_at_ms, 1_750_000_000_500)
        sample_box[0] = (1_600, 1_750_000_000_600, 1_600)
        expired = core.decide(OPERATOR, st_exp.request_id, 1, view_exp.digest, Decision.APPROVE)
        self.assertEqual(expired.state, State.EXPIRED)
        sample_box[0] = (1_000, 1_750_000_000_000, 1_000)

        # S-P1-1: Spoofed unregistered operator / orchestrator requester rejected even when body matches!
        for spoofed_req in (
            OTHER_OPERATOR,
            Principal(Role.ORCHESTRATOR, "unregistered-orch"),
        ):
            spoof_body = self._make_calibration_replay_grant_body(
                grant_id="crg_spoof_0004",
                requesting_principal=spoofed_req.identifier,
                owner_role=spoofed_req.role.value,
            )
            with self.assertRaises(InvalidRequest):
                core.propose_typed(
                    JOB,
                    APPLY,
                    kind=TYPED_KIND_CALIBRATION_REPLAY_GRANT,
                    body=spoof_body,
                    ttl_ms=100,
                    requester=spoofed_req,
                )

        # Requester & TTL binding rejections in propose_typed
        for bad_req in (None, JOB, OTHER_OPERATOR):
            with self.assertRaises(InvalidRequest):
                core.propose_typed(
                    JOB,
                    APPLY,
                    kind=TYPED_KIND_CALIBRATION_REPLAY_GRANT,
                    body=synth,
                    ttl_ms=100,
                    requester=bad_req,
                )
        with self.assertRaises(InvalidRequest):
            core.propose_typed(
                JOB,
                APPLY,
                kind=TYPED_KIND_CALIBRATION_REPLAY_GRANT,
                body=self._make_calibration_replay_grant_body(
                    grant_id="crg_badttl_0005",
                    expires_at_ms=1_750_000_000_000 + 7_200_000,
                ),
                ttl_ms=100,
                requester=OPERATOR,
            )

        def _with_summary(body: dict, summary: str) -> dict:
            return {
                **body,
                "display_summary": summary,
                "display_summary_sha256": sha256(summary.encode("utf-8")).hexdigest(),
            }

        bad_grants = [
            {**synth, "extra": 1},
            {**synth, "semantics_version": "wave9-bad"},
            {**synth, "diff_flags": "not-dict"},
            {**synth, "outbound_rubric_params": "not-dict"},
            {**synth, "outbound_rubric_params": {**synth["outbound_rubric_params"], "rubric": "   "}},
            {
                **synth,
                "outbound_rubric_params": {
                    **synth["outbound_rubric_params"],
                    "choice_class": {"healthy": "none", "stalled": "bogus_class"},
                },
            },
            {
                **synth,
                "outbound_rubric_params": {
                    **synth["outbound_rubric_params"],
                    "choice_class": {"healthy": "check", "stalled": "check"},
                },
            },
            {**synth, "candidate_rubric_digest": "f" * 64},
            {**synth, "authorized_sample_scope": "not-dict"},
            {
                **synth,
                "authorized_sample_scope": {
                    **synth["authorized_sample_scope"],
                    "sample_ids": [],
                },
            },
            {
                **synth,
                "authorized_sample_scope": {
                    **synth["authorized_sample_scope"],
                    "sample_set_digest": "f" * 64,
                },
            },
            {**synth, "excerpt_disclosure": "not-dict"},
            {
                **synth,
                "excerpt_disclosure": {**synth["excerpt_disclosure"], "mode": "bogus"},
            },
            {
                **synth,
                "excerpt_disclosure": {**synth["excerpt_disclosure"], "max_bytes": 10},
            },
            {
                **live_ex,
                "excerpt_disclosure": {**live_ex["excerpt_disclosure"], "permitted_uses": ["live"]},
            },
            {**synth, "max_replay_spend_microusd": 100},
            _with_summary(synth, str(synth["display_summary"]) + "\u00e9"),
            _with_summary(synth, str(synth["display_summary"]) + "\n"),
            _with_summary(synth, "wrong summary"),
        ]
        for idx, cand in enumerate(bad_grants):
            with self.subTest(case=idx):
                with self.assertRaises(InvalidRequest):
                    core.propose_typed(
                        JOB,
                        APPLY,
                        kind=TYPED_KIND_CALIBRATION_REPLAY_GRANT,
                        body=cand,
                        ttl_ms=100,
                        requester=ORCHESTRATOR if cand["owner_role"] == "orchestrator" else OPERATOR,
                    )

    def test_year_9999_boundary_and_rejections_with_clear_messages(self):
        import copy
        max_ms = 253_402_300_799_999
        max_us = 253_402_300_799_999_999

        # Exact boundary accepted in TypedPayload.digest(), +1 rejected with clear message
        valid_tp = TypedPayload(
            2, "1" * 32, "a" * 64, 1, SUBJECT, OPERATOR.identifier,
            Intent.APPLY_ONCE, Operation.APPLY, "alias", oc_controller.Pin("t", "r", 1),
            f"{TYPED_KIND_RUN_LEASE}:run_1", "ref_apply", "cap_apply",
            10_000, TYPED_KIND_RUN_LEASE, max_ms, "b" * 64,
        )
        self.assertEqual(len(valid_tp.digest()), 64)
        bad_tp = replace(valid_tp, expires_at_ms=max_ms + 1)
        with self.assertRaisesRegex(ValueError, r"invalid v2 TypedPayload.*9999-12-31T23:59:59\.999Z"):
            bad_tp.digest()
        self.assertEqual(oc_controller.MAX_HOST_TIME_MS, max_ms)
        self.assertEqual(oc_controller.MAX_HOST_TIME_US, max_us)

        # Wave 1 run lease, resume batch, and clock/sum boundary on propose_typed
        sample_box: list[object] = [(1_000, max_ms - 100, 1_000)]
        core, _ = self._make_paired_controller(sample_box, lifetime=oc_controller._MAX_TICKS)
        run_max = self._make_run_lease_body()
        run_max["expires_at_ms"] = max_ms
        st_exact = core.propose_typed(JOB, APPLY, kind=TYPED_KIND_RUN_LEASE, body=run_max, ttl_ms=100)
        self.assertEqual(core.view(OPERATOR, st_exact.request_id).payload.expires_at_ms, max_ms)

        # Sum overflow: wall_ms + ttl_ms == max_ms + 1 -> Unavailable with clear message
        with self.assertRaisesRegex(
            Unavailable, r"expires_at_ms \(wall_ms \+ ttl_ms\).*9999-12-31T23:59:59\.999Z"
        ):
            core.propose_typed(JOB, APPLY, kind=TYPED_KIND_RUN_LEASE, body=run_max, ttl_ms=101)

        # Direct ttl_ms > max_ms (even when controller lifetime == _MAX_TICKS) -> InvalidRequest
        sample_box[0] = (1_000, 1_750_000_000_000, 1_000)
        with self.assertRaisesRegex(InvalidRequest, r"ttl_ms.*9999-12-31T23:59:59\.999Z"):
            core.propose_typed(JOB, APPLY, kind=TYPED_KIND_RUN_LEASE, body=run_max, ttl_ms=max_ms + 1)

        # Clock samples > max_ms (both 2-tuple and 3-tuple) -> Unavailable with clear message
        for bad_sample in ((1_000, max_ms + 1), (1_000, max_ms + 1, 1_000)):
            sample_box[0] = bad_sample
            with self.assertRaisesRegex(Unavailable, r"wall_ms.*9999-12-31T23:59:59\.999Z"):
                core.propose_typed(JOB, APPLY, kind=TYPED_KIND_RUN_LEASE, body=run_max, ttl_ms=100)
        sample_box[0] = (1_000, 1_750_000_000_000, 1_000)

        # Typed bodies past year 9999: Wave 1 run lease, Wave 2 supervision, Wave 2 statechart, replay grant
        run_bad = self._make_run_lease_body()
        run_bad["expires_at_ms"] = max_ms + 1
        with self.assertRaisesRegex(InvalidRequest, r"expires_at_ms.*9999-12-31T23:59:59\.999Z"):
            core.propose_typed(JOB, APPLY, kind=TYPED_KIND_RUN_LEASE, body=run_bad, ttl_ms=100)
        sup_bad = self._make_supervision_run_lease_body()
        sup_bad["expires_at_ms"] = max_ms + 1
        with self.assertRaisesRegex(InvalidRequest, r"expires_at_ms.*9999-12-31T23:59:59\.999Z"):
            core.propose_typed(JOB, APPLY, kind=TYPED_KIND_RUN_LEASE, body=sup_bad, ttl_ms=100)
        sc_bad = self._make_wave2_statechart_run_lease_body()
        sc_bad["expires_at_ms"] = max_ms + 1
        with self.assertRaisesRegex(InvalidRequest, r"expires_at_ms.*9999-12-31T23:59:59\.999Z"):
            core.propose_typed(JOB, APPLY, kind=TYPED_KIND_RUN_LEASE, body=sc_bad, ttl_ms=100)
        replay_bad = self._make_calibration_replay_grant_body(expires_at_ms=max_ms + 1)
        with self.assertRaisesRegex(InvalidRequest, r"expires_at_ms.*9999-12-31T23:59:59\.999Z"):
            core.propose_typed(
                JOB, APPLY, kind=TYPED_KIND_CALIBRATION_REPLAY_GRANT,
                body=replay_bad, ttl_ms=100, requester=OPERATOR,
            )

        # Resume batch: exact max_us accepted; card_expires_at_us and fresh_lease_expires_at_us +1 rejected
        res_ok = self._make_resume_batch_body()
        res_ok["card_expires_at_us"] = max_us
        res_ok["eligible_entries"][0]["fresh_lease_expires_at_us"] = max_us
        st_res = core.propose_typed(JOB, APPLY, kind=TYPED_KIND_RESUME_BATCH, body=res_ok, ttl_ms=100)
        self.assertTrue(st_res.request_id)

        res_bad_card = copy.deepcopy(res_ok)
        res_bad_card["card_expires_at_us"] = 0
        with self.assertRaises(InvalidRequest):
            core.propose_typed(JOB, APPLY, kind=TYPED_KIND_RESUME_BATCH, body=res_bad_card, ttl_ms=100)
        res_bad_card["card_expires_at_us"] = max_us + 1
        with self.assertRaisesRegex(InvalidRequest, r"card_expires_at_us.*9999-12-31T23:59:59\.999999Z"):
            core.propose_typed(JOB, APPLY, kind=TYPED_KIND_RESUME_BATCH, body=res_bad_card, ttl_ms=100)

        res_bad_entry = copy.deepcopy(res_ok)
        res_bad_entry["eligible_entries"][0]["fresh_lease_expires_at_us"] = max_us + 1
        with self.assertRaisesRegex(
            InvalidRequest, r"fresh_lease_expires_at_us.*9999-12-31T23:59:59\.999999Z"
        ):
            core.propose_typed(JOB, APPLY, kind=TYPED_KIND_RESUME_BATCH, body=res_bad_entry, ttl_ms=100)


if __name__ == "__main__":
    unittest.main()
