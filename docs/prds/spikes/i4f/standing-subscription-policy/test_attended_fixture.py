"""Focused scratch tests. From the repo root, add . and tests to PYTHONPATH."""

from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
import threading
import unittest
from unittest.mock import Mock, patch

import test_standing_policy as baseline
from oc_providers.standing_policy_records import PolicyError

from attended_fixture import AttendedFixture, Outcome, Phase, ScratchAuthority, Target, render_target

_QUALIFIED_FULL = "qualified/full"
_QUALIFIED_MINI = "qualified/mini"
_TIMEOUT = 3


class AttendedTests(unittest.TestCase):
    def setUp(self):
        policy = baseline.StandingPolicyTests()
        with patch.object(baseline, "FakeContinuity", ScratchAuthority):
            policy.setUp()
        self.addCleanup(policy.doCleanups)
        policy.provision()
        self.policy = policy
        self.authority = policy.continuity
        self.rule = policy.rule()
        self.target = Target(self.rule.kind, self.rule.label, self.rule.placement)

    def fixture(self):
        return AttendedFixture(self.policy.restart(), self.authority)

    def assert_denied(self, operation, *args, **kwargs):
        with self.assertRaises(PolicyError):
            operation(*args, **kwargs)

    def assert_held(self, fixture):
        self.assertIsNotNone(self.authority.active)
        effect = Mock()
        self.assert_denied(fixture.use, self.policy.request(self.rule), effect)
        effect.assert_not_called()

    def lose_at(self, point, *, disappear=True):
        def hook(observed):
            if observed == point:
                self.authority.lose(self.authority.active.foreground)
                if disappear:
                    raise OSError("injected foreground loss")
        self.authority.hook = hook

    def cancelled_publication(self, point="before_finish"):
        fixture = self.fixture()
        self.lose_at(point)
        self.assert_denied(fixture.begin_cancelled_publication_scenario, self.rule)
        self.authority.hook = baseline.no_op
        self.assert_held(fixture)
        return fixture

    def assert_removed(self):
        snapshot = self.fixture().inspect()
        self.assertNotIn(self.rule.key, {rule.key for rule in snapshot.rules})

    def test_exact_removal_without_current_configuration_preserves_other_placement(self):
        sibling = replace(self.rule, placement=_QUALIFIED_MINI)
        self.policy.observe_rule(sibling)
        self.policy.approve(self.rule, sibling)
        fixture = self.fixture()
        self.policy.config_file.unlink()
        prompt = Mock(return_value=True)
        with patch.object(self.policy.observations, "config", side_effect=AssertionError("unexpected observation")):
            self.assertIs(fixture.revoke(self.target, prompt), Outcome.REVOKED)
        self.assertEqual(fixture.inspect().rules, (sibling,))
        prompt.assert_called_once()
        self.assertIn(_QUALIFIED_FULL, prompt.call_args.args[0])
        self.assertNotIn(_QUALIFIED_MINI, prompt.call_args.args[0])
        self.assertIn("cannot restore", prompt.call_args.args[0])
        self.assertIs(fixture.revoke(self.target, prompt), Outcome.ABSENT)
        prompt.assert_called_once()

    def test_named_context_is_excluded_without_mutation(self):
        self.policy.configure(baseline.OPENAI_CONFIG + baseline.NAMED)
        rule = self.policy.rule()
        self.policy.approve(rule)
        fixture = self.fixture()
        prompt = Mock()
        self.assertIs(fixture.revoke(self.target, prompt), Outcome.ABSENT)
        self.assertEqual(fixture.inspect().rules, (rule,))
        prompt.assert_not_called()
        self.assertIsNone(self.authority.active)

    def test_missing_placement_and_preassent_cancellation_are_noops(self):
        self.policy.approve(self.rule)
        fixture = self.fixture()
        original = fixture.inspect()
        prompt = Mock(return_value=False)
        bad_target = replace(self.target, placement="")
        self.assert_denied(fixture.revoke, bad_target, prompt)
        prompt.assert_not_called()
        self.assertIs(fixture.revoke(self.target, prompt), Outcome.ABORTED)
        self.assertEqual(fixture.inspect(), original)
        self.assertIsNone(self.authority.active)

    def test_stale_confirmation_cannot_create_a_second_operation(self):
        self.policy.approve(self.rule)
        fixture = self.fixture()

        def competing_confirmation(_):
            self.assertIs(fixture.revoke(self.target, Mock(return_value=True)), Outcome.REVOKED)
            return True

        self.assert_denied(fixture.revoke, self.target, competing_confirmation)
        self.assertEqual(self.authority.sequence, 1)
        self.assert_removed()

    def test_posthold_owner_loss_fences_delayed_prepare_after_recovery(self):
        self.policy.approve(self.rule)
        fixture = self.fixture()
        original = fixture.inspect()
        for point in ("hold_created", "before_prefix"):
            with self.subTest(point=point):
                self.lose_at(point, disappear=False)
                self.assert_denied(fixture.revoke, self.target, Mock(return_value=True))
                hold = self.authority.active
                self.assertIsNone(hold.first)
                self.assertEqual(fixture.inspect(), original)
                self.assert_held(fixture)
                self.authority.hook = baseline.no_op
                restarted = self.fixture()
                self.assertIs(restarted.recover(Mock()), Outcome.ABORTED)
                with self.authority.window(fixture.binding, self.authority.clock() + _TIMEOUT):
                    self.assert_denied(fixture._prepare, hold, Phase.FIRST, hold.foreground)
                self.assertEqual(fixture.inspect(), original)

    def test_stale_release_cannot_clear_new_hold_at_same_base(self):
        self.policy.approve(self.rule)
        fixture = self.fixture()
        self.lose_at("hold_created")
        prompt = Mock(return_value=True)
        with self.assertRaises(OSError):
            fixture.revoke(self.target, prompt)
        stale = self.authority.active
        self.authority.hook = baseline.no_op
        self.assertIs(fixture.recover(Mock()), Outcome.ABORTED)
        snapshot = fixture.inspect()
        deadline = self.authority.clock() + _TIMEOUT
        foreground = self.authority.register(stale.foreground.proposal, deadline)
        self.authority.attest(foreground)
        with self.authority.window(fixture.binding, deadline):
            newer = self.authority.create_hold(fixture.binding, snapshot, foreground)
            self.assert_denied(self.authority.create_hold, fixture.binding, snapshot, foreground)
            self.assert_denied(self.authority.release, stale, None, Outcome.ABORTED)
            self.assertEqual(self.authority.active, newer)

    def test_expired_foreground_or_writer_cannot_begin_prefix(self):
        self.policy.approve(self.rule)
        fixture = self.fixture()
        clock = Mock(return_value=100)
        self.authority.clock = clock

        def late_assent(_):
            clock.return_value += 31
            return True

        self.assert_denied(fixture.revoke, self.target, late_assent)
        self.assertIsNone(self.authority.active)

        def expire_writer(point):
            if point == "before_prefix":
                clock.return_value += 31

        self.authority.hook = expire_writer
        self.assert_denied(fixture.revoke, self.target, Mock(return_value=True))
        self.assertIsNone(self.authority.active.first)
        self.assertIsNone(self.authority.current.pending)

    def test_cancellation_with_recorded_revoke_prefix_finishes_exact_subtraction(self):
        self.policy.approve(self.rule)
        fixture = self.fixture()
        self.lose_at("prefix")
        self.assert_denied(fixture.revoke, self.target, Mock(return_value=True))
        self.assertIsNotNone(self.authority.active.first)
        self.authority.hook = baseline.no_op
        self.assert_held(fixture)
        prompt = Mock()
        self.assertIs(self.fixture().recover(prompt), Outcome.REVOKED)
        prompt.assert_not_called()
        self.assert_removed()
        self.assertFalse(self.authority._accepts)

    def test_accepted_publication_recovery_keeps_deny_during_successor_prompt(self):
        fixture = self.cancelled_publication()
        stale_hold = self.authority.active
        sibling_writer = Mock()

        def prompt(_):
            self.assertEqual(fixture.inspect().rules, (self.rule,))
            self.assert_held(self.fixture())
            self.assert_denied(fixture.revoke, self.target, sibling_writer)
            with self.authority.window(fixture.binding, self.authority.clock() + _TIMEOUT, allow_held=True):
                self.assert_denied(self.authority.release, stale_hold, None, Outcome.ABORTED)
            return True

        self.assertIs(self.fixture().recover(prompt), Outcome.REMOVED)
        sibling_writer.assert_not_called()
        hold = self.authority.terminal.hold
        self.assertEqual(hold.first_result.transaction, hold.first)
        self.assertEqual(hold.successor.proposal.base, hold.first_result.head)
        self.assert_removed()

    def test_stale_successor_assent_cannot_rebind_or_release(self):
        fixture = self.cancelled_publication()
        attempt = self.authority.active.reference

        def prompt(_):
            self.assertIs(self.fixture().recover(Mock(return_value=True)), Outcome.REMOVED)
            return True

        self.assert_denied(fixture.recover, prompt)
        self.assertIs(self.fixture().recover(Mock(), attempt=attempt), Outcome.REMOVED)
        self.assertEqual(len(self.authority._accepts), 2)
        self.assert_removed()

    def test_lost_successor_prefix_or_completion_recovers_only_successor(self):
        for failure in ("prefix", "finished"):
            with self.subTest(failure=failure):
                fixture = self.cancelled_publication()

                def prompt(_, point=failure):
                    self.authority.hook = self.policy.crash(point)
                    return True

                self.assert_denied(fixture.recover, prompt)
                self.authority.hook = baseline.no_op
                successor = self.authority.active.successor
                first = self.authority.active.first_result
                self.assertIsNotNone(successor)
                self.assert_held(fixture)
                restarted = self.fixture()
                with patch.object(restarted.store, "recover", wraps=restarted.store.recover) as recover:
                    self.assertIs(restarted.recover(Mock()), Outcome.REMOVED)
                recover.assert_called_once_with(successor)
                self.assertEqual(self.authority.terminal.hold.first_result, first)
                self.assertEqual(self.authority.terminal.completion.transaction, successor)
                self.assert_removed()

    def test_lost_first_prefix_recovers_without_acceptance_or_successor(self):
        self.cancelled_publication("prefix")
        first = self.authority.active.first
        self.assertIsNotNone(first)
        prompt = Mock()
        self.assertIs(self.fixture().recover(prompt), Outcome.REMOVED)
        prompt.assert_not_called()
        self.assertEqual(self.authority.terminal.completion.transaction, first)
        self.assertIsNone(self.authority.terminal.hold.successor)
        self.assertFalse(self.authority._accepts)
        self.assert_removed()

    def test_lost_first_completion_links_successor_to_exact_terminal_head(self):
        self.cancelled_publication("finished")
        first = self.authority.current.completion
        self.assertIsNotNone(first)
        self.assertIs(self.fixture().recover(Mock(return_value=True)), Outcome.REMOVED)
        self.assertEqual(self.authority.terminal.hold.first_result, first)
        self.assertEqual(self.authority.terminal.hold.successor.proposal.base, first.head)

    def test_lost_release_returns_durable_outcome_without_v2_retry(self):
        fixture = self.cancelled_publication()
        self.authority.hook = self.policy.crash("hold_released")
        attempt = self.authority.active.reference
        prompt = Mock(return_value=True)
        with self.assertRaises(OSError):
            fixture.recover(prompt)
        self.authority.hook = baseline.no_op
        self.assertIsNone(self.authority.active)
        restarted = self.fixture()
        with patch.object(restarted.store, "recover", side_effect=AssertionError("unexpected recovery")):
            self.assertIs(restarted.recover(Mock(), attempt=attempt), Outcome.REMOVED)
        self.assert_removed()

    def test_unknown_first_binding_retains_hold(self):
        fixture = self.cancelled_publication()
        self.authority.current = replace(self.authority.current, pending=None)
        self.assert_denied(fixture.recover, Mock())
        self.assert_held(fixture)

    def test_use_first_finishes_before_hold_commit(self):
        self.policy.approve(self.rule)
        fixture = self.fixture()
        entered = threading.Event()
        release = threading.Event()
        started_writer = threading.Event()
        events = []

        def effect():
            entered.set()
            self.assertTrue(release.wait(_TIMEOUT))
            events.append("effect")

        def record(point):
            if point == "hold_created":
                events.append("hold")

        def revoke():
            started_writer.set()
            return fixture.revoke(self.target, Mock(return_value=True))

        self.authority.hook = record
        with ThreadPoolExecutor(max_workers=2) as pool:
            reader = pool.submit(fixture.use, self.policy.request(self.rule), effect)
            try:
                self.assertTrue(entered.wait(_TIMEOUT))
                writer = pool.submit(revoke)
                self.assertTrue(started_writer.wait(_TIMEOUT))
                self.assertIsNone(self.authority.active)
            finally:
                release.set()
            reader.result(timeout=_TIMEOUT)
            self.assertIs(writer.result(timeout=_TIMEOUT), Outcome.REVOKED)
        self.assertEqual(events, ["effect", "hold"])

    def test_hold_first_refuses_a_reader_that_cached_no_hold(self):
        fixture = self.fixture()
        with self.authority.outer:
            self.assertIsNone(self.authority.current_hold(fixture.binding))
        fixture = self.cancelled_publication()
        self.assert_held(fixture)
        self.assertIs(fixture.recover(Mock(return_value=True)), Outcome.REMOVED)

    def test_reopened_v2_store_cannot_use_while_facade_hold_is_active(self):
        fixture = self.cancelled_publication()
        request = self.policy.request(self.rule)
        direct_effect = Mock()
        reopened = self.policy.restart()

        def successor_prompt(_):
            self.assert_denied(reopened.synthetic_use, request, direct_effect)
            direct_effect.assert_not_called()
            return True

        self.assertIs(fixture.recover(successor_prompt), Outcome.REMOVED)
        direct_effect.assert_not_called()

    def test_foreground_lost_during_prompt_never_binds_a_prefix(self):
        self.policy.approve(self.rule)
        fixture = self.fixture()

        def abandon(_):
            registrations = getattr(self.authority, "_foregrounds", {})
            for foreground in registrations.values():
                self.authority.lose(foreground)
            return True

        self.assert_denied(fixture.revoke, self.target, abandon)
        self.assertIsNone(self.authority.active)
        self.assertIsNone(self.authority.current.pending)
        self.assertFalse(self.authority._accepts)

    def test_assent_is_single_use_and_owner_loss_before_hold_cannot_write(self):
        self.policy.approve(self.rule)
        fixture = self.fixture()
        attest = self.authority.attest

        def leave_after_assent(foreground):
            attest(foreground)
            self.authority.lose(foreground)

        prompt = Mock(return_value=True)
        with patch.object(self.authority, "attest", side_effect=leave_after_assent):
            self.assert_denied(fixture.revoke, self.target, prompt)
        self.assertIsNone(self.authority.active)
        self.assertIsNone(self.authority.current.pending)
        self.assertIs(fixture.revoke(self.target, prompt), Outcome.REVOKED)
        consumed = self.authority.terminal.hold.foreground
        self.assert_denied(self.authority.attest, consumed)
        self.assert_denied(self.authority._check_assent, consumed, unused=True)

    def test_lost_reply_for_a_never_returns_interleaved_b_outcome(self):
        sibling = replace(self.rule, placement=_QUALIFIED_MINI)
        self.policy.observe_rule(sibling)
        self.policy.approve(self.rule, sibling)
        fixture = self.fixture()
        target_b = replace(self.target, placement=_QUALIFIED_MINI)
        self.authority.hook = self.policy.crash("hold_released")
        prompt = Mock(return_value=True)
        with self.assertRaises(OSError):
            fixture.revoke(self.target, prompt)
        result_a = self.authority.terminal
        self.lose_at("hold_created")
        with self.assertRaises(OSError):
            fixture.revoke(target_b, prompt)
        self.authority.hook = baseline.no_op
        exact = getattr(result_a.hold, "reference", None)
        retry = self.fixture()
        if exact is not None:
            held_b = self.authority.active
            self.assertIs(retry.recover(prompt, attempt=exact), Outcome.REVOKED)
            self.assertEqual(self.authority.active, held_b)
        self.assertIs(fixture.recover(prompt), Outcome.ABORTED)
        if exact is None:
            actual = retry.recover(prompt)
        else:
            actual = retry.recover(prompt, attempt=exact)
        self.assertIs(actual, Outcome.REVOKED)
        if exact is not None:
            self.assert_denied(retry.recover, prompt, attempt=replace(exact))

    def test_initial_read_consumes_same_deadline_as_prompt_and_writes(self):
        self.policy.approve(self.rule)
        fixture = self.fixture()
        clock = Mock(return_value=100)
        self.authority.clock = clock
        read = fixture.store.snapshot

        original = Mock(wraps=read)

        def late_snapshot():
            if original.call_count == 0:
                clock.return_value += 31
            return original()

        with patch.object(fixture.store, "snapshot", side_effect=late_snapshot):
            self.assert_denied(fixture.revoke, self.target, Mock(return_value=True))
        self.assertIsNone(self.authority.active)
        self.assertIsNone(self.authority.current.pending)
        self.assertFalse(self.authority._accepts)

    def test_lock_acquisition_uses_only_remaining_budget(self):
        self.policy.approve(self.rule)
        fixture = self.fixture()
        clock = Mock(return_value=100)
        self.authority.clock = clock
        original_lock = self.authority.outer
        lock = Mock(wraps=original_lock)

        def acquire(*, timeout):
            self.assertGreater(timeout, 0)
            clock.return_value += 20
            return original_lock.acquire(blocking=False)

        lock.acquire.side_effect = acquire
        self.authority.outer = lock

        def prompt(_):
            clock.return_value += 6
            return True

        self.assert_denied(fixture.revoke, self.target, prompt)
        self.assertEqual([call.kwargs["timeout"] for call in lock.acquire.call_args_list], [30, 4])
        self.assertIsNone(self.authority.active)
        self.assertIsNone(self.authority.current.pending)
        self.assertFalse(original_lock.locked())

    def test_final_readback_deadline_retains_hold_after_v2_completion(self):
        self.policy.approve(self.rule)
        fixture = self.fixture()
        clock = Mock(return_value=100)
        self.authority.clock = clock
        initial = self.authority.current.completion

        def expire_at_final_read(point):
            if point == "state" and self.authority.current.completion != initial:
                clock.return_value += 31

        self.authority.hook = expire_at_final_read
        self.assert_denied(fixture.revoke, self.target, Mock(return_value=True))
        self.authority.hook = baseline.no_op
        attempt = self.authority.active.reference
        self.assertIs(self.fixture().recover(Mock(), attempt=attempt), Outcome.REVOKED)
        self.assertEqual(len(self.authority._accepts), 1)

    def test_release_ack_deadline_loses_reply_but_allows_exact_retry(self):
        self.policy.approve(self.rule)
        fixture = self.fixture()
        clock = Mock(return_value=100)
        self.authority.clock = clock

        def expire_after_release(point):
            if point == "hold_released":
                clock.return_value += 30

        self.authority.hook = expire_after_release
        self.assert_denied(fixture.revoke, self.target, Mock(return_value=True))
        self.assertIsNone(self.authority.active)
        terminal = self.authority.terminal
        self.assertIs(terminal.outcome, Outcome.REVOKED)
        self.authority.hook = baseline.no_op
        restarted = self.fixture()
        error = AssertionError("unexpected retry mutation")
        with (
            patch.object(restarted.store, "recover", side_effect=error),
            patch.object(restarted.store, "accept", side_effect=error),
        ):
            self.assertIs(restarted.recover(Mock(), attempt=terminal.hold.reference), Outcome.REVOKED)
        self.assertEqual(len(self.authority._accepts), 1)

    def test_release_and_retry_require_exact_terminal_readback_after_ack_hook(self):
        self.policy.approve(self.rule)
        fixture = self.fixture()

        def substitute_terminal(point):
            if point == "hold_released":
                index = self.authority.sequence
                terminal = self.authority._outcomes[index]
                self.authority._outcomes[index] = replace(terminal, outcome=Outcome.ABORTED)

        self.authority.hook = substitute_terminal
        self.assert_denied(fixture.revoke, self.target, Mock(return_value=True))
        self.assertIsNone(self.authority.active)
        attempt = self.authority._references[self.authority.sequence]
        self.authority.hook = baseline.no_op
        restarted = self.fixture()
        self.assert_denied(restarted.recover, Mock(), attempt=attempt)
        self.assertEqual(len(self.authority._accepts), 1)

    def test_display_refuses_ansi_cr_del_and_bidi_control(self):
        for field in ("kind", "label", "placement", "model"):
            for character in ("\x1b[31m", "\r", "\x7f", "\u202e"):
                with self.subTest(field=field, character=character):
                    target = self.target
                    models = ("model-a",)
                    if field == "model":
                        models = (models[0] + character,)
                    else:
                        target = replace(target, **{field: getattr(target, field) + character})
                    self.assert_denied(render_target, target, models, 1)


if __name__ == "__main__":
    unittest.main()
