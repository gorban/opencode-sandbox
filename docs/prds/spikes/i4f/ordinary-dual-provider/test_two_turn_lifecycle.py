"""Independent fixtures and mutation checks for the offline lifecycle receipt."""

from dataclasses import FrozenInstanceError, replace
import unittest

from two_turn_lifecycle import (
    MAX_EVENT, AttemptInterval, CanceledProposal, ExecutableState, Expected,
    InitialDiscovery, Inventory, InventoryRead, Invocation, MutationInterval, Observed,
    Placement, ReceiptRefusal, Release, Request, ResourceState, Settlement, Submit, Turn,
    TurnPin, Visible, WindowEvidence, WindowScope, validate_two_turn,
)


PINNED = "expected"
OBSERVED = "observed"
GPT_KIND = "openai"
GEMINI_KIND = "google"
COMPLETE = "COMPLETE"
ACTIVE = "ACTIVE"
DENIED = "DENIED"
INVALID_ACTIVE_INVENTORY = "invalid pinned active inventory"
PLACEMENT_MISMATCH = "placement identity mismatch"
TURN_ORDER = "invalid turn order"
INVALID_RELEASE = "invalid turn release"
REQUEST_EFFECTS = "unexpected request effects"
CONFIG_FIELD = "invocation.config_sha256"
PROPOSAL_FIELD = "canceled.proposed_row"
NARROWING_FIELD = "invocation.narrowing"
REQUEST_MISMATCH = "request identity mismatch"
PINNED_EXECUTABLE_FIELD = "active_inventory.executable"
MUTATION_MISMATCH = "window mutation identity mismatch"
ATTEMPT_MISMATCH = "window attempt identity mismatch"
VISIBLE_REPLY_FIELD = "turns.0.visible.reply_sha256"
VISIBLE_POSITION_FIELD = "turns.0.visible.seen_at"
SUBMIT_MISMATCH = "owner submission mismatch"
SETTLEMENT_MISMATCH = "settlement identity mismatch"
VISIBLE_MISMATCH = "visible reply identity mismatch"


GPT = (GPT_KIND, "gpt-test", "overlapping-model")
GEMINI = (GEMINI_KIND, "gemini-test", "overlapping-model")
SCHEMA_EXPECTED = "invalid expected receipt schema"
SCHEMA_OBSERVED = "invalid observed receipt schema"
INVENTORY_IDENTITY = "window inventory identity mismatch"
INVENTORY_STATE = "window inventory state mismatch"
SCOPED_ROUTE = "scoped route mismatch"


def ident(value):
    return f"{value:032x}"


def digest(value):
    return f"{value:064x}"


def expected_fixture(same=False, narrow=False):
    invocation = Invocation(
        ident(1), ident(2), ident(3), ident(4), "FULL", digest(100), GPT[:2] if narrow else None,
    )
    active = ExecutableState(ident(30), digest(120), ACTIVE, "CURRENT", digest(130), ident(44))
    inventory = Inventory(
        (active,),
        (ResourceState(ident(51), ident(30), digest(141)),
         ResourceState(ident(52), ident(30), digest(142))),
        (ResourceState(ident(53), ident(30), digest(143)),),
        (ResourceState(ident(54), ident(30), digest(144)),),
        (ResourceState(ident(55), ident(30), digest(145)),
         ResourceState(ident(56), ident(30), digest(146))),
    )
    first = TurnPin(GPT, ident(32), digest(102), digest(103), ident(30), ident(31), digest(120),
                    ident(33), ident(34))
    second = TurnPin(GPT if same else GEMINI, ident(37), digest(104), digest(105), ident(35), ident(36),
                     digest(121), ident(38), ident(39))
    return Expected(
        1, invocation, "SAME_ROUTE_FRESH" if same else "CROSS_ROUTE", (GPT, GEMINI),
        ident(21), ident(22), ident(23), inventory, tuple(map(ident, (24, 25, 26, 27))),
        (first, second), tuple(map(ident, (11, 12, 13, 14, 15, 16))),
    )


def active_read():
    def resource(identity, state):
        return ResourceState(ident(identity), ident(30), digest(state))

    # Each read constructs the full state independently and can arrive in a different order.
    return Inventory(
        (ExecutableState(ident(30), digest(120), ACTIVE, "CURRENT", digest(130), ident(44)),),
        (resource(52, 142), resource(51, 141)),
        (resource(53, 143),),
        (resource(54, 144),),
        (resource(56, 146), resource(55, 145)),
    )


def window(kind, window_id, opened_at, closed_at, opening_id, closing_id, read_inventory):
    def scope():
        return WindowScope(ident(1), ident(4), kind, ident(window_id))

    opening = InventoryRead(scope(), ident(13), ident(opening_id), "OPEN", opened_at, COMPLETE,
                            read_inventory())
    closing = InventoryRead(scope(), ident(13), ident(closing_id), "CLOSE", closed_at, COMPLETE,
                            read_inventory())
    mutations = MutationInterval(scope(), ident(13), opened_at, closed_at, COMPLETE, 0, 0, 0, 0, 0, 0)
    attempts = AttemptInterval(scope(), ident(14), opened_at, closed_at, COMPLETE, 0)
    return WindowEvidence(opening, closing, mutations, attempts)


def turn_receipt(row, ids, digests, positions):
    generation, session, epoch, stream, release = map(ident, ids)
    literal, reply, custody = map(digest, digests)
    (display_at, submit_at, created_at, activated_at, first_write_at, settled_at,
     delivered_at, seen_at, retire_at, quiescent_at, release_at) = positions
    return Turn(
        generation, session, custody,
        Submit(ident(11), row, epoch, literal, "NEW_CONVERSATION", display_at, submit_at),
        Placement(ident(12), generation, custody, created_at, row, activated_at),
        Request(ident(14), generation, session, stream, row, literal, 0, 0, COMPLETE, 1, 1, 0, first_write_at),
        Settlement(ident(15), generation, session, stream, row, reply, "DURABLE_SETTLED", settled_at,
                   delivered_at),
        Visible(ident(16), generation, session, row, reply, seen_at),
        Release(ident(12), generation, custody, release, retire_at, quiescent_at, release_at, 0),
    )


def observed_fixture(same=False, narrow=False):
    invocation = Invocation(
        ident(1), ident(2), ident(3), ident(4), "FULL", digest(100), (GPT_KIND, "gpt-test") if narrow else None,
    )
    discovery = InitialDiscovery(
        ident(21), ident(22), ident(12), 1, 4, 5, 6,
        window("INITIAL_DISCOVERY", 21, 1, 6, 24, 25, lambda: Inventory((), (), (), (), ())),
    )
    canceled = CanceledProposal(
        ident(11), ident(23), GPT if narrow else GEMINI, 13, 14, 15, 16,
        window("CANCELED_PROPOSAL", 23, 13, 16, 26, 27, active_read),
    )
    first = turn_receipt(GPT, (30, 31, 32, 33, 34), (102, 103, 120),
                         (2, 3, 7, 8, 9, 10, 11, 12, 19, 20, 21))
    second = turn_receipt(GPT if same else GEMINI, (35, 36, 37, 38, 39), (104, 105, 121),
                          (17, 18, 22, 23, 24, 25, 26, 27, 28, 29, 30))
    return Observed(1, invocation, discovery, canceled, (first, second))


def changed(record, path, value):
    head, separator, tail = path.partition(".")
    if type(record) is tuple:
        index = int(head)
        branch = changed(record[index], tail, value) if separator else value
        return (*record[:index], branch, *record[index + 1:])
    branch = changed(getattr(record, head), tail, value) if separator else value
    return replace(record, **{head: branch})


class TwoTurnLifecycleTests(unittest.TestCase):
    def assertRefusal(self, expected, observed, reason):
        with self.assertRaises(ReceiptRefusal) as caught:
            validate_two_turn(expected, observed)
        self.assertEqual(str(caught.exception), reason)
        self.assertEqual(caught.exception.args, (reason,))

    def assertMutationsRefused(self, mutations, *, same=False, narrow=False):
        expected = expected_fixture(same=same, narrow=narrow)
        observed = observed_fixture(same=same, narrow=narrow)
        for side, path, value, reason in mutations:
            with self.subTest(side=side, field=path, reason=reason):
                if side == PINNED:
                    self.assertRefusal(changed(expected, path, value), observed, reason)
                else:
                    self.assertRefusal(expected, changed(observed, path, value), reason)

    def test_cross_route_and_fresh_same_route(self):
        for same, narrow in ((False, False), (True, False), (True, True)):
            with self.subTest(same=same, narrow=narrow):
                validate_two_turn(expected_fixture(same, narrow), observed_fixture(same, narrow))

    def test_equal_text_digests_preserve_independent_turn_freshness(self):
        expected = expected_fixture(same=True)
        observed = observed_fixture(same=True)
        expected = changed(expected, "turns.1.literal_sha256", digest(102))
        expected = changed(expected, "turns.1.reply_sha256", digest(103))
        observed = changed(observed, "turns.1.submit.literal_sha256", digest(102))
        observed = changed(observed, "turns.1.request.literal_sha256", digest(102))
        observed = changed(observed, "turns.1.settlement.reply_sha256", digest(103))
        observed = changed(observed, "turns.1.visible.reply_sha256", digest(103))
        first, second = observed.turns
        self.assertEqual(first.submit.literal_sha256, second.submit.literal_sha256)
        self.assertEqual(first.visible.reply_sha256, second.visible.reply_sha256)
        self.assertNotEqual(first.generation_id, second.generation_id)
        validate_two_turn(expected, observed)

    def test_closed_schema_and_bounds(self):
        self.assertMutationsRefused((
            (PINNED, "version", True, SCHEMA_EXPECTED),
            (OBSERVED, "version", 2, SCHEMA_OBSERVED),
            (OBSERVED, "invocation.mode", "MINI", SCHEMA_OBSERVED),
            (OBSERVED, "turns.0.request", {}, SCHEMA_OBSERVED),
            (PINNED, "turns", (expected_fixture().turns[0],), SCHEMA_EXPECTED),
            (OBSERVED, "turns", list(observed_fixture().turns), SCHEMA_OBSERVED),
            (PINNED, "eligible", (GPT,), SCHEMA_EXPECTED),
            (PINNED, "eligible.0.1", "a" * 33, SCHEMA_EXPECTED),
            (PINNED, "eligible.0.1", "a--b", SCHEMA_EXPECTED),
            (PINNED, "eligible.0.2", "mod\u0661l", SCHEMA_EXPECTED),
            (PINNED, "eligible.0.2", "m" * 65, SCHEMA_EXPECTED),
            (PINNED, NARROWING_FIELD, (GPT_KIND,), SCHEMA_EXPECTED),
            (PINNED, NARROWING_FIELD, (GPT_KIND, "Invalid"), SCHEMA_EXPECTED),
            (PINNED, "turns.0.input_epoch_id", ident(0), SCHEMA_EXPECTED),
            (PINNED, "turns.0.session_id", "A" * 32, SCHEMA_EXPECTED),
            (OBSERVED, "turns.0.visible.session_id", ident(0), SCHEMA_OBSERVED),
            (OBSERVED, VISIBLE_REPLY_FIELD, "f" * 63, SCHEMA_OBSERVED),
            (OBSERVED, VISIBLE_POSITION_FIELD, 0, SCHEMA_OBSERVED),
            (OBSERVED, VISIBLE_POSITION_FIELD, MAX_EVENT + 1, SCHEMA_OBSERVED),
            (OBSERVED, "turns.0.release.owned_remaining", -1, SCHEMA_OBSERVED),
            (OBSERVED, "turns.0.request.request_count", True, SCHEMA_OBSERVED),
            (OBSERVED, "initial.effects.mutations.creates", -1, SCHEMA_OBSERVED),
            (OBSERVED, "initial.effects.attempts.destination_attempts", MAX_EVENT + 1, SCHEMA_OBSERVED),
        ))

    def test_exact_types_and_uninitialized_records_refuse(self):
        class UntrustedString(str):
            def __eq__(self, other):
                raise AssertionError("untrusted equality invoked")

        class UntrustedTuple(tuple):
            def __len__(self):
                raise AssertionError("untrusted length invoked")

        expected, observed = expected_fixture(), observed_fixture()
        partial = object.__new__(Invocation)
        for field in ("foreground_id", "owner_instance_id", "workspace_id", "clock_domain_id", "mode",
                      "config_sha256"):
            object.__setattr__(partial, field, getattr(expected.invocation, field))
        self.assertRefusal(replace(expected, invocation=partial), observed, SCHEMA_EXPECTED)
        self.assertMutationsRefused((
            (PINNED, "eligible", UntrustedTuple(expected.eligible), SCHEMA_EXPECTED),
            (OBSERVED, "turns.0.submit.action", UntrustedString("NEW_CONVERSATION"), SCHEMA_OBSERVED),
        ))
        with self.assertRaises(FrozenInstanceError):
            expected.version = 2

    def test_scoped_roles_and_invocation_pins(self):
        self.assertMutationsRefused((
            (PINNED, "eligible.1", (GPT_KIND, GEMINI[1], GEMINI[2]), "invalid eligible inventory"),
            (PINNED, "turns.0.row", GEMINI, SCOPED_ROUTE),
            (PINNED, "turns.1.row", GPT, SCOPED_ROUTE),
            (OBSERVED, "turns.0.submit.row", (GEMINI_KIND, GPT[1], GPT[2]), SCOPED_ROUTE),
            (OBSERVED, "turns.0.placement.singleton_row", (GPT_KIND, GEMINI[1], GPT[2]), SCOPED_ROUTE),
            (OBSERVED, "turns.0.request.row", GEMINI, SCOPED_ROUTE),
            (OBSERVED, "turns.0.settlement.row", GEMINI, SCOPED_ROUTE),
            (OBSERVED, "turns.0.visible.row", GEMINI, SCOPED_ROUTE),
            (OBSERVED, PROPOSAL_FIELD, (GEMINI_KIND, "shadow", GEMINI[2]), SCOPED_ROUTE),
            (OBSERVED, "initial.lifecycle_producer_id", ident(13), "initial discovery identity mismatch"),
            (OBSERVED, "canceled.owner_producer_id", ident(12), "canceled proposal identity mismatch"),
            (OBSERVED, "turns.0.submit.owner_producer_id", ident(12), SUBMIT_MISMATCH),
            (OBSERVED, "turns.0.placement.lifecycle_producer_id", ident(13), PLACEMENT_MISMATCH),
            (OBSERVED, "turns.0.request.observer_id", ident(13), REQUEST_MISMATCH),
            (OBSERVED, "turns.0.settlement.settlement_producer_id", ident(14), SETTLEMENT_MISMATCH),
            (OBSERVED, "turns.0.visible.visible_producer_id", ident(15), VISIBLE_MISMATCH),
            (OBSERVED, "turns.0.release.lifecycle_producer_id", ident(13), INVALID_RELEASE),
            (PINNED, "producers.2", ident(12), "duplicate producer identity"),
        ))
        fields = ("foreground_id", "owner_instance_id", "workspace_id", "clock_domain_id")
        self.assertMutationsRefused(tuple((OBSERVED, f"invocation.{field}", ident(91),
                                          "invocation identity mismatch") for field in fields) + (
            (OBSERVED, CONFIG_FIELD, digest(91), "invocation identity mismatch"),
        ))

    def test_narrowing_requires_original_eligible_route(self):
        self.assertMutationsRefused((
            (OBSERVED, PROPOSAL_FIELD, GEMINI, SCOPED_ROUTE),
            (OBSERVED, "turns.1.submit.row", GEMINI, SCOPED_ROUTE),
        ), same=True, narrow=True)
        for same, narrowing in ((False, GPT[:2]), (True, (GPT_KIND, "undeclared"))):
            with self.subTest(same=same, narrowing=narrowing):
                expected = changed(expected_fixture(same), NARROWING_FIELD, narrowing)
                observed = changed(observed_fixture(same), NARROWING_FIELD, narrowing)
                self.assertRefusal(expected, observed, "invalid invocation narrowing")

    def test_initial_inventory_excludes_all_executable_phases(self):
        for phase in ("QUARANTINED", ACTIVE, "RETIRING"):
            executable = ExecutableState(ident(21), digest(120), phase, DENIED, digest(130), ident(44))
            self.assertMutationsRefused(tuple(
                (OBSERVED, f"initial.effects.{side}.inventory.executable", (executable,), INVENTORY_STATE)
                for side in ("opening", "closing")
            ))

    def test_cancel_requires_full_pinned_inventory_at_both_cuts(self):
        fields = ("relays", "listeners", "bearers", "grants")
        mutations = tuple(
            (OBSERVED, f"canceled.effects.{side}.inventory.{field}.0.identity", ident(61), INVENTORY_STATE)
            for side in ("opening", "closing") for field in fields
        )
        self.assertMutationsRefused(mutations + (
            (OBSERVED, "canceled.effects.closing.inventory.relays", (), INVENTORY_STATE),
            (OBSERVED, "canceled.effects.closing.inventory.grants.0.state_sha256", digest(190), INVENTORY_STATE),
            (OBSERVED, "canceled.effects.opening.inventory.executable.0.authority_sha256", digest(190),
             INVENTORY_STATE),
            (OBSERVED, "canceled.effects.opening.inventory.executable.0.grant_set_id", ident(71), INVENTORY_STATE),
        ))

    def test_expected_active_inventory_is_validated_independently(self):
        active = expected_fixture().active_inventory
        duplicate = replace(active.relays[0], state_sha256=digest(177))
        distinct_executable = replace(active.executable[0], generation_id=ident(96))
        self.assertMutationsRefused((
            (PINNED, "active_inventory.relays", (active.relays[0], duplicate), "duplicate resource identity"),
            (PINNED, "active_inventory.relays", active.relays * 3, SCHEMA_EXPECTED),
            (PINNED, PINNED_EXECUTABLE_FIELD, active.executable * 3, SCHEMA_EXPECTED),
            (PINNED, PINNED_EXECUTABLE_FIELD, active.executable * 2, "duplicate executable generation"),
            (PINNED, PINNED_EXECUTABLE_FIELD, (*active.executable, distinct_executable),
             INVALID_ACTIVE_INVENTORY),
            (PINNED, PINNED_EXECUTABLE_FIELD, (), INVALID_ACTIVE_INVENTORY),
            (PINNED, "active_inventory.executable.0.phase", "RETIRING", INVALID_ACTIVE_INVENTORY),
            (PINNED, "active_inventory.executable.0.authority", DENIED, INVALID_ACTIVE_INVENTORY),
            (PINNED, "active_inventory.executable.0.generation_id", ident(35), INVALID_ACTIVE_INVENTORY),
            (PINNED, "active_inventory.executable.0.custody_sha256", digest(121), INVALID_ACTIVE_INVENTORY),
            (PINNED, "active_inventory.grants.0.generation_id", ident(35), INVALID_ACTIVE_INVENTORY),
        ))

    def test_matching_endpoints_do_not_clear_nonzero_effects(self):
        counters = ("creates", "removals", "revocations", "updates", "substitutions", "retirements")
        self.assertMutationsRefused(tuple(
            (OBSERVED, f"{window_name}.effects.mutations.{counter}", 1, "window lifecycle effect")
            for window_name in ("initial", "canceled") for counter in counters
        ) + (
            (OBSERVED, "initial.effects.attempts.destination_attempts", 1, "window destination attempt"),
            (OBSERVED, "canceled.effects.attempts.destination_attempts", 1, "window destination attempt"),
            (OBSERVED, "canceled.effects.mutations.revocations", MAX_EVENT, "window lifecycle effect"),
        ))

    def test_window_read_and_interval_identity_and_coverage(self):
        opening = observed_fixture().initial.effects.opening
        self.assertMutationsRefused((
            (PINNED, "inventory_receipt_ids.3", ident(24), "duplicate inventory receipt pin"),
            (OBSERVED, "initial.effects.closing", None, SCHEMA_OBSERVED),
            (OBSERVED, "initial.effects.closing", opening, INVENTORY_IDENTITY),
            (OBSERVED, "initial.effects.opening.receipt_id", ident(25), INVENTORY_IDENTITY),
            (OBSERVED, "initial.effects.closing.receipt_id", ident(24), INVENTORY_IDENTITY),
            (OBSERVED, "initial.effects.closing.scope.window_id", ident(23), INVENTORY_IDENTITY),
            (OBSERVED, "initial.effects.closing.scope.kind", "CANCELED_PROPOSAL", INVENTORY_IDENTITY),
            (OBSERVED, "initial.effects.closing.scope.clock_domain_id", ident(6), INVENTORY_IDENTITY),
            (OBSERVED, "canceled.effects.opening.scope.foreground_id", ident(6), INVENTORY_IDENTITY),
            (OBSERVED, "canceled.effects.opening.lifecycle_observer_id", ident(12), INVENTORY_IDENTITY),
            (OBSERVED, "canceled.effects.opening.at", 14, INVENTORY_IDENTITY),
            (OBSERVED, "canceled.effects.closing.boundary", "OPEN", INVENTORY_IDENTITY),
            (OBSERVED, "canceled.effects.closing.coverage", "GAP", SCHEMA_OBSERVED),
            (OBSERVED, "initial.effects.opening.inventory.executable",
             (ExecutableState(ident(80), digest(120), "UNKNOWN", DENIED, digest(130), ident(44)),),
             SCHEMA_OBSERVED),
            (OBSERVED, "initial.effects.mutations.coverage", "OVERFLOW", SCHEMA_OBSERVED),
            (OBSERVED, "initial.effects.attempts.coverage", "PRODUCER_LOSS", SCHEMA_OBSERVED),
            (OBSERVED, "initial.effects.mutations.lifecycle_observer_id", ident(12),
             MUTATION_MISMATCH),
            (OBSERVED, "initial.effects.mutations.opened_at", 2, MUTATION_MISMATCH),
            (OBSERVED, "canceled.effects.mutations.closed_at", 15, MUTATION_MISMATCH),
            (OBSERVED, "canceled.effects.mutations.scope.window_id", ident(21), MUTATION_MISMATCH),
            (OBSERVED, "initial.effects.attempts.destination_observer_id", ident(13), ATTEMPT_MISMATCH),
            (OBSERVED, "initial.effects.attempts.opened_at", 2, ATTEMPT_MISMATCH),
            (OBSERVED, "canceled.effects.attempts.closed_at", 15, ATTEMPT_MISMATCH),
            (OBSERVED, "canceled.effects.attempts.scope.window_id", ident(21), ATTEMPT_MISMATCH),
        ))

    def test_freshness_and_owner_action(self):
        self.assertMutationsRefused(tuple(
            (PINNED, path, value, "reused turn identity") for path, value in (
                ("initial_discovery_id", ident(30)), ("initial_discovery_release_id", ident(34)),
                ("cancel_epoch_id", ident(32)), ("turns.1.generation_id", ident(30)),
                ("turns.1.release_id", ident(34)), ("turns.1.input_epoch_id", ident(32)),
                ("turns.1.input_epoch_id", ident(23)), ("turns.1.session_id", ident(31)),
                ("turns.1.original_stream_id", ident(33)), ("turns.1.custody_sha256", digest(120)),
            )
        ) + (
            (OBSERVED, "turns.1.submit.action", "PROPOSE", SCHEMA_OBSERVED),
            (OBSERVED, "turns.1.submit.action", "CANCEL", SCHEMA_OBSERVED),
            (OBSERVED, "turns.1.submit.input_epoch_id", ident(23), SUBMIT_MISMATCH),
            (OBSERVED, "turns.1.submit.input_epoch_id", ident(32), SUBMIT_MISMATCH),
            (OBSERVED, "turns.1.submit.submit_at", 16, "invalid cancellation order"),
        ))

    def test_placement_pair_is_bound_before_order(self):
        first, second = observed_fixture(same=True).turns
        swapped = replace(second.placement, generation_id=first.placement.generation_id,
                          custody_sha256=first.placement.custody_sha256)
        self.assertMutationsRefused((
            (OBSERVED, "turns.0.placement.generation_id", ident(35), PLACEMENT_MISMATCH),
            (OBSERVED, "turns.0.placement.custody_sha256", digest(121), PLACEMENT_MISMATCH),
            (OBSERVED, "turns.1.placement", swapped, PLACEMENT_MISMATCH),
        ), same=True)
        broken = changed(observed_fixture(), "turns.0.placement.created_at", 5)
        broken = changed(broken, "turns.0.placement.generation_id", ident(35))
        self.assertRefusal(expected_fixture(), broken, PLACEMENT_MISMATCH)

    def test_release_order_and_quiescence(self):
        second = observed_fixture().turns[1]
        self.assertMutationsRefused((
            (OBSERVED, "initial.retire_commit_at", 3, "invalid discovery order"),
            (OBSERVED, "initial.quiescent_at", 4, "invalid discovery order"),
            (OBSERVED, "turns.0.release", None, SCHEMA_OBSERVED),
            (OBSERVED, "turns.0.release", second.release, INVALID_RELEASE),
            (OBSERVED, "turns.0.release.release_id", ident(39), INVALID_RELEASE),
            (OBSERVED, "turns.0.release.custody_sha256", digest(121), INVALID_RELEASE),
            (OBSERVED, "turns.0.release.release_read_at", 23, "invalid generation handoff"),
            (OBSERVED, "turns.0.release.release_read_at", 22, "invalid generation handoff"),
            (OBSERVED, "turns.0.release.quiescent_at", 19, TURN_ORDER),
            (OBSERVED, "turns.1.release.owned_remaining", 1, INVALID_RELEASE),
            (OBSERVED, "turns.1.release.release_read_at", 29, TURN_ORDER),
        ))

    def test_original_stream_request_and_visible_reply(self):
        self.assertMutationsRefused((
            (OBSERVED, "turns.0.request.literal_sha256", digest(104), REQUEST_MISMATCH),
            (OBSERVED, "turns.0.request.original_stream_id", ident(38), REQUEST_MISMATCH),
            (OBSERVED, "turns.0.request.session_id", ident(36), REQUEST_MISMATCH),
            (OBSERVED, "turns.0.request.history_parts", 1, REQUEST_EFFECTS),
            (OBSERVED, "turns.0.request.tool_parts", 1, REQUEST_EFFECTS),
            (OBSERVED, "turns.0.request.off_target_attempts", 1, REQUEST_EFFECTS),
            (OBSERVED, "turns.0.request.destination_attempts", 2, REQUEST_EFFECTS),
            (OBSERVED, "turns.0.request.request_count", 2, REQUEST_EFFECTS),
            (OBSERVED, "turns.0.request.coverage", "UNKNOWN", SCHEMA_OBSERVED),
            (OBSERVED, "turns.0.settlement.status", "PENDING", SCHEMA_OBSERVED),
            (OBSERVED, "turns.0.settlement.original_stream_id", ident(38), SETTLEMENT_MISMATCH),
            (OBSERVED, "turns.0.settlement.reply_sha256", digest(105), SETTLEMENT_MISMATCH),
            (OBSERVED, "turns.0.settlement.delivered_at", 9, TURN_ORDER),
            (OBSERVED, VISIBLE_POSITION_FIELD, 10, TURN_ORDER),
            (OBSERVED, VISIBLE_REPLY_FIELD, digest(105), VISIBLE_MISMATCH),
            (OBSERVED, "turns.0.visible.generation_id", ident(35), VISIBLE_MISMATCH),
        ))

    def test_fixed_refusals_do_not_reflect_input(self):
        marker_id = "abcdef0123456789abcdef0123456789"
        marker_label = "private-marker-label"
        marker_model = "Private.Marker-Model"
        marker_digest = marker_id * 2
        marked_row = (GEMINI_KIND, marker_label, marker_model)
        expected, observed = expected_fixture(), observed_fixture()
        marked = changed(observed, CONFIG_FIELD, marker_digest)
        marked = changed(marked, "initial.effects.opening.scope.foreground_id", marker_id)
        marked = changed(marked, PROPOSAL_FIELD, marked_row)
        marked_expected = changed(expected, CONFIG_FIELD, marker_digest)
        valid_marked = changed(observed, CONFIG_FIELD, marker_digest)
        cases = (
            (marked_expected, changed(marked, VISIBLE_REPLY_FIELD, "invalid-" + marker_digest),
             SCHEMA_OBSERVED),
            (marked_expected, marked, SCOPED_ROUTE),
            (marked_expected, changed(marked, PROPOSAL_FIELD, GEMINI), INVENTORY_IDENTITY),
            (marked_expected, changed(valid_marked, "turns.0.release.quiescent_at", 19), TURN_ORDER),
        )
        for pins, data, reason in cases:
            with self.subTest(reason=reason):
                with self.assertRaises(ReceiptRefusal) as caught:
                    validate_two_turn(pins, data)
                self.assertEqual(str(caught.exception), reason)
                self.assertEqual(caught.exception.args, (reason,))
                for marker in (marker_id, marker_label, marker_model, marker_digest):
                    self.assertNotIn(marker, str(caught.exception))
                    self.assertNotIn(marker, repr(caught.exception.args))


if __name__ == "__main__":
    unittest.main()
