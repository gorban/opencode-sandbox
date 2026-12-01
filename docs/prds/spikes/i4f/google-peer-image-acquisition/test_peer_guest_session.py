"""Offline session composition with fake kernel processes and nft command results."""

from contextlib import ExitStack
from dataclasses import replace
import hashlib
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch

from peer_acquisition_stage import finalize_stage
from peer_acquisition_transaction import AcquisitionTransactionError
from peer_guest_firewall import GuestFirewallError, NetNamespace, NftResult
import peer_guest_session as session
import peer_guest_supervisor as roles
from test_peer_guest_firewall import _DELETE, _LIST_POLICY, _LIST_TABLES, _VERSION, _policy, _raw_readback, _table
from test_peer_guest_supervisor import _FakeCustody, _Offline


class _SessionFixture(_Offline):
    def __init__(self, root, stack):
        super().__init__(root)
        namespace = root / "namespace-pin"
        namespace.write_bytes(b"synthetic namespace identity")
        self.network_fd = self.open_fd(namespace, os.O_RDONLY, stack)
        ns = os.fstat(self.network_fd)
        self.namespace = NetNamespace(ns.st_dev, ns.st_ino)
        self.foreign_namespace = root / "foreign-ns"
        self.foreign_namespace.write_bytes(b"synthetic different namespace")
        proc = root / "proc"
        ns_directory = proc / "self" / "ns"
        ns_directory.mkdir(parents=True)
        self.current_namespace = ns_directory / "net"
        self.current_namespace.symlink_to(namespace)
        self.proc_pin = self.directory_pin(proc, stack)
        self.stage_pin = self.directory_pin(Path(self.paths.archive).parent, stack)
        self.pins = session.GuestSessionPins(
            self.bundle, self.paths, 4401, 4402, self.network_fd, self.namespace,
            self.proc_pin, self.stage_pin, _VERSION, self.groups,
        )
        self.table_live = False
        self.policy_reads = 0
        self.bad_policy_at = None
        self.fail_install = False
        self.fail_final_absence = False
        self.stop_at_absence = False
        self.stop_after_install = False
        self.after_delete = None
        self.after_cleanup_readback = None
        self.drift_after_role = None
        self.fail_group = None
        self.fail_stage_group = None
        self.finalizing = False
        self.censused = []
        self.closed = set()

    @staticmethod
    def open_fd(path, flags, stack):
        fd = os.open(path, flags | os.O_CLOEXEC)
        stack.callback(os.close, fd)
        return fd

    def directory_pin(self, path, stack):
        fd = self.open_fd(path, os.O_RDONLY | os.O_DIRECTORY, stack)
        info = os.fstat(fd)
        return session.DirectoryPin(fd, info.st_dev, info.st_ino)

    def drift_namespace(self):
        self.current_namespace.unlink()
        self.current_namespace.symlink_to(self.foreign_namespace)

    def run_nft(self, args, stdin, deadline):
        if args == ("--file", "-"):
            assert not self.table_live
            assert stdin.startswith(b"create table inet oc_peer_acquisition\n")
            self.table_live = True
            self.events.append(("nft", "install"))
            if self.fail_install:
                raise TimeoutError("synthetic ambiguous install")
            return NftResult(self.namespace, 0, b"", b"")
        assert stdin is None
        if args == _LIST_TABLES:
            self.events.append(("nft", "list-tables"))
            after_delete = ("nft", "delete-handle") in self.events
            if after_delete and self.stop_at_absence:
                self.stopping = True
            if after_delete and self.after_delete is not None:
                self.after_delete()
            entries = [_table()] if self.table_live or (after_delete and self.fail_final_absence) else []
            return NftResult(self.namespace, 0, _raw_readback(*entries), b"")
        if args == _LIST_POLICY:
            assert self.table_live
            self.policy_reads += 1
            self.events.append(("nft", "policy-cleanup" if deadline == self.cleanup_deadline else "policy"))
            policy = _policy()
            if self.policy_reads == self.bad_policy_at:
                policy[0]["table"]["handle"] = 225
            if self.stop_after_install and self.policy_reads == 1:
                self.stopping = True
            if deadline == self.cleanup_deadline and self.after_cleanup_readback is not None:
                self.after_cleanup_readback()
            return NftResult(self.namespace, 0, _raw_readback(*policy), b"")
        if args == _DELETE:
            assert self.table_live
            assert deadline == self.cleanup_deadline
            self.events.append(("nft", "delete-handle"))
            self.table_live = False
            return NftResult(self.namespace, 0, b"", b"")
        raise AssertionError("Session sent an unexpected nft command")

    def installed_listener(self, fd, *, proc_root_fd, proc_root_dev, proc_root_ino):
        assert fd == self.pins.network_fd
        assert (proc_root_fd, proc_root_dev, proc_root_ino) == (
            self.proc_pin.fd, self.proc_pin.dev, self.proc_pin.ino,
        )
        return self

    def retire_exact(self, custody, group, deadline, *, force):
        self.retire(custody, group, deadline, force=force)
        self.closed.add(custody.slot)
        if custody.slot == self.drift_after_role:
            self.drift_namespace()

    def census(self, fd, dev, ino):
        group = roles.RoleCgroup(fd, dev, ino)
        slot = next(name for name, owned in self.groups.items() if owned == group)
        self.censused.append(slot)
        self.events.append(("session", slot))
        if self.finalizing and slot == self.fail_group:
            raise RuntimeError("synthetic group lost during cleanup")
        if not self.finalizing and slot == self.fail_stage_group and self.censused.count(slot) == 1:
            raise RuntimeError("synthetic group lost before handoff")

    def stage_handoff(self, paths, source, source_sha, *, stage_fd, stage_dev, stage_ino,
                      source_uid, source_gid, deadline):
        assert self.closed == set(self.groups)
        assert self.censused == list(self.groups)
        assert self.table_live
        assert deadline == self.deadline
        assert (stage_fd, stage_dev, stage_ino) == (self.stage_pin.fd, self.stage_pin.dev, self.stage_pin.ino)
        assert (source_uid, source_gid) == (self.plan.acquisition_uid, self.pins.acquisition_gid)
        assert hashlib.sha256(source).hexdigest() == source_sha
        self.finalizing = True
        return self.verify_export(paths, source, source_sha, deadline)

    def run(self, pins=None):
        return session.run_guest_session(
            self.pins if pins is None else pins,
            plan_bytes=self.plan_bytes, plan_sha256=self.plan.sha256, run_nft=self.run_nft,
            deadline=self.deadline, cleanup_deadline=self.cleanup_deadline, stop_requested=self.stopped,
        )


class GuestSessionTests(unittest.TestCase):
    def setUp(self):
        scopes = ExitStack()
        self.addCleanup(scopes.close)
        root = Path(scopes.enter_context(tempfile.TemporaryDirectory(prefix="oc-session-")))
        self.guest = _SessionFixture(root, scopes)
        scopes.enter_context(patch.object(roles, "RoleCustody", side_effect=lambda: _FakeCustody(self.guest)))
        scopes.enter_context(patch.object(roles, "RoleIO", side_effect=self.guest.role_io))
        scopes.enter_context(patch.object(roles, "spawn_held_role", side_effect=self.guest.spawn))
        scopes.enter_context(patch.object(roles, "require_empty_cgroup", side_effect=self.guest.require_empty))
        scopes.enter_context(patch.object(roles.DirectControlWitness, "require_clear", autospec=True,
                                         side_effect=self.guest.check_direct))
        constructor = roles.GuestRoleSupervisor.__init__

        def stub_role_witness(authority, **kwargs):
            constructor(authority, **kwargs, direct_control=self.guest.direct_control)

        scopes.enter_context(patch.object(roles.GuestRoleSupervisor, "__init__", stub_role_witness))
        scopes.enter_context(patch.object(session, "GuestListenerVerifier", side_effect=self.guest.installed_listener))
        scopes.enter_context(patch.object(session, "retire_role", side_effect=self.guest.retire_exact))
        scopes.enter_context(patch.object(session, "require_empty_cgroup", side_effect=self.guest.census))
        scopes.enter_context(patch.object(session.peer_acquisition_stage, "finalize_guest_stage",
                                         side_effect=self.guest.stage_handoff))

    def test_composes_verified_firewall_roles_stage_and_final_absence(self):
        result = self.guest.run()
        self.assertEqual(json.loads(result.source_receipt), self.guest.source)
        self.assertFalse(self.guest.table_live)
        self.assertEqual(self.guest.closed, set(self.guest.groups))
        self.assertEqual(self.guest.censused, list(self.guest.groups) * 2)
        events = self.guest.events
        ordered = [
            ("nft", "list-tables"), ("nft", "install"), ("nft", "policy"), ("deny", "spawn"),
            ("deny", "ready"), ("deny", "listener"), ("deny-job", "spawn"), ("pull-proxy", "ready"),
            ("pull-proxy", "listener"), ("pull", "spawn"), ("save", "reap-retire"),
            ("export", "verify"), ("nft", "policy-cleanup"), ("nft", "delete-handle"),
        ]
        cursor = -1
        for event in ordered:
            cursor = events.index(event, cursor + 1)
        policy_observations = [i for i, event in enumerate(events) if event == ("nft", "policy")]
        self.assertEqual(len(policy_observations), 4)
        for slot, observation in zip(("deny", "deny", "pull-proxy"), policy_observations[1:], strict=True):
            self.assertLess(events.index((slot, "ready")), observation)
            self.assertEqual(events[observation + 1], (slot, "listener"))
        self.assertEqual(events[-1], ("nft", "list-tables"))

    def test_namespace_cross_binding_fails_before_any_nft_or_role(self):
        changed = replace(self.guest.pins, namespace=NetNamespace(self.guest.namespace.dev,
                                                                  self.guest.namespace.ino + 1))
        with self.assertRaisesRegex(session.GuestSessionError, "network namespace"):
            self.guest.run(changed)
        self.assertEqual(self.guest.events, [])

    def test_divergent_ambient_namespace_prevents_any_nft_or_role(self):
        self.guest.drift_namespace()
        with self.assertRaisesRegex(session.GuestSessionError, "Supervisor network namespace"):
            self.guest.run()
        self.assertEqual(self.guest.events, [])
        self.assertEqual(self.guest.launches, {})

    def test_proc_lookup_requires_original_borrowed_directory_after_open(self):
        open_file = os.open
        replacement = os.open(self.guest.foreign_namespace.parent, os.O_RDONLY | os.O_DIRECTORY)
        self.addCleanup(os.close, replacement)
        opened = []

        def replace_after_lookup(path, flags, *args, **kwargs):
            current = open_file(path, flags, *args, **kwargs)
            if path == "self/ns/net":
                self.assertEqual(kwargs["dir_fd"], self.guest.proc_pin.fd)
                opened.append(current)
                os.dup2(replacement, kwargs["dir_fd"])
            return current

        with (
            patch.object(os, "open", side_effect=replace_after_lookup),
            self.assertRaisesRegex(session.GuestSessionError, "held procfs"),
        ):
            self.guest.run()
        self.assertEqual(len(opened), 1)
        with self.assertRaises(OSError):
            os.fstat(opened[0])
        self.assertEqual(self.guest.events, [])

    def test_namespace_lookup_preserves_first_control_over_close_interrupt(self):
        first, second = KeyboardInterrupt(), SystemExit(12)
        open_file = os.open
        close = os.close
        opened = []
        closed = []

        def read_namespace(path, flags, *, dir_fd):
            fd = open_file(path, flags, dir_fd=dir_fd)
            opened.append(fd)
            return fd

        def compare_namespace(_fd):
            raise first

        def close_namespace(fd):
            close(fd)
            closed.append(fd)
            raise second

        with (
            patch.object(os, "open", side_effect=read_namespace),
            patch.object(session, "_namespace_identity", side_effect=compare_namespace),
            patch.object(os, "close", side_effect=close_namespace),
            self.assertRaises(KeyboardInterrupt) as result,
        ):
            session._check_namespace(self.guest.pins)
        self.assertIs(result.exception, first)
        self.assertEqual(len(opened), 1)
        self.assertEqual(closed, opened)
        self.assertTrue(first.__notes__)
        self.assertGreater(os.fstat(self.guest.proc_pin.fd).st_ino, 0)

    def test_namespace_drift_after_proxy_retirement_prevents_inspect_launch(self):
        self.guest.drift_after_role = "pull-proxy"
        with self.assertRaisesRegex(session.GuestSessionError, "containment evidence is uncertain"):
            self.guest.run()
        self.assertIn(("pull-proxy", "reap-retire"), self.guest.events)
        self.assertNotIn(("inspect", "spawn"), self.guest.events)
        self.assertEqual(self.guest.censused, list(self.guest.groups))
        self.assertNotIn(("nft", "delete-handle"), self.guest.events)
        self.assertTrue(self.guest.table_live)

    def test_namespace_drift_in_cleanup_readback_prevents_table_delete(self):
        self.guest.after_cleanup_readback = self.guest.drift_namespace
        with self.assertRaisesRegex(session.GuestSessionError, "Supervisor network namespace"):
            self.guest.run()
        self.assertIn(("nft", "policy-cleanup"), self.guest.events)
        self.assertNotIn(("nft", "delete-handle"), self.guest.events)
        self.assertTrue(self.guest.table_live)

    def test_namespace_drift_after_delete_prevents_receipt_publication(self):
        self.guest.after_delete = self.guest.drift_namespace
        with self.assertRaisesRegex(session.GuestSessionError, "Supervisor network namespace"):
            self.guest.run()
        self.assertEqual(self.guest.events[-2:], [("nft", "delete-handle"), ("nft", "list-tables")])

    def test_ambiguous_install_retains_policy_without_starting_roles(self):
        self.guest.fail_install = True
        with self.assertRaises(TimeoutError):
            self.guest.run()
        self.assertEqual(self.guest.events, [("nft", "list-tables"), ("nft", "install")])
        self.assertTrue(self.guest.table_live)

    def test_stop_after_owned_install_cleans_only_after_all_group_checks(self):
        self.guest.stop_after_install = True
        with self.assertRaisesRegex(session.GuestSessionError, "stopped"):
            self.guest.run()
        self.assertEqual(self.guest.launches, {})
        self.assertEqual(self.guest.censused, list(self.guest.groups))
        self.assertFalse(self.guest.table_live)
        self.assertEqual(self.guest.events[-2:], [("nft", "delete-handle"), ("nft", "list-tables")])

    def assert_gate_drift_blocks(self, observation, dependent):
        self.guest.bad_policy_at = observation
        with self.assertRaisesRegex(session.GuestSessionError, "containment evidence is uncertain"):
            self.guest.run()
        self.assertNotIn((dependent, "spawn"), self.guest.events)
        self.assertNotIn(("nft", "delete-handle"), self.guest.events)
        self.assertEqual(self.guest.censused, list(self.guest.groups))
        self.assertTrue(self.guest.table_live)

    def test_firewall_drift_before_deny_job_blocks_dependent_role(self):
        self.assert_gate_drift_blocks(3, "deny-job")

    def test_firewall_drift_before_pull_blocks_dependent_role(self):
        self.assert_gate_drift_blocks(4, "pull")

    def test_uncertain_exact_child_retirement_retains_firewall_even_when_groups_empty(self):
        self.guest.spawn_failure = "placement"
        self.guest.retire_error = RuntimeError("synthetic child outside target group")
        with self.assertRaisesRegex(session.GuestSessionError, "Exact child retirement is uncertain"):
            self.guest.run()
        self.assertIn(("deny", "force-retire"), self.guest.events)
        self.assertEqual(self.guest.censused, list(self.guest.groups))
        self.assertNotIn(("nft", "delete-handle"), self.guest.events)
        self.assertTrue(self.guest.table_live)

    def test_failed_role_with_certain_retirement_and_empty_groups_can_remove_policy(self):
        self.guest.ready_error = RuntimeError("synthetic invalid ready")
        with self.assertRaises(AcquisitionTransactionError):
            self.guest.run()
        self.assertEqual(self.guest.closed, {"deny"})
        self.assertEqual(self.guest.censused, list(self.guest.groups))
        self.assertFalse(self.guest.table_live)
        self.assertEqual(self.guest.events[-2:], [("nft", "delete-handle"), ("nft", "list-tables")])

    def test_failed_group_readback_attempts_remaining_groups_and_retains_policy(self):
        self.guest.fail_group = "deny-job"
        with self.assertRaisesRegex(RuntimeError, "synthetic group lost"):
            self.guest.run()
        self.assertEqual(self.guest.closed, set(self.guest.groups))
        self.assertEqual(self.guest.censused, list(self.guest.groups) * 2)
        self.assertNotIn(("nft", "delete-handle"), self.guest.events)
        self.assertTrue(self.guest.table_live)

    def test_incomplete_empty_readback_blocks_stage_handoff(self):
        self.guest.fail_stage_group = "save"
        with self.assertRaisesRegex(session.GuestSessionError, "containment evidence is uncertain"):
            self.guest.run()
        self.assertFalse(self.guest.finalizing)
        self.assertEqual(self.guest.censused, list(self.guest.groups) * 2)
        self.assertTrue(self.guest.table_live)

    def test_uncertain_listener_readback_retains_policy_after_full_role_cleanup(self):
        self.guest.listener_error = RuntimeError("synthetic listener identity mismatch")
        with self.assertRaisesRegex(session.GuestSessionError, "containment evidence is uncertain"):
            self.guest.run()
        self.assertEqual(self.guest.closed, {"deny"})
        self.assertEqual(self.guest.censused, list(self.guest.groups))
        self.assertTrue(self.guest.table_live)
        self.assertNotIn(("deny-job", "spawn"), self.guest.events)

    def test_control_survives_cleanup_and_ordinary_unproven_retirement_preserves_policy(self):
        stop = KeyboardInterrupt()
        self.guest.ready_error = stop
        self.guest.retire_error = SystemExit(43)
        with self.assertRaises(KeyboardInterrupt) as result:
            self.guest.run()
        self.assertIs(result.exception, stop)
        self.assertTrue(stop.__notes__)
        self.assertEqual(self.guest.censused, list(self.guest.groups))
        self.assertTrue(self.guest.table_live)
        self.assertNotIn(("nft", "delete-handle"), self.guest.events)

    def test_failed_independent_absence_blocks_success(self):
        self.guest.fail_final_absence = True
        with self.assertRaisesRegex(GuestFirewallError, "absence was not confirmed"):
            self.guest.run()
        self.assertEqual(self.guest.events[-2:], [("nft", "delete-handle"), ("nft", "list-tables")])

    def test_operation_deadline_at_final_cleanup_blocks_result(self):
        clock = Mock(return_value=self.guest.deadline - 1)
        self.guest.after_delete = lambda: setattr(clock, "return_value", self.guest.deadline)
        with (
            patch.object(session.time, "monotonic", clock),
            self.assertRaisesRegex(session.GuestSessionError, "deadline"),
        ):
            self.guest.run()
        self.assertFalse(self.guest.table_live)
        self.assertEqual(self.guest.events[-2:], [("nft", "delete-handle"), ("nft", "list-tables")])

    def test_cleanup_deadline_during_independent_absence_blocks_result(self):
        clock = Mock(return_value=self.guest.deadline - 1)
        self.guest.after_delete = lambda: setattr(clock, "return_value", self.guest.cleanup_deadline)
        with (
            patch.object(session.time, "monotonic", clock),
            self.assertRaisesRegex(GuestFirewallError, "deadline"),
        ):
            self.guest.run()
        self.assertEqual(self.guest.events[-2:], [("nft", "delete-handle"), ("nft", "list-tables")])

    def test_stop_at_final_cleanup_blocks_result(self):
        self.guest.stop_at_absence = True
        with self.assertRaisesRegex(session.GuestSessionError, "stopped"):
            self.guest.run()
        self.assertFalse(self.guest.table_live)
        self.assertEqual(self.guest.events[-2:], [("nft", "delete-handle"), ("nft", "list-tables")])


if __name__ == "__main__":
    unittest.main()
