"""Offline lifecycle tests with real private pipe ends and fake roles/cgroups."""

from contextlib import ExitStack, contextmanager
from dataclasses import replace
import errno
import hashlib
import json
import os
from pathlib import Path
import signal
import socket
import stat
import tempfile
import threading
import time
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from peer_acquisition_commands import GuestPaths, build_pull, build_save
from peer_acquisition_stage import finalize_stage
from peer_acquisition_transaction import run_acquisition_transaction
from peer_deny_entry import DENY_RESULT
from peer_guest_role_io import RoleIO, RoleIOError
from peer_origin_server import ServeOutcome
from peer_proxy_entry import main as proxy_entry
import peer_guest_supervisor as supervisor
from test_peer_acquisition_plan import _load, _raw, _record
from test_peer_image_archive import _fixture


class _FakeCustody:
    def __init__(self, owner):
        self.owner = owner
        self.child_stdio_consumed = False
        self.slot = None
        self.finished = False

    def poll_exit(self):
        self.owner.events.append((self.slot, "poll"))
        if self.finished:
            return self.owner.statuses.get(self.slot, 0)
        return None

    def request_graceful_stop(self):
        self.owner.events.append((self.slot, "graceful-stop"))


class _FakeIO:
    def __init__(self, owner, stdin_fd, stdout_fd, stderr_fd, deadline, stop_requested):
        self.owner = owner
        self.parent_fds = (stdin_fd, stdout_fd, stderr_fd)
        self.deadline = deadline
        self.stop_requested = stop_requested
        self.custody = None
        self.child_fds = ()

    @property
    def slot(self):
        return self.custody.slot

    def send_plan(self, raw, digest):
        self.owner.events.append((self.slot, "plan"))
        assert raw is self.owner.plan_bytes
        assert hashlib.sha256(raw).hexdigest() == digest
        assert self.deadline == self.owner.deadline
        assert self.stop_requested() is False

    def read_proxy_ready(self, expected):
        self.owner.events.append((self.slot, "ready"))
        if self.owner.ready_error is not None:
            raise self.owner.ready_error
        assert expected.plan_sha256 == self.owner.plan.sha256
        assert expected.generation == self.owner.launches[self.slot].arguments[1]
        assert expected.proxy_uid == self.owner.plan.proxy_uid

    def read_proxy_outcome(self):
        self.owner.events.append((self.slot, "outcome"))
        self.custody.finished = True
        if self.slot == "deny":
            return self.owner.deny_outcome
        return ServeOutcome(1, authorized_clean=1)

    def read_command_stdout(self, *, stdout_limit):
        self.owner.events.append((self.slot, "stdout"))
        self.custody.finished = True
        self.owner.assert_limit(self.slot, stdout_limit)
        return self.owner.output(self.slot)

    def close(self):
        for fd in self.parent_fds:
            os.close(fd)
        self.owner.events.append((self.slot, "close-parent-stdio"))


class _Offline:
    def __init__(self, root):
        self.plan_bytes = _raw(_record())
        self.plan = _load(self.plan_bytes)
        self.deadline = time.monotonic() + 60
        self.cleanup_deadline = self.deadline + 20
        self.paths = GuestPaths(*(str(root / item) for item in (
            "podman", "home", "runtime", "tmp", "auth.json", "image.tar",
        )))
        self.groups = {slot: supervisor.RoleCgroup(900 + n, 123, 4000 + n)
                       for n, slot in enumerate(("deny", "deny-job", "pull-proxy", "pull", "inspect", "save"))}
        self.bundle = str(root / "sources")
        self.events = []
        self.statuses = {}
        self.nonempty = set()
        self.launches = {}
        self.custodies = {}
        self.ios = []
        self.stopping = False
        self.spawn_failure = None
        self.ready_error = None
        self.retire_error = None
        self.listener_error = None
        self.direct_port = 18234
        self.deny_result = DENY_RESULT
        self.deny_outcome = ServeOutcome(1, policy_denied=1)
        self.archive, self.source = _fixture()

    def stopped(self):
        return self.stopping

    def adapter(self, **overrides):
        return supervisor.GuestRoleSupervisor(**({
            "plan_bytes": self.plan_bytes, "plan_sha256": self.plan.sha256, "package_root": self.bundle,
            "paths": self.paths, "acquisition_gid": 4401, "proxy_gid": 4402, "groups": self.groups,
            "deadline": self.deadline, "cleanup_deadline": self.cleanup_deadline,
            "stop_requested": self.stopped, "retire_role": self.retire,
            "verify_listener": self.verify_listener, "direct_control": self.direct_control,
            "verify_export": self.verify_export,
        } | overrides))

    def role_io(self, **kwargs):
        role = _FakeIO(self, **kwargs)
        self.ios.append(role)
        return role

    def spawn(self, launch, *, cgroup_fd, cgroup_dev, cgroup_ino, stdio, deadline,
              stop_requested, custody):
        group = supervisor.RoleCgroup(cgroup_fd, cgroup_dev, cgroup_ino)
        slot = next(key for key, value in self.groups.items() if value == group)
        self.launches[slot] = launch
        self.custodies[slot] = custody
        self.events.append((slot, "spawn"))
        assert deadline == self.deadline
        assert stop_requested() is False
        custody.slot = slot
        io = self.ios[-1]
        io.custody = custody
        io.child_fds = stdio.stdin, stdio.stdout, stdio.stderr
        if self.spawn_failure == "preflight":
            raise RuntimeError("synthetic failed spawn preflight")

        custody.child_stdio_consumed = True
        for fd in io.child_fds:
            os.close(fd)
        if self.spawn_failure == "placement":
            raise RuntimeError("synthetic placement not established")
        if self.spawn_failure == "late-stop":
            self.stopping = True

    def require_empty(self, fd, dev, ino):
        group = supervisor.RoleCgroup(fd, dev, ino)
        slot = next(key for key, value in self.groups.items() if value == group)
        self.events.append((slot, "empty-cgroup"))
        assert self.custodies[slot].finished
        if slot in self.nonempty:
            raise RuntimeError("synthetic descendants remain")

    def retire(self, custody, group, deadline, *, force):
        slot = next(key for key, value in self.groups.items() if value == group)
        assert deadline == self.cleanup_deadline
        assert custody is self.custodies.get(slot, custody)
        self.events.append((slot, "force-retire" if force else "reap-retire"))
        for role in self.ios:
            if role.custody is custody:
                for fd in (*role.child_fds, *role.parent_fds):
                    try:
                        os.fstat(fd)
                    except OSError:
                        continue
                    raise AssertionError("Retirement got an open role stdio endpoint")
        if self.retire_error is not None:
            raise self.retire_error

    def verify_listener(self, expected, custody, group, deadline):
        assert deadline == self.deadline
        assert custody is self.custodies[custody.slot]
        assert group == self.groups[custody.slot]
        assert expected.purpose == ("deny" if custody.slot == "deny" else "pull")
        self.events.append((custody.slot, "listener"))
        if self.listener_error is not None:
            raise self.listener_error

    @contextmanager
    def direct_control(self, proxy, deadline):
        assert proxy.purpose == "deny"
        assert deadline == self.deadline
        self.events.append(("deny", "direct-positive"))
        try:
            yield supervisor.DirectControlWitness(None, ("127.0.0.1", self.direct_port), (55, 4, 123))
        finally:
            self.events.append(("deny", "direct-close"))

    def check_direct(self, witness, deadline):
        assert deadline == self.deadline
        assert witness.port == self.direct_port
        self.events.append(("deny", "direct-clear"))

    def verify_export(self, paths, source, source_sha, deadline):
        assert paths == self.paths
        assert deadline == self.deadline
        assert hashlib.sha256(source).hexdigest() == source_sha
        self.events.append(("export", "verify"))
        return finalize_stage(paths.archive, source)

    @staticmethod
    def assert_limit(slot, limit):
        assert limit == {"deny-job": len(DENY_RESULT), "pull": 72, "inspect": 128 * 1024, "save": 4096}[slot]

    def output(self, slot):
        if slot == "deny-job":
            return self.deny_result
        if slot == "pull":
            return ("sha256:" + self.source["image_id"] + "\n").encode("ascii")
        if slot == "inspect":
            return json.dumps([{
                "Id": self.source["image_id"], "Os": "linux", "Architecture": "amd64",
                "RepoDigests": [self.plan.pull_reference],
                "RootFS": {"Type": "layers", "Layers": self.source["diff_ids"]},
            }]).encode("ascii")
        path = Path(self.paths.archive)
        path.write_bytes(self.archive)
        path.chmod(0o600)
        return b""


class GuestSupervisorTests(unittest.TestCase):
    def setUp(self):
        scopes = ExitStack()
        self.addCleanup(scopes.close)
        root = Path(scopes.enter_context(tempfile.TemporaryDirectory(prefix="oc-supervisor-")))
        self.local = _Offline(root)
        scopes.enter_context(patch.object(supervisor, "RoleCustody", side_effect=lambda: _FakeCustody(self.local)))
        scopes.enter_context(patch.object(supervisor, "RoleIO", side_effect=self.local.role_io))
        scopes.enter_context(patch.object(supervisor, "spawn_held_role", side_effect=self.local.spawn))
        scopes.enter_context(patch.object(supervisor, "require_empty_cgroup", side_effect=self.local.require_empty))
        self.direct = scopes.enter_context(
            patch.object(supervisor.DirectControlWitness, "require_clear", autospec=True,
                         side_effect=self.local.check_direct)
        )
        self.guest = self.local.adapter()

    def deny(self):
        return self.guest.verify_deny_probe(self.local.plan, self.local.deadline)

    def test_current_transaction_runs_all_exact_roles_and_proves_exit_before_retirement(self):
        result = run_acquisition_transaction(self.local.plan, self.local.paths, self.guest,
                                             deadline=self.local.deadline)
        source = json.loads(result.source_receipt)
        self.assertEqual(source, self.local.source)
        self.assertEqual(result.export_receipt_sha256, hashlib.sha256(result.export_receipt).hexdigest())
        self.assertNotEqual(result.deny_probe.generation, result.pull_proxy.generation)
        self.assertEqual(list(self.local.launches), ["deny", "deny-job", "pull-proxy", "pull", "inspect", "save"])
        for slot in self.local.launches:
            relevant = [event for seen, event in self.local.events if seen == slot]
            self.assertLess(relevant.index("poll"), relevant.index("empty-cgroup"))
            self.assertEqual(relevant[-3:], ["empty-cgroup", "close-parent-stdio", "reap-retire"])
        for slot in ("pull", "inspect", "save"):
            launch = self.local.launches[slot]
            self.assertIs(launch.plan_bytes, self.local.plan_bytes)
            self.assertEqual(launch.arguments[:2], (slot, self.local.plan.sha256))
        job = self.local.launches["deny-job"]
        self.assertEqual((job.role, job.gid), ("deny", 4401))
        self.assertIs(job.plan_bytes, self.local.plan_bytes)
        self.assertEqual(job.arguments, (self.local.plan.sha256, str(self.local.direct_port)))
        events = self.local.events
        self.assertLess(events.index(("deny", "ready")), events.index(("deny", "listener")))
        self.assertLess(events.index(("deny", "listener")), events.index(("deny", "direct-positive")))
        witnesses = [index for index, event in enumerate(events) if event == ("deny", "direct-clear")]
        self.assertEqual(len(witnesses), 2)
        deny_listener_checks = [i for i, event in enumerate(events) if event == ("deny", "listener")]
        self.assertEqual(len(deny_listener_checks), 2)
        self.assertLess(witnesses[0], deny_listener_checks[1])
        self.assertLess(deny_listener_checks[1], events.index(("deny-job", "spawn")))
        self.assertLess(events.index(("deny-job", "reap-retire")), witnesses[1])
        self.assertLess(witnesses[1], events.index(("deny", "direct-close")))
        self.assertLess(events.index(("deny", "direct-close")), events.index(("deny", "outcome")))
        proofs = [index for index, event in enumerate(events) if event == ("pull-proxy", "listener")]
        self.assertEqual(len(proofs), 1)
        self.assertLess(events.index(("pull-proxy", "ready")), proofs[0])
        self.assertLess(proofs[0], events.index(("pull", "spawn")))
        self.assertEqual(events[proofs[0] + 1], ("pull-proxy", "poll"))
        self.assertLess(events.index(("pull", "reap-retire")), events.index(("pull-proxy", "graceful-stop")))
        self.assertLess(events.index(("pull-proxy", "reap-retire")), events.index(("inspect", "spawn")))

    def test_actual_role_io_reads_proxy_entrypoint_over_private_pipes(self):
        proceed = threading.Event()
        children = {}
        statuses = {}

        def listener(*_args, on_ready, **_kwargs):
            on_ready()
            if not proceed.wait(timeout=2):
                raise RuntimeError("synthetic deny control timed out")
            return ServeOutcome(1, policy_denied=1)

        def spawn(launch, *, stdio, custody, **_kwargs):
            slot = "deny" if launch.role == "proxy" else "deny-job"
            self.local.custodies[slot] = custody
            custody.slot = slot
            custody.child_stdio_consumed = True

            def run():
                with (os.fdopen(stdio.stdin, "rb", buffering=0) as source,
                      os.fdopen(stdio.stdout, "wb", buffering=0) as output,
                      os.fdopen(stdio.stderr, "wb", buffering=0)):
                    if slot == "deny":
                        statuses[slot] = proxy_entry(list(launch.arguments), source, output)
                    else:
                        if source.read() == self.local.plan_bytes:
                            output.write(DENY_RESULT)
                            statuses[slot] = 0
                        proceed.set()
                custody.finished = True

            child = threading.Thread(target=run, daemon=True)
            children[slot] = child
            child.start()

        def retire(custody, group, deadline, *, force):
            proceed.set()
            child = children[custody.slot]
            child.join(timeout=2)
            self.assertFalse(child.is_alive())
            self.assertFalse(force)
            self.local.retire(custody, group, deadline, force=force)

        self.guest = self.local.adapter(retire_role=retire)
        with (patch.object(supervisor, "RoleIO", RoleIO),
              patch.object(supervisor, "spawn_held_role", side_effect=spawn),
              patch("peer_proxy_entry.require_unprivileged_uid"),
              patch("peer_proxy_entry.serve_loopback", side_effect=listener)):
            result = self.deny()
        self.assertEqual(statuses, {"deny": 0, "deny-job": 0})
        self.assertEqual(result.outcome, ServeOutcome(1, policy_denied=1))

    def test_partial_pipe_allocation_closes_allocated_ends_and_retires(self):
        pipe = os.pipe2
        created = []

        def allocate(flags):
            if created:
                raise OSError("synthetic second pipe allocation failure")
            ends = pipe(flags)
            created.extend(ends)
            return ends

        with (
            patch.object(supervisor.os, "pipe2", side_effect=allocate),
            self.assertRaisesRegex(OSError, "pipe allocation"),
        ):
            self.deny()
        self.assertEqual(len(created), 2)
        for fd in created:
            with self.assertRaises(OSError):
                os.fstat(fd)
        self.assertEqual(self.local.events, [("deny", "force-retire")])

    def test_missing_or_failing_listener_proof_rejects_deny_before_controls(self):
        with self.assertRaisesRegex(supervisor.SupervisorError, "reviewed guest role authority"):
            self.local.adapter(verify_listener=None)
        self.assertEqual(self.local.events, [])
        for verdict in (False, RuntimeError("synthetic listener mismatch")):
            with self.subTest(verdict=verdict):
                self.local.events.clear()

                def verify(*args, verdict=verdict):
                    self.local.verify_listener(*args)
                    if isinstance(verdict, Exception):
                        raise verdict
                    return verdict

                self.guest = self.local.adapter(verify_listener=verify)
                with self.assertRaises(RuntimeError):
                    self.deny()
                self.assertIn(("deny", "listener"), self.local.events)
                self.assertNotIn(("deny", "direct-positive"), self.local.events)
                self.assertEqual(self.local.events[-1], ("deny", "force-retire"))

    def test_listener_proof_failure_at_pull_dispatch_refuses_the_command(self):
        proofs = []

        def verify(expected, custody, group, deadline):
            self.local.verify_listener(expected, custody, group, deadline)
            if expected.purpose == "pull":
                proofs.append(expected)
                raise RuntimeError("synthetic changed listener")

        self.guest = self.local.adapter(verify_listener=verify)
        self.deny()
        deadline = self.local.deadline
        pull = build_pull(self.local.plan, self.local.paths)
        with ExitStack() as stack:
            proxy = stack.enter_context(self.guest.pull_proxy(self.local.plan, deadline))
            self.assertEqual(proofs, [])
            # Forward the dispatch failure into the active proxy so it takes the exceptional exit.
            active_proxy = stack.pop_all()
            with self.assertRaisesRegex(RuntimeError, "changed listener"), active_proxy:
                self.guest.execute(pull, deadline, stdout_limit=72)
        self.assertEqual(len(proofs), 1)
        self.assertEqual(proofs[0].generation, proxy.generation)
        self.assertNotIn(("pull", "spawn"), self.local.events)
        self.assertEqual(self.local.events[-1], ("pull-proxy", "force-retire"))

    def test_checks_fresh_exit_and_stop_after_listener_proof(self):
        for failure in ("exit", "stop"):
            with self.subTest(failure=failure):
                self.local.events.clear()
                self.local.stopping = False

                def verify(expected, custody, group, deadline, *, failure=failure):
                    self.local.verify_listener(expected, custody, group, deadline)
                    if failure == "exit":
                        custody.finished = True
                    else:
                        self.local.stopping = True

                self.guest = self.local.adapter(verify_listener=verify)
                with self.assertRaises(supervisor.SupervisorError):
                    self.deny()
                self.assertEqual(self.local.events[-4:], [
                    ("deny", "listener"), ("deny", "poll"),
                    ("deny", "close-parent-stdio"), ("deny", "force-retire"),
                ])

    def test_plan_send_failure_after_partial_or_full_bytes_is_terminal(self):
        for full in (False, True):
            with self.subTest(full=full):
                self._check_plan_send_failure_is_terminal(full)

    def _check_plan_send_failure_is_terminal(self, full):
        write = os.write
        close = os.close
        self.local.events.clear()
        child_pipes = []
        collected = []
        written = []
        custody_seen = []
        stdin = []

        def role_io(**kwargs):
            stdin.append(kwargs["stdin_fd"])
            return RoleIO(**kwargs)

        def spawn(_launch, *, stdio, custody, **_kwargs):
            custody_seen.append(custody)
            custody.child_stdio_consumed = True
            for fd in (stdio.stdin, stdio.stdout, stdio.stderr):
                child_pipes.append(os.dup(fd))
                close(fd)
            os.set_blocking(child_pipes[0], False)

        def write_plan(fd, data):
            if fd != stdin[0]:
                return write(fd, data)
            written.append(bytes(data))
            if full:
                return write(fd, data)
            if len(written) == 1:
                return write(fd, data[:7])
            raise OSError(errno.EIO, "synthetic plan write failure")

        def close_plan(fd):
            close(fd)
            if full and stdin and fd == stdin[0]:
                raise OSError(errno.EIO, "synthetic uncertainty after plan EOF")

        def retire(custody, group, deadline, *, force):
            self.assertIs(custody, custody_seen[0])
            self.assertEqual(group, self.local.groups["deny"])
            self.assertEqual(deadline, self.local.cleanup_deadline)
            self.assertTrue(force)
            try:
                collected.append(os.read(child_pipes[0], len(self.local.plan_bytes) + 1))
                self.assertEqual(os.read(child_pipes[0], 1), b"")
            finally:
                for fd in child_pipes:
                    close(fd)
            if full:
                raise RuntimeError("synthetic retirement unproven; quarantine")

        self.guest = self.local.adapter(retire_role=retire)
        with (patch.object(supervisor, "RoleIO", side_effect=role_io),
              patch.object(supervisor, "spawn_held_role", side_effect=spawn),
              patch.object(supervisor.os, "write", side_effect=write_plan),
              patch.object(supervisor.os, "close", side_effect=close_plan)):
            if full:
                with self.assertRaisesRegex(RuntimeError, "quarantine"):
                    self.deny()
            else:
                with self.assertRaises(RoleIOError):
                    self.deny()
            with self.assertRaisesRegex(supervisor.SupervisorError, "operation order"):
                self.deny()
        self.assertEqual(len(custody_seen), 1)
        self.assertEqual(len(written), 1 if full else 2)
        expected = self.local.plan_bytes if full else self.local.plan_bytes[:7]
        self.assertEqual(collected, [expected])
        self.assertEqual(self.local.events, [])

    def test_valid_proxy_records_do_not_override_nonzero_exit(self):
        self.local.statuses["deny"] = 2
        with self.assertRaisesRegex(supervisor.SupervisorError, "exit status"):
            self.deny()
        self.assertIn(("deny", "outcome"), self.local.events)
        self.assertNotIn(("deny", "empty-cgroup"), self.local.events)
        self.assertEqual(self.local.events[-1], ("deny", "force-retire"))

    def test_valid_command_stdout_does_not_override_nonempty_cgroup(self):
        self.local.nonempty.add("pull")
        self.deny()
        deadline = self.local.deadline
        pull = build_pull(self.local.plan, self.local.paths)
        with (
            self.assertRaisesRegex(RuntimeError, "descendants remain"),
            self.guest.pull_proxy(self.local.plan, deadline),
        ):
            self.guest.execute(pull, deadline, stdout_limit=72)
        with self.assertRaisesRegex(supervisor.SupervisorError, "verified command quiescence"):
            self.guest.verify_command_quiescence(deadline)
        self.assertIn(("pull", "stdout"), self.local.events)
        self.assertIn(("pull", "force-retire"), self.local.events)
        self.assertEqual(self.local.events[-1], ("pull-proxy", "force-retire"))

    def test_no_network_role_before_ready_and_no_command_with_changed_argv_or_environment(self):
        deadline = self.local.deadline
        pull = build_pull(self.local.plan, self.local.paths)
        with self.assertRaisesRegex(supervisor.SupervisorError, "operation order"):
            self.guest.execute(pull, deadline, stdout_limit=72)
        self.deny()
        wrong = (replace(pull, env={}), replace(pull, argv=pull.argv + ("changed",)))
        offline = build_save(self.local.paths, self.local.source["image_id"])
        with ExitStack() as stack:
            stack.enter_context(self.guest.pull_proxy(self.local.plan, deadline))
            for command in wrong:
                with self.assertRaisesRegex(supervisor.SupervisorError, "did not match"):
                    self.guest.execute(command, deadline, stdout_limit=72)
            with self.assertRaisesRegex(supervisor.SupervisorError, "operation order"):
                self.guest.execute(offline, deadline, stdout_limit=4096)
            with self.assertRaisesRegex(supervisor.SupervisorError, "operation order"):
                stack.close()
        self.assertNotIn("pull", self.local.launches)

    def test_on_spawn_failure_retirement_retains_custody_and_closes_owned_ends_once(self):
        for mode in ("preflight", "placement", "late-stop"):
            with self.subTest(mode=mode):
                self.guest = self.local.adapter()
                self.local.events.clear()
                self.local.spawn_failure = mode
                self.local.stopping = False
                with self.assertRaises(RuntimeError):
                    self.deny()
                self.assertNotIn(("deny", "plan"), self.local.events)
                self.assertEqual(self.local.events[-2:], [
                    ("deny", "close-parent-stdio"), ("deny", "force-retire"),
                ])

    def test_active_control_flow_survives_retirement_failure(self):
        problem = KeyboardInterrupt()
        self.local.ready_error = problem
        self.local.retire_error = RuntimeError("synthetic retirement failure")
        with self.assertRaises(KeyboardInterrupt) as result:
            self.deny()
        self.assertIs(result.exception, problem)
        self.assertEqual(self.local.events[-1], ("deny", "force-retire"))
        self.assertEqual(problem.__notes__, ["Supervised role cleanup did not complete"])

    def test_first_control_survives_distinct_close_and_retirement_controls(self):
        close = _FakeIO.close
        for primary in (KeyboardInterrupt(), SystemExit(23)):
            with self.subTest(primary=type(primary)):
                self.local.events.clear()
                self.local.ready_error = primary
                self.local.retire_error = SystemExit(99)
                self.guest = self.local.adapter()

                def close_then_interrupt(role):
                    close(role)
                    raise KeyboardInterrupt()

                with (
                    patch.object(_FakeIO, "close", close_then_interrupt),
                    self.assertRaises(type(primary)) as result,
                ):
                    self.deny()
                self.assertIs(result.exception, primary)
                self.assertEqual(self.local.events[-2:], [
                    ("deny", "close-parent-stdio"), ("deny", "force-retire"),
                ])
                self.assertEqual(primary.__notes__, ["Supervised role cleanup did not complete"] * 2)

    def test_first_cleanup_control_survives_other_owned_closes(self):
        close = os.close
        first, second = KeyboardInterrupt(), SystemExit(45)
        reader, writer = os.pipe2(os.O_CLOEXEC)
        seen = []

        def close_then_interrupt(fd):
            close(fd)
            seen.append(fd)
            raise first if fd == writer else second

        custody = _FakeCustody(self.local)
        with (
            patch.object(supervisor.os, "close", side_effect=close_then_interrupt),
            self.assertRaises(KeyboardInterrupt) as result,
        ):
            supervisor._close_stdio((reader, writer), None, custody)
        self.assertIs(result.exception, first)
        self.assertEqual(seen, [writer, reader])
        self.assertEqual(first.__notes__, ["Supervised role cleanup did not complete"])

    def test_lone_cleanup_control_propagates_and_refuses_success(self):
        error = SystemExit(41)
        self.local.retire_error = error
        with self.assertRaises(SystemExit) as result:
            self.deny()
        self.assertIs(result.exception, error)
        self.assertIn(("deny-job", "reap-retire"), self.local.events)
        self.assertEqual(self.local.events[-1], ("deny", "force-retire"))

    def test_bare_or_unqualified_control_port_cannot_launch_deny_job(self):
        for witness in (
            self.local.direct_port,
            supervisor.DirectControlWitness(None, ("127.0.0.1", self.local.plan.proxy_port), (55, 4, 1)),
            supervisor.DirectControlWitness(None, ("127.0.0.2", self.local.direct_port), (55, 4, 1)),
        ):
            with self.subTest(witness=witness):
                self.local.events.clear()

                @contextmanager
                def foreign_control(_expectation, _deadline, *, witness=witness):
                    yield witness

                self.guest = self.local.adapter(direct_control=foreign_control)
                with self.assertRaisesRegex(supervisor.SupervisorError, "retained direct control witness"):
                    self.deny()
                self.assertNotIn(("deny-job", "spawn"), self.local.events)
                self.assertEqual(self.local.events[-1], ("deny", "force-retire"))

    def test_deny_job_requires_fixed_stdout_and_exit_zero_before_reaping(self):
        for fault in ("stdout", "exit status"):
            with self.subTest(fault=fault):
                self.local.events.clear()
                self.local.deny_result = b"unexpected" if fault == "stdout" else DENY_RESULT
                self.local.statuses["deny-job"] = 0 if fault == "stdout" else 2
                self.guest = self.local.adapter()
                with self.assertRaisesRegex(supervisor.SupervisorError, "fixed result|exit status"):
                    self.deny()
                self.assertIn(("deny-job", "force-retire"), self.local.events)
                self.assertNotIn(("deny", "outcome"), self.local.events)
                self.assertEqual(self.local.events[-1], ("deny", "force-retire"))

    def test_bad_post_job_witness_blocks_proxy_outcome_and_retry(self):
        def verify(witness, deadline):
            self.local.check_direct(witness, deadline)
            if ("deny-job", "reap-retire") in self.local.events:
                raise supervisor.SupervisorError("synthetic foreign post-job accept")

        self.direct.side_effect = verify
        with self.assertRaisesRegex(supervisor.SupervisorError, "post-job accept"):
            self.deny()
        with self.assertRaisesRegex(supervisor.SupervisorError, "operation order"):
            self.deny()
        self.assertIn(("deny-job", "reap-retire"), self.local.events)
        self.assertNotIn(("deny", "outcome"), self.local.events)
        self.assertEqual(self.local.events[-2:], [
            ("deny", "close-parent-stdio"), ("deny", "force-retire"),
        ])

    def test_deny_proxy_listener_requires_fresh_proof_after_positive_control(self):
        def verify(*args):
            self.local.verify_listener(*args)
            if ("deny", "direct-positive") in self.local.events:
                raise RuntimeError("synthetic proxy listener changed")

        self.guest = self.local.adapter(verify_listener=verify)
        with self.assertRaisesRegex(RuntimeError, "listener changed"):
            self.deny()
        self.assertNotIn(("deny-job", "spawn"), self.local.events)
        self.assertIn(("deny", "direct-close"), self.local.events)
        self.assertEqual(self.local.events[-1], ("deny", "force-retire"))

    def test_control_context_cannot_suppress_interrupt_or_forge_completion(self):
        for replace_control in (False, True):
            with self.subTest(replace_control=replace_control):
                self.local.events.clear()
                problem = KeyboardInterrupt()
                self.direct.side_effect = problem

                @contextmanager
                def context(*args, replace_control=replace_control):
                    with self.local.direct_control(*args) as witness:
                        try:
                            yield witness
                        except KeyboardInterrupt:
                            if replace_control:
                                raise RuntimeError("synthetic replacement")

                self.guest = self.local.adapter(direct_control=context)
                with self.assertRaises(KeyboardInterrupt) as captured:
                    self.deny()
                self.assertIs(captured.exception, problem)
                self.assertNotIn(("deny-job", "spawn"), self.local.events)
                self.assertEqual(self.local.events[-1], ("deny", "force-retire"))

    def test_context_suppression_of_an_ordinary_deny_failure_cannot_advance(self):
        self.local.deny_result = b"unexpected"

        @contextmanager
        def suppress(*args):
            with self.local.direct_control(*args) as witness:
                try:
                    yield witness
                except supervisor.SupervisorError:
                    pass

        self.guest = self.local.adapter(direct_control=suppress)
        with self.assertRaisesRegex(supervisor.SupervisorError, "did not establish completion"):
            self.deny()
        self.assertIn(("deny-job", "force-retire"), self.local.events)
        self.assertNotIn(("deny", "outcome"), self.local.events)

    def test_deny_proxy_worker_receipt_remains_independently_required(self):
        self.local.deny_outcome = ServeOutcome(1, authorized_clean=1)
        with self.assertRaisesRegex(supervisor.SupervisorError, "one denied worker"):
            self.deny()
        self.assertIn(("deny-job", "reap-retire"), self.local.events)
        self.assertEqual(self.local.events[-1], ("deny", "force-retire"))

    def test_prohibits_shared_cgroup_descriptors_and_inode_aliases(self):
        groups = dict(self.local.groups)
        a, b = groups["deny"], groups["pull"]
        for alias in (replace(b, fd=a.fd), replace(b, dev=a.dev, ino=a.ino)):
            with self.subTest(alias=alias):
                groups["pull"] = alias
                with self.assertRaisesRegex(supervisor.SupervisorError, "distinct pinned"):
                    self.local.adapter(groups=groups)


class DirectControlTests(unittest.TestCase):
    def setUp(self):
        plan = _load(_raw(_record()))
        self.expectation = supervisor.ProxyRecordExpectation.from_plan(plan, "deny-synthetic", "deny")
        self.now = 1.0
        self.deadline = 10
        self.endpoint = ("127.0.0.1", 18234)
        self.peer = ("127.0.0.1", 42100)
        self.listener, self.client, self.accepted = (Mock() for _ in range(3))
        self.listener.family, self.listener.type = socket.AF_INET, socket.SOCK_STREAM
        self.listener.fileno.return_value = 55
        self.listener.getsockname.return_value = self.endpoint
        self.listener.getsockopt.return_value = 1
        self.listener.getblocking.return_value = False
        self.listener.accept.side_effect = [(self.accepted, self.peer), BlockingIOError, BlockingIOError]
        self.client.getsockname.return_value = self.peer
        self.client.getpeername.return_value = self.endpoint
        self.accepted.getpeername.return_value = self.peer
        self.accepted.getsockname.return_value = self.endpoint
        self.accepted.family, self.accepted.type = socket.AF_INET, socket.SOCK_STREAM
        scopes = ExitStack()
        self.addCleanup(scopes.close)
        self.constructor = scopes.enter_context(
            patch.object(supervisor.socket, "socket", side_effect=(self.listener, self.client))
        )
        self.identity = scopes.enter_context(patch.object(
            supervisor.os, "fstat",
            return_value=SimpleNamespace(st_dev=4, st_ino=123, st_mode=stat.S_IFSOCK),
        ))
        scopes.enter_context(patch.object(supervisor.os, "getresuid", return_value=(0, 0, 0)))
        scopes.enter_context(patch.object(supervisor.time, "monotonic", side_effect=lambda: self.now))

    def context(self):
        return supervisor.open_direct_control(self.expectation, self.deadline)

    def test_local_root_positive_pair_is_closed_before_witness_and_negative_checks(self):
        with self.context() as control:
            self.assertIs(type(control), supervisor.DirectControlWitness)
            self.assertEqual(control.port, self.endpoint[1])
            self.client.close.assert_called_once()
            self.accepted.close.assert_called_once()
            self.listener.close.assert_not_called()
            control.require_clear(self.deadline)
            control.require_clear(self.deadline)
        self.listener.close.assert_called_once()
        self.listener.bind.assert_called_once_with(("127.0.0.1", 0))
        self.listener.listen.assert_called_once_with(1)
        self.client.connect.assert_called_once_with(self.endpoint)
        self.listener.setblocking.assert_called_once_with(False)
        self.assertEqual([call.args for call in self.constructor.call_args_list],
                         [(socket.AF_INET, socket.SOCK_STREAM)] * 2)

    def test_positive_accept_from_foreign_peer_refuses_witness_and_closes_every_socket(self):
        self.listener.accept.side_effect = [(self.accepted, ("127.0.0.1", 49999))]
        with (
            self.assertRaisesRegex(supervisor.SupervisorError, "positive control endpoints"),
            self.context(),
        ):
            self.fail("Foreign accepted peer yielded a witness")
        for mock in (self.listener, self.client, self.accepted):
            mock.close.assert_called_once()

    def test_listener_must_not_bind_existing_proxy_port_or_wildcard(self):
        for endpoint in (("127.0.0.1", self.expectation.port), ("0.0.0.0", self.endpoint[1])):
            with self.subTest(endpoint=endpoint):
                self.listener.getsockname.return_value = endpoint
                self.constructor.side_effect = (self.listener, self.client)
                self.constructor.reset_mock()
                with (
                    self.assertRaisesRegex(supervisor.SupervisorError, "separate loopback port"),
                    self.context(),
                ):
                    self.fail("Invalid direct listener endpoint yielded a witness")
                self.constructor.assert_called_once_with(socket.AF_INET, socket.SOCK_STREAM)
        self.client.connect.assert_not_called()

    def test_late_positive_observation_closes_without_yielding_witness(self):
        def late(_address):
            self.now = 2

        self.client.connect.side_effect = late
        with self.assertRaisesRegex(supervisor.SupervisorError, "deadline"), self.context():
            self.fail("Late positive connection yielded a witness")
        self.listener.accept.assert_not_called()
        self.listener.close.assert_called_once()
        self.client.close.assert_called_once()

    def test_witness_rechecks_identity_and_refuses_queued_connection(self):
        unexpected = Mock()
        self.listener.accept.side_effect = [(self.accepted, self.peer), (unexpected, self.peer)]
        with self.context() as control:
            with self.assertRaisesRegex(supervisor.SupervisorError, "Unexpected connection"):
                control.require_clear(self.deadline)
            unexpected.close.assert_called_once()
            self.identity.return_value.st_ino = 124
            with self.assertRaisesRegex(supervisor.SupervisorError, "witness changed"):
                control.require_clear(self.deadline)
        self.listener.close.assert_called_once()

    def _mock_close_interrupts(self, *endpoints):
        mask = {signal.SIGUSR1}
        stop_signals = {signal.SIGINT, signal.SIGTERM}
        pending = []
        retired = []

        def change_mask(operation, signals):
            previous = mask.copy()
            if operation == signal.SIG_BLOCK:
                mask.update(signals)
            else:
                self.assertEqual(operation, signal.SIG_SETMASK)
                mask.clear()
                mask.update(signals)
                if pending and not stop_signals <= mask:
                    raise pending.pop(0)
            return previous

        def closing(name, interruption):
            def close():
                if interruption is not None and not stop_signals <= mask:
                    raise interruption
                retired.append((name, stop_signals <= mask))
                if interruption is not None:
                    pending.append(interruption)
            return close

        for name, endpoint, interrupt in endpoints:
            endpoint.close.side_effect = closing(name, interrupt)
        return patch("signal.pthread_sigmask", side_effect=change_mask), mask, retired

    def test_first_cleanup_interrupt_preserves_all_direct_socket_retirements(self):
        first, later = KeyboardInterrupt(), SystemExit(23)
        masked, mask, retired = self._mock_close_interrupts(
            ("accepted", self.accepted, first), ("client", self.client, later),
            ("listener", self.listener, None),
        )
        with masked, self.assertRaises(KeyboardInterrupt) as observed, self.context():
            self.fail("Cleanup interruption yielded a witness")
        self.assertIs(observed.exception, first)
        self.assertEqual(retired, [("accepted", True), ("client", True), ("listener", True)])
        self.assertEqual(mask, {signal.SIGUSR1})

    def test_owned_listener_close_defers_late_control_and_preserves_active_exit(self):
        original, late = SystemExit(7), KeyboardInterrupt()
        masked, mask, retired = self._mock_close_interrupts(
            ("accepted", self.accepted, None), ("client", self.client, None),
            ("listener", self.listener, late),
        )
        with masked, self.assertRaises(SystemExit) as observed, self.context():
            raise original
        self.assertIs(observed.exception, original)
        self.assertEqual(retired, [("accepted", True), ("client", True), ("listener", True)])
        self.assertEqual(mask, {signal.SIGUSR1})

    def test_unexpected_accept_socket_is_retired_before_stop_restoration(self):
        unexpected, primary = Mock(), KeyboardInterrupt()
        self.listener.accept.side_effect = [(self.accepted, self.peer), (unexpected, self.peer)]
        masked, mask, retired = self._mock_close_interrupts(
            ("accepted", self.accepted, None), ("client", self.client, None),
            ("unexpected", unexpected, primary), ("listener", self.listener, None),
        )
        with masked, self.assertRaises(KeyboardInterrupt) as observed, self.context() as control:
            control.require_clear(self.deadline)
        self.assertIs(observed.exception, primary)
        self.assertEqual(retired, [("accepted", True), ("client", True),
                                   ("unexpected", True), ("listener", True)])
        self.assertEqual(mask, {signal.SIGUSR1})


if __name__ == "__main__":
    unittest.main()
