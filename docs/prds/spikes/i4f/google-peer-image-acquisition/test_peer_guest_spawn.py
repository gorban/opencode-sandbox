"""Synthetic role spawn ordering using modeled child operations and local pipes."""

from contextlib import ExitStack, contextmanager, suppress
from dataclasses import replace
import os
import signal
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from peer_guest_held_role import HeldRoleError
import peer_guest_spawn as spawn
from test_peer_acquisition_plan import _raw, _record, _sha


_CHILD_PID = 42001
_CGROUP_FD = 900
_PACKAGE = "/var/lib/acquisition/package"


class _ChildExited(BaseException):
    pass


@contextmanager
def _local_pipes():
    stdin, stdout, stderr, release = (os.pipe2(os.O_CLOEXEC) for _ in range(4))
    witness = os.dup(release[0])
    os.set_blocking(witness, False)
    try:
        yield spawn.ChildStdio(stdin[0], stdout[1], stderr[1]), release, witness
    finally:
        for fd in (*stdin, *stdout, *stderr, *release, witness):
            with suppress(OSError):
                os.close(fd)


class GuestSpawnTests(unittest.TestCase):
    def setUp(self):
        plan = _raw(_record())
        digest = _sha(plan)
        self.proxy = spawn.RoleLaunch("proxy", _PACKAGE, 33102, plan, (digest, "generation-1", "pull"))
        self.job = spawn.RoleLaunch("job", _PACKAGE, 33101, plan, (
            "pull", digest, "/usr/bin/podman", "/var/tmp/acq/home", "/var/tmp/acq/run",
            "/var/tmp/acq/tmp", "/var/tmp/acq/auth.json", "/var/tmp/acq/image.tar",
        ))
        self.deny = spawn.RoleLaunch("deny", _PACKAGE, self.job.gid, plan, (digest, "32182"))
        self.custody = spawn.RoleCustody()

    @contextmanager
    def parent_scene(self):
        with _local_pipes() as (stdio, release, witness), ExitStack() as patches:
            active_mask = set()

            def set_mask(how, selected):
                old = set(active_mask)
                if how == signal.SIG_BLOCK:
                    active_mask.update(selected)
                elif how == signal.SIG_SETMASK:
                    active_mask.clear()
                    active_mask.update(selected)
                return old

            root = patches.enter_context(patch.object(spawn.os, "getresuid", return_value=(0, 0, 0)))
            mask = patches.enter_context(patch.object(spawn.signal, "pthread_sigmask", side_effect=set_mask))
            pending = patches.enter_context(patch.object(spawn.signal, "sigpending", return_value=set()))
            patches.enter_context(patch.object(spawn.signal, "getsignal", return_value=signal.SIG_DFL))
            patches.enter_context(patch.object(spawn.os, "pipe2", return_value=release))
            fork = patches.enter_context(patch.object(spawn.os, "fork", return_value=_CHILD_PID))
            place = patches.enter_context(patch.object(spawn, "place_held_child"))
            waitid = patches.enter_context(patch.object(spawn.os, "waitid", return_value=None))
            clock = patches.enter_context(patch.object(spawn.time, "monotonic", return_value=10))
            yield SimpleNamespace(root=root, fork=fork, place=place, waitid=waitid, clock=clock, stdio=stdio,
                                  witness=witness, writer=release[1], pending=pending, mask=mask, active_mask=active_mask)

    def launch(self, scene, spec=None, stdio=None, stop_requested=lambda: False):
        return spawn.spawn_held_role(
            spec or self.proxy, cgroup_fd=_CGROUP_FD, cgroup_dev=41, cgroup_ino=81,
            stdio=stdio or scene.stdio, deadline=20, stop_requested=stop_requested, custody=self.custody,
        )

    def test_exact_role_and_original_plan_derive_fixed_exec_argv(self):
        cases = ((self.proxy, 33002, "peer_proxy_entry.py"), (self.job, 33001, "peer_acquisition_job.py"),
                 (self.deny, 33001, "peer_deny_entry.py"))
        for spec, uid, name in cases:
            with self.subTest(role=spec.role):
                self.assertEqual(spawn._validated_launch(spec), (
                    uid, spec.gid, ("/usr/bin/python3", "-EBsS", f"{_PACKAGE}/{name}", *spec.arguments),
                ))

    def test_deny_roles_use_only_exact_closed_arguments_and_plan(self):
        digest, port = self.deny.arguments
        off_list_plan = _raw(_record(origins={"example.invalid": ["1.1.1.1"]}))
        with self.parent_scene() as scene:
            bad = (
                replace(self.deny, arguments=(digest,)), replace(self.deny, arguments=(digest, port, "extra")),
                replace(self.deny, arguments=(digest.upper(), port)), replace(self.deny, arguments=(digest, "/32182")),
                replace(self.deny, arguments=(digest, "032182")), replace(self.deny, arguments=(digest, "1023")),
                replace(self.deny, arguments=(digest, "65536")), replace(self.deny, arguments=(digest, "32181")),
                replace(self.deny, plan_bytes=off_list_plan, arguments=(_sha(off_list_plan), port)),
            )
            for request in bad:
                with self.subTest(arguments=request.arguments), self.assertRaises((ValueError, spawn.HeldSpawnError)):
                    self.launch(scene, request)
            self.assertFalse(self.custody.child_stdio_consumed)
        scene.fork.assert_not_called()

    def test_held_deny_releases_without_proxy_stop_authority(self):
        with self.parent_scene() as scene:
            self.launch(scene, self.deny)
            self.assertEqual(os.read(scene.witness, 2), b"R")
            self.assertTrue(self.custody.child_stdio_consumed)
            with self.assertRaisesRegex(spawn.HeldSpawnError, "No released proxy"):
                self.custody.request_graceful_stop()
        scene.place.assert_called_once()

    def test_release_follows_cgroup_placement_and_owned_stdio_close(self):
        with self.parent_scene() as scene:
            def place(*pins):
                self.assertEqual(pins, (_CGROUP_FD, 41, 81, _CHILD_PID))
                with self.assertRaises(BlockingIOError):
                    os.read(scene.witness, 1)
                for fd in scene.stdio._descriptors():
                    with self.assertRaises(OSError):
                        os.fstat(fd)

            scene.place.side_effect = place
            self.assertIsNone(self.launch(scene))
            self.assertTrue(self.custody.child_stdio_consumed)
            self.assertEqual(os.read(scene.witness, 2), b"R")
            self.assertEqual(os.read(scene.witness, 2), b"")
            self.assertIsNone(self.custody.poll_exit())
            self.assertEqual(scene.active_mask, set())
        scene.fork.assert_called_once()
        scene.place.assert_called_once()
        scene.waitid.assert_called_once_with(os.P_PID, _CHILD_PID, os.WEXITED | os.WNOHANG | os.WNOWAIT)

    def test_bad_launch_input_never_forks_or_consumes_pipes(self):
        with self.parent_scene() as scene:
            bad = (
                replace(self.proxy, role="run"), replace(self.proxy, package_root="/a/../b"),
                replace(self.proxy, gid=0), replace(self.proxy, plan_bytes=b"tampered"),
                replace(self.proxy, arguments=(*self.proxy.arguments, "extra")),
                replace(self.proxy, arguments=(self.proxy.arguments[0], "generation-1", "other")),
                replace(self.job, arguments=(*self.job.arguments, "sha256:" + "a" * 64)),
            )
            for request in bad:
                with self.subTest(role=request.role), self.assertRaises((ValueError, RuntimeError)):
                    self.launch(scene, request)
            with self.assertRaisesRegex(spawn.HeldSpawnError, "child pipes"):
                wrong = spawn.ChildStdio(scene.stdio.stdout, scene.stdio.stdin, scene.stdio.stderr)
                self.launch(scene, stdio=wrong)
            for fd in scene.stdio._descriptors():
                os.fstat(fd)
            self.assertFalse(self.custody.child_stdio_consumed)
        scene.fork.assert_not_called()

    def test_failed_placement_or_deadline_keeps_waitable_child_and_withholds_release(self):
        for failure in ("placement", "deadline", "short-write", "interrupt"):
            with self.subTest(failure=failure), self.parent_scene() as scene:
                self.custody = spawn.RoleCustody()
                if failure == "placement":
                    scene.place.side_effect = HeldRoleError("synthetic refusal")
                elif failure == "deadline":
                    scene.clock.side_effect = (10, 10, 20)
                elif failure == "interrupt":
                    scene.place.side_effect = KeyboardInterrupt()
                with patch.object(spawn.os, "write", return_value=0) as write:
                    with self.assertRaises((RuntimeError, KeyboardInterrupt)):
                        self.launch(scene)
                    self.assertEqual(write.call_count, int(failure == "short-write"))
                self.assertEqual(os.read(scene.witness, 2), b"")
                with self.assertRaisesRegex(spawn.HeldSpawnError, "unused"):
                    self.launch(scene)
                scene.waitid.return_value = SimpleNamespace(si_code=os.CLD_EXITED, si_status=125)
                self.assertEqual(self.custody.poll_exit(), 125)
                self.assertTrue(self.custody.child_stdio_consumed)
                with self.assertRaisesRegex(spawn.HeldSpawnError, "No released proxy"):
                    self.custody.request_graceful_stop()
                scene.fork.assert_called_once()

    def test_writer_retirement_is_masked_on_placement_and_clock_failures(self):
        for failure in ("placement", "clock"):
            with self.subTest(failure=failure), self.parent_scene() as scene:
                self.custody = spawn.RoleCustody()
                if failure == "placement":
                    scene.place.side_effect = HeldRoleError("synthetic placement refusal")
                else:
                    scene.clock.side_effect = (10, 20)
                real_close = os.close
                writer_masks = []

                def observe_close(fd, *, scene=scene, writer_masks=writer_masks, real_close=real_close):
                    if fd == scene.writer:
                        writer_masks.append(set(scene.active_mask))
                    real_close(fd)

                with (patch.object(spawn.os, "close", side_effect=observe_close),
                      self.assertRaises(RuntimeError)):
                    self.launch(scene)
                self.assertEqual(writer_masks, [{signal.SIGINT, signal.SIGTERM}])
                self.assertEqual(scene.active_mask, set())
                self.assertEqual(os.read(scene.witness, 2), b"")
                self.assertTrue(self.custody.child_stdio_consumed)
                self.assertFalse(self.custody.release_writer_uncertain)

    def test_active_control_survives_ambiguous_writer_close_without_retry(self):
        with self.parent_scene() as scene:
            active = SystemExit(81)
            scene.place.side_effect = active
            real_close = os.close

            def ambiguous_close(fd):
                real_close(fd)
                if fd == scene.writer:
                    self.assertEqual(scene.active_mask, {signal.SIGINT, signal.SIGTERM})
                    raise KeyboardInterrupt

            with (patch.object(spawn.os, "close", side_effect=ambiguous_close) as close,
                  self.assertRaises(SystemExit) as failure):
                self.launch(scene)
            self.assertIs(failure.exception, active)
            self.assertTrue(self.custody.release_writer_uncertain)
            self.assertEqual(sum(call.args == (scene.writer,) for call in close.call_args_list), 1)
            self.assertEqual(scene.active_mask, set())
            self.assertEqual(os.read(scene.witness, 2), b"")
            self.assertIsNone(self.custody.poll_exit())

    def test_mask_failure_records_retained_writer_and_preserves_active_interrupt(self):
        with self.parent_scene() as scene:
            active = KeyboardInterrupt()
            scene.place.side_effect = active
            prior = scene.mask.side_effect
            blocks = []

            def fail_second_block(how, sigset):
                if how == signal.SIG_BLOCK:
                    blocks.append(True)
                    if len(blocks) == 2:
                        raise OSError("synthetic mask failure")
                return prior(how, sigset)

            scene.mask.side_effect = fail_second_block
            with (patch.object(spawn.os, "close", wraps=os.close) as close,
                  self.assertRaises(KeyboardInterrupt) as failure):
                self.launch(scene)
            self.assertIs(failure.exception, active)
            self.assertTrue(self.custody.release_writer_uncertain)
            self.assertNotIn((scene.writer,), [call.args for call in close.call_args_list])
            os.fstat(scene.writer)
            self.assertEqual(scene.active_mask, set())
            self.assertIsNone(self.custody.poll_exit())

    def test_initial_mask_restoration_failure_abandons_writer_under_fresh_mask(self):
        with self.parent_scene() as scene:
            active = SystemExit(81)
            scene.fork.side_effect = active
            prior = scene.mask.side_effect
            restores = []

            def fail_first_restore(how, sigset):
                result = prior(how, sigset)
                if how == signal.SIG_SETMASK:
                    restores.append(True)
                    if len(restores) == 1:
                        raise OSError("synthetic restore failure")
                return result

            scene.mask.side_effect = fail_first_restore
            with self.assertRaises(SystemExit) as failure:
                self.launch(scene)
            self.assertIs(failure.exception, active)
            self.assertEqual(len(restores), 2)
            self.assertEqual(scene.active_mask, set())
            self.assertFalse(self.custody.release_writer_uncertain)
            self.assertEqual(os.read(scene.witness, 2), b"")

    def test_stdio_transfer_is_exact_even_if_fork_fails(self):
        with self.parent_scene() as scene:
            descriptors = scene.stdio._descriptors()
            scene.fork.side_effect = OSError("synthetic fork refusal")
            with (patch.object(spawn.os, "close", wraps=os.close) as close,
                  self.assertRaisesRegex(OSError, "fork refusal")):
                self.launch(scene)
            for fd in descriptors:
                self.assertEqual(sum(call.args == (fd,) for call in close.call_args_list), 1)
            self.assertTrue(self.custody.child_stdio_consumed)
            self.assertEqual(scene.active_mask, set())
            self.assertEqual(os.read(scene.witness, 2), b"")
            with self.assertRaisesRegex(spawn.HeldSpawnError, "No exact waitable"):
                self.custody.poll_exit()

    def test_previously_blocked_stop_leaves_stdio_with_caller(self):
        with self.parent_scene() as scene:
            scene.active_mask.add(signal.SIGTERM)
            with self.assertRaisesRegex(spawn.HeldSpawnError, "stop signals were blocked"):
                self.launch(scene)
            self.assertFalse(self.custody.child_stdio_consumed)
            for fd in scene.stdio._descriptors():
                os.fstat(fd)
            self.assertEqual(scene.active_mask, {signal.SIGTERM})
        scene.fork.assert_not_called()

    def test_child_end_close_error_remains_consumed_and_child_stays_held(self):
        with self.parent_scene() as scene:
            real_close = os.close

            def fail_closed(fd):
                real_close(fd)
                if fd == scene.stdio.stdout:
                    raise OSError("synthetic child end close failure")

            with (patch.object(spawn.os, "close", side_effect=fail_closed) as close,
                  self.assertRaisesRegex(OSError, "close failure")):
                self.launch(scene)
            for fd in scene.stdio._descriptors():
                self.assertEqual(sum(call.args == (fd,) for call in close.call_args_list), 1)
            self.assertTrue(self.custody.child_stdio_consumed)
            self.assertIsNone(self.custody.poll_exit())
            self.assertEqual(os.read(scene.witness, 2), b"")
            self.assertEqual(scene.active_mask, set())
        scene.place.assert_not_called()

    def test_uncertain_completion_after_release_retains_child_without_graceful_authority(self):
        with self.parent_scene() as scene:
            scene.clock.side_effect = (10, 10, 10, 10, 20)
            with self.assertRaisesRegex(spawn.HeldSpawnError, "deadline"):
                self.launch(scene)
            self.assertEqual(os.read(scene.witness, 2), b"R")
            self.assertIsNone(self.custody.poll_exit())
            with self.assertRaisesRegex(spawn.HeldSpawnError, "No released proxy"):
                self.custody.request_graceful_stop()

    def test_clock_advanced_by_stop_sampler_is_rechecked_before_write_and_publish(self):
        for lapse_at in (2, 3):
            with self.subTest(lapse_at=lapse_at), self.parent_scene() as scene:
                self.custody = spawn.RoleCustody()
                observations = []

                def stop_sample(*, observations=observations, lapse_at=lapse_at, scene=scene):
                    observations.append(True)
                    if len(observations) == lapse_at:
                        scene.clock.return_value = 20
                    return False

                with self.assertRaisesRegex(spawn.HeldSpawnError, "deadline"):
                    self.launch(scene, stop_requested=stop_sample)
                self.assertEqual(os.read(scene.witness, 2), b"R" if lapse_at == 3 else b"")
                self.assertFalse(self.custody.release_writer_uncertain)
                with self.assertRaisesRegex(spawn.HeldSpawnError, "No released proxy"):
                    self.custody.request_graceful_stop()

    def test_deadline_is_checked_after_publication_mask_restoration(self):
        with self.parent_scene() as scene:
            prior = scene.mask.side_effect

            def restore_after_deadline(how, sigset):
                result = prior(how, sigset)
                if how == signal.SIG_SETMASK and self.custody._released:
                    scene.clock.return_value = 20
                return result

            scene.mask.side_effect = restore_after_deadline
            with self.assertRaisesRegex(spawn.HeldSpawnError, "deadline"):
                self.launch(scene)
            self.assertEqual(os.read(scene.witness, 2), b"R")
            self.assertEqual(scene.active_mask, set())
            self.assertIsNone(self.custody.poll_exit())

    def test_recorded_stop_immediately_before_or_after_release_is_terminal(self):
        for when, calls, token in (("before", (False, True), b""), ("after", (False, False, True), b"R")):
            with self.subTest(when=when), self.parent_scene() as scene:
                self.custody = spawn.RoleCustody()
                cancel = Mock(side_effect=calls)
                with self.assertRaisesRegex(spawn.HeldSpawnError, "stop requested"):
                    self.launch(scene, stop_requested=cancel)
                self.assertEqual(os.read(scene.witness, 2), token)
                self.assertIsNone(self.custody.poll_exit())
                with self.assertRaisesRegex(spawn.HeldSpawnError, "No released proxy"):
                    self.custody.request_graceful_stop()
                scene.place.assert_called_once()

    def test_pending_kernel_stop_is_checked_under_mask_before_and_after_write(self):
        for occurrence in (1, 2):
            with self.subTest(occurrence=occurrence), self.parent_scene() as scene:
                self.custody = spawn.RoleCustody()
                checked = []

                def sample_pending(*, scene=scene, checked=checked, occurrence=occurrence):
                    self.assertEqual(scene.active_mask, {signal.SIGINT, signal.SIGTERM})
                    checked.append(True)
                    if len(checked) == 2:
                        with self.assertRaises(OSError):
                            os.fstat(scene.writer)
                    return {signal.SIGTERM} if len(checked) == occurrence else set()

                scene.pending.side_effect = sample_pending
                with self.assertRaisesRegex(spawn.HeldSpawnError, "stop signal pending"):
                    self.launch(scene)
                self.assertEqual(os.read(scene.witness, 2), b"R" if occurrence == 2 else b"")
                self.assertEqual(scene.active_mask, set())
                self.assertTrue(self.custody.child_stdio_consumed)
                self.assertIsNone(self.custody.poll_exit())
                with self.assertRaisesRegex(spawn.HeldSpawnError, "No released proxy"):
                    self.custody.request_graceful_stop()

    def test_stop_delivered_after_publication_is_visible_to_supervisor_before_plan(self):
        with self.parent_scene() as scene:
            original = scene.mask.side_effect
            restores = []

            def deliver_after_publication(how, selected):
                result = original(how, selected)
                if how == signal.SIG_SETMASK:
                    restores.append(self.custody._released)
                return result

            scene.mask.side_effect = deliver_after_publication
            stop = lambda: bool(restores and restores[-1])
            self.launch(scene, stop_requested=stop)
            self.assertEqual(restores, [False, True])
            self.assertTrue(stop())
            self.assertEqual(scene.active_mask, set())
            self.assertEqual(os.read(scene.witness, 2), b"R")

    def test_released_proxy_graceful_signal_is_exact_pidfd_and_one_shot(self):
        with self.parent_scene() as scene:
            self.launch(scene)
            with (patch.object(spawn.os, "pidfd_open", return_value=901) as pidfd,
                  patch.object(spawn.os, "close") as closed,
                  patch.object(spawn.signal, "pidfd_send_signal") as send):
                self.custody.request_graceful_stop()
                with self.assertRaisesRegex(spawn.HeldSpawnError, "No released proxy"):
                    self.custody.request_graceful_stop()
            pidfd.assert_called_once_with(_CHILD_PID)
            send.assert_called_once_with(901, signal.SIGTERM)
            closed.assert_called_once_with(901)
            self.assertIsNone(self.custody.poll_exit())

    def test_uncertain_signal_or_lost_waitable_identity_is_terminal(self):
        for reason in ("signal", "custody"):
            with self.subTest(reason=reason), self.parent_scene() as scene:
                self.custody = spawn.RoleCustody()
                self.launch(scene)
                if reason == "custody":
                    scene.waitid.side_effect = ChildProcessError
                with (patch.object(spawn.os, "pidfd_open", return_value=901) as pidfd,
                      patch.object(spawn.os, "close"),
                      patch.object(spawn.signal, "pidfd_send_signal", side_effect=PermissionError)):
                    with self.assertRaises(spawn.HeldSpawnError):
                        self.custody.request_graceful_stop()
                    with self.assertRaisesRegex(spawn.HeldSpawnError, "No released proxy"):
                        self.custody.request_graceful_stop()
                self.assertEqual(pidfd.call_count, int(reason == "signal"))
                if reason == "custody":
                    with self.assertRaisesRegex(spawn.HeldSpawnError, "No exact waitable"):
                        self.custody.poll_exit()
                else:
                    self.assertIsNone(self.custody.poll_exit())

    def test_child_closes_unrelated_descriptors_before_gate_and_sets_exact_identity(self):
        uid, gid, argv = spawn._validated_launch(self.job)
        fd_keep = (11, 12, 13)
        reader = 21
        for token in (b"", b"R"):
            with self.subTest(token=token), ExitStack() as patches:
                actions = Mock()
                actions.read.return_value = token
                actions.getgroups.return_value = []
                actions.getresgid.return_value = (gid,) * 3
                actions._exit.side_effect = _ChildExited
                for operation in ("read", "close", "dup2", "chdir", "umask", "setgroups", "setresgid",
                                  "setresuid", "getgroups", "getresgid", "execve", "_exit"):
                    patches.enter_context(patch.object(spawn.os, operation, getattr(actions, operation)))
                patches.enter_context(patch.object(spawn, "_close_except", actions.close_except))
                patches.enter_context(patch.object(spawn.signal, "signal", actions.signal))
                patches.enter_context(patch.object(spawn.signal, "pthread_sigmask", actions.mask))
                patches.enter_context(patch.object(spawn, "require_unprivileged_uid", actions.identity))
                patches.enter_context(patch.object(spawn.time, "monotonic", return_value=10))
                with self.assertRaises(_ChildExited):
                    spawn._run_child(reader, fd_keep, uid, gid, argv, 20, set())
                self.assertEqual([call[0] for call in actions.mock_calls[:5]],
                                 ["close_except", "signal", "signal", "read", "close"])
                actions.close_except.assert_called_once_with({reader, *fd_keep})
                actions.read.assert_called_once_with(reader, 1)
                actions._exit.assert_called_once_with(125)
                if token == b"R":
                    actions.setgroups.assert_called_once_with([])
                    actions.setresgid.assert_called_once_with(gid, gid, gid)
                    actions.setresuid.assert_called_once_with(uid, uid, uid)
                    actions.identity.assert_called_once_with(uid)
                    actions.chdir.assert_called_once_with("/")
                    actions.execve.assert_called_once_with("/usr/bin/python3", argv, {"PATH": "/usr/bin", "LC_ALL": "C"})
                    self.assertEqual([call.args for call in actions.dup2.call_args_list], [(11, 0), (12, 1), (13, 2)])
                else:
                    actions.setgroups.assert_not_called()
                    actions.execve.assert_not_called()

    def test_descriptor_close_covers_supervisor_stdio_and_other_inherited_handles(self):
        with (patch.object(spawn.os, "listdir", return_value=("0", "1", "2", "4", "8", "9", "10", "11")) as listed,
              patch.object(spawn.os, "close") as closed):
            spawn._close_except({4, 8, 9, 10})
        listed.assert_called_once_with("/proc/self/fd")
        self.assertEqual([call.args for call in closed.call_args_list], [(0,), (1,), (2,), (11,)])


if __name__ == "__main__":
    unittest.main()
