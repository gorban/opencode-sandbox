"""Exercise the private Claude adapter with real pipes and the pinned #112 child."""

import ast
import fcntl
from dataclasses import replace
from hashlib import sha256
import json
import mmap
import os
from pathlib import Path
import select
import signal
import subprocess
import tempfile
from threading import Event, Thread
import time
from typing import cast
import unittest
from unittest.mock import patch

from e2e import claude_named_text_launcher as launcher
from e2e.claude_named_text_launcher import FixtureTurn
from oc_claude import text_turn
from oc_claude.session_adapter import ClaudeTextAdapter
from oc_claude.text_protocol import NativeText, TextWireError
from oc_claude.text_turn import RetirementWitness, StockRequestTarget, TurnRefused, WriteWitness
from oc_providers.catalog import ResolvedLaunchPlan
from oc_providers.contracts import (
    ActiveBinding, ExposureHoldSummary, InstancePreflight, ProviderInstanceSpec, ProviderIntegrityError, ReadinessState,
)
from oc_providers.prepared_route import PreparedRouteBinding, build_prepared_worker_config, project_prepared_route


def checkpoint():
    return None


class PrivateClaudeTextTests(unittest.TestCase):
    def setUp(self):
        private = tempfile.TemporaryDirectory(prefix="oc-claude-turn-")
        self.addCleanup(private.cleanup)
        self.root = Path(private.name)
        self.route = ClaudeTextAdapter("personal", "claude-fixture")

    def issue(self, *, route=None, deadline=None, generation="generation-1", epoch="epoch-1", exposure="0" * 64):
        route = self.route if route is None else route
        return route.issue_grant(
            self.root, credential_generation=generation, selection_epoch=epoch, exposure_digest=exposure,
            deadline=time.monotonic() + 10 if deadline is None else deadline,
            request_target=StockRequestTarget(
                port=8401, token="fixture-only-token", instructions_digest=sha256(b"fixture instructions").hexdigest(),
                output_limit=1024,
            ),
        )

    def grant(self):
        grant = self.issue()
        self.addCleanup(grant.close)
        return grant

    def record(self, grant, name):
        return self.root / grant.incarnation / name

    def run_child(self, grant, prompt="Summarize this sentence", **kwargs):
        request = self.route.lower_request(self.stock_request(prompt), grant=grant)
        return FixtureTurn(grant.workspace, _grant=grant, **kwargs).run(request)

    def open_stdin_child(self, workspace):
        # The direct child gives the test a readable positive control and a real pinned stdin.
        child = subprocess.Popen(
            ["/usr/bin/cat"], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
            bufsize=0, env={"PATH": "/usr/bin:/bin"}, cwd=workspace,
        )
        self.addCleanup(child.stdout.close)
        self.addCleanup(child.stdin.close)
        self.addCleanup(child.wait, 3)
        self.addCleanup(child.terminate)
        pidfd = os.pidfd_open(child.pid)
        self.addCleanup(os.close, pidfd)
        return child, pidfd

    def pipe_send(self, grant, child, pidfd, packet=b"one physical prompt\n", *, binding=None,
                  prepare=checkpoint):
        return grant._write_claimed_packet(
            binding=grant.binding if binding is None else binding, fd=child.stdin.fileno(), pid=child.pid,
            pidfd=pidfd, packet=packet, verify=checkpoint, checkpoint=prepare,
        )

    def commit(self, grant, prepare=checkpoint):
        grant.commit_delivery(prepare)

    def test_exact_ordinary_replies_and_same_claim_settlement(self):
        entry = self.route.provider_entry(port=8401, worker_token="fixture-only-token")
        self.assertEqual(self.route.scoped_id, "claude--personal")
        self.assertFalse(entry["models"]["claude-fixture"]["capabilities"]["tools"])
        for message in ("Summarize this sentence", "Describe a notebook"):
            with self.subTest(message=message), self.issue() as grant:
                result = self.run_child(grant, message)
                self.assertEqual(result.reply.text, f"fixture: {message}")
                grant.settle(result.reply, result.retirement, checkpoint)
                self.commit(grant, checkpoint)
                answer = grant.receive()
                self.assertIn(message.encode("ascii"), answer)
                self.assertIsNone(grant.receive())
                claim = self.record(grant, grant.claim_name).read_bytes()
                receipt = json.loads(self.record(grant, grant.settlement_name).read_bytes())
                self.assertEqual(receipt["claim_digest"], sha256(claim).hexdigest())
                self.assertEqual(receipt["terminal_digest"], result.reply.terminal_digest)
                self.assertEqual(receipt["reply_digest"], sha256(answer).hexdigest())
                self.assertEqual(receipt["reply_bytes"], len(answer))
                self.assertEqual(receipt["usage"]["source"], "synthetic")
                self.assertEqual(receipt["retirement"]["pid"], result.retirement.write.child_pid)
                with self.assertRaisesRegex(TurnRefused, "delivery_closed"):
                    self.commit(grant, checkpoint)

    @staticmethod
    def stock_request(prompt, *, token="fixture-only-token", **extra):
        body = {
            "model": "claude-fixture",
            "input": [{"type": "message", "role": "user", "content": [{"type": "input_text", "text": prompt}]}],
            "instructions": "fixture instructions", "max_output_tokens": 1024,
            "include": ["reasoning.encrypted_content"], "prompt_cache_key": "ses_fixture",
            "store": False, "stream": True, **extra,
        }
        payload = json.dumps(body).encode("utf-8")
        return (
            f"POST /v1/responses HTTP/1.1\r\nHost: 127.0.0.1:8401\r\n"
            f"Authorization: Bearer {token}\r\nContent-Type: application/json\r\n"
            f"Content-Length: {len(payload)}\r\n\r\n"
        ).encode("ascii") + payload

    def test_invalid_route_and_tools_refused_before_holder(self):
        grant = self.grant()
        for raw in (
            self.stock_request("hello", tools=[{}]),
            self.stock_request("hello", model="different-model"),
            self.stock_request("hello", token="sibling-token"),
        ):
            with self.subTest(raw=raw), self.assertRaises((TextWireError, ValueError)):
                self.route.lower_request(raw, grant=grant)

    def test_authenticated_request_stays_on_original_route_and_grant(self):
        raw = self.stock_request("Describe a notebook")
        original = self.grant()
        request = self.route.lower_request(raw, grant=original)
        with self.assertRaisesRegex(TurnRefused, "grant_request_already_bound"):
            self.route.lower_request(raw, grant=original)
        forged = replace(request, text="A different request")
        original_turn = FixtureTurn(original.workspace, _grant=original)
        with self.assertRaisesRegex(TurnRefused, "grant_request_mismatch"):
            original_turn.run(forged)
        self.assertFalse(self.record(original, original.claim_name).exists())
        sibling = ClaudeTextAdapter("work", self.route.model)
        for route in (sibling, self.route):
            with self.subTest(route=route), self.issue(route=route) as other:
                if route == sibling:
                    with self.assertRaisesRegex(TurnRefused, "grant_binding_mismatch"):
                        self.route.lower_request(raw, grant=other)
                other_turn = FixtureTurn(other.workspace, _grant=other)
                with self.assertRaisesRegex(TurnRefused, "grant_request_mismatch"):
                    other_turn.run(request)
                self.assertFalse(self.record(other, other.claim_name).exists())
        result = FixtureTurn(original.workspace, _grant=original).run(request)
        self.assertEqual(result.reply.text, "fixture: Describe a notebook")

    def test_cancellation_after_retirement_closes_original_grant(self):
        for settled in (False, True):
            with self.subTest(settled=settled), self.issue() as grant:
                result = self.run_child(grant)
                if settled:
                    grant.settle(result.reply, result.retirement, checkpoint)
                grant.cancel_delivery()
                self.assertTrue(grant.is_set())
                with self.assertRaisesRegex(TurnRefused, "grant_issuer_retired"):
                    grant.settle(result.reply, result.retirement, checkpoint)
                with self.assertRaisesRegex(TurnRefused, "delivery_closed"):
                    self.commit(grant)
                self.assertIsNone(grant.receive())

    def test_mismatched_authority_fails_before_claim(self):
        grant = self.grant()
        child, pidfd = self.open_stdin_child(grant.workspace)
        for field, wrong in (
            ("route", "claude--other"), ("model", "wrong-model"), ("job", "wrong-job"), ("lease", "lease-2"),
            ("credential_generation", "generation-2"), ("selection_epoch", "epoch-2"), ("exposure_digest", "a" * 64),
        ):
            with self.subTest(field=field):
                bad = replace(grant.binding, **{field: wrong})
                with self.assertRaisesRegex(TurnRefused, "grant_binding_mismatch"):
                    self.pipe_send(grant, child, pidfd, binding=bad)
        self.assertFalse(self.record(grant, grant.claim_name).exists())
        self.pipe_send(grant, child, pidfd)
        child.stdin.close()
        self.assertEqual(child.stdout.read(), b"one physical prompt\n")

    def test_same_grant_has_one_physical_write_across_processes(self):
        grant = self.grant()
        child, pidfd = self.open_stdin_child(grant.workspace)
        start_r, start_w = os.pipe()
        actors = []
        try:
            for _ in range(2):
                actor = os.fork()
                if actor == 0:
                    try:
                        os.close(start_w)
                        os.read(start_r, 1)
                        self.pipe_send(grant, child, pidfd)
                    except TurnRefused as error:
                        os._exit(23 if str(error) in {"grant_busy", "grant_spent"} else 1)
                    except BaseException:
                        os._exit(2)
                    os._exit(0)
                actors.append(actor)
            os.write(start_w, b"xx")
        finally:
            os.close(start_r)
            os.close(start_w)
            states = [os.waitstatus_to_exitcode(os.waitpid(actor, 0)[1]) for actor in actors]
        self.assertEqual(sorted(states), [0, 23])
        child.stdin.close()
        self.assertEqual(child.stdout.read(), b"one physical prompt\n")
        self.assertEqual(len(list(self.record(grant, "").glob("*.claim"))), 1)

    def test_killed_writer_cannot_reopen_grant_with_no_claim_file(self):
        grant = self.grant()
        child, pidfd = self.open_stdin_child(grant.workspace)
        actor = os.fork()
        if actor == 0:
            try:
                with patch.object(grant, "_publish", side_effect=lambda *_: os._exit(37)):
                    self.pipe_send(grant, child, pidfd)
            except BaseException:
                os._exit(1)
        self.assertEqual(os.waitstatus_to_exitcode(os.waitpid(actor, 0)[1]), 37)
        self.assertFalse(self.record(grant, grant.claim_name).exists())
        with self.assertRaisesRegex(TurnRefused, "grant_spent"):
            self.pipe_send(grant, child, pidfd)
        child.stdin.close()
        self.assertEqual(child.stdout.read(), b"")

    def test_retired_owner_invalidates_old_fork_with_or_without_claim(self):
        child, child_pidfd = self.open_stdin_child(self.root)
        for mode in ("visible", "partial", "missing"):
            with self.subTest(mode=mode):
                status_r, status_w = os.pipe()
                issuer = os.fork()
                if issuer == 0:
                    try:
                        os.close(status_r)
                        grant = self.issue()
                        if mode == "visible":
                            self.run_child(grant, "prior owner's fixture message")
                        if mode == "partial":
                            self.record(grant, grant.claim_name).write_bytes(b"{")
                        if mode == "missing":
                            self.record(grant, grant.lock_name).unlink()
                            grant.workspace.rmdir()
                            self.record(grant, "").rmdir()
                        survivor = os.fork()
                        if survivor != 0:
                            os._exit(0)
                        try:
                            poll = select.poll()
                            poll.register(grant.writer_descriptors()[2], select.POLLIN)
                            if not poll.poll(3000):
                                os._exit(2)
                            self.pipe_send(grant, child, child_pidfd)
                        except TurnRefused as error:
                            os.write(status_w, str(error).encode("ascii"))
                        os._exit(0)
                    except BaseException:
                        os._exit(1)
                os.close(status_w)
                try:
                    self.assertEqual(os.waitstatus_to_exitcode(os.waitpid(issuer, 0)[1]), 0)
                    self.assertTrue(select.select([status_r], [], [], 4)[0], "retirement audit timed out")
                    self.assertEqual(os.read(status_r, 128), b"grant_issuer_retired")
                finally:
                    os.close(status_r)
        child.stdin.close()
        self.assertEqual(child.stdout.read(), b"")

    def test_fresh_grant_cannot_reissue_old_binding_or_use_its_child(self):
        with self.issue() as old:
            old_child, old_pidfd = self.open_stdin_child(old.workspace)
            old_binding = old.binding
            old_workspace = old.workspace
            self.pipe_send(old, old_child, old_pidfd, b"previous owner's prompt\n")

        with self.assertRaisesRegex(TypeError, "binding"):
            self.route.issue_grant(self.root, binding=old_binding)

        with self.issue() as fresh:
            self.assertNotEqual(fresh.binding.job, old_binding.job)
            self.assertNotEqual(fresh.binding.lease, old_binding.lease)
            self.assertNotEqual(fresh.workspace, old_workspace)
            with self.assertRaisesRegex(TurnRefused, "grant_binding_mismatch"):
                self.pipe_send(fresh, old_child, old_pidfd, binding=old_binding)
            with self.assertRaisesRegex(TurnRefused, "native_workspace_unverified"):
                self.pipe_send(fresh, old_child, old_pidfd)
            self.assertFalse(self.record(fresh, fresh.claim_name).exists())
            child, pidfd = self.open_stdin_child(fresh.workspace)
            self.pipe_send(fresh, child, pidfd, b"fresh job and child\n")
            child.stdin.close()
            self.assertEqual(child.stdout.read(), b"fresh job and child\n")
        old_child.stdin.close()
        self.assertEqual(old_child.stdout.read(), b"previous owner's prompt\n")

    def test_cancellation_while_writer_paused_after_durable_claim(self):
        grant = self.grant()
        child, pidfd = self.open_stdin_child(grant.workspace)
        reached_r, reached_w = os.pipe()
        resume_r, resume_w = os.pipe()
        original = grant._publish
        actor = os.fork()
        if actor == 0:
            def pause_after_publish(*args):
                receipt = original(*args)
                os.write(reached_w, b"x")
                if not select.select([resume_r], [], [], 4)[0]:
                    os._exit(2)
                os.read(resume_r, 1)
                return receipt
            try:
                with patch.object(grant, "_publish", side_effect=pause_after_publish):
                    self.pipe_send(grant, child, pidfd)
            except TurnRefused as error:
                os._exit(0 if str(error) == "grant_issuer_retired" else 1)
            except BaseException:
                os._exit(2)
            os._exit(3)
        try:
            self.assertTrue(select.select([reached_r], [], [], 4)[0], "claim checkpoint missing")
            self.assertEqual(os.read(reached_r, 1), b"x")
            grant.cancel_delivery()
            os.write(resume_w, b"x")
        finally:
            for fd in (reached_r, reached_w, resume_r, resume_w):
                os.close(fd)
            result = os.waitstatus_to_exitcode(os.waitpid(actor, 0)[1])
        self.assertEqual(result, 0)
        self.assertTrue(self.record(grant, grant.claim_name).is_file())
        with self.assertRaises(TurnRefused):
            self.pipe_send(grant, child, pidfd)
        child.stdin.close()
        self.assertEqual(child.stdout.read(), b"")

    def test_cancellation_on_final_claim_readback_refuses_physical_write(self):
        grant = self.grant()
        child, pidfd = self.open_stdin_child(grant.workspace)
        original = grant._read
        claim_reads = 0

        def read_and_cancel(name):
            nonlocal claim_reads
            record = original(name)
            if name == grant.claim_name:
                claim_reads += 1
                if claim_reads == 2:
                    grant.cancel_delivery()
            return record

        with patch.object(grant, "_read", side_effect=read_and_cancel):
            with self.assertRaisesRegex(TurnRefused, "grant_issuer_retired"):
                self.pipe_send(grant, child, pidfd)
        self.assertEqual(claim_reads, 2)
        self.assertTrue(self.record(grant, grant.claim_name).is_file())
        with self.assertRaises(TurnRefused):
            self.pipe_send(grant, child, pidfd)
        child.stdin.close()
        self.assertEqual(child.stdout.read(), b"")

    def test_issuer_cancellation_reaches_holder_before_coordinator_polls(self):
        for cancel in (False, True):
            with (
                self.subTest(cancel=cancel),
                self.issue() as grant,
                mmap.mmap(-1, 4, flags=mmap.MAP_SHARED) as state,
            ):
                claim_checked, resume_holder, dispatch_done, writes = range(len(state))
                issuer_pid = os.getpid()
                read_claim = grant._read
                sample_authority = grant._sample_authority
                read_owner = launcher._read_owner
                emit = text_turn._WRITE
                claim_reads = 0

                def wait_for(index):
                    deadline = time.monotonic() + 2
                    while not state[index]:
                        if time.monotonic() >= deadline:
                            raise AssertionError(f"fixture checkpoint {index} timed out")
                        time.sleep(0.001)

                def pause_writer_after_readback(name):
                    nonlocal claim_reads
                    record = read_claim(name)
                    if os.getpid() != issuer_pid and name == grant.claim_name:
                        claim_reads += 1
                        if claim_reads == 2:
                            state[claim_checked] = 1
                            wait_for(resume_holder)
                    return record

                def coordinate_without_polling(*args):
                    wait_for(claim_checked)
                    if cancel:
                        grant.cancel_delivery()
                    state[resume_holder] = 1
                    # The holder must observe the grant directly before we can close the lifeline.
                    wait_for(dispatch_done)
                    return read_owner(*args)

                def record_refusal(*args):
                    try:
                        return sample_authority(*args)
                    except TurnRefused:
                        if os.getpid() != issuer_pid and state[resume_holder]:
                            state[dispatch_done] = 1
                        raise

                def record_write(fd, packet, size):
                    count = emit(fd, packet, size)
                    if os.getpid() != issuer_pid:
                        state[writes] += int(count == size)
                        state[dispatch_done] = 1
                    return count

                with (
                    patch.object(grant, "_read", side_effect=pause_writer_after_readback),
                    patch.object(grant, "_sample_authority", side_effect=record_refusal),
                    patch.object(launcher, "_read_owner", side_effect=coordinate_without_polling),
                    patch.object(text_turn, "_WRITE", side_effect=record_write),
                ):
                    if cancel:
                        with self.assertRaises((TurnRefused, launcher.FixtureLaunchError)):
                            self.run_child(grant)
                    else:
                        result = self.run_child(grant)
                        self.assertEqual(result.reply.text, "fixture: Summarize this sentence")

                self.assertEqual(state[:3], b"\x01\x01\x01")
                self.assertEqual(state[writes], int(not cancel))
                self.assertTrue(self.record(grant, grant.claim_name).is_file())
                self.assertIsNone(grant.receive())

    def test_authority_loss_during_final_endpoint_check_refuses_write(self):
        for reason in ("expired", "cancelled"):
            lost = Event()
            deadline = time.monotonic() + 10
            with self.subTest(reason=reason), self.issue(deadline=deadline) as grant:
                child, pidfd = self.open_stdin_child(grant.workspace)
                original = grant._pipe_identity
                checks = 0

                def clock():
                    return deadline + 1 if reason == "expired" and lost.is_set() else deadline - 1

                def final_endpoint(*args):
                    nonlocal checks
                    endpoint = original(*args)
                    checks += 1
                    if checks == 2:
                        lost.set()
                        if reason == "cancelled":
                            grant.cancel_delivery()
                    return endpoint

                refusal = "grant_issuer_retired" if reason == "cancelled" else "grant_authority_expired"
                with (
                    patch.object(text_turn.time, "monotonic", side_effect=clock),
                    patch.object(grant, "_pipe_identity", side_effect=final_endpoint),
                    self.assertRaisesRegex(TurnRefused, refusal),
                ):
                    self.pipe_send(grant, child, pidfd)
                self.assertEqual(checks, 2)
                self.assertTrue(self.record(grant, grant.claim_name).exists())
                with self.assertRaisesRegex(TurnRefused, "grant_spent|grant_issuer_retired"):
                    self.pipe_send(grant, child, pidfd)
                child.stdin.close()
                self.assertEqual(child.stdout.read(), b"")

    def test_claim_removed_by_last_preparatory_callback_refuses_write(self):
        grant = self.grant()
        child, pidfd = self.open_stdin_child(grant.workspace)
        claim = self.record(grant, grant.claim_name)
        checks = 0

        def prepare():
            nonlocal checks
            checks += 1
            if checks == 2:
                claim.unlink()

        with self.assertRaisesRegex(TurnRefused, "grant_evidence_unverified"):
            self.pipe_send(grant, child, pidfd, prepare=prepare)
        self.assertEqual(checks, 2)
        self.assertFalse(claim.exists())
        with self.assertRaisesRegex(TurnRefused, "grant_spent"):
            self.pipe_send(grant, child, pidfd)
        child.stdin.close()
        self.assertEqual(child.stdout.read(), b"")

    def test_claim_sync_errors_and_readback_substitution_write_nothing(self):
        original = os.fsync
        for fault in ("file", "directory", "replaced"):
            with self.subTest(fault=fault), self.issue() as grant:
                child, pidfd = self.open_stdin_child(grant.workspace)
                claim = self.record(grant, grant.claim_name)
                def sync(fd):
                    target = Path(os.readlink(f"/proc/self/fd/{fd}"))
                    if fault == "file" and target == claim or fault == "directory" and target == claim.parent:
                        raise OSError("synthetic fsync fault")
                    if fault == "replaced" and target == claim.parent:
                        claim.rename(claim.with_suffix(".held"))
                        claim.write_bytes(b"substituted")
                        claim.chmod(0o600)
                    original(fd)
                with patch.object(text_turn.os, "fsync", side_effect=sync):
                    with self.assertRaises(TurnRefused):
                        self.pipe_send(grant, child, pidfd)
                with self.assertRaisesRegex(TurnRefused, "grant_spent"):
                    self.pipe_send(grant, child, pidfd)
                child.stdin.close()
                self.assertEqual(child.stdout.read(), b"")

    def test_no_retry_after_failed_physical_write(self):
        for status in (-1, 1):
            with self.subTest(status=status), self.issue() as grant:
                child, pidfd = self.open_stdin_child(grant.workspace)
                with patch.object(text_turn, "_WRITE", return_value=status) as write:
                    with self.assertRaisesRegex(TurnRefused, "native_write_uncertain"):
                        self.pipe_send(grant, child, pidfd)
                    with self.assertRaisesRegex(TurnRefused, "grant_spent"):
                        self.pipe_send(grant, child, pidfd)
                self.assertEqual(write.call_count, 1)

    def test_live_child_is_not_retirement_evidence(self):
        grant = self.grant()
        child, pidfd = self.open_stdin_child(grant.workspace)
        written = self.pipe_send(grant, child, pidfd)
        result = NativeText("fake", 1, 1, "b" * 64)
        with self.assertRaisesRegex(TurnRefused, "native_retirement_unverified"):
            grant.confirm_retirement(written, pidfd, result, check_reaped=lambda: True)
        with self.assertRaisesRegex(TurnRefused, "native_retirement_unverified"):
            grant.settle(result, RetirementWitness(written), checkpoint)
        self.assertIsNone(grant.receive())

    def test_retirement_cannot_replace_the_first_reply_commitment(self):
        grant = self.grant()
        child, pidfd = self.open_stdin_child(grant.workspace)
        written = self.pipe_send(grant, child, pidfd)
        child.stdin.close()
        self.assertEqual(child.wait(3), 0)
        first = NativeText("first verified reply", 1, 1, "c" * 64)
        second = NativeText("different reply", 1, 1, "d" * 64)
        retired = grant.confirm_retirement(written, pidfd, first, check_reaped=lambda: child.returncode == 0)
        with self.assertRaisesRegex(TurnRefused, "native_retirement_unverified"):
            grant.confirm_retirement(written, pidfd, second, check_reaped=lambda: child.returncode == 0)
        grant.settle(first, retired, checkpoint)
        self.commit(grant, checkpoint)
        self.assertIn(b"first verified reply", grant.receive())

    def test_wrong_reply_and_retirement_refuse_same_claim_settlement(self):
        grant = self.grant()
        result = self.run_child(grant)
        with self.assertRaisesRegex(TurnRefused, "grant_reply_mismatch"):
            grant.settle(replace(result.reply, terminal_digest="0" * 64), result.retirement, checkpoint)
        bad = RetirementWitness(replace(result.retirement.write, child_pid=0))
        with self.assertRaisesRegex(TurnRefused, "grant_claim_mismatch"):
            grant.settle(result.reply, bad, checkpoint)
        self.assertIsNone(grant.receive())

    def test_settlement_sync_or_replacement_prevents_delivery(self):
        original = os.fsync
        for fault in ("file", "directory", "replaced", "missing"):
            with self.subTest(fault=fault), self.issue() as grant:
                result = self.run_child(grant)
                settlement = self.record(grant, grant.settlement_name)
                def sync(fd):
                    target = Path(os.readlink(f"/proc/self/fd/{fd}"))
                    if fault == "file" and target == settlement or fault == "directory" and target == settlement.parent:
                        raise OSError("synthetic fsync fault")
                    if fault == "replaced" and target == settlement.parent:
                        data = settlement.read_bytes()
                        settlement.rename(settlement.with_suffix(".held"))
                        settlement.write_bytes(data)
                        settlement.chmod(0o600)
                    if fault == "missing" and target == settlement.parent:
                        settlement.unlink()
                    original(fd)
                with patch.object(text_turn.os, "fsync", side_effect=sync):
                    with self.assertRaises(TurnRefused):
                        grant.settle(result.reply, result.retirement, checkpoint)
                with self.assertRaisesRegex(TurnRefused, "grant_settlement_spent"):
                    grant.settle(result.reply, result.retirement, checkpoint)
                with self.assertRaisesRegex(TurnRefused, "delivery_closed"):
                    self.commit(grant, checkpoint)
                self.assertIsNone(grant.receive())

    def test_replaced_settled_record_prevents_handoff_even_with_identical_bytes(self):
        grant = self.grant()
        result = self.run_child(grant)
        grant.settle(result.reply, result.retirement, checkpoint)
        settlement = self.record(grant, grant.settlement_name)
        former = settlement.with_suffix(".original")
        settlement.rename(former)
        settlement.write_bytes(former.read_bytes())
        settlement.chmod(0o600)
        with self.assertRaisesRegex(TurnRefused, "grant_record_unverified"):
            self.commit(grant, checkpoint)
        self.assertIsNone(grant.receive())

    def test_replaced_settlement_after_final_checkpoint_refuses_handoff(self):
        grant = self.grant()
        result = self.run_child(grant)
        grant.settle(result.reply, result.retirement, checkpoint)
        settlement = self.record(grant, grant.settlement_name)

        def replace_on_final_checkpoint():
            former = settlement.with_suffix(".original")
            settlement.rename(former)
            settlement.write_bytes(former.read_bytes())
            settlement.chmod(0o600)

        with self.assertRaisesRegex(TurnRefused, "grant_record_unverified"):
            self.commit(grant, replace_on_final_checkpoint)
        self.assertIsNone(grant.receive())

    def test_preparation_checkpoint_runs_outside_delivery_lock(self):
        grant = self.grant()
        result = self.run_child(grant)
        grant.settle(result.reply, result.retirement, checkpoint)

        def prepare():
            # A preparation callback that waits for owner cancellation must not hold this lock.
            acquired = grant._delivery_gate.acquire(blocking=False)
            if acquired:
                grant._delivery_gate.release()
            self.assertTrue(acquired)

        self.commit(grant, prepare)
        self.assertIn(b"fixture: Summarize this sentence", grant.receive())

    def test_expiry_during_final_settlement_check_prevents_handoff(self):
        deadline = time.monotonic() + 10
        grant = self.issue(deadline=deadline)
        self.addCleanup(grant.close)
        result = self.run_child(grant)
        grant.settle(result.reply, result.retirement, checkpoint)
        original = grant._verify_settlement
        checks = 0

        def clock():
            return deadline + 1 if checks >= 2 else deadline - 1

        def verify_and_expire(pending):
            nonlocal checks
            original(pending)
            checks += 1

        with (
            patch.object(text_turn.time, "monotonic", side_effect=clock),
            patch.object(grant, "_verify_settlement", side_effect=verify_and_expire),
            self.assertRaisesRegex(TurnRefused, "grant_authority_expired"),
        ):
            self.commit(grant)
        self.assertEqual(checks, 2)
        self.assertIsNone(grant.receive())
        with self.assertRaisesRegex(TurnRefused, "delivery_closed"):
            self.commit(grant)

    def test_private_components_have_no_test_imports_or_launcher_registration(self):
        root = Path(__file__).resolve().parents[1]
        for path in (root / "oc_claude").glob("*.py"):
            tree = ast.parse(path.read_text(encoding="utf-8"))
            for node in ast.walk(tree):
                names = (
                    [value.name for value in node.names] if isinstance(node, ast.Import)
                    else [node.module or ""] if isinstance(node, ast.ImportFrom) else []
                )
                self.assertTrue(all(name.split(".")[0] not in {"tests", "e2e"} for name in names))
        for name in ("oc-sandbox", "oc-openai-session.py", "oc-orchestrate.py"):
            self.assertNotIn("oc_claude", (root / name).read_text(encoding="utf-8"))

    def test_interruption_at_delivery_commit_boundary(self):
        for timing in ("before", "after"):
            with self.subTest(timing=timing), self.issue() as grant:
                result = self.run_child(grant)
                grant.settle(result.reply, result.retirement, checkpoint)
                self.assertIsNone(grant.receive())
                grant_type = type(grant)
                original = grant_type.__setattr__

                def interrupt_commit(instance, name, value):
                    state = value[0] if type(value) is tuple else value
                    if instance is grant and name == "_delivery" and state == "committed":
                        if timing == "after":
                            original(instance, name, value)
                        raise KeyboardInterrupt("synthetic interrupt at delivery commit")
                    original(instance, name, value)

                with patch.object(grant_type, "__setattr__", interrupt_commit):
                    with self.assertRaisesRegex(KeyboardInterrupt, "synthetic interrupt at delivery commit"):
                        self.commit(grant, checkpoint)
                grant.cancel_delivery()

                received = grant.receive()
                if timing == "before":
                    self.assertIsNone(received)
                else:
                    self.assertIn(b"fixture: Summarize this sentence", received)
                self.assertIsNone(grant.receive())
                with self.assertRaisesRegex(TurnRefused, "delivery_closed"):
                    self.commit(grant, checkpoint)

    def test_cancellation_after_final_authority_check_prevents_handoff(self):
        grant = self.grant()
        result = self.run_child(grant)
        grant.settle(result.reply, result.retirement, checkpoint)
        paused = Event()
        resume = Event()
        outcomes = []
        def final_check():
            paused.set()
            if not resume.wait(5):
                raise RuntimeError("timed out waiting for cancellation")
        def commit():
            try:
                self.commit(grant, final_check)
            except BaseException as error:
                outcomes.append(error)
        thread = Thread(target=commit)
        thread.start()
        try:
            self.assertTrue(paused.wait(5))
            grant.cancel_delivery()
        finally:
            resume.set()
            thread.join(5)
        self.assertFalse(thread.is_alive())
        self.assertEqual([str(error) for error in outcomes], ["delivery_closed"])
        self.assertIsNone(grant.receive())
        with self.assertRaisesRegex(TurnRefused, "delivery_closed"):
            self.commit(grant, checkpoint)

    def prepared_binding(self):
        return PreparedRouteBinding(
            registration=ActiveBinding(
                provider="claude", registration_id="registration-1", generation="generation-1",
                label="personal", selection_epoch="epoch-1",
            ),
            auth_mode="subscription", model=self.route.model, route_policy="fixture-text",
            worker_incarnation="worker-1", turn="turn-1", config_digest="a" * 64,
            placement_digest="b" * 64, exposure_digest="0" * 64,
        )

    def issue_prepared(self, *, binding=None, **issuance):
        approved = self.prepared_binding() if binding is None else binding
        route = replace(self.route, prepared_binding=approved)
        return self.issue(route=route, **issuance)

    def prepared_grant(self):
        grant = self.issue_prepared()
        self.addCleanup(grant.close)
        return grant

    def prepared_turn(self, grant, holder, *, binding=None, check=checkpoint, raw=None):
        return text_turn.run_prepared_text_turn(
            self.stock_request("Describe a notebook") if raw is None else raw,
            binding=self.prepared_binding() if binding is None else binding,
            grant=grant, run_holder=holder, checkpoint=check,
        )

    def fixture_holder(self, grant, request, check):
        check()
        result = FixtureTurn(grant.workspace, _grant=grant).run(request)
        check()
        return result.reply, result.retirement

    def send_prepared_fixture(self, grant, child, pidfd, request, check):
        return grant.send(
            request=request, session="1" * 32, challenge="2" * 32, fd=child.stdin.fileno(),
            pid=child.pid, pidfd=pidfd, verify=checkpoint, checkpoint=check, local_cancelled=lambda: False,
        )

    def assert_no_prepared_delivery(self, grant, *, expect_claim=False, expect_settlement=False):
        self.assertEqual(self.record(grant, grant.claim_name).exists(), expect_claim)
        self.assertEqual(self.record(grant, grant.settlement_name).exists(), expect_settlement)
        self.assertIsNone(grant.receive())

    def test_prepared_turn_uses_one_holder_and_returns_only_the_settled_reply(self):
        grant = self.prepared_grant()
        holder_calls = []

        def hold(request, check):
            holder_calls.append(grant.verify_request(request))
            return self.fixture_holder(grant, request, check)

        approved = self.prepared_binding()
        copied = replace(approved, registration=replace(approved.registration))
        answer = self.prepared_turn(grant, hold, binding=copied)
        self.assertEqual(holder_calls, ["Describe a notebook"])
        self.assertIn(b"fixture: Describe a notebook", answer)
        claim = self.record(grant, grant.claim_name).read_bytes()
        settlement = json.loads(self.record(grant, grant.settlement_name).read_bytes())
        recorded_scope = json.loads(claim)["binding"]
        self.assertEqual(set(recorded_scope), {
            "route", "model", "job", "lease", "credential_generation", "selection_epoch", "exposure_digest",
        })
        self.assertEqual(settlement["claim_digest"], sha256(claim).hexdigest())
        self.assertEqual(settlement["reply_digest"], sha256(answer).hexdigest())
        self.assertIsNone(grant.receive())

    def test_prepared_turn_refuses_other_authority_before_callbacks(self):
        grant = self.prepared_grant()
        binding = self.prepared_binding()
        wrong_registrations = (
            replace(binding.registration, provider="google"),
            replace(binding.registration, label="work"),
            replace(binding.registration, generation="generation-2"),
            replace(binding.registration, selection_epoch="epoch-2"),
        )
        wrong_bindings = [replace(binding, registration=record) for record in wrong_registrations]
        wrong_bindings.extend((
            replace(binding, auth_mode="api_key"), replace(binding, model="wrong-model"),
            replace(binding, exposure_digest=None), replace(binding, exposure_digest="f" * 64),
        ))
        with patch.object(grant, "_authorize_request") as authorize:
            for wrong in wrong_bindings:
                with self.subTest(wrong=wrong):
                    with self.assertRaisesRegex(TurnRefused, "prepared_turn_binding_mismatch"):
                        self.prepared_turn(grant, self.fail, binding=wrong)
            authorize.assert_not_called()
        self.assert_no_prepared_delivery(grant)

    def test_prepared_turn_refuses_all_changes_to_full_approval_before_callbacks(self):
        approved = self.prepared_binding()
        changed = {
            "registration": replace(approved.registration, registration_id="registration-2"),
            "route_policy": "different-policy",
            "worker_incarnation": "worker-2",
            "turn": "turn-2",
            "config_digest": "c" * 64,
            "placement_digest": "d" * 64,
        }
        for field, value in changed.items():
            with self.subTest(field=field), self.issue_prepared(binding=approved) as grant:
                other = replace(approved, **{field: value})
                with self.assertRaisesRegex(TurnRefused, "prepared_turn_binding_mismatch"):
                    self.prepared_turn(grant, self.fail, binding=other, check=self.fail)
                self.assertFalse(grant.is_set())
                self.assert_no_prepared_delivery(grant)

    def test_prepared_issuance_refuses_stale_grant_values_without_opening_resources(self):
        changes = ({"generation": "generation-2"}, {"epoch": "epoch-2"}, {"exposure": "f" * 64})
        with patch.object(text_turn.HostGrant, "_open") as open_grant:
            for values in changes:
                with self.subTest(values=values):
                    with self.assertRaisesRegex(TurnRefused, "prepared_turn_binding_mismatch"):
                        self.issue_prepared(**values)
            open_grant.assert_not_called()
        self.assertEqual(list(self.root.iterdir()), [])

    def test_prepared_issuance_requires_exposure_and_rejects_an_invalid_direct_binding(self):
        approved = replace(self.prepared_binding(), exposure_digest=None)
        target = StockRequestTarget(8401, "fixture-only-token", "a" * 64, 1024)
        with patch.object(text_turn.HostGrant, "_open") as open_grant:
            with self.assertRaisesRegex(TurnRefused, "prepared_turn_binding_mismatch"):
                self.issue_prepared(binding=approved)
            with self.assertRaisesRegex(TurnRefused, "prepared_turn_binding_mismatch"):
                text_turn.HostGrant(
                    self.root, route=self.route.scoped_id, model=self.route.model, credential_generation="generation-1",
                    selection_epoch="epoch-1", exposure_digest="0" * 64, deadline=1, request_target=target,
                    prepared_binding=object(),
                )
            open_grant.assert_not_called()
        self.assertEqual(list(self.root.iterdir()), [])

    def test_prepared_and_legacy_grants_refuse_crossed_authorization(self):
        legacy = self.grant()
        prepared = self.prepared_grant()
        with self.assertRaisesRegex(TurnRefused, "prepared_turn_binding_mismatch"):
            self.prepared_turn(legacy, self.fail, check=self.fail)
        raw = self.stock_request("Legacy fixture prompt")
        request = self.route.lower_request(raw, grant=legacy)
        self.assertEqual(legacy.verify_request(request), "Legacy fixture prompt")
        with patch.object(text_turn, "lower_stock_request") as lower:
            with self.assertRaisesRegex(TurnRefused, "prepared_turn_required"):
                self.route.lower_request(raw, grant=prepared)
            lower.assert_not_called()
        self.assertFalse(prepared.is_set())
        self.assert_no_prepared_delivery(prepared)

    def test_prepared_turn_refuses_invalid_arguments_and_wire_without_claim(self):
        grant = self.prepared_grant()
        with self.assertRaisesRegex(TurnRefused, "prepared_turn_callbacks_invalid"):
            self.prepared_turn(grant, None, check=self.fail)
        with self.assertRaisesRegex(TurnRefused, "prepared_turn_callbacks_invalid"):
            self.prepared_turn(grant, self.fail, check=False)
        with self.assertRaises(TextWireError):
            self.prepared_turn(grant, self.fail, raw=b"malformed")
        self.assertFalse(grant.is_set())
        self.assert_no_prepared_delivery(grant)

    def test_prepared_turn_requires_exact_binding_and_grant_objects(self):
        grant = self.prepared_grant()
        binding = self.prepared_binding()
        for supplied_binding, supplied_grant in ((object(), grant), (binding, object())):
            with self.subTest(binding_type=type(supplied_binding), grant_type=type(supplied_grant)):
                with self.assertRaisesRegex(TurnRefused, "prepared_turn_binding_mismatch"):
                    self.prepared_turn(supplied_grant, self.fail, binding=supplied_binding, check=self.fail)
        with patch.object(grant, "binding", object()):
            with self.assertRaisesRegex(TurnRefused, "prepared_turn_binding_mismatch"):
                self.prepared_turn(grant, self.fail, check=self.fail)
        self.assert_no_prepared_delivery(grant)

    def test_prepared_turn_checks_authority_before_binding_and_before_holder(self):
        for stage in (1, 2):
            with self.subTest(stage=stage), self.issue_prepared() as grant:
                checks = 0

                def veto():
                    nonlocal checks
                    checks += 1
                    if checks == stage:
                        raise TurnRefused("fixture_owner_veto")

                with self.assertRaisesRegex(TurnRefused, "fixture_owner_veto"):
                    self.prepared_turn(grant, self.fail, check=veto)
                self.assertEqual(grant.is_set(), stage == 2)
                self.assert_no_prepared_delivery(grant)
                if stage == 2:
                    with self.assertRaisesRegex(TurnRefused, "grant_issuer_retired"):
                        self.prepared_turn(grant, self.fail)

    def test_prepared_turn_veto_in_send_checkpoint_writes_nothing(self):
        grant = self.prepared_grant()
        child, pidfd = self.open_stdin_child(grant.workspace)
        claim = self.record(grant, grant.claim_name)

        def veto():
            if claim.exists():
                raise TurnRefused("fixture_owner_veto")

        def hold(request, check):
            try:
                return self.send_prepared_fixture(grant, child, pidfd, request, check)
            finally:
                child.stdin.close()
                child.wait(3)

        with self.assertRaisesRegex(TurnRefused, "fixture_owner_veto"):
            self.prepared_turn(grant, hold, check=veto)
        self.assertEqual(child.stdout.read(), b"")
        self.assertTrue(grant.is_set())
        self.assert_no_prepared_delivery(grant, expect_claim=True)

    def test_prepared_turn_veto_at_final_checkpoint_exports_nothing(self):
        grant = self.prepared_grant()
        settlement = self.record(grant, grant.settlement_name)

        def veto():
            if settlement.exists():
                raise TurnRefused("fixture_owner_veto")

        def hold(request, check):
            return self.fixture_holder(grant, request, check)

        with self.assertRaisesRegex(TurnRefused, "fixture_owner_veto"):
            self.prepared_turn(grant, hold, check=veto)
        self.assertTrue(grant.is_set())
        self.assert_no_prepared_delivery(grant, expect_claim=True, expect_settlement=True)

    def test_prepared_turn_malformed_holder_result_and_failure_close_the_grant(self):
        reply = NativeText("synthetic", 1, 1, "a" * 64)
        malformed = RetirementWitness(cast(WriteWitness, None))
        for result in (None, (reply,), [reply, malformed], (None, malformed), (reply, None), (reply, malformed)):
            with self.subTest(result_type=type(result)), self.issue_prepared() as grant:
                with self.assertRaisesRegex(TurnRefused, "native_retirement_unverified"):
                    self.prepared_turn(grant, lambda *_: result)
                self.assertTrue(grant.is_set())
                self.assert_no_prepared_delivery(grant)

        with self.issue_prepared() as grant:
            def failed_holder(*_):
                raise OSError("fixture failure")

            with self.assertRaisesRegex(OSError, "fixture failure"):
                self.prepared_turn(grant, failed_holder)
            self.assertTrue(grant.is_set())
            self.assert_no_prepared_delivery(grant)

    def test_prepared_turn_refuses_wrong_retirement_after_a_real_claim(self):
        for error in ("native_retirement_unverified", "grant_reply_mismatch"):
            with self.subTest(error=error), self.issue_prepared() as grant:
                def hold(request, check):
                    reply, retirement = self.fixture_holder(grant, request, check)
                    written = (cast(WriteWitness, None) if error == "native_retirement_unverified"
                               else replace(retirement.write, claim_digest="f" * 64))
                    return reply, RetirementWitness(written)

                with self.assertRaisesRegex(TurnRefused, error):
                    self.prepared_turn(grant, hold)
                self.assertTrue(grant.is_set())
                self.assert_no_prepared_delivery(grant, expect_claim=True)

    def test_prepared_turn_missing_committed_reply_is_a_fixed_refusal(self):
        grant = self.prepared_grant()

        def hold(request, check):
            return self.fixture_holder(grant, request, check)

        with patch.object(grant, "receive", return_value=None) as receive:
            with self.assertRaisesRegex(TurnRefused, "prepared_turn_reply_missing"):
                self.prepared_turn(grant, hold)
            receive.assert_called_once_with()
        settlement = self.record(grant, grant.settlement_name)
        self.assertTrue(settlement.exists())
        self.assertIn(b"fixture: Describe a notebook", grant.receive())
        self.assertIsNone(grant.receive())

    def test_prepared_turn_ordinary_cleanup_error_preserves_the_primary_failure(self):
        grant = self.prepared_grant()

        def fail(*_):
            raise TurnRefused("fixture_holder_failed")

        with patch.object(grant, "_cancel_prepared_request", side_effect=OSError("private fixture detail")):
            with self.assertRaisesRegex(TurnRefused, "fixture_holder_failed") as failure:
                self.prepared_turn(grant, fail)
        self.assertEqual(failure.exception.__notes__, ["prepared_turn_cancellation_failed"])
        self.assert_no_prepared_delivery(grant)

    def test_prepared_turn_interrupt_cancels_only_after_atomic_publication(self):
        original = text_turn.HostGrant.__setattr__
        for published in (False, True):
            with self.subTest(published=published), self.issue_prepared() as grant:
                def interrupt(instance, name, value):
                    if instance is grant and name == "_request":
                        if published:
                            original(instance, name, value)
                        raise KeyboardInterrupt("fixture authorization interrupt")
                    original(instance, name, value)

                with patch.object(text_turn.HostGrant, "__setattr__", interrupt):
                    with self.assertRaisesRegex(KeyboardInterrupt, "fixture authorization interrupt"):
                        self.prepared_turn(grant, self.fail)
                self.assertEqual(grant.is_set(), published)
                self.assert_no_prepared_delivery(grant)

    def test_prepared_duplicate_does_not_cancel_or_take_the_first_turn(self):
        grant = self.prepared_grant()
        child, pidfd = self.open_stdin_child(grant.workspace)
        ready, resume = Event(), Event()
        answers, errors = [], []

        def hold(request, check):
            ready.set()
            if not resume.wait(5):
                raise RuntimeError("fixture holder release missing")
            written = self.send_prepared_fixture(grant, child, pidfd, request, check)
            child.stdin.close()
            self.assertEqual(child.wait(3), 0)
            self.assertIn(b"Describe a notebook", child.stdout.read())
            reply = NativeText("synthetic first reply", 1, 1, "a" * 64)
            return reply, grant.confirm_retirement(written, pidfd, reply, check_reaped=lambda: child.returncode == 0)

        def first():
            try:
                answers.append(self.prepared_turn(grant, hold))
            except Exception as error:
                errors.append(error)

        thread = Thread(target=first)
        thread.start()
        try:
            self.assertTrue(ready.wait(5))
            with self.assertRaisesRegex(TurnRefused, "grant_request_already_bound"):
                self.prepared_turn(grant, self.fail)
            self.assertFalse(grant.is_set())
            self.assert_no_prepared_delivery(grant)
        finally:
            resume.set()
            thread.join(5)
        self.assertFalse(thread.is_alive())
        self.assertEqual(errors, [])
        self.assertEqual(len(answers), 1)
        self.assertIn(b"synthetic first reply", answers[0])
        self.assertIsNone(grant.receive())

    def test_conditional_cancel_rejects_a_nonissuer_with_the_exact_marker(self):
        grant = self.prepared_grant()

        def hold(request, check):
            marker = grant._request.marker
            child = os.fork()
            if child == 0:
                try:
                    with self.assertRaisesRegex(TurnRefused, "grant_issuer_required"):
                        self.prepared_turn(grant, self.fail, check=self.fail)
                    with self.assertRaisesRegex(TurnRefused, "grant_issuer_required"):
                        grant._cancel_prepared_request(marker)
                except BaseException:
                    os._exit(1)
                os._exit(0)
            self.assertEqual(os.waitpid(child, 0), (child, 0))
            return self.fixture_holder(grant, request, check)

        answer = self.prepared_turn(grant, hold)
        self.assertIn(b"fixture: Describe a notebook", answer)

    def test_conditional_cancel_does_not_own_a_legacy_request(self):
        grant = self.grant()
        raw = self.stock_request("Describe a notebook")
        request = self.route.lower_request(raw, grant=grant)
        grant._cancel_prepared_request(None)
        self.assertFalse(grant.is_set())
        self.assertEqual(grant.verify_request(request), "Describe a notebook")


class ClaudeTextAdapterTests(unittest.TestCase):
    def test_route_and_relay_metadata_are_validated_before_use(self):
        for label, model in (("", "claude-fixture"), ("personal", ""), ("Bad Label", "claude-fixture"),
                             ("personal", "bad model")):
            with self.subTest(label=label, model=model), self.assertRaisesRegex(ValueError, "^Invalid Claude text route$"):
                ClaudeTextAdapter(label, model)
        route = ClaudeTextAdapter("personal", "claude-fixture")
        for port, token in ((8400, "token"), (True, "token"), ("8401", "token"), (8401, ""),
                            (8401, b"token"), (8401, "t\N{LATIN SMALL LETTER E WITH ACUTE}ken")):
            with self.subTest(port=port, token=token), \
                    self.assertRaisesRegex(ValueError, "^Invalid Claude fixture relay metadata$"):
                route.provider_entry(port=port, worker_token=token)


class _StringSubclass(str):
    pass


class ClaudePreparedConfigTests(unittest.TestCase):
    port = 8401
    token = "fixture-worker-only"

    def setUp(self):
        self.registration = ActiveBinding("claude", "fixture-registration", "generation-a", "personal", "epoch-a")
        self.binding = PreparedRouteBinding(
            registration=self.registration, auth_mode="subscription", model="claude-fixture",
            route_policy="synthetic Claude", worker_incarnation="fixture-worker", turn="fixture-turn",
            config_digest="a" * 64, placement_digest="b" * 64, exposure_digest=None,
        )
        self.spec = ProviderInstanceSpec("claude", "personal", True, "subscription")
        self.preflight = InstancePreflight(
            self.spec, ReadinessState.READY, ("claude-fixture",), route_policy=self.binding.route_policy,
            handle=self.registration,
        )

    def adapter(self, binding=None):
        return ClaudeTextAdapter("personal", "claude-fixture", prepared_binding=self.binding if binding is None else binding)

    def test_shared_projection_builds_one_tool_denied_claude_worker(self):
        adapter = self.adapter()
        chosen = replace(self.preflight, models=("claude-fixture", "another-claude"))
        same_model_sibling = replace(self.preflight, spec=replace(self.spec, label="team"))
        plan = ResolvedLaunchPlan(
            (chosen, same_model_sibling), (), {}, "claude--personal", "claude-fixture", "full", "cli",
        )

        projection = project_prepared_route(plan, self.binding)
        config = build_prepared_worker_config(
            projection, {"claude": adapter}, {"claude--personal": self.port}, {"claude--personal": self.token},
        )

        self.assertEqual(config["model"], "claude--personal/claude-fixture")
        legacy = ClaudeTextAdapter("personal", "claude-fixture").provider_entry(port=self.port, worker_token=self.token)
        self.assertEqual(config["providers"], {"claude--personal": legacy})
        self.assertEqual(legacy["settings"]["baseURL"], "http://127.0.0.1:8401/v1")
        self.assertEqual(legacy["settings"]["apiKey"], self.token)
        self.assertFalse(legacy["models"]["claude-fixture"]["capabilities"]["tools"])
        self.assertEqual(config["permissions"], [{"action": "*", "resource": "*", "effect": "deny"}])
        self.assertEqual(config["plugins"], ["-opencode.tool.*"])
        self.assertIn({"action": "integration.connect", "resource": "*", "effect": "deny"}, config["policies"])
        self.assertFalse(config["snapshots"])
        self.assertNotIn("mcp", config)

    def assert_config_refused(self, adapter, preflight, *, display_label=None):
        with patch.object(ClaudeTextAdapter, "provider_entry") as legacy:
            with self.assertRaisesRegex(ProviderIntegrityError, "^claude_prepared_config_refused$"):
                adapter.provider_config_entry(
                    preflight, port=self.port, worker_token=self.token, display_label=display_label,
                )
            legacy.assert_not_called()

    def test_prepared_config_refuses_other_routes_or_invalid_shape(self):
        for field, value in (
            ("kind", "google"), ("kind", _StringSubclass("claude")), ("label", "team"),
            ("label", _StringSubclass("personal")), ("enabled", 1),
            ("auth_mode", "api_key"), ("auth_mode", _StringSubclass("subscription")),
        ):
            with self.subTest(field=field, value=value):
                self.assert_config_refused(self.adapter(), replace(self.preflight, spec=replace(self.spec, **{field: value})))
        for field, value in (
            ("spec", object()), ("readiness", ReadinessState.DISCONNECTED),
            ("readiness", ReadinessState.READY.value), ("models", ("another-claude",)),
            ("models", ("claude-fixture", "another-claude")), ("models", ["claude-fixture"]),
            ("models", (_StringSubclass("claude-fixture"),)), ("route_policy", "other"),
            ("route_policy", _StringSubclass("synthetic Claude")),
        ):
            with self.subTest(field=field, value=value):
                self.assert_config_refused(self.adapter(), replace(self.preflight, **{field: value}))
        self.assert_config_refused(self.adapter(), object())
        self.assert_config_refused(self.adapter(), self.preflight, display_label="claude/personal")
        self.assert_config_refused(self.adapter(), self.preflight, display_label=_StringSubclass("personal"))

    def test_prepared_config_refuses_changed_registration(self):
        for field, value in (
            ("provider", "google"), ("label", "team"), ("registration_id", "other-registration"),
            ("generation", "generation-b"), ("selection_epoch", "epoch-b"),
            ("selection_epoch", _StringSubclass("epoch-a")),
        ):
            with self.subTest(field=field):
                handle = replace(self.registration, **{field: value})
                self.assert_config_refused(self.adapter(), replace(self.preflight, handle=handle))
        for missing in (None, object()):
            with self.subTest(handle=missing):
                self.assert_config_refused(self.adapter(), replace(self.preflight, handle=missing))

    def test_prepared_config_requires_matching_exposure(self):
        held = ExposureHoldSummary("fixture-scope", 1, 1, "c" * 64)
        binding = replace(self.binding, exposure_digest=held.digest)
        row = replace(self.preflight, exposure_hold=held)
        self.assertEqual(
            self.adapter(binding).provider_config_entry(row, port=self.port, worker_token=self.token),
            self.adapter().provider_entry(port=self.port, worker_token=self.token),
        )
        self.assert_config_refused(self.adapter(), row)
        for replacement in (
            None, object(), replace(held, digest="d" * 64), replace(held, digest=_StringSubclass(held.digest)),
        ):
            with self.subTest(hold=replacement):
                self.assert_config_refused(self.adapter(binding), replace(row, exposure_hold=replacement))

    def test_binding_is_optional_private_and_checked_at_construction(self):
        unbound = ClaudeTextAdapter("personal", "claude-fixture")
        self.assert_config_refused(unbound, self.preflight)
        for binding in (
            object(), replace(self.binding, auth_mode="api_key"), replace(self.binding, model="another-claude"),
            replace(self.binding, registration=replace(self.registration, label="team")),
            replace(self.binding, registration=replace(self.registration, provider="google")),
        ):
            with self.subTest(binding=binding):
                with self.assertRaisesRegex(ProviderIntegrityError, "^claude_prepared_config_refused$"):
                    self.adapter(binding)
        adapter = self.adapter()
        self.assertEqual(repr(adapter), repr(unbound))
        for method in ("is_qualified", "preflight_instance", "open_slot"):
            with self.subTest(method=method):
                self.assertFalse(hasattr(adapter, method))


class HostGrantEdgeTests(unittest.TestCase):
    # Borrow the grant helpers without inheriting, and so re-running, every PrivateClaudeTextTests test.
    setUp = PrivateClaudeTextTests.setUp
    issue = PrivateClaudeTextTests.issue
    grant = PrivateClaudeTextTests.grant
    record = PrivateClaudeTextTests.record
    open_stdin_child = PrivateClaudeTextTests.open_stdin_child
    pipe_send = PrivateClaudeTextTests.pipe_send
    stock_request = staticmethod(PrivateClaudeTextTests.stock_request)

    def test_binding_and_request_target_refuse_malformed_values(self):
        grant = self.grant()
        for field, value in (("job", "not an id"), ("route", 7), ("lease", "")):
            with self.subTest(field=field), self.assertRaisesRegex(ValueError, "grant binding"):
                replace(grant.binding, **{field: value})
        for value in ("a" * 63, "A" * 64, None):
            with self.subTest(exposure=value), self.assertRaisesRegex(ValueError, "exposure binding"):
                replace(grant.binding, exposure_digest=value)
        valid = {"port": 8401, "token": "fixture-only-token", "instructions_digest": "0" * 64, "output_limit": 1}
        for field, value in (("port", 8400), ("port", True), ("token", ""), ("token", "t\N{LATIN SMALL LETTER E WITH ACUTE}"),
                             ("instructions_digest", "0" * 63), ("output_limit", 0), ("output_limit", 1.0)):
            with self.subTest(field=field, value=value), self.assertRaisesRegex(ValueError, "request target"):
                StockRequestTarget(**{**valid, field: value})

    def test_unverified_registry_releases_every_descriptor(self):
        before = set(os.listdir("/proc/self/fd"))
        os.chmod(self.root, 0o755)
        with self.assertRaisesRegex(TurnRefused, "grant_registry_unverified"):
            self.issue()
        self.assertEqual(set(os.listdir("/proc/self/fd")), before)

    def test_close_is_idempotent_and_writer_pins_are_the_open_descriptors(self):
        grant = self.issue()
        pins = grant.writer_descriptors()
        self.assertEqual(len(set(pins)), 4)
        for descriptor in pins:
            os.fstat(descriptor)
        grant.close()
        grant.close()
        for descriptor in pins:
            with self.assertRaises(OSError):
                os.fstat(descriptor)

    def test_send_lowers_the_bound_request_into_one_native_packet(self):
        grant = self.grant()
        child, pidfd = self.open_stdin_child(grant.workspace)
        request = self.route.lower_request(self.stock_request("Summarize this sentence"), grant=grant)
        written = grant.send(request=request, session="1" * 32, challenge="2" * 32, fd=child.stdin.fileno(),
                             pid=child.pid, pidfd=pidfd, verify=checkpoint, checkpoint=checkpoint,
                             local_cancelled=lambda: False)
        child.stdin.close()
        frame = json.loads(child.stdout.read())
        self.assertEqual(frame, {"type": "user", "session": "1" * 32, "challenge": "2" * 32, "role": "user",
                                 "text": "Summarize this sentence"})
        self.assertEqual(written.child_pid, child.pid)

    def test_local_lifeline_and_held_fence_refuse_before_any_claim(self):
        grant = self.grant()
        child, pidfd = self.open_stdin_child(grant.workspace)
        request = self.route.lower_request(self.stock_request("Summarize this sentence"), grant=grant)
        with self.assertRaisesRegex(TurnRefused, "grant_authority_cancelled"):
            grant.send(request=request, session="1" * 32, challenge="2" * 32, fd=child.stdin.fileno(),
                       pid=child.pid, pidfd=pidfd, verify=checkpoint, checkpoint=checkpoint,
                       local_cancelled=lambda: True)
        holder = os.open(self.record(grant, grant.lock_name), os.O_RDWR | os.O_CLOEXEC)
        self.addCleanup(os.close, holder)
        fcntl.flock(holder, fcntl.LOCK_EX | fcntl.LOCK_NB)
        with self.assertRaisesRegex(TurnRefused, "grant_busy"):
            self.pipe_send(grant, child, pidfd)
        self.assertFalse(self.record(grant, grant.claim_name).exists())
        fcntl.flock(holder, fcntl.LOCK_UN)
        self.pipe_send(grant, child, pidfd)
        child.stdin.close()
        self.assertEqual(child.stdout.read(), b"one physical prompt\n")
