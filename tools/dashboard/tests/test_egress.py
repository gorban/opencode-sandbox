"""Unit and integration tests for Slice 1B: confined Placement 4-D oc_egress relay wiring in tools/dashboard."""

import base64
import contextlib
import dataclasses
import datetime
import errno
import fcntl
import functools
import hashlib
import io
import ipaddress
import json
import os
import pathlib
import shutil
import signal
import socket
import stat
import sys
import tempfile
import threading
import time
import types
import unittest
from unittest import mock

from oc_egress.host_view import HostSnapshot
from tools.dashboard import box, egress, images
from tools.dashboard.tests import test_images, test_podman_guard as guard_tests
from tools.dashboard.tests.box_support import BoundedTestCase, IMAGE, Scratch, bind_unix
from tools.dashboard.tests.test_box import refused
from tools.dashboard.tests.test_box_hardening import sigterm_blocked
from tools.dashboard.tests.test_box_steps import NPM_INSTALL, PNPM_INSTALL, SID, StepCase

RELAY_IMAGE = 'cd' * 32


def _make_snapshot(ips=('127.0.0.1', '192.0.2.50')):
    return HostSnapshot(
        captured_at=time.monotonic(),
        host_ips=frozenset(ipaddress.ip_address(ip) for ip in ips),
        host_and_onlink_prefixes=(ipaddress.ip_network('192.0.2.0/24'),),
        ipv6_only_nat64=False,
        network_specific_pref64s=(),
        ref_v4_low=None,
        ref_v4_high=None,
        ref_v6_low=None,
        ref_v6_high=None,
    )


class FakeBackend:
    """Deterministic host-view backend matching LinuxNetlinkHostView.poll_mcast_change."""

    def __init__(self, snapshot=None, *, poll_once=True):
        self.snapshot = snapshot or _make_snapshot()
        self.closed = False
        self._poll_once = poll_once
        self._polled = False
        self._change_ev = threading.Event()

    def trigger_change(self):
        self._change_ev.set()

    def capture_snapshot(self):
        return self.snapshot

    def poll_mcast_change(self, timeout_s=0.2):
        if self._change_ev.wait(timeout=min(timeout_s, 0.02)):
            self._change_ev.clear()
            return True
        if self._poll_once and not self._polled:
            self._polled = True
            return False
        return False

    def close(self):
        self.closed = True


def connect_local(ctrl_dir, sock_name, _pid):
    """The control connection by the path below the scratch directory: the guard refuses the /proc/self/fd path the real one takes."""
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    sock.connect(str(pathlib.Path(ctrl_dir) / sock_name))
    return sock


class FakeControlServer:
    """In-process control UDS server that speaks the oc_egress control handshake and revoke."""

    def __init__(self, ctrl_dir, nonce, *, fail_auth=False):
        self.ctrl_dir = pathlib.Path(ctrl_dir)
        self.nonce = nonce
        self.fail_auth = fail_auth
        self.sock_path = self.ctrl_dir / 'hostview.sock'
        self.revoked = threading.Event()
        self.messages = []
        self._stop = threading.Event()
        self._srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        bind_unix(self._srv, self.sock_path)
        self._srv.listen(4)
        self._srv.settimeout(0.1)
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()

    def _serve(self):
        while not self._stop.is_set():
            try:
                conn, _ = self._srv.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            with conn:
                conn.settimeout(2.0)
                buf = b''
                while not self._stop.is_set():
                    try:
                        chunk = conn.recv(4096)
                    except socket.timeout:
                        continue
                    except OSError:
                        break
                    if not chunk:
                        break
                    buf += chunk
                    while b'\n' in buf:
                        line, buf = buf.split(b'\n', 1)
                        msg = json.loads(line.decode('utf-8'))
                        self.messages.append(msg)
                        if msg.get('op') == 'hello':
                            if self.fail_auth:
                                conn.sendall(b'{"op":"error","reason":"bad_nonce"}\n')
                                return
                            conn.sendall(b'{"op":"hello_ok"}\n')
                        elif msg.get('op') == 'revoke':
                            self.revoked.set()
                            return

    def close(self):
        self._stop.set()
        try:
            self._srv.close()
        except OSError:
            pass
        self._thread.join(timeout=2.0)


def _make_base_seccomp(tmp_dir):
    path = pathlib.Path(tmp_dir) / 'base-seccomp.json'
    path.write_text(json.dumps({
        'defaultAction': 'SCMP_ACT_ERRNO',
        'syscalls': [{'names': ['read', 'write'], 'action': 'SCMP_ACT_ALLOW'}],
    }), encoding='utf-8')
    return path


def _make_unix_socket_file(path):
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    bind_unix(sock, path)
    sock.listen(1)
    return sock


class ConstantsAndBuildersTests(BoundedTestCase):
    """Constants stay aligned between box.py and egress.py, and closed argv builders validate every input."""

    def test_box_and_egress_constants_match(self):
        self.assertEqual(box.EGRESS_SHIM_SHA256, egress.EGRESS_SHIM_SHA256)
        self.assertEqual(box.RELAY_EGRESS_MOUNT_TARGET, egress.RELAY_EGRESS_MOUNT_TARGET)
        self.assertEqual(box.EGRESS_SHIM_MOUNT_TARGET, egress.EGRESS_SHIM_MOUNT_TARGET)
        self.assertEqual(box.EGRESS_SHIM_ENTRY, egress.EGRESS_SHIM_ENTRY)
        self.assertEqual(box.RELAY_NAME_PREFIX, egress.RELAY_NAME_PREFIX)
        self.assertEqual(box.SHIM_NAME_PREFIX, egress.SHIM_NAME_PREFIX)
        self.assertEqual(box.BUILD_PROXY_KEYS, egress.BUILD_PROXY_KEYS)
        self.assertEqual(box.BUILD_NOPROXY_KEYS, egress.BUILD_NOPROXY_KEYS)

    def test_allowlists_and_command_builders(self):
        self.assertEqual(egress.allowlist_for('resolve').hosts, frozenset({'registry.npmjs.org'}))
        self.assertEqual(egress.allowlist_for('image-build-userspace').hosts, frozenset({'snapshot.ubuntu.com'}))
        self.assertIn('cdn.playwright.dev', egress.allowlist_for('image-build-browsers').hosts)
        with self.assertRaises(ValueError):
            egress.allowlist_for('unknown-step')

        cmd = egress.relay_command_for('resolve', SID)
        self.assertEqual(cmd[:4], (egress.RELAY_PYTHON_BIN, '-I', '-B', egress.RELAY_ENTRY))
        self.assertIn('--allow-host', cmd)
        self.assertIn('registry.npmjs.org', cmd)
        self.assertIn('--allow-port', cmd)
        self.assertIn('443', cmd)

        shim_cmd = egress.shim_command_for(18080)
        self.assertEqual(shim_cmd, (
            egress.RELAY_PYTHON_BIN, '-I', '-B', egress.SHIM_ENTRY,
            '--relay-sock', egress.RELAY_SOCK_IN_CONTAINER, '--listen-port', '18080',
            '--ready-file', egress.SHIM_READY_FILE_IN_CONTAINER,
        ))
        for bad_port in (True, False, '18080', 80, 1023, 65536):
            with self.assertRaises(ValueError):
                egress.shim_command_for(bad_port)

    def test_create_args_and_proxy_args(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = pathlib.Path(tmp)
            dirs = egress.EgressDirs(
                root=base, sock_dir=base / 'sock', ctrl_dir=base / 'ctrl',
                nonce_dir=base / 'nonce', pkg_dir=base / 'pkg', shim_dir=base / 'shim',
                seccomp_path=base / 'seccomp.json', shim_pkg_dir=None,
            )
            relay_args = egress.build_relay_create_args('resolve', RELAY_IMAGE, SID, f'{box.LABEL_KEY}={SID}', dirs, 's0:c100,c200')
            self.assertEqual(relay_args[0], 'create')
            self.assertIn(egress.RELAY_NETWORK_ARG, relay_args)
            self.assertIn(f'{egress.RELAY_NAME_PREFIX}{SID}', relay_args)
            self.assertIn('label=level:s0:c100,c200', relay_args)

            with self.assertRaises(ValueError):
                egress.build_shim_create_args(RELAY_IMAGE, SID, f'{box.LABEL_KEY}={SID}', dirs, 's0:c100,c200', 18080)

            dirs_with_shim = egress.EgressDirs(
                root=base, sock_dir=base / 'sock', ctrl_dir=base / 'ctrl',
                nonce_dir=base / 'nonce', pkg_dir=base / 'pkg', shim_dir=base / 'shim',
                seccomp_path=base / 'seccomp.json', shim_pkg_dir=base / 'shim-pkg',
                shim_ready_dir=base / 'shim-ready',
            )
            shim_args = egress.build_shim_create_args(RELAY_IMAGE, SID, f'{box.LABEL_KEY}={SID}', dirs_with_shim, 's0:c100,c200', 18080)
            self.assertIn('--network=none', shim_args)
            self.assertIn(f'{egress.SHIM_NAME_PREFIX}{SID}', shim_args)
            self.assertIn(f'{dirs_with_shim.shim_ready_dir}:{egress.SHIM_READY_MOUNT_TARGET}:rw,Z', shim_args)

            proxy = egress.build_proxy_args(18080)
            self.assertIn('http_proxy=http://127.0.0.1:18080', proxy)
            self.assertIn('HTTPS_PROXY=http://127.0.0.1:18080', proxy)
            self.assertIn('no_proxy=', proxy)
            self.assertIn('NO_PROXY=', proxy)

    def test_primary_host_ipv4(self):
        snap = _make_snapshot(('127.0.0.1', '169.254.1.2', '2001:db8::1', '198.51.100.20', '192.0.2.10'))
        self.assertEqual(egress.primary_host_ipv4(snap), '192.0.2.10')
        empty = _make_snapshot(('127.0.0.1', '::1'))
        self.assertEqual(egress.primary_host_ipv4(empty), '')


class StagingAndHelpersTests(BoundedTestCase):
    """Staging copies regular verified files with private modes and refuses symlinks, oversize, and hash mismatches."""

    def test_prepare_egress_dirs_and_staging_errors(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            seccomp = _make_base_seccomp(root)

            # Non-regular file (directory) and oversize file refused by _read_regular_bytes.
            with self.assertRaises(ValueError):
                egress._read_regular_bytes(root, 1024)
            big = root / 'big.bin'
            big.write_bytes(b'x' * 20)
            with self.assertRaises(ValueError):
                egress._read_regular_bytes(big, 10)
            # Simulated file growth past limit between fstat and read.
            small = root / 'small.bin'
            small.write_bytes(b'12345')
            fake_stat = mock.MagicMock(st_mode=stat.S_IFREG | 0o644, st_size=2)
            with mock.patch.object(egress.os, 'fstat', return_value=fake_stat):
                with self.assertRaises(ValueError):
                    egress._read_regular_bytes(small, 3)

            # Hash mismatch refused by stage_egress_shim.
            shim_dst = root / 'shim-bad'
            shim_dst.mkdir()
            with self.assertRaises(ValueError):
                egress.stage_egress_shim(shim_dst, expected_sha256='0' * 64)

            # Full staging without and with build shim.
            s1 = root / 's1'
            s1.mkdir(mode=0o700)
            dirs1, nonce1 = egress.prepare_egress_dirs(s1, with_build_shim=False, base_seccomp_path=seccomp)
            self.assertIsNone(dirs1.shim_pkg_dir)
            self.assertEqual(len(nonce1), 64)
            self.assertTrue((dirs1.pkg_dir / 'oc_egress' / 'relay.py').is_file())
            self.assertTrue((dirs1.shim_dir / 'launch.mjs').is_file())
            self.assertTrue(dirs1.seccomp_path.is_file())

            s2 = root / 's2'
            s2.mkdir(mode=0o700)
            dirs2, _ = egress.prepare_egress_dirs(s2, with_build_shim=True, base_seccomp_path=seccomp)
            self.assertIsNotNone(dirs2.shim_pkg_dir)
            self.assertIsNotNone(dirs2.shim_ready_dir)
            self.assertTrue((dirs2.shim_pkg_dir / 'oc_egress' / 'shim.py').is_file())

            # Mid-way staging error cleans up partial <scratch>/egress directory (S-P2-3).
            s3 = root / 's3'
            s3.mkdir(mode=0o700)
            with self.assertRaises(ValueError):
                egress.prepare_egress_dirs(s3, shim_sha256='0' * 64, base_seccomp_path=seccomp)
            self.assertFalse((s3 / 'egress').exists())

    def test_wait_for_socket_file_ready_and_timeout(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            missing = root / 'never.sock'
            with self.assertRaises(TimeoutError):
                egress._wait_for_socket_file(missing, 0.08)
            reg = root / 'regular.sock'
            reg.write_bytes(b'not a socket')
            with self.assertRaises(TimeoutError):
                egress._wait_for_socket_file(reg, 0.08)
            ready = root / 'ready.sock'
            srv = _make_unix_socket_file(ready)
            try:
                egress._wait_for_socket_file(ready, 1.0)
            finally:
                srv.close()

    def test_inspect_and_resolve_image_helpers(self):
        recorded_imgs = []

        def make_fake(handler):
            return types.SimpleNamespace(
                PODMAN='/usr/bin/podman',
                IMAGE_ID=box.IMAGE_ID,
                host_command=lambda argv: argv,
                run_command=handler,
                refuse=box.refuse,
                record_egress_image=recorded_imgs.append,
            )

        # _inspect_container_doc: ok, nonzero, bad JSON, empty list.
        self.assertEqual(
            egress._inspect_container_doc(make_fake(lambda cmd, timeout=20.0: (0, b'[{"Name":"ok"}]', b'')), 'ok'),
            {'Name': 'ok'},
        )
        for bad_out in ((1, b'', b'nope'), (0, b'not-json', b''), (0, b'[]', b'')):
            bad_fake = make_fake(lambda cmd, timeout=20.0, r=bad_out: r)
            with self.assertRaises(box.BoxError):
                egress._inspect_container_doc(bad_fake, 'ok')

        # resolve_relay_image: ok (records image ID) and missing.
        self.assertEqual(
            egress.resolve_relay_image(make_fake(lambda cmd, timeout=30.0: (0, (RELAY_IMAGE + '\n').encode('ascii'), b''))),
            RELAY_IMAGE,
        )
        self.assertEqual(recorded_imgs, [RELAY_IMAGE])
        missing_fake = make_fake(lambda cmd, timeout=30.0: (1, b'', b'not found'))
        with self.assertRaises(box.BoxError):
            egress.resolve_relay_image(missing_fake)


@contextlib.contextmanager
def _box_scratch():
    path = box.make_scratch_dir('oc-box-scratch-')
    try:
        yield pathlib.Path(path)
    finally:
        shutil.rmtree(path, ignore_errors=True)


class RelaySessionLifecycleTests(BoundedTestCase):
    """End-to-end RelaySession lifecycle with a stubbed box interface and real AF_UNIX control handshake."""

    def _make_stub_box(self, scratch_root, *, create_rc=(0, 0), start_rc=(0, 0),
                       relay_pid=12345, relay_running=True, shim_running=True,
                       spawn_sockets=True, write_shim_ready=True, fail_auth=False,
                       sandbox_key=None, remove_ok=True, create_out=None):
        if sandbox_key is None:
            sandbox_key = f'/run/user/{os.getuid()}/netns/netns-deadbeef'
        relay_cid = '11' * 32
        shim_cid = '22' * 32
        state = {
            'create_calls': 0,
            'start_calls': 0,
            'started': [],
            'engine_checked': 0,
            'mounts_conf_checked': 0,
            'verified': [],
            'removed': [],
            'cleared': [],
            'recorded': [],
            'servers': [],
            'sockets': [],
            'relay_dirs': None,
            'relay_cid': relay_cid,
            'shim_cid': shim_cid,
        }

        def run_command(cmd, timeout=30.0):
            # cmd is [PODMAN, subcmd, ...]
            sub = cmd[1]
            if sub == 'image' and cmd[2] == 'inspect':
                return (0, (RELAY_IMAGE + '\n').encode('ascii'), b'')
            if sub == 'create':
                idx = state['create_calls']
                state['create_calls'] += 1
                rc = create_rc[idx] if idx < len(create_rc) else 0
                default_out = (relay_cid if idx == 0 else shim_cid).encode('ascii') + b'\n'
                out = (create_out[idx] if create_out and idx < len(create_out) else default_out) if rc == 0 else b''
                return (rc, out, b'create failed' if rc else b'')
            if sub == 'start':
                idx = state['start_calls']
                state['start_calls'] += 1
                state['started'].append(cmd[-1])
                rc = start_rc[idx] if idx < len(start_rc) else 0
                if rc == 0 and idx == 0 and spawn_sockets:
                    dirs = state['relay_dirs']
                    nonce = (dirs.nonce_dir / 'control.nonce').read_text(encoding='ascii').strip()
                    state['servers'].append(FakeControlServer(dirs.ctrl_dir, nonce, fail_auth=fail_auth))
                    state['sockets'].append(_make_unix_socket_file(dirs.sock_dir / 'relay.sock'))
                if rc == 0 and idx == 1 and write_shim_ready:
                    dirs = state['relay_dirs']
                    (dirs.shim_ready_dir / 'ready').write_text('18080\n', encoding='ascii')
                return (rc, b'', b'start failed' if rc else b'')
            if sub == 'inspect':
                ref = cmd[-1]
                if ref == relay_cid or ref.startswith(egress.RELAY_NAME_PREFIX):
                    doc = [{'Id': relay_cid, 'Name': f'{egress.RELAY_NAME_PREFIX}{SID}', 'State': {'Pid': relay_pid, 'Running': relay_running}}]
                else:
                    doc = [{'Id': shim_cid, 'Name': f'{egress.SHIM_NAME_PREFIX}{SID}', 'State': {'Pid': 22222, 'Running': shim_running},
                            'HostConfig': {'NetworkMode': 'none'},
                            'NetworkSettings': {'SandboxKey': sandbox_key}}]
                return (0, json.dumps(doc).encode('utf-8'), b'')
            return (1, b'', b'unexpected')

        def record_build_netns(doc, name, port, *, host_netns_id=None):
            state['recorded'].append((name, port, doc['NetworkSettings']['SandboxKey'], host_netns_id))
            return doc['NetworkSettings']['SandboxKey']

        def verify_egress_container(name, **kw):
            state['verified'].append((name, kw['cid'], kw['expected_network']))
            return kw['cid']

        def verify_egress_host_placement():
            state['engine_checked'] += 1
            return os.getuid(), (7, 4026531840)

        fake_box = types.SimpleNamespace(
            PODMAN='/usr/bin/podman',
            IMAGE_ID=box.IMAGE_ID,
            CONTAINER_ID=box.CONTAINER_ID,
            host_command=lambda argv: argv,
            run_command=run_command,
            refuse=box.refuse,
            verify_egress_host_placement=verify_egress_host_placement,
            record_egress_image=lambda ident: None,
            check_mounts_conf=lambda: state.__setitem__('mounts_conf_checked', state['mounts_conf_checked'] + 1),
            verify_egress_container=verify_egress_container,
            new_scratch=lambda session: str(scratch_root),
            host_root=lambda: '',
            record_build_netns=record_build_netns,
            clear_build_netns=lambda key: state['cleared'].append(key),
            remove_named=lambda name, deadline=0: state['removed'].append(name) or remove_ok,
        )
        return fake_box, state

    def _cleanup_state(self, state):
        for srv in state['servers']:
            srv.close()
        for sock in state['sockets']:
            sock.close()

    def test_relay_session_full_enter_and_exit_with_and_without_build_shim(self):
        session = types.SimpleNamespace(id=SID, label=f'{box.LABEL_KEY}={SID}')
        for with_shim in (False, True):
            with self.subTest(with_shim=with_shim), _box_scratch() as root:
                seccomp = _make_base_seccomp(root)
                scratch = root / 'scratch'
                scratch.mkdir(mode=0o700)
                fake_box, state = self._make_stub_box(scratch)
                backend = FakeBackend()
                relay = egress.RelaySession(
                    fake_box,
                    'image-build-userspace' if with_shim else 'resolve',
                    session,
                    with_build_shim=with_shim,
                    backend_factory=lambda: backend,
                    connect_control=connect_local,
                    ready_timeout_s=2.0,
                    base_seccomp_path=seccomp,
                )
                orig_prepare = egress.prepare_egress_dirs

                def capture_prepare(*args, **kwargs):
                    dirs, nonce = orig_prepare(*args, **kwargs)
                    state['relay_dirs'] = dirs
                    return dirs, nonce

                try:
                    with mock.patch.object(egress, 'prepare_egress_dirs', side_effect=capture_prepare):
                        with relay as active:
                            self.assertEqual(state['engine_checked'], 1)
                            self.assertEqual(state['mounts_conf_checked'], 1)
                            self.assertEqual(active.host_canary_ip, '192.0.2.50')
                            if with_shim:
                                self.assertEqual(state['verified'], [
                                    (relay.relay_name, state['relay_cid'], 'pasta'),
                                    (relay.shim_name, state['shim_cid'], 'none'),
                                ])
                                self.assertEqual(state['started'], [state['relay_cid'], state['shim_cid']])
                                self.assertEqual(active.build_network_arg, f'--network=ns:/run/user/{os.getuid()}/netns/netns-deadbeef')
                                self.assertEqual(len(state['recorded']), 1)
                            else:
                                self.assertEqual(state['verified'], [(relay.relay_name, state['relay_cid'], 'pasta')])
                                self.assertEqual(state['started'], [state['relay_cid']])
                    self.assertTrue(backend.closed)
                    self.assertTrue(state['servers'][0].revoked.wait(timeout=2.0))
                    self.assertIn(state['relay_cid'], state['removed'])
                    if with_shim:
                        self.assertIn(state['shim_cid'], state['removed'])
                        self.assertEqual(state['cleared'], [f'/run/user/{os.getuid()}/netns/netns-deadbeef'])
                    self.assertFalse((scratch / 'egress').exists())
                    relay.close()  # idempotent second close when dirs is already None
                finally:
                    self._cleanup_state(state)

    def test_relay_session_error_branches_clean_up_fail_closed(self):
        session = types.SimpleNamespace(id=SID, label=f'{box.LABEL_KEY}={SID}')
        cases = (
            ('create_relay_fail', dict(create_rc=(1, 0), with_shim=False), 'could not create the egress relay'),
            ('bad_relay_cid', dict(create_out=(b'not-a-cid\n',), with_shim=False), 'did not return a valid container ID'),
            ('start_relay_fail', dict(start_rc=(1, 0), with_shim=False), 'could not start the egress relay'),
            ('bad_pid', dict(relay_pid=0, with_shim=False), 'is not running'),
            ('not_running', dict(relay_running=False, with_shim=False), 'is not running'),
            ('socket_timeout', dict(spawn_sockets=False, with_shim=False), 'timed out waiting for Unix socket'),
            ('handshake_fail', dict(fail_auth=True, with_shim=False), 'control handshake failed'),
            ('create_shim_fail', dict(create_rc=(0, 1), with_shim=True), 'could not create the build egress shim'),
            ('start_shim_fail', dict(start_rc=(0, 1), with_shim=True), 'could not start the build egress shim'),
            ('shim_exited_early', dict(shim_running=False, with_shim=True), 'exited before becoming ready'),
            ('shim_ready_timeout', dict(write_shim_ready=False, with_shim=True), 'timed out waiting for build egress shim readiness'),
        )
        for label, opts, expected in cases:
            with self.subTest(label), _box_scratch() as root:
                seccomp = _make_base_seccomp(root)
                scratch = root / 'scratch'
                scratch.mkdir(mode=0o700)
                with_shim = opts.pop('with_shim')
                fake_box, state = self._make_stub_box(scratch, **opts)
                relay = egress.RelaySession(
                    fake_box,
                    'image-build-userspace' if with_shim else 'resolve',
                    session,
                    with_build_shim=with_shim,
                    backend_factory=FakeBackend,
                    connect_control=connect_local,
                    ready_timeout_s=0.1,
                    base_seccomp_path=seccomp,
                )
                orig_prepare = egress.prepare_egress_dirs

                def capture_prepare(*args, **kwargs):
                    dirs, nonce = orig_prepare(*args, **kwargs)
                    state['relay_dirs'] = dirs
                    return dirs, nonce

                try:
                    with mock.patch.object(egress, 'prepare_egress_dirs', side_effect=capture_prepare):
                        with self.assertRaisesRegex(box.BoxError, expected):
                            with relay:
                                pass
                    self.assertIn(relay.relay_cid or relay.relay_name, state['removed'])
                    self.assertFalse((scratch / 'egress').exists())
                finally:
                    self._cleanup_state(state)

    def test_relay_session_default_seccomp_path_and_connect_error(self):
        session = types.SimpleNamespace(id=SID, label=f'{box.LABEL_KEY}={SID}')
        # Missing host base seccomp triggers staging refusal cleanly.
        with _box_scratch() as root:
            scratch = root / 'scratch'
            scratch.mkdir(mode=0o700)
            fake_box, state = self._make_stub_box(scratch)
            fake_box.host_root = lambda: str(root / 'missing-host-root')
            relay = egress.RelaySession(fake_box, 'resolve', session, backend_factory=FakeBackend,
                                        connect_control=connect_local, ready_timeout_s=0.1)
            with self.assertRaisesRegex(box.BoxError, 'could not prepare egress relay staging'):
                with relay:
                    pass

        # Default backend instantiation binds LinuxNetlinkHostView to verified dial_uid and wires poll_mcast_change.
        with _box_scratch() as root:
            seccomp = _make_base_seccomp(root)
            scratch = root / 'scratch'
            scratch.mkdir(mode=0o700)
            fake_box, state = self._make_stub_box(scratch)
            fake_box.verify_egress_host_placement = lambda: (4242, (7, 999))
            default_backend = FakeBackend()
            relay_default = egress.RelaySession(
                fake_box, 'resolve', session, connect_control=connect_local,
                ready_timeout_s=2.0, base_seccomp_path=seccomp,
            )
            orig_prepare = egress.prepare_egress_dirs

            def capture_prepare_default(*args, **kwargs):
                dirs, nonce = orig_prepare(*args, **kwargs)
                state['relay_dirs'] = dirs
                return dirs, nonce

            try:
                with mock.patch.object(egress, 'prepare_egress_dirs', side_effect=capture_prepare_default), \
                        mock.patch.object(egress, 'LinuxNetlinkHostView', return_value=default_backend) as nl_cls:
                    with relay_default:
                        nl_cls.assert_called_once_with(dial_uid=4242)
                        # Simulate a route multicast event well before the 3-second heartbeat!
                        default_backend.trigger_change()
                        deadline = time.monotonic() + 1.0
                        while time.monotonic() < deadline:
                            snaps = [m for m in state['servers'][0].messages if m.get('op') == 'snapshot']
                            if len(snaps) >= 2:
                                break
                            time.sleep(0.02)
                        snaps = [m for m in state['servers'][0].messages if m.get('op') == 'snapshot']
                        self.assertGreaterEqual(len(snaps), 2, 'poll_mcast_change must push snapshot between heartbeats')
            finally:
                self._cleanup_state(state)

        # HostViewControlClient construction error closes ctrl_sock (S-P2-3).
        with _box_scratch() as root:
            seccomp = _make_base_seccomp(root)
            scratch = root / 'scratch'
            scratch.mkdir(mode=0o700)
            fake_box, state = self._make_stub_box(scratch)
            closed_socks = []

            class FakeSock:
                def close(self):
                    closed_socks.append(True)

            relay = egress.RelaySession(
                fake_box, 'resolve', session, backend_factory=FakeBackend,
                connect_control=lambda *_a: FakeSock(), ready_timeout_s=2.0, base_seccomp_path=seccomp,
            )
            orig_prepare = egress.prepare_egress_dirs

            def capture_prepare(*args, **kwargs):
                dirs, nonce = orig_prepare(*args, **kwargs)
                state['relay_dirs'] = dirs
                return dirs, nonce

            try:
                with mock.patch.object(egress, 'prepare_egress_dirs', side_effect=capture_prepare), \
                        mock.patch.object(egress, 'HostViewControlClient', side_effect=RuntimeError('boom')):
                    with self.assertRaisesRegex(RuntimeError, 'boom'):
                        with relay:
                            pass
                self.assertEqual(closed_socks, [True])
            finally:
                self._cleanup_state(state)

        # Shielded close(): KeyboardInterrupt in revoke still clears build_netns, removes containers, and re-raises;
        # failed container removal preserves dirs.root (S-P2-3).
        with _box_scratch() as root:
            scratch = root / 'scratch'
            egress_dir = scratch / 'egress'
            egress_dir.mkdir(parents=True, mode=0o700)
            fake_box, state = self._make_stub_box(scratch, remove_ok=False)
            relay = egress.RelaySession(fake_box, 'image-build-userspace', session, with_build_shim=True)
            relay.dirs = egress.EgressDirs(
                root=egress_dir, sock_dir=egress_dir, ctrl_dir=egress_dir, nonce_dir=egress_dir,
                pkg_dir=egress_dir, shim_dir=egress_dir, seccomp_path=egress_dir / 'seccomp.json',
                shim_pkg_dir=egress_dir, shim_ready_dir=egress_dir,
            )
            relay.sandbox_key = f'/run/user/{os.getuid()}/netns/netns-deadbeef'
            relay._ctrl_client = types.SimpleNamespace(
                revoke=lambda: (_ for _ in ()).throw(KeyboardInterrupt()),
                close=lambda: (_ for _ in ()).throw(RuntimeError('close fail')),
            )
            relay._backend = FakeBackend()
            with self.assertRaises(KeyboardInterrupt):
                relay.close()
            self.assertEqual(state['cleared'], [f'/run/user/{os.getuid()}/netns/netns-deadbeef'])
            self.assertEqual(state['removed'], [relay.shim_name, relay.relay_name])
            self.assertTrue(relay._backend is None)
            self.assertTrue(egress_dir.exists())  # not rmtree'd while remove_named returned False

        # Dual interruption preserves first-interruption precedence and gives container removal a full post-IPC 15s deadline.
        with _box_scratch() as root:
            scratch = root / 'scratch'
            fake_box, state = self._make_stub_box(scratch, remove_ok=True)
            clock = [100.0]
            seen_deadlines = []
            orig_remove = fake_box.remove_named

            def record_deadline(target, deadline=None):
                seen_deadlines.append((target, deadline))
                return orig_remove(target, deadline=deadline)

            fake_box.remove_named = record_deadline
            relay = egress.RelaySession(fake_box, 'image-build-userspace', session, with_build_shim=True)
            relay.sandbox_key = f'/run/user/{os.getuid()}/netns/netns-cafebabe'

            def slow_first_stop():
                clock[0] += 5.0
                raise KeyboardInterrupt('first-stop')

            relay._ctrl_client = types.SimpleNamespace(
                revoke=slow_first_stop,
                close=lambda: (_ for _ in ()).throw(SystemExit(9)),
            )
            with (
                mock.patch.object(egress.time, 'monotonic', side_effect=lambda: clock[0]),
                self.assertRaises(KeyboardInterrupt) as first_cm,
            ):
                relay.close()
            self.assertEqual(str(first_cm.exception), 'first-stop')
            self.assertEqual(state['cleared'], [f'/run/user/{os.getuid()}/netns/netns-cafebabe'])
            self.assertEqual(seen_deadlines, [(relay.shim_name, 120.0), (relay.relay_name, 120.0)])

        # connect_control failure triggers auth failure refusal cleanly.
        with _box_scratch() as root:
            seccomp = _make_base_seccomp(root)
            scratch = root / 'scratch'
            scratch.mkdir(mode=0o700)
            fake_box, state = self._make_stub_box(scratch)
            relay = egress.RelaySession(
                fake_box, 'resolve', session, backend_factory=FakeBackend,
                connect_control=lambda *_a: (_ for _ in ()).throw(ValueError('peer pid mismatch')),
                ready_timeout_s=2.0, base_seccomp_path=seccomp,
            )
            orig_prepare = egress.prepare_egress_dirs

            def capture_prepare(*args, **kwargs):
                dirs, nonce = orig_prepare(*args, **kwargs)
                state['relay_dirs'] = dirs
                return dirs, nonce

            try:
                with mock.patch.object(egress, 'prepare_egress_dirs', side_effect=capture_prepare):
                    with self.assertRaisesRegex(box.BoxError, 'control channel authentication failed'):
                        with relay:
                            pass
            finally:
                self._cleanup_state(state)


class GuardBuildNetnsAndEgressContainersTests(guard_tests.Base):
    """Podman guard accepts ONLY exact relay/shim container create argvs and recorded build shim netns."""

    def _prepare_session_dirs(self, with_shim=False):
        base = pathlib.Path(os.path.realpath(box.default_persistent()))
        root = base / 'scratch' / SID / 'egress'
        dirs = egress.EgressDirs(
            root=root, sock_dir=root / 'sock', ctrl_dir=root / 'ctrl',
            nonce_dir=root / 'nonce', pkg_dir=root / 'pkg', shim_dir=root / 'shim',
            seccomp_path=root / 'seccomp.json',
            shim_pkg_dir=(root / 'shim-pkg') if with_shim else None,
            shim_ready_dir=(root / 'shim-ready') if with_shim else None,
        )
        for d in (dirs.root, dirs.sock_dir, dirs.ctrl_dir, dirs.nonce_dir, dirs.pkg_dir, dirs.shim_dir):
            d.mkdir(parents=True, mode=0o700, exist_ok=True)
        if dirs.shim_pkg_dir is not None:
            dirs.shim_pkg_dir.mkdir(parents=True, mode=0o700, exist_ok=True)
        if dirs.shim_ready_dir is not None:
            dirs.shim_ready_dir.mkdir(parents=True, mode=0o700, exist_ok=True)
        dirs.seccomp_path.write_text('{}', encoding='utf-8')
        os.chmod(dirs.seccomp_path, 0o600)
        return dirs

    def test_guard_accepts_exact_relay_and_shim_creates_and_refuses_tampered_variants(self):
        dirs = self._prepare_session_dirs(with_shim=True)
        relay_argv = egress.build_relay_create_args('resolve', RELAY_IMAGE, SID, f'{box.LABEL_KEY}={SID}', dirs, 's0:c100,c200')
        shim_argv = egress.build_shim_create_args(RELAY_IMAGE, SID, f'{box.LABEL_KEY}={SID}', dirs, 's0:c100,c200', 18080)
        # Unrecorded relay image ID is refused at the guard boundary, and bad IDs are rejected by record_egress_image.
        self.assertRefused(relay_argv)
        self.assertRefused(shim_argv)
        with self.assertRaises(box.PodmanRefused):
            box.record_egress_image('not-a-64-hex-id')
        box.record_egress_image(RELAY_IMAGE)
        self.assertAllowed(relay_argv)
        self.assertAllowed(shim_argv)

        # Unverified relay/shim container cannot be started until verify_egress_container records its receipt.
        relay_name = f'{egress.RELAY_NAME_PREFIX}{SID}'
        self.assertRefused(['start', relay_name])

        # Host placement probe only accepts the exact fixed literal argument.
        self.assertAllowed(['unshare', box.HOST_PYTHON, '-I', '-B', '-c', box.EGRESS_HOST_PROBE_CODE, 'placement'])
        self.assertRefused(['unshare', box.HOST_PYTHON, '-I', '-B', '-c', box.EGRESS_HOST_PROBE_CODE, 'other'])

        # Tampered relay/shim argvs must all be refused.
        bad_step = [w if w != 'resolve' else 'bogus' for w in relay_argv]
        self.assertRefused(bad_step)
        bad_host = [*relay_argv, '--allow-host', 'evil.example']
        self.assertRefused(bad_host)
        bad_seccomp = [f'seccomp={self.top}/other.json' if w.startswith('seccomp=') else w for w in relay_argv]
        self.assertRefused(bad_seccomp)
        no_image = [w for w in relay_argv if w != RELAY_IMAGE]
        self.assertRefused(no_image)
        bad_port = ['notaport' if w == '18080' else w for w in shim_argv]
        self.assertRefused(bad_port)
        bad_port_range = ['80' if w == '18080' else w for w in shim_argv]
        self.assertRefused(bad_port_range)
        bad_shim_seccomp = [f'seccomp={self.top}/other.json' if w.startswith('seccomp=') else w for w in shim_argv]
        self.assertRefused(bad_shim_seccomp)
        wrong_name = [w.replace(egress.RELAY_NAME_PREFIX, 'oc-other-') for w in relay_argv]
        self.assertRefused(wrong_name)

    def test_record_build_netns_and_build_guard_with_recorded_shim(self):
        dirs = self._prepare_session_dirs(with_shim=True)
        shim_name = f'{egress.SHIM_NAME_PREFIX}{SID}'
        shim_argv = egress.build_shim_create_args(RELAY_IMAGE, SID, f'{box.LABEL_KEY}={SID}', dirs, 's0:c100,c200', 18080)

        # Unregistered container name is refused even if doc looks right.
        good_doc = {
            'Name': shim_name,
            'HostConfig': {'NetworkMode': 'none'},
            'State': {'Running': True, 'Pid': 4242},
            'NetworkSettings': {'SandboxKey': '/proc/4242/ns/net'},
        }
        with self.assertRaisesRegex(box.PodmanRefused, 'this process created'):
            box.record_build_netns(good_doc, shim_name, 18080)

        # Bad name, bad port, bad doc, non-none network, stopped state, bad PID, bad SandboxKey, mismatched PID netns all refused.
        for bad_call in (
            lambda: box.record_build_netns(good_doc, 'not-a-shim', 18080),
            lambda: box.record_build_netns(good_doc, shim_name, 80),
            lambda: box.record_build_netns(good_doc, shim_name, True),
            lambda: box.record_build_netns('not-a-dict', shim_name, 18080),
            lambda: box.record_build_netns({**good_doc, 'Name': 'other'}, shim_name, 18080),
            lambda: box.record_build_netns({**good_doc, 'HostConfig': {'NetworkMode': 'pasta'}}, shim_name, 18080),
            lambda: box.record_build_netns({**good_doc, 'State': {'Running': False, 'Pid': 4242}}, shim_name, 18080),
            lambda: box.record_build_netns({**good_doc, 'State': {'Running': True, 'Pid': 0}}, shim_name, 18080),
            lambda: box.record_build_netns({**good_doc, 'State': {'Running': True, 'Pid': True}}, shim_name, 18080),
            lambda: box.record_build_netns({**good_doc, 'NetworkSettings': {'SandboxKey': 'relative/path'}}, shim_name, 18080),
            lambda: box.record_build_netns({**good_doc, 'NetworkSettings': {'SandboxKey': '/proc/1/ns/net'}}, shim_name, 18080),
            lambda: box.record_build_netns({**good_doc, 'NetworkSettings': {'SandboxKey': f'/run/user/{os.getuid() + 1}/netns/netns-deadbeef'}}, shim_name, 18080),
        ):
            with self.assertRaises(box.PodmanRefused):
                bad_call()

        # Create the shim container through the guard so it enters _REGISTRY.names; unverified shim is still refused.
        box.record_egress_image(RELAY_IMAGE)
        self.assertAllowed(shim_argv)
        with self.assertRaisesRegex(box.PodmanRefused, 'must pass verify_egress_container'):
            box.record_build_netns(good_doc, shim_name, 18080)
        # Once verified (under isolated_registry mirroring verify_egress_container), register its netns.
        with box.isolated_registry(keep_fake=True) as reg:
            reg.names.add(shim_name)
            reg.verified_egress[shim_name] = ''
            top = box.make_scratch_dir()
            try:
                cf = os.path.join(top, 'Containerfile')
                with open(cf, 'w', encoding='utf-8') as f:
                    f.write('FROM scratch\n')
                key = box.record_build_netns(good_doc, shim_name, 18080)
                # Re-registering the same key replaces and cleanly closes any prior binding.
                key = box.record_build_netns(good_doc, shim_name, 18080)
                self.assertEqual(key, '/proc/4242/ns/net')
                try:
                    proxy_args = egress.build_proxy_args(18080)
                    build_argv = ['build', '--pull=never', f'--network=ns:{key}', '--http-proxy=false',
                                  '--tag', guard_tests.BUILD_TAG, '--file', cf, *proxy_args, top]
                    self.assertAllowed(build_argv)
                    # check_build_args also accepts recorded ns: + matching proxy args, and refuses wrong port or unrecorded ns:.
                    box.check_build_args(build_argv)
                    # Bare build-args without `=` MUST be refused so host env cannot leak.
                    for bare_arg in ('NO_PROXY', 'no_proxy', 'http_proxy', 'SNAPSHOT'):
                        bare_build = ['build', '--pull=never', f'--network=ns:{key}', '--http-proxy=false',
                                      '--tag', guard_tests.BUILD_TAG, '--file', cf,
                                      '--build-arg', bare_arg, top]
                        self.assertRefused(bare_build)
                        with self.assertRaises(box.BoxError):
                            box.check_build_args(bare_build)
                    wrong_port_build = ['build', '--pull=never', f'--network=ns:{key}', '--http-proxy=false',
                                        '--tag', guard_tests.BUILD_TAG, '--file', cf,
                                        '--build-arg', 'http_proxy=http://127.0.0.1:9999', top]
                    self.assertRefused(wrong_port_build)
                    with self.assertRaises(box.BoxError):
                        box.check_build_args(wrong_port_build)
                    bad_noproxy = ['build', '--pull=never', f'--network=ns:{key}', '--http-proxy=false',
                                   '--tag', guard_tests.BUILD_TAG, '--file', cf,
                                   '--build-arg', 'no_proxy=localhost', top]
                    self.assertRefused(bad_noproxy)
                    with self.assertRaises(box.BoxError):
                        box.check_build_args(bad_noproxy)
                    unknown_arg_recorded = ['build', '--pull=never', f'--network=ns:{key}', '--http-proxy=false',
                                            '--tag', guard_tests.BUILD_TAG, '--file', cf,
                                            '--build-arg', 'UNLISTED=1', top]
                    self.assertRefused(unknown_arg_recorded)
                    with self.assertRaises(box.BoxError):
                        box.check_build_args(unknown_arg_recorded)
                    dup_arg_recorded = ['build', '--pull=never', f'--network=ns:{key}', '--http-proxy=false',
                                        '--tag', guard_tests.BUILD_TAG, '--file', cf,
                                        '--build-arg', 'http_proxy=http://127.0.0.1:18080',
                                        '--build-arg', 'http_proxy=http://127.0.0.1:18080', top]
                    with self.assertRaises(box.BoxError):
                        box.check_build_args(dup_arg_recorded)
                finally:
                    box.clear_build_netns(key)

                # Once cleared, the same ns: is refused again, as is an unknown build-arg on --network=none.
                self.assertRefused(['build', '--pull=never', f'--network=ns:{key}', '--tag', guard_tests.BUILD_TAG,
                                    '--file', cf, top])
                self.assertRefused(['build', '--pull=never', '--network=none', '--http-proxy=false',
                                    '--tag', guard_tests.BUILD_TAG, '--file', cf,
                                    '--build-arg', 'UNLISTED=1', top])
                with self.assertRaises(box.BoxError):
                    box.check_build_args(['build', '--pull=never', '--network=none', '--http-proxy=false',
                                          '--tag', guard_tests.BUILD_TAG, '--file', cf,
                                          '--build-arg', 'UNLISTED=1', top])

                # Scratch-path SandboxKey is allowed ONLY under an active fake host.
                scratch_ns = os.path.join(top, 'netns-stub')
                pathlib.Path(scratch_ns).write_text('', encoding='utf-8')
                scratch_doc = {
                    'Name': shim_name,
                    'HostConfig': {'NetworkMode': 'none'},
                    'State': {'Running': True, 'Pid': 4242},
                    'NetworkSettings': {'SandboxKey': scratch_ns},
                }
                skey = box.record_build_netns(scratch_doc, shim_name, 18081)
                self.assertEqual(skey, scratch_ns)
                box.clear_build_netns(skey)
            finally:
                box.remove_scratch_tree(top)
        with box.isolated_registry(keep_fake=False):
            with self.assertRaisesRegex(box.PodmanRefused, 'not a valid container netns path'):
                box.record_build_netns(scratch_doc, shim_name, 18081)

    def test_reaper_discovered_ids_are_removal_only(self):
        reap_cid = '99' * 32
        self.answer(reap_cid + '\n')
        self.assertTrue(box.remove_labelled(SID, deadline=time.monotonic() + 30))
        self.assertAllowed(['rm', '-f', reap_cid])
        self.assertRefused(['start', reap_cid])
        self.assertRefused(['init', reap_cid])


VALID_EGRESS_OCI_SECCOMP = {
    'defaultAction': 'SCMP_ACT_ERRNO',
    'syscalls': [
        {'names': ['socket', 'socketpair'], 'action': 'SCMP_ACT_ALLOW',
         'args': [{'index': 0, 'value': 1, 'op': 'SCMP_CMP_EQ'}]},
        {'names': ['socket'], 'action': 'SCMP_ACT_ALLOW',
         'args': [{'index': 0, 'value': 16, 'op': 'SCMP_CMP_EQ'},
                  {'index': 2, 'value': 0, 'op': 'SCMP_CMP_EQ'}]},
        {'names': ['io_uring_setup', 'io_uring_enter'], 'action': 'SCMP_ACT_ERRNO', 'errnoRet': 1},
    ],
}


class RelayedStepsAndCanaryTests(StepCase):
    """Relayed step grammars, MCS/seccomp validation, auto-relay run_box, and canary-relay checks."""

    def _egress_setup(self):
        session_scratch = box.new_scratch(self.session)
        egress_root = os.path.join(session_scratch, 'egress')
        sock_dir, shim_dir = os.path.join(egress_root, 'sock'), os.path.join(egress_root, 'shim')
        for directory in (egress_root, sock_dir, shim_dir):
            os.makedirs(directory, mode=0o700, exist_ok=True)
        seccomp_file = os.path.realpath(os.path.join(egress_root, 'seccomp.json'))
        pathlib.Path(seccomp_file).write_text('{}', encoding='utf-8')
        os.chmod(seccomp_file, 0o600)
        sec = ('s0:c100,c200', seccomp_file)
        mounts = (box.Mount(sock_dir, box.RELAY_EGRESS_MOUNT_TARGET, 'ro'),
                  box.Mount(shim_dir, box.EGRESS_SHIM_MOUNT_TARGET, 'ro,Z'))
        return sec, mounts

    def test_egress_security_validation_and_command_grammars(self):
        sec, mounts = self._egress_setup()
        # Non-relayed step refuses egress_security.
        refused(self, box.build_run_args,
                box.RunSpec('package', IMAGE, ('/opt/node/bin/node', '--version'), (self.node(), self.app())),
                **self.ctx, egress_security=sec)

        # Relayed step validates egress_security tuple, MCS syntax/range, and seccomp path.
        work = os.path.join(self.scratch_root(), 'w')
        os.mkdir(work, 0o700)
        resolve_spec = box.RunSpec(
            'resolve', IMAGE, (box.NODE_BIN, box.EGRESS_SHIM_ENTRY, '--', *NPM_INSTALL),
            (self.node(), box.Mount(work, '/work', 'rw,Z'), *mounts),
        )
        for bad_sec in (
            None,
            ('only-one',),
            (123, sec[1]),
            ('s0:c999', sec[1]),
            ('s0:c200,c100', sec[1]),
            ('s0:c100,c2000', sec[1]),
            ('s0:c100,c200', '/tmp/wrong/seccomp.json'),
        ):
            refused(self, box.build_run_args, resolve_spec, **self.ctx, egress_security=bad_sec)

        # Egress seccomp file must be a private regular file owned by the user (S-P3-2).
        os.chmod(sec[1], 0o644)
        try:
            refused(self, box.build_run_args, resolve_spec, **self.ctx, egress_security=sec)
        finally:
            os.chmod(sec[1], 0o600)
        os.unlink(sec[1])
        try:
            refused(self, box.build_run_args, resolve_spec, **self.ctx, egress_security=sec)
        finally:
            pathlib.Path(sec[1]).write_text('{}', encoding='utf-8')
            os.chmod(sec[1], 0o600)

        # Resolve allows lock-only install (with and without --before), ci, and audit signatures.
        for cmd in (
            NPM_INSTALL[:-1],
            NPM_INSTALL,
            [box.NPM_BIN, 'ci', '--workspaces=false', '--ignore-scripts', '--no-audit', '--no-fund'],
            [box.NPM_BIN, 'audit', 'signatures', '--workspaces=false'],
        ):
            spec = box.RunSpec('resolve', IMAGE, (box.NODE_BIN, box.EGRESS_SHIM_ENTRY, '--', *cmd), resolve_spec.mounts)
            args = box.build_run_args(spec, **self.ctx, egress_security=sec)
            self.assertIn('label=level:s0:c100,c200', args)
            self.assertIn(f'seccomp={sec[1]}', args)
            self.assertTrue(box.check_run_args(args, step='resolve', **self.ctx, egress_security=sec))

        # Incomplete/reordered security options in check_run_args are refused.
        good_args = box.build_run_args(resolve_spec, **self.ctx, egress_security=sec)
        sec_idx = good_args.index(f'seccomp={sec[1]}')
        missing_seccomp = [*good_args[:sec_idx - 1], *good_args[sec_idx + 1:]]
        refused(self, box.check_run_args, missing_seccomp, step='resolve', **self.ctx, egress_security=sec)

        # Egress slot source validation: missing session_id, group-writable scratch root, and unknown slot kind.
        ctx_no_sid = box.Context.make(self.s.repo, self.s.base, self.s.node, '')
        refused(self, box.check_source, box.EGRESS_SOCK_SLOT, 'ro', mounts[0].src, ctx_no_sid)
        ctx_with_sid = box.Context.make(self.s.repo, self.s.base, self.s.node, SID)
        refused(self, box.check_source, box.Slot('/x', ('ro',), 'bogus-kind'), 'ro', mounts[0].src, ctx_with_sid)
        session_scratch = pathlib.Path(box.new_scratch(self.session))
        os.chmod(session_scratch, 0o755)
        try:
            refused(self, box.check_source, box.EGRESS_SOCK_SLOT, 'ro', mounts[0].src, ctx_with_sid)
        finally:
            os.chmod(session_scratch, 0o700)

        # Canary-relay grammar: valid with and without IPv4, refused for bad port or bad IP or wrong prefix.
        box.check_command('canary-relay', (box.NODE_BIN, box.EGRESS_SHIM_ENTRY, '--canary', '18080'))
        box.check_command('canary-relay', (box.NODE_BIN, box.EGRESS_SHIM_ENTRY, '--canary', '18080', '192.0.2.50'))
        for bad in (
            (box.NODE_BIN, box.EGRESS_SHIM_ENTRY, '--canary'),
            (box.NODE_BIN, box.EGRESS_SHIM_ENTRY, '--canary', '70000'),
            (box.NODE_BIN, box.EGRESS_SHIM_ENTRY, '--canary', '18080', 'not-an-ip'),
            (box.NODE_BIN, '/other/shim.mjs', '--canary', '18080'),
        ):
            refused(self, box.check_command, 'canary-relay', bad)

    def test_inspect_and_oci_readback_check_mcs_level_for_relayed_steps(self):
        sec, mounts = self._egress_setup()
        spec = box.with_session(
            box.RunSpec('canary-relay', IMAGE, (box.NODE_BIN, box.EGRESS_SHIM_ENTRY, '--canary', '18080'), (self.node(), *mounts)),
            SID,
        )
        # Default fake Podman writes s0:c1,c2 -> mismatches s0:c100,c200!
        self.s.set_conf({'inspect_patch': {'HostConfig.SecurityOpt': ['no-new-privileges', 'label=level:s0:c100,c200', f'seccomp={sec[1]}']}})
        msg = refused(self, box.create_box, spec, **self.ctx, egress_security=sec)
        self.assertIn('SELinux MCS label does not match the egress relay', msg)

        # Matching inspect ProcessLabel + OCI selinuxLabel + mountLabel + seccomp + Podman egress annotations passes create_box cleanly!
        self.s.set_conf({
            'inspect_patch': {
                'ProcessLabel': 'system_u:system_r:container_t:s0:c100,c200',
                'HostConfig.SecurityOpt': ['no-new-privileges', 'label=level:s0:c100,c200', f'seccomp={sec[1]}'],
                'Config.Annotations': {
                    'io.podman.annotations.autoremove': 'TRUE',
                    'io.podman.annotations.label': 'level:s0:c100,c200',
                    'io.podman.annotations.seccomp': sec[1],
                },
            },
            'oci_patch': {
                'process.selinuxLabel': 'system_u:system_r:container_t:s0:c100,c200',
                'linux.mountLabel': 'system_u:object_r:container_file_t:s0:c100,c200',
                'linux.seccomp': VALID_EGRESS_OCI_SECCOMP,
                'annotations': {
                    'io.container.manager': 'libpod',
                    'io.podman.annotations.autoremove': 'TRUE',
                    'io.podman.annotations.label': 'level:s0:c100,c200',
                    'io.podman.annotations.seccomp': sec[1],
                },
            },
        })
        box.create_box(spec, **self.ctx, egress_security=sec)
        box.remove_named(spec.name, deadline=time.monotonic() + 10)

        # S-P3-2: mismatched OCI mountLabel MCS or unrestricted socket / forbidden allow / missing io_uring deny seccomp is refused.
        for bad_seccomp in (
            {'defaultAction': 'SCMP_ACT_ALLOW', 'syscalls': []},
            {'defaultAction': 'SCMP_ACT_ERRNO', 'syscalls': 'bad'},
            {'defaultAction': 'SCMP_ACT_ERRNO', 'syscalls': ['bad']},
            {'defaultAction': 'SCMP_ACT_ERRNO', 'syscalls': [
                {'names': ['socket'], 'action': 'SCMP_ACT_ALLOW'},
                {'names': ['io_uring_setup'], 'action': 'SCMP_ACT_ERRNO'},
            ]},
            {'defaultAction': 'SCMP_ACT_ERRNO', 'syscalls': [
                {'names': ['socket'], 'action': 'SCMP_ACT_ALLOW',
                 'args': [{'index': 0, 'value': 1, 'op': 'SCMP_CMP_EQ'}]},
            ]},
            {'defaultAction': 'SCMP_ACT_ERRNO', 'syscalls': [
                {'names': ['socketcall'], 'action': 'SCMP_ACT_ALLOW'},
                {'names': ['io_uring_setup'], 'action': 'SCMP_ACT_ERRNO'},
            ]},
            {'defaultAction': 'SCMP_ACT_ERRNO', 'syscalls': [
                {'names': ['keyctl'], 'action': 'SCMP_ACT_ALLOW'},
                {'names': ['io_uring_setup'], 'action': 'SCMP_ACT_ERRNO'},
            ]},
            {'defaultAction': 'SCMP_ACT_ERRNO', 'syscalls': [
                {'names': ['socket'], 'action': 'SCMP_ACT_ALLOW',
                 'args': [{'index': 0, 'value': True, 'op': 'SCMP_CMP_EQ'}]},
                {'names': ['io_uring_setup'], 'action': 'SCMP_ACT_ERRNO'},
            ]},
            {'defaultAction': 'SCMP_ACT_ERRNO', 'syscalls': [
                {'names': ['socket'], 'action': 'SCMP_ACT_ALLOW',
                 'args': [{'index': 0, 'value': 16, 'op': 'SCMP_CMP_EQ'}]},
                {'names': ['io_uring_setup'], 'action': 'SCMP_ACT_ERRNO'},
            ]},
            {'defaultAction': 'SCMP_ACT_ERRNO', 'syscalls': [
                {'names': ['socketpair'], 'action': 'SCMP_ACT_ALLOW',
                 'args': [{'index': 0, 'value': 16, 'op': 'SCMP_CMP_EQ'},
                          {'index': 2, 'value': 0, 'op': 'SCMP_CMP_EQ'}]},
                {'names': ['io_uring_setup'], 'action': 'SCMP_ACT_ERRNO'},
            ]},
        ):
            self.s.set_conf({
                'inspect_patch': {
                    'ProcessLabel': 'system_u:system_r:container_t:s0:c100,c200',
                    'HostConfig.SecurityOpt': ['no-new-privileges', 'label=level:s0:c100,c200', f'seccomp={sec[1]}'],
                },
                'oci_patch': {
                    'process.selinuxLabel': 'system_u:system_r:container_t:s0:c100,c200',
                    'linux.mountLabel': 'system_u:object_r:container_file_t:s0:c100,c200',
                    'linux.seccomp': bad_seccomp,
                },
            })
            refused(self, box.create_box, spec, **self.ctx, egress_security=sec)

        # Non-relayed boxes still refuse egress label/seccomp annotations, and mismatched values are refused.
        self.assertTrue(box.annotation_problems({'io.podman.annotations.label': 'level:s0:c100,c200'}))
        self.assertTrue(box.annotation_problems({'io.podman.annotations.label': 'level:s0:c1,c2'}, egress_security=sec))
        self.assertTrue(box.annotation_problems({'io.podman.annotations.autoremove': 'FALSE'}))
        self.assertTrue(box.annotation_problems('not-a-mapping'))
        self.assertEqual(
            box.annotation_problems({'io.podman.annotations.label': 'level:s0:c100,c200',
                                     'io.podman.annotations.seccomp': sec[1],
                                     'io.podman.annotations.pids-limit': '128'},
                                    egress_security=sec, pids_limit='128'),
            [],
        )

    def test_verify_egress_container_enforces_init_inspect_and_oci_readback(self):
        # S-P2-1: verify_egress_container passes on matching relay ('pasta') and shim ('none') specs and fails closed on every violation.
        session_scratch = pathlib.Path(box.new_scratch(self.session))
        egress_root = session_scratch / 'egress'
        dirs = egress.EgressDirs(
            root=egress_root, sock_dir=egress_root / 'sock', ctrl_dir=egress_root / 'ctrl',
            nonce_dir=egress_root / 'nonce', pkg_dir=egress_root / 'pkg', shim_dir=egress_root / 'shim',
            seccomp_path=pathlib.Path(os.path.realpath(str(egress_root / 'seccomp.json'))),
            shim_pkg_dir=egress_root / 'shim-pkg', shim_ready_dir=egress_root / 'shim-ready',
        )
        for d in (dirs.root, dirs.sock_dir, dirs.ctrl_dir, dirs.nonce_dir, dirs.pkg_dir,
                  dirs.shim_dir, dirs.shim_pkg_dir, dirs.shim_ready_dir):
            d.mkdir(parents=True, mode=0o700, exist_ok=True)
        dirs.seccomp_path.write_text('{}', encoding='utf-8')
        os.chmod(dirs.seccomp_path, 0o600)

        mcs = 's0:c100,c200'
        relay_name = f'{egress.RELAY_NAME_PREFIX}{SID}'
        box.record_egress_image(RELAY_IMAGE)
        relay_argv = egress.build_relay_create_args('resolve', RELAY_IMAGE, SID, self.session.label, dirs, mcs)
        relay_mounts = egress.relay_mounts_for(dirs)
        relay_cmd = egress.relay_command_for('resolve', SID)
        uid_ns = f'/run/user/{os.getuid()}/netns/netns-deadbeef'

        good_relay_conf = {
            'inspect_patch': {
                'ProcessLabel': f'system_u:system_r:container_t:{mcs}',
                'HostConfig.Memory': 512 * 1024 ** 2,
                'HostConfig.PidsLimit': 128,
                'HostConfig.SecurityOpt': ['no-new-privileges', f'label=level:{mcs}', f'seccomp={dirs.seccomp_path}'],
                'Config.Annotations': {
                    'io.podman.annotations.autoremove': 'TRUE',
                    'io.podman.annotations.pids-limit': '128',
                    'io.podman.annotations.label': f'level:{mcs}',
                    'io.podman.annotations.seccomp': str(dirs.seccomp_path),
                },
            },
            'oci_patch': {
                'process.selinuxLabel': f'system_u:system_r:container_t:{mcs}',
                'linux.mountLabel': f'system_u:object_r:container_file_t:{mcs}',
                'linux.seccomp': VALID_EGRESS_OCI_SECCOMP,
                'linux.resources': {'memory': {'limit': 512 * 1024 ** 2}, 'pids': {'limit': 128}},
                'linux.namespaces': [
                    {'type': 'pid'}, {'type': 'network', 'path': uid_ns},
                    {'type': 'ipc'}, {'type': 'uts'}, {'type': 'mount'}, {'type': 'cgroup'},
                ],
                'annotations': {
                    'io.container.manager': 'libpod',
                    'io.podman.annotations.autoremove': 'TRUE',
                    'io.podman.annotations.pids-limit': '128',
                    'io.podman.annotations.label': f'level:{mcs}',
                    'io.podman.annotations.seccomp': str(dirs.seccomp_path),
                },
            },
        }
        self.s.set_conf(good_relay_conf)
        rc, out, _ = box.run_command(box.host_command([box.PODMAN, *relay_argv]), timeout=30)
        self.assertEqual(rc, 0)
        relay_cid = out.decode('ascii').strip()
        # Before verify_egress_container passes, guard refuses starting by BOTH name AND 64-hex container ID.
        refused(self, box.host_command, [box.PODMAN, 'start', relay_name])
        refused(self, box.host_command, [box.PODMAN, 'start', relay_cid])
        # Bad or unregistered CIDs are refused by verify_egress_container before init/inspect.
        refused(self, box.verify_egress_container, relay_name, cid='short', expected_network='pasta', expected_mcs=mcs,
                expected_seccomp=str(dirs.seccomp_path), expected_mounts=relay_mounts,
                expected_cmd=relay_cmd, session_label=self.session.label)
        refused(self, box.verify_egress_container, relay_name, cid='ee' * 32, expected_network='pasta', expected_mcs=mcs,
                expected_seccomp=str(dirs.seccomp_path), expected_mounts=relay_mounts,
                expected_cmd=relay_cmd, session_label=self.session.label)
        # Unknown Image ID in inspect is refused by verify_egress_container.
        bad_img_conf = json.loads(json.dumps(good_relay_conf))
        bad_img_conf['inspect_patch']['Image'] = 'ff' * 32
        self.s.set_conf(bad_img_conf)
        refused(self, box.verify_egress_container, relay_name, cid=relay_cid, expected_network='pasta', expected_mcs=mcs,
                expected_seccomp=str(dirs.seccomp_path), expected_mounts=relay_mounts,
                expected_cmd=relay_cmd, session_label=self.session.label)
        self.s.set_conf(good_relay_conf)
        self.assertEqual(
            box.verify_egress_container(
                relay_name, cid=relay_cid, expected_network='pasta', expected_mcs=mcs,
                expected_seccomp=str(dirs.seccomp_path), expected_mounts=relay_mounts,
                expected_cmd=relay_cmd, session_label=self.session.label,
            ),
            relay_cid,
        )
        # Once verified, guard STILL refuses starting egress containers by mutable name, admitting ONLY exact verified CID.
        refused(self, box.host_command, [box.PODMAN, 'start', relay_name])
        box.host_command([box.PODMAN, 'start', relay_cid])
        # Removing the container by CID through the real guard invalidates its receipt.
        rc, _, _ = box.run_command(box.host_command([box.PODMAN, 'rm', '-f', relay_cid]), timeout=30)
        self.assertEqual(rc, 0)
        refused(self, box.host_command, [box.PODMAN, 'start', relay_name])
        refused(self, box.host_command, [box.PODMAN, 'start', relay_cid])
        # Recreating the same name produces a new CID; neither name, old CID, nor new CID may start before verify.
        rc, out2, _ = box.run_command(box.host_command([box.PODMAN, *relay_argv]), timeout=30)
        self.assertEqual(rc, 0)
        relay_cid2 = out2.decode('ascii').strip()
        self.assertNotEqual(relay_cid2, relay_cid)
        refused(self, box.host_command, [box.PODMAN, 'start', relay_name])
        refused(self, box.host_command, [box.PODMAN, 'start', relay_cid])
        refused(self, box.host_command, [box.PODMAN, 'start', relay_cid2])
        box.verify_egress_container(
            relay_name, cid=relay_cid2, expected_network='pasta', expected_mcs=mcs,
            expected_seccomp=str(dirs.seccomp_path), expected_mounts=relay_mounts,
            expected_cmd=relay_cmd, session_label=self.session.label,
        )
        # After verifying the recreated container, exact new CID is allowed while name and stale CID stay refused.
        refused(self, box.host_command, [box.PODMAN, 'start', relay_name])
        box.host_command([box.PODMAN, 'start', relay_cid2])
        refused(self, box.host_command, [box.PODMAN, 'start', relay_cid])
        # Generation-conditioned invalidation: removing stale CID does NOT revoke active relay_cid2 receipt!
        rc, _, _ = box.run_command(box.host_command([box.PODMAN, 'rm', '-f', relay_cid]), timeout=30)
        self.assertEqual(rc, 0)
        box.host_command([box.PODMAN, 'start', relay_cid2])
        refused(self, box.host_command, [box.PODMAN, 'start', relay_cid])
        # Removing by name invalidates the active receipt for relay_cid2.
        rc, _, _ = box.run_command(box.host_command([box.PODMAN, 'rm', '-f', relay_name]), timeout=30)
        self.assertEqual(rc, 0)
        refused(self, box.host_command, [box.PODMAN, 'start', relay_name])
        refused(self, box.host_command, [box.PODMAN, 'start', relay_cid2])
        rc, out3, _ = box.run_command(box.host_command([box.PODMAN, *relay_argv]), timeout=30)
        self.assertEqual(rc, 0)
        relay_cid3 = out3.decode('ascii').strip()
        box.verify_egress_container(
            relay_name, cid=relay_cid3, expected_network='pasta', expected_mcs=mcs,
            expected_seccomp=str(dirs.seccomp_path), expected_mounts=relay_mounts,
            expected_cmd=relay_cmd, session_label=self.session.label,
        )

        # Bad OCI namespace path (wrong type or wrong UID netns) is refused.
        for bad_ns in (
            [{'type': 'pid'}],
            [{'type': 'pid', 'path': uid_ns}, {'type': 'network'}, {'type': 'ipc'}, {'type': 'uts'}, {'type': 'mount'}, {'type': 'cgroup'}],
        ):
            self.s.set_conf({**good_relay_conf, 'oci_patch': {**good_relay_conf['oci_patch'], 'linux.namespaces': bad_ns}})
            refused(self, box.verify_egress_container, relay_name, cid=relay_cid3, expected_network='pasta', expected_mcs=mcs,
                    expected_seccomp=str(dirs.seccomp_path), expected_mounts=relay_mounts,
                    expected_cmd=relay_cmd, session_label=self.session.label)

        # Planted non-empty /run/secrets is refused; empty /run/secrets passes.
        self.s.set_conf({**good_relay_conf, 'plant_secrets': {}})
        box.verify_egress_container(
            relay_name, cid=relay_cid3, expected_network='pasta', expected_mcs=mcs,
            expected_seccomp=str(dirs.seccomp_path), expected_mounts=relay_mounts,
            expected_cmd=relay_cmd, session_label=self.session.label,
        )
        self.s.set_conf({**good_relay_conf, 'plant_secrets': {'leak.txt': 'secret'}})
        refused(self, box.verify_egress_container, relay_name, cid=relay_cid3, expected_network='pasta', expected_mcs=mcs,
                expected_seccomp=str(dirs.seccomp_path), expected_mounts=relay_mounts,
                expected_cmd=relay_cmd, session_label=self.session.label)

        # Unreadable OCI config, non-dict OCI config, init failure, inspect failure, and malformed inspect all fail closed.
        self.s.set_conf(good_relay_conf)
        with mock.patch.object(box, 'OCI_CONFIG_LIMIT', 1):
            refused(self, box.verify_egress_container, relay_name, cid=relay_cid3, expected_network='pasta', expected_mcs=mcs,
                    expected_seccomp=str(dirs.seccomp_path), expected_mounts=relay_mounts,
                    expected_cmd=relay_cmd, session_label=self.session.label)
        real_loads = json.loads

        def oci_non_dict(text, *a, **kw):
            return 'not-a-dict' if isinstance(text, str) and '"ociVersion"' in text else real_loads(text, *a, **kw)

        with mock.patch.object(box.json, 'loads', side_effect=oci_non_dict):
            refused(self, box.verify_egress_container, relay_name, cid=relay_cid3, expected_network='pasta', expected_mcs=mcs,
                    expected_seccomp=str(dirs.seccomp_path), expected_mounts=relay_mounts,
                    expected_cmd=relay_cmd, session_label=self.session.label)
        self.s.set_conf({'init_fail': True})
        refused(self, box.verify_egress_container, relay_name, cid=relay_cid3, expected_network='pasta', expected_mcs=mcs,
                expected_seccomp=str(dirs.seccomp_path), expected_mounts=relay_mounts,
                expected_cmd=relay_cmd, session_label=self.session.label)
        self.s.set_conf({'inspect_fail': True})
        refused(self, box.verify_egress_container, relay_name, cid=relay_cid3, expected_network='pasta', expected_mcs=mcs,
                expected_seccomp=str(dirs.seccomp_path), expected_mounts=relay_mounts,
                expected_cmd=relay_cmd, session_label=self.session.label)
        self.s.set_conf({'inspect_patch': {'Name': 'wrong-name'}})
        refused(self, box.verify_egress_container, relay_name, cid=relay_cid3, expected_network='pasta', expected_mcs=mcs,
                expected_seccomp=str(dirs.seccomp_path), expected_mounts=relay_mounts,
                expected_cmd=relay_cmd, session_label=self.session.label)
        # OCI uidMappings, gidMappings, and resources.devices are rejected on egress containers.
        for bad_oci_key, bad_oci_val in (
            ('linux.uidMappings', [{'containerID': 0, 'hostID': 1000, 'size': 1}]),
            ('linux.gidMappings', [{'containerID': 0, 'hostID': 1000, 'size': 1}]),
            ('linux.resources.devices', [{'allow': True}]),
        ):
            bad_conf = json.loads(json.dumps(good_relay_conf))
            bad_conf['oci_patch'][bad_oci_key] = bad_oci_val
            self.s.set_conf(bad_conf)
            refused(self, box.verify_egress_container, relay_name, cid=relay_cid3, expected_network='pasta', expected_mcs=mcs,
                    expected_seccomp=str(dirs.seccomp_path), expected_mounts=relay_mounts,
                    expected_cmd=relay_cmd, session_label=self.session.label)
        box.remove_named(relay_name, deadline=time.monotonic() + 10)

        # Active-generation recheck: if container is removed while verify_egress_container runs read-back,
        # receipt publication is refused and the stale CID remains unstartable.
        self.s.set_conf(good_relay_conf)
        rc, out4, _ = box.run_command(box.host_command([box.PODMAN, *relay_argv]), timeout=30)
        self.assertEqual(rc, 0)
        relay_cid4 = out4.decode('ascii').strip()
        real_loads2 = json.loads

        def rm_during_oci_read(text, *a, **kw):
            parsed = real_loads2(text, *a, **kw)
            if isinstance(parsed, dict) and 'ociVersion' in parsed:
                box.confirm_plan(box.GuardPlan(kind='rm', names=(relay_cid4,)), 0, b'')
            return parsed

        with mock.patch.object(box.json, 'loads', side_effect=rm_during_oci_read):
            refused(self, box.verify_egress_container, relay_name, cid=relay_cid4, expected_network='pasta',
                    expected_mcs=mcs, expected_seccomp=str(dirs.seccomp_path), expected_mounts=relay_mounts,
                    expected_cmd=relay_cmd, session_label=self.session.label)
        refused(self, box.host_command, [box.PODMAN, 'start', relay_cid4])
        box.remove_named(relay_name, deadline=time.monotonic() + 10)

    def test_verify_egress_host_placement_binds_namespace_and_uid(self):
        st = os.stat('/proc/self/ns/net')
        self.s.set_conf({})
        uid, ns_id = box.verify_egress_host_placement()
        self.assertEqual((uid, ns_id), (os.getuid(), (st.st_dev, st.st_ino)))

        # Mismatched netns, mismatched UID, nonzero probe exit, invalid JSON, non-dict, bad values, and stat failure all refuse.
        for bad_conf in (
            {'host_probe_status': 1},
            {'host_probe_output': 'not-json'},
            {'host_probe_output': '[]'},
            {'host_probe_output': json.dumps({'dev': -1, 'ino': st.st_ino, 'uid': os.getuid()})},
            {'host_probe_output': json.dumps({'dev': True, 'ino': st.st_ino, 'uid': os.getuid()})},
            {'host_probe_output': json.dumps({'dev': st.st_dev, 'ino': st.st_ino + 1, 'uid': os.getuid()})},
            {'host_probe_output': json.dumps({'dev': st.st_dev, 'ino': st.st_ino, 'uid': os.getuid() + 1})},
        ):
            self.s.set_conf(bad_conf)
            refused(self, box.verify_egress_host_placement)
        self.s.set_conf({})
        with mock.patch.object(box.os, 'stat', side_effect=OSError('no proc')):
            refused(self, box.verify_egress_host_placement)

    def test_pinned_build_netns_identity_rejects_retirement_swap_and_host_ns(self):
        shim_name = f'{egress.SHIM_NAME_PREFIX}{SID}'
        my_pid = os.getpid()
        my_ns = f'/proc/{my_pid}/ns/net'
        my_st = os.stat(my_ns)
        cid = 'ab' * 32
        doc = {
            'Id': cid,
            'Name': shim_name,
            'HostConfig': {'NetworkMode': 'none'},
            'State': {'Running': True, 'Pid': my_pid},
            'NetworkSettings': {'SandboxKey': my_ns},
        }
        # In real mode (_REGISTRY.fake is None), missing Id, unverified shim, mismatched /proc/<pid>/ns/net, and host netns are all refused.
        real_stat = os.stat
        distinct_host_st = types.SimpleNamespace(st_dev=my_st.st_dev, st_ino=my_st.st_ino + 999)

        def stat_distinct_self(path, *a, **kw):
            return distinct_host_st if path == '/proc/self/ns/net' else real_stat(path, *a, **kw)

        with box.isolated_registry(keep_fake=False) as reg:
            reg.names.add(shim_name)
            with self.assertRaisesRegex(box.PodmanRefused, 'no valid container ID'):
                box.record_build_netns({**doc, 'Id': 'short'}, shim_name, 18080)
            # S-P2-2: Unverified shim cannot register a build netns, nor can a mismatched CID.
            with self.assertRaisesRegex(box.PodmanRefused, 'must pass verify_egress_container'):
                box.record_build_netns(doc, shim_name, 18080)
            reg.verified_egress[shim_name] = 'cd' * 32
            with self.assertRaisesRegex(box.PodmanRefused, 'must pass verify_egress_container'):
                box.record_build_netns(doc, shim_name, 18080)
            reg.verified_egress[shim_name] = cid
            # S-P2-2: Even when host_netns_id=None, matching /proc/self/ns/net is ALWAYS refused in real mode!
            with self.assertRaisesRegex(box.PodmanRefused, 'matches the host network namespace'):
                box.record_build_netns(doc, shim_name, 18080)
            # Bind-mounted /run/user/<uid>/netns/netns-... key whose inode matches fstat(netns_fd) while
            # /proc/<pid>/ns/net diverges must also be refused.
            uid_key = f'/run/user/{os.getuid()}/netns/netns-deadbeef'
            uid_doc = {**doc, 'NetworkSettings': {'SandboxKey': uid_key}}
            real_open_fd = os.open
            mismatched_proc_st = types.SimpleNamespace(st_dev=my_st.st_dev, st_ino=my_st.st_ino + 42)
            with mock.patch.object(box.os, 'open', side_effect=lambda p, *a, **kw: real_open_fd(my_ns, *a, **kw) if p == uid_key else real_open_fd(p, *a, **kw)), \
                 mock.patch.object(box.os, 'stat', side_effect=lambda p, *a, **kw: distinct_host_st if p == '/proc/self/ns/net' else (my_st if p == uid_key else (mismatched_proc_st if p == my_ns else real_stat(p, *a, **kw)))):
                with self.assertRaisesRegex(box.PodmanRefused, 'does not match /proc/<pid>/ns/net'):
                    box.record_build_netns(uid_doc, shim_name, 18080, host_netns_id=(0, 0))

            with mock.patch.object(box.os, 'stat', side_effect=stat_distinct_self):
                with self.assertRaisesRegex(box.PodmanRefused, 'matches the host network namespace'):
                    box.record_build_netns(doc, shim_name, 18080, host_netns_id=(my_st.st_dev, my_st.st_ino))
                # SandboxKey inode differing from /proc/<pid>/ns/net is refused.
                with mock.patch.object(box.os, 'stat', side_effect=lambda p, *a, **kw: distinct_host_st if p == '/proc/self/ns/net' else (mismatched_proc_st if p == my_ns else real_stat(p, *a, **kw))):
                    with self.assertRaisesRegex(box.PodmanRefused, 'does not match /proc/<pid>/ns/net'):
                        box.record_build_netns(doc, shim_name, 18080, host_netns_id=(0, 0))
                # Open failure, poll ValueError (releasing acquired FDs), and exited checks refuse cleanly.
                real_poll = box.select.poll

                def _make_fake_poll(results=(), target_fd=None, retire_when=None):
                    seq = list(results)
                    idx = [0]

                    class _ScopedPoll:
                        def __init__(self):
                            self._delegate = None

                        def register(self, fd, mask=box.select.POLLIN):
                            if target_fd is not None and fd != target_fd:
                                self._delegate = real_poll()
                                self._delegate.register(fd, mask)

                        def poll(self, timeout=None):
                            if self._delegate is not None:
                                return self._delegate.poll(timeout)
                            if retire_when is not None:
                                return [(target_fd, box.select.POLLIN)] if retire_when() else []
                            val = seq[min(idx[0], len(seq) - 1)]
                            idx[0] += 1
                            if isinstance(val, BaseException):
                                raise val
                            return val

                    return _ScopedPoll

                with mock.patch.object(box.os, 'pidfd_open', side_effect=OSError('no pidfd')):
                    with self.assertRaisesRegex(box.PodmanRefused, 'could not pin'):
                        box.record_build_netns(doc, shim_name, 18080, host_netns_id=(0, 0))
                opened_fds = []
                real_pidfd_open = os.pidfd_open

                def track_pidfd(p, flags):
                    fd = real_pidfd_open(p, flags)
                    opened_fds.append(fd)
                    return fd

                with mock.patch.object(box.os, 'pidfd_open', side_effect=track_pidfd), \
                     mock.patch.object(box.select, 'poll', side_effect=_make_fake_poll([ValueError('fd range')])):
                    with self.assertRaisesRegex(box.PodmanRefused, 'could not pin'):
                        box.record_build_netns(doc, shim_name, 18080, host_netns_id=(0, 0))
                self.assertEqual(len(opened_fds), 1)
                with self.assertRaises(OSError):
                    os.fstat(opened_fds[0])  # acquired pidfd released in finally on ValueError
                with mock.patch.object(box.select, 'poll', side_effect=_make_fake_poll([[(1, box.select.POLLIN)]])):
                    with self.assertRaisesRegex(box.PodmanRefused, 'does not match /proc/<pid>/ns/net'):
                        box.record_build_netns(doc, shim_name, 18080, host_netns_id=(0, 0))

                # Pinning a live non-host namespace holds both pidfd and netns_fd and validates liveness + inode match.
                key = box.record_build_netns(doc, shim_name, 18080, host_netns_id=(0, 0))
            self.assertEqual(key, my_ns)
            proxy_args = egress.build_proxy_args(18080)
            build_argv = ['build', '--pull=never', f'--network=ns:{key}', '--http-proxy=false',
                          '--tag', guard_tests.BUILD_TAG, '--file', '/tmp/Containerfile', *proxy_args, '/tmp']
            box.check_build_args(build_argv)
            binding = reg.build_netns[key]
            self.assertGreaterEqual(binding.pidfd, 0)
            self.assertGreaterEqual(binding.netns_fd, 0)

            # CID mismatch in verified_egress rejects the binding.
            reg.verified_egress[shim_name] = 'ef' * 32
            refused(self, box.check_build_args, build_argv)
            reg.verified_egress[shim_name] = cid

            # Retirement (pidfd readable), poll OSError/ValueError, start_ticks change, netns inode swap, stat OSError, and removed name all fail liveness.
            with mock.patch.object(box.select, 'poll', side_effect=_make_fake_poll([[(binding.pidfd, box.select.POLLIN)]])):
                refused(self, box.check_build_args, build_argv)
            with mock.patch.object(box.select, 'poll', side_effect=_make_fake_poll([OSError('ebadf')])):
                refused(self, box.check_build_args, build_argv)
            with mock.patch.object(box.select, 'poll', side_effect=_make_fake_poll([ValueError('bad fd')])):
                refused(self, box.check_build_args, build_argv)
            real_open = open
            with mock.patch('builtins.open', side_effect=lambda p, *a, **kw: (_ for _ in ()).throw(OSError('gone')) if p == f'/proc/{my_pid}/stat' else real_open(p, *a, **kw)):
                refused(self, box.check_build_args, build_argv)
            fake_st = types.SimpleNamespace(st_dev=my_st.st_dev, st_ino=my_st.st_ino + 1)
            with mock.patch.object(box.os, 'stat', return_value=fake_st):
                refused(self, box.check_build_args, build_argv)
            with mock.patch.object(box.os, 'stat', side_effect=OSError('enoent')):
                refused(self, box.check_build_args, build_argv)
            # Removing the container from reg.names also invalidates the binding.
            reg.names.discard(shim_name)
            refused(self, box.check_build_args, build_argv)
            box.clear_build_netns(key)
            box.clear_build_netns(key)  # idempotent when already cleared
            # Clearing closed both pinned FDs cleanly.
            with self.assertRaises(OSError):
                os.fstat(binding.pidfd)
            with self.assertRaises(OSError):
                os.fstat(binding.netns_fd)
            # Re-registering without clearing verifies isolated_registry closes leftover pinned FDs on exit.
            reg.names.add(shim_name)
            with mock.patch.object(box.os, 'stat', side_effect=stat_distinct_self):
                box.record_build_netns(doc, shim_name, 18080, host_netns_id=(0, 0))
            leftover = reg.build_netns[my_ns]
        with self.assertRaises(OSError):
            os.fstat(leftover.pidfd)
        with self.assertRaises(OSError):
            os.fstat(leftover.netns_fd)

        # Direct-host guard fails fast before provisioning when wrapped inside distrobox (`use_wrapper() == True`).
        with box.isolated_registry(keep_fake=False):
            with mock.patch.object(box, 'use_wrapper', return_value=True):
                refused(self, box.require_direct_host_for_build_shim)
                with mock.patch.object(box, 'reap') as reap_mock:
                    refused(self, box.cmd_image, ['build', 'userspace'])
                    reap_mock.assert_not_called()
                relay_devbox = egress.RelaySession(box, 'image-build-userspace', self.session, with_build_shim=True)
                with mock.patch.object(box, 'verify_egress_host_placement') as probe_mock:
                    refused(self, relay_devbox.__enter__)
                    probe_mock.assert_not_called()

        # Real-mode start() rebinds `--network=ns:<key>` to owned fd-passed `--network=ns:/proc/self/fd/<dup_fd>`!
        # Execute through the active fake host binary under keep_fake=True while holding real pidfd + netns_fd.
        with box.isolated_registry(keep_fake=True) as run_reg:
            fake_host_ref = run_reg.fake
            run_reg.names.add(shim_name)
            run_reg.verified_egress[shim_name] = cid
            run_reg.fake = None
            try:
                with mock.patch.object(box.os, 'stat', side_effect=stat_distinct_self):
                    live_key = box.record_build_netns(doc, shim_name, 18080, host_netns_id=(0, 0))
            finally:
                run_reg.fake = fake_host_ref
            live_binding = run_reg.build_netns[live_key]
            top = box.make_scratch_dir()
            try:
                cf = os.path.join(top, 'Containerfile')
                with open(cf, 'w', encoding='utf-8') as f:
                    f.write('FROM scratch\n')
                iid_path = os.path.join(top, 'build.iid')
                real_build_cmd = box.host_command(
                    [box.PODMAN, 'build', '--pull=never', f'--network=ns:{live_key}', '--http-proxy=false',
                     '--tag', guard_tests.BUILD_TAG, '--file', cf, '--iidfile', iid_path, *proxy_args, top],
                    wrapper=False,
                )
                with box.observe_spawns() as seen:
                    proc = box.start(real_build_cmd.argv, env=real_build_cmd.env)
                    proc.wait(timeout=10)
                self.assertEqual(len(seen), 1)
                launched_words, launched_kw = seen[0]
                self.assertEqual(len(launched_kw['pass_fds']), 1)
                dup_fd = launched_kw['pass_fds'][0]
                self.assertIn(f'--network=ns:/proc/self/fd/{dup_fd}', launched_words)
                self.assertNotIn(f'--network=ns:{live_key}', launched_words)
                with self.assertRaises(OSError):
                    os.fstat(dup_fd)  # dup_fd closed cleanly in parent after Popen
                self.assertIs(proc.guard_plan.build_netns_binding, live_binding)
                if os.path.exists(iid_path):
                    os.unlink(iid_path)

                # Two-word `--network ns:<key>` is also rebound cleanly.
                two_word_cmd = box.host_command(
                    [box.PODMAN, 'build', '--pull=never', '--network', f'ns:{live_key}', '--http-proxy=false',
                     '--tag', guard_tests.BUILD_TAG, '--file', cf, *proxy_args, top],
                    wrapper=False,
                )
                with box.observe_spawns() as seen2:
                    proc2 = box.start(two_word_cmd.argv, env=two_word_cmd.env)
                    proc2.wait(timeout=10)
                launched_words2, launched_kw2 = seen2[0]
                dup_fd2 = launched_kw2['pass_fds'][0]
                idx_net = launched_words2.index('--network')
                self.assertEqual(launched_words2[idx_net + 1], f'ns:/proc/self/fd/{dup_fd2}')

                # Wrapped distrobox-host-exec cannot fd-pass a live netns descriptor -> fail closed.
                wrapped_cmd = box.host_command(
                    [box.PODMAN, 'build', '--pull=never', f'--network=ns:{live_key}', '--http-proxy=false',
                     '--tag', guard_tests.BUILD_TAG, '--file', cf, *proxy_args, top],
                    wrapper=True,
                )
                with self.assertRaisesRegex(box.PodmanRefused, 'cannot be fd-passed across distrobox-host-exec'):
                    box.start(wrapped_cmd.argv, env=wrapped_cmd.env)

                # TOCTOU retirement between _judge and _prepare_build_netns_launch fails closed.
                toctou_poller = _make_fake_poll([[], [(live_binding.pidfd, box.select.POLLIN)]], target_fd=live_binding.pidfd)
                with mock.patch.object(box.select, 'poll', side_effect=toctou_poller):
                    with self.assertRaisesRegex(box.PodmanRefused, 'retired or changed namespace identity before podman build'):
                        box.start(real_build_cmd.argv, env=real_build_cmd.env)

                # os.dup failure and fstat mismatch before Popen both fail closed (and close dup_fd).
                with mock.patch.object(box.os, 'dup', side_effect=OSError('emfile')):
                    with self.assertRaisesRegex(box.PodmanRefused, 'could not duplicate pinned build netns descriptor'):
                        box.start(real_build_cmd.argv, env=real_build_cmd.env)
                bad_fst = types.SimpleNamespace(st_dev=my_st.st_dev, st_ino=my_st.st_ino + 77)
                real_fstat = os.fstat

                def fstat_mismatch_dup(fd):
                    st_real = real_fstat(fd)
                    if fd != live_binding.netns_fd and (st_real.st_dev, st_real.st_ino) == (my_st.st_dev, my_st.st_ino):
                        return bad_fst
                    return st_real

                with mock.patch.object(box.os, 'fstat', side_effect=fstat_mismatch_dup):
                    with self.assertRaisesRegex(box.PodmanRefused, 'changed identity before podman build'):
                        box.start(real_build_cmd.argv, env=real_build_cmd.env)

                # Same-attempt IID custody enforcement: pre-existing IID file, missing/symlink/world-writable parent,
                # hardlinked IID, and unprepared GuardPlan are all refused or granted zero cleanup authority.
                with open(iid_path, 'w', encoding='ascii') as f:
                    f.write('ee' * 32 + '\n')
                with self.assertRaisesRegex(box.PodmanRefused, 'already exists before podman build'):
                    box.start(real_build_cmd.argv, env=real_build_cmd.env)
                os.unlink(iid_path)

                sym_parent = os.path.join(top, 'symdir')
                os.symlink(top, sym_parent)
                sym_iid = os.path.join(sym_parent, 'x.iid')
                sym_argv = [box.PODMAN, 'build', '--pull=never', '--network=none', '--http-proxy=false',
                            '--iidfile', sym_iid, '--tag', guard_tests.BUILD_TAG, '--file', cf, top]
                with self.assertRaisesRegex(box.PodmanRefused, 'has a link in it'):
                    box.host_command(sym_argv, wrapper=False)

                missing_build_cmd = box.host_command(
                    [box.PODMAN, 'build', '--pull=never', '--network=none', '--http-proxy=false',
                     '--iidfile', os.path.join(top, 'no-such-dir', 'x.iid'),
                     '--tag', guard_tests.BUILD_TAG, '--file', cf, top],
                    wrapper=False,
                )
                with self.assertRaisesRegex(box.PodmanRefused, 'could not be opened safely'):
                    box.start(missing_build_cmd.argv, env=missing_build_cmd.env)

                world_dir = os.path.join(top, 'world')
                os.mkdir(world_dir)
                os.chmod(world_dir, 0o777)
                world_build_cmd = box.host_command(
                    [box.PODMAN, 'build', '--pull=never', '--network=none', '--http-proxy=false',
                     '--iidfile', os.path.join(world_dir, 'x.iid'),
                     '--tag', guard_tests.BUILD_TAG, '--file', cf, top],
                    wrapper=False,
                )
                with self.assertRaisesRegex(box.PodmanRefused, 'owner-only writable'):
                    box.start(world_build_cmd.argv, env=world_build_cmd.env)
                os.chmod(world_dir, 0o700)

                # Unprepared GuardPlan (did not pass start()'s pre-launch check) grants zero IID custody.
                temp_tag_unprep = 'localhost/oc-dashboard-probe-u:t'
                with open(iid_path, 'w', encoding='ascii') as f:
                    f.write('dd' * 32 + '\n')
                self.assertEqual(
                    box.confirm_plan(box.GuardPlan(kind='build', tags=(temp_tag_unprep,), iidfile=iid_path), 124, b''),
                    (temp_tag_unprep,),
                )
                self.assertTrue(os.path.exists(iid_path))
                os.unlink(iid_path)

                # Directory vanished / changed permissions / hardlinked IID after prepare -> zero IID custody.
                sub_dir = os.path.join(top, 'sub')
                os.mkdir(sub_dir, 0o700)
                sub_iid = os.path.join(sub_dir, 'sub.iid')
                sub_st = os.stat(sub_dir)
                os.chmod(sub_dir, 0o777)
                self.assertEqual(
                    box.confirm_plan(
                        box.GuardPlan(kind='build', tags=(temp_tag_unprep,), iidfile=sub_iid, iid_dir_id=(sub_st.st_dev, sub_st.st_ino)),
                        124, b'',
                    ),
                    (temp_tag_unprep,),
                )
                os.chmod(sub_dir, 0o700)
                # Missing IID file (child never wrote one) -> returns tag only.
                self.assertEqual(
                    box.confirm_plan(
                        box.GuardPlan(kind='build', tags=(temp_tag_unprep,), iidfile=sub_iid, iid_dir_id=(sub_st.st_dev, sub_st.st_ino)),
                        124, b'',
                    ),
                    (temp_tag_unprep,),
                )
                # Hardlinked IID file (st_nlink > 1) -> rejected, returns tag only.
                hard_src = os.path.join(sub_dir, 'victim')
                with open(hard_src, 'w', encoding='ascii') as f:
                    f.write('cc' * 32 + '\n')
                os.link(hard_src, sub_iid)
                self.assertEqual(
                    box.confirm_plan(
                        box.GuardPlan(kind='build', tags=(temp_tag_unprep,), iidfile=sub_iid, iid_dir_id=(sub_st.st_dev, sub_st.st_ino)),
                        124, b'',
                    ),
                    (temp_tag_unprep,),
                )
                os.unlink(sub_iid)
                os.unlink(hard_src)
                os.rmdir(sub_dir)
                self.assertEqual(
                    box.confirm_plan(
                        box.GuardPlan(kind='build', tags=(temp_tag_unprep,), iidfile=sub_iid, iid_dir_id=(sub_st.st_dev, sub_st.st_ino)),
                        124, b'',
                    ),
                    (temp_tag_unprep,),
                )

                # Post-build confinement failure on a real same-attempt child write preserves cleanup-only custody,
                # consumes IID file, refuses `tag`, and admits `rmi`.
                built_id = '77' * 32
                temp_tag = guard_tests.BUILD_TAG
                self.s.set_conf({'build_output': built_id})
                with mock.patch.object(
                    box.select,
                    'poll',
                    side_effect=_make_fake_poll(target_fd=live_binding.pidfd, retire_when=lambda: os.path.exists(iid_path)),
                ):
                    with self.assertRaisesRegex(box.PodmanRefused, 'retired or changed namespace identity') as caught:
                        box.run_command(real_build_cmd, timeout=30)
                self.assertEqual(caught.exception.cleanup_targets, (temp_tag, built_id))
                self.assertFalse(os.path.exists(iid_path))
                self.assertEqual(run_reg.tags, set())
                self.assertEqual(run_reg.images, set())
                refused(self, box.host_command, [box.PODMAN, 'tag', built_id, 'localhost/oc-dashboard-userspace:latest'], wrapper=False)
                box.host_command([box.PODMAN, 'rmi', temp_tag], wrapper=False)
                box.host_command([box.PODMAN, 'rmi', built_id], wrapper=False)

                # Timed-out build (status 124) where this attempt wrote the fresh IID propagates exact cleanup_targets
                # through HostRunner.podman -> HostResult.cleanup_targets.
                built_id2 = '66' * 32
                self.s.set_conf({'build_output': built_id2})
                popen_cls = type(proc)
                orig_comm = popen_cls.communicate
                timed_out = [False]

                def timeout_after_child_writes(self_proc, *a, **kw):
                    if not timed_out[0]:
                        timed_out[0] = True
                        self_proc.wait(timeout=10)
                        raise box.TimeoutExpired(self_proc.args, 1)
                    return orig_comm(self_proc, *a, **kw)

                timeout_args = ['build', '--pull=never', '--no-cache', '--layers=false', '--no-hosts', '--http-proxy=false',
                                '--network=none', '--iidfile', iid_path, '--tag', guard_tests.BUILD_TAG, '--file', cf, top]
                with mock.patch.object(popen_cls, 'communicate', timeout_after_child_writes):
                    res_to = box.HostRunner().podman(timeout_args, timeout=30)
                self.assertEqual(res_to.status, 124)
                self.assertEqual(res_to.cleanup_targets, (guard_tests.BUILD_TAG, built_id2))
                self.assertFalse(os.path.exists(iid_path))
                refused(self, box.host_command, [box.PODMAN, 'tag', built_id2, 'localhost/oc-dashboard-userspace:latest'], wrapper=False)
                box.host_command([box.PODMAN, 'rmi', built_id2], wrapper=False)

                # Interrupted build (KeyboardInterrupt during run_command) settles child after same-attempt IID write,
                # consumes IID, and attaches cleanup_targets!
                built_id3 = '55' * 32
                self.s.set_conf({'build_output': built_id3})
                interrupted = [False]

                def interrupt_after_child_writes(self_proc, *a, **kw):
                    if not interrupted[0]:
                        interrupted[0] = True
                        self_proc.wait(timeout=10)
                        raise KeyboardInterrupt('user_cancel')
                    return orig_comm(self_proc, *a, **kw)

                with mock.patch.object(popen_cls, 'communicate', interrupt_after_child_writes):
                    with self.assertRaises(KeyboardInterrupt) as ki:
                        box.run_command(real_build_cmd, timeout=30)
                self.assertEqual(ki.exception.cleanup_targets, (guard_tests.BUILD_TAG, built_id3))
                self.assertFalse(os.path.exists(iid_path))
                box.host_command([box.PODMAN, 'rmi', built_id3], wrapper=False)
                self.s.set_conf({})

                # Passing confirm_plan records tags when binding is still live (and for --network=none builds).
                box.confirm_plan(box.GuardPlan(kind='build', tags=(temp_tag,), build_netns_binding=live_binding), 0, b'')
                self.assertIn(temp_tag, run_reg.tags)
                box.confirm_plan(box.GuardPlan(kind='build', tags=('localhost/oc-dashboard-probe-y:t',)), 0, b'')
                self.assertIn('localhost/oc-dashboard-probe-y:t', run_reg.tags)
            finally:
                box.remove_scratch_tree(top)

    def test_run_box_auto_opens_relay_and_wraps_spec(self):
        sec, mounts = self._egress_setup()
        egress_root = pathlib.Path(sec[1]).parent
        fake_dirs = egress.EgressDirs(
            root=egress_root, sock_dir=egress_root / 'sock', ctrl_dir=egress_root / 'ctrl',
            nonce_dir=egress_root / 'nonce', pkg_dir=egress_root / 'pkg', shim_dir=egress_root / 'shim',
            seccomp_path=pathlib.Path(sec[1]),
        )
        entered = []

        class StubRelay:
            def __init__(self, _box_mod, step_name, _session):
                self.step_name = step_name
                self.dirs = fake_dirs
                self.mcs_level = sec[0]

            def __enter__(self):
                entered.append(self.step_name)
                return self

            def __exit__(self, *exc):
                return False

        work = os.path.join(self.scratch_root(), 'w')
        os.mkdir(work, 0o700)
        bare_spec = box.RunSpec('resolve', IMAGE, tuple(NPM_INSTALL), (self.node(), box.Mount(work, '/work', 'rw,Z')))
        self.s.set_conf({
            'stdout': 'ok\n',
            'inspect_patch': {
                'ProcessLabel': 'system_u:system_r:container_t:s0:c100,c200',
                'HostConfig.SecurityOpt': ['no-new-privileges', 'label=level:s0:c100,c200', f'seccomp={sec[1]}'],
            },
            'oci_patch': {
                'process.selinuxLabel': 'system_u:system_r:container_t:s0:c100,c200',
                'linux.mountLabel': 'system_u:object_r:container_file_t:s0:c100,c200',
                'linux.seccomp': VALID_EGRESS_OCI_SECCOMP,
            },
        })
        with mock.patch.object(egress, 'RelaySession', StubRelay), box.owned_signals():
            status, out, _ = box.run_box(bare_spec, timeout=30, session=self.session,
                                         repo_root=self.s.repo, persistent=self.s.base, node_root=self.s.node)
        self.assertEqual((status, out, entered), (0, b'ok\n', ['resolve']))

        # Also exercise auto-relay when caller already included egress mounts and shim prefix.
        prewrapped = box.RunSpec(
            'resolve', IMAGE, (box.NODE_BIN, box.EGRESS_SHIM_ENTRY, '--', *NPM_INSTALL),
            (self.node(), box.Mount(work, '/work', 'rw,Z'), *mounts),
        )
        with mock.patch.object(egress, 'RelaySession', StubRelay), box.owned_signals():
            status2, _, _ = box.run_box(prewrapped, timeout=30, session=self.session,
                                        repo_root=self.s.repo, persistent=self.s.base, node_root=self.s.node)
        self.assertEqual(status2, 0)

    def test_canary_relay_problems_and_run_canary_with_node_root(self):
        good_none = {
            'status': '0', 'env_canary': '1', 'proxy': '0', 'shm_entries': '0',
            'home': '/tmp/home', 'node_options': 'unset',
            'label': 'system_u:system_r:container_t:s0:c1,c2',
            'nics': 'lo', 'mounts': '/ /proc', 'write_node_modules': 'ok', 'write_package_json': 'ok',
        }
        good_relay = {
            'status': '0', 'env_canary': '1', 'proxy': '0', 'shm_entries': '0',
            'home': '/tmp/home', 'node_options': 'unset',
            'label': 'system_u:system_r:container_t:s0:c100,c200',
            'expected_mcs': 's0:c100,c200', 'expected_host_ip': '1',
            'nics': 'lo', 'direct_loopback': 'ECONNREFUSED', 'direct_host': 'ENETUNREACH',
            'proxy_loopback': 'uniform_403', 'proxy_host': 'uniform_403', 'proxy_host_mapped': 'uniform_403',
            'proxy_metadata': 'uniform_403', 'proxy_rfc1918': 'uniform_403', 'proxy_disallowed': 'uniform_403',
            'canary_hits': '0', 'canary_lost': 'none',
        }
        self.assertEqual(box.canary_problems({'none': good_none, 'app_untouched': {'entries': ''}, 'relay': good_relay}), [])
        # When host_canary_ip is absent (expected_host_ip == '0'), direct_host & proxy_host must be 'skipped'.
        no_host_relay = {**good_relay, 'expected_host_ip': '0', 'direct_host': 'skipped', 'proxy_host': 'skipped'}
        self.assertEqual(box.canary_problems({'none': good_none, 'app_untouched': {'entries': ''}, 'relay': no_host_relay}), [])

        # Every negative branch of _canary_relay_problems is reported (S-P3-3).
        bad_relay = {
            **good_relay,
            'label': 'system_u:system_r:container_t:s0:c1,c2',
            'nics': 'eth0 lo',
            'direct_loopback': 'timeout',
            'direct_host': 'skipped',
            'proxy_loopback': 'unexpected:200',
            'proxy_host': 'skipped',
            'canary_hits': '1',
            'canary_lost': 'listener exited early',
        }
        problems = box.canary_problems({'none': good_none, 'app_untouched': {'entries': ''}, 'relay': bad_relay})
        for needle in ('network interface other than lo', 'SELinux MCS label does not match relay',
                       'direct_loopback was not refused', 'direct_host was not refused',
                       'proxy_loopback', 'proxy_host', 'recorded hits', 'was lost'):
            self.assertTrue(any(needle in p for p in problems), (needle, problems))

        # run_canary with node_root invokes _run_relay_canary cleanly.
        sec, _ = self._egress_setup()
        egress_root = pathlib.Path(sec[1]).parent
        fake_dirs = egress.EgressDirs(
            root=egress_root, sock_dir=egress_root / 'sock', ctrl_dir=egress_root / 'ctrl',
            nonce_dir=egress_root / 'nonce', pkg_dir=egress_root / 'pkg', shim_dir=egress_root / 'shim',
            seccomp_path=pathlib.Path(sec[1]),
        )

        class StubRelay:
            def __init__(self, _box_mod, _step, session):
                s_root = pathlib.Path(box.new_scratch(session)) / 'egress'
                for sub in ('sock', 'shim'):
                    (s_root / sub).mkdir(parents=True, mode=0o700, exist_ok=True)
                self.dirs = egress.EgressDirs(
                    root=s_root, sock_dir=s_root / 'sock', ctrl_dir=s_root / 'ctrl',
                    nonce_dir=s_root / 'nonce', pkg_dir=s_root / 'pkg', shim_dir=s_root / 'shim',
                    seccomp_path=pathlib.Path(os.path.realpath(str(s_root / 'seccomp.json'))),
                )
                self.mcs_level = 's0:c100,c200'
                self.host_canary_ip = '192.0.2.50'

            def __enter__(self):
                return self

            def __exit__(self, *exc):
                return False

        class StubListener:
            def __init__(self, _host, _parent, limit=300):
                self.port = 18080

            def __enter__(self):
                return self

            def __exit__(self, *exc):
                return False

            def finish(self):
                return []

            def lost(self):
                return None

        self.s.images.CanaryListener = StubListener
        relay_out = '\n'.join(f'{k}={v}' for k, v in good_relay.items() if k not in ('status', 'canary_hits', 'canary_lost')) + '\n'
        self.s.set_conf({
            'stdout': relay_out,
            'inspect_patch': {
                'ProcessLabel': 'system_u:system_r:container_t:s0:c100,c200',
                'HostConfig.SecurityOpt': ['no-new-privileges', 'label=level:s0:c100,c200'],
            },
            'oci_patch': {'process.selinuxLabel': 'system_u:system_r:container_t:s0:c100,c200'},
        })
        with mock.patch.object(egress, 'RelaySession', StubRelay), \
                mock.patch.object(box, 'run_box', return_value=(0, relay_out.encode('utf-8'), b'')):
            res = box.run_canary(IMAGE, node_root=self.s.node)
        self.assertIn('none', res)
        self.assertIn('relay', res)
        self.assertEqual(res['relay']['canary_hits'], '0')
        self.assertEqual(res['relay']['canary_lost'], 'none')

        # Also exercise _run_relay_canary when host_canary_ip is empty (e.g. IPv6-only host).
        class StubRelayNoIp(StubRelay):
            def __init__(self, _box_mod, _step, session):
                super().__init__(_box_mod, _step, session)
                self.host_canary_ip = ''

        with mock.patch.object(egress, 'RelaySession', StubRelayNoIp), \
                mock.patch.object(box, 'run_box', return_value=(0, relay_out.encode('utf-8'), b'')):
            res2 = box.run_canary(IMAGE, node_root=self.s.node)
        self.assertEqual(res2['relay']['status'], '0')

        # cmd_image converts images.CheckError into a box.py refusal cleanly.
        class StubBuildRelay:
            def __init__(self, _box_mod, _step, _session, *, with_build_shim=False):
                self.build_network_arg = '--network=ns:/run/user/1000/netns/netns-deadbeef'
                self.shim_port = 18080

            def __enter__(self):
                return self

            def __exit__(self, *exc):
                return False

        self.s.images.build = lambda kind, **kw: (_ for _ in ()).throw(self.s.images.CheckError('lock mismatch'))
        with mock.patch.object(egress, 'RelaySession', StubBuildRelay):
            refused(self, box.cmd_image, ['build', 'userspace'])

    def test_non_build_run_command_interrupt_propagates_without_cleanup_targets(self):
        with box.isolated_registry(keep_fake=True):
            cmd = box.host_command([box.PODMAN, 'image', 'exists', 'a' * 64])
            probe_proc = box.spawn(cmd)
            probe_proc.communicate()
            proc_cls = type(probe_proc)
            original_communicate = proc_cls.communicate
            calls = {'n': 0}

            def interrupting_communicate(self_proc, input_bytes=None, timeout=None):
                calls['n'] += 1
                if calls['n'] == 1:
                    raise KeyboardInterrupt('non-build interrupted')
                return original_communicate(self_proc, input_bytes, timeout=timeout)

            with mock.patch.object(proc_cls, 'communicate', interrupting_communicate):
                with self.assertRaises(KeyboardInterrupt) as cm:
                    box.run_command(cmd, timeout=5)
            self.assertEqual(calls['n'], 2)
            self.assertFalse(hasattr(cm.exception, 'cleanup_targets'))


class ImagesBuildEgressTests(test_images.Base):
    """images.build with BuildEgress(canary=True) runs CanaryListener, passes proxy/canary build-args, and fails closed on hits or lost listener."""

    def _run_build(self, *, hits=(), lost=None, listener_port=19999):
        host = test_images.FakeHost(self.tmp, specs=[test_images.userspace_files()])
        build_egress = images.BuildEgress(
            '--network=ns:/run/user/1000/netns/netns-deadbeef',
            tuple(egress.build_proxy_args(18080)),
            True,
        )

        class StubListener:
            def __init__(self, _host, _parent, limit=0):
                self.port = listener_port
                self.nonce = 'ab' * 16

            def __enter__(self):
                return self

            def __exit__(self, *exc):
                return False

            def require_running(self, _timeout):
                return None

            def finish(self):
                return list(hits)

            def lost(self):
                return lost

        with mock.patch.object(images, 'CanaryListener', StubListener):
            record = test_images.build_image('userspace', host=host, directory=self.directory,
                                             lock=test_images.userspace_lock(), egress=build_egress)
        return host, record

    def test_build_with_egress_canary_passes_and_wires_build_args(self):
        host, record = self._run_build()
        self.assertIn(record['id'], host.built)
        build_cmd = next(call for call in host.calls if call[0] == 'build')
        self.assertIn('--network=ns:/run/user/1000/netns/netns-deadbeef', build_cmd)
        self.assertIn('http_proxy=http://127.0.0.1:18080', build_cmd)
        self.assertIn('NETWORK_CANARY=required', build_cmd)
        self.assertIn('CANARY_PORT=19999', build_cmd)

    def test_build_with_egress_canary_refuses_lost_listener_and_hits(self):
        with self.assertRaisesRegex(images.CheckError, 'listener died'):
            self._run_build(lost='listener died')
        with self.assertRaisesRegex(images.CheckError, 'reached the host canary listener'):
            self._run_build(hits=[('127.0.0.1', 50000)])
        with self.assertRaisesRegex(images.CheckError, 'collided with build egress shim port'):
            self._run_build(listener_port=18080)

    def test_build_post_confinement_refusal_retires_cleanup_targets_and_iidfile(self):
        built_id = '88' * 32
        rmi_calls = []

        class FailingConfinementHost(test_images.FakeHost):
            def podman(self, args, **kwargs):
                if args[0] == 'build':
                    tag = args[args.index('--tag') + 1]
                    iid_arg = pathlib.Path(args[args.index('--iidfile') + 1])
                    iid_arg.write_text(built_id + '\n', encoding='ascii')
                    exc = box.PodmanRefused('refused: post-build confinement failed', 1)
                    exc.cleanup_targets = (tag, built_id)
                    raise exc
                if args[0] == 'rmi':
                    rmi_calls.append(args[1])
                    if args[1] == built_id:
                        raise box.PodmanRefused('already removed', 1)
                    return box.HostResult(0, b'', b'')
                return super().podman(args, **kwargs)

        host = FailingConfinementHost(self.tmp, specs=[test_images.userspace_files()])
        lock = test_images.userspace_lock()
        stderr_buf = io.StringIO()
        with mock.patch.object(sys, 'stderr', stderr_buf):
            with self.assertRaisesRegex(box.PodmanRefused, 'post-build confinement failed'):
                test_images.build_image('userspace', host=host, directory=self.directory, lock=lock)
        self.assertEqual(len(rmi_calls), 2)
        self.assertTrue(rmi_calls[0].startswith('localhost/oc-dashboard-userspace:build-'))
        self.assertEqual(rmi_calls[1], built_id)
        self.assertIn(built_id, stderr_buf.getvalue())
        self.assertEqual(list(self.directory.rglob('*.iid')), [])

        # Nonzero `rmi` status also retains failed cleanup target on Created.
        created = images.Created(types.SimpleNamespace(podman=lambda _a, timeout=0: box.HostResult(1, b'', b'in use')))
        created.cleanup_targets.append(built_id)
        created.remove()
        self.assertEqual(created.cleanup_targets, [built_id])
        self.assertEqual(created.failed_cleanup, [built_id])

        # Plain exception without cleanup_targets leaves cleanup_targets empty and propagates cleanly.
        class PlainFailHost(test_images.FakeHost):
            def podman(self, args, **kwargs):
                if args[0] == 'build':
                    pathlib.Path(args[args.index('--iidfile') + 1]).write_text(built_id + '\n', encoding='ascii')
                    raise box.PodmanRefused('plain build error', 1)
                return super().podman(args, **kwargs)

        host2 = PlainFailHost(self.tmp, specs=[test_images.userspace_files()])
        with self.assertRaisesRegex(box.PodmanRefused, 'plain build error'):
            test_images.build_image('userspace', host=host2, directory=self.directory, lock=lock)
        self.assertEqual(list(self.directory.rglob('*.iid')), [])

    def test_rewrite_build_netns_argv_enforces_single_match_and_split_form(self):
        key = '/proc/4242/ns/net'
        eq_out = box.rewrite_build_netns_argv(('/usr/bin/podman', 'build', f'--network=ns:{key}'), key, 11)
        self.assertEqual(eq_out, ('/usr/bin/podman', 'build', '--network=ns:/proc/self/fd/11'))
        split_out = box.rewrite_build_netns_argv(('/usr/bin/podman', 'build', '--network', f'ns:{key}'), key, 12)
        self.assertEqual(split_out, ('/usr/bin/podman', 'build', '--network', 'ns:/proc/self/fd/12'))
        with self.assertRaisesRegex(box.PodmanRefused, 'could not be bound'):
            box.rewrite_build_netns_argv(('/usr/bin/podman', 'build', '--network=none'), key, 11)
        with self.assertRaisesRegex(box.PodmanRefused, 'could not be bound'):
            box.rewrite_build_netns_argv(
                ('/usr/bin/podman', 'build', f'--network=ns:{key}', '--network', f'ns:{key}'), key, 11
            )

    def test_build_nonzero_exit_propagates_host_result_receipt_even_without_tag_inspect(self):
        built_id = '99' * 32
        lock = test_images.userspace_lock()

        for with_receipt in (False, True):
            rmi_calls = []

            class NonzeroBuildHost(test_images.FakeHost):
                def podman(self, args, **kwargs):
                    if args[0] == 'build':
                        tag = args[args.index('--tag') + 1]
                        receipt = (tag, built_id) if with_receipt else ()
                        return box.HostResult(124, b'', b'timed out', receipt)
                    if args[0] == 'image' and len(args) > 1 and args[1] == 'inspect':
                        return box.HostResult(1, b'', b'not found')
                    if args[0] == 'rmi':
                        rmi_calls.append(args[1])
                        return box.HostResult(0, b'', b'')
                    return super().podman(args, **kwargs)

            host = NonzeroBuildHost(self.tmp, specs=[test_images.userspace_files()])
            with self.assertRaisesRegex(images.CheckError, 'podman build of the userspace image'):
                test_images.build_image('userspace', host=host, directory=self.directory, lock=lock)
            self.assertTrue(any(t.startswith('localhost/oc-dashboard-userspace:build-') for t in rmi_calls))
            if with_receipt:
                self.assertIn(built_id, rmi_calls)
            else:
                self.assertEqual(len(rmi_calls), 1)


class BuildOneIIDCustodyTests(guard_tests.Base):
    """End-to-end build_one + real box.HostRunner custody and receipt preservation regressions."""

    def setUp(self):
        super().setUp()
        images.SEEN_IMAGE_IDS.clear()
        self.addCleanup(images.SEEN_IMAGE_IDS.clear)
        self.persistent = box.default_persistent() + '/build/image-r12'
        self.context = pathlib.Path(self.persistent + '/context')
        self.containerfile = pathlib.Path(self.persistent + '.Containerfile')
        os.makedirs(self.context, mode=0o700, exist_ok=True)
        self.containerfile.write_text('FROM scratch\n', encoding='ascii')
        self.lock = images.read_images_lock()

    def test_build_one_preserves_preexisting_iidfile_on_guard_refusal_and_retires_verified_one(self):
        token = 'aabbccddeeff'
        preexisting = self.context / f'build-{token}.iid'
        preexisting.write_text('preexisting-sentinel\n', encoding='ascii')
        host = box.HostRunner()
        created = images.Created(host)
        with mock.patch.object(images.secrets, 'token_hex', return_value=token):
            with self.assertRaisesRegex(box.PodmanRefused, 'already exists before podman build'):
                images.build_one('userspace', host, context=self.context, containerfile=self.containerfile,
                                 lock=self.lock, playwright_lock=None, created=created)
        self.assertTrue(preexisting.exists())
        self.assertEqual(preexisting.read_text(encoding='ascii'), 'preexisting-sentinel\n')

        # Normal verified build through build_one + real HostRunner retires its own attempt IID file.
        good_token = '112233445566'
        good_id = 'ab' * 32
        with open(self.iid, 'w', encoding='ascii') as stream:
            stream.write(good_id + '\n')
        self.answer(good_id + '\n')
        with mock.patch.object(images.secrets, 'token_hex', return_value=good_token):
            ident, _tag = images.build_one('userspace', host, context=self.context, containerfile=self.containerfile,
                                           lock=self.lock, playwright_lock=None, created=created)
        self.assertEqual(ident, good_id)
        self.assertFalse((self.context / f'build-{good_token}.iid').exists())

    def test_build_one_preserves_unproven_hardlinked_iidfile_on_custody_refusal(self):
        token = '223344556677'
        hardlinked_id = 'cd' * 32
        iid_path = self.context / f'build-{token}.iid'
        with open(self.iid, 'w', encoding='ascii') as stream:
            stream.write(hardlinked_id + '\n')
        self.answer('', rc=1)
        host = box.HostRunner()
        created = images.Created(host)
        real_fstat = os.fstat

        def fake_hardlinked_fstat(fd):
            st = real_fstat(fd)
            if stat.S_ISREG(st.st_mode) and st.st_size == len(hardlinked_id) + 1:
                fields = list(st)
                fields[stat.ST_NLINK] = 2
                return os.stat_result(fields)
            return st

        with (
            mock.patch.object(images.secrets, 'token_hex', return_value=token),
            mock.patch.object(os, 'fstat', side_effect=fake_hardlinked_fstat),
        ):
            with self.assertRaisesRegex(images.CheckError, 'podman build of the userspace image'):
                images.build_one('userspace', host, context=self.context, containerfile=self.containerfile,
                                 lock=self.lock, playwright_lock=None, created=created)
        self.assertTrue(iid_path.exists())
        self.assertEqual(len(created.cleanup_targets), 1)
        self.assertNotIn(hardlinked_id, created.cleanup_targets)

    def test_iid_fstat_and_read_errors_preserve_known_tag_and_primary_exception(self):
        import selectors
        real_fstat = os.fstat
        real_read = os.read
        context_dir = self.context

        # 1. os.fstat(dir_fd) OSError inside _read_iidfile during confirm_plan (nonzero build) still records tag.
        tag_a = 'localhost/oc-dashboard-userspace:build-aaaaaaaaaaaa'
        iid_a = str(context_dir / 'build-aaaaaaaaaaaa.iid')
        cmd_a = box.host_command([
            box.PODMAN, 'build', '--pull=never', '--network=none',
            '--tag', tag_a, '--file', str(self.containerfile), '--iidfile', iid_a, str(context_dir),
        ], wrapper=False)
        proc_a = box.spawn(cmd_a)
        proc_a.wait(timeout=10)
        pathlib.Path(iid_a).write_text(('ef' * 32) + '\n', encoding='ascii')
        fstat_calls = [0]

        def fail_first_fstat(fd):
            fstat_calls[0] += 1
            if fstat_calls[0] == 1:
                raise OSError('dir fstat failed')
            return real_fstat(fd)

        with mock.patch.object(os, 'fstat', side_effect=fail_first_fstat):
            targets_a = box.confirm_plan(proc_a.guard_plan, 1, b'')
        self.assertEqual(targets_a, (tag_a,))
        box.guard_command(box.host_command([box.PODMAN, 'rmi', tag_a], wrapper=False))
        self.assertTrue(pathlib.Path(iid_a).exists())

        # 2. os.fstat(fd) OSError inside _read_verified_iid during run_command KeyboardInterrupt unwinding
        #    preserves KeyboardInterrupt, records known tag, and preserves the unverified IID file.
        tag_b = 'localhost/oc-dashboard-userspace:build-bbbbbbbbbbbb'
        iid_b = str(context_dir / 'build-bbbbbbbbbbbb.iid')
        cmd_b = box.host_command([
            box.PODMAN, 'build', '--pull=never', '--network=none',
            '--tag', tag_b, '--file', str(self.containerfile), '--iidfile', iid_b, str(context_dir),
        ], wrapper=False)
        real_select = selectors.PollSelector.select
        interrupted_b = [False]

        def interrupt_select_b(self_sel, timeout=None):
            if not interrupted_b[0]:
                interrupted_b[0] = True
                pathlib.Path(iid_b).write_text(('12' * 32) + '\n', encoding='ascii')
                raise KeyboardInterrupt('operator cancel')
            return real_select(self_sel, timeout)

        fstat_calls_b = [0]

        def fail_file_fstat(fd):
            st = real_fstat(fd)
            if stat.S_ISREG(st.st_mode) and st.st_size == 65:
                fstat_calls_b[0] += 1
                raise OSError('file fstat failed')
            return st

        with (
            mock.patch.object(selectors.PollSelector, 'select', new=interrupt_select_b),
            mock.patch.object(os, 'fstat', side_effect=fail_file_fstat),
        ):
            with self.assertRaises(KeyboardInterrupt) as cm_b:
                box.run_command(cmd_b, timeout=10)
        self.assertGreaterEqual(fstat_calls_b[0], 1)
        self.assertEqual(getattr(cm_b.exception, 'cleanup_targets', ()), (tag_b,))
        box.guard_command(box.host_command([box.PODMAN, 'rmi', tag_b], wrapper=False))
        self.assertTrue(pathlib.Path(iid_b).exists())

        # 3. os.read(fd) OSError after custody verification still preserves KeyboardInterrupt, records tag,
        #    and retires the positively verified attempt IID file.
        tag_c = 'localhost/oc-dashboard-userspace:build-cccccccccccc'
        iid_c = str(context_dir / 'build-cccccccccccc.iid')
        cmd_c = box.host_command([
            box.PODMAN, 'build', '--pull=never', '--network=none',
            '--tag', tag_c, '--file', str(self.containerfile), '--iidfile', iid_c, str(context_dir),
        ], wrapper=False)
        interrupted_c = [False]

        def interrupt_select_c(self_sel, timeout=None):
            if not interrupted_c[0]:
                interrupted_c[0] = True
                pathlib.Path(iid_c).write_text(('34' * 32) + '\n', encoding='ascii')
                raise KeyboardInterrupt('operator cancel c')
            return real_select(self_sel, timeout)

        def fail_iid_read(fd, n):
            if n == 200:
                raise OSError('iid read failed')
            return real_read(fd, n)

        with (
            mock.patch.object(selectors.PollSelector, 'select', new=interrupt_select_c),
            mock.patch.object(os, 'read', side_effect=fail_iid_read),
        ):
            with self.assertRaises(KeyboardInterrupt) as cm_c:
                box.run_command(cmd_c, timeout=10)
        self.assertEqual(getattr(cm_c.exception, 'cleanup_targets', ()), (tag_c,))
        box.guard_command(box.host_command([box.PODMAN, 'rmi', tag_c], wrapper=False))
        self.assertFalse(pathlib.Path(iid_c).exists())

    def test_iid_dir_and_file_close_errors_preserve_known_tag_and_primary_exception(self):
        import selectors
        real_close = os.close
        real_open = os.open
        real_select = selectors.PollSelector.select
        context_dir = self.context

        # 1. os.close(dir_fd) OSError in _read_iidfile during confirm_plan (nonzero build) must not
        #    override return or stop known tag (or verified ID) from reaching cleanup custody.
        tag_a = 'localhost/oc-dashboard-userspace:build-dddddddddddd'
        iid_a = str(context_dir / 'build-dddddddddddd.iid')
        valid_id = '56' * 32
        cmd_a = box.host_command([
            box.PODMAN, 'build', '--pull=never', '--network=none',
            '--tag', tag_a, '--file', str(self.containerfile), '--iidfile', iid_a, str(context_dir),
        ], wrapper=False)
        proc_a = box.spawn(cmd_a)
        proc_a.wait(timeout=10)
        pathlib.Path(iid_a).write_text(valid_id + '\n', encoding='ascii')
        opened_dir_fds = set()

        def track_dir_open(path, flags, *args, **kwargs):
            fd = real_open(path, flags, *args, **kwargs)
            if flags & os.O_DIRECTORY:
                opened_dir_fds.add(fd)
            return fd

        def fail_dir_close(fd):
            real_close(fd)
            if fd in opened_dir_fds:
                opened_dir_fds.discard(fd)
                raise OSError('dir close failed')

        with (
            mock.patch.object(os, 'open', side_effect=track_dir_open),
            mock.patch.object(os, 'close', side_effect=fail_dir_close),
        ):
            targets_a = box.confirm_plan(proc_a.guard_plan, 1, b'')
        self.assertEqual(targets_a, (tag_a, valid_id))
        box.guard_command(box.host_command([box.PODMAN, 'rmi', tag_a], wrapper=False))
        box.guard_command(box.host_command([box.PODMAN, 'rmi', valid_id], wrapper=False))

        # 2. os.close(dir_fd) and os.close(fd) OSErrors while run_command unwinds KeyboardInterrupt
        #    must preserve KeyboardInterrupt and still record the known temporary tag.
        tag_b = 'localhost/oc-dashboard-userspace:build-eeeeeeeeeeee'
        iid_b = str(context_dir / 'build-eeeeeeeeeeee.iid')
        valid_id_b = '78' * 32
        cmd_b = box.host_command([
            box.PODMAN, 'build', '--pull=never', '--network=none',
            '--tag', tag_b, '--file', str(self.containerfile), '--iidfile', iid_b, str(context_dir),
        ], wrapper=False)
        interrupted = [False]

        def interrupt_select(self_sel, timeout=None):
            if not interrupted[0]:
                interrupted[0] = True
                pathlib.Path(iid_b).write_text(valid_id_b + '\n', encoding='ascii')
                raise KeyboardInterrupt('operator cancel close')
            return real_select(self_sel, timeout)

        tracked_fds = set()

        def track_iid_opens(path, flags, *args, **kwargs):
            fd = real_open(path, flags, *args, **kwargs)
            if interrupted[0] and ((flags & os.O_DIRECTORY) or path == 'build-eeeeeeeeeeee.iid'):
                tracked_fds.add(fd)
            return fd

        def fail_tracked_close(fd):
            real_close(fd)
            if fd in tracked_fds:
                tracked_fds.discard(fd)
                raise OSError('fd close failed')

        with (
            mock.patch.object(selectors.PollSelector, 'select', new=interrupt_select),
            mock.patch.object(os, 'open', side_effect=track_iid_opens),
            mock.patch.object(os, 'close', side_effect=fail_tracked_close),
        ):
            with self.assertRaises(KeyboardInterrupt) as cm_b:
                box.run_command(cmd_b, timeout=10)
        self.assertEqual(getattr(cm_b.exception, 'cleanup_targets', ()), (tag_b, valid_id_b))
        box.guard_command(box.host_command([box.PODMAN, 'rmi', tag_b], wrapper=False))
        box.guard_command(box.host_command([box.PODMAN, 'rmi', valid_id_b], wrapper=False))

    def test_own_container_rejects_option_like_start_target(self):
        argv = [box.PODMAN, 'start', '--', '-not-a-container']
        with self.assertRaisesRegex(box.PodmanRefused, 'is not a container name or ID'):
            box.host_command(argv, wrapper=False)


class GeneratorCacheProducerTests(unittest.TestCase):
    """Offline tests for confined generator archive acquisition, packument/ECDSA/7d-age verification, and atomic handover."""

    def setUp(self):
        self.scratch = self.enterContext(Scratch())
        self.base = pathlib.Path(self.scratch.base)
        self.now_utc = datetime.datetime(2026, 12, 24, 12, 0, 0, tzinfo=datetime.timezone.utc)
        self.old_published = '2026-12-10T00:00:00.000Z'

    def _make_specs_and_payloads(self):
        data_a = b'synthetic-sv-tarball-payload-171'
        data_b = b'synthetic-sv-utils-tarball-payload-114'
        specs = (
            egress.GeneratorTarballSpec(
                name='sv',
                version='1.7.1',
                leaf_name='sv-1.7.1.tgz',
                packument_name='sv-packument.json',
                size=len(data_a),
                sha256=hashlib.sha256(data_a).hexdigest(),
                sri=egress._sri_sha512(data_a),
                url='https://registry.npmjs.org/sv/-/sv-1.7.1.tgz',
            ),
            egress.GeneratorTarballSpec(
                name='@sveltejs/sv-utils',
                version='1.1.4',
                leaf_name='sv-utils-1.1.4.tgz',
                packument_name='sv-utils-packument.json',
                size=len(data_b),
                sha256=hashlib.sha256(data_b).hexdigest(),
                sri=egress._sri_sha512(data_b),
                url='https://registry.npmjs.org/@sveltejs/sv-utils/-/sv-utils-1.1.4.tgz',
            ),
        )
        return specs, {'sv-1.7.1.tgz': data_a, 'sv-utils-1.1.4.tgz': data_b}

    def _write_policy(self, *, keys=None, raw_bytes=None):
        from tools.dashboard.tests import lock_review_support as lrs
        path = self.base / 'review-policy.json'
        if raw_bytes is not None:
            path.write_bytes(raw_bytes)
        else:
            path.write_text(json.dumps(lrs.make_policy(keys=keys)), encoding='utf-8')
        os.chmod(path, 0o600)
        return path

    def _make_packument(self, spec, *, published=None, sign_d=None, keyid=None, sig_override=None,
                        extra_vdoc=None, name_override=None, tarball_override=None, integrity_override=None):
        from tools.dashboard.tests import lock_review_support as lrs
        pub = self.old_published if published is None else published
        kid = lrs.TEST_KEYID if keyid is None else keyid
        d_val = lrs.TEST_D if sign_d is None else sign_d
        msg = f'{spec.name}@{spec.version}:{spec.sri}'.encode('utf-8')
        sig_b64 = base64.b64encode(lrs.sign(msg, d=d_val)).decode('ascii') if sig_override is None else sig_override
        vdoc = {
            'name': spec.name,
            'version': spec.version,
            'dist': {
                'tarball': spec.url if tarball_override is None else tarball_override,
                'integrity': spec.sri if integrity_override is None else integrity_override,
                'signatures': [{'keyid': kid, 'sig': sig_b64}],
            },
        }
        if extra_vdoc:
            vdoc.update(extra_vdoc)
        doc = {
            'name': spec.name if name_override is None else name_override,
            'versions': {spec.version: vdoc},
            'time': {spec.version: pub},
        }
        return json.dumps(doc).encode('utf-8')

    @contextlib.contextmanager
    def _legacy_py314_interpreter_guard(self):
        """Allow main-interpreter tests to run on Python < 3.14 while keeping negative tests intact."""
        if sys.version_info >= (3, 14):
            yield
            return
        fake_mod = types.SimpleNamespace(get_current=lambda: 'main', get_main=lambda: 'main')
        with mock.patch.object(egress, '_load_concurrent_interpreters', return_value=fake_mod):
            yield

    def _make_persistent(self):
        root = self.base / 'persistent'
        root.mkdir(mode=0o700)
        os.chmod(root, 0o700)
        return root

    def _make_base_seccomp(self):
        p = self.base / 'base-seccomp.json'
        p.write_text(json.dumps({'defaultAction': 'SCMP_ACT_ERRNO', 'syscalls': []}), encoding='utf-8')
        os.chmod(p, 0o600)
        return p

    def test_pins_match_generate_py_and_fetcher_sha256_matches_file(self):
        from tools.dashboard import generate
        self.assertEqual(box.GENERATOR_FETCH_SHA256, egress.GENERATOR_FETCH_SHA256)
        actual = hashlib.sha256(egress.GENERATOR_FETCH_SOURCE.read_bytes()).hexdigest()
        self.assertEqual(actual, egress.GENERATOR_FETCH_SHA256)
        self.assertEqual(len(egress.GENERATOR_TARBALL_SPECS), len(generate.TARBALLS))
        for spec, raw in zip(egress.GENERATOR_TARBALL_SPECS, generate.TARBALLS):
            self.assertEqual(spec.name, raw['name'])
            self.assertEqual(spec.version, raw['version'])
            self.assertEqual(spec.leaf_name, raw['file'])
            self.assertEqual(spec.size, raw['size'])
            self.assertEqual(spec.sha256, raw['sha256'])
            self.assertEqual(spec.sri, raw['sri'])
            self.assertEqual(spec.url, raw['url'])
        with mock.patch.object(generate, 'TARBALLS', ({'name': 'evil-pkg'},)):
            with self.assertRaisesRegex(ValueError, 'unexpected generator tarball pin'):
                egress._load_generator_tarball_specs()

    def test_stage_generator_fetch_verifies_pin_and_writes_file(self):
        target = self.base / 'stage-fetch'
        target.mkdir(mode=0o700)
        staged = egress.stage_generator_fetch(target)
        self.assertEqual(staged, target / 'fetch.mjs')
        self.assertEqual(staged.read_bytes(), egress.GENERATOR_FETCH_SOURCE.read_bytes())
        target_bad = self.base / 'stage-fetch-bad'
        target_bad.mkdir(mode=0o700)
        with self.assertRaisesRegex(ValueError, 'hash mismatch'):
            egress.stage_generator_fetch(target_bad, expected_sha256='0' * 64)

    def test_verify_generator_scratch_census_and_integrity_checks(self):
        specs, payloads = self._make_specs_and_payloads()
        sdir = self.base / 'acq-scratch'
        sdir.mkdir(mode=0o700)
        os.chmod(sdir, 0o700)
        for spec in specs:
            (sdir / spec.leaf_name).write_bytes(payloads[spec.leaf_name])
            (sdir / spec.packument_name).write_bytes(self._make_packument(spec))
        tarballs, packuments = egress.verify_generator_scratch(sdir, specs=specs)
        self.assertEqual(tarballs, payloads)
        self.assertEqual(set(packuments), set(payloads))

        # Extra stray file refused
        stray = sdir / 'unexpected.txt'
        stray.write_bytes(b'x')
        with self.assertRaisesRegex(ValueError, 'unexpected or missing'):
            egress.verify_generator_scratch(sdir, specs=specs)
        stray.unlink()

        # Hardlink refused
        hl = self.base / 'hl-target'
        os.link(sdir / specs[0].leaf_name, hl)
        with self.assertRaisesRegex(ValueError, 'single-link regular file'):
            egress.verify_generator_scratch(sdir, specs=specs)
        hl.unlink()

        # Wrong mode on scratch dir refused
        os.chmod(sdir, 0o755)
        with self.assertRaisesRegex(ValueError, 'mode-0700'):
            egress.verify_generator_scratch(sdir, specs=specs)
        os.chmod(sdir, 0o700)

        # Size mismatch, SRI mismatch, SHA-256 mismatch
        orig = payloads[specs[0].leaf_name]
        (sdir / specs[0].leaf_name).write_bytes(orig + b'x')
        with self.assertRaisesRegex(ValueError, 'size .* does not match'):
            egress.verify_generator_scratch(sdir, specs=specs)
        (sdir / specs[0].leaf_name).write_bytes(b'Z' * len(orig))
        with self.assertRaisesRegex(ValueError, 'sha512 integrity differs'):
            egress.verify_generator_scratch(sdir, specs=specs)
        bad_sha_spec = dataclasses.replace(specs[0], sha256='0' * 64)
        (sdir / specs[0].leaf_name).write_bytes(orig)
        with self.assertRaisesRegex(ValueError, 'sha256 digest differs'):
            egress.verify_generator_scratch(sdir, specs=(bad_sha_spec, specs[1]))

        # Oversize cap and short/blocking stream checks
        sfd = os.open(sdir, egress._DIR_OPEN_FLAGS)
        try:
            with self.assertRaisesRegex(ValueError, 'exceeds 4 byte cap'):
                egress._read_bounded_regular_at(sfd, specs[0].leaf_name, 4)
            with mock.patch.object(egress, '_read_bounded_stream', return_value=b'x' * (len(orig) + 2)):
                with self.assertRaisesRegex(ValueError, 'exceeded .* while reading'):
                    egress._read_bounded_regular_at(sfd, specs[0].leaf_name, len(orig))
            class _BlockStream:
                def __enter__(self): return self
                def __exit__(self, *a): return False
                def read(self, _n): return None
            with mock.patch.object(os, 'fdopen', return_value=_BlockStream()):
                with self.assertRaises(BlockingIOError):
                    egress._read_bounded_stream(99, 10)
            # Loop exits cleanly when len(data) reaches limit
            tfd = os.open(specs[0].leaf_name, egress._FILE_OPEN_FLAGS, dir_fd=sfd)
            try:
                self.assertEqual(len(egress._read_bounded_stream(tfd, 4)), 4)
            finally:
                os.close(tfd)
            os.chmod(sdir / specs[0].leaf_name, 0o644)
            with self.assertRaisesRegex(ValueError, 'must have mode 0600'):
                egress._read_bounded_regular_at(sfd, specs[0].leaf_name, 1024, exact_mode=0o600)
        finally:
            os.close(sfd)

    def test_verify_generator_packuments_ecdsa_age_scripts_and_strict_json(self):
        from tools.dashboard.tests import lock_review_support as lrs
        specs, _ = self._make_specs_and_payloads()
        policy = self._write_policy()
        packs = {spec.leaf_name: self._make_packument(spec) for spec in specs}
        summary = egress.verify_generator_packuments(packs, policy_path=policy, now_utc=self.now_utc, specs=specs)
        self.assertEqual(summary.min_age_days, 7)
        self.assertEqual(summary.cutoff_utc, '2026-12-17T12:00:00Z')
        self.assertEqual(summary.leaves['sv-1.7.1.tgz'].verified_keyids, (lrs.TEST_KEYID,))

        # Non-UTC clock refused; wrong packument key set refused
        with self.assertRaisesRegex(ValueError, 'exact pinned generator set'):
            egress.verify_generator_packuments({'sv-1.7.1.tgz': packs['sv-1.7.1.tgz']}, policy_path=policy, now_utc=self.now_utc, specs=specs)
        with self.assertRaisesRegex(ValueError, 'timezone-aware UTC'):
            egress.verify_generator_packuments(packs, policy_path=policy, now_utc=datetime.datetime(2026, 12, 24, 12, 0), specs=specs)

        # Invalid policy refused
        bad_pol = self._write_policy(raw_bytes=b'{"schema":1,"registry_keys":[]}')
        with self.assertRaisesRegex(ValueError, 'review-policy.json failed'):
            egress.verify_generator_packuments(packs, policy_path=bad_pol, now_utc=self.now_utc, specs=specs)
        policy = self._write_policy()

        # Strict JSON: duplicate keys, NaN constant, non-object top-level
        dup_packs = dict(packs)
        dup_packs['sv-1.7.1.tgz'] = b'{"name":"sv","name":"sv"}'
        with self.assertRaisesRegex(ValueError, 'duplicate JSON key'):
            egress.verify_generator_packuments(dup_packs, policy_path=policy, now_utc=self.now_utc, specs=specs)
        nan_packs = dict(packs)
        nan_packs['sv-1.7.1.tgz'] = b'{"name":NaN}'
        with self.assertRaisesRegex(ValueError, 'non-standard JSON constant'):
            egress.verify_generator_packuments(nan_packs, policy_path=policy, now_utc=self.now_utc, specs=specs)
        arr_packs = dict(packs)
        arr_packs['sv-1.7.1.tgz'] = b'[]'
        with self.assertRaisesRegex(ValueError, 'must be an object'):
            egress.verify_generator_packuments(arr_packs, policy_path=policy, now_utc=self.now_utc, specs=specs)

        # Packument field mismatches
        for label_re, kw in (
            ('packument name .* disagrees', {'name_override': 'other'}),
            ('dist.tarball differs', {'tarball_override': 'https://evil.example/sv.tgz'}),
            ('dist.integrity differs', {'integrity_override': 'sha512-' + 'A' * 86 + '=='}),
            ('install script present', {'extra_vdoc': {'scripts': {'postinstall': 'echo pwn'}}}),
            ('forbidden lifecycle script', {'extra_vdoc': {'scripts': {'preprepare': 'echo x'}}}),
            ('scripts must be a JSON object', {'extra_vdoc': {'scripts': ['bad']}}),
            ('bundled dependencies', {'extra_vdoc': {'bundledDependencies': ['foo']}}),
            ('missing publish timestamp', {'published': 123}),
            ('unparseable publish timestamp', {'published': 'not-a-date'}),
            ('in the future', {'published': '2026-12-25T00:00:00.000Z'}),
            ('younger than 7 days', {'published': '2026-12-20T00:00:00.000Z'}),
            ('unknown registry signing keyid', {'keyid': lrs.OTHER_KEYID}),
            ('invalid base64 signature', {'sig_override': '!!!not-b64!!!'}),
            ('ECDSA signature .* failed', {'sign_d': lrs.OTHER_D}),
        ):
            mut = dict(packs)
            mut['sv-1.7.1.tgz'] = self._make_packument(specs[0], **kw)
            with self.subTest(case=label_re):
                with self.assertRaisesRegex(ValueError, label_re):
                    egress.verify_generator_packuments(mut, policy_path=policy, now_utc=self.now_utc, specs=specs)

        # Missing signatures, non-string signature entry, and expired key
        no_sig = json.loads(packs['sv-1.7.1.tgz'])
        no_sig['versions']['1.7.1']['dist']['signatures'] = []
        mut = dict(packs)
        mut['sv-1.7.1.tgz'] = json.dumps(no_sig).encode('utf-8')
        with self.assertRaisesRegex(ValueError, 'missing dist.signatures'):
            egress.verify_generator_packuments(mut, policy_path=policy, now_utc=self.now_utc, specs=specs)
        bad_entry = json.loads(packs['sv-1.7.1.tgz'])
        bad_entry['versions']['1.7.1']['dist']['signatures'] = [{'keyid': 1, 'sig': 'x'}]
        mut['sv-1.7.1.tgz'] = json.dumps(bad_entry).encode('utf-8')
        with self.assertRaisesRegex(ValueError, 'string keyid and sig'):
            egress.verify_generator_packuments(mut, policy_path=policy, now_utc=self.now_utc, specs=specs)
        exp_pol = self._write_policy(keys=[lrs.key_record(expires='2025-01-29T00:00:00.000Z')])
        with self.assertRaisesRegex(ValueError, 'expired before publication'):
            egress.verify_generator_packuments(packs, policy_path=exp_pol, now_utc=self.now_utc, specs=specs)
        # Valid key with future expiry and benign non-lifecycle scripts passes
        future_exp_pol = self._write_policy(keys=[lrs.key_record(expires='2027-01-01T00:00:00.000Z')])
        benign_packs = dict(packs)
        benign_packs['sv-1.7.1.tgz'] = self._make_packument(specs[0], extra_vdoc={'scripts': {'test': 'vitest'}})
        ok_summary = egress.verify_generator_packuments(benign_packs, policy_path=future_exp_pol, now_utc=self.now_utc, specs=specs)
        self.assertEqual(ok_summary.leaves['sv-1.7.1.tgz'].verified_keyids, (lrs.TEST_KEYID,))

    def test_publish_and_acquire_generator_cache_atomic_handover_and_failures(self):
        specs, payloads = self._make_specs_and_payloads()
        policy = self._write_policy()
        packs = {spec.leaf_name: self._make_packument(spec) for spec in specs}
        summary = egress.verify_generator_packuments(packs, policy_path=policy, now_utc=self.now_utc, specs=specs)
        persistent = self._make_persistent()
        sid = 'a' * 32

        with self._legacy_py314_interpreter_guard():
            # Validation failures
            for msg_re, bad_payloads, bad_summary, bad_opts in (
                ('32-hex', payloads, summary, egress.GeneratorCachePublishOptions(session_id='bad', specs=specs)),
                ('64-hex', payloads, summary, egress.GeneratorCachePublishOptions(session_id=sid, audit_digest='bad', specs=specs)),
                ('policy_sha256', payloads, dataclasses.replace(summary, policy_sha256='bad'), egress.GeneratorCachePublishOptions(session_id=sid, specs=specs)),
                ('exact pinned leaf set', {'sv-1.7.1.tgz': payloads['sv-1.7.1.tgz']}, summary, egress.GeneratorCachePublishOptions(session_id=sid, specs=specs)),
                ('packument verification summary', payloads, dataclasses.replace(summary, leaves=types.MappingProxyType({})), egress.GeneratorCachePublishOptions(session_id=sid, specs=specs)),
                ('payload does not match', {'sv-1.7.1.tgz': b'bad', 'sv-utils-1.1.4.tgz': payloads['sv-utils-1.1.4.tgz']}, summary, egress.GeneratorCachePublishOptions(session_id=sid, specs=specs)),
                ('missing published_at', payloads, dataclasses.replace(summary, leaves=types.MappingProxyType({'sv-1.7.1.tgz': egress.VerifiedPackumentLeaf('', ()), 'sv-utils-1.1.4.tgz': summary.leaves['sv-utils-1.1.4.tgz']})), egress.GeneratorCachePublishOptions(session_id=sid, specs=specs)),
            ):
                with self.subTest(case=msg_re):
                    with self.assertRaisesRegex(ValueError, msg_re):
                        egress.publish_generator_cache(persistent, bad_payloads, bad_summary, bad_opts)

            # Relative and non-0700 persistent paths refused
            with self.assertRaisesRegex(ValueError, 'absolute path'):
                egress._open_private_root_dir(pathlib.Path('relative/path'))
            bad_root = self.base / 'bad-mode-root'
            bad_root.mkdir(mode=0o755)
            os.chmod(bad_root, 0o755)
            with self.assertRaisesRegex(ValueError, 'mode-0700'):
                egress._open_private_root_dir(bad_root)

            # Atomic failure during staging leaves no generator-cache/ and cleans sibling stage dir
            with mock.patch.object(os, 'rename', side_effect=OSError('rename boom')):
                with self.assertRaises(OSError):
                    egress.publish_generator_cache(
                        persistent, payloads, summary,
                        egress.GeneratorCachePublishOptions(session_id=sid, specs=specs),
                    )
            self.assertFalse((persistent / egress.GENERATOR_CACHE_DIRNAME).exists())
            self.assertEqual([n for n in os.listdir(persistent) if '.stage.' in n], [])

            # Failure opening stage_fd cleans up empty stage dir
            real_open = os.open
            def fail_stage_open(path, flags, *args, **kwargs):
                if isinstance(path, str) and '.stage.' in path:
                    raise OSError('stage open boom')
                return real_open(path, flags, *args, **kwargs)
            with mock.patch.object(os, 'open', side_effect=fail_stage_open):
                with self.assertRaises(OSError):
                    egress.publish_generator_cache(
                        persistent, payloads, summary,
                        egress.GeneratorCachePublishOptions(session_id=sid, specs=specs),
                    )
            self.assertEqual([n for n in os.listdir(persistent) if '.stage.' in n], [])

            # Failure writing file inside stage unlinks partial file
            with mock.patch.object(os, 'fsync', side_effect=OSError('disk full')):
                with self.assertRaises(OSError):
                    egress.publish_generator_cache(
                        persistent, payloads, summary,
                        egress.GeneratorCachePublishOptions(session_id=sid, specs=specs),
                    )
            self.assertFalse((persistent / egress.GENERATOR_CACHE_DIRNAME).exists())

            # Successful atomic publish
            receipt = egress.publish_generator_cache(
                persistent, payloads, summary,
                egress.GeneratorCachePublishOptions(
                    session_id=sid,
                    audit_digest='b' * 64,
                    acquired_at='2026-12-24T12:00:00Z',
                    refuse_in_sandbox=box.refuse_in_sandbox,
                    specs=specs,
                ),
            )
            self.assertEqual(receipt.cache_dir, persistent / egress.GENERATOR_CACHE_DIRNAME)
            ev = json.loads(receipt.evidence_path.read_text(encoding='utf-8'))
            self.assertEqual(ev['schema_version'], 2)
            self.assertEqual(ev['policy_sha256'], summary.policy_sha256)
            self.assertEqual(ev['min_age_days'], 7)
            self.assertEqual(len(ev['entries']), 2)

            # Re-publishing onto valid same-pin cache succeeds in place without mutating leaves
            receipt2 = egress.publish_generator_cache(
                persistent, payloads, summary,
                egress.GeneratorCachePublishOptions(session_id=sid, specs=specs),
            )
            self.assertEqual(receipt2.pair_digest, receipt.pair_digest)

            # Evidence os.replace failure unlinks tmp file
            with mock.patch.object(os, 'replace', side_effect=OSError('replace boom')):
                with self.assertRaises(OSError):
                    egress.publish_generator_cache(
                        persistent, payloads, summary,
                        egress.GeneratorCachePublishOptions(session_id=sid, specs=specs),
                    )
            self.assertEqual([n for n in os.listdir(persistent) if '.tmp.' in n], [])

            # Damaged existing cache refused without repair
            (persistent / egress.GENERATOR_CACHE_DIRNAME / 'extra').write_bytes(b'bad')
            with self.assertRaisesRegex(ValueError, 'inspect and remove'):
                egress.publish_generator_cache(
                    persistent, payloads, summary,
                    egress.GeneratorCachePublishOptions(session_id=sid, specs=specs),
                )
            (persistent / egress.GENERATOR_CACHE_DIRNAME / 'extra').unlink()

            # Lock contention (EWOULDBLOCK) and lock identity/hardlink checks
            lock_path = persistent / egress.GENERATOR_CACHE_LOCK_FILENAME
            lfd = os.open(lock_path, os.O_RDWR | os.O_CREAT, 0o600)
            try:
                fcntl.flock(lfd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                with self.assertRaisesRegex(ValueError, 'already in progress'):
                    egress.publish_generator_cache(
                        persistent, payloads, summary,
                        egress.GeneratorCachePublishOptions(session_id=sid, specs=specs),
                    )
            finally:
                os.close(lfd)

            rfd = egress._open_private_root_dir(persistent)
            try:
                with mock.patch.object(fcntl, 'flock', side_effect=OSError(errno.EINVAL, 'einval')):
                    with self.assertRaises(OSError):
                        with egress._generator_cache_lock(rfd):
                            pass
                hl = self.base / 'lock-hl'
                os.link(lock_path, hl)
                try:
                    with self.assertRaisesRegex(ValueError, 'single-link regular file'):
                        with egress._generator_cache_lock(rfd):
                            pass
                finally:
                    hl.unlink()
                fake_stat = types.SimpleNamespace(st_dev=0, st_ino=0)
                with mock.patch.object(os, 'stat', return_value=fake_stat):
                    with self.assertRaisesRegex(ValueError, 'lock path changed'):
                        with egress._generator_cache_lock(rfd):
                            pass
            finally:
                os.close(rfd)

    def test_acquire_generator_cache_end_to_end_and_box_cli(self):
        from tools.dashboard import toolchain
        specs, payloads = self._make_specs_and_payloads()
        policy = self._write_policy()
        packs = {spec.leaf_name: self._make_packument(spec) for spec in specs}
        persistent = self._make_persistent()
        node_root = self.base / 'node-root'
        node_root.mkdir(mode=0o700)
        scratch_parent = self.base / 'sess-scratch'
        scratch_parent.mkdir(mode=0o700)

        class _FakeSession:
            def __init__(self, base_dir, finish_ok=True):
                self.id = 'c' * 32
                self.base = base_dir
                self.finished = False
                self._finish_ok = finish_ok
            def finish(self):
                self.finished = True
                return self._finish_ok

        def fake_run_box(spec, **kwargs):
            self.assertEqual(spec.step, box.STEP_GENERATOR_CACHE)
            self.assertEqual(spec.command, egress.generator_cache_command(box))
            work_mount = next(m for m in spec.mounts if m.dst == box.WORK_MOUNT)
            fetch_mount = next(m for m in spec.mounts if m.dst == box.GENERATOR_FETCH_MOUNT_TARGET)
            self.assertTrue((pathlib.Path(fetch_mount.src) / 'fetch.mjs').is_file())
            for item in specs:
                (pathlib.Path(work_mount.src) / item.leaf_name).write_bytes(payloads[item.leaf_name])
                (pathlib.Path(work_mount.src) / item.packument_name).write_bytes(packs[item.leaf_name])
            return 0, b'', b''

        with self._legacy_py314_interpreter_guard():
            sess = _FakeSession(persistent)
            with (
                mock.patch.object(box, 'default_persistent', return_value=str(persistent)),
                mock.patch.object(toolchain, 'persistent_dir', return_value=persistent),
                mock.patch.object(box.Session, 'start', return_value=sess),
                mock.patch.object(box, 'new_scratch', return_value=str(scratch_parent)),
                mock.patch.object(box, 'run_box', side_effect=fake_run_box),
            ):
                receipt = egress.acquire_generator_cache(
                    box, 'd' * 64, node_root,
                    egress.GeneratorCacheAcquireOptions(
                        persistent=persistent, specs=specs, policy_path=policy, now_utc=self.now_utc,
                    ),
                )
            self.assertTrue(sess.finished)
            self.assertTrue((persistent / egress.GENERATOR_CACHE_DIRNAME / 'sv-1.7.1.tgz').is_file())
            self.assertEqual(list(scratch_parent.iterdir()), [])

            # Caller-owned matching session is NOT finished by acquire_generator_cache
            caller_sess = _FakeSession(persistent)
            with (
                mock.patch.object(box, 'default_persistent', return_value=str(persistent)),
                mock.patch.object(toolchain, 'persistent_dir', return_value=persistent),
                mock.patch.object(box, 'new_scratch', return_value=str(scratch_parent)),
                mock.patch.object(box, 'run_box', side_effect=fake_run_box),
            ):
                egress.acquire_generator_cache(
                    box, 'd' * 64, node_root,
                    egress.GeneratorCacheAcquireOptions(
                        persistent=persistent, session=caller_sess, specs=specs, policy_path=policy, now_utc=self.now_utc,
                    ),
                )
            self.assertFalse(caller_sess.finished)

            # BaseException during finally teardown propagates teardown.first_stop
            class _InterruptSession(_FakeSession):
                def finish(self):
                    raise KeyboardInterrupt('teardown sigint')
            with (
                mock.patch.object(box, 'default_persistent', return_value=str(persistent)),
                mock.patch.object(toolchain, 'persistent_dir', return_value=persistent),
                mock.patch.object(box.Session, 'start', return_value=_InterruptSession(persistent)),
                mock.patch.object(box, 'new_scratch', return_value=str(scratch_parent)),
                mock.patch.object(box, 'run_box', side_effect=RuntimeError('box boom')),
            ):
                with self.assertRaisesRegex(KeyboardInterrupt, 'teardown sigint'):
                    egress.acquire_generator_cache(
                        box, 'd' * 64, node_root,
                        egress.GeneratorCacheAcquireOptions(
                            persistent=persistent, specs=specs, policy_path=policy, now_utc=self.now_utc,
                        ),
                    )

            # Non-zero box exit refuses; unconfirmed owned session finish refuses; mismatched caller session refuses
            with (
                mock.patch.object(box, 'default_persistent', return_value=str(persistent)),
                mock.patch.object(toolchain, 'persistent_dir', return_value=persistent),
                mock.patch.object(box.Session, 'start', return_value=_FakeSession(persistent)),
                mock.patch.object(box, 'new_scratch', return_value=str(scratch_parent)),
                mock.patch.object(box, 'run_box', return_value=(1, b'', b'boom')),
            ):
                with self.assertRaisesRegex(box.BoxError, 'exited 1'):
                    egress.acquire_generator_cache(
                        box, 'd' * 64, node_root,
                        egress.GeneratorCacheAcquireOptions(persistent=persistent, specs=specs, policy_path=policy, now_utc=self.now_utc),
                    )

            with (
                mock.patch.object(box, 'default_persistent', return_value=str(persistent)),
                mock.patch.object(toolchain, 'persistent_dir', return_value=persistent),
                mock.patch.object(box.Session, 'start', return_value=_FakeSession(persistent, finish_ok=False)),
                mock.patch.object(box, 'new_scratch', return_value=str(scratch_parent)),
                mock.patch.object(box, 'run_box', side_effect=fake_run_box),
            ):
                with self.assertRaisesRegex(box.BoxError, 'teardown was not confirmed'):
                    egress.acquire_generator_cache(
                        box, 'd' * 64, node_root,
                        egress.GeneratorCacheAcquireOptions(persistent=persistent, specs=specs, policy_path=policy, now_utc=self.now_utc),
                    )

            wrong_sess = _FakeSession(self.base / 'other')
            with (
                mock.patch.object(box, 'default_persistent', return_value=str(persistent)),
                mock.patch.object(toolchain, 'persistent_dir', return_value=persistent),
            ):
                with self.assertRaisesRegex(box.BoxError, 'supplied session base does not match'):
                    egress.acquire_generator_cache(
                        box, 'd' * 64, node_root,
                        egress.GeneratorCacheAcquireOptions(persistent=persistent, session=wrong_sess, specs=specs, policy_path=policy, now_utc=self.now_utc),
                    )

            # Persistent root mismatch checks
            with (
                mock.patch.object(box, 'default_persistent', return_value=str(self.base / 'other-a')),
                mock.patch.object(toolchain, 'persistent_dir', return_value=persistent),
            ):
                with self.assertRaisesRegex(ValueError, 'disagrees with the validated'):
                    egress._resolve_validated_persistent_root(box, None)
            with (
                mock.patch.object(box, 'default_persistent', return_value=str(persistent)),
                mock.patch.object(toolchain, 'persistent_dir', return_value=persistent),
            ):
                with self.assertRaisesRegex(ValueError, 'requested persistent root disagrees'):
                    egress._resolve_validated_persistent_root(box, self.base / 'other-b')

            # box.main(['generator-cache']) CLI dispatch, usage error, toolchain error, ValueError, and success
            self.assertEqual(box.main(['generator-cache', '--unexpected']), 2)
            real_lanes = {'toolchain': toolchain, 'egress': egress}
            with (
                mock.patch.object(box, 'import_lane', side_effect=real_lanes.__getitem__),
                mock.patch.object(toolchain, 'persistent_dir', side_effect=toolchain.CheckError('bad tc')),
            ):
                self.assertEqual(box.main(['generator-cache']), 1)
            with (
                mock.patch.object(box, 'import_lane', side_effect=real_lanes.__getitem__),
                mock.patch.object(toolchain, 'persistent_dir', return_value=persistent),
                mock.patch.object(toolchain, 'node_dir', return_value=node_root),
                mock.patch.object(box, 'verified_image', return_value='d' * 64),
                mock.patch.object(egress, 'acquire_generator_cache', side_effect=ValueError('verify failed')),
            ):
                self.assertEqual(box.main(['generator-cache']), 1)
            out_buf = io.StringIO()
            with (
                mock.patch.object(box, 'import_lane', side_effect=real_lanes.__getitem__),
                mock.patch.object(toolchain, 'persistent_dir', return_value=persistent),
                mock.patch.object(toolchain, 'node_dir', return_value=node_root),
                mock.patch.object(box, 'verified_image', return_value='d' * 64),
                mock.patch.object(egress, 'acquire_generator_cache', return_value=receipt),
                mock.patch.object(sys, 'stdout', out_buf),
            ):
                self.assertEqual(box.main(['generator-cache']), 0)
            self.assertIn('generator-cache: ok pair_digest=', out_buf.getvalue())

    def test_symlinked_home_cmd_generator_cache_and_caller_session_and_scratch_cleanup(self):
        from tools.dashboard import toolchain
        specs, payloads = self._make_specs_and_payloads()
        policy_path = self._write_policy()
        var_home = self.base / 'var-home'
        real_persistent = var_home / '.local' / 'share' / 'oc-sandbox-dashboard'
        real_persistent.mkdir(parents=True, mode=0o700)
        os.chmod(real_persistent, 0o700)
        sym_home = self.base / 'home'
        os.symlink(var_home, sym_home)
        logical_persistent = sym_home / '.local' / 'share' / 'oc-sandbox-dashboard'
        evil_link = self.base / 'evil-persistent-link'
        os.symlink(real_persistent, evil_link)
        node_root = self.base / 'node-sym'
        node_root.mkdir(mode=0o700)

        with (
            mock.patch.object(box, 'default_persistent', return_value=str(logical_persistent)),
            mock.patch.object(toolchain, 'persistent_dir', return_value=logical_persistent),
        ):
            self.assertEqual(egress._resolve_validated_persistent_root(box, real_persistent), real_persistent)
            self.assertEqual(egress._resolve_validated_persistent_root(box, logical_persistent), real_persistent)
            with self.assertRaisesRegex(ValueError, 'requested persistent root disagrees'):
                egress._resolve_validated_persistent_root(box, evil_link)

        def fake_run_box(spec, **kwargs):
            work_mount = next(m for m in spec.mounts if m.dst == box.WORK_MOUNT)
            out_dir = pathlib.Path(work_mount.src)
            for item in specs:
                p = out_dir / item.leaf_name
                p.write_bytes(payloads[item.leaf_name])
                os.chmod(p, 0o600)
                pk = out_dir / item.packument_name
                pk.write_bytes(self._make_packument(item))
                os.chmod(pk, 0o600)
            return 0, b'', b''

        real_opts_cls = egress.GeneratorCacheAcquireOptions
        def test_opts_factory(*, persistent=None, **kwargs):
            return real_opts_cls(
                persistent=persistent,
                specs=specs,
                policy_path=policy_path,
                now_utc=self.now_utc,
                **kwargs,
            )

        real_lanes = {'toolchain': toolchain, 'egress': egress}
        out_buf = io.StringIO()
        with (
            self._legacy_py314_interpreter_guard(),
            mock.patch.object(box, 'import_lane', side_effect=real_lanes.__getitem__),
            mock.patch.object(box, 'default_persistent', return_value=str(logical_persistent)),
            mock.patch.object(toolchain, 'persistent_dir', return_value=logical_persistent),
            mock.patch.object(toolchain, 'node_dir', return_value=node_root),
            mock.patch.object(box, 'verified_image', return_value='d' * 64),
            mock.patch.object(box, 'run_box', side_effect=fake_run_box),
            mock.patch.object(egress, 'GeneratorCacheAcquireOptions', side_effect=test_opts_factory),
            mock.patch.object(sys, 'stdout', out_buf),
        ):
            self.assertEqual(box.main(['generator-cache']), 0)
        self.assertIn(f'dir={real_persistent / egress.GENERATOR_CACHE_DIRNAME}', out_buf.getvalue())
        self.assertTrue((real_persistent / egress.GENERATOR_CACHE_DIRNAME / 'sv-1.7.1.tgz').is_file())

        # Caller-supplied Session on symlinked home (Session.base is realpath'd) succeeds and
        # P3-1: failure removing gen-cache scratch still cleans gen-fetch in finally.
        real_persistent2 = var_home / '.local' / 'share' / 'oc-sandbox-dashboard-2'
        real_persistent2.mkdir(parents=True, mode=0o700)
        os.chmod(real_persistent2, 0o700)
        logical_persistent2 = sym_home / '.local' / 'share' / 'oc-sandbox-dashboard-2'
        caller_sess = box.Session.start(logical_persistent2)
        try:
            self.assertEqual(caller_sess.base, real_persistent2)
            with (
                self._legacy_py314_interpreter_guard(),
                mock.patch.object(box, 'default_persistent', return_value=str(logical_persistent2)),
                mock.patch.object(toolchain, 'persistent_dir', return_value=logical_persistent2),
                mock.patch.object(box, 'run_box', side_effect=fake_run_box),
            ):
                receipt = egress.acquire_generator_cache(
                    box,
                    'd' * 64,
                    node_root,
                    real_opts_cls(session=caller_sess, specs=specs, policy_path=policy_path, now_utc=self.now_utc),
                )
            self.assertEqual(receipt.cache_dir, real_persistent2 / egress.GENERATOR_CACHE_DIRNAME)

            # P3-1: strict removal failure on gen-cache must still clean gen-fetch in finally
            real_remove = egress._remove_scratch_subdir
            seen_scratch_parent = []
            def fail_first_out(path, *, strict=False):
                if strict and path.name.startswith('gen-cache-'):
                    seen_scratch_parent.append(path.parent)
                    raise OSError('busy gen-cache')
                return real_remove(path, strict=strict)

            with (
                self._legacy_py314_interpreter_guard(),
                mock.patch.object(box, 'default_persistent', return_value=str(logical_persistent2)),
                mock.patch.object(toolchain, 'persistent_dir', return_value=logical_persistent2),
                mock.patch.object(box, 'run_box', side_effect=fake_run_box),
                mock.patch.object(egress, '_remove_scratch_subdir', side_effect=fail_first_out),
            ):
                with self.assertRaisesRegex(OSError, 'busy gen-cache'):
                    egress.acquire_generator_cache(
                        box,
                        'd' * 64,
                        node_root,
                        real_opts_cls(session=caller_sess, specs=specs, policy_path=policy_path, now_utc=self.now_utc),
                    )
            self.assertEqual(len(seen_scratch_parent), 1)
            remaining = [p.name for p in seen_scratch_parent[0].iterdir() if p.name.startswith('gen-fetch-')]
            self.assertEqual(remaining, [])
        finally:
            caller_sess.finish()

    @contextlib.contextmanager
    def _offline_command(self, *, signal_at='', number=signal.SIGTERM, extra_file=False, sign_d=None, box_conf=None):
        """Everything `box.main(['generator-cache'])` needs offline: the fake Podman of the scratch host for every container call, a local
        control server where the relay container would listen, and the files the box would have left. The pinned fake answers no
        `podman image inspect`, so the relay image's ID is given instead of looked up. `signal_at` names where `number` arrives."""
        from tools.dashboard import toolchain
        specs, payloads = self._make_specs_and_payloads()
        mcs = 's0:c100,c200'
        seccomp = pathlib.Path(self.scratch.root / 'host-root' / egress.HOST_SECCOMP_DEFAULT.lstrip('/'))
        seccomp.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(_make_base_seccomp(self.scratch.root), seccomp)
        opened = []
        control_dir = tempfile.mkdtemp(dir=self.scratch.root)        # the directory of a session is too deep for a socket address
        real_prepare, real_create, real_start = egress.prepare_egress_dirs, box.create_box, box.start_command
        real_write, real_read_back, real_remove = egress._write_private_file_at, box.inspect_problems, box.remove_named
        removals = iter(('remove box', 'remove relay', 'finish session'))

        places = [signal_at]

        def arrive(place):
            if place in places:
                places.remove(place)
                for _ in range(2 if number == signal.SIGHUP else 1):  # a closing terminal sends SIGHUP twice, at once
                    signal.raise_signal(number)

        def labels(dirs):
            return {
                'inspect_patch': {
                    'ProcessLabel': f'system_u:system_r:container_t:{mcs}',
                    'HostConfig.SecurityOpt': ['no-new-privileges', f'label=level:{mcs}', f'seccomp={dirs.seccomp_path}'],
                },
                'oci_patch': {
                    'process.selinuxLabel': f'system_u:system_r:container_t:{mcs}',
                    'linux.mountLabel': f'system_u:object_r:container_file_t:{mcs}',
                    'linux.seccomp': VALID_EGRESS_OCI_SECCOMP,
                },
            }

        def prepare(*args, **kwargs):
            dirs, nonce = real_prepare(*args, **kwargs)
            opened.append(FakeControlServer(control_dir, nonce))
            opened.extend(_make_unix_socket_file(path) for path in (dirs.ctrl_dir / 'hostview.sock', dirs.sock_dir / 'relay.sock'))
            notes = {
                'io.podman.annotations.autoremove': 'TRUE',
                'io.podman.annotations.pids-limit': '128',
                'io.podman.annotations.label': f'level:{mcs}',
                'io.podman.annotations.seccomp': str(dirs.seccomp_path),
            }
            conf = labels(dirs)
            conf['inspect_patch'].update({
                'State': {'Running': True, 'Pid': os.getpid()},
                'HostConfig.Memory': 512 * 1024 ** 2,
                'HostConfig.PidsLimit': 128,
                'Config.Annotations': notes,
            })
            conf['oci_patch'].update({
                'linux.resources': {'memory': {'limit': 512 * 1024 ** 2}, 'pids': {'limit': 128}},
                'annotations': {'io.container.manager': 'libpod', **notes},
            })
            self.scratch.set_conf(conf)
            self.relay_dirs = dirs
            return dirs, nonce

        def host_view(dial_uid):
            self.assertEqual(dial_uid, os.getuid())
            arrive('relay')
            return FakeBackend()

        def create(spec, **kwargs):
            self.scratch.set_conf({**labels(self.relay_dirs), **(box_conf or {})})
            args = real_create(spec, **kwargs)
            out_dir = pathlib.Path(next(m.src for m in spec.mounts if m.dst == box.WORK_MOUNT))
            for item in specs:
                (out_dir / item.leaf_name).write_bytes(payloads[item.leaf_name])
                (out_dir / item.packument_name).write_bytes(self._make_packument(item, sign_d=sign_d))
            if extra_file:
                (out_dir / 'fifth.json').write_bytes(b'{}')
            return args

        def read_back(*args, **kwargs):
            arrive('read back')
            return real_read_back(*args, **kwargs)

        def remove(name, **kwargs):
            arrive(next(removals, None))
            return real_remove(name, **kwargs)

        def start(spec):
            arrive('start')
            return real_start(spec)

        def relay_image(box_mod):
            box_mod.record_egress_image(RELAY_IMAGE)
            return RELAY_IMAGE

        def write(dir_fd, filename, data):
            if filename.endswith('.tgz'):
                self.assertTrue(self._stages())
                arrive('publish')
            return real_write(dir_fd, filename, data)

        options = functools.partial(egress.GeneratorCacheAcquireOptions, specs=specs, policy_path=self._write_policy(),
                                    now_utc=self.now_utc)
        self.scratch.set_conf({})
        try:
            with (
                self._legacy_py314_interpreter_guard(),
                mock.patch.object(toolchain, 'persistent_dir', return_value=self.scratch.base),
                mock.patch.object(egress, 'GeneratorCacheAcquireOptions', options),
                mock.patch.object(egress, 'allocate_mcs_pair', return_value=mcs),
                mock.patch.object(egress, 'resolve_relay_image', relay_image),
                mock.patch.object(egress, 'prepare_egress_dirs', prepare),
                mock.patch.object(egress, 'LinuxNetlinkHostView', host_view),
                mock.patch.object(egress, 'connect_control_uds_safe', lambda _dir, name, pid: connect_local(control_dir, name, pid)),
                mock.patch.object(egress, '_write_private_file_at', write),
                mock.patch.object(box, 'create_box', create),
                mock.patch.object(box, 'start_command', start),
                mock.patch.object(box, 'inspect_problems', read_back),
                mock.patch.object(box, 'remove_named', remove),
            ):
                yield
        finally:
            for item in opened:
                item.close()

    def _run_command_offline(self, terminal=io.StringIO, **kwargs):
        """The status, stdout and stderr of `box.main(['generator-cache'])` run offline."""
        out, err = terminal(), terminal()
        with self._offline_command(**kwargs), mock.patch.object(sys, 'stdout', out), mock.patch.object(sys, 'stderr', err):
            status = box.main(['generator-cache'])
        return status, out.getvalue(), err.getvalue()

    def _stages(self):
        return [p.name for p in self.base.iterdir() if p.name.startswith(f'.{egress.GENERATOR_CACHE_DIRNAME}.stage.')]

    def _session_files(self):
        return [p.name for name in ('sessions', 'run', 'scratch') if (self.base / name).is_dir() for p in (self.base / name).iterdir()]

    def _assert_no_cache(self):
        self.assertFalse((self.base / egress.GENERATOR_CACHE_DIRNAME).exists())
        self.assertFalse((self.base / egress.GENERATOR_CACHE_EVIDENCE_FILENAME).exists())
        self.assertEqual(self._stages(), [])

    def _assert_cache(self):
        _specs, payloads = self._make_specs_and_payloads()
        cache = self.base / egress.GENERATOR_CACHE_DIRNAME
        self.assertEqual({p.name: p.read_bytes() for p in cache.iterdir()}, payloads)
        self.assertTrue((self.base / egress.GENERATOR_CACHE_EVIDENCE_FILENAME).is_file())
        self.assertEqual(self._stages(), [])

    def _assert_nothing_left_running(self):
        self.assertEqual(self.scratch.containers(), {})
        self.assertEqual(self._session_files(), [])

    def _created_names(self):
        return [run['parsed']['name'].rstrip('0123456789abcdef') for run in self.scratch.runs()]

    def test_command_publishes_through_the_relay_and_the_box(self):
        self.scratch.ready()
        status, out, err = self._run_command_offline()
        self.assertEqual((status, err), (0, ''))
        self.assertIn('generator-cache: ok pair_digest=', out)
        self._assert_cache()
        self._assert_nothing_left_running()
        self.assertEqual(self._created_names(), [egress.RELAY_NAME_PREFIX, box.NAME_PREFIX])

    def test_command_refuses_a_fifth_file_and_a_wrong_signature(self):
        from tools.dashboard.tests import lock_review_support as lrs
        self.scratch.ready()
        for kwargs, reason in (({'extra_file': True}, 'unexpected or missing'), ({'sign_d': lrs.OTHER_D}, 'signature')):
            with self.subTest(reason=reason):
                status, out, err = self._run_command_offline(**kwargs)
                self.assertEqual((status, out), (1, ''))
                self.assertIn(reason, err)
                self._assert_no_cache()
                self._assert_nothing_left_running()

    def test_command_refuses_an_unconfirmed_removal_and_the_next_run_reaps_it(self):
        self.scratch.ready()
        status, out, err = self._run_command_offline(box_conf={'rm_status': 1})
        self.assertEqual((status, out), (1, ''))
        self.assertIn('teardown was not confirmed', err)
        self._assert_no_cache()
        self.assertNotEqual(self._session_files(), [])
        self.assertEqual(self._run_command_offline()[0], 0)
        self._assert_cache()
        self._assert_nothing_left_running()

    def _signalled(self, number, **kwargs):
        """Run the command with `number` arriving; a handler of the test's own stands where the process would otherwise die."""
        missed = []

        def note(got, _frame):
            missed.append(got)

        def ended(code):
            raise AssertionError(f'the process would have ended here with {code}')
        before = signal.signal(number, note)
        try:
            with mock.patch.object(os, '_exit', ended):
                status, out, err = self._run_command_offline(number=number, **kwargs)
            self.assertIs(signal.getsignal(number), note)
        finally:
            signal.signal(number, before)
        self.assertEqual(missed, [])
        self.assertEqual(status, 128 + number)
        return out, err

    def test_command_ends_clean_on_a_signal_before_publication(self):
        self.scratch.ready()
        relay_only, both = [egress.RELAY_NAME_PREFIX], [egress.RELAY_NAME_PREFIX, box.NAME_PREFIX]
        cases = [(number, 'relay', relay_only) for number in (signal.SIGTERM, signal.SIGHUP, signal.SIGINT)]
        cases += [(signal.SIGTERM, place, both) for place in ('read back', 'start', 'remove box', 'remove relay', 'finish session')]
        cases += [(signal.SIGHUP, place, both) for place in ('read back', 'start', 'remove box', 'finish session')]
        for number, place, created in cases:
            with self.subTest(signal=number, place=place):
                self.scratch.log.write_text('')
                conf = {'sleep': 60} if place in ('read back', 'start') else {}
                out, err = self._signalled(number, signal_at=place, box_conf=conf)
                self.assertEqual(out, '')
                self.assertIn('stopped by a signal', err)
                self._assert_no_cache()
                self._assert_nothing_left_running()
                self.assertEqual(self._created_names(), created)
                # at 'start' the client is killed as soon as there is one: it may or may not have got as far as the log
                self.assertIn(len(self.scratch.starts()), {'relay': (1,), 'read back': (1,), 'start': (1, 2)}.get(place, (2,)))

    def test_command_reports_an_unconfirmed_removal_after_a_signal(self):
        self.scratch.ready()
        out, err = self._signalled(signal.SIGTERM, signal_at='read back', box_conf={'rm_status': 1})
        self.assertEqual(out, '')
        self.assertIn('teardown was not confirmed', err)
        self._assert_no_cache()
        self.assertNotEqual(self._session_files(), [])

    def test_command_reports_an_unconfirmed_removal_of_a_box_it_had_to_kill(self):
        self.scratch.ready()
        with sigterm_blocked(), mock.patch.object(box.SignalScope, 'FORCE_AFTER', 0.5):
            out, err = self._signalled(signal.SIGHUP, signal_at='start', box_conf={'sleep': 60, 'rm_status': 1})
        self.assertEqual(out, '')
        self.assertIn('teardown was not confirmed', err)
        self._assert_no_cache()

    def test_command_removes_or_names_what_a_killed_publication_left(self):
        self.scratch.ready()
        stage = self.base / f'.{egress.GENERATOR_CACHE_DIRNAME}.stage.7.{"a" * 16}'
        evidence = self.base / f'.{egress.GENERATOR_CACHE_EVIDENCE_FILENAME}.tmp.7.{"b" * 16}'
        for leaf in ('sv-1.7.1.tgz', 'other'):
            stage.mkdir(mode=0o700, exist_ok=True)
            (stage / leaf).write_bytes(b'partial')
            evidence.write_bytes(b'partial')
            with self.subTest(leaf=leaf):
                status, _out, err = self._run_command_offline()
                self.assertFalse(evidence.exists())
                self.assertEqual((status, stage.exists()), (0, False) if leaf != 'other' else (1, True))
                self.assertEqual(stage.name in err, leaf == 'other')
        self._assert_nothing_left_running()

    def test_command_finishes_the_publication_a_signal_arrives_in(self):
        self.scratch.ready()
        for number in (signal.SIGTERM, signal.SIGHUP):
            with self.subTest(signal=number):
                out, err = self._signalled(number, signal_at='publish')
                self.assertIn('generator-cache: ok pair_digest=', out)
                self.assertIn('stopped by a signal that came when the work was already done', err)
                self._assert_cache()
                self._assert_nothing_left_running()
                shutil.rmtree(self.base / egress.GENERATOR_CACHE_DIRNAME)           # the next one publishes again

    def test_command_writes_the_receipt_again_for_a_pair_that_has_an_old_one_or_none(self):
        self.scratch.ready()
        self.assertEqual(self._run_command_offline()[0], 0)
        evidence = self.base / egress.GENERATOR_CACHE_EVIDENCE_FILENAME
        whole = json.loads(evidence.read_bytes())
        for old in (None, b'{"old": true}'):
            with self.subTest(old=old):
                evidence.unlink()
                if old is not None:
                    evidence.write_bytes(old)
                    evidence.chmod(0o600)
                status, _out, err = self._run_command_offline()
                self.assertEqual((status, err), (0, ''))
                self._assert_cache()
                self.assertEqual(json.loads(evidence.read_bytes()).keys(), whole.keys())

    def test_command_keeps_its_status_when_the_terminal_is_gone(self):
        class Gone(io.StringIO):
            def write(self, _text):
                raise OSError(5, 'Input/output error')
        self.scratch.ready()
        self.assertEqual(self._signalled(signal.SIGHUP, signal_at='read back', box_conf={'sleep': 60}, terminal=Gone), ('', ''))
        self._assert_no_cache()
        self.assertEqual(self._signalled(signal.SIGHUP, signal_at='publish', terminal=Gone), ('', ''))
        self._assert_cache()
        self._assert_nothing_left_running()

    def test_main_interpreter_and_sole_task_and_teardown_regressions(self):
        # Platform / interpreter / subinterpreter refusals
        with mock.patch.object(sys, 'platform', 'darwin'):
            with self.assertRaisesRegex(ValueError, 'Linux CPython'):
                egress._require_main_interpreter_context()
        with mock.patch.object(egress, '_load_concurrent_interpreters', side_effect=ImportError('no interpreters')):
            with self.assertRaisesRegex(ValueError, 'Python 3.14'):
                egress._require_main_interpreter_context()
        fake_sub = types.SimpleNamespace(get_current=lambda: 'sub', get_main=lambda: 'main')
        with mock.patch.object(egress, '_load_concurrent_interpreters', return_value=fake_sub):
            with self.assertRaisesRegex(ValueError, 'main Python interpreter'):
                egress._require_main_interpreter_context()

        # _wait_for_sole_task timeout
        with mock.patch.object(os, 'listdir', return_value=['1', '2']):
            with self.assertRaisesRegex(ValueError, 'sole native task'):
                egress._wait_for_sole_task(timeout_s=0.05)

        # _chmod_tree_dirs_private & _remove_scratch_subdir (strict vs best-effort, 0500 and 0000 subdirs, vanishing entry)
        tree = self.base / 'chmod-tree'
        sub_a = tree / 'a'
        sub_b = tree / 'b'
        sub_z = tree / 'z'
        sub_a.mkdir(parents=True)
        sub_b.mkdir(parents=True)
        sub_z.mkdir(parents=True)
        (sub_b / 'f').write_bytes(b'x')
        (sub_z / 'g').write_bytes(b'y')
        os.chmod(sub_b, 0o500)
        os.chmod(sub_z, 0o000)
        egress._remove_scratch_subdir(tree, strict=True)
        self.assertFalse(tree.exists())

        missing = self.base / 'does-not-exist'
        egress._chmod_tree_dirs_private(missing, strict=False)
        with self.assertRaises(OSError):
            egress._chmod_tree_dirs_private(missing, strict=True)

        # strict=False continues past per-entry OSError; strict=True raises
        tree2 = self.base / 'chmod-tree2'
        (tree2 / 's1').mkdir(parents=True)
        (tree2 / 's2').mkdir(parents=True)
        os.chmod(tree2 / 's2', 0o500)
        real_stat = os.stat
        def flaky_stat(p, *a, **kw):
            if p == 's1':
                raise FileNotFoundError('gone')
            return real_stat(p, *a, **kw)
        with mock.patch.object(os, 'stat', side_effect=flaky_stat):
            egress._chmod_tree_dirs_private(tree2, strict=False)
            self.assertEqual(stat.S_IMODE((tree2 / 's2').stat().st_mode), 0o700)
        with mock.patch.object(os, 'stat', side_effect=flaky_stat):
            with self.assertRaises(FileNotFoundError):
                egress._chmod_tree_dirs_private(tree2, strict=True)
        egress._remove_scratch_subdir(tree2, strict=False)

        # _open_dir_restoring_private_mode and _open_dir_frame close fd on error
        err_dir = self.base / 'err-dir'
        err_dir.mkdir(mode=0o700)
        os.chmod(err_dir, 0o500)
        with mock.patch.object(os, 'chmod', side_effect=OSError('chmod failed')):
            with self.assertRaises(OSError):
                egress._open_dir_restoring_private_mode(os.fspath(err_dir))
        os.chmod(err_dir, 0o700)
        with mock.patch.object(os, 'listdir', side_effect=OSError('listdir failed')):
            with self.assertRaises(OSError):
                egress._open_dir_frame(os.fspath(err_dir))
        err_dir.rmdir()

        # _remove_scratch_subdir strict=True fails when lexists stays True
        tree3 = self.base / 'chmod-tree3'
        tree3.mkdir(mode=0o700)
        with mock.patch.object(shutil, 'rmtree'):
            with self.assertRaisesRegex(OSError, 'failed to remove'):
                egress._remove_scratch_subdir(tree3, strict=True)
        tree3.rmdir()

        # RelaySession.close() retains stuck control thread and dirs, fails closed in __exit__ on normal exit
        fake_box = types.SimpleNamespace(
            remove_named=lambda *_a, **_kw: True,
            clear_build_netns=lambda *_a, **_kw: None,
            refuse=box.refuse,
        )
        fake_sess = types.SimpleNamespace(id='e' * 32, label='oc-dashboard-mcp=' + 'e' * 32)
        relay = egress.RelaySession(fake_box, 'generator-cache', fake_sess)
        scratch_dir = self.base / 'relay-stuck'
        scratch_dir.mkdir(mode=0o700)
        dirs, _ = egress.prepare_egress_dirs(scratch_dir, base_seccomp_path=self._make_base_seccomp())
        relay.dirs = dirs
        alive_flag = [True]
        class _FakeThread:
            def join(self, timeout=None): pass
            def is_alive(self): return alive_flag[0]
        relay._ctrl_thread = _FakeThread()
        with self.assertRaisesRegex(box.BoxError, 'teardown was not confirmed'):
            relay.__exit__(None, None, None)
        self.assertIsNotNone(relay._ctrl_thread)
        self.assertIsNotNone(relay.dirs)
        self.assertTrue(dirs.root.exists())
        # Unwinding exit preserves outer exception without masking
        self.assertFalse(relay.__exit__(RuntimeError, RuntimeError('outer'), None))
        # Once thread stops, if scratch removal fails dirs stays preserved; retry succeeds cleanly
        alive_flag[0] = False
        with mock.patch.object(egress, '_remove_scratch_subdir', side_effect=OSError('busy dir')):
            self.assertFalse(relay.close())
        self.assertIsNotNone(relay.dirs)
        self.assertTrue(relay.close())
        self.assertIsNone(relay._ctrl_thread)
        self.assertIsNone(relay.dirs)
        self.assertFalse(dirs.root.exists())

        # box.run_box refuses when remove_named returns False
        from tools.dashboard.tests import box_support
        self.scratch.ready()
        live_sess = box.Session.start(self.scratch.base)
        try:
            canary_app = box.new_scratch(live_sess)
            with mock.patch.object(box, 'remove_named', return_value=False):
                dummy_spec = box.RunSpec(
                    'canary-none',
                    box_support.IMAGE,
                    ('/bin/bash', '-c', box.CANARY_SCRIPT),
                    mounts=(box.Mount(canary_app, '/app', 'O'),),
                )
                with self.assertRaisesRegex(box.BoxError, 'teardown was not confirmed'), box.owned_signals():
                    box.run_box(dummy_spec, timeout=5, repo_root=self.scratch.repo, persistent=self.scratch.base, session=live_sess)
        finally:
            live_sess.finish()


if __name__ == '__main__':
    unittest.main()
