#!/usr/bin/env python3
"""Offline unit and loopback-socket tests for tools/ci_image_mirror.py."""

import base64
from contextlib import contextmanager, redirect_stderr, redirect_stdout
import hashlib
import http.client
import io
import json
import os
from pathlib import Path
import runpy
import signal
import socket
import ssl
import stat
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / 'tools'))

import ci_image_mirror as mirror  # noqa: E402


DIGEST_A = '5f0cc9bc924d72614831d2b1575de5d7c4114609a0d42ca60dfc2f0abca10dd6'
DIGEST_B = '7742c7daca5b166a5a81795531dee9701c032bc0ea00027740e5e9eabfed17c6'
DIGEST_C = '6e6eca4d552695a98fb7dab84f0c1bd0885ebbfe272654d1552e24bd7f452d51'
VALID_MANIFEST = {
    'schema': 1,
    'mirror_repo': mirror.MIRROR_REPO,
    'images': [
        {
            'name': 'python',
            'upstream_repo': 'docker.io/library/python',
            'upstream_tag': '3.12-bookworm',
            'mirror_tag': f'python-3.12-bookworm-{DIGEST_A[:12]}',
            'digest': f'sha256:{DIGEST_A}',
        },
        {
            'name': 'python_own',
            'upstream_repo': 'docker.io/library/python',
            'upstream_tag': '3.14.9-bookworm',
            'mirror_tag': f'python-3.14.9-bookworm-{DIGEST_B[:12]}',
            'digest': f'sha256:{DIGEST_B}',
        },
        {
            'name': 'scanner',
            'upstream_repo': 'docker.io/sonarsource/sonar-scanner-cli',
            'upstream_tag': 'latest',
            'mirror_tag': f'sonar-scanner-cli-{DIGEST_C[:12]}',
            'digest': f'sha256:{DIGEST_C}',
        },
    ],
}


class CountingSocket:
    """Wraps a real loopback socket while recording exact bytes returned to the reader."""

    def __init__(self, raw_sock):
        self._raw = raw_sock
        self.bytes_received = 0
        self.closed = False

    def settimeout(self, timeout):
        self._raw.settimeout(timeout)

    def recv_into(self, buf, nbytes=0, flags=0):
        n = self._raw.recv_into(buf, nbytes, flags)
        self.bytes_received += n
        return n

    def recv(self, bufsize, flags=0):
        data = self._raw.recv(bufsize, flags)
        self.bytes_received += len(data)
        return data

    def send(self, data, flags=0):
        return self._raw.send(data, flags)

    def fileno(self):
        return self._raw.fileno()

    def close(self):
        self.closed = True
        self._raw.close()


@contextmanager
def loopback_server(handler):
    """Run a single-connection local TCP server for deterministic HTTP framing tests."""
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(('127.0.0.1', 0))
    port = srv.getsockname()[1]
    srv.listen(4)
    seen_requests = []
    stop_flag = threading.Event()

    def serve():
        while not stop_flag.is_set():
            srv.settimeout(0.05)
            try:
                conn, _ = srv.accept()
            except TimeoutError:
                continue
            except OSError:
                break
            try:
                conn.settimeout(2.0)
                req = conn.recv(8192)
                seen_requests.append(req)
                handler(conn, req)
            except OSError:
                pass
            finally:
                try:
                    conn.close()
                except OSError:
                    pass

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    try:
        yield port, seen_requests
    finally:
        stop_flag.set()
        srv.close()
        thread.join(timeout=2.0)


def run_ghcr_get_against_port(port, path, headers, status_limits, *, initial_limit=None, timeout=2.0):
    """Drive `_ghcr_get` over a CountingSocket connected to a local loopback server."""
    sockets = []

    def fake_getaddrinfo(*_args, **_kwargs):
        return [(socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, '', ('127.0.0.1', port))]

    def fake_open(addrs, deadline):
        _, _, _, _, sa = addrs[0]
        raw = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        raw.settimeout(max(0.01, deadline - time.monotonic()))
        raw.connect(sa)
        cs = CountingSocket(raw)
        sockets.append(cs)
        return cs

    init_lim = mirror.INITIAL_WIRE_LIMIT if initial_limit is None else initial_limit
    with (
        mock.patch.object(mirror.socket, 'getaddrinfo', side_effect=fake_getaddrinfo),
        mock.patch.object(mirror, '_open_ghcr_tls', side_effect=fake_open),
        mock.patch.object(mirror, 'INITIAL_WIRE_LIMIT', init_lim),
        mock.patch.object(mirror, 'INSPECT_TIMEOUT', timeout),
    ):
        try:
            result = mirror._ghcr_get(path, headers, status_limits)
            return result, sockets[-1]
        except Exception:
            if sockets:
                assert sockets[-1].fileno() == -1
            raise


class ManifestAndParityTests(unittest.TestCase):
    def test_repo_manifest_and_sandbox_parity(self):
        manifest = mirror.load_manifest()
        self.assertEqual(manifest.schema, 1)
        self.assertEqual(manifest.mirror_repo, mirror.MIRROR_REPO)
        self.assertEqual(len(manifest.images), 3)
        mirror.check_sandbox_parity(manifest)

    def test_manifest_validation_rejects_malformed_inputs(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            # Missing file, symlink, directory, oversized file, post-fstat growth
            with self.assertRaises(mirror.MirrorError):
                mirror.load_manifest(base / 'missing.json')
            target = base / 'real.json'
            target.write_text(json.dumps(VALID_MANIFEST), encoding='utf-8')
            link = base / 'link.json'
            link.symlink_to(target)
            with self.assertRaises(mirror.MirrorError):
                mirror.load_manifest(link)
            with self.assertRaises(mirror.MirrorError):
                mirror.load_manifest(base)
            big = base / 'big.json'
            big.write_bytes(b' ' * (mirror.MANIFEST_LIMIT + 1))
            with self.assertRaises(mirror.MirrorError):
                mirror.load_manifest(big)
            fake_stat = os.stat_result((stat.S_IFREG | 0o644, 0, 0, 1, 0, 0, 10, 0, 0, 0))
            with mock.patch.object(mirror.os, 'fstat', return_value=fake_stat):
                with self.assertRaises(mirror.MirrorError):
                    mirror.load_manifest(big)

            # Invalid UTF-8, invalid JSON, duplicate keys
            bad_utf8 = base / 'bad_utf8.json'
            bad_utf8.write_bytes(b'\xff\xfe')
            with self.assertRaises(mirror.MirrorError):
                mirror.load_manifest(bad_utf8)
            dup = base / 'dup.json'
            dup.write_text('{"schema": 1, "schema": 1}', encoding='utf-8')
            with self.assertRaises(mirror.MirrorError):
                mirror.load_manifest(dup)

            # Structural and field-level rejections
            cases = [
                [],
                {'schema': 1, 'mirror_repo': mirror.MIRROR_REPO, 'images': [], 'extra': 1},
                {**VALID_MANIFEST, 'schema': True},
                {**VALID_MANIFEST, 'schema': 2},
                {**VALID_MANIFEST, 'mirror_repo': 'ghcr.io/other/repo'},
                {**VALID_MANIFEST, 'images': []},
                {**VALID_MANIFEST, 'images': ['not-a-dict']},
                {**VALID_MANIFEST, 'images': [{**VALID_MANIFEST['images'][0], 'extra': 'x'}]},
                {**VALID_MANIFEST, 'images': [{**VALID_MANIFEST['images'][0], 'name': 123}]},
                {**VALID_MANIFEST, 'images': [{**VALID_MANIFEST['images'][0], 'name': 'Bad-Name'}]},
                {**VALID_MANIFEST, 'images': [{**VALID_MANIFEST['images'][0], 'upstream_repo': 'ghcr.io/library/python'}]},
                {**VALID_MANIFEST, 'images': [{**VALID_MANIFEST['images'][0], 'upstream_tag': 'bad tag!'}]},
                {**VALID_MANIFEST, 'images': [{**VALID_MANIFEST['images'][0], 'digest': 'sha256:nothex'}]},
                {**VALID_MANIFEST, 'images': [{**VALID_MANIFEST['images'][0], 'mirror_tag': 'python-wrong-suffix'}]},
                {**VALID_MANIFEST, 'images': [VALID_MANIFEST['images'][0], VALID_MANIFEST['images'][0]]},
            ]
            for idx, payload in enumerate(cases):
                p = base / f'case_{idx}.json'
                p.write_text(json.dumps(payload), encoding='utf-8')
                with self.assertRaises(mirror.MirrorError, msg=f'case {idx}'):
                    mirror.load_manifest(p)

    def test_check_sandbox_parity_pre_post_and_errors(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            manifest_path = base / 'ci_images.json'
            manifest_path.write_text(json.dumps(VALID_MANIFEST), encoding='utf-8')
            manifest = mirror.load_manifest(manifest_path)

            # Post-cutover GHCR format passes
            post = base / 'post.py'
            post.write_text(
                'import os\n'
                'X, Y = 1, 2\n'
                'OTHER = "ignored"\n'
                f'PYTHON = "{mirror.MIRROR_REPO}@sha256:{DIGEST_A}"\n'
                f'PYTHON_OWN = "{mirror.MIRROR_REPO}@sha256:{DIGEST_B}"\n'
                f'SCANNER = "{mirror.MIRROR_REPO}@sha256:{DIGEST_C}"\n',
                encoding='utf-8',
            )
            mirror.check_sandbox_parity(manifest, post)

            bad_sources = [
                'def broken(:\n',
                f'PYTHON = "{mirror.MIRROR_REPO}@sha256:{DIGEST_A}"\nPYTHON = "{mirror.MIRROR_REPO}@sha256:{DIGEST_A}"\n',
                'PYTHON = 123\n',
                f'PYTHON = "{mirror.MIRROR_REPO}@sha256:{DIGEST_A}"\n',
                f'PYTHON = "quay.io/python@sha256:{DIGEST_A}"\n'
                f'PYTHON_OWN = "{mirror.MIRROR_REPO}@sha256:{DIGEST_B}"\n'
                f'SCANNER = "{mirror.MIRROR_REPO}@sha256:{DIGEST_C}"\n',
                f'PYTHON = "{mirror.MIRROR_REPO}@sha256:{"0" * 64}"\n'
                f'PYTHON_OWN = "{mirror.MIRROR_REPO}@sha256:{DIGEST_B}"\n'
                f'SCANNER = "{mirror.MIRROR_REPO}@sha256:{DIGEST_C}"\n',
            ]
            for idx, src in enumerate(bad_sources):
                p = base / f'bad_{idx}.py'
                p.write_text(src, encoding='utf-8')
                with self.assertRaises(mirror.MirrorError, msg=f'bad source {idx}'):
                    mirror.check_sandbox_parity(manifest, p)


class ScratchAndSubprocessTests(unittest.TestCase):
    def test_mirror_scratch_authfile_permissions_wipe_and_scrubbed_env(self):
        with self.assertRaises(mirror.MirrorError):
            with mirror.mirror_scratch(''):
                pass
        with self.assertRaises(mirror.MirrorError):
            with mirror.mirror_scratch('bad token'):
                pass
        with self.assertRaises(mirror.MirrorError):
            with mirror.mirror_scratch('bad\ntoken'):
                pass

        with mirror.mirror_scratch(None) as (env, authfile):
            self.assertIsNone(authfile)
            self.assertEqual(set(env), {'PATH', 'LC_ALL', 'HOME', 'TMPDIR', 'XDG_RUNTIME_DIR'})
            root = Path(env['HOME']).parent
            self.assertEqual(stat.S_IMODE(Path(env['HOME']).stat().st_mode), 0o700)
        self.assertFalse(root.exists())

        with mirror.mirror_scratch('ghs_test_secret_token') as (env, authfile):
            self.assertIsNotNone(authfile)
            self.assertEqual(stat.S_IMODE(authfile.stat().st_mode), 0o600)
            data = json.loads(authfile.read_text(encoding='ascii'))
            expected = base64.b64encode(b'x-access-token:ghs_test_secret_token').decode('ascii')
            self.assertEqual(data, {'auths': {'ghcr.io': {'auth': expected}}})
            root = authfile.parent
            # Verify _wipe_authfile overwrites bytes with NULs
            copy_path = root / 'wipe_check.json'
            copy_path.write_bytes(b'secret-data')
            mirror._wipe_authfile(copy_path)
            self.assertEqual(copy_path.read_bytes(), b'\x00' * 11)
            # Zero-length, non-regular (/dev/null), and missing paths are handled cleanly
            empty_path = root / 'empty.json'
            empty_path.write_bytes(b'')
            mirror._wipe_authfile(empty_path)
            mirror._wipe_authfile(Path('/dev/null'))
            mirror._wipe_authfile(root / 'does_not_exist')
        self.assertFalse(root.exists())

    def test_run_bounded_success_caps_timeout_and_sigkill_fallback(self):
        env = {'PATH': '/usr/bin:/bin', 'LC_ALL': 'C.UTF-8'}
        rc, out, err = mirror.run_bounded(
            [sys.executable, '-c', 'import sys; sys.stdout.write("ok"); sys.stderr.write("warn")'],
            env,
            5.0,
        )
        self.assertEqual((rc, out, err), (0, b'ok', b'warn'))

        # Stdout cap breach terminates live subprocess
        with self.assertRaises(mirror.MirrorError):
            mirror.run_bounded(
                [sys.executable, '-c', 'import sys; sys.stdout.write("x" * 2048); sys.stdout.flush()'],
                env,
                5.0,
                stdout_limit=64,
            )

        # Stderr cap breach terminates live subprocess
        with self.assertRaises(mirror.MirrorError):
            mirror.run_bounded(
                [sys.executable, '-c', 'import sys; sys.stderr.write("e" * 2048); sys.stderr.flush()'],
                env,
                5.0,
                stderr_limit=64,
            )

        # Timeout while polling pipes + SIGTERM ignored -> SIGKILL path
        with mock.patch.object(mirror, 'STOP_GRACE', 0.1):
            with self.assertRaises(mirror.MirrorError):
                mirror.run_bounded(
                    [sys.executable, '-c', 'import signal, time; signal.signal(signal.SIGTERM, signal.SIG_IGN); time.sleep(30)'],
                    env,
                    0.15,
                )

        # Timeout after both pipes hit EOF during proc.wait()
        with mock.patch.object(mirror, 'STOP_GRACE', 0.1):
            with self.assertRaises(mirror.MirrorError):
                mirror.run_bounded(
                    [sys.executable, '-c', 'import os, time; os.close(1); os.close(2); time.sleep(10)'],
                    env,
                    0.15,
                )

        # Expired deadline right after pipes reach EOF (remaining <= 0 before proc.wait)
        times = iter([100.0, 100.0, 200.0])
        with mock.patch.object(mirror.time, 'monotonic', side_effect=lambda: next(times, 200.0)):
            with self.assertRaises(mirror.MirrorError):
                mirror.run_bounded([sys.executable, '-c', 'pass'], env, 1.0)

        # _stop_process_group is a no-op when proc already exited
        done = subprocess.Popen([sys.executable, '-c', 'pass'])
        done.wait()
        mirror._stop_process_group(done)


class HttpTransportAndBoundaryTests(unittest.TestCase):
    def test_paired_initial_64k_window_exact_and_sentinel_overflow(self):
        # (a) Exact INITIAL_WIRE_LIMIT (256 B) raw response during getresponse() succeeds;
        #     same framing + 1 extra byte (257 B) fails closed with MirrorError.
        limit = 256
        body = b'{"ok":true}'
        prefix = (
            b'HTTP/1.1 200 OK\r\n'
            b'Content-Type: application/json\r\n'
            b'Connection: close\r\n'
            + f'Content-Length: {len(body)}\r\n'.encode('ascii')
            + b'X-Pad: '
        )
        # Construct headers + body whose exact raw byte length == limit (256)
        pad_len = limit - len(prefix) - len(b'\r\n\r\n') - len(body)
        exact_wire = prefix + (b'a' * pad_len) + b'\r\n\r\n' + body
        self.assertEqual(len(exact_wire), limit)

        with loopback_server(lambda c, _: c.sendall(exact_wire)) as (port, _):
            (status, _, _, got), cs = run_ghcr_get_against_port(
                port, '/token', {}, {200: 1024}, initial_limit=limit,
            )
            self.assertEqual(status, 200)
            self.assertEqual(got, body)
            self.assertEqual(cs.bytes_received, limit)
            self.assertEqual(cs.fileno(), -1)

        # Same framing + 1 extra header byte so headers alone exceed initial limit (257 B)
        over_prefix = (
            b'HTTP/1.1 200 OK\r\n'
            b'Content-Type: application/json\r\n'
            b'Connection: close\r\n'
            + f'Content-Length: {len(body)}\r\n'.encode('ascii')
            + b'X-Pad: '
        )
        over_pad = (limit + 1) - len(over_prefix) - len(b'\r\n\r\n')
        over_wire = over_prefix + (b'a' * over_pad) + b'\r\n\r\n' + body
        self.assertEqual(len(over_wire) - len(body), limit + 1)

        observed = []

        def fake_getaddrinfo(*_args, **_kwargs):
            return [(socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, '', ('127.0.0.1', port_over))]

        def fake_open(addrs, deadline):
            raw = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            raw.settimeout(max(0.01, deadline - time.monotonic()))
            raw.connect(addrs[0][4])
            cs = CountingSocket(raw)
            observed.append(cs)
            return cs

        with loopback_server(lambda c, _: c.sendall(over_wire)) as (port_over, _):
            with (
                mock.patch.object(mirror.socket, 'getaddrinfo', side_effect=fake_getaddrinfo),
                mock.patch.object(mirror, '_open_ghcr_tls', side_effect=fake_open),
                mock.patch.object(mirror, 'INITIAL_WIRE_LIMIT', limit),
                mock.patch.object(mirror, 'INSPECT_TIMEOUT', 2.0),
            ):
                with self.assertRaises(mirror.MirrorError):
                    mirror._ghcr_get('/token', {}, {200: 1024})
        self.assertEqual(observed[-1].bytes_received, limit + 1)
        self.assertEqual(observed[-1].fileno(), -1)

    def test_paired_expanded_wire_window_exact_and_chunk_bomb_and_404(self):
        # (b) Expanded INITIAL_WIRE_LIMIT + body_limit window: exact match succeeds, +1 fails closed.
        init_limit = 256
        body_limit = 128
        expanded_cap = init_limit + body_limit  # 384 bytes total raw wire
        headers = (
            b'HTTP/1.1 200 OK\r\n'
            b'Content-Type: application/vnd.oci.image.manifest.v1+json\r\n'
            b'Transfer-Encoding: chunked\r\n'
            b'Connection: close\r\n\r\n'
        )
        # Build chunked framing with chunk extension so raw wire == expanded_cap exactly
        payload = b'{"schemaVersion":2}'
        chunk_prefix = f'{len(payload):x};'.encode('ascii')
        chunk_tail = b'\r\n' + payload + b'\r\n0\r\n\r\n'
        ext_len = expanded_cap - len(headers) - len(chunk_prefix) - len(chunk_tail)
        exact_resp = headers + chunk_prefix + (b'z' * ext_len) + chunk_tail
        self.assertEqual(len(exact_resp), expanded_cap)

        def send_split(conn, hdr, rest):
            conn.sendall(hdr)
            time.sleep(0.02)
            conn.sendall(rest)

        with loopback_server(lambda c, _: send_split(c, headers, exact_resp[len(headers):])) as (port, _):
            (status, _, _, got), cs = run_ghcr_get_against_port(
                port, '/v2/m', {}, {200: body_limit}, initial_limit=init_limit,
            )
            self.assertEqual(status, 200)
            self.assertEqual(got, payload)
            self.assertEqual(cs.bytes_received, expanded_cap)
            self.assertEqual(cs.fileno(), -1)

        # +1 extra byte in chunk extension -> sentinel overflow at expanded_cap + 1
        bomb_rest = chunk_prefix + (b'z' * (ext_len + 1)) + chunk_tail
        self.assertEqual(len(headers) + len(bomb_rest), expanded_cap + 1)
        observed = []

        def fake_open_bomb(addrs, deadline):
            raw = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            raw.settimeout(max(0.01, deadline - time.monotonic()))
            raw.connect(addrs[0][4])
            cs = CountingSocket(raw)
            observed.append(cs)
            return cs

        with loopback_server(lambda c, _: send_split(c, headers, bomb_rest)) as (port_b, _):
            with (
                mock.patch.object(
                    mirror.socket, 'getaddrinfo',
                    return_value=[(socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, '', ('127.0.0.1', port_b))],
                ),
                mock.patch.object(mirror, '_open_ghcr_tls', side_effect=fake_open_bomb),
                mock.patch.object(mirror, 'INITIAL_WIRE_LIMIT', init_limit),
                mock.patch.object(mirror, 'INSPECT_TIMEOUT', 2.0),
            ):
                with self.assertRaises(mirror.MirrorError):
                    mirror._ghcr_get('/v2/m', {}, {200: body_limit})
        self.assertEqual(observed[-1].bytes_received, expanded_cap + 1)
        self.assertEqual(observed[-1].fileno(), -1)

        # Paired 404 expanded wire cap (80 KiB exact vs 80 KiB + 1 with default limits,
        # split across multiple chunk lines so each line stays below http.client._MAXLINE).
        err_hdr = (
            b'HTTP/1.1 404 Not Found\r\n'
            b'Content-Type: application/json\r\n'
            b'Transfer-Encoding: chunked\r\n'
            b'Connection: close\r\n\r\n'
        )
        err_body = b'{"errors":[{"code":"MANIFEST_UNKNOWN"}]}'
        err_cap = mirror.INITIAL_WIRE_LIMIT + mirror.ERROR_BODY_LIMIT
        # Two chunks: first chunk carries 1 byte with a 40 KiB extension; second chunk fills to exact err_cap
        first_chunk = b'1;' + (b'q' * 40000) + b'\r\n' + err_body[:1] + b'\r\n'
        rem_body = err_body[1:]
        ep = f'{len(rem_body):x};'.encode('ascii')
        et = b'\r\n' + rem_body + b'\r\n0\r\n\r\n'
        e_ext = err_cap - len(err_hdr) - len(first_chunk) - len(ep) - len(et)
        exact_404_rest = first_chunk + ep + (b'q' * e_ext) + et
        over_404_rest = first_chunk + ep + (b'q' * (e_ext + 1)) + et
        self.assertEqual(len(err_hdr) + len(exact_404_rest), err_cap)
        self.assertEqual(len(err_hdr) + len(over_404_rest), err_cap + 1)
        with loopback_server(lambda c, _: send_split(c, err_hdr, exact_404_rest)) as (port_404, _):
            (status, _, _, got), cs = run_ghcr_get_against_port(
                port_404, '/v2/m', {}, {200: mirror.RAW_MANIFEST_LIMIT, 404: mirror.ERROR_BODY_LIMIT},
            )
            self.assertEqual(status, 404)
            self.assertEqual(got, err_body)
            self.assertEqual(cs.bytes_received, err_cap)

        observed_404 = []

        def fake_open_404(addrs, deadline):
            raw = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            raw.settimeout(max(0.01, deadline - time.monotonic()))
            raw.connect(addrs[0][4])
            cs = CountingSocket(raw)
            observed_404.append(cs)
            return cs

        with loopback_server(lambda c, _: send_split(c, err_hdr, over_404_rest)) as (port_404o, _):
            with (
                mock.patch.object(
                    mirror.socket, 'getaddrinfo',
                    return_value=[(socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, '', ('127.0.0.1', port_404o))],
                ),
                mock.patch.object(mirror, '_open_ghcr_tls', side_effect=fake_open_404),
                mock.patch.object(mirror, 'INSPECT_TIMEOUT', 2.0),
            ):
                with self.assertRaises(mirror.MirrorError):
                    mirror._ghcr_get('/v2/m', {}, {200: mirror.RAW_MANIFEST_LIMIT, 404: mirror.ERROR_BODY_LIMIT})
        self.assertEqual(observed_404[-1].bytes_received, err_cap + 1)
        self.assertEqual(observed_404[-1].fileno(), -1)

    def test_rejected_500_streaming_and_near_boundary_pair(self):
        # (c.1) 500 streaming 200 KiB body skips _read_framed_body; actual bytes <= INITIAL_WIRE_LIMIT
        def send_500_stream(conn, _):
            hdr = b'HTTP/1.1 500 Internal Server Error\r\nContent-Length: 204800\r\nConnection: close\r\n\r\n'
            conn.sendall(hdr + (b'X' * 204800))

        with loopback_server(send_500_stream) as (port, _):
            (status, _, _, body), cs = run_ghcr_get_against_port(
                port, '/v2/m', {}, {200: mirror.RAW_MANIFEST_LIMIT, 404: mirror.ERROR_BODY_LIMIT},
            )
            self.assertEqual(status, 500)
            self.assertEqual(body, b'')
            self.assertLessEqual(cs.bytes_received, mirror.INITIAL_WIRE_LIMIT)
            self.assertEqual(cs.fileno(), -1)

        # (c.2) Near-boundary 500 pair: exact INITIAL_WIRE_LIMIT reaches status 500 vs +1 sentinel overflow
        limit = 256
        base_hdr = b'HTTP/1.1 500 Error\r\nContent-Length: 0\r\nConnection: close\r\nX-Pad: '
        exact_500 = base_hdr + (b'p' * (limit - len(base_hdr) - 4)) + b'\r\n\r\n'
        over_500 = base_hdr + (b'p' * (limit + 1 - len(base_hdr) - 4)) + b'\r\n\r\n'
        self.assertEqual(len(exact_500), limit)
        self.assertEqual(len(over_500), limit + 1)

        with loopback_server(lambda c, _: c.sendall(exact_500)) as (port_eq, _):
            (status, _, _, body), cs = run_ghcr_get_against_port(
                port_eq, '/v2/m', {}, {200: 1024, 404: 256}, initial_limit=limit,
            )
            self.assertEqual((status, body), (500, b''))
            self.assertEqual(cs.bytes_received, limit)
            self.assertEqual(cs.fileno(), -1)

        observed = []

        def fake_open_500(addrs, deadline):
            raw = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            raw.settimeout(max(0.01, deadline - time.monotonic()))
            raw.connect(addrs[0][4])
            cs = CountingSocket(raw)
            observed.append(cs)
            return cs

        with loopback_server(lambda c, _: c.sendall(over_500)) as (port_ov, _):
            with (
                mock.patch.object(
                    mirror.socket, 'getaddrinfo',
                    return_value=[(socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, '', ('127.0.0.1', port_ov))],
                ),
                mock.patch.object(mirror, '_open_ghcr_tls', side_effect=fake_open_500),
                mock.patch.object(mirror, 'INITIAL_WIRE_LIMIT', limit),
                mock.patch.object(mirror, 'INSPECT_TIMEOUT', 2.0),
            ):
                with self.assertRaises(mirror.MirrorError):
                    mirror._ghcr_get('/v2/m', {}, {200: 1024, 404: 256})
        self.assertEqual(observed[-1].bytes_received, limit + 1)
        self.assertEqual(observed[-1].fileno(), -1)

    def test_1xx_rejection_encoding_framing_truncation_and_trickle_deadlines(self):
        # 100 Continue and 103 Early Hints rejected directly by _StrictHTTPResponse._read_status()
        for interim in (
            b'HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok',
            b'HTTP/1.1 103 Early Hints\r\nLink: </x>\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok',
        ):
            with loopback_server(lambda c, _, raw=interim: c.sendall(raw)) as (port, _):
                with self.assertRaises(mirror.MirrorError):
                    run_ghcr_get_against_port(port, '/v2/m', {}, {200: 1024})

        # Non-identity Content-Encoding, unframed close-delimited, oversized Content-Length,
        # oversized chunked decoded body, truncated Content-Length, truncated chunked
        bad_responses = [
            b'HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: 2\r\n\r\nok',
            b'HTTP/1.1 200 OK\r\nConnection: close\r\n\r\nhello',
            b'HTTP/1.1 200 OK\r\nContent-Length: 999\r\n\r\n' + b'x' * 999,
            b'HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n40\r\n' + (b'a' * 64) + b'\r\n0\r\n\r\n',
            b'HTTP/1.1 200 OK\r\nContent-Length: 20\r\nConnection: close\r\n\r\nshort',
            b'HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n5\r\nhi',
        ]
        for raw_resp in bad_responses:
            with loopback_server(lambda c, _, raw=raw_resp: c.sendall(raw)) as (port, _):
                with self.assertRaises(mirror.MirrorError):
                    run_ghcr_get_against_port(port, '/v2/m', {}, {200: 32})

        # Post-DNS slow-trickle headers killed at wall-clock deadline
        def trickle_headers(conn, _):
            conn.sendall(b'HTTP/1.1 200 OK\r\n')
            for idx in range(30):
                conn.sendall(f'X-T-{idx}: v\r\n'.encode('ascii'))
                time.sleep(0.04)

        with loopback_server(trickle_headers) as (port, _):
            with self.assertRaises(mirror.MirrorError):
                run_ghcr_get_against_port(port, '/v2/m', {}, {200: 1024}, timeout=0.2)

        # Post-DNS slow-trickle chunk framing killed at wall-clock deadline
        def trickle_chunks(conn, _):
            conn.sendall(b'HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n')
            for _ in range(30):
                conn.sendall(b'1\r\na\r\n')
                time.sleep(0.04)

        with loopback_server(trickle_chunks) as (port, _):
            with self.assertRaises(mirror.MirrorError):
                run_ghcr_get_against_port(port, '/v2/m', {}, {200: 1024}, timeout=0.2)

        # getaddrinfo OSError fails closed
        with mock.patch.object(mirror.socket, 'getaddrinfo', side_effect=socket.gaierror('dns down')):
            with self.assertRaises(mirror.MirrorError):
                mirror._ghcr_get('/token', {}, {200: 1024})

    def test_bounded_socket_unit_edges_and_tls_open_handshake(self):
        # Exercise direct recv/send/sendall/set_wire_limit/post-overflow budget/_decref edges
        a, b = socket.socketpair()
        try:
            b.sendall(b'abcdef')
            wrapper = mirror._BoundedDeadlineSocket(a, time.monotonic() + 5.0, 4)
            self.assertEqual(wrapper.recv(2), b'ab')
            self.assertEqual(wrapper.send(b'hi'), 2)
            self.assertEqual(b.recv(2), b'hi')
            wrapper.sendall(b'xy')
            self.assertEqual(b.recv(2), b'xy')
            with self.assertRaises(mirror.MirrorError):
                wrapper.set_wire_limit(1)
            # Trigger overflow via recv, then confirm subsequent recv_into/recv stays fail-closed
            with self.assertRaises(mirror.MirrorError):
                wrapper.recv(10)
            with self.assertRaises(mirror.MirrorError):
                wrapper.recv_into(bytearray(4))
            # Zero-byte send raises OSError
            zero_sock = mock.Mock()
            zero_sock.send.return_value = 0
            zw = mirror._BoundedDeadlineSocket(zero_sock, time.monotonic() + 5.0, 10)
            with self.assertRaises(OSError):
                zw.sendall(b'abc')
            # Expired deadline raises TimeoutError
            ew = mirror._BoundedDeadlineSocket(zero_sock, time.monotonic() - 1.0, 10)
            with self.assertRaises(TimeoutError):
                ew.recv(1)
            # _decref_socketios when _io_refs == 0 and close before decref
            c1, c2 = socket.socketpair()
            try:
                rw = mirror._BoundedDeadlineSocket(c1, time.monotonic() + 5.0, 10)
                rw._decref_socketios()
                fp = rw.makefile('rb')
                rw.close()  # deferred while _io_refs == 1
                self.assertNotEqual(c1.fileno(), -1)
                fp.close()  # drops _io_refs to 0 and closes c1
                self.assertEqual(c1.fileno(), -1)
            finally:
                c2.close()
        finally:
            a.close()
            b.close()

        # _handshake_with_deadline: WantRead, WantWrite, success, timeout branches
        calls = iter([ssl.SSLWantReadError(), ssl.SSLWantWriteError(), None])
        fake_tls = mock.Mock()

        def do_hs():
            res = next(calls)
            if isinstance(res, Exception):
                raise res

        fake_tls.do_handshake.side_effect = do_hs
        with mock.patch.object(mirror.select, 'select', side_effect=[([fake_tls], [], []), ([], [fake_tls], [])]):
            mirror._handshake_with_deadline(fake_tls, time.monotonic() + 5.0)
        fake_tls.setblocking.assert_any_call(False)
        fake_tls.setblocking.assert_any_call(True)

        # Handshake WantRead timeout, WantWrite timeout, and already-expired deadline
        fake_tls.do_handshake.side_effect = ssl.SSLWantReadError()
        with mock.patch.object(mirror.select, 'select', return_value=([], [], [])):
            with self.assertRaises(TimeoutError):
                mirror._handshake_with_deadline(fake_tls, time.monotonic() + 5.0)
        fake_tls.do_handshake.side_effect = ssl.SSLWantWriteError()
        with mock.patch.object(mirror.select, 'select', return_value=([], [], [])):
            with self.assertRaises(TimeoutError):
                mirror._handshake_with_deadline(fake_tls, time.monotonic() + 5.0)
        with self.assertRaises(TimeoutError):
            mirror._handshake_with_deadline(fake_tls, time.monotonic() - 1.0)

        # _open_ghcr_tls: empty addrs, expired deadline, OSError fallback -> success, TimeoutError, KeyboardInterrupt
        with self.assertRaises(OSError):
            mirror._open_ghcr_tls([], time.monotonic() + 5.0)
        addrs = [
            (socket.AF_INET, socket.SOCK_STREAM, 0, '', ('127.0.0.1', 1)),
            (socket.AF_INET, socket.SOCK_STREAM, 0, '', ('127.0.0.1', 2)),
        ]
        with self.assertRaises(TimeoutError):
            mirror._open_ghcr_tls(addrs, time.monotonic() - 1.0)

        s1, s2, wrapped = mock.Mock(), mock.Mock(), mock.Mock()
        s1.connect.side_effect = ConnectionRefusedError('refused')
        fake_ctx = mock.Mock()
        fake_ctx.wrap_socket.return_value = wrapped
        with (
            mock.patch.object(mirror.ssl, 'create_default_context', return_value=fake_ctx),
            mock.patch.object(mirror.socket, 'socket', side_effect=[s1, s2]),
            mock.patch.object(mirror, '_handshake_with_deadline'),
        ):
            self.assertIs(mirror._open_ghcr_tls(addrs, time.monotonic() + 5.0), wrapped)
        s1.close.assert_called_once()

        s_to = mock.Mock()
        s_to.connect.side_effect = TimeoutError('slow')
        with (
            mock.patch.object(mirror.ssl, 'create_default_context', return_value=fake_ctx),
            mock.patch.object(mirror.socket, 'socket', return_value=s_to),
        ):
            with self.assertRaises(TimeoutError):
                mirror._open_ghcr_tls(addrs, time.monotonic() + 5.0)
        s_to.close.assert_called_once()

        s_kb = mock.Mock()
        s_kb.connect.side_effect = KeyboardInterrupt()
        with (
            mock.patch.object(mirror.ssl, 'create_default_context', return_value=fake_ctx),
            mock.patch.object(mirror.socket, 'socket', return_value=s_kb),
        ):
            with self.assertRaises(KeyboardInterrupt):
                mirror._open_ghcr_tls(addrs, time.monotonic() + 5.0)
        s_kb.close.assert_called_once()


class InspectMirrorVerifyCliTests(unittest.TestCase):
    def test_fetch_token_and_inspect_digest_contracts(self):
        # Invalid ref_token
        with self.assertRaises(mirror.MirrorError):
            mirror.inspect_digest('../evil', None)

        # Token exchange: anonymous sends no Authorization, auth sends Basic
        seen_headers = []

        def fake_get(path, headers, status_limits):
            seen_headers.append((path, headers, status_limits))
            if path.startswith('/token'):
                return 200, 'application/json; charset=utf-8', None, b'{"token":"tok123"}'
            body = b'{"schemaVersion":2}'
            h = hashlib.sha256(body).hexdigest()
            return 200, 'application/vnd.oci.image.manifest.v1+json', f'sha256:{h}', body

        with mock.patch.object(mirror, '_ghcr_get', side_effect=fake_get):
            expected_hex = hashlib.sha256(b'{"schemaVersion":2}').hexdigest()
            self.assertEqual(mirror.inspect_digest(f'python-3.12-{DIGEST_A[:12]}', None), expected_hex)
            self.assertNotIn('Authorization', seen_headers[0][1])
            self.assertEqual(mirror.inspect_digest(f'sha256:{expected_hex}', 'ghs_tok'), expected_hex)
            self.assertTrue(seen_headers[2][1]['Authorization'].startswith('Basic '))

        # /token errors: non-200, wrong content-type, non-dict JSON, bad token
        for resp in (
            (403, 'application/json', None, b'{"errors":[]}'),
            (200, 'text/plain', None, b'{"token":"abc"}'),
            (200, 'application/json', None, b'["not-dict"]'),
            (200, 'application/json', None, b'{"token":""}'),
        ):
            with mock.patch.object(mirror, '_ghcr_get', return_value=resp):
                with self.assertRaises(mirror.MirrorError):
                    mirror._fetch_ghcr_token(None)

        # Manifest 200 failure cases: bad content-type, header/body mismatch, requested digest mismatch
        with mock.patch.object(mirror, '_fetch_ghcr_token', return_value='tok'):
            with mock.patch.object(mirror, '_ghcr_get', return_value=(200, 'text/html', None, b'<html/>')):
                with self.assertRaises(mirror.MirrorError):
                    mirror.inspect_digest(f'tag-{DIGEST_A[:12]}', None)
            with mock.patch.object(
                mirror, '_ghcr_get',
                return_value=(200, 'application/vnd.oci.image.index.v1+json', f'sha256:{"0" * 64}', b'{}'),
            ):
                with self.assertRaises(mirror.MirrorError):
                    mirror.inspect_digest(f'tag-{DIGEST_A[:12]}', None)
            with mock.patch.object(
                mirror, '_ghcr_get',
                return_value=(200, 'application/vnd.oci.image.index.v1+json', None, b'{}'),
            ):
                with self.assertRaises(mirror.MirrorError):
                    mirror.inspect_digest(f'sha256:{DIGEST_A}', None)

            # 404 valid MANIFEST_UNKNOWN and NAME_UNKNOWN -> None
            for code in ('MANIFEST_UNKNOWN', 'NAME_UNKNOWN'):
                body = json.dumps({'errors': [{'code': code}]}).encode('utf-8')
                with mock.patch.object(mirror, '_ghcr_get', return_value=(404, 'application/json', None, body)):
                    self.assertIsNone(mirror.inspect_digest(f'tag-{DIGEST_A[:12]}', None))

            # 404 invalid/non-OCI bodies -> MirrorError
            bad_404s = [
                (404, 'text/html', None, b'not found'),
                (404, 'application/json', None, b'{' * 20000),
                (404, 'application/json', None, b'not-json'),
                (404, 'application/json', None, b'{"errors":[]}'),
                (404, 'application/json', None, b'{"errors":[{"code":"UNAUTHORIZED"}]}'),
            ]
            for resp in bad_404s:
                with mock.patch.object(mirror, '_ghcr_get', return_value=resp):
                    with self.assertRaises(mirror.MirrorError):
                        mirror.inspect_digest(f'tag-{DIGEST_A[:12]}', None)

            # Every non-200/non-404 status fails closed
            for st in (204, 302, 400, 401, 403, 429, 500, 501, 502, 503):
                with mock.patch.object(mirror, '_ghcr_get', return_value=(st, '', None, b'')):
                    with self.assertRaises(mirror.MirrorError):
                        mirror.inspect_digest(f'tag-{DIGEST_A[:12]}', None)

    def test_mirror_entry_verify_and_cli_flows(self):
        entry = mirror.ImageEntry(
            name='python',
            upstream_repo='docker.io/library/python',
            upstream_tag='3.12-bookworm',
            mirror_tag=f'python-3.12-bookworm-{DIGEST_A[:12]}',
            digest=f'sha256:{DIGEST_A}',
        )
        manifest = mirror.MirrorManifest(schema=1, mirror_repo=mirror.MIRROR_REPO, images=(entry,))

        # Already mirrored idempotent skip
        with (
            mock.patch.object(mirror, 'inspect_digest', side_effect=[DIGEST_A, DIGEST_A]),
            mock.patch.object(mirror, 'run_bounded') as run_mock,
            redirect_stdout(io.StringIO()),
        ):
            mirror.mirror_entry(entry, mirror.MIRROR_REPO, {'TMPDIR': '/tmp'}, Path('/tmp/a'), 'tok')
            run_mock.assert_not_called()

        # Refuse to overwrite existing tag pointing to different digest
        with mock.patch.object(mirror, 'inspect_digest', return_value=DIGEST_B):
            with self.assertRaises(mirror.MirrorError):
                mirror.mirror_entry(entry, mirror.MIRROR_REPO, {'TMPDIR': '/tmp'}, Path('/tmp/a'), 'tok')

        # Missing tag -> copy + post-push readback succeeds
        with (
            mock.patch.object(mirror, 'inspect_digest', side_effect=[None, DIGEST_A, DIGEST_A]),
            mock.patch.object(mirror, 'run_bounded', return_value=(0, b'', b'')) as run_mock,
            redirect_stdout(io.StringIO()),
        ):
            mirror.mirror_entry(entry, mirror.MIRROR_REPO, {'TMPDIR': '/tmp'}, Path('/tmp/auth.json'), 'tok')
            cmd = run_mock.call_args[0][0]
            self.assertIn('--src-no-creds', cmd)
            self.assertIn('--quiet', cmd)
            self.assertIn('--preserve-digests', cmd)
            self.assertNotIn('tok', ' '.join(cmd))

        # Copy non-zero exit, post-push digest mismatch, post-push tag mismatch
        with (
            mock.patch.object(mirror, 'inspect_digest', return_value=None),
            mock.patch.object(mirror, 'run_bounded', return_value=(1, b'', b'err')),
        ):
            with self.assertRaises(mirror.MirrorError):
                mirror.mirror_entry(entry, mirror.MIRROR_REPO, {'TMPDIR': '/tmp'}, Path('/tmp/a'), 'tok')
        with (
            mock.patch.object(mirror, 'inspect_digest', side_effect=[None, DIGEST_B]),
            mock.patch.object(mirror, 'run_bounded', return_value=(0, b'', b'')),
        ):
            with self.assertRaises(mirror.MirrorError):
                mirror.mirror_entry(entry, mirror.MIRROR_REPO, {'TMPDIR': '/tmp'}, Path('/tmp/a'), 'tok')
        with (
            mock.patch.object(mirror, 'inspect_digest', side_effect=[None, DIGEST_A, DIGEST_B]),
            mock.patch.object(mirror, 'run_bounded', return_value=(0, b'', b'')),
        ):
            with self.assertRaises(mirror.MirrorError):
                mirror.mirror_entry(entry, mirror.MIRROR_REPO, {'TMPDIR': '/tmp'}, Path('/tmp/a'), 'tok')

        # verify_public_pull success and failure
        with tempfile.TemporaryDirectory() as tmp:
            env = {'TMPDIR': tmp}
            with mock.patch.object(mirror, 'run_bounded', return_value=(0, b'', b'')) as run_mock:
                mirror.verify_public_pull(entry, mirror.MIRROR_REPO, env)
                cmd = run_mock.call_args[0][0]
                self.assertEqual(cmd[:5], [mirror.SKOPEO, '--override-os=linux', '--override-arch=amd64', 'copy', '--quiet'])
                self.assertIn('--src-no-creds', cmd)
            with mock.patch.object(mirror, 'run_bounded', return_value=(2, b'', b'fail')):
                with self.assertRaises(mirror.MirrorError):
                    mirror.verify_public_pull(entry, mirror.MIRROR_REPO, env)

        # verify_manifest_entries: public success, non-public success, digest fail, tag fail
        with (
            mock.patch.object(mirror, 'inspect_digest', side_effect=[DIGEST_A, DIGEST_A]),
            mock.patch.object(mirror, 'verify_public_pull') as pull_mock,
            redirect_stdout(io.StringIO()),
        ):
            mirror.verify_manifest_entries(manifest, public=True, token=None)
            pull_mock.assert_called_once()
        with (
            mock.patch.object(mirror, 'inspect_digest', side_effect=[DIGEST_A, DIGEST_A]),
            mock.patch.object(mirror, 'verify_public_pull') as pull_mock,
            redirect_stdout(io.StringIO()),
        ):
            mirror.verify_manifest_entries(manifest, public=False, token='tok')
            pull_mock.assert_not_called()
        with mock.patch.object(mirror, 'inspect_digest', return_value=DIGEST_B):
            with self.assertRaises(mirror.MirrorError):
                mirror.verify_manifest_entries(manifest, public=False, token=None)
        with mock.patch.object(mirror, 'inspect_digest', side_effect=[DIGEST_A, DIGEST_B]):
            with self.assertRaises(mirror.MirrorError):
                mirror.verify_manifest_entries(manifest, public=False, token=None)

        # mirror_manifest_entries
        with mock.patch.object(mirror, 'mirror_entry') as me_mock:
            mirror.mirror_manifest_entries(manifest, 'tok')
            me_mock.assert_called_once()

        # CLI main() subcommands + error exit + __main__ entry point
        with redirect_stdout(io.StringIO()):
            self.assertEqual(mirror.main(['check']), 0)
        with mock.patch.object(mirror, 'verify_manifest_entries') as vme, redirect_stdout(io.StringIO()):
            self.assertEqual(mirror.main(['verify', '--public']), 0)
            vme.assert_called_once()
        with (
            mock.patch.dict(os.environ, {'GHCR_TOKEN': 'tok'}),
            mock.patch.object(mirror, 'mirror_manifest_entries') as mme,
            redirect_stdout(io.StringIO()),
        ):
            self.assertEqual(mirror.main(['mirror']), 0)
            mme.assert_called_once()
        with redirect_stderr(io.StringIO()):
            self.assertEqual(mirror.main(['--manifest', '/nonexistent/ci_images.json', 'check']), 1)

        # Cover `if __name__ == '__main__':`
        with (
            mock.patch.object(sys, 'argv', [str(ROOT / 'tools' / 'ci_image_mirror.py'), 'check']),
            redirect_stdout(io.StringIO()),
        ):
            with self.assertRaises(SystemExit) as cm:
                runpy.run_path(str(ROOT / 'tools' / 'ci_image_mirror.py'), run_name='__main__')
            self.assertEqual(cm.exception.code, 0)


if __name__ == '__main__':
    unittest.main()
