#!/usr/bin/env python3
"""Mirror digest-pinned CI container images to the public GHCR mirror repository."""

import argparse
import ast
import base64
from contextlib import contextmanager, suppress
from dataclasses import dataclass
import hashlib
import http.client
import io
import json
import os
from pathlib import Path
import re
import select
import shutil
import signal
import socket
import ssl
import stat
import subprocess
import sys
import tempfile
import time


ROOT = Path(__file__).resolve().parent.parent
DEFAULT_MANIFEST_PATH = ROOT / 'tools' / 'ci_images.json'
DEFAULT_SANDBOX_PATH = ROOT / 'tools' / 'ci' / 'sonar_sandbox.py'
SKOPEO = '/usr/bin/skopeo'
GHCR_HOST = 'ghcr.io'
GHCR_PORT = 443
MIRROR_REPO_PATH = 'gorban/opencode-sandbox/ci-mirror'
MIRROR_REPO = f'{GHCR_HOST}/{MIRROR_REPO_PATH}'
INSPECT_TIMEOUT = 60.0
COPY_TIMEOUT = 600.0
STOP_GRACE = 2.0
PIPE_CHUNK = 65536
MANIFEST_LIMIT = 64 * 1024
SANDBOX_SOURCE_LIMIT = 256 * 1024
MAX_IMAGES = 32
INITIAL_WIRE_LIMIT = 64 * 1024
TOKEN_LIMIT = 64 * 1024
RAW_MANIFEST_LIMIT = 4 * 1024 * 1024
ERROR_BODY_LIMIT = 16 * 1024
STDERR_LIMIT = 16 * 1024
JSON_MEDIA_TYPE = 'application/json'
SHA256_PREFIX = 'sha256:'
UTF8 = 'utf-8'
DOCKER_SCHEME = 'docker://'
SUBPROCESS_TIMEOUT_MSG = 'Subprocess exceeded wall-clock timeout'
MANIFEST_KEYS = frozenset({'schema', 'mirror_repo', 'images'})
ENTRY_KEYS = frozenset({'name', 'upstream_repo', 'upstream_tag', 'mirror_tag', 'digest'})
SANDBOX_CONSTANTS = ('PYTHON', 'PYTHON_OWN', 'SCANNER')
MANIFEST_MEDIA_TYPES = frozenset({
    'application/vnd.oci.image.index.v1+json',
    'application/vnd.docker.distribution.manifest.list.v2+json',
    'application/vnd.oci.image.manifest.v1+json',
    'application/vnd.docker.distribution.manifest.v2+json',
})
ERROR_MEDIA_TYPES = frozenset({JSON_MEDIA_TYPE, 'application/vnd.oci.error.v1+json'})
MANIFEST_ACCEPT = ', '.join(sorted(MANIFEST_MEDIA_TYPES))
NOT_FOUND_CODES = frozenset({'MANIFEST_UNKNOWN', 'NAME_UNKNOWN'})
NAME_RE = re.compile(r'^[a-z][a-z0-9_]{0,31}$')
UPSTREAM_REPO_RE = re.compile(
    r'^docker\.io/[a-z0-9]+(?:[._-][a-z0-9]+)*(?:/[a-z0-9]+(?:[._-][a-z0-9]+)*){1,2}$'
)
UPSTREAM_TAG_RE = re.compile(r'^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$')
MIRROR_TAG_RE = re.compile(r'^[a-z0-9][a-z0-9._-]{0,63}$')
DIGEST_RE = re.compile(r'^sha256:[0-9a-f]{64}$')
REF_TOKEN_RE = re.compile(r'^(?:sha256:[0-9a-f]{64}|[a-z0-9][a-z0-9._-]{0,63})$')
SANDBOX_PRE_CUTOVER_RE = re.compile(
    r'^docker\.io/[a-z0-9._/-]+(?::[A-Za-z0-9._-]+)?@sha256:([0-9a-f]{64})$'
)
SANDBOX_POST_CUTOVER_RE = re.compile(
    rf'^{re.escape(MIRROR_REPO)}@sha256:([0-9a-f]{{64}})$'
)


class MirrorError(RuntimeError):
    """Fail-closed error raised for manifest, registry, or subprocess violations."""


@dataclass(frozen=True)
class ImageEntry:
    name: str
    upstream_repo: str
    upstream_tag: str
    mirror_tag: str
    digest: str

    @property
    def digest_hex(self):
        return self.digest.removeprefix(SHA256_PREFIX)


@dataclass(frozen=True)
class MirrorManifest:
    schema: int
    mirror_repo: str
    images: tuple[ImageEntry, ...]


def _reject_duplicate_keys(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise MirrorError(f'Duplicate JSON key: {key!r}')
        result[key] = value
    return result


def _parse_json_strict(raw):
    try:
        text = raw.decode(UTF8)
        return json.loads(text, object_pairs_hook=_reject_duplicate_keys)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise MirrorError(f'Invalid JSON payload: {type(exc).__name__}') from None


def _read_regular_file(path, limit):
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except OSError as exc:
        raise MirrorError(f'Cannot open regular file {path}: {type(exc).__name__}') from None
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise MirrorError(f'Not a regular file: {path}')
        if info.st_size > limit:
            raise MirrorError(f'File exceeds {limit} bytes: {path}')
        with os.fdopen(fd, 'rb') as handle:
            fd = None
            data = handle.read(limit + 1)
    finally:
        if fd is not None:
            os.close(fd)
    if len(data) > limit:
        raise MirrorError(f'File exceeds {limit} bytes: {path}')
    return data


def _validate_entry_fields(raw):
    if not isinstance(raw, dict) or set(raw) != ENTRY_KEYS:
        raise MirrorError('Manifest image entry must be an object with exact allowed keys')
    for key in ENTRY_KEYS:
        if not isinstance(raw[key], str):
            raise MirrorError(f'Manifest entry field {key!r} must be a string')
    name = raw['name']
    upstream_repo = raw['upstream_repo']
    upstream_tag = raw['upstream_tag']
    mirror_tag = raw['mirror_tag']
    digest = raw['digest']
    if not NAME_RE.fullmatch(name):
        raise MirrorError(f'Invalid image name: {name!r}')
    if not UPSTREAM_REPO_RE.fullmatch(upstream_repo):
        raise MirrorError(f'Invalid upstream_repo: {upstream_repo!r}')
    if not UPSTREAM_TAG_RE.fullmatch(upstream_tag):
        raise MirrorError(f'Invalid upstream_tag: {upstream_tag!r}')
    if not DIGEST_RE.fullmatch(digest):
        raise MirrorError(f'Invalid digest: {digest!r}')
    expected_suffix = '-' + digest.removeprefix(SHA256_PREFIX)[:12]
    if not MIRROR_TAG_RE.fullmatch(mirror_tag) or not mirror_tag.endswith(expected_suffix):
        raise MirrorError(f'Invalid or non-digest-bound mirror_tag: {mirror_tag!r}')
    return ImageEntry(name, upstream_repo, upstream_tag, mirror_tag, digest)


def load_manifest(path=DEFAULT_MANIFEST_PATH):
    doc = _parse_json_strict(_read_regular_file(path, MANIFEST_LIMIT))
    if not isinstance(doc, dict) or set(doc) != MANIFEST_KEYS:
        raise MirrorError('Manifest root must be an object with exact allowed keys')
    schema = doc['schema']
    if type(schema) is not int or schema != 1:
        raise MirrorError(f'Unsupported manifest schema: {schema!r}')
    mirror_repo = doc['mirror_repo']
    if mirror_repo != MIRROR_REPO:
        raise MirrorError(f'Unexpected mirror_repo: {mirror_repo!r}')
    raw_images = doc['images']
    if not isinstance(raw_images, list) or not (1 <= len(raw_images) <= MAX_IMAGES):
        raise MirrorError('Manifest images must be a non-empty list within bounds')
    entries = []
    seen_names, seen_tags, seen_digests = set(), set(), set()
    for raw in raw_images:
        entry = _validate_entry_fields(raw)
        if entry.name in seen_names or entry.mirror_tag in seen_tags or entry.digest in seen_digests:
            raise MirrorError(f'Duplicate name, mirror_tag, or digest in manifest: {entry.name!r}')
        seen_names.add(entry.name)
        seen_tags.add(entry.mirror_tag)
        seen_digests.add(entry.digest)
        entries.append(entry)
    return MirrorManifest(schema=schema, mirror_repo=mirror_repo, images=tuple(entries))


def _extract_sandbox_constants(sandbox_path):
    raw = _read_regular_file(sandbox_path, SANDBOX_SOURCE_LIMIT)
    try:
        tree = ast.parse(raw.decode(UTF8), filename=str(sandbox_path))
    except (UnicodeDecodeError, SyntaxError) as exc:
        raise MirrorError(f'Cannot parse {sandbox_path}: {type(exc).__name__}') from None
    found = {}
    for node in tree.body:
        if not isinstance(node, ast.Assign) or len(node.targets) != 1:
            continue
        target = node.targets[0]
        if not isinstance(target, ast.Name) or target.id not in SANDBOX_CONSTANTS:
            continue
        if target.id in found:
            raise MirrorError(f'Duplicate constant assignment for {target.id}')
        if not isinstance(node.value, ast.Constant) or not isinstance(node.value.value, str):
            raise MirrorError(f'Non-string literal for {target.id}')
        found[target.id] = node.value.value
    return found


def check_sandbox_parity(manifest, sandbox_path=DEFAULT_SANDBOX_PATH):
    found = _extract_sandbox_constants(sandbox_path)
    manifest_digests = {entry.digest for entry in manifest.images}
    for name in SANDBOX_CONSTANTS:
        if name not in found:
            raise MirrorError(f'Missing constant {name} in {sandbox_path}')
        value = found[name]
        match = SANDBOX_PRE_CUTOVER_RE.fullmatch(value) or SANDBOX_POST_CUTOVER_RE.fullmatch(value)
        if match is None:
            raise MirrorError(f'Unsupported image ref format for {name}: {value!r}')
        digest = f'{SHA256_PREFIX}{match.group(1)}'
        if digest not in manifest_digests:
            raise MirrorError(f'Digest {digest} for {name} is absent from manifest')


def _validate_token(token):
    if not isinstance(token, str) or not token or any(ord(c) <= 32 or ord(c) >= 127 for c in token):
        raise MirrorError('Token is empty or contains non-printable/whitespace characters')


def _stop_process_group(proc):
    if proc.returncode is not None:
        return
    pgid = proc.pid
    with suppress(ProcessLookupError):
        os.killpg(pgid, signal.SIGTERM)
    deadline = time.monotonic() + STOP_GRACE
    while time.monotonic() < deadline:
        if os.waitid(os.P_PID, proc.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT) is not None:
            break
        time.sleep(0.025)
    with suppress(ProcessLookupError):
        os.killpg(pgid, signal.SIGKILL)
    proc.wait()


def _drain_pipe_fd(fd, buf, limit, stream_name):
    while True:
        budget = min(PIPE_CHUNK, limit + 1 - len(buf))
        try:
            chunk = os.read(fd, budget)
        except BlockingIOError:
            return False
        if not chunk:
            return True
        buf.extend(chunk)
        if len(buf) > limit:
            raise MirrorError(f'Subprocess {stream_name} exceeded {limit} bytes')


def _poll_pipes(proc, streams, deadline):
    poller = select.poll()
    for fd in streams:
        poller.register(fd, select.POLLIN | select.POLLHUP | select.POLLERR)
    while streams:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise MirrorError(SUBPROCESS_TIMEOUT_MSG)
        events = poller.poll(max(1, int(remaining * 1000)))
        for fd, _ in events:
            buf, limit, name = streams[fd]
            if _drain_pipe_fd(fd, buf, limit, name):
                poller.unregister(fd)
                del streams[fd]
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise MirrorError(SUBPROCESS_TIMEOUT_MSG)
    try:
        return proc.wait(timeout=remaining)
    except subprocess.TimeoutExpired:
        raise MirrorError(SUBPROCESS_TIMEOUT_MSG) from None


def run_bounded(cmd, env, timeout, *, stdout_limit=STDERR_LIMIT, stderr_limit=STDERR_LIMIT):
    deadline = time.monotonic() + timeout
    proc = subprocess.Popen(
        cmd,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=env,
        shell=False,
        start_new_session=True,
    )
    out_buf, err_buf = bytearray(), bytearray()
    out_pipe, err_pipe = proc.stdout, proc.stderr
    try:
        os.set_blocking(out_pipe.fileno(), False)
        os.set_blocking(err_pipe.fileno(), False)
        streams = {
            out_pipe.fileno(): (out_buf, stdout_limit, 'stdout'),
            err_pipe.fileno(): (err_buf, stderr_limit, 'stderr'),
        }
        rc = _poll_pipes(proc, streams, deadline)
        return rc, bytes(out_buf), bytes(err_buf)
    except BaseException:
        with suppress(OSError):
            out_pipe.close()
        with suppress(OSError):
            err_pipe.close()
        _stop_process_group(proc)
        raise
    finally:
        with suppress(OSError):
            out_pipe.close()
        with suppress(OSError):
            err_pipe.close()


class _StrictHTTPResponse(http.client.HTTPResponse):
    def _read_status(self):
        version, status, reason = super()._read_status()
        if 100 <= status < 200:
            raise MirrorError(f'Unexpected interim HTTP status {status}')
        return version, status, reason


def _wire_limit_error(limit):
    return MirrorError(f'GHCR raw wire response exceeded {limit} bytes')


class _BoundedDeadlineSocket:
    def __init__(self, sock, deadline, wire_limit):
        self._sock = sock
        self._deadline = deadline
        self._wire_limit = wire_limit
        self._wire_bytes = 0
        self._io_refs = 0
        self._closed = False

    def set_wire_limit(self, new_limit):
        if self._wire_bytes > new_limit:
            raise _wire_limit_error(new_limit)
        self._wire_limit = new_limit

    def _arm(self):
        remaining = self._deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError('GHCR request exceeded wall-clock deadline')
        self._sock.settimeout(remaining)

    def _account(self, n):
        self._wire_bytes += n
        if self._wire_bytes > self._wire_limit:
            raise _wire_limit_error(self._wire_limit)
        return n

    def _wire_budget(self):
        cap = self._wire_limit + 1 - self._wire_bytes
        if cap <= 0:
            raise _wire_limit_error(self._wire_limit)
        return cap

    def recv_into(self, buf, nbytes=0, flags=0):
        self._arm()
        cap = self._wire_budget()
        req = len(buf) if nbytes == 0 else nbytes
        view = memoryview(buf)[:min(req, cap)]
        return self._account(self._sock.recv_into(view, len(view), flags))

    def recv(self, bufsize, flags=0):
        self._arm()
        cap = self._wire_budget()
        data = self._sock.recv(min(bufsize, cap), flags)
        self._account(len(data))
        return data

    def sendall(self, data, flags=0):
        view = memoryview(data)
        sent = 0
        while sent < len(view):
            self._arm()
            n = self._sock.send(view[sent:], flags)
            if n == 0:
                raise OSError('Socket closed during send')
            sent += n

    def send(self, data, flags=0):
        self._arm()
        return self._sock.send(data, flags)

    def makefile(self, _mode='r', buffering=None, *_args, **_kwargs):
        self._io_refs += 1
        return io.BufferedReader(
            socket.SocketIO(self, 'r'), buffer_size=buffering or io.DEFAULT_BUFFER_SIZE,
        )

    def _decref_socketios(self):
        if self._io_refs > 0:
            self._io_refs -= 1
        if self._closed and self._io_refs <= 0:
            self._sock.close()

    def close(self):
        self._closed = True
        if self._io_refs <= 0:
            self._sock.close()


def _handshake_with_deadline(tls, deadline):
    tls.setblocking(False)
    try:
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError('GHCR TLS handshake exceeded wall-clock deadline')
            try:
                tls.do_handshake()
                return
            except ssl.SSLWantReadError:
                if not select.select([tls], [], [], remaining)[0]:
                    raise TimeoutError('GHCR TLS handshake timed out') from None
            except ssl.SSLWantWriteError:
                if not select.select([], [tls], [], remaining)[1]:
                    raise TimeoutError('GHCR TLS handshake timed out') from None
    finally:
        tls.setblocking(True)


def _open_ghcr_tls(addrs, deadline):
    ctx = ssl.create_default_context()
    last_err = None
    for family, socktype, proto, _, sa in addrs:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError('GHCR connect exceeded wall-clock deadline')
        raw = socket.socket(family, socktype, proto)
        tls = None
        try:
            raw.settimeout(remaining)
            raw.connect(sa)
            tls = ctx.wrap_socket(raw, server_hostname=GHCR_HOST, do_handshake_on_connect=False)
            _handshake_with_deadline(tls, deadline)
            return tls
        except TimeoutError:
            with suppress(OSError):
                (tls or raw).close()
            raise
        except OSError as exc:
            last_err = exc
            with suppress(OSError):
                (tls or raw).close()
        except BaseException:
            with suppress(OSError):
                (tls or raw).close()
            raise
    raise last_err or OSError(f'Unable to connect to {GHCR_HOST}:{GHCR_PORT}')


def _read_framed_body(resp, limit, path):
    encoding = (resp.getheader('Content-Encoding') or '').strip().lower()
    if encoding not in ('', 'identity'):
        raise MirrorError(f'Unexpected Content-Encoding for {path}: {encoding!r}')
    if not resp.chunked and resp.length is None:
        raise MirrorError(f'Unframed GHCR response for {path}')
    if resp.length is not None and resp.length > limit:
        raise MirrorError(f'GHCR response Content-Length exceeded {limit} bytes for {path}')
    chunks, total = [], 0
    while True:
        chunk = resp.read1(min(PIPE_CHUNK, limit + 1 - total))
        if not chunk:
            break
        total += len(chunk)
        if total > limit:
            raise MirrorError(f'GHCR response exceeded {limit} bytes for {path}')
        chunks.append(chunk)
    if resp.length not in (None, 0):
        raise MirrorError(f'Truncated GHCR response for {path} ({resp.length} bytes missing)')
    return b''.join(chunks)


def _ghcr_get(path, headers, status_limits):
    wrapper = conn = resp = None
    try:
        addrs = socket.getaddrinfo(GHCR_HOST, GHCR_PORT, type=socket.SOCK_STREAM)
        deadline = time.monotonic() + INSPECT_TIMEOUT
        tls = _open_ghcr_tls(addrs, deadline)
        wrapper = _BoundedDeadlineSocket(tls, deadline, INITIAL_WIRE_LIMIT)
        conn = http.client.HTTPSConnection(GHCR_HOST, GHCR_PORT, timeout=INSPECT_TIMEOUT)
        conn.response_class = _StrictHTTPResponse
        conn.sock = wrapper
        conn.request('GET', path, headers={'Accept-Encoding': 'identity', **headers})
        resp = conn.getresponse()
        limit = status_limits.get(resp.status)
        if limit is None:
            return resp.status, '', None, b''
        wrapper.set_wire_limit(INITIAL_WIRE_LIMIT + limit)
        body = _read_framed_body(resp, limit, path)
        return resp.status, resp.getheader('Content-Type') or '', resp.getheader('Docker-Content-Digest'), body
    except (OSError, http.client.HTTPException) as exc:
        raise MirrorError(f'GHCR HTTPS request failed for {path}: {type(exc).__name__}') from None
    finally:
        for obj in (resp, conn, wrapper):
            if obj is not None:
                with suppress(OSError, http.client.HTTPException):
                    obj.close()


def _media_type(content_type):
    return content_type.split(';', 1)[0].strip().lower()


def _fetch_ghcr_token(token):
    headers = {'Accept': JSON_MEDIA_TYPE}
    if token is not None:
        _validate_token(token)
        encoded = base64.b64encode(f'x-access-token:{token}'.encode(UTF8)).decode('ascii')
        headers['Authorization'] = f'Basic {encoded}'
    path = f'/token?service={GHCR_HOST}&scope=repository:{MIRROR_REPO_PATH}:pull'
    status, content_type, _, body = _ghcr_get(path, headers, {200: TOKEN_LIMIT})
    if status != 200 or _media_type(content_type) != JSON_MEDIA_TYPE:
        raise MirrorError(f'GHCR token exchange failed (HTTP {status})')
    doc = _parse_json_strict(body)
    bearer = doc.get('token') if isinstance(doc, dict) else None
    _validate_token(bearer)
    return bearer


def _is_structured_manifest_not_found(content_type, body):
    if len(body) > ERROR_BODY_LIMIT or _media_type(content_type) not in ERROR_MEDIA_TYPES:
        return False
    try:
        doc = _parse_json_strict(body)
    except MirrorError:
        return False
    errors = doc.get('errors') if isinstance(doc, dict) else None
    if not isinstance(errors, list) or not errors:
        return False
    return all(isinstance(err, dict) and err.get('code') in NOT_FOUND_CODES for err in errors)


def inspect_digest(ref_token, token):
    if not REF_TOKEN_RE.fullmatch(ref_token):
        raise MirrorError(f'Invalid manifest reference token: {ref_token!r}')
    bearer = _fetch_ghcr_token(token)
    path = f'/v2/{MIRROR_REPO_PATH}/manifests/{ref_token}'
    status, content_type, header_digest, body = _ghcr_get(
        path,
        {'Authorization': f'Bearer {bearer}', 'Accept': MANIFEST_ACCEPT},
        {200: RAW_MANIFEST_LIMIT, 404: ERROR_BODY_LIMIT},
    )
    if status == 200:
        if _media_type(content_type) not in MANIFEST_MEDIA_TYPES:
            raise MirrorError(f'Unexpected manifest Content-Type for {ref_token}: {content_type!r}')
        digest_hex = hashlib.sha256(body).hexdigest()
        full_digest = f'{SHA256_PREFIX}{digest_hex}'
        if header_digest is not None and header_digest.strip() != full_digest:
            raise MirrorError(f'Header/body digest mismatch for {ref_token}')
        if ref_token.startswith(SHA256_PREFIX) and ref_token != full_digest:
            raise MirrorError(f'Requested digest mismatch for {ref_token}')
        return digest_hex
    if status == 404 and _is_structured_manifest_not_found(content_type, body):
        return None
    raise MirrorError(f'GHCR manifest inspect failed for {ref_token} (HTTP {status})')


def _wipe_authfile(path):
    try:
        fd = os.open(path, os.O_WRONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except FileNotFoundError:
        return
    try:
        info = os.fstat(fd)
        if stat.S_ISREG(info.st_mode) and info.st_size > 0:
            with os.fdopen(fd, 'wb') as handle:
                fd = None
                handle.write(b'\x00' * info.st_size)
                handle.flush()
    finally:
        if fd is not None:
            os.close(fd)


@contextmanager
def mirror_scratch(token):
    root = Path(tempfile.mkdtemp(prefix='oc-mirror-'))
    authfile = None
    try:
        for name in ('home', 'tmp', 'run'):
            (root / name).mkdir(mode=0o700)
        env = {
            'PATH': '/usr/bin:/bin',
            'LC_ALL': 'C.UTF-8',
            'HOME': str(root / 'home'),
            'TMPDIR': str(root / 'tmp'),
            'XDG_RUNTIME_DIR': str(root / 'run'),
        }
        if token is not None:
            _validate_token(token)
            authfile = root / 'auth.json'
            encoded = base64.b64encode(f'x-access-token:{token}'.encode(UTF8)).decode('ascii')
            payload = json.dumps({'auths': {GHCR_HOST: {'auth': encoded}}}).encode('ascii')
            fd = os.open(authfile, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
            with os.fdopen(fd, 'wb') as handle:
                handle.write(payload)
        yield env, authfile
    finally:
        if authfile is not None:
            with suppress(OSError):
                _wipe_authfile(authfile)
        shutil.rmtree(root, ignore_errors=False)


def mirror_entry(entry, mirror_repo, env, authfile, token):
    expected_hex = entry.digest_hex
    tag_ref = f'{mirror_repo}:{entry.mirror_tag}'
    tag_digest = inspect_digest(entry.mirror_tag, token)
    if tag_digest is not None and tag_digest != expected_hex:
        raise MirrorError(f'Refusing to overwrite existing tag {tag_ref} (points to {SHA256_PREFIX}{tag_digest})')
    if tag_digest == expected_hex and inspect_digest(entry.digest, token) == expected_hex:
        print(f'OK already mirrored {entry.name} ({entry.mirror_tag} -> {entry.digest})', flush=True)
        return
    cmd = [
        SKOPEO, 'copy', '--quiet', '--all', '--preserve-digests',
        '--src-tls-verify=true', '--dest-tls-verify=true',
        '--src-no-creds', '--retry-times=3',
        f'--dest-authfile={authfile}',
        '--', f'{DOCKER_SCHEME}{entry.upstream_repo}@{entry.digest}', f'{DOCKER_SCHEME}{tag_ref}',
    ]
    rc, _, _ = run_bounded(cmd, env, COPY_TIMEOUT)
    if rc != 0:
        raise MirrorError(f'skopeo copy failed for {entry.name} (exit {rc})')
    if inspect_digest(entry.digest, token) != expected_hex:
        raise MirrorError(f'Post-push digest verification failed for {mirror_repo}@{entry.digest}')
    if inspect_digest(entry.mirror_tag, token) != expected_hex:
        raise MirrorError(f'Post-push tag verification failed for {tag_ref}')
    print(f'MIRRORED {entry.name} ({entry.mirror_tag} -> {entry.digest})', flush=True)


def verify_public_pull(entry, mirror_repo, env):
    with tempfile.TemporaryDirectory(prefix='oc-verify-pull-', dir=env['TMPDIR']) as dest:
        cmd = [
            SKOPEO, '--override-os=linux', '--override-arch=amd64',
            'copy', '--quiet', '--src-no-creds', '--src-tls-verify=true',
            '--retry-times=3', '--', f'{DOCKER_SCHEME}{mirror_repo}@{entry.digest}', f'dir:{dest}',
        ]
        rc, _, _ = run_bounded(cmd, env, COPY_TIMEOUT)
        if rc != 0:
            raise MirrorError(f'Public credential-free pull failed for {entry.name} (exit {rc})')


def verify_manifest_entries(manifest, *, public, token):
    with mirror_scratch(None) as (env, _):
        for entry in manifest.images:
            expected_hex = entry.digest_hex
            if inspect_digest(entry.digest, token) != expected_hex:
                raise MirrorError(f'Digest verification failed for {manifest.mirror_repo}@{entry.digest}')
            if inspect_digest(entry.mirror_tag, token) != expected_hex:
                raise MirrorError(f'Tag verification failed for {manifest.mirror_repo}:{entry.mirror_tag}')
            if public:
                verify_public_pull(entry, manifest.mirror_repo, env)
            print(f'VERIFIED {entry.name} ({entry.mirror_tag} -> {entry.digest})', flush=True)


def mirror_manifest_entries(manifest, token):
    with mirror_scratch(token) as (env, authfile):
        for entry in manifest.images:
            mirror_entry(entry, manifest.mirror_repo, env, authfile, token)


def _parse_args(argv):
    parser = argparse.ArgumentParser(description='Mirror and verify digest-pinned CI images on GHCR.')
    parser.add_argument('--manifest', type=Path, default=DEFAULT_MANIFEST_PATH)
    parser.add_argument('--sandbox', type=Path, default=DEFAULT_SANDBOX_PATH)
    sub = parser.add_subparsers(dest='command', required=True)
    sub.add_parser('check')
    verify_p = sub.add_parser('verify')
    verify_p.add_argument('--public', action='store_true')
    sub.add_parser('mirror')
    return parser.parse_args(argv)


def main(argv=None):
    args = _parse_args(argv)
    try:
        manifest = load_manifest(args.manifest)
        if args.command == 'check':
            check_sandbox_parity(manifest, args.sandbox)
            print(f'OK manifest validated ({len(manifest.images)} images)', flush=True)
        elif args.command == 'verify':
            token = None if args.public else os.environ.get('GHCR_TOKEN')
            verify_manifest_entries(manifest, public=args.public, token=token)
        else:
            token = os.environ.get('GHCR_TOKEN', '')
            mirror_manifest_entries(manifest, token)
    except MirrorError as exc:
        print(f'ERROR: {exc}', file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
