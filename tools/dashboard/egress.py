"""Confined Placement 4-D oc_egress relay orchestration for dashboard boxes and image builds.

Every networked dashboard workload (`generator-cache`, `resolve`, `refresh-install`, `canary-relay`, and `image build`)
runs with `--network=none` (or `--network=ns:<shim>` for `podman build`, where the shim container
itself has `--network=none`) and reaches the outside world exclusively through a per-session
confined `oc_egress` L7 `registries-only` relay container.

Nothing here weakens `box.py`'s Podman guard: every Podman invocation goes through `box.host_command`
and `box.run_command`, every container carries the session's label and a closed name prefix, every
relay and shim container is verified via `check_mounts_conf()`, `podman init`, `inspect`, and OCI
`config.json` read-back before `podman start`, and every mount source lies strictly below the current
session's scratch directory.
"""

from __future__ import annotations

import base64
import contextlib
import dataclasses
import datetime
import errno
import fcntl
import functools
import hashlib
import json
import os
import pathlib
import re
import secrets
import shutil
import stat
import sys
import threading
import time
import types

from oc_egress.config import StepAllowlist
from oc_egress.host_view import (
    HostViewControlClient,
    LinuxNetlinkHostView,
    connect_control_uds_safe,
)
from oc_egress.launcher import (
    RELAY_CTRL_MOUNT_TARGET,
    RELAY_EGRESS_MOUNT_TARGET,
    RELAY_NETWORK_ARG,
    RELAY_NONCE_MOUNT_TARGET,
    allocate_mcs_pair,
    validate_mcs_level,
    write_launch_nonce,
)
from oc_egress.seccomp import write_seccomp_profile

REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]

# Pinned Python 3.14 Debian Bookworm base image (created 2026-11-24; provides /usr/local/bin/python3
# and the system CA bundle /usr/lib/ssl/cert.pem for Phase 1 TLS verification).
RELAY_IMAGE_REF = (
    'docker.io/library/python@sha256:'
    '65e09d48d9005cdb8d1bde2e56462817859655bc06b8828d60bed4cfbbaf76d1'
)
RELAY_PYTHON_BIN = '/usr/local/bin/python3'
RELAY_PKG_MOUNT_TARGET = '/opt/oc_egress'
SHIM_READY_MOUNT_TARGET = '/run/shim-ready'
SHIM_READY_FILE_IN_CONTAINER = SHIM_READY_MOUNT_TARGET + '/ready'
EGRESS_SHIM_MOUNT_TARGET = '/opt/egress-shim'
EGRESS_SHIM_ENTRY = EGRESS_SHIM_MOUNT_TARGET + '/launch.mjs'
EGRESS_SHIM_SOURCE = REPO_ROOT / 'tools' / 'dashboard' / 'egress-shim.mjs'
EGRESS_SHIM_SHA256 = '12cfc3020a3d932dd9ab39f6feb393aa6322a9e9d16b546336412aa1d9b8e470'
GENERATOR_FETCH_MOUNT_TARGET = '/opt/gen-fetch'
GENERATOR_FETCH_ENTRY = GENERATOR_FETCH_MOUNT_TARGET + '/fetch.mjs'
GENERATOR_FETCH_SOURCE = REPO_ROOT / 'tools' / 'dashboard' / 'generator-fetch.mjs'
GENERATOR_FETCH_SHA256 = 'c622ccb63cb8c812cc8b34112544503292f72647c29a95f7e0b98bbdf0685587'
REVIEW_POLICY_PATH = REPO_ROOT / 'tools' / 'dashboard' / 'review-policy.json'
RELAY_SOCK_IN_CONTAINER = RELAY_EGRESS_MOUNT_TARGET + '/relay.sock'
CTRL_SOCK_IN_CONTAINER = RELAY_CTRL_MOUNT_TARGET + '/hostview.sock'
NONCE_FILE_IN_CONTAINER = RELAY_NONCE_MOUNT_TARGET + '/control.nonce'

RELAY_NAME_PREFIX = 'oc-dashboard-relay-'
SHIM_NAME_PREFIX = 'oc-dashboard-shim-'
RELAY_PIDS_LIMIT = '128'
RELAY_MEMORY = '512m'
RELAY_MEMORY_BYTES = 512 * 1024 * 1024
RELAY_TMPFS = '/tmp:rw,size=64m'
SECURITY_OPT_FLAG = '--security-opt'
UTF8_ENCODING = 'utf-8'
ASCII_ENCODING = 'ascii'
DECODE_ERRORS = 'replace'
MOUNT_RO_Z = 'ro,Z'
MOUNT_RW_Z = 'rw,Z'
NPM_REGISTRY_HOST = 'registry.npmjs.org'
RELAY_ENV = (
    ('HOME', '/nonexistent'),
    ('LANG', 'C.UTF-8'),
)
SHIM_ENV = (
    ('HOME', '/nonexistent'),
    ('LANG', 'C.UTF-8'),
)
RELAY_ENTRY = RELAY_PKG_MOUNT_TARGET + '/run_relay.py'
SHIM_ENTRY = RELAY_PKG_MOUNT_TARGET + '/run_shim.py'
_RELAY_BOOTSTRAP = (
    f"import sys\nsys.path.insert(0, {RELAY_PKG_MOUNT_TARGET!r})\n"
    "from oc_egress.relay import main\nraise SystemExit(main())\n"
).encode(ASCII_ENCODING)
_SHIM_BOOTSTRAP = (
    f"import sys\nsys.path.insert(0, {RELAY_PKG_MOUNT_TARGET!r})\n"
    "from oc_egress.shim import main\nraise SystemExit(main())\n"
).encode(ASCII_ENCODING)
SHIM_BUILD_PORT = 18080
SOCK_READY_TIMEOUT_S = 15.0
HOST_SECCOMP_DEFAULT = '/usr/share/containers/seccomp.json'
OC_EGRESS_MAX_FILE_BYTES = 512 * 1024
OC_EGRESS_FILES = (
    '__init__.py',
    'config.py',
    'control_ipc.py',
    'host_view.py',
    'launcher.py',
    'loopback_splicer.py',
    'policy.py',
    'relay.py',
    'seccomp.py',
    'shim.py',
    'tls_inspect.py',
    'tun_bridge.py',
)

GENERATOR_CACHE_DIRNAME = 'generator-cache'
GENERATOR_CACHE_EVIDENCE_FILENAME = 'generator-cache-evidence.json'
GENERATOR_CACHE_LOCK_FILENAME = '.generator-cache.lock'
_STAGE_PREFIX = f'.{GENERATOR_CACHE_DIRNAME}.stage.'
_EVIDENCE_TMP_PREFIX = f'.{GENERATOR_CACHE_EVIDENCE_FILENAME}.tmp.'
_PUBLICATION_LEFTOVER_RE = re.compile(f'(?:{re.escape(_STAGE_PREFIX)}|{re.escape(_EVIDENCE_TMP_PREFIX)})[0-9]+[.][0-9a-f]{{16}}')
GENERATOR_TARBALL_CAP = 4 * 1024 * 1024
GENERATOR_POLICY_CAP = 1024 * 1024
_DIR_OPEN_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
_FILE_OPEN_FLAGS = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
_HEX32_RE = re.compile(r'^[0-9a-f]{32}$', re.ASCII)
_HEX64_RE = re.compile(r'^[0-9a-f]{64}$', re.ASCII)
_FORBIDDEN_LIFECYCLE_SCRIPTS = frozenset((
    'preinstall',
    'install',
    'postinstall',
    'prepare',
    'preprepare',
    'postprepare',
))
_PACKUMENT_FILENAMES = types.MappingProxyType({
    'sv': 'sv-packument.json',
    '@sveltejs/sv-utils': 'sv-utils-packument.json',
})
_GENERATOR_CACHE_RECOVERY_HINT = (
    f'inspect and remove the damaged {GENERATOR_CACHE_DIRNAME} directory before re-running acquisition'
)

# Decision 12: closed per-step registries-only allowlists (never widened by env or data files).
DASHBOARD_ALLOWLISTS = types.MappingProxyType({
    'resolve': StepAllowlist(
        'resolve',
        frozenset({NPM_REGISTRY_HOST}),
        frozenset({443}),
    ),
    GENERATOR_CACHE_DIRNAME: StepAllowlist(
        GENERATOR_CACHE_DIRNAME,
        frozenset({NPM_REGISTRY_HOST}),
        frozenset({443}),
    ),
    'refresh-install': StepAllowlist(
        'refresh-install',
        frozenset({NPM_REGISTRY_HOST}),
        frozenset({443}),
    ),
    'image-build-userspace': StepAllowlist(
        'image-build-userspace',
        frozenset({'snapshot.ubuntu.com'}),
        frozenset({443}),
    ),
    'image-build-browsers': StepAllowlist(
        'image-build-browsers',
        frozenset({
            'snapshot.ubuntu.com',
            'cdn.playwright.dev',
            'playwright.download.prss.microsoft.com',
            'playwright-akamai.azureedge.net',
            'playwright-verizon.azureedge.net',
        }),
        frozenset({443}),
    ),
    'canary-relay': StepAllowlist(
        'canary-relay',
        frozenset({NPM_REGISTRY_HOST}),
        frozenset({443}),
    ),
})

BUILD_PROXY_KEYS = ('http_proxy', 'https_proxy', 'HTTP_PROXY', 'HTTPS_PROXY')
BUILD_NOPROXY_KEYS = ('no_proxy', 'NO_PROXY')


@dataclasses.dataclass(frozen=True)
class EgressDirs:
    """Private 0700 host directories below `<persistent>/scratch/<session>/egress`."""

    root: pathlib.Path
    sock_dir: pathlib.Path
    ctrl_dir: pathlib.Path
    nonce_dir: pathlib.Path
    pkg_dir: pathlib.Path
    shim_dir: pathlib.Path
    seccomp_path: pathlib.Path
    shim_pkg_dir: pathlib.Path | None = None
    shim_ready_dir: pathlib.Path | None = None


def allowlist_for(step_name: str) -> StepAllowlist:
    """Return the closed StepAllowlist for `step_name`, or raise ValueError."""
    entry = DASHBOARD_ALLOWLISTS.get(step_name)
    if entry is None:
        raise ValueError(f'unknown relayed dashboard step: {step_name!r}')
    return entry


def relay_command_for(step_name: str, instance_id: str) -> tuple[str, ...]:
    """Build the exact immutable relay container command for `step_name`."""
    allowlist = allowlist_for(step_name)
    cmd: list[str] = [
        RELAY_PYTHON_BIN,
        '-I',
        '-B',
        RELAY_ENTRY,
        '--instance-id',
        instance_id,
        '--egress-sock',
        RELAY_SOCK_IN_CONTAINER,
        '--ctrl-sock',
        CTRL_SOCK_IN_CONTAINER,
        '--nonce-file',
        NONCE_FILE_IN_CONTAINER,
        '--step',
        allowlist.step_name,
    ]
    for host in sorted(allowlist.hosts):
        cmd.extend(['--allow-host', host])
    for port in sorted(allowlist.ports):
        cmd.extend(['--allow-port', str(port)])
    return tuple(cmd)


def shim_command_for(listen_port: int) -> tuple[str, ...]:
    """Build the exact immutable build-netns shim container command."""
    if not isinstance(listen_port, int) or isinstance(listen_port, bool) or not (1024 <= listen_port <= 65535):
        raise ValueError('shim listen_port must be an integer in 1024..65535')
    return (
        RELAY_PYTHON_BIN,
        '-I',
        '-B',
        SHIM_ENTRY,
        '--relay-sock',
        RELAY_SOCK_IN_CONTAINER,
        '--listen-port',
        str(listen_port),
        '--ready-file',
        SHIM_READY_FILE_IN_CONTAINER,
    )


def _common_egress_create_head(
    name: str,
    session_label: str,
    seccomp_path: pathlib.Path,
    mcs: str,
    network_arg: str,
    env_pairs: tuple[tuple[str, str], ...],
) -> list[str]:
    args = [
        'create',
        '--rm',
        '--pull=never',
        '--cap-drop=all',
        SECURITY_OPT_FLAG, 'no-new-privileges',
        SECURITY_OPT_FLAG, f'label=level:{mcs}',
        SECURITY_OPT_FLAG, f'seccomp={seccomp_path}',
        '--read-only',
        '--tmpfs', RELAY_TMPFS,
        '--pids-limit', RELAY_PIDS_LIMIT,
        '--memory', RELAY_MEMORY,
        '--http-proxy=false',
        '--no-hosts',
        '--stop-signal=SIGTERM',
        '--stop-timeout=10',
        network_arg,
        '--name', name,
        '--label', session_label,
    ]
    for key, value in env_pairs:
        args.extend(['--env', f'{key}={value}'])
    return args


def relay_mounts_for(dirs: EgressDirs) -> tuple[tuple[str, str, str], ...]:
    """Exact `(src, dst, opts)` mount list of the Placement 4-D relay container."""
    return (
        (str(dirs.sock_dir), RELAY_EGRESS_MOUNT_TARGET, MOUNT_RW_Z),
        (str(dirs.ctrl_dir), RELAY_CTRL_MOUNT_TARGET, MOUNT_RW_Z),
        (str(dirs.nonce_dir), RELAY_NONCE_MOUNT_TARGET, MOUNT_RO_Z),
        (str(dirs.pkg_dir), RELAY_PKG_MOUNT_TARGET, MOUNT_RO_Z),
    )


def shim_mounts_for(dirs: EgressDirs) -> tuple[tuple[str, str, str], ...]:
    """Exact `(src, dst, opts)` mount list of the `--network=none` build shim container."""
    if dirs.shim_pkg_dir is None or dirs.shim_ready_dir is None:
        raise ValueError('shim_pkg_dir and shim_ready_dir are required for build shim container')
    return (
        (str(dirs.sock_dir), RELAY_EGRESS_MOUNT_TARGET, 'ro'),
        (str(dirs.shim_pkg_dir), RELAY_PKG_MOUNT_TARGET, MOUNT_RO_Z),
        (str(dirs.shim_ready_dir), SHIM_READY_MOUNT_TARGET, MOUNT_RW_Z),
    )


def build_relay_create_args(
    step_name: str,
    image_id: str,
    session_id: str,
    session_label: str,
    dirs: EgressDirs,
    mcs_level: str,
) -> list[str]:
    """Build the exact closed `podman create` argv for the Placement 4-D relay container."""
    mcs = validate_mcs_level(mcs_level)
    args = _common_egress_create_head(
        f'{RELAY_NAME_PREFIX}{session_id}',
        session_label,
        dirs.seccomp_path,
        mcs,
        RELAY_NETWORK_ARG,
        RELAY_ENV,
    )
    for src, dst, opts in relay_mounts_for(dirs):
        args.extend(['-v', f'{src}:{dst}:{opts}'])
    args.extend([image_id, *relay_command_for(step_name, session_id)])
    return args


def build_shim_create_args(
    image_id: str,
    session_id: str,
    session_label: str,
    dirs: EgressDirs,
    mcs_level: str,
    listen_port: int = SHIM_BUILD_PORT,
) -> list[str]:
    """Build the exact closed `podman create` argv for the `--network=none` build-netns shim."""
    mounts = shim_mounts_for(dirs)
    mcs = validate_mcs_level(mcs_level)
    args = _common_egress_create_head(
        f'{SHIM_NAME_PREFIX}{session_id}',
        session_label,
        dirs.seccomp_path,
        mcs,
        '--network=none',
        SHIM_ENV,
    )
    for src, dst, opts in mounts:
        args.extend(['-v', f'{src}:{dst}:{opts}'])
    args.extend([image_id, *shim_command_for(listen_port)])
    return args


def build_proxy_args(listen_port: int) -> list[str]:
    """Return `--build-arg` pairs wiring `podman build` RUN steps to `127.0.0.1:<listen_port>`."""
    url = f'http://127.0.0.1:{listen_port}'
    words: list[str] = []
    for key in BUILD_PROXY_KEYS:
        words.extend(['--build-arg', f'{key}={url}'])
    for key in BUILD_NOPROXY_KEYS:
        words.extend(['--build-arg', f'{key}='])
    return words


def _decode_stderr(err: bytes) -> str:
    return ascii(err.decode(UTF8_ENCODING, DECODE_ERRORS).strip()[:200])


def _read_regular_bytes(path: pathlib.Path, limit: int) -> bytes:
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
    fd = os.open(os.fspath(path), flags)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_size > limit:
            raise ValueError(f'{path.name} is not a regular file within {limit} bytes')
        data = b''
        while len(data) <= limit:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            data += chunk
        if len(data) > limit:
            raise ValueError(f'{path.name} exceeded {limit} bytes while reading')
        return data
    finally:
        os.close(fd)


def _write_private_file(target: pathlib.Path, data: bytes, mode: int = 0o644) -> None:
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC
    fd = os.open(os.fspath(target), flags, mode)
    try:
        view = memoryview(data)
        while view:
            written = os.write(fd, view)
            view = view[written:]
        os.fchmod(fd, mode)
    finally:
        os.close(fd)


def stage_oc_egress_package(target_dir: pathlib.Path, *, repo_root: pathlib.Path = REPO_ROOT) -> pathlib.Path:
    """Copy verified regular `oc_egress/*.py` files and `-I -B` entrypoints into `target_dir` (no repo `:Z`)."""
    src_pkg = repo_root / 'oc_egress'
    dst_pkg = target_dir / 'oc_egress'
    os.mkdir(dst_pkg, 0o700)
    for name in OC_EGRESS_FILES:
        data = _read_regular_bytes(src_pkg / name, OC_EGRESS_MAX_FILE_BYTES)
        _write_private_file(dst_pkg / name, data, 0o644)
    _write_private_file(target_dir / 'run_relay.py', _RELAY_BOOTSTRAP, 0o644)
    _write_private_file(target_dir / 'run_shim.py', _SHIM_BOOTSTRAP, 0o644)
    return dst_pkg


def stage_egress_shim(
    target_dir: pathlib.Path,
    *,
    source: pathlib.Path = EGRESS_SHIM_SOURCE,
    expected_sha256: str = EGRESS_SHIM_SHA256,
) -> pathlib.Path:
    """Verify `egress-shim.mjs` against its SHA-256 pin and write `target_dir/launch.mjs`."""
    data = _read_regular_bytes(source, 256 * 1024)
    digest = hashlib.sha256(data).hexdigest()
    if digest != expected_sha256:
        raise ValueError(f'egress-shim.mjs hash mismatch: expected {expected_sha256}, got {digest}')
    dest = target_dir / 'launch.mjs'
    _write_private_file(dest, data, 0o644)
    return dest


def prepare_egress_dirs(
    session_scratch: pathlib.Path,
    *,
    with_build_shim: bool = False,
    base_seccomp_path: pathlib.Path | None = None,
    repo_root: pathlib.Path = REPO_ROOT,
    shim_source: pathlib.Path = EGRESS_SHIM_SOURCE,
    shim_sha256: str = EGRESS_SHIM_SHA256,
) -> tuple[EgressDirs, str]:
    """Create private per-session egress directories, seccomp profile, launch nonce, and staged files."""
    root = session_scratch / 'egress'
    os.mkdir(root, 0o700)
    try:
        sock_dir = root / 'sock'
        ctrl_dir = root / 'ctrl'
        nonce_dir = root / 'nonce'
        pkg_dir = root / 'pkg'
        shim_dir = root / 'shim'
        for directory in (sock_dir, ctrl_dir, nonce_dir, pkg_dir, shim_dir):
            os.mkdir(directory, 0o700)
        shim_pkg_dir: pathlib.Path | None = None
        shim_ready_dir: pathlib.Path | None = None
        if with_build_shim:
            shim_pkg_dir = root / 'shim-pkg'
            shim_ready_dir = root / 'shim-ready'
            os.mkdir(shim_pkg_dir, 0o700)
            os.mkdir(shim_ready_dir, 0o700)
            stage_oc_egress_package(shim_pkg_dir, repo_root=repo_root)
        stage_oc_egress_package(pkg_dir, repo_root=repo_root)
        stage_egress_shim(shim_dir, source=shim_source, expected_sha256=shim_sha256)
        seccomp_path = root / 'seccomp.json'
        write_seccomp_profile(
            seccomp_path,
            base_path=base_seccomp_path or pathlib.Path(HOST_SECCOMP_DEFAULT),
        )
        nonce = write_launch_nonce(nonce_dir)
    except BaseException:
        shutil.rmtree(root, ignore_errors=True)
        raise
    dirs = EgressDirs(
        root=root,
        sock_dir=sock_dir,
        ctrl_dir=ctrl_dir,
        nonce_dir=nonce_dir,
        pkg_dir=pkg_dir,
        shim_dir=shim_dir,
        seccomp_path=seccomp_path,
        shim_pkg_dir=shim_pkg_dir,
        shim_ready_dir=shim_ready_dir,
    )
    return dirs, nonce


def _wait_for_socket_file(path: pathlib.Path, timeout_s: float) -> None:
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        try:
            st = os.lstat(path)
            if stat.S_ISSOCK(st.st_mode):
                return
        except FileNotFoundError:
            pass
        time.sleep(0.05)
    raise TimeoutError(f'timed out waiting for Unix socket {path.name}')


def _read_ready_port(path: pathlib.Path) -> str | None:
    try:
        return _read_regular_bytes(path, 64).decode(ASCII_ENCODING, DECODE_ERRORS).strip()
    except (ValueError, OSError):
        return None


def _parse_created_cid(box_mod, out: bytes, label: str) -> str:
    lines = (out or b'').decode(ASCII_ENCODING, DECODE_ERRORS).strip().splitlines()
    cid = lines[-1].strip().removeprefix('sha256:') if lines else ''
    if not box_mod.CONTAINER_ID.fullmatch(cid):
        box_mod.refuse(f'refused: Podman did not return a valid container ID for the {label}')
    return cid


def _wait_for_shim_ready(
    box_mod,
    ready_path: pathlib.Path,
    shim_ref: str,
    expected_port: int,
    timeout_s: float,
) -> dict:
    """Poll until the build shim writes its bound port to `ready_path` and stays running."""
    wanted = str(expected_port)
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        doc = _inspect_container_doc(box_mod, shim_ref)
        if (doc.get('State') or {}).get('Running') is not True:
            box_mod.refuse('refused: build egress shim exited before becoming ready')
        if _read_ready_port(ready_path) == wanted:
            return doc
        time.sleep(0.05)
    box_mod.refuse('refused: timed out waiting for build egress shim readiness')


def _inspect_container_doc(box_mod, container_name: str, timeout: float = 20.0) -> dict:
    status, out, _ = box_mod.run_command(
        box_mod.host_command([box_mod.PODMAN, 'inspect', '--type', 'container', '--format', 'json', container_name]),
        timeout=timeout,
    )
    if status != 0:
        box_mod.refuse(f'refused: Podman could not inspect {container_name}')
    try:
        docs = json.loads(out.decode(UTF8_ENCODING))
        if not isinstance(docs, list) or not docs or not isinstance(docs[0], dict):
            raise ValueError('empty inspect list')
        return docs[0]
    except ValueError:
        box_mod.refuse(f'refused: unreadable Podman inspect output for {container_name}')


def resolve_relay_image(box_mod, image_ref: str = RELAY_IMAGE_REF) -> str:
    """Resolve the pinned relay base image locally (`--pull=never`) to its 64-hex local ID."""
    status, out, _ = box_mod.run_command(
        box_mod.host_command([box_mod.PODMAN, 'image', 'inspect', '--format', '{{.Id}}', image_ref]),
        timeout=30.0,
    )
    ident = out.decode(ASCII_ENCODING, DECODE_ERRORS).strip()
    if status != 0 or not box_mod.IMAGE_ID.fullmatch(ident):
        box_mod.refuse(
            'refused: the pinned egress relay image is not in local Podman storage '
            f'(pull it once manually: `podman pull {image_ref}`)'
        )
    box_mod.record_egress_image(ident)
    return ident


def primary_host_ipv4(snapshot) -> str:
    """Return one deterministic non-loopback IPv4 address from a HostSnapshot for canary probes, or ''."""
    candidates = sorted(
        str(ip) for ip in snapshot.host_ips
        if ip.version == 4 and not ip.is_loopback and not ip.is_link_local
    )
    return candidates[0] if candidates else ''


class _Teardown:
    """Continue each cleanup after failure, then propagate the first interruption."""

    def __init__(self) -> None:
        self.first_stop: BaseException | None = None

    def __enter__(self) -> _Teardown:
        return self

    def __exit__(self, _kind, failure, _traceback) -> bool:
        if failure is None:
            return False
        if not isinstance(failure, Exception) and self.first_stop is None:
            self.first_stop = failure
        return True

    def run(self, step) -> object:
        result: object = False
        with self:
            result = step()
        return result


CTRL_THREAD_JOIN_TIMEOUT_S = 2.0


class RelaySession:
    """Context manager owning one confined Placement 4-D relay container and host-view IPC thread."""

    def __init__(
        self,
        box_mod,
        step_name: str,
        session,
        *,
        with_build_shim: bool = False,
        shim_port: int = SHIM_BUILD_PORT,
        backend_factory=None,
        connect_control=None,
        ready_timeout_s: float = SOCK_READY_TIMEOUT_S,
        base_seccomp_path: pathlib.Path | None = None,
    ) -> None:
        allowlist_for(step_name)
        self._box = box_mod
        self.step_name = step_name
        self.session = session
        self.with_build_shim = with_build_shim
        self.shim_port = shim_port
        self._backend_factory = backend_factory
        self._connect_control = connect_control or connect_control_uds_safe
        self._ready_timeout_s = ready_timeout_s
        self._base_seccomp_path = base_seccomp_path
        self._dial_uid: int | None = None
        self._host_netns_id: tuple[int, int] | None = None
        self.mcs_level = allocate_mcs_pair()
        self.dirs: EgressDirs | None = None
        self.relay_name = f'{RELAY_NAME_PREFIX}{session.id}'
        self.shim_name = f'{SHIM_NAME_PREFIX}{session.id}'
        self.relay_cid = ''
        self.shim_cid = ''
        self.sandbox_key = ''
        self.host_canary_ip = ''
        self.teardown_confirmed = False
        self._backend = None
        self._ctrl_client: HostViewControlClient | None = None
        self._ctrl_thread: threading.Thread | None = None

    def _start_relay(self, image_id: str, dirs: EgressDirs, nonce: str) -> None:
        create_args = build_relay_create_args(
            self.step_name, image_id, self.session.id, self.session.label, dirs, self.mcs_level
        )
        status, out, err = self._box.run_command(
            self._box.host_command([self._box.PODMAN, *create_args]), timeout=60.0
        )
        if status != 0:
            self._box.refuse('refused: Podman could not create the egress relay: ' + _decode_stderr(err))
        self.relay_cid = _parse_created_cid(self._box, out, 'egress relay')
        self._box.verify_egress_container(
            self.relay_name,
            cid=self.relay_cid,
            expected_network='pasta',
            expected_mcs=self.mcs_level,
            expected_seccomp=str(dirs.seccomp_path),
            expected_mounts=relay_mounts_for(dirs),
            expected_cmd=relay_command_for(self.step_name, self.session.id),
            session_label=self.session.label,
        )
        status, _, err = self._box.run_command(
            self._box.host_command([self._box.PODMAN, 'start', self.relay_cid]), timeout=30.0
        )
        if status != 0:
            self._box.refuse('refused: Podman could not start the egress relay: ' + _decode_stderr(err))
        doc = _inspect_container_doc(self._box, self.relay_cid)
        state = doc.get('State') or {}
        pid = state.get('Pid')
        if str(doc.get('Id') or '') != self.relay_cid or state.get('Running') is not True or not isinstance(pid, int) or isinstance(pid, bool) or pid <= 0:
            self._box.refuse('refused: egress relay container is not running')
        try:
            _wait_for_socket_file(dirs.ctrl_dir / 'hostview.sock', self._ready_timeout_s)
            _wait_for_socket_file(dirs.sock_dir / 'relay.sock', self._ready_timeout_s)
        except TimeoutError as exc:
            self._box.refuse(f'refused: {exc}')
        if self._backend_factory is not None:
            self._backend = self._backend_factory()
        else:
            self._backend = LinuxNetlinkHostView(dial_uid=self._dial_uid)
        try:
            ctrl_sock = self._connect_control(dirs.ctrl_dir, 'hostview.sock', pid)
        except (OSError, ValueError) as exc:
            self._box.refuse(f'refused: egress control channel authentication failed: {exc}')
        try:
            self._ctrl_client = HostViewControlClient(ctrl_sock, self._backend, nonce)
        except BaseException:
            with contextlib.suppress(OSError):
                ctrl_sock.close()
            raise
        try:
            snap = self._ctrl_client.authenticate_and_push_initial()
        except (OSError, ValueError) as exc:
            self._box.refuse(f'refused: egress control handshake failed: {exc}')
        self.host_canary_ip = primary_host_ipv4(snap)
        self._ctrl_thread = threading.Thread(
            target=self._ctrl_client.serve_forever,
            kwargs={'poll_change': self._backend.poll_mcast_change},
            name='oc-dashboard-egress-ctrl',
            daemon=True,
        )
        self._ctrl_thread.start()

    def _start_build_shim(self, image_id: str, dirs: EgressDirs) -> None:
        create_args = build_shim_create_args(
            image_id, self.session.id, self.session.label, dirs, self.mcs_level, self.shim_port
        )
        status, out, err = self._box.run_command(
            self._box.host_command([self._box.PODMAN, *create_args]), timeout=60.0
        )
        if status != 0:
            self._box.refuse('refused: Podman could not create the build egress shim: ' + _decode_stderr(err))
        self.shim_cid = _parse_created_cid(self._box, out, 'build egress shim')
        self._box.verify_egress_container(
            self.shim_name,
            cid=self.shim_cid,
            expected_network='none',
            expected_mcs=self.mcs_level,
            expected_seccomp=str(dirs.seccomp_path),
            expected_mounts=shim_mounts_for(dirs),
            expected_cmd=shim_command_for(self.shim_port),
            session_label=self.session.label,
        )
        status, _, err = self._box.run_command(
            self._box.host_command([self._box.PODMAN, 'start', self.shim_cid]), timeout=30.0
        )
        if status != 0:
            self._box.refuse('refused: Podman could not start the build egress shim: ' + _decode_stderr(err))
        doc = _wait_for_shim_ready(
            self._box,
            dirs.shim_ready_dir / 'ready',
            self.shim_cid,
            self.shim_port,
            self._ready_timeout_s,
        )
        self.sandbox_key = self._box.record_build_netns(
            doc, self.shim_name, self.shim_port, host_netns_id=self._host_netns_id
        )

    @property
    def build_network_arg(self) -> str:
        """Guard-registered `--network=ns:<key>` token; `box.start()` rebinds it to an owned fd-passed `/proc/self/fd/<fd>`."""
        return f'--network=ns:{self.sandbox_key}'

    def __enter__(self) -> RelaySession:
        if self.with_build_shim and hasattr(self._box, 'require_direct_host_for_build_shim'):
            self._box.require_direct_host_for_build_shim()
        self._dial_uid, self._host_netns_id = self._box.verify_egress_host_placement()
        self._box.check_mounts_conf()
        image_id = resolve_relay_image(self._box)
        scratch = pathlib.Path(self._box.new_scratch(self.session))
        base_seccomp = self._base_seccomp_path
        if base_seccomp is None:
            base_seccomp = pathlib.Path(self._box.host_root() + HOST_SECCOMP_DEFAULT)
        try:
            self.dirs, nonce = prepare_egress_dirs(
                scratch,
                with_build_shim=self.with_build_shim,
                base_seccomp_path=base_seccomp,
            )
        except (OSError, ValueError) as exc:
            self._box.refuse(f'refused: could not prepare egress relay staging: {exc}')
        try:
            self._start_relay(image_id, self.dirs, nonce)
            if self.with_build_shim:
                self._start_build_shim(image_id, self.dirs)
        except BaseException:
            self.close()
            raise
        return self

    def _remove_containers(self, teardown: _Teardown, deadline: float) -> bool:
        shim_removed = True
        if self.with_build_shim:
            shim_target = self.shim_cid or self.shim_name
            shim_removed = bool(teardown.run(
                lambda: self._box.remove_named(shim_target, deadline=deadline)
            ))
        relay_target = self.relay_cid or self.relay_name
        relay_removed = bool(teardown.run(
            lambda: self._box.remove_named(relay_target, deadline=deadline)
        ))
        return shim_removed and relay_removed

    def _join_control_thread(self, teardown: _Teardown) -> bool:
        if self._ctrl_thread is None:
            return True
        thread = self._ctrl_thread
        teardown.run(lambda: thread.join(timeout=CTRL_THREAD_JOIN_TIMEOUT_S))
        if thread.is_alive():
            return False
        self._ctrl_thread = None
        return True

    def close(self) -> bool:
        """Shielded teardown: revoke streams, close IPC, join control thread, remove containers, clean scratch."""
        teardown = _Teardown()
        if self._ctrl_client is not None:
            client, self._ctrl_client = self._ctrl_client, None
            teardown.run(client.revoke)
            teardown.run(client.close)
        if self._backend is not None:
            backend, self._backend = self._backend, None
            teardown.run(backend.close)
        thread_stopped = self._join_control_thread(teardown)
        if self.sandbox_key:
            key, self.sandbox_key = self.sandbox_key, ''
            teardown.run(lambda: self._box.clear_build_netns(key))
        containers_removed = self._remove_containers(teardown, time.monotonic() + 15.0)
        dirs_removed = True
        if self.dirs is not None and containers_removed and thread_stopped:
            dirs_root = self.dirs.root
            teardown.run(lambda: _remove_scratch_subdir(dirs_root, strict=True))
            dirs_removed = not os.path.lexists(dirs_root)
            if dirs_removed:
                self.dirs = None
        self.teardown_confirmed = bool(thread_stopped and containers_removed and dirs_removed)
        if teardown.first_stop is not None:
            raise teardown.first_stop
        return self.teardown_confirmed

    def __exit__(self, exc_type, *_exc) -> bool:
        confirmed = self.close()
        if exc_type is None and not confirmed:
            self._box.refuse('refused: egress relay container teardown was not confirmed')
        return False


@dataclasses.dataclass(frozen=True)
class GeneratorTarballSpec:
    """Immutable pin for one generator archive sourced directly from `tools/dashboard/generate.py`."""

    name: str
    version: str
    leaf_name: str
    packument_name: str
    size: int
    sha256: str
    sri: str
    url: str


def _load_generator_tarball_specs() -> tuple[GeneratorTarballSpec, ...]:
    from tools.dashboard import generate as _generate

    specs: list[GeneratorTarballSpec] = []
    for raw in _generate.TARBALLS:
        name = str(raw['name'])
        packument_name = _PACKUMENT_FILENAMES.get(name)
        if packument_name is None:
            raise ValueError(f'unexpected generator tarball pin: {name!r}')
        specs.append(GeneratorTarballSpec(
            name=name,
            version=str(raw['version']),
            leaf_name=str(raw['file']),
            packument_name=packument_name,
            size=int(raw['size']),
            sha256=str(raw['sha256']),
            sri=str(raw['sri']),
            url=str(raw['url']),
        ))
    return tuple(specs)


GENERATOR_TARBALL_SPECS = _load_generator_tarball_specs()


@dataclasses.dataclass(frozen=True)
class VerifiedPackumentLeaf:
    """Verified metadata extracted from one registry full packument."""

    published_at: str
    verified_keyids: tuple[str, ...]


@dataclasses.dataclass(frozen=True)
class PackumentVerificationSummary:
    """Aggregated cryptographic signature, age, and script checks across all generator packuments."""

    policy_sha256: str
    min_age_days: int
    cutoff_utc: str
    leaves: types.MappingProxyType


@dataclasses.dataclass(frozen=True)
class GeneratorCacheReceipt:
    """Content-addressed evidence receipt emitted alongside `<persistent>/generator-cache`."""

    cache_dir: pathlib.Path
    evidence_path: pathlib.Path
    pair_digest: str
    session_id: str
    audit_digest: str
    acquired_at: str
    policy_sha256: str
    min_age_days: int
    cutoff_utc: str
    entries: tuple[dict[str, object], ...]


@dataclasses.dataclass(frozen=True)
class GeneratorCachePublishOptions:
    """Validated publication metadata and hooks for `publish_generator_cache`."""

    session_id: str
    audit_digest: str = ''
    acquired_at: str | None = None
    refuse_in_sandbox: object = None
    specs: tuple[GeneratorTarballSpec, ...] = GENERATOR_TARBALL_SPECS
    signal_mask: object = None


@dataclasses.dataclass(frozen=True)
class GeneratorCacheAcquireOptions:
    """Optional session, persistent-root, timeout, policy, clock, and pin overrides.

    `scope` is the caller's entered `box.SignalScope`: a signal it recorded ends the acquisition before publication."""

    persistent: pathlib.Path | None = None
    session: object = None
    timeout: int = 300
    specs: tuple[GeneratorTarballSpec, ...] = GENERATOR_TARBALL_SPECS
    audit_digest: str = ''
    policy_path: pathlib.Path = REVIEW_POLICY_PATH
    now_utc: datetime.datetime | None = None
    fetch_source: pathlib.Path = GENERATOR_FETCH_SOURCE
    fetch_sha256: str = GENERATOR_FETCH_SHA256
    scope: object = None


def generator_cache_command(box_mod) -> tuple[str, ...]:
    """Closed in-box command for the `generator-cache` step (`--network=none` over pinned egress shim)."""
    return (
        box_mod.NODE_BIN,
        box_mod.EGRESS_SHIM_ENTRY,
        '--',
        box_mod.NODE_BIN,
        box_mod.GENERATOR_FETCH_ENTRY,
    )


def stage_generator_fetch(
    target_dir: pathlib.Path,
    *,
    source: pathlib.Path = GENERATOR_FETCH_SOURCE,
    expected_sha256: str = GENERATOR_FETCH_SHA256,
) -> pathlib.Path:
    """Verify `generator-fetch.mjs` against its SHA-256 pin and write `target_dir/fetch.mjs`."""
    data = _read_regular_bytes(source, 256 * 1024)
    digest = hashlib.sha256(data).hexdigest()
    if digest != expected_sha256:
        raise ValueError(f'generator-fetch.mjs hash mismatch: expected {expected_sha256}, got {digest}')
    dest = target_dir / 'fetch.mjs'
    _write_private_file(dest, data, 0o644)
    return dest


def _sri_sha512(data: bytes) -> str:
    return 'sha512-' + base64.b64encode(hashlib.sha512(data).digest()).decode(ASCII_ENCODING)


def generator_cache_pair_digest(specs: tuple[GeneratorTarballSpec, ...] = GENERATOR_TARBALL_SPECS) -> str:
    """Deterministic SHA-256 over the sorted canonical `(leaf_name, byte_length, sha256_hex)` manifest."""
    manifest = '\n'.join(
        f'{spec.leaf_name}\t{spec.size}\t{spec.sha256}'
        for spec in sorted(specs, key=lambda item: item.leaf_name)
    ) + '\n'
    return hashlib.sha256(manifest.encode(ASCII_ENCODING)).hexdigest()


def _load_concurrent_interpreters():
    import concurrent.interpreters as _interpreters

    return _interpreters


def _require_main_interpreter_context() -> None:
    """Require CPython 3.14+ main interpreter so process-wide signal custody cannot run in a subinterpreter."""
    if sys.platform != 'linux' or sys.implementation.name != 'cpython':
        raise ValueError('generator cache custody requires Linux CPython')
    try:
        interpreters = _load_concurrent_interpreters()
    except ImportError as exc:
        raise ValueError('generator cache signal custody requires Python 3.14+ concurrent.interpreters') from exc
    if interpreters.get_current() != interpreters.get_main():
        raise ValueError('generator cache custody requires the main Python interpreter')


def _wait_for_sole_task(timeout_s: float = 2.0) -> None:
    """Wait briefly for detached teardown threads to exit so the main thread is the sole native task."""
    pid_str = str(os.getpid())
    deadline = time.monotonic() + timeout_s
    while True:
        if os.listdir('/proc/self/task') == [pid_str]:
            return
        if time.monotonic() >= deadline:
            raise ValueError('generator cache custody requires the main thread to be the sole native task')
        time.sleep(0.02)


def _require_private_dir(fd: int, label: str) -> os.stat_result:
    st = os.fstat(fd)
    if not stat.S_ISDIR(st.st_mode) or st.st_uid != os.getuid() or stat.S_IMODE(st.st_mode) != 0o700:
        raise ValueError(f'{label} must be an owner-only mode-0700 directory')
    return st


def _open_private_root_dir(persistent_root: pathlib.Path) -> int:
    if not persistent_root.is_absolute() or '\0' in os.fspath(persistent_root):
        raise ValueError('dashboard persistent directory must be an absolute path')
    fd = os.open(os.fspath(persistent_root), _DIR_OPEN_FLAGS)
    try:
        _require_private_dir(fd, 'dashboard persistent directory')
        return fd
    except BaseException:
        os.close(fd)
        raise


def _check_sandbox_paths(persistent_root: pathlib.Path, refuse_in_sandbox) -> None:
    if refuse_in_sandbox is None:
        return
    for target in (
        persistent_root,
        persistent_root / GENERATOR_CACHE_DIRNAME,
        persistent_root / GENERATOR_CACHE_EVIDENCE_FILENAME,
    ):
        refuse_in_sandbox(os.fspath(target))


def _resolve_validated_persistent_root(box_mod, requested: pathlib.Path | None) -> pathlib.Path:
    from tools.dashboard import toolchain

    default_root = pathlib.Path(box_mod.default_persistent())
    validated = toolchain.persistent_dir()
    norm_validated = os.path.normpath(os.fspath(validated))
    if os.path.normpath(os.fspath(default_root)) != norm_validated:
        raise ValueError('dashboard persistent directory disagrees with the validated account root')
    real_validated = os.path.realpath(norm_validated)
    if requested is not None and os.path.normpath(os.fspath(requested)) not in (norm_validated, real_validated):
        raise ValueError('requested persistent root disagrees with the validated account root')
    return pathlib.Path(real_validated)


def _read_bounded_stream(fd: int, limit: int) -> bytes:
    data = bytearray()
    with os.fdopen(fd, 'rb', 0, closefd=False) as stream:
        while len(data) < limit:
            chunk = stream.read(limit - len(data))
            if chunk is None:
                raise BlockingIOError('read would block')
            if not chunk:
                break
            data.extend(chunk)
    return bytes(data)


def _read_bounded_regular_at(
    dir_fd: int,
    filename: str,
    cap: int,
    *,
    exact_mode: int | None = None,
) -> tuple[os.stat_result, bytes]:
    fd = os.open(filename, _FILE_OPEN_FLAGS, dir_fd=dir_fd)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_uid != os.getuid() or st.st_nlink != 1:
            raise ValueError(f'{filename} must be an owner-only single-link regular file')
        if exact_mode is not None and stat.S_IMODE(st.st_mode) != exact_mode:
            raise ValueError(f'{filename} must have mode {exact_mode:04o}')
        if st.st_size > cap:
            raise ValueError(f'{filename} exceeds {cap} byte cap')
        data = _read_bounded_stream(fd, cap + 1)
    finally:
        os.close(fd)
    if len(data) > cap:
        raise ValueError(f'{filename} exceeded {cap} byte cap while reading')
    return st, data


def _read_verified_tarball_at(
    dir_fd: int,
    spec: GeneratorTarballSpec,
    *,
    exact_mode: int | None = None,
) -> bytes:
    st, data = _read_bounded_regular_at(dir_fd, spec.leaf_name, GENERATOR_TARBALL_CAP, exact_mode=exact_mode)
    if st.st_size != spec.size or len(data) != spec.size:
        raise ValueError(f'{spec.leaf_name} size {len(data)} does not match pin {spec.size}')
    if _sri_sha512(data) != spec.sri:
        raise ValueError(f'{spec.leaf_name} sha512 integrity differs from pin')
    if hashlib.sha256(data).hexdigest() != spec.sha256:
        raise ValueError(f'{spec.leaf_name} sha256 digest differs from pin')
    return data


def verify_generator_scratch(
    scratch_dir: pathlib.Path,
    specs: tuple[GeneratorTarballSpec, ...] = GENERATOR_TARBALL_SPECS,
) -> tuple[dict[str, bytes], dict[str, bytes]]:
    """Enforce closed 4-file scratch census and verify both tarballs + bounded packuments before publication."""
    from tools.dashboard import lock_review

    dir_fd = os.open(os.fspath(scratch_dir), _DIR_OPEN_FLAGS)
    try:
        _require_private_dir(dir_fd, 'generator acquisition scratch')
        expected_names = {spec.leaf_name for spec in specs} | {spec.packument_name for spec in specs}
        actual_names = set(os.listdir(dir_fd))
        if actual_names != expected_names:
            raise ValueError('generator acquisition scratch contains unexpected or missing entries')
        tarballs = {spec.leaf_name: _read_verified_tarball_at(dir_fd, spec) for spec in specs}
        packuments = {
            spec.leaf_name: _read_bounded_regular_at(dir_fd, spec.packument_name, lock_review.PACKUMENT_LIMIT)[1]
            for spec in specs
        }
        return tarballs, packuments
    finally:
        os.close(dir_fd)


def _reject_json_constant(token: str) -> None:
    raise ValueError(f'non-standard JSON constant {token!r}')


def _no_duplicate_json_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
    out: dict[str, object] = {}
    for key, value in pairs:
        if key in out:
            raise ValueError(f'duplicate JSON key {key!r}')
        out[key] = value
    return out


def _load_strict_json_object(raw: bytes, label: str) -> dict[str, object]:
    try:
        text = raw.decode(UTF8_ENCODING)
        obj = json.loads(text, parse_constant=_reject_json_constant, object_pairs_hook=_no_duplicate_json_keys)
    except (ValueError, RecursionError) as exc:
        raise ValueError(f'{label}: invalid strict JSON: {exc}') from exc
    if type(obj) is not dict:
        raise ValueError(f'{label}: top-level JSON value must be an object')
    return obj


def _load_review_policy(policy_path: pathlib.Path, today: datetime.date):
    from tools.dashboard import lock_review

    raw = _read_regular_bytes(policy_path, GENERATOR_POLICY_CAP)
    policy_sha256 = hashlib.sha256(raw).hexdigest()
    rep = lock_review.Report()
    policy = lock_review.load_policy(raw, today, rep)
    if not policy.ok or rep.findings or not policy.keys:
        raise ValueError('committed review-policy.json failed validation or has no registry keys')
    return policy, policy_sha256


def _require_exact_dict(value: object, label: str) -> dict[str, object]:
    if type(value) is not dict:
        raise ValueError(f'{label} must be a JSON object')
    return value


def _check_packument_scripts_and_bundles(vdoc: dict[str, object], label: str, lock_review_mod) -> None:
    if lock_review_mod.has_install_script(vdoc):
        raise ValueError(f'{label}: install script present in version document')
    if 'scripts' in vdoc and vdoc['scripts'] is not None:
        scripts = _require_exact_dict(vdoc['scripts'], f'{label}: scripts')
        forbidden = sorted(key for key in scripts if key in _FORBIDDEN_LIFECYCLE_SCRIPTS)
        if forbidden:
            raise ValueError(f'{label}: forbidden lifecycle script(s): {", ".join(forbidden)}')
    if vdoc.get('bundleDependencies') or vdoc.get('bundledDependencies'):
        raise ValueError(f'{label}: bundled dependencies are forbidden')


def _verify_packument_age(
    pack: dict[str, object],
    spec: GeneratorTarballSpec,
    now_utc: datetime.datetime,
    cutoff_utc: datetime.datetime,
    lock_review_mod,
) -> tuple[datetime.datetime, str]:
    label = f'{spec.name}@{spec.version}'
    time_map = _require_exact_dict(pack.get('time'), f'{label}: time')
    raw_time = time_map.get(spec.version)
    if type(raw_time) is not str:
        raise ValueError(f'{label}: missing publish timestamp in packument')
    published = lock_review_mod.parse_registry_time(raw_time)
    if published is None:
        raise ValueError(f'{label}: unparseable publish timestamp {raw_time!r}')
    if published > now_utc:
        raise ValueError(f'{label}: publish timestamp {raw_time} is in the future')
    if published > cutoff_utc:
        raise ValueError(f'{label}: package is younger than {lock_review_mod.MIN_AGE_DAYS} days ({raw_time})')
    return published, raw_time


def _verify_single_signature(
    item: object,
    policy,
    published: datetime.datetime,
    message: bytes,
    label: str,
    lock_review_mod,
) -> str:
    entry = _require_exact_dict(item, f'{label}: dist.signatures entry')
    keyid = entry.get('keyid')
    sig_b64 = entry.get('sig')
    if type(keyid) is not str or type(sig_b64) is not str:
        raise ValueError(f'{label}: signature entry must have string keyid and sig')
    known = policy.keys.get(keyid)
    if known is None:
        raise ValueError(f'{label}: unknown registry signing keyid {keyid!r}')
    if known['expires']:
        exp = lock_review_mod.parse_registry_time(known['expires'])
        if exp is None or published > exp:
            raise ValueError(f'{label}: registry signing key {keyid} expired before publication')
    try:
        raw_sig = base64.b64decode(sig_b64, validate=True)
    except ValueError as exc:
        raise ValueError(f'{label}: invalid base64 signature for {keyid}') from exc
    if not lock_review_mod.ecdsa_verify(known['point'], message, raw_sig):
        raise ValueError(f'{label}: ECDSA signature by {keyid} failed verification')
    return keyid


def _verify_one_packument(
    raw: bytes,
    spec: GeneratorTarballSpec,
    policy,
    now_utc: datetime.datetime,
    cutoff_utc: datetime.datetime,
    lock_review_mod,
) -> VerifiedPackumentLeaf:
    label = f'{spec.name}@{spec.version}'
    pack = _load_strict_json_object(raw, label)
    if pack.get('name') != spec.name:
        raise ValueError(f'{label}: packument name {pack.get("name")!r} disagrees with pin')
    versions = _require_exact_dict(pack.get('versions'), f'{label}: versions')
    vdoc = _require_exact_dict(versions.get(spec.version), f'{label}: version document')
    dist = _require_exact_dict(vdoc.get('dist'), f'{label}: dist')
    if dist.get('tarball') != spec.url:
        raise ValueError(f'{label}: dist.tarball differs from pin')
    if dist.get('integrity') != spec.sri:
        raise ValueError(f'{label}: dist.integrity differs from pin')
    _check_packument_scripts_and_bundles(vdoc, label, lock_review_mod)
    published, raw_time = _verify_packument_age(pack, spec, now_utc, cutoff_utc, lock_review_mod)
    sigs = dist.get('signatures')
    if type(sigs) is not list or not sigs:
        raise ValueError(f'{label}: missing dist.signatures')
    message = f'{spec.name}@{spec.version}:{spec.sri}'.encode(UTF8_ENCODING)
    verified_keyids = tuple(
        _verify_single_signature(item, policy, published, message, label, lock_review_mod)
        for item in sigs
    )
    return VerifiedPackumentLeaf(published_at=raw_time, verified_keyids=verified_keyids)


def _resolve_utc_clock(now_utc: datetime.datetime | None) -> datetime.datetime:
    clock = datetime.datetime.now(datetime.timezone.utc) if now_utc is None else now_utc
    if clock.tzinfo is None or clock.utcoffset() != datetime.timedelta(0):
        raise ValueError('now_utc must be a timezone-aware UTC datetime')
    return clock


def verify_generator_packuments(
    packument_bytes: dict[str, bytes],
    *,
    policy_path: pathlib.Path = REVIEW_POLICY_PATH,
    now_utc: datetime.datetime | None = None,
    specs: tuple[GeneratorTarballSpec, ...] = GENERATOR_TARBALL_SPECS,
) -> PackumentVerificationSummary:
    """Verify npm registry ECDSA P-256 signatures, >=7d age, integrity match, and no scripts on both packuments."""
    from tools.dashboard import lock_review

    expected = {spec.leaf_name for spec in specs}
    if set(packument_bytes) != expected:
        raise ValueError('packument inputs must match the exact pinned generator set')
    clock = _resolve_utc_clock(now_utc)
    policy, policy_sha256 = _load_review_policy(policy_path, clock.date())
    cutoff = clock - datetime.timedelta(days=lock_review.MIN_AGE_DAYS)
    verified = {
        spec.leaf_name: _verify_one_packument(packument_bytes[spec.leaf_name], spec, policy, clock, cutoff, lock_review)
        for spec in specs
    }
    return PackumentVerificationSummary(
        policy_sha256=policy_sha256,
        min_age_days=lock_review.MIN_AGE_DAYS,
        cutoff_utc=cutoff.strftime('%Y-%m-%dT%H:%M:%SZ'),
        leaves=types.MappingProxyType(verified),
    )


def _write_private_file_at(dir_fd: int, filename: str, data: bytes) -> None:
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC
    fd = os.open(filename, flags, 0o600, dir_fd=dir_fd)
    try:
        try:
            with os.fdopen(fd, 'wb', closefd=False) as stream:
                os.fchmod(fd, 0o600)
                stream.write(data)
                stream.flush()
                os.fsync(fd)
        except BaseException:
            with contextlib.suppress(OSError):
                os.unlink(filename, dir_fd=dir_fd)
            raise
    finally:
        os.close(fd)


def _cleanup_stage_dir(
    root_fd: int,
    stage_name: str,
    stage_fd: int,
    leaf_names: tuple[str, ...],
) -> None:
    """Unlink owned staged leaf names explicitly (Btrfs-safe) and remove stage directory."""
    for name in leaf_names:
        with contextlib.suppress(OSError):
            os.unlink(name, dir_fd=stage_fd)
    with contextlib.suppress(OSError):
        os.rmdir(stage_name, dir_fd=root_fd)


def _sweep_publication_leftovers(root_fd: int, specs: tuple[GeneratorTarballSpec, ...]) -> None:
    """Remove what a killed publication left, or refuse and name it. The caller holds the cache lock: such names are made only under it."""
    for name in sorted(os.listdir(root_fd)):
        if not _PUBLICATION_LEFTOVER_RE.fullmatch(name):
            continue
        try:
            if name.startswith(_STAGE_PREFIX):
                stage_fd = os.open(name, _DIR_OPEN_FLAGS, dir_fd=root_fd)
                try:
                    for spec in specs:
                        with contextlib.suppress(FileNotFoundError):
                            os.unlink(spec.leaf_name, dir_fd=stage_fd)
                finally:
                    os.close(stage_fd)
                os.rmdir(name, dir_fd=root_fd)
            else:
                os.unlink(name, dir_fd=root_fd)
        except OSError as exc:
            raise ValueError(f'cannot remove {name}, left by an interrupted publication: {exc.strerror}') from exc


def _verify_existing_cache_dir(cache_fd: int, specs: tuple[GeneratorTarballSpec, ...]) -> None:
    """Validate an existing same-pin `generator-cache/` without mutating it; refuse repair of invalid state."""
    try:
        _require_private_dir(cache_fd, GENERATOR_CACHE_DIRNAME)
        expected_leaves = {spec.leaf_name for spec in specs}
        if set(os.listdir(cache_fd)) != expected_leaves:
            raise ValueError(f'existing {GENERATOR_CACHE_DIRNAME} is incomplete or contains unexpected entries')
        for spec in specs:
            _read_verified_tarball_at(cache_fd, spec, exact_mode=0o600)
    except (OSError, ValueError) as exc:
        raise ValueError(f'{exc}; {_GENERATOR_CACHE_RECOVERY_HINT}') from exc


def _publish_new_cache_dir(
    root_fd: int,
    verified_payloads: dict[str, bytes],
    specs: tuple[GeneratorTarballSpec, ...],
) -> None:
    """Stage both verified mode-0600 leaves in a private sibling directory and publish atomically via os.rename."""
    stage_name = f'{_STAGE_PREFIX}{os.getpid()}.{secrets.token_hex(8)}'
    leaf_names = tuple(spec.leaf_name for spec in specs)
    os.mkdir(stage_name, 0o700, dir_fd=root_fd)
    try:
        stage_fd = os.open(stage_name, _DIR_OPEN_FLAGS, dir_fd=root_fd)
    except BaseException:
        with contextlib.suppress(OSError):
            os.rmdir(stage_name, dir_fd=root_fd)
        raise
    published = False
    try:
        _require_private_dir(stage_fd, 'generator cache staging directory')
        for spec in specs:
            _write_private_file_at(stage_fd, spec.leaf_name, verified_payloads[spec.leaf_name])
        os.fsync(stage_fd)
        os.rename(stage_name, GENERATOR_CACHE_DIRNAME, src_dir_fd=root_fd, dst_dir_fd=root_fd)
        published = True
        os.fsync(root_fd)
    finally:
        if not published:
            _cleanup_stage_dir(root_fd, stage_name, stage_fd, leaf_names)
        os.close(stage_fd)


def _publish_or_verify_cache_dir(
    root_fd: int,
    verified_payloads: dict[str, bytes],
    specs: tuple[GeneratorTarballSpec, ...],
) -> None:
    """Publish absent `generator-cache` atomically, or validate an existing valid same-pin cache in place."""
    try:
        cache_fd = os.open(GENERATOR_CACHE_DIRNAME, _DIR_OPEN_FLAGS, dir_fd=root_fd)
    except FileNotFoundError:
        _publish_new_cache_dir(root_fd, verified_payloads, specs)
        return
    try:
        _verify_existing_cache_dir(cache_fd, specs)
    finally:
        os.close(cache_fd)


def _write_generator_evidence(root_fd: int, receipt: GeneratorCacheReceipt) -> None:
    body = {
        'schema_version': 2,
        'pair_digest': receipt.pair_digest,
        'session_id': receipt.session_id,
        'audit_digest': receipt.audit_digest,
        'acquired_at': receipt.acquired_at,
        'policy_sha256': receipt.policy_sha256,
        'min_age_days': receipt.min_age_days,
        'cutoff_utc': receipt.cutoff_utc,
        'entries': receipt.entries,
    }
    encoded = (json.dumps(body, sort_keys=True, indent=2, ensure_ascii=True, allow_nan=False) + '\n').encode(UTF8_ENCODING)
    tmp_name = f'{_EVIDENCE_TMP_PREFIX}{os.getpid()}.{secrets.token_hex(8)}'
    _write_private_file_at(root_fd, tmp_name, encoded)
    try:
        os.replace(tmp_name, GENERATOR_CACHE_EVIDENCE_FILENAME, src_dir_fd=root_fd, dst_dir_fd=root_fd)
        os.fsync(root_fd)
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(tmp_name, dir_fd=root_fd)
        raise


def _validate_publish_inputs(
    verified_payloads: dict[str, bytes],
    packument_summary: PackumentVerificationSummary,
    options: GeneratorCachePublishOptions,
) -> None:
    if not _HEX32_RE.fullmatch(options.session_id):
        raise ValueError('session_id must be a 32-hex session identifier')
    if options.audit_digest and not _HEX64_RE.fullmatch(options.audit_digest):
        raise ValueError('audit_digest must be empty or a 64-hex SHA-256 digest')
    if not _HEX64_RE.fullmatch(packument_summary.policy_sha256):
        raise ValueError('packument_summary.policy_sha256 must be a 64-hex SHA-256 digest')
    expected = {spec.leaf_name for spec in options.specs}
    if set(verified_payloads) != expected:
        raise ValueError('verified generator cache payloads must match the exact pinned leaf set')
    if set(packument_summary.leaves) != expected:
        raise ValueError('packument verification summary must cover the exact pinned leaf set')
    for spec in options.specs:
        data = verified_payloads[spec.leaf_name]
        if len(data) != spec.size or _sri_sha512(data) != spec.sri or hashlib.sha256(data).hexdigest() != spec.sha256:
            raise ValueError(f'{spec.leaf_name} payload does not match pin')
        meta = packument_summary.leaves[spec.leaf_name]
        if not meta.published_at or not meta.verified_keyids:
            raise ValueError(f'{spec.leaf_name} packument summary missing published_at or verified_keyids')


@contextlib.contextmanager
def _generator_cache_lock(root_fd: int):
    flags = os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC
    lock_fd = os.open(GENERATOR_CACHE_LOCK_FILENAME, flags, 0o600, dir_fd=root_fd)
    try:
        st = os.fstat(lock_fd)
        if not stat.S_ISREG(st.st_mode) or st.st_uid != os.getuid() or st.st_nlink != 1:
            raise ValueError('generator cache lock must be an owner-only single-link regular file')
        os.fchmod(lock_fd, 0o600)
        try:
            fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as exc:
            if exc.errno in (errno.EACCES, errno.EAGAIN):
                raise ValueError('another generator-cache acquisition is already in progress') from exc
            raise
        cur = os.stat(GENERATOR_CACHE_LOCK_FILENAME, dir_fd=root_fd, follow_symlinks=False)
        if (cur.st_dev, cur.st_ino) != (st.st_dev, st.st_ino):
            raise ValueError('generator cache lock path changed during acquisition')
        yield lock_fd
    finally:
        with contextlib.suppress(OSError):
            fcntl.flock(lock_fd, fcntl.LOCK_UN)
        os.close(lock_fd)


def publish_generator_cache(
    persistent_root: pathlib.Path,
    verified_payloads: dict[str, bytes],
    packument_summary: PackumentVerificationSummary,
    options: GeneratorCachePublishOptions,
) -> GeneratorCacheReceipt:
    """Atomically publish verified generator tarballs into `<persistent>/generator-cache` + evidence receipt."""
    _require_main_interpreter_context()
    _validate_publish_inputs(verified_payloads, packument_summary, options)
    _check_sandbox_paths(persistent_root, options.refuse_in_sandbox)
    if options.signal_mask is None:
        from tools.dashboard import box as _box_mod
        mask_cm = _box_mod.generator_cache_signal_mask
    else:
        mask_cm = options.signal_mask
    acquired_at = (
        datetime.datetime.now(datetime.timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')
        if options.acquired_at is None
        else options.acquired_at
    )
    entries = tuple(
        {
            'name': spec.name,
            'version': spec.version,
            'url': spec.url,
            'leaf_name': spec.leaf_name,
            'size': spec.size,
            'sha256': spec.sha256,
            'sri': spec.sri,
            'published_at': packument_summary.leaves[spec.leaf_name].published_at,
            'verified_keyids': list(packument_summary.leaves[spec.leaf_name].verified_keyids),
        }
        for spec in options.specs
    )
    receipt = GeneratorCacheReceipt(
        cache_dir=persistent_root / GENERATOR_CACHE_DIRNAME,
        evidence_path=persistent_root / GENERATOR_CACHE_EVIDENCE_FILENAME,
        pair_digest=generator_cache_pair_digest(options.specs),
        session_id=options.session_id,
        audit_digest=options.audit_digest,
        acquired_at=acquired_at,
        policy_sha256=packument_summary.policy_sha256,
        min_age_days=packument_summary.min_age_days,
        cutoff_utc=packument_summary.cutoff_utc,
        entries=entries,
    )
    with mask_cm():
        root_fd = _open_private_root_dir(persistent_root)
        try:
            with _generator_cache_lock(root_fd):
                _publish_or_verify_cache_dir(root_fd, verified_payloads, options.specs)
                _write_generator_evidence(root_fd, receipt)
        finally:
            os.close(root_fd)
    return receipt


def _create_private_scratch_subdir(session_scratch: str, prefix: str) -> pathlib.Path:
    base = pathlib.Path(session_scratch)
    target = base / f'{prefix}-{secrets.token_hex(8)}'
    os.mkdir(target, 0o700)
    os.chmod(target, 0o700)
    return target


def _open_dir_restoring_private_mode(path_or_name, *, dir_fd: int | None = None) -> int:
    path_flags = _DIR_OPEN_FLAGS | os.O_PATH
    pfd = os.open(path_or_name, path_flags) if dir_fd is None else os.open(path_or_name, path_flags, dir_fd=dir_fd)
    try:
        st = os.fstat(pfd)
        if st.st_uid == os.getuid() and (stat.S_IMODE(st.st_mode) & 0o700) != 0o700:
            os.chmod(f'/proc/self/fd/{pfd}', stat.S_IMODE(st.st_mode) | 0o700)
    finally:
        os.close(pfd)
    return os.open(path_or_name, _DIR_OPEN_FLAGS) if dir_fd is None else os.open(path_or_name, _DIR_OPEN_FLAGS, dir_fd=dir_fd)


def _open_dir_frame(path_or_name, *, dir_fd: int | None = None):
    fd = _open_dir_restoring_private_mode(path_or_name, dir_fd=dir_fd)
    try:
        return fd, iter(os.listdir(fd))
    except BaseException:
        os.close(fd)
        raise


def _chmod_tree_dirs_private(root_dir: pathlib.Path, *, strict: bool = False) -> None:
    try:
        frames = [_open_dir_frame(os.fspath(root_dir))]
    except OSError:
        if strict:
            raise
        return
    try:
        while frames:
            dfd, entries = frames[-1]
            entry = next(entries, None)
            if entry is None:
                frames.pop()
                os.close(dfd)
                continue
            try:
                st = os.stat(entry, dir_fd=dfd, follow_symlinks=False)
                if stat.S_ISDIR(st.st_mode):
                    frames.append(_open_dir_frame(entry, dir_fd=dfd))
            except OSError:
                if strict:
                    raise
    finally:
        while frames:
            leftover_fd, _ = frames.pop()
            os.close(leftover_fd)


def _remove_scratch_subdir(out_dir: pathlib.Path, *, strict: bool = False) -> None:
    _chmod_tree_dirs_private(out_dir, strict=strict)
    if strict:
        shutil.rmtree(out_dir, ignore_errors=False)
        if os.path.lexists(out_dir):
            raise OSError(f'failed to remove scratch directory {out_dir}')
        return
    shutil.rmtree(out_dir, ignore_errors=True)


def _refuse_when_stopped(box_mod, scope) -> None:
    """End the acquisition with status 128+n when the caller's scope recorded a signal; nothing is published then."""
    if scope is not None and scope.stop.is_set():
        raise box_mod.BoxError('stopped by a signal before publication: no generator cache was published', scope.status())


def _end_acquisition(box_mod, scratch_dirs, session) -> None:
    """Remove what a failed acquisition still holds. A session whose containers were not confirmed gone is added to the failure."""
    failure = sys.exc_info()[1]
    teardown = _Teardown()
    for scratch_dir in scratch_dirs:
        if scratch_dir is not None:
            teardown.run(functools.partial(_remove_scratch_subdir, scratch_dir, strict=False))
    finished = session is None or teardown.run(session.finish)
    if teardown.first_stop is not None:
        raise teardown.first_stop
    if not finished and isinstance(failure, Exception):
        raise box_mod.BoxError(f'{failure}; the session container teardown was not confirmed') from failure


def acquire_generator_cache(
    box_mod,
    image_id: str,
    node_root: pathlib.Path,
    options: GeneratorCacheAcquireOptions | None = None,
) -> GeneratorCacheReceipt:
    """Acquire both pinned generator tarballs + packuments through the confined relay and publish atomically."""
    _require_main_interpreter_context()
    opts = GeneratorCacheAcquireOptions() if options is None else options
    persistent_root = _resolve_validated_persistent_root(box_mod, opts.persistent)
    _check_sandbox_paths(persistent_root, box_mod.refuse_in_sandbox)
    root_fd = _open_private_root_dir(persistent_root)
    try:
        with _generator_cache_lock(root_fd):
            _sweep_publication_leftovers(root_fd, opts.specs)
    finally:
        os.close(root_fd)
    preflight_clock = _resolve_utc_clock(opts.now_utc)
    _load_review_policy(opts.policy_path, preflight_clock.date())
    owns_session = opts.session is None
    active_session = None
    session_to_finish = None
    out_dir: pathlib.Path | None = None
    fetch_dir: pathlib.Path | None = None
    try:
        with box_mod.generator_cache_signal_mask():
            active_session = box_mod.Session.start(persistent_root) if owns_session else opts.session
            if owns_session:
                session_to_finish = active_session
            if not owns_session and os.path.normpath(os.fspath(active_session.base)) != os.path.normpath(os.fspath(persistent_root)):
                box_mod.refuse('refused: supplied session base does not match persistent root')
            scratch_base = box_mod.new_scratch(active_session)
            out_dir = _create_private_scratch_subdir(scratch_base, 'gen-cache')
            fetch_dir = _create_private_scratch_subdir(scratch_base, 'gen-fetch')
            stage_generator_fetch(fetch_dir, source=opts.fetch_source, expected_sha256=opts.fetch_sha256)
        mounts = (
            box_mod.Mount(os.fspath(node_root), box_mod.NODE_DESTINATION, 'ro,z'),
            box_mod.Mount(os.fspath(out_dir), box_mod.WORK_MOUNT, 'rw,Z'),
            box_mod.Mount(os.fspath(fetch_dir), box_mod.GENERATOR_FETCH_MOUNT_TARGET, 'ro,Z'),
        )
        spec = box_mod.RunSpec(
            box_mod.STEP_GENERATOR_CACHE,
            image_id,
            generator_cache_command(box_mod),
            mounts=mounts,
        )
        _refuse_when_stopped(box_mod, opts.scope)
        status, _, err = box_mod.run_box(
            spec,
            timeout=opts.timeout,
            persistent=persistent_root,
            session=active_session,
            node_root=node_root,
            scope=opts.scope,
        )
        _refuse_when_stopped(box_mod, opts.scope)
        if status != 0:
            box_mod.refuse(f'refused: generator-cache acquisition box exited {status}: {_decode_stderr(err or b"")}')
        payloads, raw_packuments = verify_generator_scratch(out_dir, specs=opts.specs)
        summary = verify_generator_packuments(
            raw_packuments,
            policy_path=opts.policy_path,
            now_utc=opts.now_utc,
            specs=opts.specs,
        )
        scratch_out, out_dir = out_dir, None
        _remove_scratch_subdir(scratch_out, strict=True)
        scratch_fetch, fetch_dir = fetch_dir, None
        _remove_scratch_subdir(scratch_fetch, strict=True)
        if session_to_finish is not None:
            owned, session_to_finish = session_to_finish, None
            if not owned.finish():
                box_mod.refuse('refused: generator-cache session container teardown was not confirmed')
        _wait_for_sole_task()
        _refuse_when_stopped(box_mod, opts.scope)
        publish_opts = GeneratorCachePublishOptions(
            session_id=active_session.id,
            audit_digest=opts.audit_digest,
            refuse_in_sandbox=box_mod.refuse_in_sandbox,
            specs=opts.specs,
            signal_mask=box_mod.generator_cache_signal_mask,
        )
        return publish_generator_cache(persistent_root, payloads, summary, publish_opts)
    finally:
        _end_acquisition(box_mod, (out_dir, fetch_dir), session_to_finish)
