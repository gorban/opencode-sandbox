"""Confined Placement 4-D oc_egress relay orchestration for dashboard boxes and image builds.

Every networked dashboard workload (`resolve`, `refresh-install`, `canary-relay`, and `image build`)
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

import contextlib
import dataclasses
import hashlib
import json
import os
import pathlib
import shutil
import stat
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

# Decision 12: closed per-step registries-only allowlists (never widened by env or data files).
DASHBOARD_ALLOWLISTS = types.MappingProxyType({
    'resolve': StepAllowlist(
        'resolve',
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

    def close(self) -> None:
        """Shielded teardown: revoke streams, close IPC, clear netns, remove containers, and clean scratch."""
        teardown = _Teardown()
        if self._ctrl_client is not None:
            client, self._ctrl_client = self._ctrl_client, None
            teardown.run(client.revoke)
            teardown.run(client.close)
        if self._ctrl_thread is not None:
            thread, self._ctrl_thread = self._ctrl_thread, None
            teardown.run(lambda: thread.join(timeout=2.0))
        if self._backend is not None:
            backend, self._backend = self._backend, None
            teardown.run(backend.close)
        if self.sandbox_key:
            key, self.sandbox_key = self.sandbox_key, ''
            teardown.run(lambda: self._box.clear_build_netns(key))
        deadline = time.monotonic() + 15.0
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
        if self.dirs is not None and shim_removed and relay_removed:
            dirs_root, self.dirs = self.dirs.root, None
            teardown.run(lambda: shutil.rmtree(dirs_root, ignore_errors=True))
        if teardown.first_stop is not None:
            raise teardown.first_stop

    def __exit__(self, *_exc) -> bool:
        self.close()
        return False
