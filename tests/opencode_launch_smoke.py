#!/usr/bin/env python3
"""Minimal offline OpenCode managed-launch startup smoke check (Full and Mini).

Exercises `oc_openai.session_broker._build_agent_args()` verbatim against an
installed agent image (or a digest-pinned base image on a non-SELinux CI runner)
under `--network=none` and `--pull=never` with a read-only `XDG_CONFIG_HOME`.
Works with closed stdin and no controlling terminal by allocating a private PTY.
Cleans up only the pod, container, volume, and scratch directory it creates.
"""

from __future__ import annotations

import argparse
from contextlib import suppress
from dataclasses import dataclass, replace
import fcntl
import json
import os
from pathlib import Path
import pty
import re
import secrets
import select
import shutil
import stat
import struct
import subprocess
import sys
import tempfile
import termios
import time

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from oc_openai import session_broker
from oc_openai.managed.runtime import HOST_SPAWN, SHARED_TMP, account_home
from oc_providers.seccomp import (
    HOST_READ_DEFAULT_PROFILE_PY,
    SeccompProfileError,
    derive_seccomp_profile,
    read_checked_source_file,
    write_profile_atomic,
)


RESOURCE_PREFIX = "oc-smoke-"
UI_MODES: tuple[str, ...] = ("full", "mini")
DEFAULT_SELINUX_LEVEL = "s0:c7,c9"
DEFAULT_STARTUP_TIMEOUT = 6.0
SETTLE_SECONDS = 0.35
STOP_WAIT_SECONDS = 3.0
PODMAN_TIMEOUT_SECONDS = 12
DEFAULT_IMAGE = "oc-agent"
SMOKE_PROVIDER_ID = "smoke--local"
SMOKE_PROVIDER_NAME = "Smoke Provider"
SMOKE_MODEL_ID = "smoke-model"
SMOKE_MODEL_NAME = "Smoke Model"
_ANSI_RE = re.compile(r"\x1b(?:\[[0-?]*[ -/]*[@-~]|\][^\x07]*(?:\x07|\x1b\\)|[@-Z\\-_])")
_LEVEL_RE = re.compile(r"s0:c\d+,c\d+\Z", re.ASCII)
_HEX64_RE = re.compile(r"[0-9a-f]{64}\Z", re.ASCII)
_DEVBOX_SHARED_TMP_UIDS = frozenset({0, 65534})
_PODMAN_BIN = "/usr/bin/podman"
_PYTHON_BIN = "/usr/bin/python3"
_ENV_BIN = "/usr/bin/env"
_TIMEOUT_BIN = "/usr/bin/timeout"
_OPT_SECURITY = "--security-opt"
_OPT_PULL_NEVER = "--pull=never"
_OPT_NET_NONE = "--network=none"
_OPT_LABEL = "--label"
_OPT_IGNORE = "--ignore"
_OPT_REMOTE_FALSE = "--remote=false"
_OPT_NO_DEFAULT_MOUNTS = "--default-mounts-file=/dev/null"
_DEFAULT_PATH = "/usr/bin:/bin"
_DEFAULT_TERM = "xterm-256color"
_UTF8 = "utf-8"
_REPLACE = "replace"
_LABEL_SANDBOX = "oc.sandbox=1"
_LABEL_SMOKE = "oc.smoke=1"
_SELINUX_XATTR = "security.selinux"
_SELINUX_ENFORCE = Path("/sys/fs/selinux/enforce")
_ERR_SHARED_TMP = "Shared temporary root failed safety check"
_HOST_LABEL_PY = (
    "import os, pathlib, sys\n"
    "enforce = pathlib.Path('/sys/fs/selinux/enforce')\n"
    "if not enforce.is_file() or enforce.read_bytes().strip() != b'1':\n"
    "    raise SystemExit(0)\n"
    "ctx = sys.argv[1].encode('ascii')\n"
    "for raw in sys.argv[2:]:\n"
    "    os.setxattr(raw, 'security.selinux', ctx, follow_symlinks=False)\n"
)
_HOST_STAT_TMP_PY = (
    "import os, sys\n"
    "st = os.lstat(sys.argv[1])\n"
    "print(f'{st.st_dev}:{st.st_ino}:{st.st_uid}:{st.st_mode}')\n"
)


class SmokeError(RuntimeError):
    """Fail-closed startup smoke failure."""


@dataclass(frozen=True)
class SmokeOptions:
    image: str
    modes: tuple[str, ...] = UI_MODES
    level: str = DEFAULT_SELINUX_LEVEL
    startup_timeout: float = DEFAULT_STARTUP_TIMEOUT
    no_selinux: bool = False
    entrypoint: str | None = None


@dataclass(frozen=True)
class SmokeFixtures:
    sandbox_dir: Path
    cfg_path: Path
    xdg_dir: Path
    seccomp_path: Path
    seccomp_digest: str


@dataclass(frozen=True)
class ModeResources:
    mode: str
    instance: str
    pod_name: str
    infra_name: str
    agent_name: str
    home_vol: str


def _is_devbox() -> bool:
    return bool(os.environ.get("CONTAINER_ID")) and Path(HOST_SPAWN).is_file()


def _podman_bin() -> str:
    if _is_devbox():
        return _PODMAN_BIN
    return shutil.which("podman", path=_DEFAULT_PATH) or _PODMAN_BIN


def _host_env() -> dict[str, str]:
    uid = os.getuid()
    runtime_dir = f"/run/user/{uid}"
    return {
        "PATH": _DEFAULT_PATH,
        "HOME": str(account_home()),
        "XDG_RUNTIME_DIR": runtime_dir,
        "DBUS_SESSION_BUS_ADDRESS": f"unix:path={runtime_dir}/bus",
        "LC_ALL": "C",
        "TERM": _DEFAULT_TERM,
    }


def _host_spawn_env() -> dict[str, str]:
    uid = os.getuid()
    runtime_dir = f"/run/user/{uid}"
    return {
        "PATH": _DEFAULT_PATH,
        "HOME": str(account_home()),
        "TERM": _DEFAULT_TERM,
        "DBUS_SESSION_BUS_ADDRESS": f"unix:path=/run/host{runtime_dir}/bus",
    }


def _direct_env() -> dict[str, str]:
    env = {"PATH": _DEFAULT_PATH, "LC_ALL": "C", "TERM": _DEFAULT_TERM}
    for key in (
        "HOME",
        "TMPDIR",
        "XDG_RUNTIME_DIR",
        "XDG_DATA_HOME",
        "XDG_CONFIG_HOME",
        "XDG_CACHE_HOME",
        "CONTAINERS_CONF",
        "CONTAINERS_STORAGE_CONF",
        "CONTAINERS_REGISTRIES_CONF",
        "DBUS_SESSION_BUS_ADDRESS",
    ):
        value = os.environ.get(key)
        if value:
            env[key] = value
    return env


def _host_exec_prefix(timeout: int) -> list[str]:
    host_env = _host_env()
    return [
        HOST_SPAWN, "--no-pty", "--env=", _ENV_BIN, "-i",
        *(f"{k}={v}" for k, v in host_env.items()),
        _TIMEOUT_BIN, "--kill-after=1s", f"{timeout}s",
    ]


def _run_subprocess_bounded(
    cmd: list[str],
    *,
    env: dict[str, str],
    timeout: int,
) -> subprocess.CompletedProcess:
    try:
        return subprocess.run(
            cmd, stdin=subprocess.DEVNULL, capture_output=True, env=env,
            timeout=timeout, check=False,
        )
    except (subprocess.TimeoutExpired, OSError) as exc:
        return subprocess.CompletedProcess(
            cmd, 124, stdout=b"", stderr=str(exc).encode(_UTF8, errors=_REPLACE),
        )


def _run_host_python(code: str, *args: str, timeout: int = PODMAN_TIMEOUT_SECONDS) -> subprocess.CompletedProcess:
    if _is_devbox():
        cmd = [*_host_exec_prefix(timeout), _PYTHON_BIN, "-IB", "-c", code, *args]
        return _run_subprocess_bounded(cmd, env=_host_spawn_env(), timeout=timeout + 4)
    cmd = [sys.executable, "-IB", "-c", code, *args]
    return _run_subprocess_bounded(cmd, env=_direct_env(), timeout=timeout)


def _run_podman(
    *args: str,
    timeout: int = PODMAN_TIMEOUT_SECONDS,
    check: bool = True,
) -> subprocess.CompletedProcess:
    base = [_podman_bin(), _OPT_REMOTE_FALSE, _OPT_NO_DEFAULT_MOUNTS, *args]
    if _is_devbox():
        res = _run_subprocess_bounded([*_host_exec_prefix(timeout), *base], env=_host_spawn_env(), timeout=timeout + 4)
    else:
        res = _run_subprocess_bounded(base, env=_direct_env(), timeout=timeout)
    if check and res.returncode != 0:
        err = res.stderr.decode(_UTF8, errors=_REPLACE).strip()
        raise SmokeError(f"podman {args[0]} failed (rc={res.returncode}): {err[-300:]}")
    return res


def _inspect_image_id(image_ref: str) -> str:
    res = _run_podman("image", "inspect", "--format", "{{.Id}}", "--", image_ref)
    lines = [line.strip() for line in res.stdout.decode(_UTF8, errors=_REPLACE).splitlines() if line.strip()]
    if not lines:
        raise SmokeError(f"Could not resolve image ID for {image_ref!r}")
    digest = lines[-1].removeprefix("sha256:")
    if _HEX64_RE.fullmatch(digest) is None:
        raise SmokeError(f"Invalid image ID for {image_ref!r}: {lines[-1]!r}")
    return digest


def _check_image_unchanged(image_ref: str, pinned_id: str) -> None:
    current_id = _inspect_image_id(image_ref)
    if current_id != pinned_id:
        raise SmokeError(
            f"Image {image_ref!r} changed during smoke run ({pinned_id[:12]} -> {current_id[:12]}); stopping"
        )


def _parse_container_id(raw_stdout: bytes, mode: str) -> str:
    lines = [line.strip() for line in raw_stdout.decode(_UTF8, errors=_REPLACE).splitlines() if line.strip()]
    if not lines or _HEX64_RE.fullmatch(lines[-1]) is None:
        raise SmokeError(f"mode={mode} podman create returned invalid container id")
    return lines[-1]


def _spawn_podman_pty(agent_id: str) -> tuple[int, subprocess.Popen]:
    if _HEX64_RE.fullmatch(agent_id) is None:
        raise SmokeError(f"Refusing to start invalid container id {agent_id!r}")
    master_fd, slave_fd = pty.openpty()
    try:
        fcntl.ioctl(slave_fd, termios.TIOCSWINSZ, struct.pack("HHHH", 32, 120, 0, 0))
        base = [_podman_bin(), _OPT_REMOTE_FALSE, _OPT_NO_DEFAULT_MOUNTS, "start", "-ai", "--", agent_id]
        if _is_devbox():
            host_env = _host_env()
            cmd = [HOST_SPAWN, "--env=", _ENV_BIN, "-i", *(f"{k}={v}" for k, v in host_env.items()), *base]
            env = _host_spawn_env()
        else:
            cmd = base
            env = _direct_env()
        proc = subprocess.Popen(
            cmd, stdin=slave_fd, stdout=slave_fd, stderr=slave_fd, env=env, close_fds=True,
        )
    except BaseException:
        os.close(master_fd)
        raise
    finally:
        os.close(slave_fd)
    return master_fd, proc


def build_offline_smoke_config() -> dict:
    """Return a minimal offline opencode.json with one loopback-only synthetic model."""
    return {
        "$schema": "https://opencode.ai/config.json",
        "model": f"{SMOKE_PROVIDER_ID}/{SMOKE_MODEL_ID}",
        "update": "disable",
        "mcp": {},
        "providers": {
            SMOKE_PROVIDER_ID: {
                "name": SMOKE_PROVIDER_NAME,
                "package": "@opencode/ai/providers/openai-compatible/responses",
                "settings": {
                    "baseURL": "http://127.0.0.1:1/v1",
                    "apiKey": "smoke-offline-token",
                    "store": False,
                },
                "models": {
                    SMOKE_MODEL_ID: {
                        "name": SMOKE_MODEL_NAME,
                        "capabilities": {"tools": False, "input": ["text"], "output": ["text"]},
                        "limit": {"context": 32768, "output": 4096},
                    }
                },
            }
        },
        "policies": [
            {"action": "integration.connect", "resource": "*", "effect": "deny"},
            {"action": "provider.use", "resource": "*", "effect": "deny"},
            {"action": "provider.use", "resource": SMOKE_PROVIDER_ID, "effect": "allow"},
        ],
    }


def _strip_selinux_from_volume(mount_spec: str) -> str:
    parts = mount_spec.split(":")
    if len(parts) < 3:
        return mount_spec
    opts = [opt for opt in parts[2].split(",") if opt and opt not in ("z", "Z")]
    return ":".join([parts[0], parts[1], ",".join(opts)]) if opts else ":".join(parts[:2])


def adapt_agent_args_for_runner(
    args: list[str],
    *,
    image: str,
    level: str,
    no_selinux: bool = False,
    entrypoint: str | None = None,
) -> list[str]:
    """Return `_build_agent_args()` verbatim, applying only explicit non-SELinux/entrypoint overrides."""
    if not no_selinux and entrypoint is None:
        return list(args)
    out: list[str] = []
    idx = 0
    image_inserted = False
    level_opt = f"label=level:{level}"
    while idx < len(args):
        token = args[idx]
        has_next = idx + 1 < len(args)
        if no_selinux and has_next and token == _OPT_SECURITY and args[idx + 1] == level_opt:
            idx += 2
            continue
        if no_selinux and has_next and token == "-v":
            out.extend(["-v", _strip_selinux_from_volume(args[idx + 1])])
            idx += 2
            continue
        if entrypoint is not None and not image_inserted and token == image:
            out.extend(["--entrypoint", entrypoint, token])
            image_inserted = True
            idx += 1
            continue
        out.append(token)
        idx += 1
    if entrypoint is not None and not image_inserted:
        raise SmokeError(f"Agent image token {image!r} not found in _build_agent_args output")
    return out


def make_mode_resources(run_id: str, mode: str) -> ModeResources:
    prefix = f"{RESOURCE_PREFIX}{run_id}-{mode}"
    return ModeResources(
        mode=mode,
        instance=f"smoke-{run_id}-{mode}",
        pod_name=f"{prefix}-pod",
        infra_name=f"{prefix}-infra",
        agent_name=f"{prefix}-agent",
        home_vol=f"{prefix}-home",
    )


def build_mode_agent_args(
    resources: ModeResources,
    fixtures: SmokeFixtures,
    options: SmokeOptions,
) -> list[str]:
    spec = {
        "instance": resources.instance,
        "pod": resources.pod_name,
        "agent": resources.agent_name,
        "agent_image": options.image,
        "agent_mem": "512m",
        "level": options.level,
        "sandbox": str(fixtures.sandbox_dir),
        "cwd": "workspace",
        "home_vol": resources.home_vol,
        "pg_secret": "",
        "dind_run": "",
        "seccomp": str(fixtures.seccomp_path),
        "hardening": f"seccomp-{fixtures.seccomp_digest[:32]}-core0",
    }
    raw_args = session_broker._build_agent_args(spec, fixtures.cfg_path, fixtures.xdg_dir, ui_mode=resources.mode)
    if _OPT_PULL_NEVER not in raw_args:
        raise SmokeError("_build_agent_args did not include --pull=never")
    return adapt_agent_args_for_runner(
        raw_args,
        image=options.image,
        level=options.level,
        no_selinux=options.no_selinux,
        entrypoint=options.entrypoint,
    )


def _derive_seccomp_into(seccomp_dir: Path) -> tuple[Path, str]:
    info = _run_podman("info", "--format", "{{.Host.Security.SECCOMPProfilePath}}")
    source = info.stdout.decode(_UTF8, errors=_REPLACE).strip()
    if not source.startswith("/") or "\n" in source:
        raise SmokeError(f"Could not determine Podman default seccomp profile path: {source!r}")
    try:
        if _is_devbox():
            read_res = _run_host_python(HOST_READ_DEFAULT_PROFILE_PY, source)
            if read_res.returncode != 0 or not read_res.stdout:
                raise SmokeError(f"Could not read host seccomp profile {source!r}")
            raw_bytes = read_res.stdout
        else:
            raw_bytes = read_checked_source_file(Path(source))
        body, digest = derive_seccomp_profile(raw_bytes)
        path = write_profile_atomic(seccomp_dir, body, digest)
    except (SeccompProfileError, OSError) as exc:
        raise SmokeError(f"Failed to prepare seccomp profile: {exc}") from None
    return path, digest


def _label_sandbox_tree(sandbox_dir: Path, work_dir: Path, level: str) -> None:
    context = f"system_u:object_r:container_file_t:{level}"
    if _is_devbox():
        res = _run_host_python(_HOST_LABEL_PY, context, str(sandbox_dir), str(work_dir))
        if res.returncode != 0:
            err = res.stderr.decode(_UTF8, errors=_REPLACE).strip()
            raise SmokeError(f"Failed to label scratch sandbox directory: {err[-200:]}")
        return
    if not _SELINUX_ENFORCE.is_file() or _SELINUX_ENFORCE.read_bytes().strip() != b"1":
        return
    ctx_bytes = context.encode("ascii")
    os.setxattr(sandbox_dir, _SELINUX_XATTR, ctx_bytes, follow_symlinks=False)
    os.setxattr(work_dir, _SELINUX_XATTR, ctx_bytes, follow_symlinks=False)


def _read_pty_chunk(master_fd: int, wait_s: float) -> bytes | None:
    rlist, _, _ = select.select([master_fd], [], [], wait_s)
    if not rlist:
        return b""
    try:
        data = os.read(master_fd, 4096)
    except OSError:
        return None
    return data if data else None


def _strip_ansi(raw: bytearray) -> str:
    return _ANSI_RE.sub("", raw.decode(_UTF8, errors=_REPLACE))


def _has_startup_marker(stripped: str) -> bool:
    return SMOKE_MODEL_NAME in stripped or SMOKE_MODEL_ID in stripped


def _wait_for_tui_ready(
    master_fd: int,
    proc: subprocess.Popen,
    *,
    mode: str,
    timeout: float,
) -> tuple[bool, str]:
    deadline = time.monotonic() + timeout
    raw = bytearray()
    marker_seen_at: float | None = None
    while time.monotonic() < deadline:
        chunk = _read_pty_chunk(master_fd, 0.1)
        if chunk:
            raw.extend(chunk)
        stripped = _strip_ansi(raw)
        if marker_seen_at is None and _has_startup_marker(stripped):
            marker_seen_at = time.monotonic()
        rc = proc.poll()
        if rc is not None:
            return False, f"mode={mode} exited early (rc={rc}): {stripped.strip()[-400:]}"
        if marker_seen_at is not None and (time.monotonic() - marker_seen_at) >= SETTLE_SECONDS:
            return True, stripped
        if chunk is None:
            with suppress(subprocess.TimeoutExpired):
                proc.wait(timeout=0.2)
            rc_after = proc.poll()
            return False, f"mode={mode} PTY closed early (rc={rc_after}): {stripped.strip()[-400:]}"
    stripped = _strip_ansi(raw)
    return False, f"mode={mode} did not render model marker within {timeout:.1f}s: {stripped.strip()[-400:]}"


def _force_reap_proc(proc: subprocess.Popen) -> None:
    if proc.poll() is not None:
        return
    with suppress(OSError):
        proc.kill()
    with suppress(OSError, subprocess.TimeoutExpired):
        proc.wait(timeout=2)


def _stop_pty_process(master_fd: int, proc: subprocess.Popen, agent_name: str) -> None:
    owned_agent = _require_owned_name(agent_name)
    try:
        with suppress(OSError):
            os.write(master_fd, b"\x03")
        try:
            proc.wait(timeout=STOP_WAIT_SECONDS)
            return
        except subprocess.TimeoutExpired:
            pass
        with suppress(OSError):
            os.write(master_fd, b"\x03\x04")
        with suppress(SmokeError, OSError, subprocess.SubprocessError):
            _run_podman("stop", "-t", "1", "--", owned_agent, timeout=6, check=False)
        with suppress(OSError, subprocess.TimeoutExpired):
            proc.wait(timeout=3)
    finally:
        _force_reap_proc(proc)


def _require_owned_name(name: str) -> str:
    if not name.startswith(RESOURCE_PREFIX):
        raise SmokeError(f"Refusing to clean up non-smoke resource {name!r}")
    return name


def _cleanup_mode_resources(
    resources: ModeResources,
    *,
    agent_created: bool,
    pod_created: bool,
    vol_created: bool,
) -> None:
    owned_agent = _require_owned_name(resources.agent_name)
    owned_pod = _require_owned_name(resources.pod_name)
    owned_vol = _require_owned_name(resources.home_vol)
    steps: list[tuple[str, ...]] = []
    if agent_created:
        steps.append(("rm", "-f", _OPT_IGNORE, "--", owned_agent))
    if pod_created:
        steps.append(("pod", "rm", "-f", _OPT_IGNORE, "--", owned_pod))
    if vol_created:
        steps.append(("volume", "rm", "-f", "--", owned_vol))
    for cmd in steps:
        with suppress(SmokeError, OSError, subprocess.SubprocessError):
            _run_podman(*cmd, timeout=8, check=False)


def _check_host_shared_tmp_parity(path: Path, guest_st: os.stat_result) -> None:
    res = _run_host_python(_HOST_STAT_TMP_PY, str(path))
    if res.returncode != 0:
        raise SmokeError(_ERR_SHARED_TMP)
    parts = res.stdout.decode(_UTF8, errors=_REPLACE).strip().split(":")
    if len(parts) != 4:
        raise SmokeError(_ERR_SHARED_TMP)
    try:
        host_dev, host_ino, host_uid, host_mode = (int(part) for part in parts)
    except ValueError:
        raise SmokeError(_ERR_SHARED_TMP) from None
    if (
        host_dev != guest_st.st_dev
        or host_ino != guest_st.st_ino
        or host_uid != 0
        or not stat.S_ISDIR(host_mode)
        or not (host_mode & stat.S_ISVTX)
    ):
        raise SmokeError(_ERR_SHARED_TMP)


def _validate_shared_tmp(path: Path) -> None:
    """Verify devbox/host shared /tmp is a real sticky directory owned by root (0 or overflow 65534)."""
    try:
        st = path.lstat()
    except OSError:
        raise SmokeError(_ERR_SHARED_TMP) from None
    if (
        not stat.S_ISDIR(st.st_mode)
        or st.st_uid not in _DEVBOX_SHARED_TMP_UIDS
        or not (st.st_mode & stat.S_ISVTX)
    ):
        raise SmokeError(_ERR_SHARED_TMP)
    _check_host_shared_tmp_parity(path, st)


def _prepare_scratch_root(run_id: str) -> Path:
    if _is_devbox():
        _validate_shared_tmp(SHARED_TMP)
        root = Path(tempfile.mkdtemp(prefix=f"{RESOURCE_PREFIX}{run_id}-", dir=SHARED_TMP))
    else:
        root = Path(tempfile.mkdtemp(prefix=f"{RESOURCE_PREFIX}{run_id}-"))
    root.chmod(0o700)
    return root


def _write_mode_fixtures(root: Path, level: str, *, no_selinux: bool) -> SmokeFixtures:
    sandbox_dir = root / "sandbox"
    work_dir = sandbox_dir / "workspace"
    work_dir.mkdir(parents=True, mode=0o755)
    sandbox_dir.chmod(0o755)
    if not no_selinux:
        _label_sandbox_tree(sandbox_dir, work_dir, level)
    cfg_dir = root / "cfg"
    cfg_dir.mkdir(mode=0o700)
    cfg_path = cfg_dir / "opencode.json"
    cfg_path.write_text(json.dumps(build_offline_smoke_config(), indent=2) + "\n", encoding="ascii")
    cfg_path.chmod(0o444)
    xdg_root = root / "xdg"
    xdg_root.mkdir(mode=0o700)
    xdg_dir = session_broker._prepare_session_opencode_xdg(xdg_root)
    seccomp_dir = root / "seccomp"
    seccomp_dir.mkdir(mode=0o700)
    seccomp_path, seccomp_digest = _derive_seccomp_into(seccomp_dir)
    return SmokeFixtures(
        sandbox_dir=sandbox_dir,
        cfg_path=cfg_path,
        xdg_dir=xdg_dir,
        seccomp_path=seccomp_path,
        seccomp_digest=seccomp_digest,
    )


def run_single_mode(
    options: SmokeOptions,
    fixtures: SmokeFixtures,
    *,
    run_id: str,
    mode: str,
) -> float:
    started = time.monotonic()
    resources = make_mode_resources(run_id, mode)
    pod_created = False
    vol_created = False
    agent_created = False
    master_fd: int | None = None
    proc: subprocess.Popen | None = None
    try:
        pod_created = True
        _run_podman(
            "pod", "create", "--name", resources.pod_name, "--infra-name", resources.infra_name,
            _OPT_NET_NONE, _OPT_LABEL, _LABEL_SANDBOX,
            _OPT_LABEL, f"oc.instance={resources.instance}", _OPT_LABEL, _LABEL_SMOKE,
        )
        vol_created = True
        _run_podman("volume", "create", _OPT_LABEL, _LABEL_SANDBOX, _OPT_LABEL, _LABEL_SMOKE, "--", resources.home_vol)
        create_args = build_mode_agent_args(resources, fixtures, options)
        agent_created = True
        cid_res = _run_podman(*create_args)
        cid = _parse_container_id(cid_res.stdout, mode)
        master_fd, proc = _spawn_podman_pty(cid)
        ok, detail = _wait_for_tui_ready(master_fd, proc, mode=mode, timeout=options.startup_timeout)
        if not ok:
            raise SmokeError(detail)
        return max(0.0, time.monotonic() - started)
    finally:
        try:
            if master_fd is not None and proc is not None:
                try:
                    _stop_pty_process(master_fd, proc, resources.agent_name)
                finally:
                    with suppress(OSError):
                        os.close(master_fd)
        finally:
            _cleanup_mode_resources(
                resources, agent_created=agent_created, pod_created=pod_created, vol_created=vol_created,
            )


def run_smoke(options: SmokeOptions) -> dict[str, float]:
    if not options.no_selinux and not _LEVEL_RE.fullmatch(options.level):
        raise SmokeError(f"Invalid SELinux level: {options.level!r}")
    if options.entrypoint is not None and (not options.entrypoint.startswith("/") or "\n" in options.entrypoint):
        raise SmokeError(f"Invalid entrypoint path: {options.entrypoint!r}")
    pinned_id = _inspect_image_id(options.image)
    pinned_options = replace(options, image=pinned_id)
    run_id = secrets.token_hex(4)
    root = _prepare_scratch_root(run_id)
    timings: dict[str, float] = {}
    try:
        fixtures = _write_mode_fixtures(root, options.level, no_selinux=options.no_selinux)
        for mode in options.modes:
            _check_image_unchanged(options.image, pinned_id)
            timings[mode] = run_single_mode(pinned_options, fixtures, run_id=run_id, mode=mode)
        _check_image_unchanged(options.image, pinned_id)
    finally:
        shutil.rmtree(root, ignore_errors=True)
    return timings


def parse_args(argv: list[str] | None = None) -> SmokeOptions:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--image", default=DEFAULT_IMAGE, help="Local image name, ID, or digest-pinned ref")
    parser.add_argument("--level", default=DEFAULT_SELINUX_LEVEL, help="SELinux MCS level for local runs")
    parser.add_argument(
        "--startup-timeout", type=float, default=DEFAULT_STARTUP_TIMEOUT,
        help="Per-mode startup timeout in seconds (default 6.0)",
    )
    parser.add_argument(
        "--no-selinux", action="store_true",
        help="Strip SELinux label and :Z flags for non-SELinux CI runners",
    )
    parser.add_argument(
        "--entrypoint", default=None,
        help="Override container entrypoint (for running a digest-pinned base image in CI)",
    )
    ns = parser.parse_args(argv)
    if not (1.0 <= ns.startup_timeout <= 20.0):
        parser.error("--startup-timeout must be between 1.0 and 20.0 seconds")
    return SmokeOptions(
        image=ns.image,
        level=ns.level,
        startup_timeout=ns.startup_timeout,
        no_selinux=ns.no_selinux,
        entrypoint=ns.entrypoint,
    )


def main(argv: list[str] | None = None) -> int:
    try:
        options = parse_args(argv)
        timings = run_smoke(options)
    except (SmokeError, OSError, subprocess.SubprocessError) as exc:
        print(f"FAIL opencode launch smoke: {exc}", file=sys.stderr)
        return 1
    summary = ", ".join(f"{mode}={elapsed:.2f}s" for mode, elapsed in timings.items())
    print(f"OK opencode launch smoke ({summary})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
