"""Offline multi-provider E2E, real bundle+worker chain, and unit tests for oc_remote.session."""

from collections.abc import Iterator, Mapping, Sequence
import contextlib
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass, replace
import fcntl
import io
import json
import os
from pathlib import Path
import pty
import secrets
import select
import shutil
import signal
import socket
import stat
import struct
import subprocess
import sys
import tempfile
import termios
import threading
import time
from types import SimpleNamespace
import unittest
from unittest import mock

import errno
from functools import partial
import inspect
import pwd
import uuid

from oc_openai.cli import Reason
from oc_openai import connection_job, connection_state, session_broker
from oc_openai.connection import Connection
from oc_openai.connection_job import PhysicalHost, WorkerLease
from oc_openai.connection_state import Store
from oc_openai.profile_backend import ProfileBackend
from oc_openai.session_adapter import OpenAISessionAdapter
from oc_openai.session_broker import SessionBroker
from oc_orchestrator.runtime import configure_host_mode, get_host_mode, host
from oc_providers.launch_limits import LaunchBudgetCoordinator
from test_openai_connection import FixtureTransport, MODEL

from oc_openai.managed.relay import grant_record
from oc_openai.session_relay import RELAY_MEMORY_LIMIT, readiness_mac
from oc_providers.catalog import expected_provider_display_name, model_row_names
from oc_providers.config import LaunchDefaults, ProviderConfig
from oc_providers.contracts import (
    InstancePreflight,
    PersistedSelection,
    ProviderInstanceSpec,
    ReadinessState,
    RelayMountPaths,
    SelectionState,
    SlotHandle,
)
from oc_remote import session as sess_mod
from oc_remote.bundle import BundleError, RemoteBundle, build_remote_bundle, build_stdin_bootstrap
from oc_remote.config import RemoteConfigError, RemoteProfile
from oc_remote.preflight import PreflightError, PreflightResult
from oc_remote.session import (
    RemoteControlClient,
    RemoteLaunchIntent,
    RemoteSessionError,
    acquire_local_instance_lock,
    clear_session_record,
    format_remote_error,
    read_local_session_records,
    run_remote_cli_intent,
    run_remote_session,
    verify_agent_inspection,
    verify_relays_poststart,
    verify_relays_prestart,
    write_session_record,
)
from oc_remote.ssh import ManagedAgent, SshTransportError
from oc_remote.worker import RemoteSessionSupervisor, WorkerError, derive_remote_seccomp_profile, serve_session_loop
from tests.fixtures.seccomp_profile import guard_real_accounts

setUpModule = guard_real_accounts


_IMG_AGENT = "a" * 64
_REAL_OS_KILL = os.kill
_IMG_RELAY = "b" * 64
_POD_ID = "c" * 64
_BUNDLE_HASH = "d" * 64
_AGENT_CID = "e" * 64


def _write_exec(path: Path, body: str) -> Path:
    path.write_text(body, encoding="utf-8")
    path.chmod(0o700)
    return path


def _make_unix_server(path: Path) -> socket.socket:
    path.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    srv.bind(str(path))
    path.chmod(0o600)
    srv.listen(8)
    return srv


def _start_test_claude_relay(slot_dir: Path, incarnation: str, generation: int, attr: Path) -> tuple[subprocess.Popen, int]:
    """Let the real test relay ask the kernel for a port and report it once listening."""
    proc = subprocess.Popen(
        [
            sys.executable, "-B", "-c",
            "\n".join((
                "import pathlib, sys",
                "sys.path.insert(0, sys.argv[1])",
                "import t2c_relay",
                "serve = t2c_relay.serve",
                "def serve_on_ephemeral_port(**options):",
                "    options['port'] = 0",
                "    options['on_bound'] = lambda port: print(port, flush=True)",
                "    serve(**options)",
                "t2c_relay.serve = serve_on_ephemeral_port",
                "root = pathlib.Path(sys.argv[1]).parent",
                "raise SystemExit(t2c_relay.main(",
                "    ['t2c_relay.py', *sys.argv[2:5]], grant_dir=root / 'grant',",
                "    proof_path=root / 'proof' / 'relay', provider_socket=root / 'p' / 'provider.sock',",
                "    attr_path=pathlib.Path(sys.argv[5]),",
                "))",
            )),
            str(slot_dir / "source"), incarnation, str(generation), str(time.monotonic_ns() + 30_000_000_000), str(attr),
        ],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE,
    )
    try:
        assert proc.stdout is not None
        if select.select([proc.stdout], [], [], 3.0)[0]:
            port = proc.stdout.readline().strip()
            if port.isdigit() and 1 <= int(port) <= 65535:
                return proc, int(port)
        raise AssertionError("Claude test relay did not report a bound port")
    except BaseException:
        if proc.poll() is None:
            with contextlib.suppress(ProcessLookupError):
                _REAL_OS_KILL(proc.pid, signal.SIGKILL)
        proc.communicate(timeout=3.0)
        raise


@dataclass
class _FakeLease:
    incarnation: str
    generation: int


class _FakeTerminal:
    """Offline LaunchTerminal stub capturing picker options and confirming launches."""

    def __init__(self, *, choice: int | None = 0, confirm_ok: bool = True, is_attended: bool = True) -> None:
        self.choice = choice
        self.confirm_ok = confirm_ok
        self.is_attended = is_attended
        self.messages: list[str] = []
        self.errors: list[str] = []
        self.choices_seen: list[tuple[str, tuple[str, ...]]] = []

    def attended(self) -> bool:
        return self.is_attended

    def write(self, text: str) -> None:
        self.messages.append(text)

    def error(self, text: str) -> None:
        self.errors.append(text)

    def confirm(self, prompt: str) -> bool:
        self.messages.append(prompt)
        return self.confirm_ok

    def choose(self, prompt: str, options: Sequence[str]) -> int | None:
        self.choices_seen.append((prompt, tuple(options)))
        return self.choice


class _WorkstationFakeBroker:
    """Offline workstation provider broker speaking line-JSON over AF_UNIX (credentials stay local)."""

    def __init__(self, sock_path: Path, *, provider_kind: str, label: str, secret_token: str) -> None:
        self.sock_path = sock_path
        self.provider_kind = provider_kind
        self.label = label
        self.secret_token = secret_token
        self.active = False
        self.revoked = False
        self.closed = False
        self.turns: list[dict[str, object]] = []
        self._activated = threading.Event()
        self._stop = threading.Event()
        self._srv = _make_unix_server(sock_path)
        self._srv.settimeout(0.05)
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()

    def _serve(self) -> None:
        while not self._stop.is_set():
            try:
                conn, _ = self._srv.accept()
            except TimeoutError:
                continue
            except OSError:
                return
            with conn:
                raw = conn.recv(65_536)
                if not raw:
                    continue
                if not self.active or self.revoked:
                    conn.sendall(json.dumps({"ok": False, "error": "revoked"}).encode() + b"\n")
                    continue
                req = json.loads(raw.decode("utf-8"))
                self.turns.append(req)
                if req.get("step") == "prompt":
                    reply = {
                        "ok": True,
                        "provider": f"{self.provider_kind}--{self.label}",
                        "model": req["model"],
                        "tool_call": {
                            "name": "write_marker",
                            "args": {"file": f"{self.provider_kind}-{self.label}.txt", "text": f"ok:{req['model']}"},
                        },
                    }
                else:
                    reply = {
                        "ok": True,
                        "provider": f"{self.provider_kind}--{self.label}",
                        "final_answer": f"{self.provider_kind}/{self.label} observed {req.get('tool_result')}",
                    }
                conn.sendall(json.dumps(reply).encode("utf-8") + b"\n")

    def activate(self) -> None:
        self.active = True
        self._activated.set()

    def revoke(self) -> None:
        self.revoked = True
        self.active = False

    def close(self) -> None:
        self.closed = True
        self._stop.set()
        try:
            self._srv.close()
        except OSError:
            pass
        self._thread.join(timeout=1.0)


class _FakeProviderAdapter:
    """Offline ProviderSessionAdapter supporting multiple instances with friendly names."""

    def __init__(self, kind: str, instances: dict[str, tuple[str, tuple[str, ...]]]) -> None:
        self.kind = kind
        self._instances = instances
        self.opened_brokers: list[_WorkstationFakeBroker] = []

    def is_qualified(self, auth_mode: str, placement: str) -> bool:
        return auth_mode == "subscription" and placement == "sandbox"

    def active_label(self) -> str | None:
        return next(iter(self._instances), None)

    def selection_state(self) -> PersistedSelection:
        lbl = self.active_label()
        return PersistedSelection(SelectionState.SELECTED, lbl) if lbl else PersistedSelection(SelectionState.UNSET, None)

    def discover_instances(self) -> tuple[ProviderInstanceSpec, ...]:
        return tuple(
            ProviderInstanceSpec(
                kind=self.kind,  # type: ignore[arg-type]
                label=lbl,
                enabled=True,
                auth_mode="subscription",
            )
            for lbl in self._instances
        )

    def preflight_instance(self, instance: ProviderInstanceSpec) -> InstancePreflight:
        _disp, models = self._instances[instance.label]
        return InstancePreflight(
            spec=instance,
            readiness=ReadinessState.READY,
            models=models,
            route_policy=f"{self.kind}:subscription",
        )

    def provider_config_entry(
        self,
        preflight: InstancePreflight,
        *,
        port: int,
        worker_token: str,
        display_label: str | None = None,
    ) -> dict[str, object]:
        lbl = display_label or preflight.spec.label
        rows = model_row_names(preflight, lbl)
        return {
            "name": expected_provider_display_name(preflight, lbl),
            "package": "@opencode/ai/providers/openai-compatible/responses",
            "settings": {"baseURL": f"http://127.0.0.1:{port}/v1", "apiKey": worker_token},
            "models": {
                m: {
                    "name": rows[m],
                    "capabilities": {"tools": True, "input": ["text"], "output": ["text"]},
                    "limit": {"context": 128000, "output": 16384},
                }
                for m in preflight.models
            },
        }

    @contextmanager
    def open_slot(
        self,
        preflight: InstancePreflight,
        *,
        slot_index: int,
        slot_root: Path,
        port: int,
        worker_token: str,
        acknowledged_exposure_digest: str | None,
        on_revoke,
        request_budget=None,
    ) -> Iterator[SlotHandle]:
        del worker_token, acknowledged_exposure_digest, on_revoke, request_budget
        src = slot_root / "source"
        grant = slot_root / "grant"
        proof = slot_root / "proof"
        src.mkdir(mode=0o700)
        grant.mkdir(mode=0o700)
        proof.mkdir(mode=0o700)
        proof_file = proof / "relay"
        proof_file.write_bytes(secrets.token_bytes(32))
        proof_file.chmod(0o600)
        sock = slot_root / "provider.sock"
        broker = _WorkstationFakeBroker(
            sock,
            provider_kind=self.kind,
            label=preflight.spec.label,
            secret_token=f"SECRET-{self.kind}-{preflight.spec.label}",
        )
        self.opened_brokers.append(broker)
        lease = _FakeLease(incarnation=f"inc-{slot_index}", generation=1)
        handle = SlotHandle(
            slot_index=slot_index,
            scoped_id=preflight.spec.scoped_id,
            provider_label=preflight.spec.label,
            port=port,
            job=object(),
            broker=broker,
            lease=lease,
            build_relay_args=lambda _d: [],
            relay_paths=RelayMountPaths(src, sock, grant, proof_file),
            revoke_grant=broker.revoke,
            close_broker=broker.close,
            activate_route=broker.activate,
            lease_release_confirmed=lambda: broker.closed,
        )
        try:
            yield handle
        finally:
            broker.revoke()
            broker.close()


def _valid_relay_inspect(
    relay_img: str, seccomp: str, mcs: str, *, relay_script: str = "/source/session_relay.py",
) -> dict[str, object]:
    return {
        "Image": relay_img,
        "ProcessLabel": f"system_u:system_r:container_t:{mcs}",
        "Config": {"User": "0:0", "Cmd": ["python3", "-B", relay_script, "inc", "1", "100", "8401", "--verify-ready"]},
        "HostConfig": {
            "Privileged": False,
            "PublishAllPorts": False,
            "PortBindings": {},
            "CapAdd": None,
            "Devices": [],
            "ReadonlyRootfs": True,
            "CapDrop": ["ALL"],
            "SecurityOpt": ["no-new-privileges", f"seccomp={seccomp}", f"label=level:{mcs}"],
            "Ulimits": [{"Name": "RLIMIT_CORE", "Hard": 0, "Soft": 0}],
            "IpcMode": "private",
            "PidMode": "private",
            "CgroupnsMode": "private",
            "PidsLimit": 64,
            "Memory": sess_mod._RELAY_MEMORY_BYTES,
            "MemorySwap": sess_mod._RELAY_MEMORY_BYTES,
        },
        "Mounts": [
            {"Destination": d, "RW": False, "Propagation": "rprivate", "Options": ["ro", "nosuid", "nodev", "noexec"]}
            for d in ("/source", "/provider", "/grant", "/proof")
        ],
    }


def _valid_agent_inspect(
    agent_img: str,
    seccomp: str,
    mcs: str,
    *,
    cid: str = _AGENT_CID,
    env_extra: Sequence[str] = (),
    expect_claude: bool = False,
    status: str = "created",
    pid: int = 0,
) -> dict[str, object]:
    claude_env = (
        ("OPENCODE_CLAUDE_PATH=/run/oc-claude/shim", "CLAUDE_CONFIG_DIR=/run/oc-claude/empty-config")
        if expect_claude
        else ()
    )
    mounts = [
        {"Type": "bind", "Destination": "/sandbox", "RW": True, "Options": ["rw", "Z", "nosuid", "nodev"]},
        {"Type": "bind", "Destination": "/etc/opencode/opencode.json", "RW": False, "Options": ["ro", "Z", "nosuid", "nodev", "noexec"]},
        {"Type": "bind", "Destination": "/etc/opencode-xdg", "RW": False, "Options": ["ro", "Z", "nosuid", "nodev", "noexec"]},
    ]
    if expect_claude:
        mounts.extend(
            [
                {"Type": "bind", "Destination": "/run/oc-claude/shim", "RW": False, "Options": ["ro", "Z", "nosuid", "nodev"]},
                {"Type": "bind", "Destination": "/etc/oc-claude/routes.json", "RW": False, "Options": ["ro", "Z", "nosuid", "nodev", "noexec"]},
                {"Type": "bind", "Destination": "/run/oc-claude/empty-config", "RW": False, "Options": ["ro", "Z", "nosuid", "nodev", "noexec"]},
            ]
        )
    return {
        "Id": cid,
        "Image": agent_img,
        "ProcessLabel": f"system_u:system_r:container_t:{mcs}",
        "State": {"Status": status, "Running": status == "running", "Pid": pid},
        "Config": {
            "Env": [
                "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
                "OPENCODE_CONFIG=/etc/opencode/opencode.json",
                "OPENCODE_CONFIG_PROJECT_DISABLE=true",
                "OPENCODE_DISABLE_MODELS_FETCH=true",
                "OPENCODE_DISABLE_FREE_MODELS=true",
                "OPENCODE_DISABLE_AUTOUPDATE=true",
                "OPENCODE_DISABLE_CLAUDE_CODE=true",
                "TERM=xterm-256color",
                "XDG_CONFIG_HOME=/etc/opencode-xdg",
                "BASH_ENV=/etc/opencode-xdg/restore-xdg.sh",
                "ENV=/etc/opencode-xdg/restore-xdg.sh",
                *claude_env,
                *env_extra,
            ]
        },
        "HostConfig": {
            "Privileged": False,
            "PublishAllPorts": False,
            "PortBindings": {},
            "CapAdd": None,
            "Devices": [],
            "CapDrop": ["ALL"],
            "SecurityOpt": ["no-new-privileges", f"seccomp={seccomp}", f"label=level:{mcs}"],
            "Ulimits": [{"Name": "RLIMIT_CORE", "Hard": 0, "Soft": 0}],
            "PidsLimit": 512,
            "Memory": 4 * 1024**3,
            "MemorySwap": 4 * 1024**3,
        },
        "Mounts": mounts,
    }


class _SimulatedRemotePodman:
    """In-memory Podman stub wired to real RemoteSessionSupervisor for end-to-end tests."""

    def __init__(self, *, seccomp_path_holder: list[str], relay_mcs_holder: list[str], agent_mcs_holder: list[str]) -> None:
        self.seccomp_holder = seccomp_path_holder
        self.relay_mcs_holder = relay_mcs_holder
        self.agent_mcs_holder = agent_mcs_holder
        self.relay_cids: list[str] = []
        self.relay_scripts: dict[int, str] = {}
        self.ready_paths: dict[str, tuple[int, Path]] = {}
        self.slot_proofs: dict[int, tuple[str, int, int, bytes]] = {}
        self.agent_opencode_cfg: dict[str, object] = {}
        self.agent_claude_routes: dict[str, object] | None = None
        self.agent_has_claude: bool = False
        self.agent_started: bool = False
        self.agent_env: list[str] = []
        self.active_pods: dict[str, dict[str, str]] = {}

    def __call__(self, _podman_bin: str, args: Sequence[str]) -> str:
        if args[:2] == ("pod", "ls"):
            if "json" in args:
                return json.dumps([{"Id": pid, "Status": "Running", "Labels": lbls} for pid, lbls in self.active_pods.items()])
            return "\n".join(self.active_pods) + ("\n" if self.active_pods else "")
        if args[:2] == ("pod", "create"):
            lbls: dict[str, str] = {}
            for i, tok in enumerate(args):
                if tok == "--label" and i + 1 < len(args):
                    k, _, v = args[i + 1].partition("=")
                    lbls[k] = v
            self.active_pods[_POD_ID] = lbls
            return _POD_ID + "\n"
        if args[:2] == ("pod", "inspect"):
            return json.dumps({"Id": _POD_ID, "InfraConfig": {"PortBindings": {}}})
        if args[:2] == ("pod", "rm"):
            self.active_pods.pop(args[-1], None)
            return args[-1] + "\n"
        if args[0] == "create":
            if "oc.role=provider-relay" in args:
                idx = len(self.relay_cids)
                cid = f"{idx + 1:064x}"
                self.relay_cids.append(cid)
                rpath = next(Path(t.split("=", 1)[1]) for t in args if t.startswith("path="))
                self.ready_paths[cid] = (idx, rpath)
                proof_dir = next(Path(t.split(":", 1)[0]) for t in args if ":/proof:" in t)
                proof = (proof_dir / "relay").read_bytes()
                relay_script = "/source/t2c_relay.py" if "/source/t2c_relay.py" in args else "/source/session_relay.py"
                self.relay_scripts[idx] = relay_script
                py_idx = args.index(relay_script)
                inc, gen, port = args[py_idx + 1], int(args[py_idx + 2]), int(args[py_idx + 4])
                self.slot_proofs[idx] = (inc, gen, port, proof)
                return cid + "\n"
            cfg_src = next(Path(t.split(":", 1)[0]) for t in args if ":/etc/opencode/opencode.json:" in t)
            self.agent_opencode_cfg = json.loads(cfg_src.read_text(encoding="utf-8"))
            routes_tok = next((t for t in args if ":/etc/oc-claude/routes.json:" in t), None)
            self.agent_has_claude = routes_tok is not None
            self.agent_claude_routes = (
                json.loads(Path(routes_tok.split(":", 1)[0]).read_text(encoding="utf-8"))
                if routes_tok is not None
                else None
            )
            self.agent_env = [args[i + 1] for i, t in enumerate(args) if t == "-e" and i + 1 < len(args)]
            return _AGENT_CID + "\n"
        if args[0] == "start":
            cid = args[-1]
            if cid in self.ready_paths:
                idx, rpath = self.ready_paths[cid]
                inc, gen, port, proof = self.slot_proofs[idx]
                mcs = self.relay_mcs_holder[idx]
                proc_label = f"system_u:system_r:container_t:{mcs}"
                mac = readiness_mac(proof, grant_record(inc, gen, True), port, proc_label.encode("ascii")).hex()
                rpath.write_text(f"OC_RELAY_READY {mac}\n", encoding="utf-8")
                rpath.chmod(0o600)
            return cid + "\n"
        if args[:2] == ("container", "inspect"):
            cid = args[-1]
            if "{{.State.Pid}}" in args:
                idx = self.relay_cids.index(cid)
                return str(5000 + idx) + "\n"
            if cid in self.relay_cids:
                idx = self.relay_cids.index(cid)
                return json.dumps(
                    [_valid_relay_inspect(_IMG_RELAY, self.seccomp_holder[0], self.relay_mcs_holder[idx], relay_script=self.relay_scripts[idx])]
                )
            return json.dumps(
                [
                    _valid_agent_inspect(
                        _IMG_AGENT,
                        self.seccomp_holder[0],
                        self.agent_mcs_holder[0],
                        expect_claude=self.agent_has_claude,
                        status="running" if self.agent_started else "created",
                        pid=6000 if self.agent_started else 0,
                    )
                ]
            )
        if args[0] == "rm":
            return args[-1] + "\n"
        raise AssertionError(f"Unexpected podman call: {args}")


class _PipePopen:
    """In-process subprocess.Popen-compatible wrapper around a background serve_session_loop thread."""

    def __init__(self, sup: RemoteSessionSupervisor) -> None:
        c2s_r, c2s_w = os.pipe()
        s2c_r, s2c_w = os.pipe()
        self.stdin = os.fdopen(c2s_w, "wb", buffering=0)
        self.stdout = os.fdopen(s2c_r, "rb", buffering=0)
        self.stderr = io.BytesIO()
        self._s_in = os.fdopen(c2s_r, "rb", buffering=0)
        self._s_out = os.fdopen(s2c_w, "wb", buffering=0)
        self._done = threading.Event()
        self.pid = 999901
        self._sup = sup
        self._thread = threading.Thread(target=self._run, daemon=True)
        self._thread.start()

    def _run(self) -> None:
        try:
            self._s_in.readline(131_072)
            serve_session_loop(self._sup, self._s_in, self._s_out)
        finally:
            self._s_in.close()
            self._s_out.close()
            self._done.set()

    def poll(self) -> int | None:
        return 0 if self._done.is_set() else None

    def terminate(self) -> None:
        if self.stdin is not None and not self.stdin.closed:
            self.stdin.close()

    def kill(self) -> None:
        self.terminate()

    def wait(self, timeout: float | None = None) -> int:
        self._done.wait(timeout=timeout)
        return 0


class RemoteSessionTests(unittest.TestCase):
    def setUp(self) -> None:
        self._stack = ExitStack()
        self.addCleanup(self._stack.close)
        self._recorded_kills: list[tuple[str, object, int]] = []
        self._own_pgrp = os.getpgrp()

        def _safe_kill_recorder(fn_name: str, target: object, sig: int) -> None:
            if type(target) is not int or target <= 1 or (fn_name == "killpg" and target == self._own_pgrp):
                raise AssertionError(f"Unsafe {fn_name}({target!r}, {sig!r}) blocked by test safety recorder")
            self._recorded_kills.append((fn_name, target, sig))

        self._stack.enter_context(
            mock.patch("os.kill", side_effect=lambda pid, sig: _safe_kill_recorder("kill", pid, sig))
        )
        self._stack.enter_context(
            mock.patch("os.killpg", side_effect=lambda pgid, sig: _safe_kill_recorder("killpg", pgid, sig))
        )
        raw_tmp = tempfile.mkdtemp(prefix="oc-rsess-", dir="/tmp")
        self._stack.callback(shutil.rmtree, raw_tmp, True)
        self.root = Path(raw_tmp)
        self.root.chmod(0o700)
        self.home = self.root / "home"
        self.home.mkdir(mode=0o700)
        self.cfg_dir = self.home / ".config" / "oc-sandbox"
        self.cfg_dir.mkdir(parents=True, mode=0o700)
        self.state_dir = self.home / ".local" / "share" / "oc-sandbox"
        self.state_dir.mkdir(parents=True, mode=0o700)
        self.sb_dir = self.home / "opencode-sandbox"
        self.sb_dir.mkdir(mode=0o700)
        self.kh_file = self.cfg_dir / "known_hosts"
        self.kh_file.write_text("remote.example.test ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestKey\n", encoding="utf-8")
        self.kh_file.chmod(0o600)
        self.env_file = self.cfg_dir / "remote-ssh.env"
        self.env_file.write_text(
            f"OC_SSH_TARGET=dev@remote.example.test\nOC_SSH_KNOWN_HOSTS={self.kh_file}\n",
            encoding="utf-8",
        )
        self.env_file.chmod(0o600)
        self.sock_dir = self.root / "agent"
        self.sock_dir.mkdir(mode=0o700)
        self.agent_sock = self.sock_dir / "ssh.sock"
        srv = _make_unix_server(self.agent_sock)
        self._stack.callback(srv.close)
        self.fake_keygen = _write_exec(
            self.root / "ssh-keygen",
            f"#!{sys.executable}\nimport sys\nprint('remote.example.test ssh-ed25519 AAAA')\n",
        )
        self.fake_ssh_add = _write_exec(self.root / "ssh-add", f"#!{sys.executable}\nimport sys; sys.exit(0)\n")
        self.fake_bundle = RemoteBundle(
            bundle_hash=_BUNDLE_HASH,
            tar_bytes=b"tar",
            manifest_sha256=_BUNDLE_HASH,
            build_context_hashes={},
        )
        self.fake_pf = PreflightResult(
            runtime_root="/run/user/1000",
            podman_version="5.4.0",
            selinux_enforcing=True,
            disk_free_bytes=10 * 1024**3,
            image_ids={"agent": _IMG_AGENT, "relay": _IMG_RELAY},
        )
        self.base_seccomp = self.root / "base-seccomp.json"
        self.base_seccomp.write_text(
            json.dumps({"defaultAction": "SCMP_ACT_ERRNO", "syscalls": [{"names": ["read", "write"], "action": "SCMP_ACT_ALLOW"}]}),
            encoding="utf-8",
        )

    def _run_multi_provider_e2e(self, *, provider_filter: str = "", cut_tunnel: bool = False) -> dict[str, object]:
        openai_adapter = _FakeProviderAdapter(
            "openai",
            {
                "personal": ("Personal GPT", ("gpt-5.4",)),
                "work": ("Work GPT", ("gpt-5.4-mini",)),
            },
        )
        google_adapter = _FakeProviderAdapter(
            "google",
            {"research": ("Research Gemini", ("gemini-2.5-pro",))},
        )
        adapters = {"openai": openai_adapter, "google": google_adapter}
        cfg = ProviderConfig(
            instances=openai_adapter.discover_instances() + google_adapter.discover_instances(),
            launch=LaunchDefaults(mini=False),
            provider_defaults={},
        )

        rt_base = self.root / f"rt-{secrets.token_hex(3)}"
        rt_base.mkdir(mode=0o700)
        work_root = self.root / f"work-{secrets.token_hex(3)}"
        work_root.mkdir(mode=0o700)
        seccomp_holder = [""]
        relay_mcs_holder: list[str] = []
        agent_mcs_holder = [""]
        sim_pm = _SimulatedRemotePodman(
            seccomp_path_holder=seccomp_holder,
            relay_mcs_holder=relay_mcs_holder,
            agent_mcs_holder=agent_mcs_holder,
        )

        def seccomp_builder(dest: Path) -> str:
            seccomp_holder[0] = str(dest)
            return derive_remote_seccomp_profile(dest, base_profile_path=self.base_seccomp)

        def read_xattr(path: Path) -> str:
            if path.parent.name.startswith("s") and path.parent.name[1:].isdigit():
                idx = int(path.parent.name[1:])
                return f"system_u:object_r:container_file_t:{relay_mcs_holder[idx]}"
            return f"system_u:object_r:container_file_t:{agent_mcs_holder[0]}"

        def read_proc_label(pid: int) -> str:
            if pid == 6000:
                return f"system_u:system_r:container_t:{agent_mcs_holder[0]}"
            idx = pid - 5000
            return f"system_u:system_r:container_t:{relay_mcs_holder[idx]}"

        sup = RemoteSessionSupervisor(
            work_root=work_root,
            relay_source_files={"session_relay.py": b"# relay\n", "relay.py": b"# lease\n"},
            podman_run=sim_pm,
            set_sock_con=lambda _c: None,
            seccomp_builder=seccomp_builder,
            read_xattr=read_xattr,
            read_proc_label=read_proc_label,
            runtime_root_resolver=lambda: rt_base,
            tunnel_wait_s=10.0,
            ready_wait_s=10.0,
        )
        orig_prep = sup.op_prepare_session

        def capture_prep(params: Mapping[str, object]) -> dict[str, object]:
            res = orig_prep(params)
            agent_mcs_holder[0] = str(res["agent_mcs_level"])
            relay_mcs_holder[:] = [str(m) for m in res["relay_mcs_levels"]]  # type: ignore[union-attr]
            return res

        sup.op_prepare_session = capture_prep  # type: ignore[method-assign]
        grants_active = threading.Event()
        orig_activate = sup.op_activate_grants

        def capture_activate(params: Mapping[str, object]) -> dict[str, object]:
            res = orig_activate(params)
            grants_active.set()
            return res

        sup.op_activate_grants = capture_activate  # type: ignore[method-assign]

        tunnel_bridges: list[tuple[socket.socket, threading.Event]] = []
        tunnel_alive = [True]

        class _FakeTunnelProc:
            stdin = None
            stdout = None
            stderr = io.BytesIO()
            pid = 999902

            def poll(self) -> int | None:
                return None if tunnel_alive[0] else 1

            def terminate(self) -> None:
                tunnel_alive[0] = False

            def kill(self) -> None:
                tunnel_alive[0] = False

            def wait(self, timeout: float | None = None) -> int:
                del timeout
                return 0

        def fake_start_reverse_tunnel(_self, forwards: Sequence[tuple[str, str]]):
            for remote_sock, local_sock in forwards:
                srv = _make_unix_server(Path(remote_sock))
                srv.settimeout(0.05)
                stop_ev = threading.Event()
                tunnel_bridges.append((srv, stop_ev))

                def forward_loop(s: socket.socket = srv, target: str = local_sock, ev: threading.Event = stop_ev) -> None:
                    while not ev.is_set():
                        try:
                            c, _ = s.accept()
                        except TimeoutError:
                            continue
                        except OSError:
                            return
                        with c:
                            u = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                            with u:
                                u.connect(target)
                                data = c.recv(65_536)
                                if data:
                                    u.sendall(data)
                                    c.sendall(u.recv(65_536))

                ft = threading.Thread(target=forward_loop, daemon=True)
                ft.start()
                forward_threads.append(ft)
            return _FakeTunnelProc()

        forward_threads: list[threading.Thread] = []
        attach_procs: list[_FakeAttachProc] = []
        tool_results: list[str] = []
        agent_errors: list[BaseException] = []

        class _FakeAttachProc:
            stdin = None
            stdout = None
            stderr = None
            pid = 999903

            def __init__(self) -> None:
                sim_pm.agent_started = True
                self._done = threading.Event()
                self._rc = 0
                self._thread = threading.Thread(target=self._run_remote_agent, daemon=True)
                attach_procs.append(self)
                self._thread.start()

            def terminate(self) -> None:
                self._done.set()

            def kill(self) -> None:
                self._done.set()

            def _send_slot_turn(self, slot_idx: int, payload: dict[str, object]) -> dict[str, object]:
                p_sock = sup.slots[slot_idx].slot_dir / "p" / "provider.sock"
                with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as cli:
                    cli.settimeout(10.0)
                    cli.connect(str(p_sock))
                    cli.sendall(json.dumps(payload).encode("utf-8") + b"\n")
                    return json.loads(cli.recv(65_536).decode("utf-8"))

            def _run_remote_agent(self) -> None:
                try:
                    while not self._done.is_set() and not grants_active.wait(0.02):
                        pass
                    for broker in (*openai_adapter.opened_brokers, *google_adapter.opened_brokers):
                        while not self._done.is_set() and not broker._activated.wait(0.02):
                            pass
                    if self._done.is_set():
                        return
                    if cut_tunnel:
                        tunnel_alive[0] = False
                        self._done.wait(timeout=15.0)
                        return
                    assert sup.workspace_dir is not None
                    providers_cfg = sim_pm.agent_opencode_cfg["providers"]
                    assert isinstance(providers_cfg, dict)
                    for scoped_id, entry in sorted(providers_cfg.items()):
                        assert isinstance(entry, dict)
                        port = int(str(entry["settings"]["baseURL"]).split(":")[2].split("/")[0])
                        slot_idx = port - 8401
                        model_id = next(iter(entry["models"]))  # type: ignore[arg-type]
                        r1 = self._send_slot_turn(slot_idx, {"step": "prompt", "model": model_id, "prompt": f"use {scoped_id}"})
                        assert r1["ok"] is True, f"slot {slot_idx} turn 1 failed: {r1!r}"
                        tc = r1["tool_call"]
                        out_file = sup.workspace_dir / tc["args"]["file"]
                        out_file.write_text(tc["args"]["text"], encoding="utf-8")
                        r2 = self._send_slot_turn(slot_idx, {"step": "tool_result", "tool_result": out_file.read_text(encoding="utf-8")})
                        assert r2["ok"] is True, f"slot {slot_idx} turn 2 failed: {r2!r}"
                        tool_results.append(str(r2["final_answer"]))
                except BaseException as exc:
                    agent_errors.append(exc)
                finally:
                    self._done.set()

            def poll(self) -> int | None:
                return self._rc if self._done.is_set() else None

            def wait(self, timeout: float | None = None) -> int:
                self._done.wait(timeout=timeout)
                return self._rc

        out_lines: list[str] = []
        err_lines: list[str] = []
        ctrl_proc_box: list[_PipePopen] = []

        def fake_open_control(_self):
            p = _PipePopen(sup)
            ctrl_proc_box.append(p)
            return p

        def fake_terminate(proc, *, grace_s: float = 1.0) -> None:
            del grace_s
            if isinstance(proc, _PipePopen) and proc.stdin is not None and not proc.stdin.closed:
                proc.stdin.close()

        try:
            with (
                mock.patch.object(sess_mod.HardenedSshClient, "run_exec", return_value=mock.MagicMock(returncode=0, stdout=b"{}", stderr=b"")),
                mock.patch.object(sess_mod.HardenedSshClient, "open_control_process", fake_open_control),
                mock.patch.object(sess_mod.HardenedSshClient, "start_reverse_tunnel", fake_start_reverse_tunnel),
                mock.patch.object(sess_mod, "terminate_process_group", fake_terminate),
            ):
                rc = run_remote_session(
                    RemoteLaunchIntent(
                        remote_name=None,
                        instance="e2e1",
                        action="launch",
                        provider_filter=provider_filter,
                    ),
                    script_dir=self.root,
                    config_dir=self.cfg_dir,
                    state_dir=self.state_dir,
                    sandbox_root=self.sb_dir,
                    home=self.home,
                    out_write=out_lines.append,
                    err_write=err_lines.append,
                    adapters=adapters,
                    provider_config=cfg,
                    terminal=_FakeTerminal(),
                    env={"SSH_AUTH_SOCK": str(self.agent_sock)},
                    deps=sess_mod.RemoteSessionDeps(
                        ssh_keygen_bin=str(self.fake_keygen),
                        ssh_add_bin=str(self.fake_ssh_add),
                        ip_resolver=lambda _h: "10.20.30.40",
                        bundle_builder=lambda _s: self.fake_bundle,
                        preflight_runner=lambda _ssh, _b: self.fake_pf,
                        attach_spawner=lambda *_a, **_k: _FakeAttachProc(),
                    ),
                )
        finally:
            for ap in attach_procs:
                ap.terminate()
                ap._thread.join(timeout=2.0)
            for srv, ev in tunnel_bridges:
                ev.set()
                srv.close()
            for ft in forward_threads:
                ft.join(timeout=2.0)
            if ctrl_proc_box:
                ctrl_proc_box[0].wait(timeout=2.0)

        return {
            "rc": rc,
            "out": out_lines,
            "err": err_lines,
            "opencode_cfg": sim_pm.agent_opencode_cfg,
            "agent_env": sim_pm.agent_env,
            "tool_results": tool_results,
            "agent_errors": agent_errors,
            "workspace_dir": sup.workspace_dir,
            "openai_brokers": openai_adapter.opened_brokers,
            "google_brokers": google_adapter.opened_brokers,
            "sup": sup,
        }

    def test_state_folder_is_created_or_refused_with_its_path(self) -> None:
        data = self.state_dir.parent
        data.parent.chmod(0o755)
        fresh = data / "fresh" / "oc-sandbox"
        made = sess_mod._ensure_state_dir(fresh, "remote-imports", sandbox_root=self.sb_dir)
        self.assertEqual(made, (fresh / "remote-imports").resolve())
        self.assertEqual(stat.S_IMODE(data.parent.lstat().st_mode), 0o755, "an existing folder above keeps its mode")

        elsewhere = self.root / "elsewhere"
        elsewhere.mkdir(mode=0o700)
        (data / "linked").symlink_to(elsewhere)
        shared = data / "shared"
        shared.mkdir()
        shared.chmod(0o777)
        (data / "plain").write_text("", encoding="utf-8")
        for path in (
            data / "linked", data / "linked" / "oc-sandbox", shared / "a" / "oc-sandbox", data / "plain" / "oc-sandbox",
            self.sb_dir / "xdg" / "oc-sandbox", data / "gone" / ".." / "oc-sandbox",
        ):
            with self.subTest(path.name, path=path), self.assertRaises(RemoteSessionError) as refused:
                sess_mod._ensure_state_dir(path, "remote-imports", sandbox_root=self.sb_dir)
            message = format_remote_error(refused.exception)
            self.assertEqual(refused.exception.code, "state_dir_unusable")
            self.assertIn(f"state folder {path} on this computer", message)
            self.assertNotIn("remote-ssh.env", message)
        self.assertEqual(list(elsewhere.iterdir()), [])
        self.assertFalse((self.sb_dir / "xdg").exists())
        self.assertFalse((data / "gone").exists())
        self.assertEqual(list(shared.iterdir()), [], "nothing is created inside a folder that others can write to")

        me, real_fstat = os.geteuid(), os.fstat
        for owners, created in (([me + 1], False), ([me, me + 1], True)):
            left = iter(owners)

            def owned_by(fd: int, left: Iterator[int] = left) -> mock.Mock:
                return mock.Mock(st_uid=next(left), st_mode=real_fstat(fd).st_mode)

            with (
                self.subTest(created=created),
                mock.patch.object(sess_mod.os, "fstat", owned_by),
                self.assertRaisesRegex(RemoteConfigError, "has another owner"),
            ):
                sess_mod._create_private_folders(elsewhere, ["first", "second"])
            self.assertEqual([entry.name for entry in elsewhere.iterdir()], ["first"] * created)

    def test_multi_provider_e2e_picker_model_switching_tool_calls_and_tunnel_cut(self) -> None:
        res = self._run_multi_provider_e2e()
        self.assertEqual(res["agent_errors"], [])
        self.assertEqual(res["err"], [])
        self.assertEqual(res["rc"], 0)
        providers_cfg = res["opencode_cfg"]["providers"]  # type: ignore[index]
        self.assertEqual(sorted(providers_cfg), ["google--research", "openai--personal", "openai--work"])
        self.assertIn("personal", providers_cfg["openai--personal"]["name"].lower())
        self.assertIn("work", providers_cfg["openai--work"]["name"].lower())
        self.assertIn("research", providers_cfg["google--research"]["name"].lower())
        self.assertNotIn("SECRET-", json.dumps(res["opencode_cfg"]))
        self.assertEqual(
            res["tool_results"],
            [
                "google/research observed ok:gemini-2.5-pro",
                "openai/personal observed ok:gpt-5.4",
                "openai/work observed ok:gpt-5.4-mini",
            ],
        )
        ws = res["workspace_dir"]
        assert isinstance(ws, Path)
        self.assertEqual((ws / "openai-personal.txt").read_text(encoding="utf-8"), "ok:gpt-5.4")
        self.assertEqual((ws / "openai-work.txt").read_text(encoding="utf-8"), "ok:gpt-5.4-mini")
        self.assertEqual((ws / "google-research.txt").read_text(encoding="utf-8"), "ok:gemini-2.5-pro")
        for b in (*res["openai_brokers"], *res["google_brokers"]):  # type: ignore[misc]
            self.assertTrue(b.revoked)
            self.assertTrue(b.closed)
        self.assertTrue(res["sup"].retired)  # type: ignore[union-attr]

        # The first remote launch on a workstation that has never started a local sandbox.
        shutil.rmtree(self.home / ".local")
        narrowed = self._run_multi_provider_e2e(provider_filter="google/research")
        self.assertEqual(narrowed["err"], [])
        for folder in (self.state_dir.parent.parent, self.state_dir.parent, self.state_dir, self.state_dir / "remote-sessions"):
            self.assertEqual(stat.S_IMODE(folder.lstat().st_mode), 0o700, folder)
        self.assertEqual(narrowed["rc"], 0)
        self.assertEqual(list(narrowed["opencode_cfg"]["providers"]), ["google--research"])  # type: ignore[index]
        self.assertEqual(narrowed["tool_results"], ["google/research observed ok:gemini-2.5-pro"])

        cut = self._run_multi_provider_e2e(cut_tunnel=True)
        self.assertEqual(cut["rc"], 1)
        self.assertTrue(any("SSH connection lost; workstation inference revoked" in ln for ln in cut["out"]))  # type: ignore[union-attr]
        for b in (*cut["openai_brokers"], *cut["google_brokers"]):  # type: ignore[misc]
            self.assertTrue(b.revoked)
            self.assertTrue(b.closed)
        recs = read_local_session_records(self.state_dir, "default", sandbox_root=self.sb_dir)
        self.assertEqual(recs["e2e1"]["state"], "disconnected")
        self.assertTrue(cut["sup"].retired)  # type: ignore[union-attr]

    def test_remote_exit_prints_the_launch_budget_summary(self) -> None:
        open_slot = _FakeProviderAdapter.open_slot
        expected_summary = []

        @contextmanager
        def charged_slot(adapter, preflight, *, request_budget, **kwargs):
            with request_budget.attempt(worst_case_units=30) as attempt:
                claim = request_budget.claim_before_write(attempt, worst_case_input=20, worst_case_output=10)
                self.assertEqual(
                    request_budget.record_completed_usage(claim, actual_usage=None, upstream_completed=False),
                    "uncertain_charged",
                )
            expected_summary.append(
                f"[budget] google/research: 1/{request_budget.max_requests} requests | "
                f"30/{request_budget.max_usage_tokens:,} tokens | 1 uncertain charge(s)"
            )
            with open_slot(adapter, preflight, request_budget=request_budget, **kwargs) as slot:
                yield slot

        with mock.patch.object(_FakeProviderAdapter, "open_slot", charged_slot):
            result = self._run_multi_provider_e2e(provider_filter="google/research")

        self.assertEqual(result["rc"], 0)
        self.assertEqual(result["err"], [])
        self.assertEqual(len(expected_summary), 1)
        self.assertEqual([line for line in result["out"] if line.startswith("[budget] ")], expected_summary)

    def test_preflight_list_exec_delete_and_cli_intent(self) -> None:
        out: list[str] = []
        err: list[str] = []

        def run_act(action: str, *, exec_stdout: bytes = b"{}", purge: bool = False) -> int:
            out.clear()
            err.clear()
            fake_proc = mock.MagicMock(pid=999904)
            fake_proc.wait.return_value = 0
            fake_proc.poll.return_value = 0
            with mock.patch.object(
                sess_mod.HardenedSshClient,
                "run_exec",
                return_value=mock.MagicMock(returncode=0, stdout=exec_stdout, stderr=b""),
            ):
                return run_remote_session(
                    RemoteLaunchIntent(remote_name=None, instance="dev1", action=action, purge_workspace=purge),
                    script_dir=self.root,
                    config_dir=self.cfg_dir,
                    state_dir=self.state_dir,
                    sandbox_root=self.sb_dir,
                    home=self.home,
                    terminal=_FakeTerminal(),
                    out_write=out.append,
                    err_write=err.append,
                    env={"SSH_AUTH_SOCK": str(self.agent_sock)},
                    deps=sess_mod.RemoteSessionDeps(
                        ssh_keygen_bin=str(self.fake_keygen),
                        ssh_add_bin=str(self.fake_ssh_add),
                        ip_resolver=lambda _h: "10.20.30.40",
                        bundle_builder=lambda _s: self.fake_bundle,
                        preflight_runner=lambda _ssh, _b: self.fake_pf,
                        attach_spawner=lambda *_a, **_k: fake_proc,
                    ),
                )

        self.assertEqual(run_act("preflight"), 0)
        self.assertIn("Remote preflight OK:", out[0])

        # --preflight must NOT invoke install-bundle (no remote disk writes before preflight)
        with mock.patch.object(sess_mod.HardenedSshClient, "run_exec") as m_pf_exec:
            self.assertEqual(
                run_remote_session(
                    RemoteLaunchIntent(remote_name=None, instance="dev1", action="preflight"),
                    script_dir=self.root,
                    config_dir=self.cfg_dir,
                    state_dir=self.state_dir,
                    sandbox_root=self.sb_dir,
                    home=self.home,
                    terminal=_FakeTerminal(),
                    out_write=out.append,
                    err_write=err.append,
                    env={"SSH_AUTH_SOCK": str(self.agent_sock)},
                    deps=sess_mod.RemoteSessionDeps(
                        ssh_keygen_bin=str(self.fake_keygen),
                        ssh_add_bin=str(self.fake_ssh_add),
                        ip_resolver=lambda _h: "10.20.30.40",
                        bundle_builder=lambda _s: self.fake_bundle,
                        preflight_runner=lambda _ssh, _b: self.fake_pf,
                    ),
                ),
                0,
            )
            m_pf_exec.assert_not_called()

        self.assertEqual(run_act("list", exec_stdout=json.dumps({"instances": []}).encode()), 0)
        self.assertEqual(out, ["No remote sandbox instances found."])

        with acquire_local_instance_lock(self.state_dir, "default", "localonly", sandbox_root=self.sb_dir) as rec_p:
            write_session_record(rec_p, {"instance": "localonly", "pod_id": _POD_ID, "state": "disconnected"})
        with acquire_local_instance_lock(self.state_dir, "default", "dev1", sandbox_root=self.sb_dir) as rec_d:
            write_session_record(rec_d, {"instance": "dev1", "pod_id": _POD_ID, "state": "running"})
        list_payload = json.dumps(
            {
                "instances": [
                    {"instance": "dev1", "state": "running", "pod_id": _POD_ID, "workspace_present": True, "workspace_count": 3},
                    {"instance": ""},
                ]
            }
        ).encode()
        self.assertEqual(run_act("list", exec_stdout=list_payload), 0)
        self.assertTrue(any(ln.startswith("dev1\t") and "workspaces=3" in ln for ln in out))
        self.assertTrue(any(ln.startswith("localonly\t") and "workspaces=0" in ln for ln in out))

        # delete must forward podman_bin and refuse symlinked session dir into sandbox_root
        captured_payloads: list[dict[str, object]] = []
        orig_boot = sess_mod.build_stdin_bootstrap

        def spy_boot(**kwargs):
            captured_payloads.append(dict(kwargs.get("payload") or {}))
            return orig_boot(**kwargs)

        with (
            mock.patch.object(sess_mod, "build_stdin_bootstrap", spy_boot),
            mock.patch.object(
                sess_mod.HardenedSshClient,
                "run_exec",
                return_value=mock.MagicMock(returncode=0, stdout=json.dumps({"removed": True, "workspace_purged": True}).encode(), stderr=b""),
            ),
        ):
            self.assertEqual(
                run_remote_session(
                    RemoteLaunchIntent(remote_name=None, instance="dev1", action="delete", purge_workspace=True),
                    script_dir=self.root,
                    config_dir=self.cfg_dir,
                    state_dir=self.state_dir,
                    sandbox_root=self.sb_dir,
                    home=self.home,
                    terminal=_FakeTerminal(),
                    out_write=out.append,
                    err_write=err.append,
                    env={"SSH_AUTH_SOCK": str(self.agent_sock)},
                    deps=sess_mod.RemoteSessionDeps(
                        ssh_keygen_bin=str(self.fake_keygen),
                        ssh_add_bin=str(self.fake_ssh_add),
                        ip_resolver=lambda _h: "10.20.30.40",
                        bundle_builder=lambda _s: self.fake_bundle,
                        preflight_runner=lambda _ssh, _b: self.fake_pf,
                    ),
                ),
                0,
            )
        self.assertEqual(captured_payloads[-1].get("podman_bin"), "/usr/bin/podman")

        victim_dir = self.sb_dir / "victim"
        victim_dir.mkdir(mode=0o700)
        victim_file = victim_dir / "dev1.json"
        victim_file.write_text('{"keep":true}\n', encoding="utf-8")
        sym_state = self.root / "sym-state"
        (sym_state / "remote-sessions").mkdir(parents=True, mode=0o700)
        (sym_state / "remote-sessions" / "default").symlink_to(victim_dir)
        err_sym: list[str] = []
        rc_sym = run_remote_session(
            RemoteLaunchIntent(remote_name=None, instance="dev1", action="delete"),
            script_dir=self.root,
            config_dir=self.cfg_dir,
            state_dir=sym_state,
            sandbox_root=self.sb_dir,
            home=self.home,
            err_write=err_sym.append,
            env={"SSH_AUTH_SOCK": str(self.agent_sock)},
            deps=sess_mod.RemoteSessionDeps(
                ssh_keygen_bin=str(self.fake_keygen),
                ssh_add_bin=str(self.fake_ssh_add),
                ip_resolver=lambda _h: "10.20.30.40",
                bundle_builder=lambda _s: self.fake_bundle,
                preflight_runner=lambda _ssh, _b: self.fake_pf,
            ),
        )
        self.assertEqual(rc_sym, 1)
        self.assertTrue(victim_file.exists())
        clear_session_record(sym_state / "remote-sessions" / "default" / "dev1.json")
        self.assertTrue(victim_file.exists())

        self.assertEqual(run_act("delete", exec_stdout=json.dumps({"removed": True, "workspace_purged": True}).encode(), purge=True), 0)
        self.assertIn("workspace_purged=True", out[0])
        self.assertEqual(run_act("exec"), 0)
        self.assertEqual(run_act("unknown"), 1)
        self.assertIn("Unsupported remote action", err[0])

        with mock.patch.object(sess_mod, "run_remote_session", return_value=7) as mrun:
            rc = run_remote_cli_intent(
                {
                    "remote_name": "work",
                    "instance": "dev1",
                    "action": "preflight",
                    "script_dir": str(self.root),
                    "config_dir": str(self.cfg_dir),
                    "state_dir": str(self.state_dir),
                    "sandbox_root": str(self.sb_dir),
                }
            )
            self.assertEqual(rc, 7)
            self.assertEqual(mrun.call_args.args[0].remote_name, "work")

    def test_locks_records_rpc_inspections_errors_and_edges(self) -> None:
        self.assertIn("Remote launch failed:", format_remote_error(RemoteSessionError("c", "cause", "next")))
        self.assertIn("Remote SSH profile error", format_remote_error(RemoteConfigError("bad")))
        self.assertIn("SSH transport failed", format_remote_error(SshTransportError("net")))
        self.assertIn("fix it", format_remote_error(PreflightError("code", "msg", remediation="fix it")))
        self.assertIn("verify remote host", format_remote_error(PreflightError("code", "msg")))
        self.assertIn("Remote runner bundle failed", format_remote_error(BundleError("corrupt")))
        self.assertIn("Remote worker error", format_remote_error(WorkerError("w", "boom")))
        self.assertIn("oc-sandbox --remote -x", format_remote_error(WorkerError("instance_already_active", "busy")))
        self.assertIn("oc-sandbox --remote -d", format_remote_error(WorkerError("instance_already_active", "busy")))
        self.assertIn("oc-sandbox --remote=work -i dev1 -x", format_remote_error(WorkerError("instance_already_active", "busy"), remote_name="work", instance="dev1"))
        self.assertIn("oc-sandbox --remote=work -i dev1 -d", format_remote_error(WorkerError("instance_already_active", "busy"), remote_name="work", instance="dev1"))
        self.assertIn("Remote session failed", format_remote_error(ValueError("other")))
        with self.assertRaises(RemoteSessionError) as e_list_bad:
            sess_mod._format_list_lines("not-a-list", {})
        self.assertEqual(e_list_bad.exception.code, "invalid_worker_reply")
        with self.assertRaises(RemoteSessionError) as e_entry_bad:
            sess_mod._format_list_lines(["not-an-object"], {})
        self.assertEqual(e_entry_bad.exception.code, "invalid_worker_reply")

        with acquire_local_instance_lock(self.state_dir, "default", "dup1", sandbox_root=self.sb_dir) as rec_p:
            with self.assertRaises(RemoteSessionError):
                with acquire_local_instance_lock(self.state_dir, "default", "dup1", sandbox_root=self.sb_dir):
                    pass
            clear_session_record(rec_p)
        bad_dir_file = self.state_dir / "notadir"
        bad_dir_file.write_text("x", encoding="utf-8")
        with self.assertRaises(RemoteSessionError):
            sess_mod._ensure_state_dir(self.state_dir, "notadir", sandbox_root=self.sb_dir)

        self.assertEqual(read_local_session_records(self.state_dir, "absent"), {})
        pdir = self.state_dir / "remote-sessions" / "default"
        (pdir / "bad.json").write_text("{bad", encoding="utf-8")
        (pdir / "bad.json").chmod(0o600)
        (pdir / "arr.json").write_text("[]", encoding="utf-8")
        (pdir / "arr.json").chmod(0o600)
        (pdir / "loose.json").write_text('{"instance":"l"}', encoding="utf-8")
        (pdir / "loose.json").chmod(0o644)
        (pdir / "sym.json").symlink_to(pdir / "arr.json")
        self.assertEqual(read_local_session_records(self.state_dir, "default"), {})

        with self.assertRaises(RemoteSessionError):
            RemoteControlClient(mock.MagicMock(pid=999905, stdin=None, stdout=None))
        p_ok = mock.MagicMock(pid=999906)
        p_ok.stdin = io.BytesIO()
        p_ok.stdout = io.BytesIO()
        c_ok = RemoteControlClient(p_ok, timeout_s=0.05)
        with self.assertRaises(RemoteSessionError):
            c_ok.send_bootstrap(b"no-newline")
        c_ok.send_bootstrap(b"ok\n")
        c_ok._stdin = mock.MagicMock()
        c_ok._stdin.write.side_effect = OSError("broken")
        with self.assertRaises(RemoteSessionError):
            c_ok.call("x", {})

        rfd, wfd = os.pipe()
        self._stack.callback(os.close, wfd)
        p_pipe = mock.MagicMock(pid=999907)
        p_pipe.stdin = io.BytesIO()
        p_pipe.stdout = os.fdopen(rfd, "rb", buffering=0)
        self._stack.callback(p_pipe.stdout.close)
        p_pipe.poll.return_value = None
        c_pipe = RemoteControlClient(p_pipe, timeout_s=0.04)
        with self.assertRaises(RemoteSessionError) as et:
            c_pipe._read_reply_line()
        self.assertEqual(et.exception.code, "control_timeout")
        p_pipe.poll.return_value = 1
        c_pipe2 = RemoteControlClient(p_pipe, timeout_s=0.5)
        with self.assertRaises(RemoteSessionError) as ee:
            c_pipe2._read_reply_line()
        self.assertEqual(ee.exception.code, "control_exited")
        p_pipe.poll.return_value = None
        os.write(wfd, b"not-json\n")
        with self.assertRaises(RemoteSessionError):
            c_pipe2.call("op", {})
        os.write(wfd, b'{"v":2,"id":99}\n')
        with self.assertRaises(RemoteSessionError):
            c_pipe2.call("op", {})
        os.write(wfd, b'{"v":1,"id":3,"ok":false,"error":{"code":"e","message":"m"}}\n')
        with self.assertRaises(WorkerError):
            c_pipe2.call("op", {})
        os.write(wfd, b'{"v":1,"id":4,"ok":true,"result":[]}\n')
        with self.assertRaises(RemoteSessionError):
            c_pipe2.call("op", {})
        with mock.patch.object(sess_mod, "_MAX_RPC_LINE", 5):
            os.write(wfd, b"123456\n")
            with self.assertRaises(RemoteSessionError):
                c_pipe2._read_reply_line()
        rfd_eof, wfd_eof = os.pipe()
        os.close(wfd_eof)
        p_eof = mock.MagicMock(pid=999908, stdin=io.BytesIO(), stdout=os.fdopen(rfd_eof, "rb", buffering=0))
        self._stack.callback(p_eof.stdout.close)
        with self.assertRaises(RemoteSessionError):
            RemoteControlClient(p_eof)._read_reply_line()

        with self.assertRaises(RemoteSessionError):
            sess_mod._inspect_item("bad")
        self.assertEqual(sess_mod._inspect_item({"ok": 1}), {"ok": 1})
        self.assertFalse(sess_mod._has_zero_core_ulimit("bad"))
        with self.assertRaises(RemoteSessionError):
            sess_mod._verify_single_relay_mounts("bad")
        with self.assertRaises(RemoteSessionError):
            sess_mod._verify_single_relay_mounts(["bad"])
        with self.assertRaises(RemoteSessionError):
            sess_mod._verify_single_relay_mounts([{"Destination": "relative", "RW": False, "Propagation": "rprivate", "Options": ["nosuid", "nodev", "noexec"]}])
        with self.assertRaises(RemoteSessionError):
            sess_mod._verify_single_relay_mounts([{"Destination": "/source", "RW": False, "Propagation": "rprivate", "Options": [{"a": 1}]}])

        # Real Podman InfraConfig.PortBindings & HostConfig/top-level PortBindings rejections
        with self.assertRaises(RemoteSessionError):
            verify_relays_prestart({"pod": {}, "relays": []}, relay_image_id=_IMG_RELAY, seccomp_path="/s", relay_mcs_levels=[])
        with self.assertRaises(RemoteSessionError):
            verify_relays_prestart(
                {"pod": {"InfraConfig": {"PortBindings": {"8401/tcp": [{"HostIp": "0.0.0.0", "HostPort": "8401"}]}}}, "relays": []},
                relay_image_id=_IMG_RELAY,
                seccomp_path="/s",
                relay_mcs_levels=[],
            )
        with self.assertRaises(RemoteSessionError):
            verify_relays_prestart(
                {"pod": {"InfraConfig": {"PortBindings": {}}, "HostConfig": {"PortBindings": {"80/tcp": [{}]}}}, "relays": []},
                relay_image_id=_IMG_RELAY,
                seccomp_path="/s",
                relay_mcs_levels=[],
            )
        with self.assertRaises(RemoteSessionError):
            verify_relays_prestart(
                {"pod": {"InfraConfig": {"PortBindings": {}}}, "relays": []},
                relay_image_id=_IMG_RELAY,
                seccomp_path="/s",
                relay_mcs_levels=["s0:c1,c2"],
            )
        with self.assertRaises(RemoteSessionError):
            verify_relays_prestart(
                {"pod": {"InfraConfig": {"PortBindings": {}}}, "relays": ["bad"]},
                relay_image_id=_IMG_RELAY,
                seccomp_path="/s",
                relay_mcs_levels=["s0:c1,c2"],
            )

        # Relay Privileged, CapAdd, Devices, PublishAllPorts, PortBindings, SecurityOpt malformed
        for hc_bad in (
            {"Privileged": True},
            {"CapAdd": ["SYS_ADMIN"]},
            {"Devices": [{"PathOnHost": "/dev/kvm"}]},
            {"PublishAllPorts": True},
            {"PortBindings": {"8401/tcp": [{}]}},
            {"SecurityOpt": 123},
            {"Memory": 128 * 1024 * 1024},
            {"MemorySwap": 128 * 1024 * 1024},
            {"MemorySwap": None},
            {"Memory": True},
            {"MemorySwap": True},
        ):
            r_bad = _valid_relay_inspect(_IMG_RELAY, "/s", "s0:c1,c2")
            r_bad["HostConfig"] = {**r_bad["HostConfig"], **hc_bad}  # type: ignore[dict-item]
            with self.assertRaises(RemoteSessionError):
                verify_relays_prestart(
                    {"pod": {"InfraConfig": {"PortBindings": {}}}, "relays": [{"index": 0, "inspect": r_bad}]},
                    relay_image_id=_IMG_RELAY,
                    seccomp_path="/s",
                    relay_mcs_levels=["s0:c1,c2"],
                )

        # Poststart: count mismatch, reversed MCS collision, wrong SELinux types, non-dict entry
        with self.assertRaises(RemoteSessionError):
            verify_relays_poststart({"relays": []}, slots_meta=[{}], relay_mcs_levels=["s0:c1,c2"], agent_mcs_level="s0:c3,c4")
        with self.assertRaises(RemoteSessionError):
            verify_relays_poststart({"relays": ["bad"]}, slots_meta=[{}], relay_mcs_levels=["s0:c1,c2"], agent_mcs_level="s0:c3,c4")
        with self.assertRaises(RemoteSessionError):
            verify_relays_poststart({"relays": [{"index": 0}]}, slots_meta=[{}], relay_mcs_levels=["s0:c10,c20"], agent_mcs_level="s0:c20,c10")
        with self.assertRaises(RemoteSessionError):
            verify_relays_poststart(
                {"relays": [{"index": 0, "process_label": "system_u:system_r:unconfined_t:s0:c1,c2", "ready_mac_hex": "00", "mount_labels": {}}]},
                slots_meta=[{"incarnation": "i", "generation": 1, "port": 8401, "relay_proof": b"x" * 32}],
                relay_mcs_levels=["s0:c1,c2"],
                agent_mcs_level="s0:c3,c4",
            )
        with self.assertRaises(RemoteSessionError):
            verify_relays_poststart(
                {"relays": [{"index": 0, "process_label": "system_u:system_r:container_t:s0:c1,c2", "ready_mac_hex": "00", "mount_labels": {}}]},
                slots_meta=[{"incarnation": "i", "generation": 1, "port": 8401, "relay_proof": b"x" * 32}],
                relay_mcs_levels=["s0:c1,c2"],
                agent_mcs_level="s0:c3,c4",
            )
        with self.assertRaises(RemoteSessionError):
            verify_relays_poststart(
                {
                    "relays": [
                        {
                            "index": 0,
                            "process_label": "system_u:system_r:container_t:s0:c1,c2",
                            "ready_mac_hex": "00",
                            "mount_labels": {d: "system_u:object_r:user_home_t:s0:c1,c2" for d in ("/source", "/provider", "/grant", "/proof")},
                        }
                    ]
                },
                slots_meta=[{"incarnation": "i", "generation": 1, "port": 8401, "relay_proof": b"x" * 32}],
                relay_mcs_levels=["s0:c1,c2"],
                agent_mcs_level="s0:c3,c4",
            )

        # Agent posture bypass checks: env, Privileged, spc_t ProcessLabel, nested/arbitrary/malformed mounts, Env malformed
        with self.assertRaises(RemoteSessionError):
            verify_agent_inspection(
                {"agent_inspect": _valid_agent_inspect(_IMG_AGENT, "/s", "s0:c1,c2", env_extra=("OPENAI_API_KEY=bad",))},
                agent_image_id=_IMG_AGENT,
                seccomp_path="/s",
                agent_mcs_level="s0:c1,c2",
            )
        for bad_agent, expected_substr in (
            ({**_valid_agent_inspect(_IMG_AGENT, "/s", "s0:c1,c2"), "ProcessLabel": "system_u:system_r:spc_t:s0:c1,c2"}, "agent ProcessLabel mismatch"),
            ({**_valid_agent_inspect(_IMG_AGENT, "/s", "s0:c1,c2"), "HostConfig": {**_valid_agent_inspect(_IMG_AGENT, "/s", "s0:c1,c2")["HostConfig"], "Privileged": True}}, "Privileged must be false"),  # type: ignore[dict-item]
            ({**_valid_agent_inspect(_IMG_AGENT, "/s", "s0:c1,c2"), "Mounts": "not-a-list"}, "agent mounts missing"),
            ({**_valid_agent_inspect(_IMG_AGENT, "/s", "s0:c1,c2"), "Mounts": ["not-a-dict"]}, "malformed agent mount entry"),
            ({**_valid_agent_inspect(_IMG_AGENT, "/s", "s0:c1,c2"), "Mounts": [{"Type": "bind", "Destination": "relative", "RW": True, "Options": ["nosuid", "nodev"]}]}, "malformed agent mount destination"),
            ({**_valid_agent_inspect(_IMG_AGENT, "/s", "s0:c1,c2"), "Mounts": [{"Type": "bind", "Destination": "/provider/provider.sock", "RW": False, "Options": ["ro", "nosuid", "nodev", "noexec"]}]}, "unexpected agent mount /provider/provider.sock"),
            ({**_valid_agent_inspect(_IMG_AGENT, "/s", "s0:c1,c2"), "Config": {"Env": 123}}, "agent Env malformed"),
        ):
            with self.assertRaises(RemoteSessionError) as e_bad_a:
                verify_agent_inspection(
                    {"agent_inspect": bad_agent},
                    agent_image_id=_IMG_AGENT,
                    seccomp_path="/s",
                    agent_mcs_level="s0:c1,c2",
                )
            self.assertIn(expected_substr, e_bad_a.exception.cause)

        # _parse_mcs_pair invalid inputs & _atomic_write_private short-write + cleanup on error
        with self.assertRaises(RemoteSessionError):
            sess_mod._parse_mcs_pair(123, "bad mcs")
        with self.assertRaises(RemoteSessionError):
            sess_mod._parse_mcs_pair("not-mcs", "bad mcs")
        with self.assertRaises(RemoteSessionError):
            sess_mod._parse_mcs_pair("s0:c5,c5", "same cat")
        self.assertEqual(sess_mod._parse_mcs_pair("s0:c20,c10", "ok"), (10, 20))
        atom_p = self.root / "atom-test.json"
        real_write = os.write
        with mock.patch("os.write", side_effect=lambda fd, buf: real_write(fd, bytes(buf)[:2])):
            sess_mod._atomic_write_private(atom_p, b"abcdef", mode=0o600)
        self.assertEqual(atom_p.read_bytes(), b"abcdef")
        with mock.patch("os.fsync", side_effect=OSError("disk full")):
            with self.assertRaises(OSError):
                sess_mod._atomic_write_private(self.root / "atom-fail.json", b"x", mode=0o600)
        self.assertEqual(list(self.root.glob(".atom-fail.json.*.tmp")), [])
        with mock.patch("os.fsync", side_effect=OSError("disk full")), mock.patch("os.unlink", side_effect=OSError("no unlink")):
            with self.assertRaises(OSError):
                sess_mod._atomic_write_private(self.root / "atom-fail2.json", b"x", mode=0o600)

        # _RevocationTracker partial + all revoked & watchdog termination on all_revoked
        rev_msgs: list[str] = []
        tracker = sess_mod._RevocationTracker(2, rev_msgs.append)
        tracker.on_slot_revoked(0, "openai--personal")
        self.assertFalse(tracker.all_revoked.is_set())
        self.assertIn("remaining session accounts stay active", rev_msgs[-1])
        tracker.on_slot_revoked(1, "google--research")
        self.assertTrue(tracker.all_revoked.is_set())
        self.assertIn("all session accounts are revoked", rev_msgs[-1])
        ap_rev = mock.MagicMock(pid=999917, poll=mock.Mock(return_value=None), stdin=None, stdout=None, stderr=None)
        tp_rev = mock.MagicMock(pid=999918, poll=mock.Mock(return_value=None))
        cp_rev = mock.MagicMock(pid=999919, poll=mock.Mock(return_value=None))
        with mock.patch.object(sess_mod, "terminate_process_group"):
            rc_rev, reason_rev = sess_mod._run_attach_with_watchdog(ap_rev, tp_rev, cp_rev, [], all_revoked=tracker.all_revoked)
        self.assertEqual((rc_rev, reason_rev), (1, sess_mod._STATE_ACCOUNTS_REVOKED))

        # _report_exit_workspace_summary handles empty dir, listing match, and listing error
        ws_msgs: list[str] = []
        prof_sum = RemoteProfile("default", self.env_file, "dev", "remote.example.test", 22, self.kh_file, "/usr/bin/podman", "env", None, None)
        sess_mod._report_exit_workspace_summary(
            ssh=mock.MagicMock(), bundle=self.fake_bundle, profile=prof_sum,
            instance="dev1", workspace_dir="", workspace_reused=False, out_write=ws_msgs.append,
        )
        self.assertEqual(ws_msgs, [])
        fake_ssh_sum = mock.MagicMock()
        fake_ssh_sum.run_exec.return_value = mock.MagicMock(
            returncode=0,
            stdout=json.dumps({"instances": [{"instance": "other", "workspace_count": 1}, {"instance": "dev1", "workspace_count": 4}]}).encode(),
            stderr=b"",
        )
        sess_mod._report_exit_workspace_summary(
            ssh=fake_ssh_sum, bundle=self.fake_bundle, profile=prof_sum,
            instance="dev1", workspace_dir="/work/dev1/ws-1", workspace_reused=True, out_write=ws_msgs.append,
        )
        self.assertIn("4 workspace(s) kept", ws_msgs[-1])
        self.assertIn("reused existing workspace", ws_msgs[-1])
        fake_ssh_sum.run_exec.return_value = mock.MagicMock(
            returncode=0,
            stdout=json.dumps({"instances": [{"instance": "other", "workspace_count": 2}]}).encode(),
            stderr=b"",
        )
        sess_mod._report_exit_workspace_summary(
            ssh=fake_ssh_sum, bundle=self.fake_bundle, profile=prof_sum,
            instance="dev1", workspace_dir="/work/dev1/ws-1", workspace_reused=False, out_write=ws_msgs.append,
        )
        fake_ssh_sum.run_exec.return_value = mock.MagicMock(
            returncode=0,
            stdout=json.dumps({"instances": [{"instance": "dev1", "workspace_count": "bad"}]}).encode(),
            stderr=b"",
        )
        sess_mod._report_exit_workspace_summary(
            ssh=fake_ssh_sum, bundle=self.fake_bundle, profile=prof_sum,
            instance="dev1", workspace_dir="/work/dev1/ws-1", workspace_reused=False, out_write=ws_msgs.append,
        )
        fake_ssh_sum.run_exec.side_effect = SshTransportError("offline")
        sess_mod._report_exit_workspace_summary(
            ssh=fake_ssh_sum, bundle=self.fake_bundle, profile=prof_sum,
            instance="dev1", workspace_dir="/work/dev1/ws-1", workspace_reused=False, out_write=ws_msgs.append,
        )
        self.assertIn("1 workspace(s) kept", ws_msgs[-1])

        with self.assertRaises(RemoteSessionError):
            sess_mod._read_proof_bytes(self.root / "missing-proof")
        bad_proof_dir = self.root / "bad-proof-dir"
        bad_proof_dir.mkdir(mode=0o700)
        with self.assertRaises(RemoteSessionError):
            sess_mod._read_proof_bytes(bad_proof_dir)
        short_proof = self.root / "short-proof"
        short_proof.write_bytes(b"short")
        short_proof.chmod(0o600)
        with self.assertRaises(RemoteSessionError):
            sess_mod._read_proof_bytes(short_proof)
        h_nopath = SlotHandle(0, "openai--a", "a", 8401, object(), object(), _FakeLease("i", 1), lambda _d: [], relay_paths=None)
        with self.assertRaises(RemoteSessionError):
            sess_mod._slot_runtime_metadata(h_nopath, idx=0, port=8401)
        h_nolease = SlotHandle(
            0, "openai--a", "a", 8401, object(), object(), object(), lambda _d: [],
            relay_paths=RelayMountPaths(self.root, self.agent_sock, self.root, short_proof),
        )
        with self.assertRaises(RemoteSessionError):
            sess_mod._slot_runtime_metadata(h_nolease, idx=0, port=8401)
        h_err = SlotHandle(
            0, "openai--a", "a", 8401, object(), object(), _FakeLease("i", 1), lambda _d: [],
            revoke_grant=mock.Mock(side_effect=RuntimeError("r")),
            close_broker=mock.Mock(side_effect=RuntimeError("c")),
        )
        sess_mod._revoke_and_close_slots([h_err, h_nopath])
        sess_mod._activate_slot_routes([h_nopath])
        bad_stream = mock.MagicMock()
        bad_stream.close.side_effect = OSError("closed")
        sess_mod._close_proc_pipes(None)
        sess_mod._close_proc_pipes(mock.MagicMock(pid=999909, stdin=bad_stream, stdout=None, stderr=None))

        fake_ssh = mock.MagicMock()
        fake_ssh.run_exec.return_value = mock.MagicMock(returncode=1, stdout=b"", stderr=b"err")
        with self.assertRaises(RemoteSessionError):
            sess_mod._install_bundle_if_needed(fake_ssh, self.fake_bundle)
        fake_ssh.run_exec.return_value = mock.MagicMock(
            returncode=1,
            stdout=b'{"error":{"code":"invalid_podman_bin","message":"Podman binary is unavailable"},"ok":false}\n',
            stderr=b"",
        )
        with self.assertRaises(WorkerError) as werr:
            sess_mod._run_one_shot_worker(fake_ssh, self.fake_bundle, "list-instances", {})
        self.assertEqual(werr.exception.code, "invalid_podman_bin")
        fake_ssh.run_exec.return_value = mock.MagicMock(returncode=1, stdout=b"", stderr=b"err")
        with self.assertRaises(RemoteSessionError):
            sess_mod._run_one_shot_worker(fake_ssh, self.fake_bundle, "list-instances", {})
        fake_ssh.run_exec.return_value = mock.MagicMock(returncode=0, stdout=b"{bad", stderr=b"")
        with self.assertRaises(RemoteSessionError):
            sess_mod._run_one_shot_worker(fake_ssh, self.fake_bundle, "list-instances", {})
        fake_ssh.run_exec.return_value = mock.MagicMock(returncode=0, stdout=b"[]", stderr=b"")
        with self.assertRaises(RemoteSessionError):
            sess_mod._run_one_shot_worker(fake_ssh, self.fake_bundle, "list-instances", {})

        prof = RemoteProfile("default", self.env_file, "dev", "remote.example.test", 22, self.kh_file, "/usr/bin/podman", "env", None, None)
        ag = ManagedAgent(self.agent_sock, "env", None)
        with mock.patch("subprocess.Popen", return_value=mock.MagicMock(pid=999910)) as mpopen:
            sess_mod._spawn_attach_process(prof, "10.0.0.1", ag, home=self.home, bundle_hash=_BUNDLE_HASH, subcmd="attach-shell", target_id="dev1")
            mpopen.assert_called_once()
            self.assertNotIn("start_new_session", mpopen.call_args.kwargs)
        with mock.patch("oc_openai.live.make_backend", return_value=object()), mock.patch.object(sess_mod, "default_session_adapters", return_value={"a": object()}):
            self.assertIn("a", sess_mod._resolve_active_adapters(None))
        with mock.patch.object(sess_mod, "plan_interactive_launch", return_value=mock.MagicMock(admitted=())):
            with self.assertRaises(RemoteSessionError):
                sess_mod._plan_remote_slots(
                    intent=RemoteLaunchIntent(None, "dev1", "launch"),
                    instance="dev1",
                    config_dir=self.cfg_dir,
                    adapters={},
                    provider_config=ProviderConfig(instances=(), launch=LaunchDefaults(), provider_defaults={}),
                    terminal=None,
                )

        err_out: list[str] = []
        noimg_oa = _FakeProviderAdapter("openai", {"main": ("Main GPT", ("gpt-5.4",))})
        noimg_cfg = ProviderConfig(instances=noimg_oa.discover_instances(), launch=LaunchDefaults(mini=False), provider_defaults={})
        confirm_answers = iter([True, False])
        noimg_term = _FakeTerminal()
        noimg_term.confirm = lambda _p: next(confirm_answers)  # type: ignore[method-assign]
        with mock.patch.object(sess_mod.HardenedSshClient, "run_exec", return_value=mock.MagicMock(returncode=0, stdout=b"{}", stderr=b"")) as m_exec:
            rc_noimg = run_remote_session(
                RemoteLaunchIntent(None, "dev1", "launch"),
                script_dir=self.root,
                config_dir=self.cfg_dir,
                state_dir=self.state_dir,
                sandbox_root=self.sb_dir,
                home=self.home,
                err_write=err_out.append,
                adapters={"openai": noimg_oa},
                provider_config=noimg_cfg,
                terminal=noimg_term,
                env={"SSH_AUTH_SOCK": str(self.agent_sock)},
                deps=sess_mod.RemoteSessionDeps(
                    ssh_keygen_bin=str(self.fake_keygen),
                    ssh_add_bin=str(self.fake_ssh_add),
                    ip_resolver=lambda _h: "10.20.30.40",
                    bundle_builder=lambda _s: self.fake_bundle,
                    preflight_runner=lambda _ssh, _b: PreflightResult("/run/user/1000", "5.4", True, 10**10, {}),
                ),
            )
        self.assertEqual(rc_noimg, 1)
        self.assertIn("--build-images", err_out[0])
        m_exec.assert_not_called()

        bad_ctrl = mock.MagicMock()
        bad_ctrl.call.side_effect = [
            {"pod_id": _POD_ID, "seccomp_path": "/s", "agent_mcs_level": "s0:c1,c2", "relay_mcs_levels": ["s0:c3,c4"], "remote_ssh_in_socks": ["/r/s0.sock"]},
            WorkerError("boom", "bind failed"),
        ]
        fake_tun = mock.MagicMock(pid=999911, stdin=None, stdout=None, stderr=None, poll=mock.Mock(return_value=0))
        fake_ssh2 = mock.MagicMock(start_reverse_tunnel=mock.Mock(return_value=fake_tun))
        ls_fail = sess_mod._LaunchState()
        with self.assertRaises(WorkerError):
            sess_mod._run_remote_handshake(
                ctrl=bad_ctrl,
                ssh=fake_ssh2,
                bundle=self.fake_bundle,
                handles=[h_nopath],
                slots_meta=[{"index": 0, "port": 8401, "provider_socket": "/l/s0.sock", "incarnation": "i", "generation": 1, "proof_hex": "a" * 64}],
                opencode_cfg={},
                record_path=pdir / "hs.json",
                launch_state=ls_fail,
                spec=sess_mod._HandshakeSessionSpec(
                    session_id="a" * 32,
                    instance="dev1",
                    profile_key="default",
                    agent_img=_IMG_AGENT,
                    relay_img=_IMG_RELAY,
                    agent_mem="4g",
                    ttl=60,
                ),
            )
        self.assertEqual(ls_fail.pod_id, _POD_ID)
        self.assertFalse(ls_fail.agent_started)
        self.assertIs(ls_fail.tunnel_proc, fake_tun)

        # Pre-agent failure retires the prepared pod (purge_workspace=False) so the next launch is not blocked
        retire_ctrl = mock.MagicMock()
        retire_proc = mock.MagicMock(pid=999913, stdin=None, stdout=None, stderr=None, poll=mock.Mock(return_value=None), wait=mock.Mock(return_value=0))
        rec_pre = pdir / "pre-agent.json"
        write_session_record(rec_pre, {"pod_id": _POD_ID, "state": "starting"})
        sess_mod._retire_after_session(
            ctrl=retire_ctrl,
            control_proc=retire_proc,
            tunnel_proc=fake_tun,
            handles=[],
            disconnect_reason="error",
            pod_id=_POD_ID,
            record_path=rec_pre,
            session_id="a" * 32,
            instance="dev1",
            profile_key="default",
            agent_started=False,
        )
        retire_ctrl.call.assert_called_once_with("retire", {"purge_workspace": True})
        self.assertFalse(rec_pre.exists())

        # _RemoteSignalGuard converts INT/TERM/HUP into one KeyboardInterrupt and ignores subsequent signals
        with sess_mod._RemoteSignalGuard() as sg:
            with self.assertRaises(KeyboardInterrupt):
                sg._handle(signal.SIGTERM, None)
            self.assertEqual(sg.stop_signal, signal.SIGTERM)
            # Second signal during cleanup is silently ignored
            sg._handle(signal.SIGINT, None)
            self.assertEqual(sg.stop_signal, signal.SIGTERM)

        # _run_attach_with_watchdog revokes slots BEFORE terminating attach_proc on KeyboardInterrupt
        events: list[str] = []
        h_ord = SlotHandle(
            0, "openai--a", "a", 8401, object(), object(), _FakeLease("i", 1), lambda _d: [],
            revoke_grant=lambda: events.append("revoke"),
            close_broker=lambda: events.append("close"),
        )
        ap = mock.MagicMock(pid=999914, poll=mock.Mock(side_effect=KeyboardInterrupt("signal 2")))
        tp = mock.MagicMock(pid=999915, poll=mock.Mock(return_value=None))
        cp = mock.MagicMock(pid=999916, poll=mock.Mock(return_value=None))
        with mock.patch.object(sess_mod, "terminate_process_group", side_effect=lambda *_a, **_k: events.append("term_attach")):
            with self.assertRaises(KeyboardInterrupt):
                sess_mod._run_attach_with_watchdog(ap, tp, cp, [h_ord])
        self.assertEqual(events, ["revoke", "close", "term_attach"])

        # run_remote_session returns 128 + signum for INT/TERM/HUP handled by _RemoteSignalGuard
        for sig in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
            with mock.patch.object(
                sess_mod,
                "load_remote_profile",
                side_effect=lambda *_a, _s=sig, **_k: signal.raise_signal(_s),
            ):
                rc_sig = run_remote_session(
                    RemoteLaunchIntent(None, "dev1", "preflight"),
                    script_dir=self.root,
                    config_dir=self.cfg_dir,
                    state_dir=self.state_dir,
                    sandbox_root=self.sb_dir,
                    home=self.home,
                )
            self.assertEqual(rc_sig, 128 + sig)

        # An unguarded KeyboardInterrupt (not triggered by _RemoteSignalGuard) propagates unchanged
        with mock.patch.object(sess_mod, "load_remote_profile", side_effect=KeyboardInterrupt):
            with self.assertRaises(KeyboardInterrupt):
                run_remote_session(
                    RemoteLaunchIntent(None, "dev1", "preflight"),
                    script_dir=self.root,
                    config_dir=self.cfg_dir,
                    state_dir=self.state_dir,
                    sandbox_root=self.sb_dir,
                    home=self.home,
                )

        # A KeyboardInterrupt raised before _RemoteSignalGuard is active propagates unchanged
        with mock.patch.object(sess_mod, "_RemoteWorkstationPaths", side_effect=KeyboardInterrupt):
            with self.assertRaises(KeyboardInterrupt):
                run_remote_session(
                    RemoteLaunchIntent(None, "dev1", "preflight"),
                    script_dir=self.root,
                    config_dir=self.cfg_dir,
                    state_dir=self.state_dir,
                    sandbox_root=self.sb_dir,
                    home=self.home,
                )
        err_ctrl = mock.MagicMock()
        err_ctrl.call.side_effect = WorkerError("retire", "gone")
        harmless_ctrl_proc = mock.MagicMock(
            pid=999912,
            stdin=None,
            stdout=None,
            stderr=None,
            poll=mock.Mock(return_value=None),
            wait=mock.Mock(return_value=0),
        )
        sess_mod._retire_after_session(
            ctrl=err_ctrl,
            control_proc=harmless_ctrl_proc,
            tunnel_proc=None,
            handles=[],
            disconnect_reason="normal_exit",
            pod_id=_POD_ID,
            record_path=pdir / "hs.json",
            session_id="a" * 32,
            instance="dev1",
            profile_key="default",
        )
        harmless_ctrl_proc.terminate.assert_called_once()
        self.assertEqual(self._recorded_kills, [])
        # General P2-2: failed retire keeps local disconnected record instead of deleting it
        self.assertTrue((pdir / "hs.json").exists())
        self.assertEqual(json.loads((pdir / "hs.json").read_text(encoding="utf-8"))["state"], "disconnected")

        # Regression: an unconfigured MagicMock pid (MagicMock.__index__() == 1) must never reach os.killpg
        unsafe_mock_proc = mock.MagicMock(
            stdin=None,
            stdout=None,
            stderr=None,
            poll=mock.Mock(return_value=None),
            wait=mock.Mock(return_value=0),
        )
        sess_mod._retire_after_session(
            ctrl=err_ctrl,
            control_proc=unsafe_mock_proc,
            tunnel_proc=None,
            handles=[],
            disconnect_reason="normal_exit",
            pod_id=_POD_ID,
            record_path=pdir / "hs.json",
            session_id="a" * 32,
            instance="dev1",
            profile_key="default",
        )
        unsafe_mock_proc.terminate.assert_called_once()
        self.assertEqual(self._recorded_kills, [])

        # _retire_after_session with disconnect_reason != normal_exit and pod_id=None skips record write
        sess_mod._retire_after_session(
            ctrl=None,
            control_proc=None,
            tunnel_proc=None,
            handles=[],
            disconnect_reason="tunnel_lost",
            pod_id=None,
            record_path=pdir / "no-write.json",
            session_id="a" * 32,
            instance="dev1",
            profile_key="default",
        )
        self.assertFalse((pdir / "no-write.json").exists())

    def test_real_bundle_worker_chain_and_structured_one_shot_error(self) -> None:
        """Offline integration test exercising real bundle + worker bootstrap in separate Python processes."""
        repo_root = Path(__file__).resolve().parents[1]
        bundle = build_remote_bundle(repo_root)
        chain_home = self.root / "chain-home"
        chain_home.mkdir(mode=0o700)
        chain_env = {"HOME": str(chain_home), "PATH": "/usr/bin:/bin", "LC_ALL": "C.UTF-8"}

        install_boot = build_stdin_bootstrap(
            bundle_hash=bundle.bundle_hash,
            command="install-bundle",
            payload={},
            tar_bytes=bundle.tar_bytes,
        )
        inst_res = subprocess.run(
            [sys.executable, "-IBS", "-"],
            input=install_boot,
            capture_output=True,
            env=chain_env,
            timeout=30,
            check=False,
        )
        self.assertEqual(inst_res.returncode, 0, inst_res.stderr.decode("utf-8", errors="ignore"))
        inst_json = json.loads(inst_res.stdout.decode("utf-8"))
        self.assertTrue(inst_json["ok"])
        self.assertEqual(inst_json["bundle_hash"], bundle.bundle_hash)

        err_boot = build_stdin_bootstrap(
            bundle_hash=bundle.bundle_hash,
            command="unknown-one-shot",
            payload={},
        )
        err_res = subprocess.run(
            [sys.executable, "-IBS", "-"],
            input=err_boot,
            capture_output=True,
            env=chain_env,
            timeout=30,
            check=False,
        )
        self.assertEqual(err_res.returncode, 1)
        self.assertEqual(err_res.stderr, b"")
        err_json = json.loads(err_res.stdout.decode("utf-8"))
        self.assertFalse(err_json["ok"])
        self.assertEqual(err_json["error"]["code"], "unknown_command")

        control_cmd = "import sys;exec(sys.stdin.buffer.raw.readline(131072))"
        ctrl_boot = build_stdin_bootstrap(
            bundle_hash=bundle.bundle_hash,
            command="serve-session",
            payload={},
        )
        frames = b"".join(
            (json.dumps(req) + "\n").encode("utf-8")
            for req in (
                {"v": 1, "id": 1, "op": "no-such-op", "params": {}},
                {"v": 1, "id": 2, "op": "create-agent-and-inspect", "params": {}},
            )
        )
        srv_res = subprocess.run(
            [sys.executable, "-IBS", "-c", control_cmd],
            input=ctrl_boot + frames,
            capture_output=True,
            env=chain_env,
            timeout=30,
            check=False,
        )
        self.assertEqual(srv_res.returncode, 0, srv_res.stderr.decode("utf-8", errors="ignore"))
        replies = [json.loads(ln) for ln in srv_res.stdout.decode("utf-8").splitlines()]
        self.assertEqual(len(replies), 2)
        self.assertEqual(replies[0]["error"]["code"], "unknown_op")
        self.assertEqual(replies[1]["error"]["code"], "invalid_phase")

        worker_file = next(chain_home.rglob("worker.py"))
        worker_file.chmod(0o600)
        worker_file.write_bytes(worker_file.read_bytes() + b"#")
        tamper_res = subprocess.run(
            [sys.executable, "-IBS", "-c", control_cmd],
            input=ctrl_boot + frames,
            capture_output=True,
            env=chain_env,
            timeout=30,
            check=False,
        )
        self.assertNotEqual(tamper_res.returncode, 0)
        self.assertIn(b"file hash mismatch", tamper_res.stderr)
        self.assertEqual(tamper_res.stdout, b"")

    def test_failed_handshake_after_prepare_retires_pod_and_unblocks_relaunch(self) -> None:
        """If launch fails after prepare-session (before agent start), pod is retired while instance dir stays."""
        openai_adapter = _FakeProviderAdapter("openai", {"personal": ("Personal GPT", ("gpt-5.4",))})
        adapters = {"openai": openai_adapter}
        cfg = ProviderConfig(
            instances=openai_adapter.discover_instances(),
            launch=LaunchDefaults(mini=False),
            provider_defaults={},
        )
        rt_base = self.root / "rt-failpre"
        rt_base.mkdir(mode=0o700)
        work_root = self.root / "work-failpre"
        work_root.mkdir(mode=0o700)
        prev_inst = work_root / "retry1"
        prev_inst.mkdir(mode=0o700)
        prev_ws = prev_inst / "ws-000000000001"
        prev_ws.mkdir(mode=0o700)
        (prev_ws / "keep.txt").write_text("prior-session", encoding="utf-8")

        seccomp_holder = [""]
        relay_mcs_holder: list[str] = []
        agent_mcs_holder = [""]
        sim_pm = _SimulatedRemotePodman(
            seccomp_path_holder=seccomp_holder,
            relay_mcs_holder=relay_mcs_holder,
            agent_mcs_holder=agent_mcs_holder,
        )

        def make_sup() -> RemoteSessionSupervisor:
            sup = RemoteSessionSupervisor(
                work_root=work_root,
                relay_source_files={"session_relay.py": b"# relay\n", "relay.py": b"# lease\n"},
                podman_run=sim_pm,
                set_sock_con=lambda _c: None,
                seccomp_builder=lambda p: (seccomp_holder.__setitem__(0, str(p)), derive_remote_seccomp_profile(p, base_profile_path=self.base_seccomp))[1],
                read_xattr=lambda p: f"system_u:object_r:container_file_t:{relay_mcs_holder[int(p.parent.name[1:])]}",
                read_proc_label=lambda pid: f"system_u:system_r:container_t:{relay_mcs_holder[pid - 5000]}",
                runtime_root_resolver=lambda: rt_base,
                tunnel_wait_s=1.0,
                ready_wait_s=1.0,
            )
            orig_prep = sup.op_prepare_session

            def cap_prep(params: Mapping[str, object]) -> dict[str, object]:
                res = orig_prep(params)
                agent_mcs_holder[0] = str(res["agent_mcs_level"])
                relay_mcs_holder[:] = [str(m) for m in res["relay_mcs_levels"]]  # type: ignore[union-attr]
                return res

            sup.op_prepare_session = cap_prep  # type: ignore[method-assign]
            return sup

        sup1 = make_sup()
        err1: list[str] = []
        p1_box: list[_PipePopen] = []

        def open_ctrl1(_self):
            p = _PipePopen(sup1)
            p1_box.append(p)
            return p

        with (
            mock.patch.object(sess_mod.HardenedSshClient, "run_exec", return_value=mock.MagicMock(returncode=0, stdout=b"{}", stderr=b"")),
            mock.patch.object(sess_mod.HardenedSshClient, "open_control_process", open_ctrl1),
            mock.patch.object(sess_mod.HardenedSshClient, "start_reverse_tunnel", side_effect=SshTransportError("tunnel refused")),
            mock.patch.object(sess_mod, "terminate_process_group", side_effect=lambda p, **_k: p.terminate() if p is not None and hasattr(p, "terminate") else None),
        ):
            rc1 = run_remote_session(
                RemoteLaunchIntent(None, "retry1", "launch"),
                script_dir=self.root,
                config_dir=self.cfg_dir,
                state_dir=self.state_dir,
                sandbox_root=self.sb_dir,
                home=self.home,
                err_write=err1.append,
                adapters=adapters,
                provider_config=cfg,
                terminal=_FakeTerminal(),
                env={"SSH_AUTH_SOCK": str(self.agent_sock)},
                deps=sess_mod.RemoteSessionDeps(
                    ssh_keygen_bin=str(self.fake_keygen),
                    ssh_add_bin=str(self.fake_ssh_add),
                    ip_resolver=lambda _h: "10.20.30.40",
                    bundle_builder=lambda _s: self.fake_bundle,
                    preflight_runner=lambda _ssh, _b: self.fake_pf,
                ),
            )
        if p1_box:
            p1_box[0].wait(timeout=2.0)
        self.assertEqual(rc1, 1)
        self.assertTrue(sup1.retired)
        self.assertEqual(sim_pm.active_pods, {})
        self.assertEqual((prev_ws / "keep.txt").read_text(encoding="utf-8"), "prior-session")
        self.assertEqual(read_local_session_records(self.state_dir, "default", sandbox_root=self.sb_dir), {})

    def test_real_pty_sigwinch_and_signals_cleanup_before_and_during_attach(self) -> None:
        """Real PTY tests: SIGWINCH reaches attach child; INT/TERM/HUP complete cleanup with zero stray children."""
        repo_root = Path(__file__).resolve().parents[1]
        launcher_src = (repo_root / "oc-sandbox").read_text(encoding="utf-8")
        idx_start = launcher_src.index("  exec {terminal_in}<&0 {terminal_out}>&1\n  coproc OC_REMOTE_SESSION {")
        idx_end = launcher_src.index("\n}\n", idx_start)
        launcher_body = launcher_src[idx_start:idx_end]
        pty_dir = self.root / "pty-test"
        pty_dir.mkdir(mode=0o700)

        def _proc_alive(pid: int) -> bool:
            try:
                stat_txt = Path(f"/proc/{pid}/stat").read_text(encoding="ascii")
                return stat_txt.rsplit(")", 1)[1].split()[0] != "Z"
            except OSError:
                return False

        # 1) SIGWINCH reaches attach child started via _spawn_attach_process (same process group, no start_new_session)
        winch_log = pty_dir / "winch.log"
        winch_child = _write_exec(
            pty_dir / "fake-ssh-winch",
            f"#!{sys.executable}\n"
            "import os, signal, sys, time\n"
            f"log = open({str(winch_log)!r}, 'a', buffering=1)\n"
            "signal.signal(signal.SIGWINCH, lambda *_: log.write(f'WINCH {os.get_terminal_size(0).lines}x{os.get_terminal_size(0).columns}\\n'))\n"
            "log.write('READY\\n')\n"
            "time.sleep(3)\n",
        )
        winch_driver = _write_exec(
            pty_dir / "winch-driver.py",
            f"import sys\nsys.path.insert(0, {str(repo_root)!r})\n"
            "from pathlib import Path\n"
            "from oc_remote.config import RemoteProfile\n"
            "from oc_remote.ssh import ManagedAgent\n"
            "from oc_remote.session import _spawn_attach_process\n"
            f"prof = RemoteProfile('default', Path({str(self.env_file)!r}), 'dev', 'remote.example.test', 22, Path({str(self.kh_file)!r}), '/usr/bin/podman', 'env', None, None)\n"
            f"ag = ManagedAgent(Path({str(self.agent_sock)!r}), 'env', None)\n"
            f"p = _spawn_attach_process(prof, '10.0.0.1', ag, home=Path({str(self.home)!r}), bundle_hash={'d' * 64!r}, subcmd='attach-tui', target_id={'a' * 32!r}, ssh_bin={str(winch_child)!r})\n"
            "p.wait()\n",
        )
        pid_w, fd_w = pty.fork()
        if pid_w == 0:
            os.execv(sys.executable, [sys.executable, "-IB", str(winch_driver)])
        try:
            deadline = time.monotonic() + 3.0
            while time.monotonic() < deadline and (not winch_log.exists() or "READY" not in winch_log.read_text(encoding="utf-8")):
                time.sleep(0.05)
            fcntl.ioctl(fd_w, termios.TIOCSWINSZ, struct.pack("HHHH", 50, 132, 0, 0))
            deadline = time.monotonic() + 2.0
            while time.monotonic() < deadline and "WINCH" not in winch_log.read_text(encoding="utf-8"):
                time.sleep(0.05)
            self.assertIn("WINCH 50x132", winch_log.read_text(encoding="utf-8"))
        finally:
            os.close(fd_w)
            os.waitpid(pid_w, 0)

        # 2) INT, TERM, and HUP through real launcher run_remote_mode + real _RemoteSignalGuard, before and during attach
        child_sleeper = _write_exec(
            pty_dir / "child-sleeper.py",
            f"#!{sys.executable}\nimport time\nwhile True:\n    time.sleep(0.05)\n",
        )
        sup_script = _write_exec(
            pty_dir / "real-sup.py",
            f"#!{sys.executable}\n"
            f"import os, signal, subprocess, sys, time\nsys.path.insert(0, {str(repo_root)!r})\n"
            "from oc_remote.session import _RemoteSignalGuard\n"
            "from oc_remote.ssh import terminate_process_group\n"
            "log_path, phase = sys.argv[1], sys.argv[2]\n"
            "def log(msg): open(log_path, 'a', encoding='utf-8').write(msg + '\\n')\n"
            "ctrl_c = subprocess.Popen([sys.executable, '-IB', sys.argv[3]], start_new_session=True)\n"
            "tun_c = subprocess.Popen([sys.executable, '-IB', sys.argv[3]], start_new_session=True)\n"
            "att_c = subprocess.Popen([sys.executable, '-IB', sys.argv[3]]) if phase == 'during' else None\n"
            "log(f'PIDS sup={os.getpid()} ctrl={ctrl_c.pid} tun={tun_c.pid} att={att_c.pid if att_c else 0}')\n"
            "rc = 0\n"
            "with _RemoteSignalGuard() as sg:\n"
            "    try:\n"
            "        log('READY')\n"
            "        time.sleep(10)\n"
            "    except KeyboardInterrupt:\n"
            "        if sg.stop_signal is None:\n"
            "            raise\n"
            "        rc = 128 + sg.stop_signal\n"
            "        log(f'STOP {sg.stop_signal}')\n"
            "    finally:\n"
            "        sg.begin_cleanup()\n"
            "        log('REVOKE')\n"
            "        for _ in range(4): time.sleep(0.05)\n"
            "        if att_c is not None: terminate_process_group(att_c, grace_s=0.5)\n"
            "        terminate_process_group(tun_c, grace_s=0.5)\n"
            "        terminate_process_group(ctrl_c, grace_s=0.5)\n"
            "        log('CLEANUP_DONE')\n"
            "sys.exit(rc)\n",
        )
        for phase in ("before", "during"):
            for sig_name in ("INT", "TERM", "HUP"):
                log_f = pty_dir / f"sig-{phase}-{sig_name}.log"
                log_f.write_text("", encoding="utf-8")
                patched_body = launcher_body.replace(
                    'exec /usr/bin/env -i HOME="$HOME" TERM="${TERM:-xterm-256color}" PATH=/usr/bin:/bin \\\n'
                    '      SSH_AUTH_SOCK="${SSH_AUTH_SOCK:-}" \\\n'
                    '      /usr/bin/python3 -IB "$helper" --remote-session "$session_host" \\',
                    f'exec {sys.executable} -IB {sup_script} {log_f} {phase} {child_sleeper} \\',
                )
                sh_f = _write_exec(
                    pty_dir / f"launch-{phase}-{sig_name}.sh",
                    "#!/usr/bin/bash\nset -euo pipefail\nSCRIPT_DIR=/\nremote_intent=x\n"
                    "run(){ local terminal_in terminal_out remote_pid remote_rfd remote_wfd rc=0\n"
                    + patched_body
                    + "\n}\nrun\n",
                )
                pid_s, fd_s = pty.fork()
                if pid_s == 0:
                    for rst in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
                        signal.signal(rst, signal.SIG_DFL)
                    os.execv("/usr/bin/bash", ["bash", str(sh_f)])
                closed_fd = False
                try:
                    deadline = time.monotonic() + 3.0
                    while time.monotonic() < deadline and "READY" not in log_f.read_text(encoding="utf-8"):
                        time.sleep(0.05)
                    txt = log_f.read_text(encoding="utf-8")
                    self.assertIn("READY", txt)
                    pids_line = next(ln for ln in txt.splitlines() if ln.startswith("PIDS "))
                    pid_map = {k: int(v) for k, v in (tok.split("=") for tok in pids_line.split()[1:])}
                    if sig_name == "INT":
                        os.write(fd_s, b"\x03")
                        time.sleep(0.05)
                        os.write(fd_s, b"\x03")
                        expected_rc = 130
                    elif sig_name == "TERM":
                        assert type(pid_s) is int and pid_s > 1 and pid_s != os.getpid()
                        _REAL_OS_KILL(pid_s, signal.SIGTERM)
                        time.sleep(0.05)
                        _REAL_OS_KILL(pid_s, signal.SIGTERM)
                        expected_rc = 143
                    else:
                        os.close(fd_s)
                        closed_fd = True
                        expected_rc = 129
                    _, status = os.waitpid(pid_s, 0)
                    exit_code = os.waitstatus_to_exitcode(status)
                    self.assertEqual(exit_code, expected_rc, f"{phase}/{sig_name}: {log_f.read_text(encoding='utf-8')}")
                    final_log = log_f.read_text(encoding="utf-8").splitlines()
                    self.assertEqual(final_log.count(f"STOP {expected_rc - 128}"), 1)
                    self.assertEqual(final_log.count("REVOKE"), 1)
                    self.assertEqual(final_log.count("CLEANUP_DONE"), 1)
                    self.assertLess(final_log.index("REVOKE"), final_log.index("CLEANUP_DONE"))
                    for role, child_pid in pid_map.items():
                        if child_pid > 0:
                            self.assertFalse(_proc_alive(child_pid), f"{phase}/{sig_name} left {role} pid={child_pid} alive")
                finally:
                    if not closed_fd:
                        os.close(fd_s)

    def _make_claude_bundle(self, shim_bytes: bytes) -> RemoteBundle:
        import tarfile as _tarfile

        buf = io.BytesIO()
        with _tarfile.open(fileobj=buf, mode="w:") as tf:
            info = _tarfile.TarInfo("oc_claude/t2c_shim.py")
            info.size = len(shim_bytes)
            info.mode = 0o500
            tf.addfile(info, io.BytesIO(shim_bytes))
        return RemoteBundle(
            bundle_hash=_BUNDLE_HASH,
            tar_bytes=buf.getvalue(),
            manifest_sha256=_BUNDLE_HASH,
            build_context_hashes={},
        )

    def _make_real_claude_adapter(
        self,
        *,
        work_dir: Path,
        labels: Sequence[str] = ("work",),
        runner_factory=None,
        allow_closed_live_route_for_testing: bool = True,
    ):
        from oc_claude import t2c_launch, t2c_pin, t2c_session_adapter
        from oc_providers.ordinary_holds import OrdinaryHoldStore, derive_keyed_account_key

        work_dir.mkdir(parents=True, mode=0o700, exist_ok=True)
        os.chmod(work_dir, 0o700)
        cfg_root = work_dir / "cfg"
        sbox_root = work_dir / "sbox"
        state_parent = Path(tempfile.mkdtemp(prefix="oc-cs-"))
        self._stack.callback(shutil.rmtree, str(state_parent), True)
        state_root = state_parent / "claude"
        home_dir = work_dir / "home"
        for d in (cfg_root, sbox_root, state_parent, state_root, state_root / "holds", state_root / "profiles", home_dir):
            d.mkdir(parents=True, mode=0o700, exist_ok=True)
            os.chmod(d, 0o700)
        store = OrdinaryHoldStore(state_root / "holds", "claude", require_scope_key=True, sandbox_root=sbox_root)
        skey = store.load_or_create_scope_key()
        snaps = {}
        for lbl in labels:
            pdir = state_root / "profiles" / lbl
            cd, inst_root = pdir / "cfg", pdir / "inst"
            for folder in (pdir, cd, inst_root):
                folder.mkdir(mode=0o700)
            exe = inst_root / "claude"
            exe.write_text("#!/bin/sh\nexit 0\n", encoding="ascii")
            exe.chmod(0o700)
            digest = t2c_pin.compute_tree_digest(inst_root)
            pin = t2c_pin.ClaudeBinaryPin(t2c_launch.PINNED_SDK_VERSION, "2.1.257", digest, "claude")
            ak = derive_keyed_account_key("claude", skey, f"acct-{lbl}".encode("ascii"))
            from oc_claude import t2c_profiles as _t2c_prof
            _t2c_prof.write_billing_attestation(
                pdir,
                _t2c_prof.prompt_billing_attestation(
                    label=lbl, account_hold_key=ak, prompt_fn=lambda _p: "y", ttl_days=30,
                ),
                sandbox_root=sbox_root,
            )
            snaps[lbl] = t2c_session_adapter.ClaudeProfileSnapshot(
                label=lbl,
                account_hold_key=ak,
                install_root=inst_root,
                binary_pin=pin,
                observed_claude_version="2.1.257",
                models=("claude-sonnet-4-6",),
                config_dir=cd,
            )
        ad = t2c_session_adapter.ClaudeT2cSessionAdapter(
            config_root=cfg_root,
            sandbox_root=sbox_root,
            state_root=state_root,
            home_dir=home_dir,
            profile_loader=lambda: dict(snaps),
            runner_factory=runner_factory,
            version_probe_fn=lambda r, p: (p.claude_version, t2c_pin.compute_tree_digest(r)),
            scan_credentials=False,
            allow_closed_live_route_for_testing=allow_closed_live_route_for_testing,
        )
        return ad, snaps, store

    def test_rc2_offline_first_live_route_disclosure_lock_order_and_prepared_grant_refusal(self):
        from oc_claude import t2c_session_adapter
        from oc_providers.contracts import ProviderIntegrityError
        from oc_providers.ordinary_holds import OrdinaryHoldRecord

        # 1. _resolve_remote_adapters(None) configures ClaudeT2cSessionAdapter with placement="remote"
        with mock.patch("oc_openai.live.make_backend", return_value=object()):
            default_ads = sess_mod._resolve_active_adapters(None)
        self.assertIsInstance(default_ads["claude"], t2c_session_adapter.ClaudeT2cSessionAdapter)
        self.assertEqual(default_ads["claude"]._placement, "remote")
        self.assertFalse(default_ads["claude"]._allow_closed_live_route_for_testing)

        # 1b. With LIVE_ROUTE_OPEN = False, a ready Claude profile MUST omit Claude quietly on unfiltered `--remote`
        #     (0 disclosure, 0 DNS/SSH) and refuse `--remote --provider claude[/work]` offline (0 DNS/SSH)!
        ad_prod_closed, _, _ = self._make_real_claude_adapter(
            work_dir=self.root / "live-closed-remote",
            allow_closed_live_route_for_testing=False,
        )
        oa = _FakeProviderAdapter("openai", {"main": ("Main GPT", ("gpt-5.4",))})
        cfg_both = ProviderConfig(
            instances=(
                ProviderInstanceSpec(kind="openai", label="main", enabled=True, auth_mode="subscription"),
                ProviderInstanceSpec(kind="claude", label="work", enabled=True, auth_mode="subscription"),
            ),
            launch=LaunchDefaults(mini=False),
            provider_defaults={},
        )
        term_closed = _FakeTerminal()
        active_closed = sess_mod._resolve_remote_adapters({"openai": oa, "claude": ad_prod_closed})
        plan_closed, _, _, _, routes_closed = sess_mod._plan_remote_slots(
            intent=RemoteLaunchIntent(None, "dev1", "launch"),
            instance="dev1",
            config_dir=self.cfg_dir,
            adapters=active_closed,
            provider_config=cfg_both,
            terminal=term_closed,
        )
        self.assertEqual([i.spec.scoped_id for i in plan_closed.admitted], ["openai--main"])
        self.assertIsNone(routes_closed)
        self.assertFalse(any("Remote Claude custody disclosure" in line for line in term_closed.messages))
        self.assertFalse(any("not available in a remote sandbox" in line for line in term_closed.messages))
        dns_hits = [0]
        for filt in ("claude", "claude/work"):
            closed_errs: list[str] = []
            rc_closed = run_remote_session(
                RemoteLaunchIntent(None, "dev1", "launch", provider_filter=filt),
                script_dir=self.root,
                config_dir=self.cfg_dir,
                state_dir=self.state_dir,
                sandbox_root=self.sb_dir,
                home=self.home,
                err_write=closed_errs.append,
                adapters={"openai": oa, "claude": ad_prod_closed},
                provider_config=cfg_both,
                terminal=_FakeTerminal(),
                deps=sess_mod.RemoteSessionDeps(
                    ip_resolver=lambda _h: (dns_hits.__setitem__(0, dns_hits[0] + 1), "10.0.0.1")[1],
                    ssh_keygen_bin=str(self.fake_keygen),
                    ssh_add_bin=str(self.fake_ssh_add),
                ),
            )
            self.assertEqual(rc_closed, 1)
            self.assertEqual(dns_hits[0], 0)
            self.assertTrue(closed_errs)

        # 2. HELD Claude profile surfaces `oc-sandbox claude recover-hold work` OFFLINE (0 DNS/SSH)
        ad_held, snaps_held, store_held = self._make_real_claude_adapter(
            work_dir=self.root / "remote-held",
        )
        store_held.settle_pending_send(
            snaps_held["work"].account_hold_key,
            operation_id="op-held-1",
            settlement_outcome="uncertain_charged",
            hold_on_ambiguity=True,
            hold_record=OrdinaryHoldRecord(
                provider="claude",
                account_key=snaps_held["work"].account_hold_key,
                reason="ambiguous_send_hold",
                created_at_unix=1,
                launch_id="launch-1",
                slot_live_id="slot-1",
                operation_id="op-held-1",
                model="claude-sonnet-4-6",
                worst_case_input=100,
                worst_case_output=100,
                worst_case_units=200,
                observed_input=None,
                observed_output=None,
                consecutive_missing_usage=1,
            ),
        )
        errs_held: list[str] = []
        rc_held = run_remote_session(
            RemoteLaunchIntent(None, "dev1", "launch", provider_filter="claude/work"),
            script_dir=self.root,
            config_dir=self.cfg_dir,
            state_dir=self.state_dir,
            sandbox_root=self.sb_dir,
            home=self.home,
            err_write=errs_held.append,
            adapters={"claude": ad_held},
            provider_config=ProviderConfig(
                instances=(ProviderInstanceSpec(kind="claude", label="work", enabled=True, auth_mode="subscription"),),
                launch=LaunchDefaults(mini=False),
                provider_defaults={},
            ),
            terminal=_FakeTerminal(),
            deps=sess_mod.RemoteSessionDeps(
                ip_resolver=lambda _h: (dns_hits.__setitem__(0, dns_hits[0] + 1), "10.0.0.1")[1],
                ssh_keygen_bin=str(self.fake_keygen),
                ssh_add_bin=str(self.fake_ssh_add),
            ),
        )
        self.assertEqual(rc_held, 1)
        self.assertEqual(dns_hits[0], 0)
        self.assertIn("oc-sandbox claude recover-hold work", errs_held[0])

        # 2b. Missing billing attestation refuses `--remote --provider claude/work` OFFLINE (0 DNS/SSH)
        ad_nobill, _, _ = self._make_real_claude_adapter(work_dir=self.root / "remote-nobill")
        (ad_nobill._state_root / "profiles" / "work" / "billing-attestation.json").unlink()
        errs_nobill: list[str] = []
        rc_nobill = run_remote_session(
            RemoteLaunchIntent(None, "dev1", "launch", provider_filter="claude/work"),
            script_dir=self.root,
            config_dir=self.cfg_dir,
            state_dir=self.state_dir,
            sandbox_root=self.sb_dir,
            home=self.home,
            err_write=errs_nobill.append,
            adapters={"claude": ad_nobill},
            provider_config=ProviderConfig(
                instances=(ProviderInstanceSpec(kind="claude", label="work", enabled=True, auth_mode="subscription"),),
                launch=LaunchDefaults(mini=False),
                provider_defaults={},
            ),
            terminal=_FakeTerminal(),
            deps=sess_mod.RemoteSessionDeps(
                ip_resolver=lambda _h: (dns_hits.__setitem__(0, dns_hits[0] + 1), "10.0.0.1")[1],
                ssh_keygen_bin=str(self.fake_keygen),
                ssh_add_bin=str(self.fake_ssh_add),
            ),
        )
        self.assertEqual(rc_nobill, 1)
        self.assertEqual(dns_hits[0], 0)
        self.assertIn("oc-sandbox claude attest-billing work", errs_nobill[0])

        # 4. --provider openai with READY Claude emits NO disclosure & mounts zero Claude paths
        ad_ready, _, _ = self._make_real_claude_adapter(
            work_dir=self.root / "remote-ready",
        )
        term_oa = _FakeTerminal()
        active_ready = sess_mod._resolve_remote_adapters({"openai": oa, "claude": ad_ready})
        plan_oa, _, _, _, routes_oa = sess_mod._plan_remote_slots(
            intent=RemoteLaunchIntent(None, "dev1", "launch", provider_filter="openai"),
            instance="dev1",
            config_dir=self.cfg_dir,
            adapters=active_ready,
            provider_config=cfg_both,
            terminal=term_oa,
        )
        self.assertEqual([i.spec.scoped_id for i in plan_oa.admitted], ["openai--main"])
        self.assertIsNone(routes_oa)
        self.assertFalse(any("Remote Claude custody disclosure" in line for line in term_oa.messages))

        # 5. Failed SSH preflight NEVER calls open_slot (0 live-slot locks acquired)
        open_calls = [0]
        orig_open = ad_ready.open_slot

        def _counting_open(*a, **k):
            open_calls[0] += 1
            return orig_open(*a, **k)

        ad_ready_rem = ad_ready.for_remote_placement()
        ad_ready_rem.open_slot = _counting_open  # type: ignore[method-assign]
        errs_pf_fail: list[str] = []
        rc_pf_fail = run_remote_session(
            RemoteLaunchIntent(None, "dev1", "launch", provider_filter="claude/work"),
            script_dir=self.root,
            config_dir=self.cfg_dir,
            state_dir=self.state_dir,
            sandbox_root=self.sb_dir,
            home=self.home,
            err_write=errs_pf_fail.append,
            adapters={"claude": ad_ready_rem},
            provider_config=ProviderConfig(
                instances=(ProviderInstanceSpec(kind="claude", label="work", enabled=True, auth_mode="subscription"),),
                launch=LaunchDefaults(mini=False),
                provider_defaults={},
            ),
            terminal=_FakeTerminal(),
            env={"SSH_AUTH_SOCK": str(self.agent_sock)},
            deps=sess_mod.RemoteSessionDeps(
                ip_resolver=lambda _h: "10.0.0.5",
                ssh_keygen_bin=str(self.fake_keygen),
                ssh_add_bin=str(self.fake_ssh_add),
                bundle_builder=lambda _r: self.fake_bundle,
                preflight_runner=lambda _s, _b: (_ for _ in ()).throw(PreflightError("ssh_fail", "SSH preflight failed")),
                claude_preflight_runner=lambda *_a, **_k: None,
            ),
        )
        self.assertEqual(rc_pf_fail, 1)
        self.assertEqual(open_calls[0], 0)
        self.assertIn("SSH preflight failed", errs_pf_fail[0])

        # 6. Adapter with requires_prepared_grant=True is refused offline
        class _PreparedAdapter(_FakeProviderAdapter):
            requires_prepared_grant = True

        prep_ad = _PreparedAdapter("openai", {"main": ("Main GPT", ("gpt-5.4",))})
        errs_prep: list[str] = []
        rc_prep = run_remote_session(
            RemoteLaunchIntent(None, "dev1", "launch"),
            script_dir=self.root,
            config_dir=self.cfg_dir,
            state_dir=self.state_dir,
            sandbox_root=self.sb_dir,
            home=self.home,
            err_write=errs_prep.append,
            adapters={"openai": prep_ad},
            provider_config=ProviderConfig(
                instances=prep_ad.discover_instances(), launch=LaunchDefaults(mini=False), provider_defaults={},
            ),
            terminal=_FakeTerminal(),
            deps=sess_mod.RemoteSessionDeps(
                ip_resolver=lambda _h: (dns_hits.__setitem__(0, dns_hits[0] + 1), "10.0.0.1")[1],
                ssh_keygen_bin=str(self.fake_keygen),
                ssh_add_bin=str(self.fake_ssh_add),
            ),
        )
        self.assertEqual(rc_prep, 1)
        self.assertEqual(dns_hits[0], 0)
        self.assertIn("launch authority", errs_prep[0])

        # 7. Invalid remote cwd refused offline; valid /sandbox and /sandbox/a/b derive cleanly
        self.assertEqual(sess_mod._derive_remote_cwd("/sandbox"), ("", "/sandbox"))
        self.assertEqual(sess_mod._derive_remote_cwd("/sandbox/a/b"), ("a/b", "/sandbox/a/b"))
        for bad_cwd in ("/etc", "/sandbox/../escape"):
            with self.assertRaises(RemoteSessionError) as err_cwd:
                sess_mod._derive_remote_cwd(bad_cwd)
            self.assertEqual(err_cwd.exception.code, "invalid_remote_cwd")

        # 8. _remote_launch_defaults and _slot_budget_kwargs edge cases
        from oc_providers.launch_limits import LaunchBudgetCoordinator
        plain_plan = type("P", (), {"launch": None})()
        defaults = sess_mod._remote_launch_defaults(plain_plan)
        bc = LaunchBudgetCoordinator(
            max_total_requests=defaults.max_total_requests_per_launch,
            max_total_usage_tokens=defaults.max_total_usage_tokens_per_launch,
        )
        item_dummy = type("I", (), {"spec": ProviderInstanceSpec(kind="openai", label="main", enabled=True, auth_mode="subscription")})()
        with mock.patch.object(sess_mod.inspect, "signature", side_effect=ValueError("no sig")):
            self.assertIn("request_budget", sess_mod._slot_budget_kwargs(bc, plain_plan, item_dummy, lambda: None))
        # _configure_remote_claude_context with adapter lacking configure_launch_context is a clean no-op
        sess_mod._configure_remote_claude_context(
            type("P", (), {"admitted": (type("I", (), {"spec": ProviderInstanceSpec(kind="claude", label="w", enabled=True, auth_mode="subscription"), "models": ("claude-sonnet-4-6",)})(),)})(),
            {"claude": object()},  # type: ignore[dict-item]
            {"claude--w": "tok"},
            derived_cwd="/sandbox",
        )
        # _claude_unit_paths_for_plan includes non-claude skip and ClaudeProfileSnapshot install_root/config_dir
        mixed_plan = type(
            "P",
            (),
            {
                "admitted": (
                    type("I", (), {"spec": ProviderInstanceSpec(kind="openai", label="m", enabled=True, auth_mode="subscription"), "handle": None})(),
                    type("I", (), {"spec": ProviderInstanceSpec(kind="claude", label="w", enabled=True, auth_mode="subscription"), "handle": snaps_held["work"]})(),
                    type("I", (), {"spec": ProviderInstanceSpec(kind="claude", label="x", enabled=True, auth_mode="subscription"), "handle": None})(),
                )
            },
        )()
        unit_paths = sess_mod._claude_unit_paths_for_plan(mixed_plan, script_dir=self.root)
        self.assertIn(snaps_held["work"].install_root, unit_paths)
        self.assertIn(snaps_held["work"].config_dir, unit_paths)
        # _RemoteDisclosureTerminal explicitly implements LaunchTerminal methods and emits disclosure once before confirm
        from oc_providers.catalog import LaunchTerminal as _LT
        self.assertIn(_LT, sess_mod._RemoteDisclosureTerminal.__mro__)
        att_base = _FakeTerminal(choice=1, confirm_ok=True, is_attended=True)
        proxy_t = sess_mod._RemoteDisclosureTerminal(att_base, has_claude=lambda: True)
        self.assertIs(proxy_t.attended(), True)
        proxy_t.error("boom")
        self.assertEqual(att_base.errors, ["boom"])
        self.assertEqual(proxy_t.choose("p", ["a", "b"]), 1)
        self.assertEqual(att_base.choices_seen, [("p", ("a", "b"))])
        proxy_t.write("Provider Claude [claude--work]: auth=ok")
        self.assertTrue(proxy_t.confirm("Start interactive session?"))
        self.assertTrue(proxy_t.confirm("Start interactive session?"))
        self.assertEqual(att_base.messages.count(sess_mod._REMOTE_CLAUDE_DISCLOSURE), 1)
        self.assertLess(
            att_base.messages.index(sess_mod._REMOTE_CLAUDE_DISCLOSURE),
            att_base.messages.index("Start interactive session?"),
        )
        unatt_base = _FakeTerminal(choice=None, confirm_ok=False, is_attended=False)
        proxy_unatt = sess_mod._RemoteDisclosureTerminal(unatt_base, has_claude=lambda: False)
        self.assertIs(proxy_unatt.attended(), False)
        self.assertIsNone(proxy_unatt.choose("p", ["a"]))
        self.assertEqual(unatt_base.choices_seen, [("p", ("a",))])
        self.assertFalse(proxy_unatt.confirm("Start interactive session?"))
        self.assertEqual(unatt_base.messages.count(sess_mod._REMOTE_CLAUDE_DISCLOSURE), 0)
        self.assertFalse(hasattr(proxy_t, "unexpected_attr"))

        # Declined Claude exposure hold must NOT emit remote Claude custody disclosure when only OpenAI is admitted
        from oc_providers.config import LaunchDefaults as _LD, ProviderConfig as _PC
        from oc_providers.contracts import ExposureHoldSummary, InstancePreflight as _IP, ReadinessState as _RS
        class _HoldDeclineTerm:
            def __init__(self) -> None:
                self.lines: list[str] = []
                self.prompts: list[str] = []
            def write(self, msg: str) -> None:
                self.lines.append(msg)
            def confirm(self, prompt: str) -> bool:
                self.prompts.append(prompt)
                return prompt.startswith("Start interactive ")
            def choose(self, _p: str, _o) -> int:
                return 0
        class _StubAd:
            def __init__(self, kind: str, models: tuple[str, ...], hold: ExposureHoldSummary | None = None) -> None:
                self.kind = kind
                self.uses_claude_agent_provider = (kind == "claude")
                self._models = models
                self._hold = hold
            def is_qualified(self, _a: str, _p: str) -> bool:
                return True
            def selection_state(self) -> PersistedSelection:
                return PersistedSelection(SelectionState.UNSET, None)
            def preflight_instance(self, spec: ProviderInstanceSpec) -> _IP:
                return _IP(
                    spec=spec, readiness=_RS.READY, models=self._models,
                    route_policy="full", exposure_hold=self._hold,
                )
            def provider_config_entry(self, preflight, *, port: int, worker_token: str, display_label: str | None = None) -> dict[str, object]:
                lbl = display_label or preflight.spec.label
                rows = model_row_names(preflight, lbl)
                return {
                    "name": expected_provider_display_name(preflight, lbl),
                    "package": "@opencode/ai/providers/openai-compatible/responses",
                    "settings": {"baseURL": f"http://127.0.0.1:{port}/v1", "apiKey": worker_token},
                    "models": {
                        m: {
                            "name": rows[m],
                            "capabilities": {"tools": True, "input": ["text"], "output": ["text"]},
                            "limit": {"context": 128000, "output": 16384},
                        }
                        for m in preflight.models
                    },
                }
        hold_cfg = _PC(
            instances=(
                ProviderInstanceSpec(kind="openai", label="main", enabled=True, auth_mode="subscription"),
                ProviderInstanceSpec(kind="claude", label="work", enabled=True, auth_mode="subscription"),
            ),
            provider_defaults={"openai": "main", "claude": "work"},
            launch=_LD(),
        )
        hold_term = _HoldDeclineTerm()
        hold_plan, _hp, _ht, _hoc, hold_routes = sess_mod._plan_remote_slots(
            intent=RemoteLaunchIntent(remote_name=None, instance="inst-hold", action="launch"),
            instance="inst-hold",
            config_dir=self.root,
            adapters={
                "openai": _StubAd("openai", ("gpt-5.4",)),
                "claude": _StubAd(
                    "claude",
                    ("claude-sonnet-4-6",),
                    hold=ExposureHoldSummary(scope_id="claude--work", file_count=1, unsettled_count=1, digest="a" * 64),
                ),
            },
            provider_config=hold_cfg,
            terminal=hold_term,
        )
        self.assertEqual([i.spec.scoped_id for i in hold_plan.admitted], ["openai--main"])
        self.assertIsNone(hold_routes)
        self.assertTrue(any(p.startswith("Start interactive ") for p in hold_term.prompts))
        self.assertFalse(any("Remote Claude custody disclosure" in line for line in hold_term.lines))

    def test_rc2_workstation_claude_preflight_host_and_devbox_hermetic(self):
        pf_root = self.root / "ws-pf"
        pf_root.mkdir(mode=0o700)
        sbox = pf_root / "sbox"
        sbox.mkdir(mode=0o700)
        host_bin = pf_root / "host-bin"
        host_bin.mkdir(mode=0o700)
        import stat as _stat_mod
        from types import SimpleNamespace as _NS
        from oc_claude import t2c_namespace as _t2c_ns

        for name in ("bwrap", "python3"):
            p = host_bin / name
            p.write_text("#!/bin/sh\n", encoding="ascii")
            p.chmod(0o755)
        shared_file = pf_root / "bridge.py"
        shared_file.write_text("# bridge\n", encoding="ascii")
        no_run_host = pf_root / "no-run-host"
        ok_proc = subprocess.CompletedProcess(["systemctl"], 0, stdout=b"Version=257\n", stderr=b"")
        ok_env = lambda: {"XDG_RUNTIME_DIR": "/run/user/1000", "DBUS_SESSION_BUS_ADDRESS": "unix:path=/run/user/1000/bus"}

        # Untrusted non-root /tmp binary MUST refuse without stat overlay!
        with self.assertRaises(RemoteSessionError) as e_untr:
            sess_mod.verify_workstation_claude_preflight(
                [shared_file],
                sandbox_root=sbox,
                bus_env_fn=ok_env,
                run_cmd=lambda *_a, **_k: ok_proc,
                run_host_root=no_run_host,
                host_bin_dir=host_bin,
            )
        self.assertEqual(e_untr.exception.code, "claude_host_binary_untrusted")

        _anc_inos = {(os.stat(a).st_dev, os.stat(a).st_ino) for a in (pf_root.resolve(), *pf_root.resolve().parents)}
        _real_fstat = os.fstat
        _real_lstat = os.lstat

        def _rs_overlay(uid_map=0):
            def _m(st):
                if (st.st_dev, st.st_ino) in _anc_inos:
                    return _NS(st_mode=_stat_mod.S_IFDIR | 0o755, st_uid=uid_map, st_dev=st.st_dev, st_ino=st.st_ino)
                return _NS(st_mode=st.st_mode, st_uid=uid_map, st_dev=st.st_dev, st_ino=st.st_ino)

            return (
                mock.patch.object(_t2c_ns.os, "fstat", side_effect=lambda fd: _m(_real_fstat(fd))),
                mock.patch.object(_t2c_ns.os, "lstat", side_effect=lambda p, dir_fd=None: _m(_real_lstat(p) if dir_fd is None else _real_lstat(p, dir_fd=dir_fd))),
            )

        _p1, _p2 = _rs_overlay(uid_map=0)
        with _p1, _p2:
            # 1. Native host happy path
            sess_mod.verify_workstation_claude_preflight(
                [shared_file],
                sandbox_root=sbox,
                bus_env_fn=ok_env,
                run_cmd=lambda *_a, **_k: ok_proc,
                run_host_root=no_run_host,
                host_bin_dir=host_bin,
            )

            # 2. Systemd bus failures (bus_env raises, non-zero exit, missing Version=)
            with self.assertRaises(RemoteSessionError) as e_bus1:
                sess_mod.verify_workstation_claude_preflight(
                    [shared_file], sandbox_root=sbox,
                    bus_env_fn=lambda: (_ for _ in ()).throw(ValueError("bad_runtime")),
                    run_cmd=lambda *_a, **_k: ok_proc, run_host_root=no_run_host, host_bin_dir=host_bin,
                )
            self.assertEqual(e_bus1.exception.code, "claude_systemd_bus_unavailable")
            with self.assertRaises(RemoteSessionError) as e_bus2:
                sess_mod.verify_workstation_claude_preflight(
                    [shared_file], sandbox_root=sbox, bus_env_fn=ok_env,
                    run_cmd=lambda *_a, **_k: subprocess.CompletedProcess(["systemctl"], 1, stdout=b"", stderr=b"err"),
                    run_host_root=no_run_host, host_bin_dir=host_bin,
                )
            self.assertEqual(e_bus2.exception.code, "claude_systemd_bus_unavailable")

            # 3. Missing or non-executable host binaries
            (host_bin / "bwrap").chmod(0o644)
            with self.assertRaises(RemoteSessionError) as e_bin1:
                sess_mod.verify_workstation_claude_preflight(
                    [shared_file], sandbox_root=sbox, bus_env_fn=ok_env,
                    run_cmd=lambda *_a, **_k: ok_proc, run_host_root=no_run_host, host_bin_dir=host_bin,
                )
            self.assertEqual(e_bin1.exception.code, "claude_host_binary_missing")
            (host_bin / "bwrap").unlink()
            with self.assertRaises(RemoteSessionError) as e_bin2:
                sess_mod.verify_workstation_claude_preflight(
                    [shared_file], sandbox_root=sbox, bus_env_fn=ok_env,
                    run_cmd=lambda *_a, **_k: ok_proc, run_host_root=no_run_host, host_bin_dir=host_bin,
                )
            self.assertEqual(e_bin2.exception.code, "claude_host_binary_missing")
            (host_bin / "bwrap").write_text("#!/bin/sh\n", encoding="ascii")
            (host_bin / "bwrap").chmod(0o755)

            # 4. Path custody checks: relative, symlink, missing, inside sandbox, unopenable
            for bad_p, exp_code in (
                (Path("relative/path"), "claude_path_not_host_shared"),
                (pf_root / "missing-file", "claude_path_not_host_shared"),
                (sbox / "inside.py", "claude_path_inside_sandbox"),
            ):
                if exp_code == "claude_path_inside_sandbox":
                    bad_p.write_text("x", encoding="ascii")
                with self.assertRaises(RemoteSessionError) as e_p:
                    sess_mod.verify_workstation_claude_preflight(
                        [bad_p], sandbox_root=sbox, bus_env_fn=ok_env,
                        run_cmd=lambda *_a, **_k: ok_proc, run_host_root=no_run_host, host_bin_dir=host_bin,
                    )
                self.assertEqual(e_p.exception.code, exp_code)
            with mock.patch.object(sess_mod, "_open_path_nofollow_stat", return_value=None):
                with self.assertRaises(RemoteSessionError) as e_stat:
                    sess_mod.verify_workstation_claude_preflight(
                        [shared_file], sandbox_root=sbox, bus_env_fn=ok_env,
                        run_cmd=lambda *_a, **_k: ok_proc, run_host_root=no_run_host, host_bin_dir=host_bin,
                    )
                self.assertEqual(e_stat.exception.code, "claude_path_not_host_shared")
            self.assertIsNone(sess_mod._open_path_nofollow_stat(pf_root / "does-not-exist"))

        # 5. Devbox / container mode (/run/host real dir): canonical (st_dev, st_ino) + mountinfo provenance
        run_host = pf_root / "run-host"
        (run_host / "usr" / "bin").mkdir(parents=True, mode=0o755)
        for name in ("bwrap", "python3"):
            hb = run_host / "usr" / "bin" / name
            hb.write_text("#!/bin/sh\n", encoding="ascii")
            hb.chmod(0o755)
        twin = run_host / shared_file.resolve().relative_to("/")
        twin.parent.mkdir(parents=True, mode=0o700)
        os.link(shared_file, twin)  # exact same (st_dev, st_ino) as host-shared file!
        mi = pf_root / "mountinfo"
        resolved_parent = str(shared_file.resolve().parent)
        mi.write_text(
            "badline_no_sep\n"
            "1 2 3 - ext4 /dev/null rw\n"
            "1 0 0:1 / / rw - overlay overlay rw\n"
            f"2 1 0:2 / {resolved_parent} rw - btrfs /dev/sda rw\n"
            "3 1 0:3 / /mnt/with\\040space rw - ext4 /dev/sdb rw\n",
            encoding="utf-8",
        )
        _p3, _p4 = _rs_overlay(uid_map=65534)
        with _p3, _p4:
            # Happy devbox path (matching (st_dev, st_ino) + non-overlay mount)
            sess_mod.verify_workstation_claude_preflight(
                [shared_file],
                sandbox_root=sbox,
                bus_env_fn=ok_env,
                run_cmd=lambda *_a, **_k: ok_proc,
                run_host_root=run_host,
                mountinfo_path=mi,
            )
            # Unmatched mountinfo returns None cleanly
            self.assertIsNone(sess_mod._mount_fstype_for(Path("/unmatched/x"), (("/other", "btrfs"),)))
            # Missing mountinfo fails closed
            with self.assertRaises(RemoteSessionError) as e_mi:
                sess_mod.verify_workstation_claude_preflight(
                    [shared_file], sandbox_root=sbox, bus_env_fn=ok_env,
                    run_cmd=lambda *_a, **_k: ok_proc, run_host_root=run_host, mountinfo_path=pf_root / "no-mi",
                )
            self.assertEqual(e_mi.exception.code, "claude_path_not_host_shared")
            # Container-private overlay mount fails closed
            mi_ov = pf_root / "mountinfo-ov"
            mi_ov.write_text("1 0 0:1 / / rw - overlay overlay rw\n", encoding="utf-8")
            with self.assertRaises(RemoteSessionError) as e_ov:
                sess_mod.verify_workstation_claude_preflight(
                    [shared_file], sandbox_root=sbox, bus_env_fn=ok_env,
                    run_cmd=lambda *_a, **_k: ok_proc, run_host_root=run_host, mountinfo_path=mi_ov,
                )
            self.assertEqual(e_ov.exception.code, "claude_path_not_host_shared")
            # Identical mountpoint over-mount uses the latest (active) entry, not earlier shadowed entry
            mi_overmount = pf_root / "mountinfo-overmount"
            mi_overmount.write_text(
                "1 0 0:1 / / rw - ext4 /dev/sda rw\n"
                f"2 1 0:2 / {resolved_parent} rw - btrfs /dev/sda rw\n"
                f"3 2 0:3 / {resolved_parent} rw - overlay overlay rw\n",
                encoding="utf-8",
            )
            with self.assertRaises(RemoteSessionError) as e_over:
                sess_mod.verify_workstation_claude_preflight(
                    [shared_file], sandbox_root=sbox, bus_env_fn=ok_env,
                    run_cmd=lambda *_a, **_k: ok_proc, run_host_root=run_host, mountinfo_path=mi_overmount,
                )
            self.assertEqual(e_over.exception.code, "claude_path_not_host_shared")
            # Different inode at /run/host twin fails closed
            twin.unlink()
            twin.write_text("# different inode\n", encoding="ascii")
            with self.assertRaises(RemoteSessionError) as e_ino:
                sess_mod.verify_workstation_claude_preflight(
                    [shared_file], sandbox_root=sbox, bus_env_fn=ok_env,
                    run_cmd=lambda *_a, **_k: ok_proc, run_host_root=run_host, mountinfo_path=mi,
                )
            self.assertEqual(e_ino.exception.code, "claude_path_not_host_shared")
            # Symlink at /run/host twin fails closed
            twin.unlink()
            twin.symlink_to(shared_file)
            with self.assertRaises(RemoteSessionError) as e_tsym:
                sess_mod.verify_workstation_claude_preflight(
                    [shared_file], sandbox_root=sbox, bus_env_fn=ok_env,
                    run_cmd=lambda *_a, **_k: ok_proc, run_host_root=run_host, mountinfo_path=mi,
                )
            self.assertEqual(e_tsym.exception.code, "claude_path_not_host_shared")

    def test_rc2_phase_a_cmd_phase_c_claude_mounts_env_attestation_and_bundle_shim(self):
        import hashlib as _hashlib
        import tarfile as _tarfile

        # Phase A relay_kinds + Config.Cmd verification
        ok_http = _valid_relay_inspect(_IMG_RELAY, "/s", "s0:c1,c2", relay_script="/source/session_relay.py")
        ok_t2c = _valid_relay_inspect(_IMG_RELAY, "/s", "s0:c3,c4", relay_script="/source/t2c_relay.py")
        # Phase A without relay_kinds (optional backwards-compatible path) + with relay_kinds
        verify_relays_prestart(
            {"pod": {"InfraConfig": {"PortBindings": {}}}, "relays": [{"index": 0, "inspect": ok_http}]},
            relay_image_id=_IMG_RELAY,
            seccomp_path="/s",
            relay_mcs_levels=["s0:c1,c2"],
        )
        verify_relays_prestart(
            {"pod": {"InfraConfig": {"PortBindings": {}}}, "relays": [{"index": 0, "inspect": ok_http}, {"index": 1, "inspect": ok_t2c}]},
            relay_image_id=_IMG_RELAY,
            seccomp_path="/s",
            relay_mcs_levels=["s0:c1,c2", "s0:c3,c4"],
            relay_kinds=["http", "claude_t2c"],
        )
        # Wrong relay_kinds count
        with self.assertRaises(RemoteSessionError):
            verify_relays_prestart(
                {"pod": {"InfraConfig": {"PortBindings": {}}}, "relays": [{"index": 0, "inspect": ok_http}]},
                relay_image_id=_IMG_RELAY, seccomp_path="/s", relay_mcs_levels=["s0:c1,c2"], relay_kinds=["http", "claude_t2c"],
            )
        # Wrong script for kind (session_relay.py on claude_t2c, t2c_relay.py on http, -I instead of -B)
        for bad_insp, bad_kind in (
            (ok_http, "claude_t2c"),
            (ok_t2c, "http"),
            ({**ok_t2c, "Config": {"User": "0:0", "Cmd": ["python3", "-I", "/source/t2c_relay.py"]}}, "claude_t2c"),
        ):
            with self.assertRaises(RemoteSessionError):
                verify_relays_prestart(
                    {"pod": {"InfraConfig": {"PortBindings": {}}}, "relays": [{"index": 0, "inspect": bad_insp}]},
                    relay_image_id=_IMG_RELAY, seccomp_path="/s", relay_mcs_levels=["s0:c1,c2"], relay_kinds=[bad_kind],
                )

        # Phase C expect_claude=False rejects OPENCODE_CLAUDE_PATH, bad OPENCODE_* overrides, and duplicate/malformed env
        for bad_non_claude_env in (
            ("OPENCODE_CLAUDE_PATH=/run/oc-claude/shim",),
            ("OPENCODE_DISABLE_CLAUDE_CODE=false",),
            ("OPENCODE_CONFIG=/etc/opencode/opencode.json",),  # duplicate OPENCODE_CONFIG
            ("MALFORMED_NO_EQUALS",),
        ):
            with self.assertRaises(RemoteSessionError):
                verify_agent_inspection(
                    {"agent_inspect": _valid_agent_inspect(_IMG_AGENT, "/s", "s0:c1,c2", env_extra=bad_non_claude_env)},
                    agent_image_id=_IMG_AGENT, seccomp_path="/s", agent_mcs_level="s0:c1,c2", expect_claude=False,
                )
        # Phase C expect_claude=True rejects duplicate/conflicting Claude and OPENCODE_* env entries
        for dup_env in (
            ("OPENCODE_CLAUDE_PATH=/sandbox/evil-shim",),
            ("OPENCODE_DISABLE_CLAUDE_CODE=false",),
            ("CLAUDE_CONFIG_DIR=/run/oc-claude/empty-config",),
            ("OPENCODE_CONFIG_PROJECT_DISABLE=false",),
        ):
            with self.assertRaises(RemoteSessionError):
                verify_agent_inspection(
                    {
                        "agent_inspect": _valid_agent_inspect(_IMG_AGENT, "/s", "s0:c1,c2", expect_claude=True, env_extra=dup_env),
                        "claude_empty_config_empty": True,
                        "claude_shim_sha256": _hashlib.sha256(b"#!/usr/bin/env python3\nprint('shim')\n").hexdigest(),
                        "claude_mount_labels": {
                            "/run/oc-claude/shim": "system_u:object_r:container_file_t:s0:c1,c2",
                            "/etc/oc-claude/routes.json": "system_u:object_r:container_file_t:s0:c1,c2",
                            "/run/oc-claude/empty-config": "system_u:object_r:container_file_t:s0:c1,c2",
                        },
                    },
                    agent_image_id=_IMG_AGENT, seccomp_path="/s", agent_mcs_level="s0:c1,c2",
                    expect_claude=True, expected_shim_sha256=_hashlib.sha256(b"#!/usr/bin/env python3\nprint('shim')\n").hexdigest(),
                )

        # Phase C expect_claude=True happy path & negative controls
        shim_bytes = b"#!/usr/bin/env python3\nprint('shim')\n"
        shim_sha = _hashlib.sha256(shim_bytes).hexdigest()
        lbl = "system_u:object_r:container_file_t:s0:c1,c2"
        good_reply = {
            "agent_inspect": _valid_agent_inspect(_IMG_AGENT, "/s", "s0:c1,c2", expect_claude=True),
            "opencode_xdg_valid": True,
            "opencode_xdg_empty": True,
            "claude_empty_config_empty": True,
            "claude_shim_sha256": shim_sha,
            "claude_mount_labels": {
                "/run/oc-claude/shim": lbl,
                "/etc/oc-claude/routes.json": lbl,
                "/run/oc-claude/empty-config": lbl,
            },
        }
        verify_agent_inspection(
            good_reply,
            agent_image_id=_IMG_AGENT,
            seccomp_path="/s",
            agent_mcs_level="s0:c1,c2",
            expect_claude=True,
            expected_shim_sha256=shim_sha,
            relay_mcs_levels=(),
        )
        verify_agent_inspection(
            good_reply,
            agent_image_id=_IMG_AGENT,
            seccomp_path="/s",
            agent_mcs_level="s0:c1,c2",
            expect_claude=True,
            expected_shim_sha256=shim_sha,
            relay_mcs_levels=["s0:c3,c4"],
        )
        # Reject noexec on shim, forbidden CLAUDE_API_KEY, non-empty empty-config, bad sha, missing/bad labels, MCS collision
        bad_shim_noexec = _valid_agent_inspect(_IMG_AGENT, "/s", "s0:c1,c2", expect_claude=True)
        for m in bad_shim_noexec["Mounts"]:  # type: ignore[union-attr]
            if m["Destination"] == "/run/oc-claude/shim":
                m["Options"].append("noexec")
        for bad_rep, bad_relays in (
            ({**good_reply, "agent_inspect": bad_shim_noexec}, ["s0:c3,c4"]),
            ({**good_reply, "agent_inspect": _valid_agent_inspect(_IMG_AGENT, "/s", "s0:c1,c2", expect_claude=True, env_extra=("CLAUDE_API_KEY=sk",))}, ["s0:c3,c4"]),
            ({**good_reply, "claude_empty_config_empty": False}, ["s0:c3,c4"]),
            ({**good_reply, "claude_shim_sha256": "0" * 64}, ["s0:c3,c4"]),
            (good_reply, ["s0:c1,c2"]),
        ):
            with self.assertRaises(RemoteSessionError):
                verify_agent_inspection(
                    bad_rep,
                    agent_image_id=_IMG_AGENT,
                    seccomp_path="/s",
                    agent_mcs_level="s0:c1,c2",
                    expect_claude=True,
                    expected_shim_sha256=shim_sha,
                    relay_mcs_levels=bad_relays,
                )
        good_post = {
            "status": "running",
            "agent_inspect": [_valid_agent_inspect(_IMG_AGENT, "/s", "s0:c1,c2", status="running", pid=6000)],
            "process_label": "system_u:system_r:container_t:s0:c1,c2",
            "opencode_xdg_valid": True,
            "opencode_xdg_empty": True,
            "opencode_xdg_mount_labels": {
                "/etc/opencode-xdg": lbl,
                "/etc/opencode-xdg/opencode": lbl,
                "/etc/opencode-xdg/restore-xdg.sh": lbl,
            },
            "claude_empty_config_empty": True,
            "claude_shim_sha256": shim_sha,
            "claude_mount_labels": dict(good_reply["claude_mount_labels"]),  # type: ignore[arg-type]
        }
        sess_mod.verify_agent_poststart(
            good_post,
            agent_mcs_level="s0:c1,c2",
            expect_claude=True,
            expected_shim_sha256=shim_sha,
            relay_mcs_levels=["s0:c3,c4"],
        )
        for bad_post in (
            {**good_post, "claude_mount_labels": {"/run/oc-claude/shim": lbl}},
            {**good_post, "claude_mount_labels": {**good_reply["claude_mount_labels"], "/run/oc-claude/shim": "bad"}},  # type: ignore[dict-item]
            {**good_post, "opencode_xdg_mount_labels": {"/etc/opencode-xdg": lbl}},
            {**good_post, "process_label": "system_u:system_r:container_t:s0:c9,c9"},
        ):
            with self.assertRaises(RemoteSessionError):
                sess_mod.verify_agent_poststart(
                    bad_post,
                    agent_mcs_level="s0:c1,c2",
                    expect_claude=True,
                    expected_shim_sha256=shim_sha,
                    relay_mcs_levels=["s0:c3,c4"],
                )

        # _bundle_claude_shim_sha256 valid + error branches
        good_b = self._make_claude_bundle(shim_bytes)
        self.assertEqual(sess_mod._bundle_claude_shim_sha256(good_b), shim_sha)
        with self.assertRaises(RemoteSessionError):
            sess_mod._bundle_claude_shim_sha256(self.fake_bundle)
        dir_buf = io.BytesIO()
        with _tarfile.open(fileobj=dir_buf, mode="w:") as tf:
            di = _tarfile.TarInfo("oc_claude/t2c_shim.py")
            di.type = _tarfile.DIRTYPE
            tf.addfile(di)
        dir_b = RemoteBundle(_BUNDLE_HASH, dir_buf.getvalue(), _BUNDLE_HASH, {})
        with self.assertRaises(RemoteSessionError):
            sess_mod._bundle_claude_shim_sha256(dir_b)

        # Clean outbound push scan succeeds; _slot_budget_kwargs skips request_budget for non-Claude open_fn without it
        clean_push = self.root / "clean-push"
        clean_push.mkdir(mode=0o700)
        sess_mod._scan_outbound_push_for_claude(clean_push, rel_cwd="")
        from oc_providers.launch_limits import LaunchBudgetCoordinator
        fake_item = mock.MagicMock()
        fake_item.spec.kind = "openai"
        self.assertEqual(
            sess_mod._slot_budget_kwargs(LaunchBudgetCoordinator(), mock.MagicMock(), fake_item, lambda _i: None),
            {},
        )

    def test_rc2_three_provider_e2e_claude_tools_on_off_disclosure_budget_and_multi_claude(self):
        import struct as _struct
        from oc_claude import t2c_relay as _t2c_relay_mod, t2c_session_adapter
        from oc_remote.worker import UnixSocketBridge, bind_mcs_unix_listener, grant_record_bytes

        repo_root = Path(__file__).resolve().parents[1]
        relay_src = (repo_root / "oc_claude" / "t2c_relay.py").read_bytes()
        managed_src = (repo_root / "oc_openai" / "managed" / "relay.py").read_bytes()
        shim_src = (repo_root / "oc_claude" / "t2c_shim.py").read_bytes()
        bundle_with_shim = self._make_claude_bundle(shim_src)

        fake_claude_script = self.root / "fake_claude_tool.py"
        fake_claude_script.write_text(
            "\n".join(
                (
                    "import json, os, sys, time",
                    "model = 'claude-sonnet-4-6'",
                    "holder_sid = ''",
                    "for arg in sys.argv[1:]:",
                    "    if arg.startswith('--model='):",
                    "        model = arg.split('=', 1)[1]",
                    "    elif arg.startswith('--session-id='):",
                    "        holder_sid = arg.split('=', 1)[1]",
                    "def send(obj):",
                    "    sys.stdout.write(json.dumps(obj, separators=(',', ':')) + '\\n')",
                    "    sys.stdout.flush()",
                    "has_mcp = False",
                    "sys_init_sent = False",
                    "def emit_init():",
                    "    global sys_init_sent",
                    "    if sys_init_sent:",
                    "        return",
                    "    sys_init_sent = True",
                    "    tools = ['mcp__opencode__read'] if has_mcp else []",
                    "    mcps = [{'name':'opencode','status':'connected','source':'sdk'}] if has_mcp else []",
                    "    send({'type':'system','subtype':'init','uuid':'11111111-1111-4111-8111-111111111111','session_id':holder_sid,'cwd':'/sandbox','tools':tools,'mcp_servers':mcps,'model':model,'permissionMode':'default','slash_commands':[],'skills':[],'plugins':[],'apiKeySource':'none','claude_code_version':'2.1.257'})",
                    "for raw in sys.stdin:",
                    "    line = raw.strip()",
                    "    if not line:",
                    "        continue",
                    "    msg = json.loads(line)",
                    "    mtype = msg.get('type')",
                    "    if mtype == 'control_request':",
                    "        req = msg['request']",
                    "        rid = msg['request_id']",
                    "        if req.get('subtype') == 'initialize':",
                    "            send({'type':'control_response','response':{'subtype':'success','request_id':rid,'response':{'commands':[],'agents':[],'account':{'apiProvider':'firstParty','subscriptionType':'Claude Max'},'claude_code_version':'2.1.257','remote_control_available':False,'remote_control_auto_enable':False,'ide_rc_auto_enable_gate':False,'current_permission_mode':'default'}}})",
                    "            has_mcp = 'sdkMcpServers' in req",
                    "            if has_mcp and 'sdkMcpServerManifests' not in req:",
                    "                send({'type':'control_request','request_id':'tl_req','request':{'subtype':'mcp_message','server_name':'opencode','message':{'jsonrpc':'2.0','id':1,'method':'tools/list'}}})",
                    "    elif mtype == 'control_response':",
                    "        resp = msg['response']",
                    "        rid = resp['request_id']",
                    "        if rid == 'tl_req':",
                    "            emit_init()",
                    "        elif rid == 'tc_req':",
                    "            out_txt = resp['response']['mcp_response']['result']['content'][0]['text']",
                    "            send({'type':'assistant','session_id':holder_sid,'message':{'id':'msg_2','role':'assistant','model':model,'content':[{'type':'text','text':f'tool_roundtrip_ok:{out_txt}'}],'usage':{'input_tokens':12,'output_tokens':6}}})",
                    "            send({'type':'result','subtype':'success','is_error':False,'result':f'tool_roundtrip_ok:{out_txt}','session_id':holder_sid,'stop_reason':'end_turn','usage':{'input_tokens':20,'output_tokens':10}})",
                    "    elif mtype == 'user':",
                    "        emit_init()",
                    "        txt = msg['message']['content'][0]['text']",
                    "        if txt.startswith('HANG:'):",
                    "            marker = txt.split(':', 1)[1]",
                    "            with open(marker, 'w', encoding='utf-8') as mf:",
                    "                mf.write('started')",
                    "            time.sleep(30)",
                    "            break",
                    "        if has_mcp:",
                    "            send({'type':'assistant','session_id':holder_sid,'message':{'id':'msg_1','role':'assistant','model':model,'content':[{'type':'tool_use','id':'tu_1','name':'mcp__opencode__read','input':{'path':'/sandbox/README.md'}}],'usage':{'input_tokens':8,'output_tokens':4}}})",
                    "            send({'type':'control_request','request_id':'tc_req','flush':True,'request':{'subtype':'mcp_message','server_name':'opencode','message':{'jsonrpc':'2.0','id':2,'method':'tools/call','params':{'name':'read','arguments':{'path':'/sandbox/README.md'},'_meta':{'claudecode/toolUseId':'tu_1','progressToken':2}}}}})",
                    "        else:",
                    "            send({'type':'assistant','session_id':holder_sid,'message':{'id':'msg_plain','role':'assistant','model':model,'content':[{'type':'text','text':'plain_text_ok'}],'usage':{'input_tokens':10,'output_tokens':5}}})",
                    "            send({'type':'result','subtype':'success','is_error':False,'result':'plain_text_ok','session_id':holder_sid,'stop_reason':'end_turn','usage':{'input_tokens':10,'output_tokens':5}})",
                )
            )
            + "\n",
            encoding="utf-8",
        )

        spawned_procs: list[subprocess.Popen[bytes]] = []
        observed_cwds: list[str] = []

        def _fake_runner(*, snapshot, entrypoint, holder_argv, holder_env, derived_cwd, private_root):
            del snapshot, entrypoint, private_root
            observed_cwds.append(derived_cwd)
            proc = subprocess.Popen(
                [sys.executable, "-B", str(fake_claude_script), *holder_argv[1:]],
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                env=dict(holder_env),
            )
            spawned_procs.append(proc)

            def _kill() -> None:
                if proc.poll() is None and type(proc.pid) is int and proc.pid > 1:
                    with contextlib.suppress(ProcessLookupError):
                        _REAL_OS_KILL(proc.pid, signal.SIGKILL)
                    proc.wait(timeout=3.0)

            return t2c_session_adapter.SpawnedClaudeProcess(proc=proc, kill_fn=_kill)

        for tools_mode in ("on", "off"):
            work_d = self.root / f"e2e-tools-{tools_mode}"
            ad_claude, _, _ = self._make_real_claude_adapter(
                work_dir=work_d, labels=("work",), runner_factory=_fake_runner,
            )
            oa = _FakeProviderAdapter("openai", {"main": ("Main GPT", ("gpt-5.4",))})
            gg = _FakeProviderAdapter("google", {"res": ("Research Gemini", ("gemini-2.5-pro",))})
            cfg = ProviderConfig(
                instances=(
                    ProviderInstanceSpec(kind="openai", label="main", enabled=True, auth_mode="subscription"),
                    ProviderInstanceSpec(kind="google", label="res", enabled=True, auth_mode="subscription"),
                    ProviderInstanceSpec(kind="claude", label="work", enabled=True, auth_mode="subscription", tools=tools_mode),
                ),
                launch=LaunchDefaults(mini=False),
                provider_defaults={},
            )
            rt_base = work_d / "rt"
            rt_base.mkdir(mode=0o700)
            work_root = work_d / "work"
            work_root.mkdir(mode=0o700)
            seccomp_holder = [""]
            relay_mcs_holder: list[str] = []
            agent_mcs_holder = [""]
            sim_pm = _SimulatedRemotePodman(
                seccomp_path_holder=seccomp_holder,
                relay_mcs_holder=relay_mcs_holder,
                agent_mcs_holder=agent_mcs_holder,
            )
            sup = RemoteSessionSupervisor(
                work_root=work_root,
                relay_source_files={
                    "session_relay.py": b"#h\n",
                    "relay.py": managed_src,
                    "t2c_relay.py": relay_src,
                    "t2c_shim.py": shim_src,
                },
                podman_run=sim_pm,
                set_sock_con=lambda _c: None,
                seccomp_builder=lambda p: (seccomp_holder.__setitem__(0, str(p)), derive_remote_seccomp_profile(p, base_profile_path=self.base_seccomp))[1],
                read_xattr=lambda p: f"system_u:object_r:container_file_t:{relay_mcs_holder[int(p.parent.name[1:])] if (p.parent.name.startswith('s') and p.parent.name[1:].isdigit()) else agent_mcs_holder[0]}",
                read_proc_label=lambda pid: f"system_u:system_r:container_t:{agent_mcs_holder[0] if pid == 6000 else relay_mcs_holder[pid - 5000]}",
                runtime_root_resolver=lambda: rt_base,
                tunnel_wait_s=1.0,
                ready_wait_s=1.0,
            )
            orig_prep = sup.op_prepare_session

            def _cap_prep(params: Mapping[str, object], _orig=orig_prep) -> dict[str, object]:
                res = _orig(params)
                agent_mcs_holder[0] = str(res["agent_mcs_level"])
                relay_mcs_holder[:] = [str(m) for m in res["relay_mcs_levels"]]  # type: ignore[union-attr]
                return res

            sup.op_prepare_session = _cap_prep  # type: ignore[method-assign]
            tunnel_bridges: list[UnixSocketBridge] = []
            claude_slot_local_sock: list[str] = []

            def _fake_tunnel(_self, forwards, **_kw):
                for remote_sock, local_sock in forwards:
                    rs = Path(remote_sock)
                    rs.parent.mkdir(parents=True, exist_ok=True)
                    lsn = bind_mcs_unix_listener(rs, "s0:c1,c2", set_sock_con=lambda _c: None, backlog=12)
                    br = UnixSocketBridge(lsn, Path(local_sock), max_conns=12)
                    br.start()
                    tunnel_bridges.append(br)
                    claude_slot_local_sock.append(local_sock)
                tproc = mock.MagicMock(pid=999931)
                tproc.poll.return_value = None
                return tproc

            tool_outcome: list[dict[str, object]] = []

            def _run_fake_attach_body() -> None:
                wait_end = time.monotonic() + 5.0
                while not (sup.slots and all(b"active" in (s.slot_dir / "grant" / "state").read_bytes() for s in sup.slots)) and time.monotonic() < wait_end:
                    time.sleep(0.01)
                # Simulate remote agent running real t2c_shim.py through real t2c_relay.py -> UnixSocketBridge -> SSH -> ClaudeT2cBroker!
                claude_slot = next(s for s in sup.slots if s.relay_kind == "claude_t2c")
                routes_path = sup.session_dir / "agent-claude" / "routes.json"  # type: ignore[operator]
                routes_obj = json.loads(routes_path.read_text(encoding="utf-8"))
                opaque_model = next(iter(routes_obj["models"]))
                fake_attr = work_d / "relay_attr"
                fake_attr.write_bytes(b"system_u:system_r:container_t:s0:c10,c20\x00")
                rproc, free_port = _start_test_claude_relay(
                    claude_slot.slot_dir, claude_slot.incarnation, claude_slot.generation, fake_attr,
                )
                try:
                    shim_routes = work_d / "agent-routes.json"
                    route = {"port": free_port, "worker_token": routes_obj["models"][opaque_model]["worker_token"]}
                    shim_routes.write_text(
                        json.dumps({"models": {opaque_model: route}, "default_route": route}), encoding="utf-8",
                    )
                    from oc_claude import t2c_launch as _t2c_launch

                    def _run_remote_shim(init_req: dict[str, object], prompt_text: str) -> list[dict[str, object]]:
                        sp = subprocess.Popen(
                            [
                                sys.executable, "-B", "-c",
                                "\n".join(
                                    (
                                        "import importlib.machinery, importlib.util, json, sys",
                                        "loader = importlib.machinery.SourceFileLoader('t2c_shim', sys.argv[1])",
                                        "spec = importlib.util.spec_from_loader('t2c_shim', loader)",
                                        "mod = importlib.util.module_from_spec(spec)",
                                        "loader.exec_module(mod)",
                                        "raise SystemExit(mod.run_shim(",
                                        "    json.loads(sys.argv[2]),",
                                        "    env=json.loads(sys.argv[3]),",
                                        "    cwd='/sandbox',",
                                        "    routes_path=sys.argv[4],",
                                        "))",
                                    )
                                ),
                                str(sup.session_dir / "agent-claude" / "shim"),  # type: ignore[operator]
                                json.dumps(
                                    [
                                        "/run/oc-claude/shim",
                                        "--output-format", "stream-json",
                                        "--verbose",
                                        "--input-format", "stream-json",
                                        "--thinking=adaptive",
                                        "--thinking-display=summarized",
                                        f"--model={opaque_model}",
                                        "--allowedTools=mcp__opencode__*",
                                        "--tools=",
                                        "--setting-sources=",
                                        "--strict-mcp-config",
                                        "--permission-mode=dontAsk",
                                        "--no-session-persistence",
                                        "--settings", '{"disableAllHooks":true}',
                                    ]
                                ),
                                json.dumps(
                                    {
                                        **_t2c_launch.EXPECTED_SDK_ENV_CONSTANTS,
                                        "CLAUDE_CONFIG_DIR": _t2c_launch.SANDBOX_EMPTY_CLAUDE_CONFIG_DIR,
                                    }
                                ),
                                str(shim_routes),
                            ],
                            stdin=subprocess.PIPE,
                            stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE,
                        )
                        frames: list[dict[str, object]] = []
                        try:
                            assert sp.stdin is not None and sp.stdout is not None
                            sp.stdin.write((json.dumps(init_req) + "\n").encode("utf-8"))
                            sp.stdin.flush()
                            for raw in sp.stdout:
                                frame = json.loads(raw.decode("utf-8"))
                                frames.append(frame)
                                ftype = frame.get("type")
                                if ftype == "control_request":
                                    req = frame["request"]
                                    rid = frame["request_id"]
                                    if req.get("subtype") == "mcp_message":
                                        meth = req["message"]["method"]
                                        if meth == "tools/list":
                                            sp.stdin.write((json.dumps({
                                                "type": "control_response",
                                                "response": {"subtype": "success", "request_id": rid, "response": {"mcp_response": {
                                                    "jsonrpc": "2.0", "id": 1,
                                                    "result": {"tools": [{"name": "read", "description": "Read", "inputSchema": {"type": "object"}}]},
                                                }}},
                                            }) + "\n").encode("utf-8"))
                                            sp.stdin.flush()
                                        elif meth == "tools/call":
                                            sp.stdin.write((json.dumps({
                                                "type": "control_response",
                                                "response": {"subtype": "success", "request_id": rid, "response": {"mcp_response": {
                                                    "jsonrpc": "2.0", "id": 2,
                                                    "result": {"content": [{"type": "text", "text": "hello"}], "isError": False},
                                                }}},
                                            }) + "\n").encode("utf-8"))
                                            sp.stdin.flush()
                                elif (
                                    ftype == "control_response"
                                    and isinstance(frame.get("response"), dict)
                                    and frame["response"].get("subtype") == "success"
                                    and frame["response"].get("request_id") == init_req["request_id"]
                                ):
                                    sp.stdin.write((json.dumps({
                                        "type": "user",
                                        "uuid": "22222222-2222-4222-8222-222222222222",
                                        "parent_tool_use_id": None,
                                        "client_composed": True,
                                        "message": {"role": "user", "content": [{"type": "text", "text": prompt_text}]},
                                    }) + "\n").encode("utf-8"))
                                    sp.stdin.flush()
                                elif ftype in ("result", "holder_error"):
                                    break
                            sp.stdin.close()
                            sp.wait(timeout=5.0)
                        finally:
                            if sp.poll() is None and type(sp.pid) is int and sp.pid > 1:
                                with contextlib.suppress(ProcessLookupError):
                                    _REAL_OS_KILL(sp.pid, signal.SIGKILL)
                                sp.wait(timeout=3.0)
                            for s in (sp.stdin, sp.stdout, sp.stderr):
                                if s is not None:
                                    s.close()
                        return frames

                    mcp_init = {
                        "type": "control_request",
                        "request_id": "init1",
                        "request": {
                            "subtype": "initialize",
                            "appendSystemPrompt": "workspace rules",
                            "systemPromptSnapshot": False,
                            "skills": [],
                            "sdkMcpServers": ["opencode"],
                            "sdkMcpServerManifests": {
                                "opencode": {
                                    "initializeResult": {"protocolVersion": "2025-11-25", "capabilities": {"tools": {}}, "serverInfo": {"name": "opencode", "version": "1.0.0"}},
                                    "toolsListResult": {"tools": [{"name": "read", "description": "Read", "inputSchema": {"type": "object"}}]},
                                }
                            },
                            "hooks": {"PreToolUse": [{"hookCallbackIds": ["h0"]}], "PostToolUse": [{"hookCallbackIds": ["h1"]}]},
                        },
                    }
                    plain_init = {
                        "type": "control_request",
                        "request_id": "init2",
                        "request": {
                            "subtype": "initialize",
                            "appendSystemPrompt": "workspace rules",
                            "systemPromptSnapshot": False,
                            "skills": [],
                            "hooks": {"PreToolUse": [{"hookCallbackIds": ["h0"]}], "PostToolUse": [{"hookCallbackIds": ["h1"]}]},
                        },
                    }
                    if tools_mode == "on":
                        tool_outcome.append({"frames": _run_remote_shim(mcp_init, "read README")})
                    else:
                        tool_outcome.append({
                            "mcp_frames": _run_remote_shim(mcp_init, "read README"),
                            "plain_frames": _run_remote_shim(plain_init, "plain hi"),
                        })
                finally:
                    if rproc.poll() is None and type(rproc.pid) is int and rproc.pid > 1:
                        with contextlib.suppress(ProcessLookupError):
                            _REAL_OS_KILL(rproc.pid, signal.SIGKILL)
                        rproc.wait(timeout=3.0)
                    for s in (rproc.stdout, rproc.stderr):
                        if s is not None:
                            s.close()

            def _fake_attach(*_a, **_k):
                sim_pm.agent_started = True
                done_ev = threading.Event()
                err_box: list[BaseException] = []

                def _worker() -> None:
                    try:
                        _run_fake_attach_body()
                    except BaseException as exc:
                        err_box.append(exc)
                    finally:
                        done_ev.set()

                threading.Thread(target=_worker, daemon=True).start()
                ap = mock.MagicMock(pid=999932)
                ap.poll.side_effect = lambda: (1 if err_box else 0) if done_ev.is_set() else None
                ap.wait.side_effect = lambda timeout=None: (done_ev.wait(timeout=timeout), 1 if err_box else 0)[1]
                return ap

            disclosure_order: list[str] = []

            class _OrderTerminal(_FakeTerminal):
                def write(self, message: str) -> None:
                    super().write(message)
                    if "Remote Claude custody disclosure" in message:
                        disclosure_order.append("disclosure")

                def confirm(self, prompt: str) -> bool:
                    disclosure_order.append(f"confirm:{prompt}")
                    return True

            order_term = _OrderTerminal()
            out_lines: list[str] = []
            err_lines: list[str] = []
            cleanup_notice = "Synthetic Claude hold recorded during cleanup."
            observed_close = threading.Event()
            build_handle = type(ad_claude)._build_slot_handle

            def with_final_notice(adapter, **kwargs):
                handle = build_handle(adapter, **kwargs)

                def close():
                    handle.close_broker()
                    observed_close.set()

                return replace(handle, close_broker=close, post_exit_notice=(
                    lambda: cleanup_notice if tools_mode == "on" and observed_close.is_set() else handle.post_exit_notice()
                ))

            try:
                with (
                    mock.patch.object(type(ad_claude), "_build_slot_handle", with_final_notice),
                    mock.patch.object(
                        sess_mod, "_configure_remote_claude_context", wraps=sess_mod._configure_remote_claude_context,
                    ) as configure_claude,
                    mock.patch.object(sess_mod, "verify_agent_inspection", wraps=sess_mod.verify_agent_inspection) as verify_pre,
                    mock.patch.object(sess_mod, "verify_agent_poststart", wraps=sess_mod.verify_agent_poststart) as verify_post,
                    mock.patch.object(sess_mod.HardenedSshClient, "run_exec", return_value=mock.MagicMock(returncode=0, stdout=b'{"instances":[{"instance":"dev1","workspace_count":1}]}', stderr=b"")),
                    mock.patch.object(sess_mod.HardenedSshClient, "open_control_process", lambda _s: _PipePopen(sup)),
                    mock.patch.object(sess_mod.HardenedSshClient, "start_reverse_tunnel", _fake_tunnel),
                    mock.patch.object(sess_mod, "_install_bundle_if_needed", return_value=False),
                    mock.patch.object(sess_mod, "terminate_process_group", side_effect=lambda p, **_k: p.terminate() if p is not None and hasattr(p, "terminate") else None),
                ):
                    rc = run_remote_session(
                        RemoteLaunchIntent(None, "dev1", "launch"),
                        script_dir=self.root,
                        config_dir=self.cfg_dir,
                        state_dir=self.state_dir,
                        sandbox_root=self.sb_dir,
                        home=self.home,
                        env={"SSH_AUTH_SOCK": str(self.agent_sock)},
                        adapters={"openai": oa, "google": gg, "claude": ad_claude},
                        provider_config=cfg,
                        terminal=order_term,
                        out_write=out_lines.append,
                        err_write=err_lines.append,
                        deps=sess_mod.RemoteSessionDeps(
                            ip_resolver=lambda _h: "10.0.0.5",
                            ssh_keygen_bin=str(self.fake_keygen),
                            ssh_add_bin=str(self.fake_ssh_add),
                            bundle_builder=lambda _r: bundle_with_shim,
                            preflight_runner=lambda _s, _b: self.fake_pf,
                            attach_spawner=_fake_attach,
                            claude_preflight_runner=lambda *_a, **_k: None,
                        ),
                    )
            finally:
                for br in tunnel_bridges:
                    br.close()
                for p in spawned_procs:
                    if p.poll() is None and type(p.pid) is int and p.pid > 1:
                        with contextlib.suppress(ProcessLookupError):
                            _REAL_OS_KILL(p.pid, signal.SIGKILL)
                        p.wait(timeout=3.0)
                    for s in (p.stdin, p.stdout, p.stderr):
                        if s is not None:
                            s.close()

            self.assertEqual(rc, 0, msg=f"tools={tools_mode} err={err_lines}")
            self.assertEqual(configure_claude.call_count, 1)
            launch_plan, _live_adapters, tokens = configure_claude.call_args.args
            self.assertEqual(set(tokens), {item.spec.scoped_id for item in launch_plan.admitted})
            self.assertEqual(configure_claude.call_args.kwargs["derived_cwd"], "/sandbox")
            self.assertEqual(verify_pre.call_count, 1)
            self.assertEqual(verify_post.call_count, 1)
            for verifier in (verify_pre, verify_post):
                self.assertTrue(verifier.call_args.kwargs["expect_claude"])
                self.assertEqual(verifier.call_args.kwargs["expected_shim_sha256"], sess_mod._bundle_claude_shim_sha256(bundle_with_shim))
                self.assertEqual(len(verifier.call_args.kwargs["relay_mcs_levels"]), len(tokens))
            self.assertEqual(out_lines.count(cleanup_notice), int(tools_mode == "on"))
            self.assertFalse(any("was stopped because its route was revoked" in line for line in out_lines))
            self.assertFalse(any("SSH connection lost" in line for line in out_lines))
            # Disclosure printed BEFORE confirmation prompt!
            self.assertGreaterEqual(len(disclosure_order), 2)
            self.assertEqual(disclosure_order[0], "disclosure")
            self.assertTrue(disclosure_order[1].startswith("confirm:Start interactive "))
            # Single shared model list with openai, google, and claude-agent opaque IDs
            provs = sim_pm.agent_opencode_cfg["providers"]  # type: ignore[index]
            self.assertIn("openai--main", provs)
            self.assertIn("google--res", provs)
            self.assertIn("claude-agent", provs)
            self.assertEqual(len(tool_outcome), 1)
            if tools_mode == "on":
                frames = tool_outcome[0]["frames"]
                assert isinstance(frames, list)
                self.assertTrue(any(f.get("type") == "control_request" for f in frames))
                res_frames = [f for f in frames if f.get("type") == "result"]
                self.assertEqual(len(res_frames), 1, msg=f"frames={frames}")
                self.assertEqual(res_frames[0].get("result"), "tool_roundtrip_ok:hello")
            else:
                mcp_frames = tool_outcome[0]["mcp_frames"]
                plain_frames = tool_outcome[0]["plain_frames"]
                assert isinstance(mcp_frames, list) and isinstance(plain_frames, list)
                self.assertFalse(any(f.get("type") == "control_request" for f in mcp_frames))
                self.assertFalse(any(f.get("type") == "result" for f in mcp_frames), msg=f"mcp_frames={mcp_frames}")
                err_frames = [f for f in mcp_frames if f.get("type") == "holder_error"]
                self.assertEqual(
                    [f.get("code") for f in err_frames],
                    ["mcp_disallowed_under_tools_off"],
                    msg=f"mcp_frames={mcp_frames}",
                )
                self.assertFalse(any(f.get("type") == "control_request" for f in plain_frames))
                res_plain = [f for f in plain_frames if f.get("type") == "result"]
                self.assertEqual(len(res_plain), 1, msg=f"plain_frames={plain_frames}")
                self.assertEqual(res_plain[0].get("result"), "plain_text_ok")

        # Multi-Claude (>= 2 slots) + -C sub/dir: verifies (e0) exit_after_normal_result=True, foreign_model_labels, and derived_cwd
        ad_multi, _, _ = self._make_real_claude_adapter(
            work_dir=self.root / "multi-claude", labels=("alpha", "beta"), runner_factory=_fake_runner,
        )
        ad_multi_rem = ad_multi.for_remote_placement()
        cfg_multi = ProviderConfig(
            instances=(
                ProviderInstanceSpec(kind="claude", label="alpha", enabled=True, auth_mode="subscription"),
                ProviderInstanceSpec(kind="claude", label="beta", enabled=True, auth_mode="subscription"),
            ),
            launch=LaunchDefaults(mini=False),
            provider_defaults={},
        )
        plan_m, ports_m, toks_m, _, _ = sess_mod._plan_remote_slots(
            intent=RemoteLaunchIntent(None, "dev1", "launch", cwd="/sandbox/sub/dir"),
            instance="dev1",
            config_dir=self.cfg_dir,
            adapters={"claude": ad_multi_rem},
            provider_config=cfg_multi,
            terminal=_FakeTerminal(),
        )
        sess_mod._configure_remote_claude_context(plan_m, {"claude": ad_multi_rem}, toks_m, derived_cwd="/sandbox/sub/dir")
        self.assertTrue(ad_multi_rem._multi_instance)
        self.assertEqual(ad_multi_rem._derived_cwd, "/sandbox/sub/dir")
        self.assertEqual(len(ad_multi_rem._foreign_labels), 2)

    def test_rc2_pre_agent_l3_refusal_preserves_reused_workspace_and_clears_record(self):
        repo_root = Path(__file__).resolve().parents[1]
        relay_src = (repo_root / "oc_claude" / "t2c_relay.py").read_bytes()
        managed_src = (repo_root / "oc_openai" / "managed" / "relay.py").read_bytes()
        shim_src = (repo_root / "oc_claude" / "t2c_shim.py").read_bytes()
        bundle_with_shim = self._make_claude_bundle(shim_src)

        work_d = self.root / "pre-agent-l3"
        ad_claude, _, _ = self._make_real_claude_adapter(work_dir=work_d, labels=("work",))
        rt_base = work_d / "rt"
        rt_base.mkdir(mode=0o700)
        work_root = work_d / "work"
        work_root.mkdir(mode=0o700)
        # Pre-seed an existing reused workspace containing competing Claude credentials!
        inst_dir = work_root / "devl3"
        reused_ws = inst_dir / "ws-0123456789ab"
        (reused_ws / ".claude").mkdir(parents=True, mode=0o700)
        os.chmod(inst_dir, 0o700)
        os.chmod(reused_ws, 0o700)
        (reused_ws / ".claude" / ".credentials.json").write_text("{}", encoding="utf-8")
        (inst_dir / "active.json").write_text(
            json.dumps({"workspace_dir": str(reused_ws), "session_id": "old"}), encoding="utf-8",
        )
        os.chmod(inst_dir / "active.json", 0o600)

        seccomp_holder = [""]
        relay_mcs_holder: list[str] = []
        agent_mcs_holder = [""]
        sim_pm = _SimulatedRemotePodman(
            seccomp_path_holder=seccomp_holder,
            relay_mcs_holder=relay_mcs_holder,
            agent_mcs_holder=agent_mcs_holder,
        )
        sup = RemoteSessionSupervisor(
            work_root=work_root,
            relay_source_files={
                "session_relay.py": b"#h\n",
                "relay.py": managed_src,
                "t2c_relay.py": relay_src,
                "t2c_shim.py": shim_src,
            },
            podman_run=sim_pm,
            set_sock_con=lambda _c: None,
            seccomp_builder=lambda p: (seccomp_holder.__setitem__(0, str(p)), derive_remote_seccomp_profile(p, base_profile_path=self.base_seccomp))[1],
            read_xattr=lambda p: f"system_u:object_r:container_file_t:{relay_mcs_holder[int(p.parent.name[1:])] if (p.parent.name.startswith('s') and p.parent.name[1:].isdigit()) else agent_mcs_holder[0]}",
            read_proc_label=lambda pid: f"system_u:system_r:container_t:{agent_mcs_holder[0] if pid == 6000 else relay_mcs_holder[pid - 5000]}",
            runtime_root_resolver=lambda: rt_base,
            tunnel_wait_s=1.0,
            ready_wait_s=1.0,
        )
        orig_prep = sup.op_prepare_session

        def _cap_prep(params: Mapping[str, object]) -> dict[str, object]:
            res = orig_prep(params)
            agent_mcs_holder[0] = str(res["agent_mcs_level"])
            relay_mcs_holder[:] = [str(m) for m in res["relay_mcs_levels"]]  # type: ignore[union-attr]
            return res

        sup.op_prepare_session = _cap_prep  # type: ignore[method-assign]

        def _fake_tunnel(_self, forwards, **_kw):
            for remote_sock, _local_sock in forwards:
                rs = Path(remote_sock)
                rs.parent.mkdir(parents=True, exist_ok=True)
                srv = _make_unix_server(rs)
                self._stack.callback(srv.close)
            tproc = mock.MagicMock(pid=999941)
            tproc.poll.return_value = None
            return tproc

        err_lines: list[str] = []
        with (
            mock.patch.object(sess_mod.HardenedSshClient, "open_control_process", lambda _s: _PipePopen(sup)),
            mock.patch.object(sess_mod.HardenedSshClient, "start_reverse_tunnel", _fake_tunnel),
            mock.patch.object(sess_mod, "_install_bundle_if_needed", return_value=False),
            mock.patch.object(sess_mod, "terminate_process_group", side_effect=lambda p, **_k: p.terminate() if p is not None and hasattr(p, "terminate") else None),
        ):
            rc = run_remote_session(
                RemoteLaunchIntent(None, "devl3", "launch", provider_filter="claude/work"),
                script_dir=self.root,
                config_dir=self.cfg_dir,
                state_dir=self.state_dir,
                sandbox_root=self.sb_dir,
                home=self.home,
                env={"SSH_AUTH_SOCK": str(self.agent_sock)},
                adapters={"claude": ad_claude},
                provider_config=ProviderConfig(
                    instances=(ProviderInstanceSpec(kind="claude", label="work", enabled=True, auth_mode="subscription"),),
                    launch=LaunchDefaults(mini=False),
                    provider_defaults={},
                ),
                terminal=_FakeTerminal(),
                err_write=err_lines.append,
                deps=sess_mod.RemoteSessionDeps(
                    ip_resolver=lambda _h: "10.0.0.5",
                    ssh_keygen_bin=str(self.fake_keygen),
                    ssh_add_bin=str(self.fake_ssh_add),
                    bundle_builder=lambda _r: bundle_with_shim,
                    preflight_runner=lambda _s, _b: self.fake_pf,
                    attach_spawner=lambda *_a, **_k: (_ for _ in ()).throw(AssertionError("attach must not run on pre-agent L3 refusal")),
                    claude_preflight_runner=lambda *_a, **_k: None,
                ),
            )
        self.assertEqual(rc, 1)
        self.assertIn("Competing Claude credential", err_lines[0])
        # Reused workspace preserved, pod retired, and local session record cleared cleanly!
        self.assertTrue(reused_ws.exists())
        self.assertFalse(sim_pm.active_pods)
        self.assertEqual(read_local_session_records(self.state_dir, "default", sandbox_root=self.sb_dir), {})

    def test_rc2_mid_turn_tunnel_drop_kills_claude_and_charges_the_possible_call(self):
        from oc_claude import t2c_accounting, t2c_launch as _t2c_launch, t2c_session_adapter
        from oc_remote.worker import UnixSocketBridge, bind_mcs_unix_listener

        repo_root = Path(__file__).resolve().parents[1]
        relay_src = (repo_root / "oc_claude" / "t2c_relay.py").read_bytes()
        managed_src = (repo_root / "oc_openai" / "managed" / "relay.py").read_bytes()
        shim_src = (repo_root / "oc_claude" / "t2c_shim.py").read_bytes()
        bundle_with_shim = self._make_claude_bundle(shim_src)

        hang_script = self.root / "fake_claude_hang.py"
        hang_script.write_text(
            "\n".join(
                (
                    "import json, sys, time",
                    "model = 'claude-sonnet-4-6'",
                    "holder_sid = ''",
                    "for arg in sys.argv[1:]:",
                    "    if arg.startswith('--model='):",
                    "        model = arg.split('=', 1)[1]",
                    "    elif arg.startswith('--session-id='):",
                    "        holder_sid = arg.split('=', 1)[1]",
                    "def send(obj):",
                    "    sys.stdout.write(json.dumps(obj, separators=(',', ':')) + '\\n')",
                    "    sys.stdout.flush()",
                    "for raw in sys.stdin:",
                    "    line = raw.strip()",
                    "    if not line:",
                    "        continue",
                    "    msg = json.loads(line)",
                    "    if msg.get('type') == 'control_request' and msg['request'].get('subtype') == 'initialize':",
                    "        send({'type':'control_response','response':{'subtype':'success','request_id':msg['request_id'],'response':{'commands':[],'agents':[],'account':{'apiProvider':'firstParty','subscriptionType':'Claude Max'},'claude_code_version':'2.1.257','remote_control_available':False,'remote_control_auto_enable':False,'ide_rc_auto_enable_gate':False,'current_permission_mode':'default'}}})",
                    "        send({'type':'system','subtype':'init','uuid':'11111111-1111-4111-8111-111111111111','session_id':holder_sid,'cwd':'/sandbox','tools':[],'mcp_servers':[],'model':model,'permissionMode':'default','slash_commands':[],'skills':[],'plugins':[],'apiKeySource':'none','claude_code_version':'2.1.257'})",
                    "    elif msg.get('type') == 'user':",
                    "        marker = msg['message']['content'][0]['text'].split(':', 1)[1]",
                    "        with open(marker, 'w', encoding='utf-8') as mf:",
                    "            mf.write('mid-turn')",
                    "        time.sleep(30)",
                    "        break",
                )
            )
            + "\n",
            encoding="utf-8",
        )

        work_d = self.root / "mid-turn-drop"
        spawned: list[subprocess.Popen[bytes]] = []
        killed_flag = [False]

        def _hang_runner(*, snapshot, entrypoint, holder_argv, holder_env, derived_cwd, private_root):
            del snapshot, entrypoint, derived_cwd, private_root
            proc = subprocess.Popen(
                [sys.executable, "-B", str(hang_script), *holder_argv[1:]],
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                env=dict(holder_env),
            )
            spawned.append(proc)

            def _kill() -> None:
                killed_flag[0] = True
                if proc.poll() is None and type(proc.pid) is int and proc.pid > 1:
                    with contextlib.suppress(ProcessLookupError):
                        _REAL_OS_KILL(proc.pid, signal.SIGKILL)
                    proc.wait(timeout=3.0)

            return t2c_session_adapter.SpawnedClaudeProcess(proc=proc, kill_fn=_kill)

        ad_claude, snapshots, _ = self._make_real_claude_adapter(work_dir=work_d, labels=("work",), runner_factory=_hang_runner)
        rt_base = work_d / "rt"
        rt_base.mkdir(mode=0o700)
        work_root = work_d / "work"
        work_root.mkdir(mode=0o700)
        seccomp_holder = [""]
        relay_mcs_holder: list[str] = []
        agent_mcs_holder = [""]
        sim_pm = _SimulatedRemotePodman(
            seccomp_path_holder=seccomp_holder,
            relay_mcs_holder=relay_mcs_holder,
            agent_mcs_holder=agent_mcs_holder,
        )
        sup = RemoteSessionSupervisor(
            work_root=work_root,
            relay_source_files={
                "session_relay.py": b"#h\n",
                "relay.py": managed_src,
                "t2c_relay.py": relay_src,
                "t2c_shim.py": shim_src,
            },
            podman_run=sim_pm,
            set_sock_con=lambda _c: None,
            seccomp_builder=lambda p: (seccomp_holder.__setitem__(0, str(p)), derive_remote_seccomp_profile(p, base_profile_path=self.base_seccomp))[1],
            read_xattr=lambda p: f"system_u:object_r:container_file_t:{relay_mcs_holder[int(p.parent.name[1:])] if (p.parent.name.startswith('s') and p.parent.name[1:].isdigit()) else agent_mcs_holder[0]}",
            read_proc_label=lambda pid: f"system_u:system_r:container_t:{agent_mcs_holder[0] if pid == 6000 else relay_mcs_holder[pid - 5000]}",
            runtime_root_resolver=lambda: rt_base,
            tunnel_wait_s=1.0,
            ready_wait_s=1.0,
        )
        orig_prep = sup.op_prepare_session

        def _cap_prep(params: Mapping[str, object]) -> dict[str, object]:
            res = orig_prep(params)
            agent_mcs_holder[0] = str(res["agent_mcs_level"])
            relay_mcs_holder[:] = [str(m) for m in res["relay_mcs_levels"]]  # type: ignore[union-attr]
            return res

        sup.op_prepare_session = _cap_prep  # type: ignore[method-assign]
        tunnel_bridges: list[UnixSocketBridge] = []

        def _fake_tunnel(_self, forwards, **_kw):
            for remote_sock, local_sock in forwards:
                rs = Path(remote_sock)
                rs.parent.mkdir(parents=True, exist_ok=True)
                lsn = bind_mcs_unix_listener(rs, "s0:c1,c2", set_sock_con=lambda _c: None, backlog=12)
                br = UnixSocketBridge(lsn, Path(local_sock), max_conns=12)
                br.start()
                tunnel_bridges.append(br)
            tproc = mock.MagicMock(pid=999951)
            tproc.poll.return_value = None
            return tproc

        marker_path = work_d / "mid_turn.marker"

        def _run_drop_attach_body() -> None:
            wait_end = time.monotonic() + 5.0
            while not (sup.slots and all(b"active" in (s.slot_dir / "grant" / "state").read_bytes() for s in sup.slots)) and time.monotonic() < wait_end:
                time.sleep(0.01)
            claude_slot = next(s for s in sup.slots if s.relay_kind == "claude_t2c")
            routes_obj = json.loads((sup.session_dir / "agent-claude" / "routes.json").read_text(encoding="utf-8"))  # type: ignore[operator]
            opaque_model = next(iter(routes_obj["models"]))
            fake_attr = work_d / "drop_attr"
            fake_attr.write_bytes(b"system_u:system_r:container_t:s0:c10,c20\x00")
            rproc, free_port = _start_test_claude_relay(
                claude_slot.slot_dir, claude_slot.incarnation, claude_slot.generation, fake_attr,
            )
            sp = None
            try:
                shim_routes = work_d / "drop-routes.json"
                route = {"port": free_port, "worker_token": routes_obj["models"][opaque_model]["worker_token"]}
                shim_routes.write_text(json.dumps({"models": {opaque_model: route}}), encoding="utf-8")
                sp = subprocess.Popen(
                    [
                        sys.executable, "-B", "-c",
                        "\n".join(
                            (
                                "import importlib.machinery, importlib.util, json, sys",
                                "loader = importlib.machinery.SourceFileLoader('t2c_shim', sys.argv[1])",
                                "spec = importlib.util.spec_from_loader('t2c_shim', loader)",
                                "mod = importlib.util.module_from_spec(spec)",
                                "loader.exec_module(mod)",
                                "raise SystemExit(mod.run_shim(",
                                "    json.loads(sys.argv[2]),",
                                "    env=json.loads(sys.argv[3]),",
                                "    cwd='/sandbox',",
                                "    routes_path=sys.argv[4],",
                                "))",
                            )
                        ),
                        str(sup.session_dir / "agent-claude" / "shim"),  # type: ignore[operator]
                        json.dumps([
                            "/run/oc-claude/shim", "--output-format", "stream-json", "--verbose",
                            "--input-format", "stream-json", "--thinking=adaptive",
                            "--thinking-display=summarized", f"--model={opaque_model}",
                            "--allowedTools=mcp__opencode__*", "--tools=", "--setting-sources=",
                            "--strict-mcp-config", "--permission-mode=dontAsk", "--no-session-persistence",
                            "--settings", '{"disableAllHooks":true}',
                        ]),
                        json.dumps({**_t2c_launch.EXPECTED_SDK_ENV_CONSTANTS, "CLAUDE_CONFIG_DIR": _t2c_launch.SANDBOX_EMPTY_CLAUDE_CONFIG_DIR}),
                        str(shim_routes),
                    ],
                    stdin=subprocess.PIPE,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                )
                assert sp.stdin is not None and sp.stdout is not None
                sp.stdin.write((json.dumps({
                    "type": "control_request", "request_id": "init_drop",
                    "request": {
                        "subtype": "initialize", "appendSystemPrompt": "rules", "systemPromptSnapshot": False, "skills": [],
                        "hooks": {"PreToolUse": [{"hookCallbackIds": ["h0"]}], "PostToolUse": [{"hookCallbackIds": ["h1"]}]},
                    },
                }) + "\n").encode("utf-8"))
                sp.stdin.flush()
                for raw in sp.stdout:
                    frame = json.loads(raw.decode("utf-8"))
                    if frame.get("type") == "system" and frame.get("subtype") == "init":
                        sp.stdin.write((json.dumps({
                            "type": "user", "uuid": "22222222-2222-4222-8222-222222222222",
                            "parent_tool_use_id": None, "client_composed": True,
                            "message": {"role": "user", "content": [{"type": "text", "text": f"HANG:{marker_path}"}]},
                        }) + "\n").encode("utf-8"))
                        sp.stdin.flush()
                        break
                wait_end = time.monotonic() + 5.0
                while not marker_path.exists() and time.monotonic() < wait_end:
                    time.sleep(0.02)
                self.assertTrue(marker_path.exists(), "fake claude never entered mid-turn")
                # Cut reverse tunnel and relay mid-turn!
                for br in tunnel_bridges:
                    br.close()
                if rproc.poll() is None and type(rproc.pid) is int and rproc.pid > 1:
                    with contextlib.suppress(ProcessLookupError):
                        _REAL_OS_KILL(rproc.pid, signal.SIGKILL)
                    rproc.wait(timeout=3.0)
                if sp.poll() is None and type(sp.pid) is int and sp.pid > 1:
                    with contextlib.suppress(ProcessLookupError):
                        _REAL_OS_KILL(sp.pid, signal.SIGKILL)
                    sp.wait(timeout=3.0)
                # Wait for the broker to detect the transport loss and stop the child.
                kill_end = time.monotonic() + 5.0
                while spawned and spawned[0].poll() is None and time.monotonic() < kill_end:
                    time.sleep(0.02)
            finally:
                if sp is not None:
                    if sp.poll() is None and type(sp.pid) is int and sp.pid > 1:
                        with contextlib.suppress(ProcessLookupError):
                            _REAL_OS_KILL(sp.pid, signal.SIGKILL)
                        sp.wait(timeout=3.0)
                    for s in (sp.stdin, sp.stdout, sp.stderr):
                        if s is not None:
                            s.close()
                if rproc.poll() is None and type(rproc.pid) is int and rproc.pid > 1:
                    with contextlib.suppress(ProcessLookupError):
                        _REAL_OS_KILL(rproc.pid, signal.SIGKILL)
                    rproc.wait(timeout=3.0)
                for s in (rproc.stdout, rproc.stderr):
                    if s is not None:
                        s.close()

        def _drop_attach(*_a, **_k):
            sim_pm.agent_started = True
            done_ev = threading.Event()
            err_box: list[BaseException] = []

            def _worker() -> None:
                try:
                    _run_drop_attach_body()
                except BaseException as exc:
                    err_box.append(exc)
                finally:
                    done_ev.set()

            threading.Thread(target=_worker, daemon=True).start()
            ap = mock.MagicMock(pid=999952)
            ap.poll.side_effect = lambda: (1 if err_box else 0) if done_ev.is_set() else None
            ap.wait.side_effect = lambda timeout=None: (done_ev.wait(timeout=timeout), 1 if err_box else 0)[1]
            return ap

        drop_out_lines: list[str] = []
        try:
            with (
                mock.patch.object(sess_mod.HardenedSshClient, "run_exec", return_value=mock.MagicMock(returncode=0, stdout=b'{"instances":[{"instance":"devdrop","workspace_count":1}]}', stderr=b"")),
                mock.patch.object(sess_mod.HardenedSshClient, "open_control_process", lambda _s: _PipePopen(sup)),
                mock.patch.object(sess_mod.HardenedSshClient, "start_reverse_tunnel", _fake_tunnel),
                mock.patch.object(sess_mod, "_install_bundle_if_needed", return_value=False),
                mock.patch.object(sess_mod, "terminate_process_group", side_effect=lambda p, **_k: p.terminate() if p is not None and hasattr(p, "terminate") else None),
            ):
                rc = run_remote_session(
                    RemoteLaunchIntent(None, "devdrop", "launch", provider_filter="claude/work"),
                    script_dir=self.root,
                    config_dir=self.cfg_dir,
                    state_dir=self.state_dir,
                    sandbox_root=self.sb_dir,
                    home=self.home,
                    env={"SSH_AUTH_SOCK": str(self.agent_sock)},
                    adapters={"claude": ad_claude},
                    provider_config=ProviderConfig(
                        instances=(ProviderInstanceSpec(kind="claude", label="work", enabled=True, auth_mode="subscription", tools="off"),),
                        launch=LaunchDefaults(mini=False),
                        provider_defaults={},
                    ),
                    terminal=_FakeTerminal(),
                    out_write=drop_out_lines.append,
                    deps=sess_mod.RemoteSessionDeps(
                        ip_resolver=lambda _h: "10.0.0.5",
                        ssh_keygen_bin=str(self.fake_keygen),
                        ssh_add_bin=str(self.fake_ssh_add),
                        bundle_builder=lambda _r: bundle_with_shim,
                        preflight_runner=lambda _s, _b: self.fake_pf,
                        attach_spawner=_drop_attach,
                        claude_preflight_runner=lambda *_a, **_k: None,
                    ),
                )
        finally:
            for br in tunnel_bridges:
                br.close()
            for p in spawned:
                if p.poll() is None and type(p.pid) is int and p.pid > 1:
                    with contextlib.suppress(ProcessLookupError):
                        _REAL_OS_KILL(p.pid, signal.SIGKILL)
                    p.wait(timeout=3.0)
                for s in (p.stdin, p.stdout, p.stderr):
                    if s is not None:
                        s.close()

        self.assertEqual(rc, 0)
        self.assertFalse(any("ambiguous_send_hold" in line for line in drop_out_lines), msg=f"drop_out_lines={drop_out_lines}")
        self.assertTrue(spawned)
        self.assertTrue(killed_flag[0] or spawned[0].poll() is not None)
        pref_after = ad_claude.for_remote_placement().preflight_instance(
            ProviderInstanceSpec(kind="claude", label="work", enabled=True, auth_mode="subscription", tools="off")
        )
        self.assertEqual(pref_after.readiness, ReadinessState.READY)
        self.assertIsNone(pref_after.ordinary_hold)
        _, _, _, state = ad_claude._resolved_roots()
        ledger = t2c_accounting.DurableRollingLedger(state / "rolling" / snapshots["work"].account_hold_key)
        self.assertEqual(ledger.check_headroom(0), (1_032_768, 1_032_768))

    def test_remote_profile_sets_and_config_or_selection_drift(self) -> None:
        from oc_providers.catalog import LaunchRefusedError
        from oc_providers.config import ProviderConfigError
        from oc_providers.contracts import PersistedSelection, SelectionState

        dormant_toml = (
            "[providers.openai.personal]\n"
            "enabled = true\n"
            'auth_mode = "subscription"\n\n'
            "[profile_sets.dev]\n"
            'default_provider = "openai/personal"\n'
            'default_model = "gpt-5.4"\n\n'
            "[profile_sets.dev.members]\n"
            '"openai/personal" = ["gpt-5.4"]\n'
        )
        selected_toml = (
            "[launch]\n"
            'profile_set = "dev"\n\n'
            + dormant_toml
        )
        cfg_file = self.cfg_dir / "providers.toml"
        cfg_file.write_text(dormant_toml, encoding="utf-8")
        cfg_file.chmod(0o600)

        oa_instances = {"personal": ("Personal", ("gpt-5.4",))}
        ad_oa = _FakeProviderAdapter("openai", oa_instances)
        plan, ports, tokens, _, routes = sess_mod._plan_remote_slots(
            intent=RemoteLaunchIntent(None, "dev1", "launch", provider_filter="openai/personal"),
            instance="dev1",
            config_dir=self.cfg_dir,
            sandbox_root=self.sb_dir,
            adapters={"openai": ad_oa},
            provider_config=None,
            terminal=_FakeTerminal(),
        )
        self.assertEqual([item.spec.qualified_name for item in plan.admitted], ["openai/personal"])
        self.assertIn("openai--personal", ports)
        self.assertIn("openai--personal", tokens)
        self.assertIsNone(routes)

        # Selected [launch].profile_set must be refused with named_profile_set_unavailable.
        cfg_file.write_text(selected_toml, encoding="utf-8")
        cfg_file.chmod(0o600)
        with self.assertRaises(ProviderConfigError) as sel_ctx:
            sess_mod._plan_remote_slots(
                intent=RemoteLaunchIntent(None, "dev1", "launch", provider_filter="openai/personal"),
                instance="dev1",
                config_dir=self.cfg_dir,
                sandbox_root=self.sb_dir,
                adapters={"openai": ad_oa},
                provider_config=None,
                terminal=_FakeTerminal(),
            )
        self.assertEqual(sel_ctx.exception.code, "named_profile_set_unavailable")

        # Config drift during confirmation must raise launch_config_drift.
        cfg_file.write_text(dormant_toml, encoding="utf-8")
        cfg_file.chmod(0o600)

        class _MutatingConfigTerminal(_FakeTerminal):
            def confirm(self, prompt: str) -> bool:
                cfg_file.write_text(dormant_toml + "\n# mutated during confirm\n", encoding="utf-8")
                cfg_file.chmod(0o600)
                return super().confirm(prompt)

        with self.assertRaises(LaunchRefusedError) as drift_ctx:
            sess_mod._plan_remote_slots(
                intent=RemoteLaunchIntent(None, "dev1", "launch", provider_filter="openai/personal"),
                instance="dev1",
                config_dir=self.cfg_dir,
                sandbox_root=self.sb_dir,
                adapters={"openai": ad_oa},
                provider_config=None,
                terminal=_MutatingConfigTerminal(),
            )
        self.assertEqual(drift_ctx.exception.code, "launch_config_drift")

        # Selection drift during confirmation must also raise launch_config_drift.
        cfg_file.write_text(dormant_toml, encoding="utf-8")
        cfg_file.chmod(0o600)
        sel_state = [PersistedSelection(SelectionState.SELECTED, label="personal")]

        class _ChangingSelAdapter(_FakeProviderAdapter):
            def selection_state(self) -> PersistedSelection:
                return sel_state[0]

        ad_sel = _ChangingSelAdapter("openai", oa_instances)

        class _MutatingSelTerminal(_FakeTerminal):
            def confirm(self, prompt: str) -> bool:
                sel_state[0] = PersistedSelection(SelectionState.SELECTED, label="work")
                return super().confirm(prompt)

        with self.assertRaises(LaunchRefusedError) as sel_drift_ctx:
            sess_mod._plan_remote_slots(
                intent=RemoteLaunchIntent(None, "dev1", "launch"),
                instance="dev1",
                config_dir=self.cfg_dir,
                sandbox_root=self.sb_dir,
                adapters={"openai": ad_sel},
                provider_config=None,
                terminal=_MutatingSelTerminal(),
            )
        self.assertEqual(sel_drift_ctx.exception.code, "launch_config_drift")

        # Config drift after confirmation (during remote preflight) must refuse before opening any slot.
        cfg_file.write_text(dormant_toml, encoding="utf-8")
        cfg_file.chmod(0o600)
        opened_slots: list[str] = []

        class _SpyOpenAdapter(_FakeProviderAdapter):
            @contextlib.contextmanager
            def open_slot(self, *args, **kwargs):
                opened_slots.append("opened")
                with super().open_slot(*args, **kwargs) as handle:
                    yield handle

        def _mutating_preflight(_ssh, _bundle):
            cfg_file.write_text(dormant_toml + "\n# drifted during preflight\n", encoding="utf-8")
            cfg_file.chmod(0o600)
            return self.fake_pf

        errs: list[str] = []
        with mock.patch.object(sess_mod, "_install_bundle_if_needed", return_value=False):
            rc = run_remote_session(
                RemoteLaunchIntent(None, "devdrift", "launch", provider_filter="openai/personal"),
                script_dir=self.root,
                config_dir=self.cfg_dir,
                state_dir=self.state_dir,
                sandbox_root=self.sb_dir,
                home=self.home,
                env={"SSH_AUTH_SOCK": str(self.agent_sock)},
                adapters={"openai": _SpyOpenAdapter("openai", oa_instances)},
                provider_config=None,
                terminal=_FakeTerminal(),
                err_write=errs.append,
                deps=sess_mod.RemoteSessionDeps(
                    ip_resolver=lambda _h: "10.0.0.5",
                    ssh_keygen_bin=str(self.fake_keygen),
                    ssh_add_bin=str(self.fake_ssh_add),
                    bundle_builder=lambda _r: self.fake_bundle,
                    preflight_runner=_mutating_preflight,
                ),
            )
        self.assertEqual(rc, 1)
        self.assertEqual(opened_slots, [])
        self.assertTrue(any("Provider configuration or selection changed" in e for e in errs), msg=f"errs={errs}")

    def test_wiring_proofs_fa1_fa2_fa3_real_remote_session_without_injected_adapter_or_preflight(self):
        """F-A1/F-A2/F-A3: real --remote-session -> run_remote_session(adapters=None), default preflight, and push scan."""
        import importlib.util
        from oc_claude import live_route, t2c_pin, t2c_preflight, t2c_profiles, t2c_session_adapter

        work = Path(self._stack.enter_context(tempfile.TemporaryDirectory(prefix="oc-fa1-")))
        work.chmod(0o700)
        home = work / "home"
        cfg = home / ".config" / "oc-sandbox"
        state = home / ".local" / "share" / "oc-sandbox"
        sbox = home / "opencode-sandbox"
        claude_state = home / ".local" / "state" / "oc-sandbox" / "claude"
        for d in (work, home, cfg, state, sbox, claude_state):
            d.mkdir(parents=True, mode=0o700, exist_ok=True)

        # Real remote-ssh.env + known_hosts + pinned fake Claude install + real connected profile + billing attestation + providers.toml
        kh = cfg / "known_hosts"
        kh.write_text("remote.example.test ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestKey\n", encoding="utf-8")
        kh.chmod(0o600)
        (cfg / "remote-ssh.env").write_text(
            f"OC_SSH_TARGET=dev@remote.example.test\nOC_SSH_KNOWN_HOSTS={kh}\n",
            encoding="utf-8",
        )
        (cfg / "remote-ssh.env").chmod(0o600)
        src_inst = work / "claude-install"
        src_inst.mkdir(mode=0o700)
        (src_inst / "claude").write_text("#!/bin/sh\necho 2.1.257\n", encoding="ascii")
        (src_inst / "claude").chmod(0o700)
        mgr = t2c_profiles.ClaudeProfileManager(
            home_dir=home, config_root=cfg, sandbox_root=sbox, state_root=claude_state,
            allow_closed_live_route_for_testing=True,
        )
        mgr.connect(
            "work",
            install_root=src_inst,
            auth_runner=lambda _b, _c: t2c_profiles.AuthStatusResult(
                claude_version="2.1.257", entrypoint_relpath="claude",
                canonical_account_id="acct-fa1-remote-001",
            ),
            stream=io.StringIO(),
            billing_prompt_fn=lambda _p: "y",
        )
        providers_toml = (
            "[providers.claude.work]\n"
            'enabled = true\n'
            'auth_mode = "subscription"\n'
            'tools = "off"\n'
        )
        (cfg / "providers.toml").write_text(providers_toml, encoding="ascii")
        (cfg / "providers.toml").chmod(0o600)

        # Verify default scan_credentials=True STILL refuses empty mounted_homes for BOTH sandbox and bare remote,
        # while for_remote_placement() explicitly clears mounted_homes and disables only the local home scan.
        with (
            mock.patch.object(live_route, "LIVE_ROUTE_OPEN", True),
            mock.patch.object(live_route, "REQUIRED_CLOSED_GAPS_BEFORE_OPEN", ()),
            mock.patch.object(
                t2c_session_adapter, "probe_pinned_claude_version",
                side_effect=lambda r, p: (p.claude_version, t2c_pin.compute_tree_digest(r)),
            ),
            mock.patch.object(t2c_session_adapter, "read_observed_feature_flags", return_value={}),
        ):
            spec_work = ProviderInstanceSpec(kind="claude", label="work", enabled=True, auth_mode="subscription")
            local_empty = t2c_session_adapter.ClaudeT2cSessionAdapter(
                config_root=cfg, sandbox_root=sbox, home_dir=home, state_root=claude_state, placement="sandbox",
            )
            pf_local_empty = local_empty.preflight_instance(spec_work)
            self.assertEqual(pf_local_empty.readiness, ReadinessState.NEEDS_VERIFY)
            self.assertIn("empty_mounted_homes", pf_local_empty.route_policy or "")

            bare_remote = t2c_session_adapter.ClaudeT2cSessionAdapter(
                config_root=cfg, sandbox_root=sbox, home_dir=home, state_root=claude_state, placement="remote",
            )
            pf_bare_remote = bare_remote.preflight_instance(spec_work)
            self.assertEqual(pf_bare_remote.readiness, ReadinessState.NEEDS_VERIFY)
            self.assertIn("empty_mounted_homes", pf_bare_remote.route_policy or "")

            converted_remote = t2c_session_adapter.ClaudeT2cSessionAdapter(
                config_root=cfg, sandbox_root=sbox, home_dir=home, state_root=claude_state, mounted_homes=(sbox,),
            ).for_remote_placement()
            self.assertEqual(converted_remote._mounted_homes, ())
            self.assertFalse(converted_remote._scan_credentials)
            self.assertEqual(converted_remote.preflight_instance(spec_work).readiness, ReadinessState.READY)

        class _EmptyOpenAIBackend:
            class _Profiles:
                @staticmethod
                def snapshot():
                    return SimpleNamespace(active=None, saved=(), unpublished=())
            profiles = _Profiles()
            @staticmethod
            def active_label():
                return None

        # F-A1: real oc-openai-session.py --remote-session -> run_remote_cli_intent() -> run_remote_session(adapters=None)
        # with NO injected adapter and NO injected claude_preflight_runner!
        # Must fail on sig3 (empty_mounted_homes during planning) and pass here (reaches default preflight + ip_resolver).
        repo_root = Path(__file__).resolve().parents[1]
        entry_spec = importlib.util.spec_from_file_location("oc_openai_session_fa1", repo_root / "oc-openai-session.py")
        assert entry_spec is not None and entry_spec.loader is not None
        entry_mod = importlib.util.module_from_spec(entry_spec)
        entry_spec.loader.exec_module(entry_mod)

        host_preflight_calls: list[bool] = []
        shared_path_calls: list[Path] = []
        ip_calls: list[str] = []

        def _record_host_preflight(**_kw) -> bool:
            host_preflight_calls.append(True)
            return False

        def _record_shared_path(unit_path: Path, **_kw) -> None:
            shared_path_calls.append(unit_path)

        def _stop_at_ip(host: str) -> str:
            ip_calls.append(host)
            raise sess_mod.RemoteSessionError("stop_after_offline_wiring", "reached_ip_resolver", "done")

        orig_deps_cls = sess_mod.RemoteSessionDeps
        orig_read_intent = entry_mod._read_remote_intent
        orig_os_close = os.close

        def _safe_close(fd: int) -> None:
            if fd != 4:
                orig_os_close(fd)

        intent_payload = {
            "remote_name": None,
            "instance": "devfa1",
            "action": "launch",
            "provider_filter": "claude/work",
            "cwd": "/sandbox",
            "script_dir": str(repo_root),
            "config_dir": str(cfg),
            "state_dir": str(state),
            "sandbox_root": str(sbox),
        }
        rfd, wfd = os.pipe()
        os.write(wfd, (json.dumps(intent_payload) + "\n").encode("utf-8"))
        os.close(wfd)
        fake_term = _FakeTerminal()
        stderr_buf = io.StringIO()
        try:
            with (
                mock.patch.object(live_route, "LIVE_ROUTE_OPEN", True),
                mock.patch.object(live_route, "REQUIRED_CLOSED_GAPS_BEFORE_OPEN", ()),
                mock.patch.object(Path, "home", return_value=home),
                mock.patch("oc_openai.live.make_backend", return_value=_EmptyOpenAIBackend()),
                mock.patch.object(
                    t2c_session_adapter, "probe_pinned_claude_version",
                    side_effect=lambda r, p: (p.claude_version, t2c_pin.compute_tree_digest(r)),
                ),
                mock.patch.object(t2c_session_adapter, "read_observed_feature_flags", return_value={}),
                mock.patch.object(t2c_preflight, "verify_workstation_claude_host", side_effect=_record_host_preflight),
                mock.patch.object(t2c_preflight, "_verify_host_shared_path", side_effect=_record_shared_path),
                mock.patch.object(
                    sess_mod,
                    "RemoteSessionDeps",
                    side_effect=lambda: orig_deps_cls(
                        ip_resolver=_stop_at_ip,
                        ssh_keygen_bin=str(self.fake_keygen),
                        ssh_add_bin=str(self.fake_ssh_add),
                    ),
                ),
                mock.patch.object(entry_mod, "_admission_parent", return_value=os.getppid()),
                mock.patch.object(entry_mod, "_read_remote_intent", side_effect=lambda _fd: orig_read_intent(rfd)),
                mock.patch.object(entry_mod, "_load_package"),
                mock.patch.object(entry_mod.os, "close", side_effect=_safe_close),
                mock.patch("oc_openai.cli.StreamTerminal", return_value=fake_term),
                mock.patch.object(sys, "stderr", stderr_buf),
            ):
                rc_fa1 = entry_mod._run_remote_mode("local")
        finally:
            with contextlib.suppress(OSError):
                os.close(rfd)
        self.assertEqual(rc_fa1, 1)
        self.assertEqual(len(host_preflight_calls), 1, f"default verify_workstation_claude_preflight not reached; stderr={stderr_buf.getvalue()}")
        self.assertGreaterEqual(len(shared_path_calls), 3, f"expected bridge+bin+cfg unit paths checked; got {shared_path_calls}")
        self.assertEqual(len(ip_calls), 1, f"F-A1: adapters=None refused before ip_resolver; stderr={stderr_buf.getvalue()}")
        self.assertIn("reached_ip_resolver", stderr_buf.getvalue())

        # F-A2: real run_remote_session(adapters=None) using real default RemoteSessionDeps.claude_preflight_runner
        # (NOT injecting claude_preflight_runner): a workstation preflight failure MUST refuse BEFORE ip_resolver!
        ip_calls_fa2: list[str] = []
        errs_fa2: list[str] = []

        def _fail_workstation_host(**_kw):
            raise t2c_preflight.WorkstationClaudePreflightError(
                "claude_bwrap_missing", "bwrap missing on host", "install bubblewrap",
            )

        with (
            mock.patch.object(live_route, "LIVE_ROUTE_OPEN", True),
            mock.patch.object(live_route, "REQUIRED_CLOSED_GAPS_BEFORE_OPEN", ()),
            mock.patch("oc_openai.live.make_backend", return_value=_EmptyOpenAIBackend()),
            mock.patch.object(
                t2c_session_adapter, "probe_pinned_claude_version",
                side_effect=lambda r, p: (p.claude_version, t2c_pin.compute_tree_digest(r)),
            ),
            mock.patch.object(t2c_session_adapter, "read_observed_feature_flags", return_value={}),
            mock.patch.object(t2c_preflight, "verify_workstation_claude_host", side_effect=_fail_workstation_host),
        ):
            rc_fa2 = run_remote_session(
                RemoteLaunchIntent(None, "devfa2", "launch", provider_filter="claude/work"),
                script_dir=repo_root,
                config_dir=cfg,
                state_dir=state,
                sandbox_root=sbox,
                home=home,
                adapters=None,
                terminal=_FakeTerminal(),
                err_write=errs_fa2.append,
                deps=orig_deps_cls(
                    ip_resolver=lambda h: (ip_calls_fa2.append(h), "10.0.0.5")[1],
                    ssh_keygen_bin=str(self.fake_keygen),
                    ssh_add_bin=str(self.fake_ssh_add),
                ),
            )
        self.assertEqual(rc_fa2, 1)
        self.assertEqual(ip_calls_fa2, [], f"F-A2: ip_resolver reached despite preflight error; errs={errs_fa2}")
        self.assertTrue(any("bwrap missing" in e or "claude_bwrap_missing" in e for e in errs_fa2), errs_fa2)

        # F-A3: real run_remote_session(adapters=None) with push_workspace containing competing .claude/.credentials.json
        # MUST refuse in _scan_outbound_push_for_claude() BEFORE ip_resolver!
        push_dir = sbox / "push-fa3"
        (push_dir / ".claude").mkdir(parents=True, mode=0o700)
        (push_dir / ".claude" / ".credentials.json").write_text('{"oauth":true}\n', encoding="utf-8")
        (push_dir / ".claude" / ".credentials.json").chmod(0o600)
        ip_calls_fa3: list[str] = []
        errs_fa3: list[str] = []
        with (
            mock.patch.object(live_route, "LIVE_ROUTE_OPEN", True),
            mock.patch.object(live_route, "REQUIRED_CLOSED_GAPS_BEFORE_OPEN", ()),
            mock.patch("oc_openai.live.make_backend", return_value=_EmptyOpenAIBackend()),
            mock.patch.object(
                t2c_session_adapter, "probe_pinned_claude_version",
                side_effect=lambda r, p: (p.claude_version, t2c_pin.compute_tree_digest(r)),
            ),
            mock.patch.object(t2c_session_adapter, "read_observed_feature_flags", return_value={}),
        ):
            rc_fa3 = run_remote_session(
                RemoteLaunchIntent(
                    None, "devfa3", "launch", provider_filter="claude/work", push_workspace=str(push_dir),
                ),
                script_dir=repo_root,
                config_dir=cfg,
                state_dir=state,
                sandbox_root=sbox,
                home=home,
                adapters=None,
                terminal=_FakeTerminal(),
                err_write=errs_fa3.append,
                deps=sess_mod.RemoteSessionDeps(
                    ip_resolver=lambda h: (ip_calls_fa3.append(h), "10.0.0.5")[1],
                    ssh_keygen_bin=str(self.fake_keygen),
                    ssh_add_bin=str(self.fake_ssh_add),
                    claude_preflight_runner=lambda *_a, **_k: None,
                ),
            )
        self.assertEqual(rc_fa3, 1)
        self.assertEqual(ip_calls_fa3, [], f"F-A3: ip_resolver reached despite competing outbound creds; errs={errs_fa3}")
        self.assertTrue(any("competing Claude credential" in e for e in errs_fa3), errs_fa3)

    def test_remote_start_gate2_upfront_tty_disclosure_errors_wait_and_disconnect(self) -> None:
        """Gate 2: real-entry TTY/UnverifiedCacheError, disclosure, 3-point snapshot, format_remote_error, wait loop, disconnect 255."""
        from oc_providers.catalog import LaunchRefusedError
        from oc_providers.contracts import ProviderIntegrityError

        repo_root = Path(__file__).resolve().parents[1]
        entry_script = repo_root / "oc-openai-session.py"

        # 1. Real-entry ./oc-sandbox -> oc-openai-session.py --remote-session non-TTY refusal BEFORE --push-workspace copy + -x / --build-images
        oc_sandbox = repo_root / "oc-sandbox"
        push_src = self.sb_dir / "proj-nontty"
        push_src.mkdir(mode=0o700)
        (push_src / "a.txt").write_text("hi\n", encoding="utf-8")
        work_env = self.cfg_dir / "remote-ssh.work.env"
        work_env.write_text(
            f"OC_SSH_TARGET=dev@remote.example.test\nOC_SSH_KNOWN_HOSTS={self.kh_file}\n",
            encoding="utf-8",
        )
        work_env.chmod(0o600)
        for cli_args, expected_phrase in (
            (["--remote=work", "-i", "dev1", "--push-workspace", str(push_src)], "Remote launch requires an interactive terminal; re-run 'oc-sandbox --remote=work -i dev1'"),
            (["--remote=work", "--build-images"], "Remote image build requires confirmation in an interactive terminal; run 'oc-sandbox --remote=work --build-images'"),
        ):
            res = subprocess.run(
                [str(oc_sandbox), *cli_args],
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                env={"HOME": str(self.home), "PATH": "/usr/bin:/bin", "LC_ALL": "C"},
                timeout=15,
                check=False,
            )
            self.assertEqual(res.returncode, 1, (cli_args, res.stderr))
            self.assertIn(expected_phrase, res.stderr)

        # Gate 1 r2 R1-8: -x (exec) is EXEMPT from upfront non-TTY refusal; reaches SSH/exec and gives clear message if attach fails non-interactively
        # The target is a loopback address, which the next step refuses: a host name would be looked up on the real network.
        loop_hosts = self.cfg_dir / "known_hosts.loop"
        loop_hosts.write_text("127.0.0.1 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestKey\n", encoding="utf-8")
        loop_hosts.chmod(0o600)
        loop_env = self.cfg_dir / "remote-ssh.loop.env"
        loop_env.write_text(f"OC_SSH_TARGET=dev@127.0.0.1\nOC_SSH_KNOWN_HOSTS={loop_hosts}\n", encoding="utf-8")
        loop_env.chmod(0o600)
        res_x_entry = subprocess.run(
            [str(oc_sandbox), "--remote=loop", "-i", "dev1", "-x"],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            env={"HOME": str(self.home), "PATH": "/usr/bin:/bin", "LC_ALL": "C"},
            timeout=15,
            check=False,
        )
        self.assertEqual(res_x_entry.returncode, 1)
        self.assertNotIn("requires an interactive terminal", res_x_entry.stderr)
        self.assertIn("Refusing loopback remote SSH target", res_x_entry.stderr)

        # In-process _verify_upfront_attended_terminal checks (launch and build-images w/o -y refused; exec and build-images -y allowed)
        for unatt_intent in (
            RemoteLaunchIntent("work", "dev1", "launch"),
            RemoteLaunchIntent("work", "dev1", "build-images", assume_yes=False),
        ):
            with self.assertRaises(RemoteSessionError) as e_up:
                sess_mod._verify_upfront_attended_terminal(unatt_intent, "dev1", None)
            self.assertEqual(e_up.exception.code, "unattended_terminal")
        for allowed_intent in (
            RemoteLaunchIntent("work", "dev1", "exec"),
            RemoteLaunchIntent("work", "dev1", "build-images", assume_yes=True),
        ):
            sess_mod._verify_upfront_attended_terminal(allowed_intent, "dev1", None)

        # When exec (-x) attach exits non-zero without an attended terminal, emit clear terminal message
        exec_errs: list[str] = []
        fail_att = mock.MagicMock(pid=999988)
        fail_att.wait.return_value = 1
        fail_att.poll.return_value = 1
        with mock.patch.object(sess_mod.HardenedSshClient, "run_exec", return_value=mock.MagicMock(returncode=0, stdout=b"{}", stderr=b"")):
            rc_x_fail = run_remote_session(
                RemoteLaunchIntent("work", "dev1", "exec"),
                script_dir=self.root,
                config_dir=self.cfg_dir,
                state_dir=self.state_dir,
                sandbox_root=self.sb_dir,
                home=self.home,
                terminal=None,
                err_write=exec_errs.append,
                env={"SSH_AUTH_SOCK": str(self.agent_sock)},
                deps=sess_mod.RemoteSessionDeps(
                    ssh_keygen_bin=str(self.fake_keygen),
                    ssh_add_bin=str(self.fake_ssh_add),
                    ip_resolver=lambda _h: "10.20.30.40",
                    bundle_builder=lambda _s: self.fake_bundle,
                    attach_spawner=lambda *_a, **_k: fail_att,
                ),
            )
        self.assertEqual(rc_x_fail, 1)
        self.assertTrue(
            any("Remote shell attach (-x) failed without an interactive terminal" in e and "--remote=work -i dev1 -x" in e for e in exec_errs),
            exec_errs,
        )

        # 2. Real-entry Item 4.1: oc-openai-session.py _run_remote_mode surfaces exact rm -r -- remediation on UnverifiedCacheError
        import importlib.util as _imp_util

        spec = _imp_util.spec_from_file_location("oc_openai_session_g2", entry_script)
        assert spec is not None and spec.loader is not None
        entry_mod = _imp_util.module_from_spec(spec)
        spec.loader.exec_module(entry_mod)
        fake_cache_dir = self.root / "fake-cache-pkg" / "oc_remote" / "__pycache__"
        fake_cache_dir.mkdir(parents=True, mode=0o700)
        err_buf = io.StringIO()
        with (
            mock.patch.object(entry_mod, "_admission_parent", return_value=1234),
            mock.patch.object(entry_mod, "_read_remote_intent", return_value={}),
            mock.patch.object(entry_mod.os, "close"),
            mock.patch.object(entry_mod, "_load_package", side_effect=entry_mod.UnverifiedCacheError(fake_cache_dir)),
            contextlib.redirect_stderr(err_buf),
        ):
            rc_cache = entry_mod._run_remote_mode("local")
        self.assertEqual(rc_cache, 1)
        self.assertIn(f"rm -r -- {fake_cache_dir}", err_buf.getvalue())
        self.assertNotIn("supervisor unavailable", err_buf.getvalue())

        # Also test fallback to generic message if cache_dir is malformed (control char)
        bad_cache_dir = Path("/tmp/bad\x01/__pycache__")
        err_buf2 = io.StringIO()
        with (
            mock.patch.object(entry_mod, "_admission_parent", return_value=1234),
            mock.patch.object(entry_mod, "_read_remote_intent", return_value={}),
            mock.patch.object(entry_mod.os, "close"),
            mock.patch.object(entry_mod, "_load_package", side_effect=entry_mod.UnverifiedCacheError(bad_cache_dir)),
            contextlib.redirect_stderr(err_buf2),
        ):
            rc_cache2 = entry_mod._run_remote_mode("local")
        self.assertEqual(rc_cache2, 1)
        self.assertIn("supervisor unavailable", err_buf2.getvalue())

        # 3. Item 2: _confirm_remote_image_build fails closed on non-attended terminal without calling confirm()
        class _UnattendedTerm:
            def __init__(self) -> None:
                self.confirmed = False

            def attended(self) -> bool:
                return False

            def write(self, _m: str) -> None:
                pass

            def confirm(self, _p: str) -> bool:
                self.confirmed = True
                return True

        unatt = _UnattendedTerm()
        prof = RemoteProfile("work", self.env_file, "dev", "remote.example.test", 22, self.kh_file, "/usr/bin/podman", "env", None, None)
        with self.assertRaises(RemoteSessionError) as e_unatt:
            sess_mod._confirm_remote_image_build(
                profile=prof,
                remote_flag="--remote=work",
                roles_with_reasons=[("agent", "missing")],
                assume_yes=False,
                for_launch=True,
                terminal=unatt,
                out_write=lambda _s: None,
            )
        self.assertEqual(e_unatt.exception.code, "missing_remote_images")
        self.assertFalse(unatt.confirmed)

        # 4. Item 3: General remote-admin disclosure fires for non-Claude providers with Workspace: <host>:<cwd>, and missing disclosure fails closed
        oa = _FakeProviderAdapter("openai", {"main": ("Main GPT", ("gpt-5.4",))})
        oa_cfg = ProviderConfig(instances=oa.discover_instances(), launch=LaunchDefaults(mini=False), provider_defaults={})
        term_oa = _FakeTerminal()
        plan_oa, *_ = sess_mod._plan_remote_slots_checked(
            intent=RemoteLaunchIntent("work", "dev1", "launch", cwd="/sandbox/app"),
            instance="dev1",
            config_dir=self.cfg_dir,
            adapters={"openai": oa},
            provider_config=oa_cfg,
            terminal=term_oa,
            remote_host="remote.example.test",
        )
        self.assertEqual(len(plan_oa.admitted), 1)
        self.assertTrue(any("Remote custody disclosure (remote.example.test)" in m and "remote SSH user or root" in m for m in term_oa.messages), term_oa.messages)
        self.assertTrue(any("remote.example.test:/sandbox/app" in m for m in term_oa.messages), term_oa.messages)
        self.assertFalse(any("Remote Claude custody disclosure" in m for m in term_oa.messages))

        from types import SimpleNamespace as _NS

        fake_admitted = _NS(admitted=(_NS(spec=_NS(kind="openai")),))
        with mock.patch.object(sess_mod, "plan_interactive_launch", return_value=fake_admitted):
            with self.assertRaises(ProviderIntegrityError):
                sess_mod._plan_remote_slots_checked(
                    intent=RemoteLaunchIntent("work", "dev1", "launch"),
                    instance="dev1",
                    config_dir=self.cfg_dir,
                    adapters={"openai": oa},
                    provider_config=oa_cfg,
                    terminal=_FakeTerminal(),
                    remote_host="remote.example.test",
                )
        # Missing Claude disclosure when Claude is admitted fails closed even if general disclosure fired
        fake_cl_admitted = _NS(admitted=(_NS(spec=_NS(kind="claude")),))

        def _fake_plan_gen_only(*_a, terminal, **_kw):
            terminal.confirm("Start interactive OpenCode session for instance 'dev1'?")
            terminal.confirm("Start interactive OpenCode session for instance 'dev1'?")
            return fake_cl_admitted

        with mock.patch.object(sess_mod, "plan_interactive_launch", side_effect=_fake_plan_gen_only):
            with self.assertRaises(ProviderIntegrityError) as e_cl_disc:
                sess_mod._plan_remote_slots_checked(
                    intent=RemoteLaunchIntent("work", "dev1", "launch"),
                    instance="dev1",
                    config_dir=self.cfg_dir,
                    adapters={"openai": oa},
                    provider_config=oa_cfg,
                    terminal=_FakeTerminal(),
                    remote_host="remote.example.test",
                )
        self.assertEqual(e_cl_disc.exception.code, "remote_claude_disclosure_missing")

        # Item 5: _run_remote_build_images_flow invokes before_install() right after [y/N] and BEFORE bundle install
        pf_missing = PreflightResult(
            runtime_root="/run/user/1000", podman_version="5.4.0", selinux_enforcing=True,
            disk_free_bytes=10 * 1024**3, image_ids={}, image_status={"agent": "missing", "relay": "missing"},
        )
        with (
            mock.patch.object(sess_mod, "_install_bundle_if_needed") as m_inst,
            self.assertRaises(LaunchRefusedError),
        ):
            sess_mod._run_remote_build_images_flow(
                intent=RemoteLaunchIntent("work", "dev1", "launch"),
                profile=prof,
                ssh=mock.MagicMock(),
                bundle=self.fake_bundle,
                pf=pf_missing,
                preflight_runner=lambda _s, _b: self.fake_pf,
                terminal=_FakeTerminal(),
                out_write=lambda _s: None,
                for_launch=True,
                before_install=lambda: (_ for _ in ()).throw(LaunchRefusedError("launch_config_drift", "changed")),
            )
        m_inst.assert_not_called()

        # 5. Item 6: format_remote_error strict revalidation, action-aware prefixes, LaunchRefusedError, PreflightError ledger_corrupt
        self.assertNotIn("bad;rm", format_remote_error(WorkerError("instance_already_active", "busy"), remote_name="bad;rm", instance="bad/inst"))
        self.assertNotIn("<INST>", format_remote_error(WorkerError("instance_already_active", "busy"), remote_name="work", instance="dev1"))
        self.assertIn("Remote launch failed:", format_remote_error(RemoteSessionError("c", "boom", "next"), action="launch"))
        self.assertIn("Remote command failed:", format_remote_error(RemoteSessionError("c", "boom", "next"), action="exec"))
        self.assertIn("Remote command failed:", format_remote_error(RemoteSessionError("c", "boom", "next"), action="build-images"))
        self.assertIn("Remote command failed:", format_remote_error(RemoteSessionError("c", "boom", "next"), action="delete"))
        self.assertIn("oc-sandbox --remote=work -l", format_remote_error(WorkerError("agent_container_not_found", "gone"), remote_name="work", instance="dev1"))
        self.assertIn("without -C", format_remote_error(WorkerError("invalid_cwd", "bad"), remote_name="work", instance="dev1"))
        self.assertIn("cancelled", format_remote_error(LaunchRefusedError("cancelled", "user cancelled"), remote_name="work", instance="dev1"))
        lr_msg = format_remote_error(LaunchRefusedError("no_providers", "No providers ready."), remote_name="work", action="launch")
        self.assertNotIn("--preflight", lr_msg)
        lc_msg = format_remote_error(
            PreflightError("ledger_corrupt", "corrupt", remediation="run 'oc-sandbox --remote --build-images'"),
            remote_name="work",
        )
        self.assertIn("oc-sandbox --remote=work --build-images", lc_msg)

        # 6. Item 4.3 Phase C-pre negative controls: mandatory State.Status=="created", non-bind, duplicate, OPENCODE_CONFIG_DIR, bad TERM, bad opencode_xdg
        self.assertEqual(sess_mod._rewrite_remote_placeholders("flag --remote-foo and --remote -l", remote_flag="--remote=work", instance="dev1"), "flag --remote-foo and --remote=work -l")
        base_ok = {
            "agent_inspect": _valid_agent_inspect(_IMG_AGENT, "/s", "s0:c1,c2"),
            "opencode_xdg_valid": True,
            "opencode_xdg_empty": True,
        }
        verify_agent_inspection(base_ok, agent_image_id=_IMG_AGENT, seccomp_path="/s", agent_mcs_level="s0:c1,c2")
        no_state_insp = _valid_agent_inspect(_IMG_AGENT, "/s", "s0:c1,c2")
        no_state_insp.pop("State")
        bad_nonbind = _valid_agent_inspect(_IMG_AGENT, "/s", "s0:c1,c2")
        bad_nonbind["Mounts"][0]["Type"] = "volume"  # type: ignore[index]
        bad_dup = _valid_agent_inspect(_IMG_AGENT, "/s", "s0:c1,c2")
        bad_dup["Mounts"].append(dict(bad_dup["Mounts"][0]))  # type: ignore[union-attr]
        for bad_cpre, expected_cause in (
            ({**base_ok, "agent_inspect": no_state_insp}, "created state before attach"),
            ({**base_ok, "agent_inspect": {**no_state_insp, "State": "bad"}}, "created state before attach"),
            ({**base_ok, "agent_inspect": {**no_state_insp, "State": {}}}, "created state before attach"),
            ({**base_ok, "agent_inspect": bad_nonbind}, "non-bind agent mount refused"),
            ({**base_ok, "agent_inspect": bad_dup}, "duplicate agent mount"),
            ({**base_ok, "agent_inspect": _valid_agent_inspect(_IMG_AGENT, "/s", "s0:c1,c2", env_extra=("OPENCODE_CONFIG_DIR=/sandbox",))}, "OPENCODE_CONFIG_DIR"),
            ({**base_ok, "opencode_xdg_valid": False}, "opencode-xdg custody"),
            ({**base_ok, "opencode_xdg_empty": False}, "opencode-xdg/opencode must be empty"),
            ({**base_ok, "agent_inspect": _valid_agent_inspect(_IMG_AGENT, "/s", "s0:c1,c2", status="running", pid=6000)}, "created state before attach"),
        ):
            with self.assertRaises(RemoteSessionError) as e_cp:
                verify_agent_inspection(bad_cpre, agent_image_id=_IMG_AGENT, seccomp_path="/s", agent_mcs_level="s0:c1,c2")
            self.assertIn(expected_cause, e_cp.exception.cause)
        with self.assertRaises(RemoteSessionError):
            verify_agent_inspection(base_ok, agent_image_id=_IMG_AGENT, seccomp_path="/s", agent_mcs_level="s0:c1,c2", expected_term="vt100")

        # Phase C-post identity verification (agent_container_id, agent_image_id, agent_inspect)
        lbl_post = "system_u:object_r:container_file_t:s0:c1,c2"
        post_id_ok = {
            "status": "running",
            "agent_container_id": _AGENT_CID,
            "agent_image_id": _IMG_AGENT,
            "agent_inspect": [_valid_agent_inspect(_IMG_AGENT, "/s", "s0:c1,c2", status="running", pid=6000)],
            "process_label": "system_u:system_r:container_t:s0:c1,c2",
            "opencode_xdg_valid": True,
            "opencode_xdg_empty": True,
            "opencode_xdg_mount_labels": {
                "/etc/opencode-xdg": lbl_post,
                "/etc/opencode-xdg/opencode": lbl_post,
                "/etc/opencode-xdg/restore-xdg.sh": lbl_post,
            },
        }
        sess_mod.verify_agent_poststart(
            post_id_ok, agent_mcs_level="s0:c1,c2", expected_agent_container_id=_AGENT_CID, agent_image_id=_IMG_AGENT,
        )
        post_id_no_insp = {k: v for k, v in post_id_ok.items() if k != "agent_inspect"}
        for bad_post_id, expected_post_cause in (
            (post_id_no_insp, "agent_inspect missing"),
            ({**post_id_ok, "agent_container_id": "0" * 64}, "container ID mismatch"),
            ({**post_id_ok, "agent_inspect": [_valid_agent_inspect(_IMG_AGENT, "/s", "s0:c1,c2", cid="0" * 64, status="running", pid=6000)]}, "container ID mismatch"),
            ({**post_id_ok, "agent_image_id": "0" * 64}, "image ID mismatch"),
            ({**post_id_ok, "agent_inspect": [_valid_agent_inspect("0" * 64, "/s", "s0:c1,c2", status="running", pid=6000)]}, "image ID mismatch"),
            ({**post_id_ok, "agent_inspect": [_valid_agent_inspect(_IMG_AGENT, "/s", "s0:c1,c2", status="created", pid=0)]}, "inspect posture mismatch"),
        ):
            with self.assertRaises(RemoteSessionError) as e_pi:
                sess_mod.verify_agent_poststart(
                    bad_post_id, agent_mcs_level="s0:c1,c2", expected_agent_container_id=_AGENT_CID, agent_image_id=_IMG_AGENT,
                )
            self.assertIn(expected_post_cause, e_pi.exception.cause)

        # 7. Option (a) _wait_for_agent_started: single stderr progress line after 5s while created, dead attach/tunnel abort, 180s timeout
        lbl = "system_u:object_r:container_file_t:s0:c1,c2"
        post_ok = {
            "status": "running",
            "process_label": "system_u:system_r:container_t:s0:c1,c2",
            "opencode_xdg_valid": True,
            "opencode_xdg_empty": True,
            "opencode_xdg_mount_labels": {
                "/etc/opencode-xdg": lbl,
                "/etc/opencode-xdg/opencode": lbl,
                "/etc/opencode-xdg/restore-xdg.sh": lbl,
            },
        }
        replies = iter([{"status": "created"}, {"status": "created"}, {"status": "created"}, post_ok])
        fake_ctrl = mock.MagicMock()
        fake_ctrl_proc = mock.MagicMock()
        fake_ctrl_proc.poll.return_value = None
        fake_ctrl.call.side_effect = lambda *_a, **_k: next(replies)
        fake_att = mock.MagicMock()
        fake_att.poll.return_value = None
        fake_tun = mock.MagicMock()
        fake_tun.poll.return_value = None
        clock = iter([0.0, 0.5, 6.0, 6.5, 7.0, 7.5, 8.0])
        prog_lines: list[str] = []
        res_post = sess_mod._wait_for_agent_started(
            ctrl=fake_ctrl,
            attach_proc=fake_att,
            tunnel_proc=fake_tun,
            control_proc=fake_ctrl_proc,
            agent_container_id=_AGENT_CID,
            host="remote.example.test",
            err_write=prog_lines.append,
            monotonic=lambda: next(clock),
            sleep=lambda _s: None,
        )
        self.assertEqual(res_post["status"], "running")
        self.assertEqual(len(prog_lines), 1)
        self.assertIn("Preparing the workspace on remote.example.test", prog_lines[0])

        # Dead attach_proc aborts immediately
        dead_att = mock.MagicMock()
        dead_att.poll.return_value = 255
        with self.assertRaises(RemoteSessionError) as e_att:
            sess_mod._wait_for_agent_started(
                ctrl=fake_ctrl, attach_proc=dead_att, tunnel_proc=fake_tun, control_proc=fake_ctrl_proc,
                agent_container_id=_AGENT_CID, host="remote.example.test", err_write=lambda _s: None,
            )
        self.assertEqual(e_att.exception.code, "attach_exited_before_start")

        # Dead tunnel_proc aborts immediately
        dead_tun = mock.MagicMock()
        dead_tun.poll.return_value = 1
        with self.assertRaises(RemoteSessionError) as e_tun:
            sess_mod._wait_for_agent_started(
                ctrl=fake_ctrl, attach_proc=fake_att, tunnel_proc=dead_tun, control_proc=fake_ctrl_proc,
                agent_container_id=_AGENT_CID, host="remote.example.test", err_write=lambda _s: None,
            )
        self.assertEqual(e_tun.exception.code, "transport_exited_before_start")

        # 180s timeout produces clear :Z relabeling message
        t_clock = iter([0.0, 181.0, 181.0])
        fake_ctrl_to = mock.MagicMock()
        fake_ctrl_to.call.return_value = {"status": "created"}
        with self.assertRaises(RemoteSessionError) as e_to:
            sess_mod._wait_for_agent_started(
                ctrl=fake_ctrl_to, attach_proc=fake_att, tunnel_proc=fake_tun, control_proc=fake_ctrl_proc,
                agent_container_id=_AGENT_CID, host="remote.example.test", err_write=lambda _s: None,
                monotonic=lambda: next(t_clock), sleep=lambda _s: None,
            )
        self.assertEqual(e_to.exception.code, "agent_start_timeout")
        self.assertIn(":Z", e_to.exception.cause)

        # 8. Disconnect (attach rc == 255) -> _run_attach_with_watchdog returns _STATE_DISCONNECTED; _retire_after_session keeps pod & marks disconnected
        att_255 = mock.MagicMock()
        att_255.poll.return_value = 255
        tun_ok = mock.MagicMock()
        tun_ok.poll.return_value = None
        ctrl_ok = mock.MagicMock()
        ctrl_ok.poll.return_value = None
        rc_255, reason_255 = sess_mod._run_attach_with_watchdog(att_255, tun_ok, ctrl_ok, ())
        self.assertEqual((rc_255, reason_255), (255, sess_mod._STATE_DISCONNECTED))

        rec_p = self.state_dir / "disc.json"
        rec_p.write_text(json.dumps({"state": "active", "instance": "dev1"}), encoding="utf-8")
        ctrl_disc = mock.MagicMock()
        with mock.patch.object(sess_mod, "terminate_process_group"):
            sess_mod._retire_after_session(
                ctrl=ctrl_disc,
                control_proc=ctrl_ok,
                tunnel_proc=tun_ok,
                attach_proc=att_255,
                handles=(),
                disconnect_reason=sess_mod._STATE_DISCONNECTED,
                pod_id=_POD_ID,
                record_path=rec_p,
                session_id="a" * 32,
                instance="dev1",
                profile_key="work",
                agent_started=True,
            )
        ctrl_disc.call.assert_not_called()
        self.assertEqual(json.loads(rec_p.read_text(encoding="utf-8"))["state"], sess_mod._STATE_DISCONNECTED)

        # Normal exit summary mentions conversation history is not kept and exact remote_flag
        norm_outs: list[str] = []
        fake_ssh_sum = mock.MagicMock()
        with mock.patch.object(sess_mod, "_run_one_shot_worker", return_value={"instances": [{"instance": "dev1", "workspace_count": 2}]}):
            sess_mod._report_exit_workspace_summary(
                ssh=fake_ssh_sum,
                bundle=self.fake_bundle,
                profile=prof,
                instance="dev1",
                workspace_dir="/var/tmp/ws-1",
                workspace_reused=False,
                out_write=norm_outs.append,
                remote_flag="--remote=work",
            )
        joined_norm = "\n".join(norm_outs)
        self.assertIn("conversation history", joined_norm.lower())
        self.assertIn("oc-sandbox --remote=work -i dev1 pull-patch", joined_norm)
        self.assertIn("oc-sandbox --remote=work -i dev1 pull-files", joined_norm)

    def test_remote_start_gate2_r2_slow_relabel_over_20s_cleanup_and_snapshot(self) -> None:
        """Gate 2 r2: >20s :Z inspect blocking succeeds with 1 progress line, alternate-screen reset, truthful retire timeout, and no-build post-install verify_snapshot."""
        # 1. Worker + workstation poll loop survives >20s of blocked `podman container inspect` (8 x 3s = 24s) during :Z relabeling!
        work_d = self.root / "r2-slow-z"
        work_d.mkdir(mode=0o700)
        rt_base = work_d / "rt"
        rt_base.mkdir(mode=0o700)
        work_root = work_d / "work"
        work_root.mkdir(mode=0o700)
        seccomp_holder = [""]
        relay_mcs_holder: list[str] = []
        agent_mcs_holder = [""]
        sim_pm = _SimulatedRemotePodman(
            seccomp_path_holder=seccomp_holder,
            relay_mcs_holder=relay_mcs_holder,
            agent_mcs_holder=agent_mcs_holder,
        )
        inspect_timeouts_left = [8]

        def _slow_z_pm(podman_bin: str, args: Sequence[str]) -> str:
            if args[:2] == ("container", "inspect") and args[-1] == _AGENT_CID and sim_pm.agent_started and inspect_timeouts_left[0] > 0:
                inspect_timeouts_left[0] -= 1
                raise WorkerError("podman_timeout", "Podman command timed out")
            return sim_pm(podman_bin, args)

        sup = RemoteSessionSupervisor(
            work_root=work_root,
            relay_source_files={"session_relay.py": b"#h\n", "relay.py": b"#r\n"},
            podman_run=_slow_z_pm,
            set_sock_con=lambda _c: None,
            seccomp_builder=lambda p: (seccomp_holder.__setitem__(0, str(p)), derive_remote_seccomp_profile(p, base_profile_path=self.base_seccomp))[1],
            read_xattr=lambda p: f"system_u:object_r:container_file_t:{relay_mcs_holder[int(p.parent.name[1:])] if (p.parent.name.startswith('s') and p.parent.name[1:].isdigit()) else agent_mcs_holder[0]}",
            read_proc_label=lambda pid: f"system_u:system_r:container_t:{agent_mcs_holder[0] if pid == 6000 else relay_mcs_holder[pid - 5000]}",
            runtime_root_resolver=lambda: rt_base,
            tunnel_wait_s=1.0,
            ready_wait_s=1.0,
        )
        prep = sup.op_prepare_session(
            {
                "session_id": "a" * 32, "sid12": "a" * 12, "instance": "slowz",
                "slot_count": 1, "ttl_seconds": 300, "agent_image_id": _IMG_AGENT, "relay_image_id": _IMG_RELAY,
            }
        )
        agent_mcs_holder[0] = str(prep["agent_mcs_level"])
        relay_mcs_holder[:] = [str(m) for m in prep["relay_mcs_levels"]]  # type: ignore[union-attr]
        srv = _make_unix_server(Path(prep["remote_ssh_in_socks"][0]))  # type: ignore[index]
        try:
            sup.op_bind_bridges_and_create_relays(
                {"slots": [{"index": 0, "port": 8401, "incarnation": "i0", "generation": 1, "proof_hex": "6" * 64}]}
            )
            sup.op_inspect_relays_prestart({})
            sup.op_start_relays_and_verify({})
            sup.op_create_agent_and_inspect({"opencode_json": {"providers": {"openai": {}}}})
            sim_pm.agent_started = True  # attach-tui started podman start -ai; first 8 inspects block 3s each (>20s total!)

            virtual_now = [0.0]

            class _SupCtrl:
                def call(self, op: str, params: Mapping[str, object], *, reply_timeout_s: float = 15.0) -> dict[str, object]:
                    self.last_timeout = reply_timeout_s
                    if op == "verify-agent-started":
                        res = sup.op_verify_agent_started(params)
                        if res.get("busy"):
                            virtual_now[0] += 3.0
                        return res
                    raise AssertionError(op)

            fake_att = mock.MagicMock()
            fake_att.poll.return_value = None
            fake_tun = mock.MagicMock()
            fake_tun.poll.return_value = None
            fake_cp = mock.MagicMock()
            fake_cp.poll.return_value = None
            prog_msgs: list[str] = []
            post_res = sess_mod._wait_for_agent_started(
                ctrl=_SupCtrl(),  # type: ignore[arg-type]
                attach_proc=fake_att,
                tunnel_proc=fake_tun,
                control_proc=fake_cp,
                agent_container_id=_AGENT_CID,
                host="remote.example.test",
                err_write=prog_msgs.append,
                monotonic=lambda: virtual_now[0],
                sleep=lambda s: virtual_now.__setitem__(0, virtual_now[0] + s),
            )
            self.assertEqual(post_res["status"], "running")
            self.assertGreater(virtual_now[0], 20.0)
            self.assertEqual(len(prog_msgs), 1)
            self.assertTrue(prog_msgs[0].startswith("\rPreparing the workspace on remote.example.test"))
            self.assertTrue(prog_msgs[0].endswith("\r"))
            sess_mod.verify_agent_poststart(
                post_res,
                agent_mcs_level=agent_mcs_holder[0],
                expected_agent_container_id=_AGENT_CID,
                agent_image_id=_IMG_AGENT,
            )
        finally:
            sup.revoke_relays_fail_closed(remove_pod=True, purge_workspace=True)
            srv.close()

        # 2. Alternate-screen restore on post-attach failure AND truthful cleanup-incomplete message when retire RPC fails/times out
        term_rst = _FakeTerminal()
        ctrl_fail = mock.MagicMock()
        ctrl_fail.call.side_effect = RemoteSessionError("retire_timeout", "timed out", "retry")
        ctrl_p = mock.MagicMock()
        ctrl_p.poll.return_value = None
        att_p = mock.MagicMock()
        rec_p = self.state_dir / "retire-to.json"
        cleanup_errs: list[str] = []
        with mock.patch.object(sess_mod, "terminate_process_group"):
            retire_clean = sess_mod._retire_after_session(
                ctrl=ctrl_fail,
                control_proc=ctrl_p,
                tunnel_proc=None,
                attach_proc=att_p,
                handles=(),
                disconnect_reason="error",
                pod_id=_POD_ID,
                record_path=rec_p,
                session_id="b" * 32,
                instance="dev1",
                profile_key="work",
                agent_started=False,
            )
        self.assertFalse(retire_clean)
        sess_mod._restore_terminal_after_attach(term_rst)
        sess_mod._restore_terminal_after_attach(None)
        from types import SimpleNamespace as _NoWriteNS

        sess_mod._restore_terminal_after_attach(_NoWriteNS(attended=lambda: True))
        sess_mod._notify_incomplete_retire(
            host="remote.example.test",
            remote_flag="--remote=work",
            instance="dev1",
            err_write=cleanup_errs.append,
        )
        self.assertTrue(any("\x1b[?1049l\x1b[?25h" in m for m in term_rst.messages), term_rst.messages)
        self.assertEqual(len(cleanup_errs), 1)
        self.assertIn("did not finish in time", cleanup_errs[0])
        self.assertIn("oc-sandbox --remote=work -i dev1 -d", cleanup_errs[0])

        # 3. Post-install planned.verify_snapshot() runs in the NO-build (else:) branch before opening provider slots
        from oc_providers.catalog import LaunchRefusedError

        snap_calls = [0]

        def _snap_2nd_drifts() -> None:
            snap_calls[0] += 1
            if snap_calls[0] == 2:
                raise LaunchRefusedError("launch_config_drift", "changed during install")

        from types import SimpleNamespace as _NS

        oa = _FakeProviderAdapter("openai", {"main": ("Main GPT", ("gpt-5.4",))})
        planned_nb = sess_mod._PlannedRemoteLaunch(
            plan=_NS(admitted=(_NS(spec=_NS(kind="openai")),)),
            active_adapters={"openai": oa},
            slot_ports=(8401,),
            slot_tokens=("tok_" + "a" * 32,),
            opencode_cfg={"providers": {}},
            claude_routes=None,
            derived_cwd="/sandbox",
            verify_snapshot=_snap_2nd_drifts,
        )
        prof = RemoteProfile("work", self.env_file, "dev", "remote.example.test", 22, self.kh_file, "/usr/bin/podman", "env", None, None)
        conn_nb = sess_mod._RemoteConnection(
            profile=prof, resolved_ip="10.0.0.1", agent=ManagedAgent(self.agent_sock, "env", None),
            ssh=mock.MagicMock(), bundle=self.fake_bundle,
        )
        paths_nb = sess_mod._RemoteWorkstationPaths(
            script_dir=self.root, config_dir=self.cfg_dir, state_dir=self.state_dir,
            sandbox_root=self.sb_dir, home=self.home,
        )
        with (
            mock.patch.object(sess_mod, "_install_bundle_if_needed") as m_inst_nb,
            mock.patch.object(sess_mod, "_open_workstation_slots") as m_open_nb,
            self.assertRaises(LaunchRefusedError),
        ):
            sess_mod._execute_remote_launch(
                intent=RemoteLaunchIntent("work", "dev1", "launch"),
                instance="dev1",
                conn=conn_nb,
                paths=paths_nb,
                out_write=lambda _s: None,
                err_write=lambda _s: None,
                planned=planned_nb,
                deps=sess_mod.RemoteSessionDeps(preflight_runner=lambda _s, _b: self.fake_pf),
                sig_guard=sess_mod._RemoteSignalGuard(),
                terminal=_FakeTerminal(),
            )
        m_inst_nb.assert_called_once()
        m_open_nb.assert_not_called()
        self.assertEqual(snap_calls[0], 2)

        # 4. _execute_remote_launch calls _notify_incomplete_retire when _retire_after_session returns False
        planned_inc = sess_mod._PlannedRemoteLaunch(
            plan=_NS(admitted=(_NS(spec=_NS(kind="openai")),)),
            active_adapters={"openai": oa},
            slot_ports=(8401,),
            slot_tokens=("tok_" + "a" * 32,),
            opencode_cfg={"providers": {}},
            claude_routes=None,
            derived_cwd="/sandbox",
            verify_snapshot=lambda: None,
        )
        inc_errs: list[str] = []
        with (
            mock.patch.object(sess_mod, "_install_bundle_if_needed"),
            mock.patch.object(sess_mod, "_open_workstation_slots", return_value=[(mock.MagicMock(), {})]),
            mock.patch.object(sess_mod, "_run_remote_handshake", side_effect=RemoteSessionError("boom", "hand failed", "retry")),
            mock.patch.object(sess_mod, "_retire_after_session", return_value=False),
            self.assertRaises(RemoteSessionError),
        ):
            sess_mod._execute_remote_launch(
                intent=RemoteLaunchIntent("work", "dev1", "launch"),
                instance="dev1",
                conn=conn_nb,
                paths=paths_nb,
                out_write=lambda _s: None,
                err_write=inc_errs.append,
                planned=planned_inc,
                deps=sess_mod.RemoteSessionDeps(preflight_runner=lambda _s, _b: self.fake_pf),
                sig_guard=sess_mod._RemoteSignalGuard(),
                terminal=_FakeTerminal(),
            )
        self.assertEqual(len(inc_errs), 1)
        self.assertIn("did not finish in time", inc_errs[0])

        def _failed_handshake_with_pod(*, launch_state, **_kwargs):
            launch_state.pod_id = "a" * 64
            raise RemoteSessionError("fixture", "pod exists", "retry")

        failed_notices = []
        with (
            mock.patch.object(sess_mod, "_install_bundle_if_needed"),
            mock.patch.object(
                sess_mod, "_open_workstation_slots",
                return_value=[(mock.MagicMock(post_exit_notice=lambda: None), {})],
            ),
            mock.patch.object(sess_mod, "_run_remote_handshake", side_effect=_failed_handshake_with_pod),
            mock.patch.object(sess_mod, "write_session_record", side_effect=OSError("disk full")) as record_write,
            mock.patch.object(sess_mod, "terminate_process_group") as terminate,
            self.assertRaisesRegex(OSError, "disk full"),
        ):
            sess_mod._execute_remote_launch(
                intent=RemoteLaunchIntent("work", "dev1", "launch"), instance="dev1", conn=conn_nb, paths=paths_nb,
                out_write=failed_notices.append, err_write=failed_notices.append, planned=planned_inc,
                deps=sess_mod.RemoteSessionDeps(preflight_runner=lambda _s, _b: self.fake_pf),
                sig_guard=sess_mod._RemoteSignalGuard(), terminal=_FakeTerminal(),
            )
        record_write.assert_called_once()
        terminate.assert_any_call(conn_nb.ssh.open_control_process.return_value, grace_s=1.0)
        for command in ("--remote=work -l", "--remote=work -i dev1 -x", "--remote=work -i dev1 -d"):
            self.assertEqual("\n".join(failed_notices).count(command), 1)

    def test_remote_start_r3_check_order_and_poststart_identity_strict(self) -> None:
        """Offline profile/option/folder checks precede terminal check, which precedes packing/DNS/SSH; post-start agent_inspect and Id are mandatory."""
        dns_called = False
        agent_called = False

        def _forbid_dns(_host: str) -> str:
            nonlocal dns_called
            dns_called = True
            raise AssertionError("DNS resolver must not run")

        def _forbid_agent(*_a, **_k):
            nonlocal agent_called
            agent_called = True
            raise AssertionError("managed_ssh_agent must not run")

        deps = sess_mod.RemoteSessionDeps(
            ssh_keygen_bin=str(self.fake_keygen),
            ssh_add_bin=str(self.fake_ssh_add),
            ip_resolver=_forbid_dns,
            bundle_builder=lambda _s: self.fake_bundle,
        )

        # 1. Missing profile without terminal -> reports profile error (NOT terminal error) for both launch and --build-images
        for action in ("launch", "build-images"):
            errs: list[str] = []
            with mock.patch.object(sess_mod, "managed_ssh_agent", side_effect=_forbid_agent):
                rc = run_remote_session(
                    RemoteLaunchIntent("missingprof", "dev1", action, assume_yes=False),
                    script_dir=self.root,
                    config_dir=self.cfg_dir,
                    state_dir=self.state_dir,
                    sandbox_root=self.sb_dir,
                    home=self.home,
                    terminal=None,
                    err_write=errs.append,
                    deps=deps,
                )
            self.assertEqual(rc, 1)
            self.assertTrue(any("Remote SSH profile error" in e for e in errs), (action, errs))
            self.assertFalse(any("requires an interactive terminal" in e for e in errs), (action, errs))

        # 2. Valid profile + bad local folder without terminal -> reports local folder error before terminal check
        work_env = self.cfg_dir / "remote-ssh.r3prof.env"
        work_env.write_text(
            f"OC_SSH_TARGET=dev@remote.example.test\nOC_SSH_KNOWN_HOSTS={self.kh_file}\n",
            encoding="utf-8",
        )
        work_env.chmod(0o600)
        bad_dir_errs: list[str] = []
        with mock.patch.object(sess_mod, "managed_ssh_agent", side_effect=_forbid_agent):
            rc_bad_dir = run_remote_session(
                RemoteLaunchIntent("r3prof", "dev1", "launch", push_workspace=str(self.home / "outside")),
                script_dir=self.root,
                config_dir=self.cfg_dir,
                state_dir=self.state_dir,
                sandbox_root=self.sb_dir,
                home=self.home,
                terminal=None,
                err_write=bad_dir_errs.append,
                deps=deps,
            )
        self.assertEqual(rc_bad_dir, 1)
        self.assertFalse(any("requires an interactive terminal" in e for e in bad_dir_errs), bad_dir_errs)

        # 3. Valid profile + valid local folder without terminal -> reports terminal error BEFORE packing, DNS, or SSH agent
        valid_push = self.sb_dir / "r3-valid-push"
        valid_push.mkdir(mode=0o700)
        (valid_push / "f.txt").write_text("ok\n", encoding="utf-8")
        pack_called = False

        def _forbid_pack(*_a, **_k):
            nonlocal pack_called
            pack_called = True
            raise AssertionError("pack_outbound_workspace must not run without a terminal")

        for intent, expected_msg in (
            (RemoteLaunchIntent("r3prof", "dev1", "launch", push_workspace=str(valid_push)), "Remote launch requires an interactive terminal"),
            (RemoteLaunchIntent("r3prof", "dev1", "build-images", assume_yes=False), "Remote image build requires confirmation in an interactive terminal"),
        ):
            t_errs: list[str] = []
            with (
                mock.patch.object(sess_mod, "pack_outbound_workspace", side_effect=_forbid_pack),
                mock.patch.object(sess_mod, "managed_ssh_agent", side_effect=_forbid_agent),
            ):
                rc_t = run_remote_session(
                    intent,
                    script_dir=self.root,
                    config_dir=self.cfg_dir,
                    state_dir=self.state_dir,
                    sandbox_root=self.sb_dir,
                    home=self.home,
                    terminal=None,
                    err_write=t_errs.append,
                    deps=deps,
                )
            self.assertEqual(rc_t, 1)
            self.assertTrue(any(expected_msg in e for e in t_errs), (intent.action, t_errs))
        self.assertFalse(pack_called)
        self.assertFalse(dns_called)
        self.assertFalse(agent_called)

        # 4. _verify_poststart_identity requires agent_inspect and checks item Id unconditionally
        lbl = "system_u:object_r:container_file_t:s0:c1,c2"
        post_base = {
            "status": "running",
            "agent_container_id": _AGENT_CID,
            "agent_image_id": _IMG_AGENT,
            "agent_inspect": [_valid_agent_inspect(_IMG_AGENT, "/s", "s0:c1,c2", cid=_AGENT_CID, status="running", pid=6000)],
            "process_label": "system_u:system_r:container_t:s0:c1,c2",
            "opencode_xdg_valid": True,
            "opencode_xdg_empty": True,
            "opencode_xdg_mount_labels": {
                "/etc/opencode-xdg": lbl,
                "/etc/opencode-xdg/opencode": lbl,
                "/etc/opencode-xdg/restore-xdg.sh": lbl,
            },
        }
        sess_mod.verify_agent_poststart(
            post_base, agent_mcs_level="s0:c1,c2", expected_agent_container_id=_AGENT_CID, agent_image_id=_IMG_AGENT,
        )
        with self.assertRaises(RemoteSessionError) as e_miss:
            sess_mod.verify_agent_poststart(
                {k: v for k, v in post_base.items() if k != "agent_inspect"},
                agent_mcs_level="s0:c1,c2",
                expected_agent_container_id=_AGENT_CID,
                agent_image_id=_IMG_AGENT,
            )
        self.assertIn("agent_inspect missing", e_miss.exception.cause)
        with self.assertRaises(RemoteSessionError) as e_id:
            sess_mod.verify_agent_poststart(
                {
                    **post_base,
                    "agent_inspect": [_valid_agent_inspect(_IMG_AGENT, "/s", "s0:c1,c2", cid="f" * 64, status="running", pid=6000)],
                },
                agent_mcs_level="s0:c1,c2",
                expected_agent_container_id=_AGENT_CID,
                agent_image_id=_IMG_AGENT,
            )
        self.assertIn("container ID mismatch", e_id.exception.cause)


    def test_workstation_routes_activate_before_remote_grants_and_revoke_on_grant_error(self) -> None:
        """Deterministic forced-order test: workstation routes must be active before activate-grants runs."""
        events: list[str] = []
        orig_activate = sess_mod._activate_slot_routes
        orig_call = sess_mod.RemoteControlClient.call

        def spy_activate(handles: Sequence[SlotHandle]) -> None:
            events.append("activate_slot_routes")
            orig_activate(handles)

        def spy_call(ctrl_self, op: str, params=None, **kwargs):
            if op == "activate-grants":
                events.append("activate_grants")
            return orig_call(ctrl_self, op, params, **kwargs)

        with (
            mock.patch.object(sess_mod, "_activate_slot_routes", side_effect=spy_activate),
            mock.patch.object(sess_mod.RemoteControlClient, "call", spy_call),
        ):
            res = self._run_multi_provider_e2e(provider_filter="google/research")
        self.assertEqual(res["agent_errors"], [])
        self.assertEqual(res["rc"], 0)
        self.assertEqual(events, ["activate_slot_routes", "activate_grants"])

        # Failure in activate-grants after _activate_slot_routes still revokes and closes all brokers
        def fail_grants(ctrl_self, op: str, params=None, **kwargs):
            if op == "activate-grants":
                raise WorkerError("grant_failed", "simulated activate-grants failure")
            return orig_call(ctrl_self, op, params, **kwargs)

        with mock.patch.object(sess_mod.RemoteControlClient, "call", fail_grants):
            failed = self._run_multi_provider_e2e(provider_filter="google/research")
        self.assertEqual(failed["rc"], 1)
        for b in (*failed["openai_brokers"], *failed["google_brokers"]):  # type: ignore[misc]
            self.assertTrue(b.revoked)
            self.assertTrue(b.closed)

    def test_revoke_all_slots_before_waiting_for_open_request(self) -> None:
        first_revoked = threading.Event()
        second_revoked = threading.Event()
        first_close_started = threading.Event()
        request_finished = threading.Event()

        def close_first_broker() -> None:
            first_close_started.set()
            request_finished.wait()

        close_second_broker = mock.Mock()
        first = SlotHandle(
            0, "openai--a", "a", 8401, object(), object(), _FakeLease("i", 1), lambda _d: [],
            revoke_grant=first_revoked.set,
            close_broker=close_first_broker,
        )
        second = SlotHandle(
            1, "openai--b", "b", 8402, object(), object(), _FakeLease("j", 1), lambda _d: [],
            revoke_grant=second_revoked.set,
            close_broker=close_second_broker,
        )
        cleanup = threading.Thread(target=sess_mod._revoke_and_close_slots, args=([first, second],), daemon=True)
        cleanup.start()
        try:
            self.assertTrue(first_close_started.wait(timeout=5), "first broker close did not start")
            self.assertTrue(first_revoked.is_set())
            self.assertTrue(second_revoked.is_set(), "second grant is still active during first broker close")
            close_second_broker.assert_not_called()
        finally:
            request_finished.set()
            cleanup.join(timeout=5)
        self.assertFalse(cleanup.is_alive())
        close_second_broker.assert_called_once_with()

    def test_watchdog_classifies_transport_loss_and_account_revocation(self) -> None:
        """Deterministic forced-order test: tunnel/control loss or all_revoked beats attach rc=0 on the same poll."""
        cases = (
            ("tunnel_dead", 1, None, False),
            ("control_dead", None, 1, False),
            ("all_revoked", None, None, True),
        )
        for label, tun_rc, ctrl_rc, revoked_flag in cases:
            with self.subTest(case=label):
                rev_events: list[str] = []
                hold_notice = (
                    "Claude account 'personal' is on hold (post_run_scan_error). "
                    "Run `oc-sandbox claude recover-hold personal`."
                )
                handle = SlotHandle(
                    0, "openai--a", "a", 8401, object(), object(), _FakeLease("i", 1), lambda _d: [],
                    revoke_grant=lambda ev=rev_events: ev.append("revoke"),
                    close_broker=lambda ev=rev_events: ev.append("close"),
                    post_exit_notice=lambda: hold_notice,
                )
                att = mock.MagicMock(pid=999931, poll=mock.Mock(return_value=0), stdin=None, stdout=None, stderr=None)
                tun = mock.MagicMock(pid=999932, poll=mock.Mock(return_value=tun_rc))
                ctrl = mock.MagicMock(pid=999933, poll=mock.Mock(return_value=ctrl_rc))
                all_rev = threading.Event()
                if revoked_flag:
                    all_rev.set()
                with mock.patch.object(sess_mod, "terminate_process_group", side_effect=lambda *_a, **_kw: rev_events.append("attach exited")) as term_mock:
                    rc, reason = sess_mod._run_attach_with_watchdog(att, tun, ctrl, [handle], all_revoked=all_rev)
                sess_mod._write_attach_exit_notice(reason, [handle], rev_events.append, remote_flag="--remote", instance="test")
                expected = sess_mod._STATE_ACCOUNTS_REVOKED if revoked_flag else sess_mod._STATE_DISCONNECTED
                self.assertEqual((rc, reason), (1, expected))
                self.assertEqual(rev_events[:3], ["revoke", "close", "attach exited"])
                self.assertEqual(len(rev_events), 4 if revoked_flag else 5)
                if revoked_flag:
                    self.assertEqual(rev_events[3], hold_notice)
                else:
                    self.assertIn("SSH connection lost", rev_events[3])
                    self.assertEqual(rev_events[4], hold_notice)
                term_mock.assert_called_once()

    def test_watchdog_prioritizes_external_revocation_during_each_poll(self) -> None:
        for stage, return_code in (("tunnel", 1), ("control", 1), ("attach", 255)):
            with self.subTest(stage=stage):
                revoked = threading.Event()
                processes = {key: mock.Mock(poll=mock.Mock(return_value=None)) for key in ("attach", "tunnel", "control")}

                def exit_and_revoke():
                    revoked.set()
                    return return_code

                processes[stage].poll.side_effect = exit_and_revoke
                with mock.patch.object(sess_mod, "terminate_process_group"), mock.patch.object(sess_mod, "_close_proc_pipes"):
                    rc, reason = sess_mod._run_attach_with_watchdog(
                        processes["attach"], processes["tunnel"], processes["control"], [], all_revoked=revoked,
                    )
                self.assertEqual(rc, return_code)
                self.assertEqual(reason, sess_mod._STATE_ACCOUNTS_REVOKED)

    def test_attach_exit_notices_read_holds_after_cleanup_for_every_reason(self) -> None:
        for reason in ("normal_exit", sess_mod._STATE_DISCONNECTED, sess_mod._STATE_ACCOUNTS_REVOKED):
            with self.subTest(reason=reason):
                notices: list[str] = []
                late_hold: list[str] = []
                notice = mock.Mock(side_effect=lambda: next(iter(late_hold), None))
                empty = mock.Mock(return_value=None)
                handles = [
                    SimpleNamespace(revoke_grant=None, close_broker=lambda: late_hold.append("Claude account held"),
                                    post_exit_notice=notice),
                    SimpleNamespace(revoke_grant=None, close_broker=None, post_exit_notice=empty),
                ]
                with mock.patch.object(sess_mod, "terminate_process_group"):
                    self.assertTrue(sess_mod._retire_after_session(
                        ctrl=None, control_proc=None, tunnel_proc=None, handles=handles,
                        disconnect_reason=reason, pod_id=None, record_path=Path("/unused"),
                        session_id="test", instance="test", profile_key="test",
                    ))
                notice.assert_not_called()
                sess_mod._write_attach_exit_notice(reason, handles, notices.append, remote_flag="--remote", instance="test")
                notice.assert_called_once_with()
                empty.assert_called_once_with()
                if reason == sess_mod._STATE_DISCONNECTED:
                    self.assertEqual(len(notices), 2)
                    self.assertIn("SSH connection lost", notices[0])
                else:
                    self.assertEqual(len(notices), 1)
                self.assertEqual(notices[-1], "Claude account held")

    def test_account_retirement_names_the_kept_pod_commands_without_transport_loss(self) -> None:
        notices = []
        sess_mod._write_attach_exit_notice(
            sess_mod._STATE_ACCOUNTS_REVOKED, [], notices.append,
            remote_flag="--remote=work", instance="dev1", pod_kept=True,
        )
        notice, = notices
        self.assertIn("oc-sandbox --remote=work -l", notice)
        self.assertIn("oc-sandbox --remote=work -i dev1 -x", notice)
        self.assertIn("oc-sandbox --remote=work -i dev1 -d", notice)
        self.assertNotIn("SSH connection lost", notice)

    def test_incomplete_retirement_prints_pod_commands_once(self) -> None:
        notices = []
        sess_mod._write_attach_exit_notice(
            sess_mod._STATE_DISCONNECTED, [], notices.append,
            remote_flag="--remote=work", instance="dev1", pod_kept=True, cleanup_notice_follows=True,
        )
        sess_mod._notify_incomplete_retire(
            host="example.invalid", remote_flag="--remote=work", instance="dev1", err_write=notices.append,
        )
        view = "\n".join(notices)
        self.assertEqual(view.count("SSH connection lost"), 1)
        for command in ("--remote=work -l", "--remote=work -i dev1 -x", "--remote=work -i dev1 -d"):
            self.assertEqual(view.count(command), 1)


class PrintedFormTests(unittest.TestCase):
    def test_relay_memory_limit_bytes_matches_shared_constant(self) -> None:
        self.assertEqual(RELAY_MEMORY_LIMIT, "256m")
        self.assertEqual(sess_mod._RELAY_MEMORY_BYTES, 256 * 1024 * 1024)
        self.assertEqual(sess_mod._memory_limit_bytes("256m"), 256 * 1024 * 1024)
        self.assertEqual(sess_mod._memory_limit_bytes("1G"), 1024 * 1024 * 1024)
        for bad in ("", "0m", "256", "256k", "-256m"):
            with self.assertRaises(ValueError):
                sess_mod._memory_limit_bytes(bad)

    def test_session_objects_do_not_print_their_values(self) -> None:
        for cls in (sess_mod._RemoteConnection, sess_mod._HandshakeSessionSpec, sess_mod._PlannedRemoteLaunch):
            values = {name: f"value-of-{name}" for name in cls.__slots__}
            shown = repr(cls(**values))
            for name, value in values.items():
                with self.subTest(cls=cls.__name__, field=name):
                    self.assertNotIn(value, shown)


_NATIVE_SIGNOUT = """
import json, runpy, sys
from functools import partial
from pathlib import Path

checkout, state = sys.argv[1:3]
sys.argv = [str(Path(checkout) / "oc-openai.py"), "--host-mode", "local", "disconnect", "work"]
ns = runpy.run_path(sys.argv[0])
main = ns["main"]
real_load = main.__globals__["load_cli"]

def load_fixture(mode):
    cli = real_load(mode)
    from oc_openai import live
    from oc_openai.connection import Connection
    from oc_openai.connection_job import PhysicalHost
    sys.path.insert(0, str(Path(checkout) / "tests"))
    from test_openai_connection import FixtureTransport
    actual = PhysicalHost.observe()
    if actual is None:
        raise RuntimeError("native sign-out had no host proof")
    print(json.dumps([actual.machine, actual.boot]))
    make_backend = live.make_backend
    live._state_directory = lambda *_: Path(state).resolve(strict=True)
    live.Connection = partial(Connection, transport=FixtureTransport())
    from oc_orchestrator.runtime import configure_host_mode
    configure_host_mode("distrobox")

    def make_fixture_backend(*, host_mode):
        assert host_mode == "local"
        return make_backend(host_mode=host_mode)

    live.make_backend = make_fixture_backend
    return cli

main.__globals__["load_cli"] = load_fixture
raise SystemExit(main())
"""

_NATIVE_CRASH = """
from contextlib import ExitStack
from functools import partial
import json, os, sys
from pathlib import Path

checkout, config = map(Path, sys.argv[1:3])
sys.path[:0] = [str(checkout), str(checkout / "tests")]
from oc_openai.connection import Connection
from oc_openai.connection_job import PhysicalHost
from oc_openai.profile_backend import ProfileBackend
from oc_openai.session_adapter import OpenAISessionAdapter
from oc_orchestrator.runtime import configure_host_mode
from oc_providers.launch_limits import LaunchBudgetCoordinator
from oc_remote import session
from test_openai_connection import FixtureTransport
from test_remote_session import AttendedTerminal

configure_host_mode("local")
proof = PhysicalHost.observe()
if proof is None:
    raise RuntimeError("native remote launch had no host proof")
config = config.resolve(strict=True)
adapter = OpenAISessionAdapter(ProfileBackend(
    config / "openai", connection=partial(Connection, transport=FixtureTransport()),
))
terminal = AttendedTerminal()
plan, ports, tokens = session._plan_remote_slots_checked(
    intent=session.RemoteLaunchIntent(None, "vmtest", "launch"),
    instance="vmtest", config_dir=config, adapters={"openai": adapter}, provider_config=None,
    terminal=terminal, sandbox_root=config.parent / "sandbox", remote_host="offline.example.test",
)[:3]
with ExitStack() as stack:
    [(handle, _)] = session._open_workstation_slots(
        stack, plan=plan, adapters={"openai": adapter}, slot_ports=ports, slot_tokens=tokens,
        revocations=session._RevocationTracker(1, terminal.write), budget_coord=LaunchBudgetCoordinator(),
    )
    session._activate_slot_routes([handle])
    print(json.dumps([proof.machine, proof.boot, str(handle.job.root)]), flush=True)
    os._exit(77)
"""


class AttendedTerminal:
    def attended(self):
        return True

    def write(self, text):
        pass

    def error(self, text):
        raise AssertionError(text)

    def confirm(self, prompt):
        return True

    def choose(self, prompt, options):
        return 0


def private_file(path, contents):
    path.write_text(contents, encoding="ascii")
    path.chmod(0o600)


def write_record(directory, record):
    private_file(directory / "state.lock", "")
    private_file(directory / "state.json", json.dumps(record) + "\n")


_SIGNOUT_RETAINED_SLOT = """
import sys
from functools import partial
from pathlib import Path

checkout, state, machine, boot = sys.argv[1:]
sys.path[:0] = [checkout, str(Path(checkout) / "tests")]
from oc_openai.connection import Connection
from oc_openai.connection_job import PhysicalHost
from oc_openai.profile_backend import ProfileBackend
from test_openai_connection import FixtureTransport

backend = ProfileBackend(Path(state), connection=partial(
    Connection, transport=FixtureTransport(), host_probe=lambda: PhysicalHost(machine, boot),
))
if not backend.disconnect("work"):
    raise SystemExit("fixture did not disconnect the retained lease")
"""


class RemoteProviderLeaseTests(unittest.TestCase):
    def setUp(self):
        self.addCleanup(configure_host_mode, get_host_mode())
        self.home = Path(pwd.getpwuid(os.getuid()).pw_dir).resolve(strict=True)
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory(
            prefix="oc-remote-lease-test-", dir=self.home,
        )))
        self.config = self.root / "config"
        self.config.mkdir(mode=0o700)
        self.sandbox = self.root / "sandbox"
        self.sandbox.mkdir(mode=0o700)
        self.terminal = AttendedTerminal()

    def registration(self, labels=("work",), *, host_probe=None):
        backend_dir = self.config / "openai"
        profiles = backend_dir / "profiles"
        for directory in (backend_dir, profiles, backend_dir / "registrations"):
            directory.mkdir(mode=0o700)
        host_id = uuid.uuid4().urn
        accounts = {}
        registrations = {}
        providers = []
        now = time.time()
        for label in labels:
            key = secrets.token_hex(16)
            reg = backend_dir / "registrations" / key
            reg.mkdir(mode=0o700)
            client = "oaiapp_fixture-registration-" + label
            registrations[label] = {
                "key": key, "client_id": client, "pending": None, "retiring": False,
            }
            write_record(reg, {
                "version": 2, "generation": secrets.token_urlsafe(24), "profile": label,
                "host_id": host_id, "client": client, "subject": "opaque-fixture-subject-" + label,
                "tokens": {
                    "access": "test-access", "refresh": "test-refresh",
                    "expiry": now + 86400, "earliest": now - 60,
                },
            })
            accounts[label] = reg
            providers.append(
                f"[providers.openai.{label}]\nenabled = true\nauth_mode = \"subscription\"\n"
                f'default_model = "{MODEL}"\n'
            )
        write_record(profiles, {
            "version": 1, "host_id": host_id, "epoch": secrets.token_urlsafe(32),
            "active": labels[0], "registrations": registrations,
        })
        private_file(
            self.config / "providers.toml",
            "\n".join(providers) + f'\n[launch]\ndefault_provider = "openai/{labels[0]}"\n'
            f'default_model = "{MODEL}"\n',
        )
        transport = FixtureTransport()
        return accounts, OpenAISessionAdapter(ProfileBackend(
            backend_dir, connection=partial(Connection, transport=transport, host_probe=host_probe),
        ))

    def plan(self, adapter):
        return sess_mod._plan_remote_slots_checked(
            intent=sess_mod.RemoteLaunchIntent(None, "vmtest", "launch"),
            instance="vmtest", config_dir=self.config, adapters={"openai": adapter},
            provider_config=None, terminal=self.terminal, sandbox_root=self.sandbox,
            remote_host="offline.example.test",
        )[:3]

    def test_real_workstation_slot_uses_private_short_root_and_reopens(self):
        configure_host_mode("distrobox")
        proof = PhysicalHost("a" * 64, "bbbbbbbb-0000-0000-0000-bbbbbbbbbbbb")
        accounts, adapter = self.registration(host_probe=lambda: proof)
        reg = accounts["work"]
        for _ in range(2):
            plan, ports, tokens = self.plan(adapter)
            with ExitStack() as stack:
                # Also run this regression against the previous opener's interface.
                legacy = {}
                if "slots_root" in inspect.signature(sess_mod._open_workstation_slots).parameters:
                    legacy["slots_root"] = Path(stack.enter_context(
                        tempfile.TemporaryDirectory(prefix="oc-rs-", dir="/tmp"),
                    ))
                [(handle, _)] = sess_mod._open_workstation_slots(
                    stack, plan=plan, adapters={"openai": adapter}, slot_ports=ports,
                    slot_tokens=tokens, revocations=sess_mod._RevocationTracker(1, self.terminal.write),
                    budget_coord=LaunchBudgetCoordinator(), **legacy,
                )
                root = handle.job.root
                self.assertEqual(root.parent, Path("/tmp"))
                self.assertRegex(root.name, r"^oc-chat-[a-z0-9_]{8}$")
                self.assertEqual(stat.S_IMODE(root.stat().st_mode), 0o700)
                socket_path = handle.relay_paths.provider_socket
                self.assertTrue(socket_path.is_socket())
                self.assertLessEqual(len(os.fsencode(socket_path)), 107)
                record = json.loads((reg / "state.json").read_text())
                [stored] = record["worker_leases"].values()
                self.assertEqual(WorkerLease.parse(stored).root, root.name)
                sess_mod._activate_slot_routes([handle])
                self.assertEqual(handle.route_state(), "active")
                with self.assertRaisesRegex(sess_mod.SlotGrantUnavailable, "grant is no longer pending"):
                    sess_mod._activate_slot_routes([handle])
            self.assertFalse(root.exists())
            self.assertNotIn("worker_leases", json.loads((reg / "state.json").read_text()))

    def test_second_slot_refusal_releases_first_lease_and_both_directories(self):
        configure_host_mode("distrobox")
        proof = PhysicalHost("a" * 64, "bbbbbbbb-0000-0000-0000-bbbbbbbbbbbb")
        accounts, adapter = self.registration(("work", "work2"), host_probe=lambda: proof)
        plan, ports, tokens = self.plan(adapter)
        self.assertEqual([item.spec.label for item in plan.admitted], ["work", "work2"])
        roots = []
        open_slot = adapter.open_slot

        @contextmanager
        def observe_slot(item, *, request_budget, **kwargs):
            root = kwargs["slot_root"]
            roots.append(root)
            self.assertEqual(stat.S_IMODE(root.stat().st_mode), 0o700)
            if item.spec.label == "work2":
                first_record = json.loads((accounts["work"] / "state.json").read_text())
                self.assertIn("worker_leases", first_record)
                connection = Connection(accounts["work2"], transport=FixtureTransport())
                self.assertIsNotNone(connection.begin_disconnect())
            with open_slot(item, request_budget=request_budget, **kwargs) as handle:
                yield handle

        adapter.open_slot = observe_slot
        with self.assertRaises((sess_mod.RouteUnavailable, sess_mod.ProviderIntegrityError)):
            with ExitStack() as stack:
                sess_mod._open_workstation_slots(
                    stack, plan=plan, adapters={"openai": adapter}, slot_ports=ports,
                    slot_tokens=tokens, revocations=sess_mod._RevocationTracker(2, self.terminal.write),
                    budget_coord=LaunchBudgetCoordinator(),
                )
        self.assertEqual(len(roots), 2)
        self.assertEqual(len(set(roots)), 2)
        self.assertTrue(all(root.parent == Path("/tmp") and not root.exists() for root in roots))
        first_record = json.loads((accounts["work"] / "state.json").read_text())
        self.assertNotIn("worker_leases", first_record)

    def test_cleanup_fault_retains_slot_for_signout_in_a_new_process(self):
        proof = PhysicalHost("a" * 64, "bbbbbbbb-0000-0000-0000-bbbbbbbbbbbb")
        checkout = Path(__file__).resolve().parents[1]
        write = Store.write
        close = SessionBroker.close
        write_fd = connection_state._write_all_fd
        fsync = os.fsync

        def fail_release(store, directory, record, **kwargs):
            if "worker_leases" not in record:
                raise OSError(errno.ENOSPC, "test release write")
            return write(store, directory, record, **kwargs)

        def fail_close(broker):
            close(broker)
            raise OSError(errno.EIO, "test broker close")

        def is_hold_file(fd):
            return Path(os.readlink(f"/proc/self/fd/{fd}")).name.startswith(".lease-hold-")

        def fail_hold_write(fd, data):
            if is_hold_file(fd):
                write_fd(fd, data[:8])
                raise OSError(errno.ENOSPC, "test hold write")
            write_fd(fd, data)

        def fail_hold_fsync(fd):
            if is_hold_file(fd):
                raise OSError(errno.EIO, "test hold file fsync")
            fsync(fd)

        def fail_hold_directory_fsync(fd):
            if Path(os.readlink(f"/proc/self/fd/{fd}")) == reg and any(reg.glob(".lease-hold-*")):
                raise OSError(errno.EIO, "test hold directory fsync")
            fsync(fd)

        faults = (
            ("state-write", Store, "write", fail_release),
            ("broker-close", SessionBroker, "close", fail_close),
            ("hold-write", connection_state, "_write_all_fd", fail_hold_write),
            ("hold-fsync", connection_state.os, "fsync", fail_hold_fsync),
            ("hold-directory-fsync", connection_state.os, "fsync", fail_hold_directory_fsync),
        )
        for case, owner, method, failure in faults:
            with self.subTest(case=case):
                self.config = self.root / case
                self.config.mkdir(mode=0o700)
                accounts, adapter = self.registration(host_probe=lambda: proof)
                reg = accounts["work"]
                plan, ports, tokens = self.plan(adapter)
                with self.assertRaises(sess_mod.RemoteSessionError) as caught:
                    with mock.patch.object(owner, method, failure), ExitStack() as stack:
                        [(handle, _)] = sess_mod._open_workstation_slots(
                            stack, plan=plan, adapters={"openai": adapter}, slot_ports=ports,
                            slot_tokens=tokens, revocations=sess_mod._RevocationTracker(1, self.terminal.write),
                            budget_coord=LaunchBudgetCoordinator(),
                        )
                        root = handle.job.root
                        self.addCleanup(shutil.rmtree, root, True)
                        sess_mod._activate_slot_routes([handle])
                self.assertEqual(sess_mod.format_remote_error(caught.exception),
                    "Remote session ended but workstation slot cleanup did not finish; "
                    "run 'oc-sandbox openai disconnect work' to finish cleanup.")
                self.assertTrue((root / "grant" / "lifetime").is_file())
                self.assertIn(root.name, json.loads((reg / "state.json").read_text())["worker_leases"])
                result = subprocess.run(
                    [sys.executable, "-IB", "-c", _SIGNOUT_RETAINED_SLOT, str(checkout),
                     str(self.config / "openai"), proof.machine, proof.boot],
                    capture_output=True, text=True, timeout=15,
                )
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertNotIn("worker_leases", json.loads((reg / "state.json").read_text()))
                if case.startswith("hold-"):
                    self.assertEqual(list(reg.glob(".lease-hold-*")), [])

    def test_slot_creation_failure_names_the_operation(self):
        _, adapter = self.registration()
        plan, ports, tokens = self.plan(adapter)
        with (ExitStack() as stack,
              mock.patch.object(sess_mod.tempfile, "mkdtemp", side_effect=OSError("unavailable"))):
            with self.assertRaises(sess_mod.RemoteSessionError) as caught:
                sess_mod._open_workstation_slots(
                    stack, plan=plan, adapters={"openai": adapter}, slot_ports=ports,
                    slot_tokens=tokens, revocations=sess_mod._RevocationTracker(1, self.terminal.write),
                    budget_coord=LaunchBudgetCoordinator(),
                )
        self.assertIn("create a private workstation slot directory", str(caught.exception))
        self.assertIn("check free space and permissions in /tmp", str(caught.exception))

    def test_slot_pin_failure_refuses_before_opening_provider(self):
        accounts, adapter = self.registration()
        plan, ports, tokens = self.plan(adapter)
        with (
            mock.patch.object(sess_mod, "_SHORT_TMP_ROOT", self.root),
            mock.patch.object(sess_mod, "_open_owned_dir_pin", return_value=None) as pin,
            mock.patch.object(adapter, "open_slot") as open_slot,
            ExitStack() as stack,
            self.assertRaises(sess_mod.RemoteSessionError) as caught,
        ):
            sess_mod._open_workstation_slots(
                stack, plan=plan, adapters={"openai": adapter}, slot_ports=ports,
                slot_tokens=tokens, revocations=sess_mod._RevocationTracker(1, self.terminal.write),
                budget_coord=LaunchBudgetCoordinator(),
            )

        self.assertEqual(caught.exception.code, "slot_directory_unavailable")
        open_slot.assert_not_called()
        root = Path(pin.call_args.args[0])
        self.assertEqual(stat.S_IMODE(root.stat().st_mode), 0o700)
        self.assertEqual(list(root.iterdir()), [])
        self.assertNotIn("worker_leases", json.loads((accounts["work"] / "state.json").read_text()))

    def test_provider_refusal_before_enter_preserves_error_and_removes_slot(self):
        accounts, adapter = self.registration()
        plan, ports, tokens = self.plan(adapter)
        refusal = sess_mod.RouteUnavailable(Reason.PROFILE_BUSY, label="work")
        slot_cm = mock.MagicMock()
        slot_cm.__enter__.side_effect = refusal
        with (
            mock.patch.object(sess_mod, "_SHORT_TMP_ROOT", self.root),
            mock.patch.object(adapter, "open_slot", return_value=slot_cm) as open_slot,
            self.assertRaises(sess_mod.RouteUnavailable) as caught,
            ExitStack() as stack,
        ):
            sess_mod._open_workstation_slots(
                stack, plan=plan, adapters={"openai": adapter}, slot_ports=ports,
                slot_tokens=tokens, revocations=sess_mod._RevocationTracker(1, self.terminal.write),
                budget_coord=LaunchBudgetCoordinator(),
            )

        self.assertIs(caught.exception, refusal)
        slot_cm.__exit__.assert_not_called()
        self.assertFalse(open_slot.call_args.kwargs["slot_root"].exists())
        self.assertNotIn("worker_leases", json.loads((accounts["work"] / "state.json").read_text()))

    def test_clean_slot_close_requires_positive_release_confirmation(self):
        handle = mock.Mock(lease_release_confirmed=mock.Mock(return_value=False))
        spec = mock.Mock(kind="openai", label="work")
        with (
            mock.patch.object(sess_mod, "_SHORT_TMP_ROOT", self.root),
            self.assertRaises(sess_mod.RemoteSessionError) as caught,
            sess_mod._workstation_slot_root() as root,
            sess_mod._workstation_slot_handle(contextlib.nullcontext(handle), root, spec) as opened,
        ):
            self.assertIs(opened, handle)
            (root.path / "lease-evidence").write_bytes(b"fixture")

        self.assertEqual(caught.exception.code, "slot_cleanup_incomplete")
        self.assertIn("oc-sandbox openai disconnect work", sess_mod.format_remote_error(caught.exception))
        self.assertEqual((root.path / "lease-evidence").read_bytes(), b"fixture")

    def native_process(self, code, *args):
        repo = str(Path(__file__).resolve().parents[1])
        if get_host_mode() == "distrobox":
            return host(
                "bash", "-c", 'exec /usr/bin/python3 -IB -c "$@" 2>&1', "sh",
                code, repo, *map(str, args), timeout=15, check=False,
            )
        return subprocess.run(
            ["/usr/bin/python3", "-IB", "-c", code, repo, *map(str, args)],
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=15, check=False,
        )

    def crash_native_slot(self, reg):
        result = self.native_process(_NATIVE_CRASH, self.config)
        self.assertEqual(result.returncode, 77, result.stdout.decode(errors="replace"))
        machine, boot, root = json.loads(result.stdout)
        [stored] = json.loads((reg / "state.json").read_text())["worker_leases"].values()
        lease = WorkerLease.parse(stored)
        root = Path(root)
        self.assertEqual(root, Path("/tmp") / lease.root)
        self.addCleanup(shutil.rmtree, root, True)
        marker = root / "grant" / "state"
        self.assertEqual(marker.read_bytes(), grant_record(lease.incarnation, lease.generation, True))
        return PhysicalHost(machine, boot), lease, marker

    def signout_native(self, reg):
        result = self.native_process(_NATIVE_SIGNOUT, self.config / "openai")
        self.assertEqual(result.returncode, 0, result.stdout.decode(errors="replace"))
        identity, confirmation = result.stdout.decode().splitlines()
        self.assertIn("is disconnected on this workstation.", confirmation)
        self.assertNotIn("worker_leases", json.loads((reg / "state.json").read_text()))
        return PhysicalHost(*json.loads(identity))

    def test_each_mode_can_retire_a_lease_created_in_the_other(self):
        configure_host_mode("distrobox")
        devbox = PhysicalHost.observe()
        if devbox is None:
            self.skipTest("requires a qualified devbox with host-spawn")
        accounts, adapter = self.registration()
        reg = accounts["work"]
        plan, ports, tokens = self.plan(adapter)
        with ExitStack() as stack:
            [(handle, _)] = sess_mod._open_workstation_slots(
                stack, plan=plan, adapters={"openai": adapter}, slot_ports=ports,
                slot_tokens=tokens, revocations=sess_mod._RevocationTracker(1, self.terminal.write),
                budget_coord=LaunchBudgetCoordinator(),
            )
            sess_mod._activate_slot_routes([handle])
            [stored] = json.loads((reg / "state.json").read_text())["worker_leases"].values()
            lease = WorkerLease.parse(stored)
            self.assertTrue(self.signout_native(reg) == devbox)
            self.assertEqual(
                (handle.job.grant / "state").read_bytes(),
                grant_record(lease.incarnation, lease.generation, False),
            )

        self.config.rename(self.root / "first-config")
        self.config.mkdir(mode=0o700)
        accounts, adapter = self.registration()
        reg = accounts["work"]
        native, lease, marker = self.crash_native_slot(reg)
        self.assertTrue(native == devbox)
        self.assertTrue(adapter._get_backend().disconnect("work"))
        self.assertEqual(marker.read_bytes(), grant_record(lease.incarnation, lease.generation, False))
        self.assertNotIn("worker_leases", json.loads((reg / "state.json").read_text()))

    def test_fresh_native_signout_retires_a_crashed_native_remote_slot(self):
        configure_host_mode("distrobox")
        if PhysicalHost.observe() is None:
            configure_host_mode("local")
            if PhysicalHost.observe() is None:
                self.skipTest("requires a qualified devbox or native Linux workstation")
        accounts, _ = self.registration()
        reg = accounts["work"]
        native, lease, marker = self.crash_native_slot(reg)
        self.assertTrue(self.signout_native(reg) == native)
        self.assertEqual(marker.read_bytes(), grant_record(lease.incarnation, lease.generation, False))

    def test_managed_local_session_refuses_before_creating_any_state(self):
        configure_host_mode("local")
        errors = []
        self.terminal.error = errors.append
        lock_dir = self.root / "new-locks"
        digest = "f" * 64
        spec = {
            "instance": "vmtest", "pod": "oc-vmtest", "agent": "oc-vmtest-agent",
            "relay": "oc-vmtest-openai-relay", "chromium": "oc-vmtest-chromium",
            "home_vol": "oc-vmtest-openai-home", "sandbox": str(self.sandbox),
            "cwd": "fixture", "level": "s0:c1,c2", "agent_mem": "4g",
            "agent_image": "a" * 64, "relay_image": "b" * 64,
            "postgres": "", "pg_secret": "", "dind": "", "dind_run": "",
            "seccomp": str(self.root / f"seccomp-{digest[:32]}.json"),
            "seccomp_digest": digest, "hardening": f"seccomp-{digest[:32]}-core0",
        }
        before = set(Path("/tmp").glob("oc-chat-*"))
        self.assertEqual(session_broker.run_interactive_session(
            spec, self.terminal, config_dir=self.config, lock_dir=lock_dir,
        ), 1)
        self.assertEqual(len(errors), 1)
        self.assertIn("require the qualified devbox", errors[0])
        self.assertFalse(lock_dir.exists())
        self.assertEqual(list(self.config.iterdir()), [])
        self.assertEqual(set(Path("/tmp").glob("oc-chat-*")), before)

    def test_devbox_refuses_direct_mode_without_environment_or_marker_files(self):
        configure_host_mode("distrobox")
        if PhysicalHost.observe() is None:
            self.skipTest("requires a qualified devbox")
        configure_host_mode("local")
        with mock.patch.dict(os.environ, clear=True):
            self.assertIsNone(PhysicalHost.observe())
            with mock.patch.object(connection_job, "_CONTAINER_MARKERS", ()):
                self.assertIsNone(PhysicalHost.observe())

    def test_native_root_and_service_refusals_leave_no_slot_directory(self):
        configure_host_mode("local")
        host_probe = mock.Mock()
        accounts, adapter = self.registration(host_probe=host_probe)
        plan, ports, tokens = self.plan(adapter)
        slot_opener = adapter.open_slot
        roots = []

        def open_slot(item, *, request_budget, **kwargs):
            root = kwargs["slot_root"]
            self.assertTrue(root.is_dir())
            roots.append(root)
            return slot_opener(item, request_budget=request_budget, **kwargs)

        def root_probe():
            with mock.patch.object(connection_job.os, "getuid", return_value=0):
                return PhysicalHost.observe("local")

        def service_probe():
            with (
                mock.patch.object(connection_job.os, "getuid", return_value=1000),
                mock.patch.object(connection_job.os, "geteuid", return_value=1000),
                mock.patch.object(connection_job, "open", create=True, side_effect=[
                    io.BytesIO(b"system_u:system_r:initrc_t:s0\x00"),
                    io.BytesIO(b"0 0 4294967295\n"),
                ]),
            ):
                return PhysicalHost.observe("local")

        adapter.open_slot = open_slot
        for probe in (root_probe, service_probe):
            with self.subTest(probe=probe.__name__):
                host_probe.side_effect = probe
                with mock.patch.object(connection_job, "_direct_host_command") as command:
                    with self.assertRaises(sess_mod.RouteUnavailable) as caught:
                        with ExitStack() as stack:
                            sess_mod._open_workstation_slots(
                                stack, plan=plan, adapters={"openai": adapter}, slot_ports=ports,
                                slot_tokens=tokens, revocations=sess_mod._RevocationTracker(1, self.terminal.write),
                                budget_coord=LaunchBudgetCoordinator(),
                            )
                    command.assert_not_called()
                self.assertIs(caught.exception.reason, Reason.WORKSTATION_UNQUALIFIED)
                message = sess_mod.format_remote_error(caught.exception)
                self.assertIn("could not be confirmed as a supported workstation", message)
                self.assertIn("non-root Fedora login with SELinux enforcing", message)
                self.assertNotIn("openai status", message)
                self.assertFalse(roots[-1].exists())
                record = json.loads((accounts["work"] / "state.json").read_text())
                self.assertNotIn("worker_leases", record)
        self.assertEqual(len(roots), 2)

    def test_native_disconnect_marks_retiring_on_unqualified_workstation(self):
        configure_host_mode("local")
        # The real grant files can be on a devbox tmpfs with a mapped root owner.
        self.enterContext(mock.patch.object(connection_job, "get_host_mode", return_value="distrobox"))
        proof = PhysicalHost("a" * 64, "bbbbbbbb-0000-0000-0000-bbbbbbbbbbbb")
        host_probe = mock.Mock(return_value=proof)
        accounts, adapter = self.registration(host_probe=host_probe)
        backend = adapter._get_backend()
        _, connection, binding = backend.profile_connection("work")
        plan, ports, tokens = self.plan(adapter)
        with ExitStack() as stack:
            sess_mod._open_workstation_slots(
                stack, plan=plan, adapters={"openai": adapter}, slot_ports=ports,
                slot_tokens=tokens, revocations=sess_mod._RevocationTracker(1, self.terminal.write),
                budget_coord=LaunchBudgetCoordinator(),
            )
            state = accounts["work"] / "state.json"
            before = json.loads(state.read_text())
            host_probe.return_value = None
            with self.assertRaises(sess_mod.RouteUnavailable) as caught:
                backend.disconnect("work")
            self.assertIs(caught.exception.reason, Reason.WORKSTATION_UNQUALIFIED)
            self.assertEqual(json.loads(state.read_text()), {**before, "worker_retiring": True})
            send = mock.Mock()
            with self.assertRaises(connection_state.ConnectionError) as denied:
                connection.fenced_write(binding, contextlib.nullcontext, send)
            self.assertEqual(denied.exception.code, "connection_retired")
            send.assert_not_called()
            host_probe.return_value = proof
            self.assertTrue(backend.disconnect("work"))
            retired = json.loads(state.read_text())
            self.assertNotIn("worker_leases", retired)
            self.assertNotIn("tokens", retired)

    def test_native_disconnect_retries_workstation_qualification_once(self):
        configure_host_mode("local")
        self.enterContext(mock.patch.object(connection_job, "get_host_mode", return_value="distrobox"))
        proof = PhysicalHost("a" * 64, "bbbbbbbb-0000-0000-0000-bbbbbbbbbbbb")
        host_probe = mock.Mock(return_value=proof)
        _, adapter = self.registration(host_probe=host_probe)
        plan, ports, tokens = self.plan(adapter)
        with ExitStack() as stack:
            sess_mod._open_workstation_slots(
                stack, plan=plan, adapters={"openai": adapter}, slot_ports=ports,
                slot_tokens=tokens, revocations=sess_mod._RevocationTracker(1, self.terminal.write),
                budget_coord=LaunchBudgetCoordinator(),
            )
            host_probe.reset_mock()
            host_probe.side_effect = [None, proof]
            self.assertTrue(adapter._get_backend().disconnect("work"))
            self.assertEqual(host_probe.call_count, 2)

    def cli_intent(self):
        key = self.root / "host-key"
        subprocess.run(
            ["/usr/bin/ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(key)],
            check=True, timeout=5, capture_output=True,
        )
        known_hosts = self.config / "known_hosts"
        public_key = key.with_suffix(".pub").read_text().split()
        private_file(known_hosts, "offline.example.test " + " ".join(public_key[:2]) + "\n")
        private_file(
            self.config / "remote-ssh.env",
            f"OC_SSH_TARGET=dev@offline.example.test\nOC_SSH_KNOWN_HOSTS={known_hosts}\n",
        )
        return {
            "script_dir": str(self.root), "config_dir": str(self.config),
            "state_dir": str(self.root / "state"), "sandbox_root": str(self.sandbox),
            "instance": "vmtest",
        }

    def test_real_cli_provider_refusal_returns_one_line(self):
        intent = self.cli_intent()
        err = io.StringIO()
        with mock.patch.dict(os.environ, {"HOME": str(self.root)}), contextlib.redirect_stderr(err):
            rc = sess_mod.run_remote_cli_intent(intent, terminal=self.terminal)
        self.assertEqual(rc, 1)
        self.assertEqual(err.getvalue().splitlines(), [
            "Remote launch failed: The proof did not complete; run 'oc-sandbox openai status' to check the registration.",
        ])

    def test_cli_handles_each_operational_refusal_without_disclosing_storage(self):
        intent = self.cli_intent()
        secret = "/private/registration/state.json"
        cases = (
            (sess_mod.RouteUnavailable(Reason.MANAGED_RETIREMENT), "pending disconnection"),
            (sess_mod.OpenAIConnectionError(secret), "provider could not be verified"),
            (sess_mod.ExposureError(secret), "provider could not be verified"),
            (sess_mod.ProfileError(secret), "provider could not be verified"),
            (sess_mod.ClaudeProfileError("refused", secret), "provider could not be verified"),
            (sess_mod.OrdinaryHoldError("refused", secret), "provider could not be verified"),
            (sess_mod.JobRuntimeError(secret), "provider could not be verified"),
            (sess_mod.SlotGrantUnavailable("The workstation session grant is no longer pending"),
             "grant is no longer pending"),
            (OSError(errno.EACCES, "denied", secret), "filesystem operation failed on the workstation (Permission denied)"),
            (OSError(secret), "system operation failed on the workstation"),
            (EOFError(secret), "input stream closed early"),
            (subprocess.SubprocessError(secret), "helper process failed"),
        )
        for error, message in cases:
            with self.subTest(error=type(error).__name__):
                err = io.StringIO()
                with (mock.patch.object(sess_mod, "_resolve_remote_adapters", side_effect=error),
                      contextlib.redirect_stderr(err)):
                    self.assertEqual(sess_mod.run_remote_cli_intent(intent, terminal=self.terminal), 1)
                [line] = err.getvalue().splitlines()
                self.assertIn(message, line)
                self.assertNotIn(secret, line)
                self.assertRegex(line, r"run |retry")

    def test_cli_reports_missing_paths_and_refuses_incompatible_intent_flags(self):
        intent = self.cli_intent()
        for args, message in (
            ({}, "launch options are incomplete"),
            ({**intent, "assume_yes": True}, "remove -y and retry"),
            ({**intent, "rebuild": True}, "pass --build-images"),
        ):
            with self.subTest(args=args):
                err = io.StringIO()
                with (mock.patch.object(sess_mod, "run_remote_session") as run,
                      contextlib.redirect_stderr(err)):
                    self.assertEqual(sess_mod.run_remote_cli_intent(args, terminal=self.terminal), 1)
                run.assert_not_called()
                [line] = err.getvalue().splitlines()
                self.assertIn(message, line)


if __name__ == "__main__":
    unittest.main()
