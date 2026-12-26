"""Offline multi-provider E2E, real bundle+worker chain, and unit tests for oc_remote.session."""

from collections.abc import Iterator, Mapping, Sequence
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass
import fcntl
import io
import json
import os
from pathlib import Path
import pty
import secrets
import shutil
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import termios
import threading
import time
import unittest
from unittest import mock

from oc_openai.managed.relay import grant_record
from oc_openai.session_relay import readiness_mac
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


@dataclass
class _FakeLease:
    incarnation: str
    generation: int


class _FakeTerminal:
    """Offline LaunchTerminal stub capturing picker options and confirming launches."""

    def __init__(self, *, choice: int = 0, confirm_ok: bool = True) -> None:
        self.choice = choice
        self.confirm_ok = confirm_ok
        self.messages: list[str] = []
        self.errors: list[str] = []
        self.choices_seen: list[tuple[str, tuple[str, ...]]] = []

    def attended(self) -> bool:
        return True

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
        )
        try:
            yield handle
        finally:
            broker.revoke()
            broker.close()


def _valid_relay_inspect(relay_img: str, seccomp: str, mcs: str) -> dict[str, object]:
    return {
        "Image": relay_img,
        "ProcessLabel": f"system_u:system_r:container_t:{mcs}",
        "Config": {"User": "0:0"},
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
            "Memory": 128 * 1024 * 1024,
        },
        "Mounts": [
            {"Destination": d, "RW": False, "Propagation": "rprivate", "Options": ["ro", "nosuid", "nodev", "noexec"]}
            for d in ("/source", "/provider", "/grant", "/proof")
        ],
    }


def _valid_agent_inspect(agent_img: str, seccomp: str, mcs: str, *, env_extra: Sequence[str] = ()) -> dict[str, object]:
    return {
        "Image": agent_img,
        "ProcessLabel": f"system_u:system_r:container_t:{mcs}",
        "Config": {
            "Env": [
                "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
                "OPENCODE_CONFIG=/etc/opencode/opencode.json",
                "OPENCODE_CONFIG_PROJECT_DISABLE=true",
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
        "Mounts": [
            {"Destination": "/sandbox", "RW": True, "Options": ["rw", "Z", "nosuid", "nodev"]},
            {"Destination": "/etc/opencode/opencode.json", "RW": False, "Options": ["ro", "Z", "nosuid", "nodev", "noexec"]},
        ],
    }


class _SimulatedRemotePodman:
    """In-memory Podman stub wired to real RemoteSessionSupervisor for end-to-end tests."""

    def __init__(self, *, seccomp_path_holder: list[str], relay_mcs_holder: list[str], agent_mcs_holder: list[str]) -> None:
        self.seccomp_holder = seccomp_path_holder
        self.relay_mcs_holder = relay_mcs_holder
        self.agent_mcs_holder = agent_mcs_holder
        self.relay_cids: list[str] = []
        self.ready_paths: dict[str, tuple[int, Path]] = {}
        self.slot_proofs: dict[int, tuple[str, int, int, bytes]] = {}
        self.agent_opencode_cfg: dict[str, object] = {}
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
                py_idx = args.index("/source/session_relay.py")
                inc, gen, port = args[py_idx + 1], int(args[py_idx + 2]), int(args[py_idx + 4])
                self.slot_proofs[idx] = (inc, gen, port, proof)
                return cid + "\n"
            cfg_src = next(Path(t.split(":", 1)[0]) for t in args if ":/etc/opencode/opencode.json:" in t)
            self.agent_opencode_cfg = json.loads(cfg_src.read_text(encoding="utf-8"))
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
                return json.dumps([_valid_relay_inspect(_IMG_RELAY, self.seccomp_holder[0], self.relay_mcs_holder[idx])])
            return json.dumps([_valid_agent_inspect(_IMG_AGENT, self.seccomp_holder[0], self.agent_mcs_holder[0])])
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
            idx = int(path.parent.name[1:])
            return f"system_u:object_r:container_file_t:{relay_mcs_holder[idx]}"

        def read_proc_label(pid: int) -> str:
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
            tunnel_wait_s=2.0,
            ready_wait_s=2.0,
        )
        orig_prep = sup.op_prepare_session

        def capture_prep(params: Mapping[str, object]) -> dict[str, object]:
            res = orig_prep(params)
            agent_mcs_holder[0] = str(res["agent_mcs_level"])
            relay_mcs_holder[:] = [str(m) for m in res["relay_mcs_levels"]]  # type: ignore[union-attr]
            return res

        sup.op_prepare_session = capture_prep  # type: ignore[method-assign]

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

                threading.Thread(target=forward_loop, daemon=True).start()
            return _FakeTunnelProc()

        tool_results: list[str] = []

        class _FakeAttachProc:
            stdin = None
            stdout = None
            stderr = None
            pid = 999903

            def __init__(self) -> None:
                self._done = threading.Event()
                self._rc = 0
                threading.Thread(target=self._run_remote_agent, daemon=True).start()

            def terminate(self) -> None:
                self._done.set()

            def kill(self) -> None:
                self._done.set()

            def _send_slot_turn(self, slot_idx: int, payload: dict[str, object]) -> dict[str, object]:
                p_sock = sup.slots[slot_idx].slot_dir / "p" / "provider.sock"
                with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as cli:
                    cli.settimeout(2.0)
                    cli.connect(str(p_sock))
                    cli.sendall(json.dumps(payload).encode("utf-8") + b"\n")
                    return json.loads(cli.recv(65_536).decode("utf-8"))

            def _run_remote_agent(self) -> None:
                try:
                    if cut_tunnel:
                        time.sleep(0.05)
                        tunnel_alive[0] = False
                        time.sleep(0.3)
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
                        assert r1["ok"] is True
                        tc = r1["tool_call"]
                        out_file = sup.workspace_dir / tc["args"]["file"]
                        out_file.write_text(tc["args"]["text"], encoding="utf-8")
                        r2 = self._send_slot_turn(slot_idx, {"step": "tool_result", "tool_result": out_file.read_text(encoding="utf-8")})
                        assert r2["ok"] is True
                        tool_results.append(str(r2["final_answer"]))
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
            for srv, ev in tunnel_bridges:
                ev.set()
                srv.close()
            if ctrl_proc_box:
                ctrl_proc_box[0].wait(timeout=2.0)

        return {
            "rc": rc,
            "out": out_lines,
            "err": err_lines,
            "opencode_cfg": sim_pm.agent_opencode_cfg,
            "agent_env": sim_pm.agent_env,
            "tool_results": tool_results,
            "workspace_dir": sup.workspace_dir,
            "openai_brokers": openai_adapter.opened_brokers,
            "google_brokers": google_adapter.opened_brokers,
            "sup": sup,
        }

    def test_multi_provider_e2e_picker_model_switching_tool_calls_and_tunnel_cut(self) -> None:
        res = self._run_multi_provider_e2e()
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

        narrowed = self._run_multi_provider_e2e(provider_filter="google/research")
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
        self.assertIn("--remote -i <INST> -x", format_remote_error(WorkerError("instance_already_active", "busy")))
        self.assertIn("--remote -i <INST> -d", format_remote_error(WorkerError("instance_already_active", "busy")))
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
        with self.assertRaises(RemoteConfigError):
            sess_mod._mkdir_trusted_private(self.state_dir, "notadir", sandbox_root=self.sb_dir)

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
        for bad_agent in (
            {**_valid_agent_inspect(_IMG_AGENT, "/s", "s0:c1,c2"), "ProcessLabel": "system_u:system_r:spc_t:s0:c1,c2"},
            {**_valid_agent_inspect(_IMG_AGENT, "/s", "s0:c1,c2"), "HostConfig": {**_valid_agent_inspect(_IMG_AGENT, "/s", "s0:c1,c2")["HostConfig"], "Privileged": True}},  # type: ignore[dict-item]
            {**_valid_agent_inspect(_IMG_AGENT, "/s", "s0:c1,c2"), "Mounts": "not-a-list"},
            {**_valid_agent_inspect(_IMG_AGENT, "/s", "s0:c1,c2"), "Mounts": ["not-a-dict"]},
            {**_valid_agent_inspect(_IMG_AGENT, "/s", "s0:c1,c2"), "Mounts": [{"Destination": "relative", "RW": True, "Options": ["nosuid", "nodev"]}]},
            {**_valid_agent_inspect(_IMG_AGENT, "/s", "s0:c1,c2"), "Mounts": [{"Destination": "/provider/provider.sock", "RW": False, "Options": ["ro", "nosuid", "nodev", "noexec"]}]},
            {**_valid_agent_inspect(_IMG_AGENT, "/s", "s0:c1,c2"), "Config": {"Env": 123}},
        ):
            with self.assertRaises(RemoteSessionError):
                verify_agent_inspection(
                    {"agent_inspect": bad_agent},
                    agent_image_id=_IMG_AGENT,
                    seccomp_path="/s",
                    agent_mcs_level="s0:c1,c2",
                )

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
        self.assertEqual((rc_rev, reason_rev), (1, "disconnected"))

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
        with mock.patch.object(sess_mod.HardenedSshClient, "run_exec", return_value=mock.MagicMock(returncode=0, stdout=b"{}", stderr=b"")):
            rc_noimg = run_remote_session(
                RemoteLaunchIntent(None, "dev1", "launch"),
                script_dir=self.root,
                config_dir=self.cfg_dir,
                state_dir=self.state_dir,
                sandbox_root=self.sb_dir,
                home=self.home,
                err_write=err_out.append,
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
        self.assertIn("pinned agent and relay image IDs", err_out[0])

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
                {"v": 1, "id": 2, "op": "start-agent-and-activate-grants", "params": {}},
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
                    '      /usr/bin/python3 -IB "$helper" --remote-session \\',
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

    def test_remote_launch_skips_ready_claude_profile_with_notice_and_refuses_claude_filter(self):
        from oc_providers.catalog import LaunchRefusedError
        from oc_providers.contracts import ProviderIntegrityError
        from oc_providers.registry import UnqualifiedProviderAdapter

        class _ReadyClaudeRequiresBudgetAdapter(_FakeProviderAdapter):
            def __init__(self) -> None:
                super().__init__("claude", {"work": ("Work Claude", ("claude-sonnet-4",))})
                self.open_slot_called = False

            def open_slot(self, *args, **kwargs):
                self.open_slot_called = True
                if "request_budget" not in kwargs:
                    raise ProviderIntegrityError("missing_request_budget", "request_budget required")
                return super().open_slot(*args, **kwargs)

        openai_adapter = _FakeProviderAdapter("openai", {"main": ("Main GPT", ("gpt-5.4",))})
        claude_adapter = _ReadyClaudeRequiresBudgetAdapter()
        cfg = ProviderConfig(
            instances=openai_adapter.discover_instances() + claude_adapter.discover_instances(),
            launch=LaunchDefaults(mini=False),
            provider_defaults={},
        )

        # 1. Plain --remote with ready Claude + ready OpenAI: 1 admitted slot (openai--main), clear line, no crash.
        rt_base = self.root / "rt-claude-skip"
        rt_base.mkdir(mode=0o700)
        work_root = self.root / "work-claude-skip"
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
        out_lines: list[str] = []
        err_lines: list[str] = []
        attach_proc = mock.MagicMock(pid=999922)
        attach_proc.poll.side_effect = [None, 0]

        def fake_tunnel(_self, forwards, **_kw):
            for remote_sock, _local_sock in forwards:
                rs = Path(remote_sock)
                rs.parent.mkdir(parents=True, exist_ok=True)
                srv = _make_unix_server(rs)
                self._stack.callback(srv.close)
            tproc = mock.MagicMock(pid=999921)
            tproc.poll.return_value = None
            return tproc

        with (
            mock.patch.object(sess_mod.HardenedSshClient, "run_exec", return_value=mock.MagicMock(returncode=0, stdout=b'{"instances":[{"instance":"dev1","workspace_count":1}]}', stderr=b"")),
            mock.patch.object(sess_mod.HardenedSshClient, "open_control_process", lambda _s: _PipePopen(sup)),
            mock.patch.object(sess_mod.HardenedSshClient, "start_reverse_tunnel", fake_tunnel),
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
                adapters={"openai": openai_adapter, "claude": claude_adapter},
                provider_config=cfg,
                terminal=_FakeTerminal(),
                out_write=out_lines.append,
                err_write=err_lines.append,
                deps=sess_mod.RemoteSessionDeps(
                    ip_resolver=lambda _h: "10.0.0.5",
                    ssh_keygen_bin=str(self.fake_keygen),
                    ssh_add_bin=str(self.fake_ssh_add),
                    bundle_builder=lambda _r: self.fake_bundle,
                    preflight_runner=lambda _s, _b: self.fake_pf,
                    attach_spawner=lambda *a, **k: attach_proc,
                ),
            )
        self.assertEqual(rc, 0, msg=f"err={err_lines}")
        self.assertFalse(claude_adapter.open_slot_called)
        self.assertEqual(len(openai_adapter.opened_brokers), 1)
        self.assertTrue(any("Claude is not available in a remote sandbox yet" in line for line in out_lines))

        # 2. Auto-discovery (config=None) with ready Claude + ready OpenAI also emits the clear line and skips Claude.
        active, orig_claude = sess_mod._resolve_remote_adapters({"openai": openai_adapter, "claude": claude_adapter})
        self.assertIsInstance(active["claude"], UnqualifiedProviderAdapter)
        auto_lines: list[str] = []
        with mock.patch.object(sess_mod, "load_provider_config", return_value=None):
            plan, _, _, _ = sess_mod._plan_remote_slots(
                intent=RemoteLaunchIntent(None, "dev1", "launch"),
                instance="dev1",
                config_dir=self.cfg_dir,
                adapters=active,
                provider_config=None,
                terminal=_FakeTerminal(),
                claude_adapter=orig_claude,
                out_write=auto_lines.append,
            )
        self.assertEqual([item.spec.scoped_id for item in plan.admitted], ["openai--main"])
        self.assertTrue(any("Claude is not available in a remote sandbox yet" in line for line in auto_lines))

        # 3. --provider claude and --provider claude/work are refused with the same clear reason.
        for filt in ("claude", "claude/work"):
            with self.assertRaisesRegex(LaunchRefusedError, "Claude is not available in a remote sandbox yet"):
                sess_mod._plan_remote_slots(
                    intent=RemoteLaunchIntent(None, "dev1", "launch", provider_filter=filt),
                    instance="dev1",
                    config_dir=self.cfg_dir,
                    adapters=active,
                    provider_config=cfg,
                    terminal=_FakeTerminal(),
                    claude_adapter=orig_claude,
                )

        # 4. Ready Claude only (no other ready provider) refuses with the same clear reason;
        #    non-ready Claude only preserves the original LaunchRefusedError.
        only_claude_cfg = ProviderConfig(
            instances=(ProviderInstanceSpec(kind="claude", label="work", enabled=True, auth_mode="subscription"),),
            launch=LaunchDefaults(mini=False),
            provider_defaults={},
        )
        with self.assertRaisesRegex(LaunchRefusedError, "Claude is not available in a remote sandbox yet"):
            sess_mod._plan_remote_slots(
                intent=RemoteLaunchIntent(None, "dev1", "launch"),
                instance="dev1",
                config_dir=self.cfg_dir,
                adapters={"claude": UnqualifiedProviderAdapter("claude")},
                provider_config=only_claude_cfg,
                terminal=_FakeTerminal(),
                claude_adapter=claude_adapter,
            )
        with self.assertRaises(LaunchRefusedError) as ctx_empty:
            sess_mod._plan_remote_slots(
                intent=RemoteLaunchIntent(None, "dev1", "launch"),
                instance="dev1",
                config_dir=self.cfg_dir,
                adapters={"claude": UnqualifiedProviderAdapter("claude")},
                provider_config=only_claude_cfg,
                terminal=_FakeTerminal(),
                claude_adapter=None,
            )
        self.assertNotIn("remote sandbox yet", str(ctx_empty.exception))

    def _make_counting_ready_claude(self):
        class _CountingClaudeAdapter(_FakeProviderAdapter):
            def __init__(self) -> None:
                super().__init__("claude", {"work": ("Work Claude", ("claude-sonnet-4",))})
                self.preflight_calls = 0

            def preflight_instance(self, instance: ProviderInstanceSpec) -> InstancePreflight:
                self.preflight_calls += 1
                return super().preflight_instance(instance)

        return _CountingClaudeAdapter()

    def test_r5_filtered_openai_held_preserves_provider_held_and_skips_claude_preflight(self):
        from dataclasses import replace
        from oc_providers.catalog import LaunchRefusedError
        from oc_providers.contracts import OrdinaryHoldSummary
        from oc_providers.registry import UnqualifiedProviderAdapter

        class _HeldOpenAIAdapter(_FakeProviderAdapter):
            def preflight_instance(self, instance: ProviderInstanceSpec) -> InstancePreflight:
                return replace(
                    super().preflight_instance(instance),
                    readiness=ReadinessState.HELD,
                    ordinary_hold=OrdinaryHoldSummary(
                        provider="openai",
                        reason="account_hold",
                        digest="abcd1234abcd1234",
                        recovery_command="oc-sandbox openai status",
                    ),
                )

        openai_adapter = _HeldOpenAIAdapter("openai", {"main": ("Main GPT", ("gpt-5.4",))})
        claude_adapter = self._make_counting_ready_claude()
        cfg = ProviderConfig(
            instances=openai_adapter.discover_instances() + claude_adapter.discover_instances(),
            launch=LaunchDefaults(mini=False),
            provider_defaults={},
        )
        out_lines: list[str] = []
        with self.assertRaises(LaunchRefusedError) as ctx:
            sess_mod._plan_remote_slots(
                intent=RemoteLaunchIntent(None, "dev1", "launch", provider_filter="openai"),
                instance="dev1",
                config_dir=self.cfg_dir,
                adapters={"openai": openai_adapter, "claude": UnqualifiedProviderAdapter("claude")},
                provider_config=cfg,
                terminal=_FakeTerminal(),
                claude_adapter=claude_adapter,
                out_write=out_lines.append,
            )
        self.assertEqual(ctx.exception.code, "provider_held")
        self.assertIn("oc-sandbox openai status", str(ctx.exception))
        self.assertEqual(claude_adapter.preflight_calls, 0)
        self.assertEqual(out_lines, [])

    def test_r5_filtered_openai_ready_skips_claude_preflight_and_notice(self):
        from oc_providers.registry import UnqualifiedProviderAdapter

        openai_adapter = _FakeProviderAdapter("openai", {"main": ("Main GPT", ("gpt-5.4",))})
        claude_adapter = self._make_counting_ready_claude()
        cfg = ProviderConfig(
            instances=openai_adapter.discover_instances() + claude_adapter.discover_instances(),
            launch=LaunchDefaults(mini=False),
            provider_defaults={},
        )
        out_lines: list[str] = []
        plan, _, _, _ = sess_mod._plan_remote_slots(
            intent=RemoteLaunchIntent(None, "dev1", "launch", provider_filter="openai"),
            instance="dev1",
            config_dir=self.cfg_dir,
            adapters={"openai": openai_adapter, "claude": UnqualifiedProviderAdapter("claude")},
            provider_config=cfg,
            terminal=_FakeTerminal(),
            claude_adapter=claude_adapter,
            out_write=out_lines.append,
        )
        self.assertEqual([item.spec.scoped_id for item in plan.admitted], ["openai--main"])
        self.assertEqual(claude_adapter.preflight_calls, 0)
        self.assertEqual(out_lines, [])

    def test_r5_filtered_openai_exposure_hold_declined_preserves_refusal(self):
        from dataclasses import replace
        from oc_providers.catalog import LaunchRefusedError
        from oc_providers.contracts import ExposureHoldSummary
        from oc_providers.registry import UnqualifiedProviderAdapter

        class _ExposureHeldOpenAIAdapter(_FakeProviderAdapter):
            def preflight_instance(self, instance: ProviderInstanceSpec) -> InstancePreflight:
                return replace(
                    super().preflight_instance(instance),
                    exposure_hold=ExposureHoldSummary(
                        scope_id="openai:default",
                        file_count=1,
                        unsettled_count=1,
                        digest="1234567890abcdef",
                    ),
                )

        openai_adapter = _ExposureHeldOpenAIAdapter("openai", {"main": ("Main GPT", ("gpt-5.4",))})
        claude_adapter = self._make_counting_ready_claude()
        cfg = ProviderConfig(
            instances=openai_adapter.discover_instances() + claude_adapter.discover_instances(),
            launch=LaunchDefaults(mini=False),
            provider_defaults={},
        )
        out_lines: list[str] = []
        with self.assertRaises(LaunchRefusedError) as ctx:
            sess_mod._plan_remote_slots(
                intent=RemoteLaunchIntent(None, "dev1", "launch", provider_filter="openai"),
                instance="dev1",
                config_dir=self.cfg_dir,
                adapters={"openai": openai_adapter, "claude": UnqualifiedProviderAdapter("claude")},
                provider_config=cfg,
                terminal=_FakeTerminal(confirm_ok=False),
                claude_adapter=claude_adapter,
                out_write=out_lines.append,
            )
        self.assertEqual(ctx.exception.code, "exposure_hold_declined")
        self.assertEqual(claude_adapter.preflight_calls, 0)
        self.assertEqual(out_lines, [])

    def test_r5_unfiltered_launch_confirm_declined_preserves_cancelled(self):
        from oc_providers.catalog import LaunchRefusedError
        from oc_providers.registry import UnqualifiedProviderAdapter

        openai_adapter = _FakeProviderAdapter("openai", {"main": ("Main GPT", ("gpt-5.4",))})
        claude_adapter = self._make_counting_ready_claude()
        cfg = ProviderConfig(
            instances=openai_adapter.discover_instances() + claude_adapter.discover_instances(),
            launch=LaunchDefaults(mini=False),
            provider_defaults={},
        )
        out_lines: list[str] = []
        with self.assertRaises(LaunchRefusedError) as ctx:
            sess_mod._plan_remote_slots(
                intent=RemoteLaunchIntent(None, "dev1", "launch"),
                instance="dev1",
                config_dir=self.cfg_dir,
                adapters={"openai": openai_adapter, "claude": UnqualifiedProviderAdapter("claude")},
                provider_config=cfg,
                terminal=_FakeTerminal(confirm_ok=False),
                claude_adapter=claude_adapter,
                out_write=out_lines.append,
            )
        self.assertEqual(ctx.exception.code, "cancelled")
        self.assertEqual(out_lines, [])

    def test_r5_unfiltered_exposure_hold_declined_preserves_refusal(self):
        from dataclasses import replace
        from oc_providers.catalog import LaunchRefusedError
        from oc_providers.contracts import ExposureHoldSummary
        from oc_providers.registry import UnqualifiedProviderAdapter

        class _ExposureHeldOpenAIAdapter(_FakeProviderAdapter):
            def preflight_instance(self, instance: ProviderInstanceSpec) -> InstancePreflight:
                return replace(
                    super().preflight_instance(instance),
                    exposure_hold=ExposureHoldSummary(
                        scope_id="openai:default",
                        file_count=1,
                        unsettled_count=1,
                        digest="1234567890abcdef",
                    ),
                )

        openai_adapter = _ExposureHeldOpenAIAdapter("openai", {"main": ("Main GPT", ("gpt-5.4",))})
        claude_adapter = self._make_counting_ready_claude()
        cfg = ProviderConfig(
            instances=openai_adapter.discover_instances() + claude_adapter.discover_instances(),
            launch=LaunchDefaults(mini=False),
            provider_defaults={},
        )
        out_lines: list[str] = []
        with self.assertRaises(LaunchRefusedError) as ctx:
            sess_mod._plan_remote_slots(
                intent=RemoteLaunchIntent(None, "dev1", "launch"),
                instance="dev1",
                config_dir=self.cfg_dir,
                adapters={"openai": openai_adapter, "claude": UnqualifiedProviderAdapter("claude")},
                provider_config=cfg,
                terminal=_FakeTerminal(confirm_ok=False),
                claude_adapter=claude_adapter,
                out_write=out_lines.append,
            )
        self.assertEqual(ctx.exception.code, "no_admitted_providers")
        self.assertNotIn("remote sandbox yet", str(ctx.exception))
        self.assertEqual(out_lines, [])

    def test_r5_unfiltered_multi_instance_picker_cancelled_preserves_cancelled(self):
        from oc_providers.catalog import LaunchRefusedError
        from oc_providers.registry import UnqualifiedProviderAdapter

        openai_adapter = _FakeProviderAdapter("openai", {"personal": ("Personal GPT", ("gpt-5.4",))})
        google_adapter = _FakeProviderAdapter("google", {"research": ("Research Gemini", ("gemini-2.5-pro",))})
        claude_adapter = self._make_counting_ready_claude()
        cfg = ProviderConfig(
            instances=(
                openai_adapter.discover_instances()
                + google_adapter.discover_instances()
                + claude_adapter.discover_instances()
            ),
            launch=LaunchDefaults(mini=False),
            provider_defaults={},
        )
        out_lines: list[str] = []
        with self.assertRaises(LaunchRefusedError) as ctx:
            sess_mod._plan_remote_slots(
                intent=RemoteLaunchIntent(None, "dev1", "launch"),
                instance="dev1",
                config_dir=self.cfg_dir,
                adapters={
                    "openai": openai_adapter,
                    "google": google_adapter,
                    "claude": UnqualifiedProviderAdapter("claude"),
                },
                provider_config=cfg,
                terminal=_FakeTerminal(choice=None),
                claude_adapter=claude_adapter,
                out_write=out_lines.append,
            )
        self.assertEqual(ctx.exception.code, "cancelled")
        self.assertEqual(out_lines, [])

    def test_r5_unfiltered_ready_claude_only_refuses_with_remote_claude_unavailable(self):
        from oc_providers.catalog import LaunchRefusedError
        from oc_providers.registry import UnqualifiedProviderAdapter

        claude_adapter = self._make_counting_ready_claude()
        only_claude_cfg = ProviderConfig(
            instances=claude_adapter.discover_instances(),
            launch=LaunchDefaults(mini=False),
            provider_defaults={},
        )
        out_lines: list[str] = []
        with self.assertRaises(LaunchRefusedError) as ctx:
            sess_mod._plan_remote_slots(
                intent=RemoteLaunchIntent(None, "dev1", "launch"),
                instance="dev1",
                config_dir=self.cfg_dir,
                adapters={"claude": UnqualifiedProviderAdapter("claude")},
                provider_config=only_claude_cfg,
                terminal=_FakeTerminal(),
                claude_adapter=claude_adapter,
                out_write=out_lines.append,
            )
        self.assertEqual(ctx.exception.code, "route_unqualified")
        self.assertIn("Claude is not available in a remote sandbox yet", str(ctx.exception))
        self.assertEqual(out_lines, [])

        # P3-1: per-instance is_qualified(spec.auth_mode, "sandbox") and non-empty models check.
        unqual_claude = UnqualifiedProviderAdapter("claude")
        self.assertFalse(sess_mod._remote_claude_is_ready(unqual_claude, None))
        self.assertFalse(sess_mod._remote_claude_is_ready(unqual_claude, only_claude_cfg))
        empty_models_claude = _FakeProviderAdapter("claude", {"work": ("Work Claude", ())})
        self.assertFalse(sess_mod._remote_claude_is_ready(empty_models_claude, only_claude_cfg))


class PrintedFormTests(unittest.TestCase):
    def test_session_objects_do_not_print_their_values(self) -> None:
        for cls in (sess_mod._RemoteConnection, sess_mod._HandshakeSessionSpec):
            values = {name: f"value-of-{name}" for name in cls.__slots__}
            shown = repr(cls(**values))
            for name, value in values.items():
                with self.subTest(cls=cls.__name__, field=name):
                    self.assertNotIn(value, shown)


if __name__ == "__main__":
    unittest.main()
