"""Offline multi-provider E2E for Claude T2c: GPT + Gemini + TWO Claude instances with sandbox tools.

Strictly offline: uses a fake `claude` Python executable and loopback TCP/UDS only.
Zero live logins, zero real credentials, zero external network calls.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
import secrets
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

from oc_claude import t2c_accounting, t2c_egress, t2c_holder, t2c_launch, t2c_pin, t2c_preflight, t2c_profiles, t2c_protocol, t2c_relay, t2c_session_adapter, t2c_shim
from oc_providers.catalog import build_multi_provider_opencode_config, expected_provider_display_name, plan_interactive_launch
from oc_providers.config import LaunchDefaults, ProviderConfig
from oc_providers.contracts import (
    InstancePreflight,
    PersistedSelection,
    ProviderInstanceSpec,
    ProviderIntegrityError,
    ReadinessState,
    SelectionState,
)
from oc_providers.launch_limits import LaunchBudgetCoordinator
from oc_providers.ordinary_holds import OrdinaryHoldStore, derive_keyed_account_key


FAKE_CLAUDE_SCRIPT = """#!/usr/bin/env python3
import json, os, sys

cfg_dir = os.environ.get("CLAUDE_CONFIG_DIR", "")
model = "claude-sonnet-4-6"
holder_sid = ""
for arg in sys.argv[1:]:
    if arg.startswith("--model="):
        model = arg.split("=", 1)[1]
    elif arg.startswith("--session-id="):
        holder_sid = arg.split("=", 1)[1]

def send(obj):
    sys.stdout.write(json.dumps(obj, separators=(",", ":")) + "\\n")
    sys.stdout.flush()

for raw in sys.stdin:
    line = raw.strip()
    if not line:
        continue
    msg = json.loads(line)
    mtype = msg.get("type")
    if mtype == "control_request":
        req = msg["request"]
        sub = req["subtype"]
        rid = msg["request_id"]
        if sub == "initialize":
            send({
                "type": "control_response",
                "response": {
                    "subtype": "success", "request_id": rid,
                    "response": {
                        "commands": [], "agents": [],
                        "account": {"apiProvider": "firstParty", "tokenSource": "oauth"},
                        "claude_code_version": "2.1.257",
                        "remote_control_available": False,
                        "remote_control_auto_enable": False,
                        "ide_rc_auto_enable_gate": False,
                        "current_permission_mode": "default",
                    },
                },
            })
            has_mcp = "sdkMcpServers" in req
            if has_mcp:
                send({
                    "type": "control_request", "request_id": "tl_req",
                    "request": {
                        "subtype": "mcp_message", "server_name": "opencode",
                        "message": {"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
                    },
                })
            else:
                send({
                    "type": "system", "subtype": "init",
                    "uuid": "11111111-1111-4111-8111-111111111111",
                    "session_id": holder_sid, "cwd": "/sandbox/app",
                    "tools": [], "mcp_servers": [], "model": model,
                    "permissionMode": "default", "slash_commands": [], "plugins": [],
                    "apiKeySource": "none", "claude_code_version": "2.1.257",
                })
    elif mtype == "control_response":
        resp = msg["response"]
        rid = resp["request_id"]
        if rid == "tl_req":
            send({
                "type": "system", "subtype": "init",
                "uuid": "11111111-1111-4111-8111-111111111111",
                "session_id": holder_sid, "cwd": "/sandbox/app",
                "tools": ["mcp__opencode__read"],
                "mcp_servers": [{"name": "opencode", "status": "connected"}],
                "model": model, "permissionMode": "default",
                "slash_commands": [], "plugins": [],
                "apiKeySource": "none", "claude_code_version": "2.1.257",
            })
        elif rid == "tc_req":
            tag = os.path.basename(cfg_dir)
            out_txt = resp["response"]["mcp_response"]["result"]["content"][0]["text"]
            send({
                "type": "assistant", "session_id": holder_sid,
                "message": {
                    "id": "msg_step2", "role": "assistant", "model": model,
                    "content": [{"type": "text", "text": f"reply[{tag}:{model}:{out_txt}]"}],
                    "usage": {"input_tokens": 120, "output_tokens": 30},
                },
            })
            # Documented Agent SDK cumulative result.usage across step 1 (80/20) + step 2 (120/30)
            send({
                "type": "result", "subtype": "success", "is_error": False,
                "result": f"reply[{tag}:{model}:{out_txt}]",
                "session_id": holder_sid, "stop_reason": "end_turn",
                "usage": {"input_tokens": 200, "output_tokens": 50},
            })
    elif mtype == "user":
        txt = msg["message"]["content"][0]["text"]
        if txt == "LEAK_TOKEN":
            send({
                "type": "assistant", "session_id": holder_sid,
                "message": {
                    "id": "msg_leak", "role": "assistant", "model": model,
                    "content": [{"type": "text", "text": "sk-ant-oat01-LEAKEDCANARY0123456789"}],
                },
            })
            continue
        send({
            "type": "assistant", "session_id": holder_sid,
            "message": {
                "id": "msg_step1", "role": "assistant", "model": model,
                "content": [{"type": "tool_use", "id": "tu_1", "name": "mcp__opencode__read", "input": {"path": "/sandbox/app/README.md"}}],
                "usage": {"input_tokens": 80, "output_tokens": 20},
            },
        })
        send({
            "type": "control_request", "request_id": "tc_req",
            "request": {
                "subtype": "mcp_message", "server_name": "opencode",
                "message": {
                    "jsonrpc": "2.0", "id": 2, "method": "tools/call",
                    "params": {
                        "name": "read", "arguments": {"path": "/sandbox/app/README.md"},
                        "_meta": {"claudecode/toolUseId": "tu_1", "progressToken": 2},
                    },
                },
            },
        })
"""


class _AutoTerminal:
    def __init__(self):
        self.lines: list[str] = []

    def attended(self) -> bool:
        return True

    def write(self, text: str) -> None:
        self.lines.append(text)

    def error(self, text: str) -> None:
        self.lines.append(f"ERR: {text}")

    def confirm(self, _prompt: str) -> bool:
        return True

    def choose(self, _prompt: str, _options) -> int:
        return 0


class _StubHttpProviderAdapter:
    def __init__(self, kind: str, label: str, models: tuple[str, ...]):
        self.kind = kind
        self._label = label
        self._models = models

    def is_qualified(self, auth_mode: str, placement: str) -> bool:
        return auth_mode == "subscription" and placement == "sandbox"

    def active_label(self) -> str | None:
        return self._label

    def selection_state(self) -> PersistedSelection:
        return PersistedSelection(SelectionState.SELECTED, label=self._label)

    def discover_instances(self):
        return (ProviderInstanceSpec(kind=self.kind, label=self._label, enabled=True, auth_mode="subscription"),)

    def preflight_instance(self, instance: ProviderInstanceSpec) -> InstancePreflight:
        return InstancePreflight(spec=instance, readiness=ReadinessState.READY, models=self._models, route_policy="subscription")

    def provider_config_entry(self, preflight: InstancePreflight, *, port: int, worker_token: str, display_label: str | None = None) -> dict:
        label = display_label or preflight.spec.label
        return {
            "name": expected_provider_display_name(preflight, label),
            "package": "@opencode/ai/providers/openai-compatible/responses",
            "settings": {"baseURL": f"http://127.0.0.1:{port}/v1", "apiKey": worker_token, "store": False},
            "models": {
                slug: {
                    "name": f"{slug} - {label}",
                    "capabilities": {"tools": True, "input": ["text"], "output": ["text"]},
                    "limit": {"context": 128000, "output": 16384},
                }
                for slug in preflight.models
            },
        }


def _build_client_hello(sni: str) -> bytes:
    host = sni.encode("ascii")
    sni_entry = b"\x00" + struct.pack("!H", len(host)) + host
    sni_list = struct.pack("!H", len(sni_entry)) + sni_entry
    ext = struct.pack("!HH", 0x0000, len(sni_list)) + sni_list
    body = (
        b"\x03\x03" + b"\x00" * 32 + b"\x00"
        + struct.pack("!H", 2) + b"\x13\x01"
        + b"\x01\x00"
        + struct.pack("!H", len(ext)) + ext
    )
    return b"\x01" + len(body).to_bytes(3, "big") + body


def _make_fake_claude_install(base: Path) -> tuple[Path, t2c_pin.ClaudeBinaryPin]:
    install_root = base / "claude-install"
    install_root.mkdir(mode=0o700)
    exe = install_root / "claude"
    exe.write_text(FAKE_CLAUDE_SCRIPT, encoding="utf-8")
    exe.chmod(0o700)
    digest = t2c_pin.compute_tree_digest(install_root)
    pin = t2c_pin.ClaudeBinaryPin(
        sdk_version=t2c_launch.PINNED_SDK_VERSION,
        claude_version="2.1.257",
        tree_sha256=digest,
        entrypoint_relpath="claude",
    )
    return install_root, pin


def _fake_runner_factory(*, snapshot, entrypoint, holder_argv, holder_env, derived_cwd, private_root):
    del snapshot, derived_cwd, private_root
    proc = subprocess.Popen(
        [sys.executable, str(entrypoint), *holder_argv[1:]],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=dict(holder_env),
    )

    def _kill():
        if proc.poll() is None:
            proc.kill()

    return t2c_session_adapter.SpawnedClaudeProcess(proc=proc, kill_fn=_kill, namespace_plan=None)


def _run_shim_turn(*, routes_path: Path, opaque_model: str, cwd: str, prompt: str) -> list[dict]:
    """Run t2c_shim in-process against loopback t2c_relay -> host broker -> fake claude with a sandbox MCP tool round."""
    in_r, in_w = os.pipe()
    out_r, out_w = os.pipe()
    env = {
        **t2c_launch.EXPECTED_SDK_ENV_CONSTANTS,
        "CLAUDE_CONFIG_DIR": t2c_launch.SANDBOX_EMPTY_CLAUDE_CONFIG_DIR,
    }
    argv = [
        "/run/oc-claude/shim",
        "--output-format", "stream-json", "--verbose",
        "--input-format", "stream-json",
        "--thinking=adaptive", "--thinking-display=summarized",
        f"--model={opaque_model}",
        "--allowedTools=mcp__opencode__*", "--tools=", "--setting-sources=",
        "--strict-mcp-config", "--permission-mode=dontAsk",
        "--no-session-persistence",
        "--settings", '{"disableAllHooks":true}',
    ]
    shim_rc = [-1]

    def _run():
        try:
            shim_rc[0] = t2c_shim.run_shim(argv, env=env, cwd=cwd, routes_path=routes_path, stdin_fd=in_r, stdout_fd=out_w)
        finally:
            os.close(in_r)
            os.close(out_w)

    thread = threading.Thread(target=_run, daemon=True)
    thread.start()

    def _write_line(obj: dict) -> None:
        os.write(in_w, t2c_protocol.encode_t2c_line(obj))

    _write_line({
        "type": "control_request", "request_id": "init1",
        "request": {
            "subtype": "initialize", "appendSystemPrompt": "workspace rules", "systemPromptSnapshot": False, "skills": [],
            "sdkMcpServers": ["opencode"],
            "sdkMcpServerManifests": {
                "opencode": {
                    "initializeResult": {"protocolVersion": "2025-11-25", "capabilities": {"tools": {}}, "serverInfo": {"name": "opencode", "version": "1.0.0"}},
                    "toolsListResult": {"tools": [{"name": "read", "description": "Read", "inputSchema": {"type": "object"}}]},
                }
            },
            "hooks": {"PreToolUse": [{"hookCallbackIds": ["h0"]}], "PostToolUse": [{"hookCallbackIds": ["h1"]}]},
        },
    })

    frames: list[dict] = []
    with os.fdopen(out_r, "rb") as reader:
        for raw in reader:
            frame = json.loads(raw)
            frames.append(frame)
            ftype = frame.get("type")
            if ftype == "control_request":
                req = frame["request"]
                rid = frame["request_id"]
                if req["subtype"] == "mcp_message":
                    meth = req["message"]["method"]
                    if meth == "tools/list":
                        _write_line({
                            "type": "control_response",
                            "response": {"subtype": "success", "request_id": rid, "response": {"mcp_response": {
                                "jsonrpc": "2.0", "id": 1,
                                "result": {"tools": [{"name": "read", "description": "Read", "inputSchema": {"type": "object"}}]},
                            }}},
                        })
                    elif meth == "tools/call":
                        _write_line({
                            "type": "control_response",
                            "response": {"subtype": "success", "request_id": rid, "response": {"mcp_response": {
                                "jsonrpc": "2.0", "id": 2,
                                "result": {
                                    "content": [
                                        {"type": "text", "text": f"sandbox-tool-ok:{prompt}"},
                                        {"type": "audio", "data": "AAA", "mimeType": "audio/wav"},
                                    ],
                                    "isError": False,
                                },
                            }}},
                        })
            elif ftype == "system" and frame.get("subtype") == "init":
                _write_line({
                    "type": "user", "uuid": "22222222-2222-4222-8222-222222222222",
                    "parent_tool_use_id": None, "client_composed": True,
                    "message": {"role": "user", "content": [{"type": "text", "text": prompt}]},
                })
            elif ftype in ("result", "holder_error"):
                break
    os.close(in_w)
    thread.join(timeout=5.0)
    return frames


class TestClaudeT2cMultiProviderOfflineE2E(unittest.TestCase):
    def test_two_claude_instances_plus_gpt_and_gemini_unified_picker_isolation_and_narrowing(self):
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            base.chmod(0o700)
            cfg_root = base / "cfg"
            sbox_root = base / "opencode-sandbox"
            state_root = base / "state"
            home_dir = base / "home"
            for d in (cfg_root, sbox_root, state_root, home_dir):
                d.mkdir(mode=0o700)
            (sbox_root / "app").mkdir(mode=0o700)

            install_root, pin = _make_fake_claude_install(base)
            cfg_personal = base / "claude-cfg-personal"
            cfg_work = base / "claude-cfg-work"
            cfg_personal.mkdir(mode=0o700)
            cfg_work.mkdir(mode=0o700)

            holds_root = state_root / "holds"
            holds_root.mkdir(mode=0o700)
            scope_key = OrdinaryHoldStore(holds_root, "claude", require_scope_key=True, sandbox_root=sbox_root).load_or_create_scope_key()
            ak_personal = derive_keyed_account_key("claude", scope_key, b"acct-personal")
            ak_work = derive_keyed_account_key("claude", scope_key, b"acct-work")
            for lbl, ak_val in (("personal", ak_personal), ("work", ak_work)):
                pdir = state_root / "profiles" / lbl
                pdir.mkdir(parents=True, mode=0o700)
                (state_root / "profiles").chmod(0o700)
                t2c_profiles.write_billing_attestation(
                    pdir,
                    t2c_profiles.prompt_billing_attestation(
                        label=lbl, account_hold_key=ak_val, prompt_fn=lambda _p: "y", ttl_days=30,
                    ),
                    sandbox_root=sbox_root,
                )

            signed_in = {
                "personal": t2c_session_adapter.ClaudeProfileSnapshot(
                    label="personal", account_hold_key=ak_personal, install_root=install_root,
                    binary_pin=pin, observed_claude_version="2.1.257",
                    models=("claude-sonnet-4-6",), config_dir=cfg_personal,
                ),
                "work": t2c_session_adapter.ClaudeProfileSnapshot(
                    label="work", account_hold_key=ak_work, install_root=install_root,
                    binary_pin=pin, observed_claude_version="2.1.257",
                    models=("claude-sonnet-4-6", "claude-opus-4-6"), config_dir=cfg_work,
                ),
            }

            claude_adapter = t2c_session_adapter.ClaudeT2cSessionAdapter(
                config_root=cfg_root, sandbox_root=sbox_root, state_root=state_root, home_dir=home_dir,
                mounted_homes=(sbox_root,),
                profile_loader=lambda: dict(signed_in),
                runner_factory=_fake_runner_factory,
                allow_closed_live_route_for_testing=True,
            )
            oa_adapter = _StubHttpProviderAdapter("openai", "main", ("gpt-5.4",))
            gg_adapter = _StubHttpProviderAdapter("google", "main", ("gemini-2.5-pro",))
            adapters = {"openai": oa_adapter, "google": gg_adapter, "claude": claude_adapter}

            cfg = ProviderConfig(
                instances=(
                    ProviderInstanceSpec(kind="openai", label="main", enabled=True, auth_mode="subscription"),
                    ProviderInstanceSpec(kind="google", label="main", enabled=True, auth_mode="subscription"),
                    ProviderInstanceSpec(kind="claude", label="personal", enabled=True, auth_mode="subscription", tools="on"),
                    ProviderInstanceSpec(kind="claude", label="work", enabled=True, auth_mode="subscription", tools="on"),
                ),
                provider_defaults={"openai": "main", "google": "main", "claude": "personal"},
                launch=LaunchDefaults(default_provider=("openai", "main"), default_model="gpt-5.4"),
            )
            term = _AutoTerminal()
            plan = plan_interactive_launch(
                instance_name="default", cwd="app", provider_filter="", cli_ui_mode="full",
                config=cfg, adapters=adapters, terminal=term,
            )
            self.assertEqual(
                [i.spec.scoped_id for i in plan.admitted],
                ["openai--main", "google--main", "claude--personal", "claude--work"],
            )
            self.assertTrue(any("extra_usage=attested-off" in line for line in term.lines))
            self.assertTrue(any("side-calls" in line and "Extra Usage toggle directly" in line for line in term.lines))

            # Start real loopback t2c_relay + ClaudeT2cBroker for BOTH Claude instances
            budget_coord = LaunchBudgetCoordinator()
            tok_p = secrets.token_urlsafe(24)
            tok_w = secrets.token_urlsafe(24)
            claude_adapter.configure_launch_context(derived_cwd="/sandbox/app", claude_slot_count=2)

            slot_p_dir = base / "slot-p"
            slot_w_dir = base / "slot-w"
            rel_stop_p = threading.Event()
            rel_stop_w = threading.Event()
            bound_p: list[int] = []
            bound_w: list[int] = []
            ready_p = threading.Event()
            ready_w = threading.Event()

            item_p = next(i for i in plan.admitted if i.spec.scoped_id == "claude--personal")
            item_w = next(i for i in plan.admitted if i.spec.scoped_id == "claude--work")

            with (
                claude_adapter.open_slot(
                    item_p, slot_index=2, slot_root=slot_p_dir, port=8403, worker_token=tok_p,
                    acknowledged_exposure_digest=None, on_revoke=lambda _i: None,
                    request_budget=budget_coord.budget_for("claude--personal", "claude/personal", max_requests=2, max_concurrent=1),
                ) as h_p,
                claude_adapter.open_slot(
                    item_w, slot_index=3, slot_root=slot_w_dir, port=8404, worker_token=tok_w,
                    acknowledged_exposure_digest=None, on_revoke=lambda _i: None,
                    request_budget=budget_coord.budget_for("claude--work", "claude/work", max_requests=10),
                ) as h_w,
            ):
                h_p.activate_route()
                h_w.activate_route()
                t_p = threading.Thread(
                    target=t2c_relay.serve,
                    kwargs=dict(
                        lease_status=lambda: "terminal" if rel_stop_p.is_set() else "active",
                        lease_active=lambda: not rel_stop_p.is_set(),
                        active_record=b"inc_p 1 active\n",
                        proof=h_p.job.relay_proof,
                        provider_socket_path=h_p.job.provider_socket,
                        port=0,
                        on_bound=lambda p: (bound_p.append(p), ready_p.set()),
                    ),
                    daemon=True,
                )
                t_w = threading.Thread(
                    target=t2c_relay.serve,
                    kwargs=dict(
                        lease_status=lambda: "terminal" if rel_stop_w.is_set() else "active",
                        lease_active=lambda: not rel_stop_w.is_set(),
                        active_record=b"inc_w 1 active\n",
                        proof=h_w.job.relay_proof,
                        provider_socket_path=h_w.job.provider_socket,
                        port=0,
                        on_bound=lambda p: (bound_w.append(p), ready_w.set()),
                    ),
                    daemon=True,
                )
                t_p.start()
                t_w.start()
                self.assertTrue(ready_p.wait(timeout=3.0))
                self.assertTrue(ready_w.wait(timeout=3.0))
                try:
                    ports = {"openai--main": 8401, "google--main": 8402, "claude--personal": bound_p[0], "claude--work": bound_w[0]}
                    tokens = {"openai--main": "tok-oa", "google--main": "tok-gg", "claude--personal": tok_p, "claude--work": tok_w}
                    oc_cfg = build_multi_provider_opencode_config(plan=plan, adapters=adapters, slot_ports=ports, slot_tokens=tokens)
                    oid_p = t2c_session_adapter.claude_opaque_model_id("claude--personal", "claude-sonnet-4-6", tok_p)
                    oid_w = t2c_session_adapter.claude_opaque_model_id("claude--work", "claude-opus-4-6", tok_w)
                    self.assertEqual(set(oc_cfg["providers"]), {"openai--main", "google--main", "claude-agent"})
                    self.assertEqual(oc_cfg["providers"]["claude-agent"]["models"][oid_p]["name"], "Claude Sonnet 4.6 - personal")
                    self.assertEqual(oc_cfg["providers"]["claude-agent"]["models"][oid_w]["name"], "Claude Opus 4.6 - work")
                    self.assertEqual(oc_cfg["providers"]["claude-agent"]["models"][oid_p]["capabilities"]["input"], ["text"])
                    self.assertEqual(oc_cfg["providers"]["claude-agent"]["models"][oid_p]["limit"]["context"], 200_000)

                    mounts = t2c_session_adapter.prepare_claude_agent_mounts(base / "launch", plan=plan, slot_ports=ports, slot_tokens=tokens)

                    # Turn 1 on claude/personal -> reaches ONLY personal's config_dir, budget, and rolling ledger!
                    frames_p = _run_shim_turn(routes_path=mounts.routes_path, opaque_model=oid_p, cwd="/sandbox/app", prompt="hello-personal")
                    res_p = [f for f in frames_p if f.get("type") == "result"]
                    self.assertEqual(len(res_p), 1)
                    self.assertFalse(res_p[0]["is_error"])
                    self.assertIn("claude-cfg-personal:claude-sonnet-4-6:sandbox-tool-ok:hello-personal", res_p[0]["result"])

                    # Turn 2 on claude/work -> reaches ONLY work's config_dir, budget, and rolling ledger!
                    frames_w = _run_shim_turn(routes_path=mounts.routes_path, opaque_model=oid_w, cwd="/sandbox/app", prompt="hello-work")
                    res_w = [f for f in frames_w if f.get("type") == "result"]
                    self.assertEqual(len(res_w), 1)
                    self.assertFalse(res_w[0]["is_error"])
                    self.assertIn("claude-cfg-work:claude-opus-4-6:sandbox-tool-ok:hello-work", res_w[0]["result"])

                    # Separate rolling ledger files exist for personal and work
                    led_p = state_root / "rolling" / ak_personal / "rolling-ledger.json"
                    led_w = state_root / "rolling" / ak_work / "rolling-ledger.json"
                    self.assertTrue(led_p.exists())
                    self.assertTrue(led_w.exists())

                    # Exhausting claude/personal (max_requests=2 already spent) refuses personal while claude/work stays usable!
                    frames_p_exhausted = _run_shim_turn(routes_path=mounts.routes_path, opaque_model=oid_p, cwd="/sandbox/app", prompt="second-personal")
                    self.assertTrue(any(f.get("type") == "holder_error" and f.get("code") == "launch_budget_refused" for f in frames_p_exhausted))

                    frames_w2 = _run_shim_turn(routes_path=mounts.routes_path, opaque_model=oid_w, cwd="/sandbox/app", prompt="second-work")
                    res_w2 = [f for f in frames_w2 if f.get("type") == "result"]
                    self.assertEqual(len(res_w2), 1)
                    self.assertFalse(res_w2[0]["is_error"])
                    self.assertIn("claude-cfg-work:claude-opus-4-6:sandbox-tool-ok:second-work", res_w2[0]["result"])

                    # Fail-when-removed proof #1: TokenShapeTripwire wired into live holder kills leaked token and latches durable hold!
                    frames_leak = _run_shim_turn(routes_path=mounts.routes_path, opaque_model=oid_w, cwd="/sandbox/app", prompt="LEAK_TOKEN")
                    self.assertFalse(any("LEAKEDCANARY" in json.dumps(f) for f in frames_leak))
                    self.assertTrue(any(f.get("type") == "holder_error" and f.get("code") == "credential_shape_leaked" for f in frames_leak))
                finally:
                    rel_stop_p.set()
                    rel_stop_w.set()
                    t_p.join(timeout=2.0)
                    t_w.join(timeout=2.0)

            # Verify claude/work latched durable ambiguous_send_hold from mid-turn leak kill, then recover it!
            held_pref = claude_adapter.preflight_instance(item_w.spec)
            self.assertEqual(held_pref.readiness, ReadinessState.HELD)
            self.assertEqual(held_pref.ordinary_hold.reason, "ambiguous_send_hold")
            self.assertEqual(held_pref.ordinary_hold.recovery_command, "oc-sandbox claude recover-hold work")
            t2c_accounting.recover_hold_for_label(
                OrdinaryHoldStore(holds_root, "claude", require_scope_key=True, sandbox_root=sbox_root),
                account_key=ak_work, label="work",
                rolling_ledger=t2c_accounting.DurableRollingLedger(state_root / "rolling" / ak_work),
            )

            # Signing out claude/personal leaves claude/work usable on next launch, and --provider claude/work narrows to work ONLY!
            del signed_in["personal"]
            plan_after_signout = plan_interactive_launch(
                instance_name="default", cwd="app", provider_filter="", cli_ui_mode="full",
                config=cfg, adapters=adapters, terminal=_AutoTerminal(),
            )
            self.assertEqual([i.spec.scoped_id for i in plan_after_signout.admitted], ["openai--main", "google--main", "claude--work"])

            plan_narrow = plan_interactive_launch(
                instance_name="default", cwd="app", provider_filter="claude/work", cli_ui_mode="full",
                config=cfg, adapters=adapters, terminal=_AutoTerminal(),
            )
            self.assertEqual([i.spec.scoped_id for i in plan_narrow.admitted], ["claude--work"])

    def test_egress_wirings_fail_when_removed_and_report_disallowed_refresh_host_clearly(self):
        good_hello = _build_client_hello("api.anthropic.com")
        sni, ip = t2c_session_adapter.authorize_claude_egress_connection(
            hostname="api.anthropic.com", port=443, resolved_ip="160.79.104.10", client_hello=good_hello,
        )
        self.assertEqual((sni, ip), ("api.anthropic.com", "160.79.104.10"))

        # Disallowed refresh host -> clear one-sentence error naming the blocked host
        with self.assertRaises(ProviderIntegrityError) as ctx_host:
            t2c_session_adapter.authorize_claude_egress_connection(
                hostname="console.anthropic.com", port=443, resolved_ip="160.79.104.10",
                client_hello=_build_client_hello("console.anthropic.com"),
            )
        self.assertEqual(ctx_host.exception.code, "claude_egress_host_refused")
        self.assertIn("console.anthropic.com", str(ctx_host.exception))
        self.assertIn("api.anthropic.com:443", str(ctx_host.exception))

        # Fail-when-removed proof #2: validate_egress_target is actively called (blocks private IP even with valid SNI)
        with self.assertRaises(ProviderIntegrityError) as ctx_ip:
            t2c_session_adapter.authorize_claude_egress_connection(
                hostname="api.anthropic.com", port=443, resolved_ip="127.0.0.1", client_hello=good_hello,
            )
        self.assertEqual(ctx_ip.exception.code, "claude_egress_refused")
        with patch.object(t2c_session_adapter, "validate_egress_target", return_value="127.0.0.1") as mock_vt:
            t2c_session_adapter.authorize_claude_egress_connection(
                hostname="api.anthropic.com", port=443, resolved_ip="127.0.0.1", client_hello=good_hello,
            )
            mock_vt.assert_called_once()

        # Fail-when-removed proof #3: validate_client_hello_for_anthropic is actively called (blocks SNI mismatch)
        evil_hello = _build_client_hello("evil.example")
        with self.assertRaises(ProviderIntegrityError) as ctx_sni:
            t2c_session_adapter.authorize_claude_egress_connection(
                hostname="api.anthropic.com", port=443, resolved_ip="160.79.104.10", client_hello=evil_hello,
            )
        self.assertEqual(ctx_sni.exception.code, "claude_egress_refused")
        with patch.object(t2c_session_adapter, "validate_client_hello_for_anthropic", return_value="api.anthropic.com") as mock_ch:
            t2c_session_adapter.authorize_claude_egress_connection(
                hostname="api.anthropic.com", port=443, resolved_ip="160.79.104.10", client_hello=evil_hello,
            )
            mock_ch.assert_called_once()

    def test_pkg1_point6_default_adapters_empty_mounted_homes_and_home_vol_stdin_scanner(self):
        from oc_openai.managed import runtime as managed_runtime
        from oc_providers.registry import default_session_adapters

        with tempfile.TemporaryDirectory(prefix="oc-pkg1-p6-") as td:
            base = Path(td)
            sbox = base / "opencode-sandbox"
            sbox.mkdir(mode=0o700)
            cfg_root = base / "cfg"
            cfg_root.mkdir(mode=0o700)
            state_root = base / "state"
            state_root.mkdir(mode=0o700)
            inst_dir, pin = _make_fake_claude_install(base)
            cfg_acct = base / "claude-cfg"
            cfg_acct.mkdir(mode=0o700)
            holds_root = state_root / "holds"
            holds_root.mkdir(mode=0o700)
            skey = OrdinaryHoldStore(holds_root, "claude", require_scope_key=True, sandbox_root=sbox).load_or_create_scope_key()
            ak = derive_keyed_account_key("claude", skey, b"pkg1-p6")
            snap = t2c_session_adapter.ClaudeProfileSnapshot(
                label="work", account_hold_key=ak, install_root=inst_dir,
                binary_pin=pin, observed_claude_version="2.1.257",
                models=("claude-sonnet-4-6",), config_dir=cfg_acct,
            )
            spec_w = ProviderInstanceSpec(kind="claude", label="work", enabled=True, auth_mode="subscription")

            # 1. default_session_adapters passes non-empty real mounted_homes (both explicit and default account_home).
            adapters_explicit = default_session_adapters(backend_factory=lambda: object(), sandbox_root=sbox)
            self.assertEqual(adapters_explicit["claude"]._mounted_homes, (sbox,))
            adapters_default = default_session_adapters(backend_factory=lambda: object())
            self.assertEqual(len(adapters_default["claude"]._mounted_homes), 1)
            self.assertEqual(adapters_default["claude"]._mounted_homes[0].name, "opencode-sandbox")

            # 2. Empty mounted_homes fails closed when scan_credentials=True.
            ad_empty = t2c_session_adapter.ClaudeT2cSessionAdapter(
                config_root=cfg_root, sandbox_root=sbox, state_root=state_root, home_dir=base,
                mounted_homes=(), profile_loader=lambda: {"work": snap},
                allow_closed_live_route_for_testing=True,
            )
            pf_empty = ad_empty.preflight_instance(spec_w)
            self.assertEqual(pf_empty.readiness, ReadinessState.NEEDS_VERIFY)
            self.assertIn("empty_mounted_homes", pf_empty.route_policy)

            # 3. Real stdin scanner runs completely isolated (`python3 -IB -`, zero repo PYTHONPATH)
            #    and covers BOTH _REL_CLAUDE_CHECKS and _REL_OPENCODE_CHECKS (P3-1 parity).
            def _run_isolated_scanner(target_dir: Path) -> list[str]:
                res = subprocess.run(
                    ["/usr/bin/python3", "-IB", "-", str(target_dir)],
                    input=t2c_preflight._VOLUME_SCAN_SCRIPT.encode("ascii"),
                    env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"},
                    capture_output=True,
                    timeout=10.0,
                    check=True,
                )
                return json.loads(res.stdout.decode("utf-8"))

            vol_dir = base / "home-vol"
            vol_dir.mkdir(mode=0o700)
            self.assertEqual(_run_isolated_scanner(vol_dir), [])
            # Missing root fails closed.
            self.assertEqual(_run_isolated_scanner(base / "no-such-vol"), ["untrusted_cred_candidate:home_dir"])
            # Claude credentials + OpenCode auth/config/jsonc hits (P3-1).
            (vol_dir / ".claude").mkdir(mode=0o700)
            (vol_dir / ".claude" / ".credentials.json").write_text("{}", encoding="utf-8")
            (vol_dir / ".claude" / "settings.json").write_text('{"apiKeyHelper":"/bin/true"}', encoding="utf-8")
            (vol_dir / ".claude.json").write_text('{"oauthAccount":{"id":"1"}}', encoding="utf-8")
            (vol_dir / ".local" / "share" / "opencode").mkdir(parents=True, mode=0o700)
            (vol_dir / ".local" / "share" / "opencode" / "auth.json").write_text('{"anthropic":{"key":"x"}}', encoding="utf-8")
            (vol_dir / ".config" / "opencode").mkdir(parents=True, mode=0o700)
            (vol_dir / ".config" / "opencode" / "opencode.json").write_text(
                '{"provider":{"claude-agent":{"options":{"apiKey":"x"}}}}', encoding="utf-8",
            )
            (vol_dir / ".config" / "opencode" / "opencode.jsonc").write_text(
                '// comment\n/* block */\n{"provider":{"claude/work":{"apiKey":"x"}}}\n', encoding="utf-8",
            )
            hits = _run_isolated_scanner(vol_dir)
            for expected in (
                "competing_cred:claude_credentials_json",
                "competing_cred:claude_settings_json",
                "competing_cred:claude_dot_json",
                "competing_cred:opencode_auth_json",
                "competing_cred:opencode_config_json",
                "competing_cred:opencode_config_jsonc",
            ):
                self.assertIn(expected, hits)

            # Symlink & malformed JSON fail closed in isolated scanner; .credentials.json is lstat-only (never opened!).
            vol_bad = base / "home-vol-bad"
            (vol_bad / ".claude").mkdir(parents=True, mode=0o700)
            (vol_bad / ".claude" / ".credentials.json").symlink_to(base / "nowhere")
            (vol_bad / ".claude" / "settings.json").symlink_to(base / "nowhere")
            (vol_bad / ".claude.json").write_text("{broken", encoding="utf-8")
            bad_hits = _run_isolated_scanner(vol_bad)
            self.assertIn("untrusted_cred_candidate:claude_credentials_json", bad_hits)
            self.assertIn("untrusted_cred_candidate:claude_settings_json", bad_hits)
            self.assertIn("malformed_cred_candidate:claude_dot_json", bad_hits)

            # Prove zero-open invariant for .credentials.json in BOTH host scanner (home + extra dir) and _VOLUME_SCAN_SCRIPT!
            extra_dir = base / "extra-claude"
            extra_dir.mkdir(mode=0o700)
            (extra_dir / ".credentials.json").write_text('{"secret":"never-read"}', encoding="utf-8")
            opened_names: list[str] = []
            real_open = os.open

            def _tracking_open(path, *args, **kwargs):
                opened_names.append(os.fspath(path))
                return real_open(path, *args, **kwargs)

            with patch.object(t2c_preflight.os, "open", side_effect=_tracking_open):
                host_hits = t2c_preflight.scan_competing_credentials(
                    home_dir=vol_dir, extra_claude_config_dirs=(extra_dir,),
                )
            self.assertIn("competing_cred:claude_credentials_json", host_hits)
            self.assertIn("competing_cred:extra_claude_config_0_credentials_json", host_hits)
            self.assertFalse(any(".credentials.json" in name for name in opened_names), opened_names)

            # Also cover missing/untrusted extra_dir branches in _inspect_explicit_outside_home & _stat_presence_under_dir_fd.
            self.assertEqual(
                t2c_preflight.scan_competing_credentials(
                    home_dir=base / "home-clean-extra" if (base / "home-clean-extra").mkdir(mode=0o700) is None else base,
                    extra_claude_config_dirs=(base / "missing-extra-dir",),
                ),
                (),
            )
            extra_sym = base / "extra-sym-cred"
            extra_sym.mkdir(mode=0o700)
            (extra_sym / ".credentials.json").symlink_to(base / "nowhere")
            (extra_sym / "settings.json").symlink_to(base / "nowhere")
            os.mkfifo(extra_sym / "settings.local.json")
            sym_hits = t2c_preflight.scan_competing_credentials(
                home_dir=base / "home-clean-extra", extra_claude_config_dirs=(extra_sym,),
            )
            self.assertIn("untrusted_cred_candidate:extra_claude_config_0_credentials_json", sym_hits)
            self.assertIn("untrusted_cred_candidate:extra_claude_config_0_settings_json", sym_hits)
            self.assertIn("untrusted_cred_candidate:extra_claude_config_0_settings_local_json", sym_hits)
            with patch.object(t2c_preflight.os, "lstat", side_effect=PermissionError("denied")):
                lstat_err = t2c_preflight._stat_presence_under_dir_fd(0, ".credentials.json", label="cred", uid=os.getuid())
            self.assertEqual(lstat_err, "untrusted_cred_candidate:cred")
            extra_file = base / "not-a-dir"
            extra_file.write_text("x", encoding="ascii")
            self.assertIn(
                "untrusted_cred_candidate:extra_claude_config_0_credentials_json",
                t2c_preflight.scan_competing_credentials(
                    home_dir=base / "home-clean-extra", extra_claude_config_dirs=(extra_file,),
                ),
            )
            self.assertIn(
                "untrusted_cred_candidate:extra_claude_config_0_credentials_json",
                t2c_preflight.scan_competing_credentials(
                    home_dir=base / "home-clean-extra", extra_claude_config_dirs=(extra_dir,),
                    expected_uid=os.getuid() + 1,
                ),
            )

            # Prove _VOLUME_SCAN_SCRIPT never calls os.open on .credentials.json.
            wrapper_script = (
                "import os\n"
                "_real_open = os.open\n"
                "def _guard(p, *a, **kw):\n"
                "    if '.credentials.json' in os.fspath(p):\n"
                "        raise AssertionError('opened .credentials.json')\n"
                "    return _real_open(p, *a, **kw)\n"
                "os.open = _guard\n"
                + t2c_preflight._VOLUME_SCAN_SCRIPT
            )
            guarded_res = subprocess.run(
                ["/usr/bin/python3", "-IB", "-", str(vol_dir)],
                input=wrapper_script.encode("ascii"),
                env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"},
                capture_output=True,
                timeout=10.0,
                check=True,
            )
            self.assertIn("competing_cred:claude_credentials_json", json.loads(guarded_res.stdout.decode("utf-8")))

            # 4. Relay-image interpreter parity check against oc_remote/templates.py & canary_runtime.py.
            from oc_openai import canary_runtime
            from oc_remote import templates as remote_templates
            self.assertIn("python:3.12-alpine", remote_templates.CONTAINERFILE_RELAY)
            self.assertEqual(t2c_preflight._RELAY_IMAGE_PYTHON, canary_runtime.RELAY_PYTHON)
            self.assertEqual(t2c_preflight._RELAY_IMAGE_PYTHON, "/usr/local/bin/python3")

            # 5. scan_podman_volume_competing_credentials strict per-field validation & hardening flags.
            for bad_vol, bad_img, bad_lvl in (
                ("bad name", "img", None),
                ("-v", "img", None),
                ("/etc/passwd", "img", None),
                ("vol:Z", "img", None),
                ("oc-openai-home", "--privileged", None),
                ("oc-openai-home", "/bin/sh", None),
                ("oc-openai-home", ":latest", None),
                ("oc-openai-home", "a:b:c", None),
                ("oc-openai-home", "img", "s0:c7,c7"),
                ("oc-openai-home", "img", "s0:c7,c9,label=disable"),
                ("oc-openai-home", "img", "-bad"),
                ("oc-openai-home", "img", 123),
            ):
                self.assertEqual(
                    t2c_preflight.scan_podman_volume_competing_credentials(
                        bad_vol, relay_image=bad_img, run_podman=lambda *_a, **_kw: None, selinux_level=bad_lvl,
                    ),
                    ("untrusted_cred_candidate:home_vol_invalid_spec",),
                    f"expected invalid_spec for {(bad_vol, bad_img, bad_lvl)!r}",
                )
            self.assertEqual(
                t2c_preflight.scan_podman_volume_competing_credentials(
                    "oc-openai-home", relay_image="img",
                    run_podman=lambda *_a, **_kw: (_ for _ in ()).throw(RuntimeError("boom")),
                ),
                ("untrusted_cred_candidate:home_vol_probe_failed",),
            )
            self.assertEqual(
                t2c_preflight.scan_podman_volume_competing_credentials(
                    "oc-openai-home", relay_image="img",
                    run_podman=lambda *_a, **_kw: subprocess.CompletedProcess([], 1, b"", b""),
                ),
                (),
            )
            self.assertEqual(
                t2c_preflight.scan_podman_volume_competing_credentials(
                    "oc-openai-home", relay_image="img",
                    run_podman=lambda *_a, **_kw: subprocess.CompletedProcess([], 2, b"", b""),
                ),
                ("untrusted_cred_candidate:home_vol_probe_failed",),
            )
            recorded_calls: list[tuple[tuple, dict]] = []

            def _ok_podman(*args, **kwargs):
                recorded_calls.append((args, kwargs))
                if args[:2] == ("volume", "exists"):
                    return subprocess.CompletedProcess(args, 0, b"", b"")
                return subprocess.CompletedProcess(args, 0, b'["competing_cred:claude_credentials_json"]\n', b"")

            vol_hits = t2c_preflight.scan_podman_volume_competing_credentials(
                "oc-openai-home", relay_image="sha256:" + "a" * 64,
                run_podman=_ok_podman, selinux_level="s0:c7,c9",
            )
            self.assertEqual(vol_hits, ("home_vol:competing_cred:claude_credentials_json",))
            run_args, run_kw = recorded_calls[1]
            self.assertIn("--pull=never", run_args)
            self.assertIn("--user=0:0", run_args)
            self.assertIn("--http-proxy=false", run_args)
            self.assertIn("--image-volume=ignore", run_args)
            self.assertIn("label=level:s0:c7,c9", run_args)
            self.assertIn("oc-openai-home:/scan:ro", run_args)
            ep_idx = run_args.index("--entrypoint")
            self.assertEqual(run_args[ep_idx + 1], "/usr/local/bin/python3")
            self.assertFalse(any(":Z" in a for a in run_args))
            self.assertEqual(sum(1 for a in run_args if a == "-v"), 1)
            self.assertEqual(run_kw["input_data"], t2c_preflight._VOLUME_SCAN_SCRIPT.encode("ascii"))

            # Run failure, exception, bad JSON, non-list JSON all fail closed.
            for bad_res in (
                subprocess.CompletedProcess([], 1, b"[]", b"err"),
                subprocess.CompletedProcess([], 0, b"{not-json", b""),
                subprocess.CompletedProcess([], 0, b'{"not":"a-list"}', b""),
                subprocess.CompletedProcess([], 0, b'""', b""),
                subprocess.CompletedProcess([], 0, b"[" + b'"x",' * 20000 + b'"y"]', b""),
            ):
                def _bad_run(*args, _r=bad_res, **_kw):
                    if args[:2] == ("volume", "exists"):
                        return subprocess.CompletedProcess(args, 0, b"", b"")
                    return _r
                self.assertEqual(
                    t2c_preflight.scan_podman_volume_competing_credentials(
                        "oc-openai-home", relay_image="img", run_podman=_bad_run,
                    ),
                    ("untrusted_cred_candidate:home_vol_scan_failed",),
                )

            def _exc_run(*args, **_kw):
                if args[:2] == ("volume", "exists"):
                    return subprocess.CompletedProcess(args, 0, b"", b"")
                raise RuntimeError("run boom")
            self.assertEqual(
                t2c_preflight.scan_podman_volume_competing_credentials(
                    "oc-openai-home", relay_image="img", run_podman=_exc_run,
                ),
                ("untrusted_cred_candidate:home_vol_scan_failed",),
            )

            # 5. managed_runtime.podman forwards input_data cleanly.
            with patch.object(managed_runtime.subprocess, "run", return_value=subprocess.CompletedProcess([], 0, b"ok", b"")) as mock_sub:
                out = managed_runtime.podman("run", "-i", check=False, input_data=b"payload")
            self.assertEqual(out.stdout, b"ok")
            self.assertEqual(mock_sub.call_args.kwargs["input"], b"payload")
            self.assertNotIn("stdin", mock_sub.call_args.kwargs)

    def test_pkg1_points6_7_8_real_run_interactive_session_wiring(self):
        from oc_openai import session_broker

        with tempfile.TemporaryDirectory(prefix="oc-pkg1-real-") as td:
            base = Path(td)
            base.chmod(0o700)
            sbox = base / "opencode-sandbox"
            (sbox / "proj" / "sub").mkdir(parents=True, mode=0o700)
            cfg_root = base / "cfg"
            cfg_root.mkdir(mode=0o700)
            state_root = base / "state"
            state_root.mkdir(mode=0o700)
            (cfg_root / "providers.toml").write_text(
                '[providers.claude.work]\nenabled = true\nauth_mode = "subscription"\n',
                encoding="utf-8",
            )
            (cfg_root / "providers.toml").chmod(0o600)

            inst_dir, pin = _make_fake_claude_install(base)
            cfg_acct = base / "claude-cfg"
            cfg_acct.mkdir(mode=0o700)
            holds_root = state_root / "holds"
            holds_root.mkdir(mode=0o700)
            skey = OrdinaryHoldStore(holds_root, "claude", require_scope_key=True, sandbox_root=sbox).load_or_create_scope_key()
            ak = derive_keyed_account_key("claude", skey, b"pkg1-real")
            pdir = state_root / "profiles" / "work"
            pdir.mkdir(parents=True, mode=0o700, exist_ok=True)
            (state_root / "profiles").chmod(0o700)
            pdir.chmod(0o700)
            t2c_profiles.write_billing_attestation(
                pdir,
                t2c_profiles.prompt_billing_attestation(
                    label="work", account_hold_key=ak, prompt_fn=lambda _p: "y", ttl_days=30,
                ),
                sandbox_root=sbox,
            )
            snap = t2c_session_adapter.ClaudeProfileSnapshot(
                label="work", account_hold_key=ak, install_root=inst_dir,
                binary_pin=pin, observed_claude_version="2.1.257",
                models=("claude-sonnet-4-6",), config_dir=cfg_acct,
            )
            seccomp_sha = "a" * 64
            seccomp_path = base / f"seccomp-{seccomp_sha[:32]}.json"
            seccomp_path.write_text("{}", encoding="ascii")
            spec = {
                "instance": "default",
                "pod": "oc",
                "agent": "oc-agent",
                "relay": "oc-openai-relay",
                "chromium": "oc-chromium",
                "home_vol": "oc-openai-home",
                "postgres": "",
                "pg_secret": "",
                "dind": "",
                "dind_run": "",
                "level": "s0:c7,c9",
                "relay_image": "a" * 64,
                "agent_image": "b" * 64,
                "agent_mem": "1g",
                "sandbox": str(sbox),
                "cwd": "proj/sub",
                "seccomp": str(seccomp_path),
                "seccomp_digest": seccomp_sha,
                "hardening": f"seccomp-{seccomp_sha[:32]}-core0",
                "provider_filter": "",
                "cli_ui_mode": "default",
            }
            lock_dir = base / "locks"
            lock_dir.mkdir(mode=0o700)

            def _make_adapter():
                return t2c_session_adapter.ClaudeT2cSessionAdapter(
                    config_root=cfg_root, sandbox_root=sbox, state_root=state_root, home_dir=base,
                    mounted_homes=(),  # intentionally empty to prove run_interactive_session configures it BEFORE preflight!
                    profile_loader=lambda: {"work": snap},
                    runner_factory=_fake_runner_factory,
                    allow_closed_live_route_for_testing=True,
                )

            # 1. Point 7 real-entry test: competing credential ONLY inside <sandbox>/proj/sub/.claude/settings.json
            #    MUST refuse BEFORE _run_admitted_session runs.
            sub_claude = sbox / "proj" / "sub" / ".claude"
            sub_claude.mkdir(mode=0o700)
            (sub_claude / "settings.json").write_text('{"apiKeyHelper":"/bin/true"}', encoding="utf-8")
            term1 = _AutoTerminal()
            with (
                patch.object(session_broker, "check_devbox"),
                patch.object(session_broker, "check_host"),
                patch.object(session_broker, "podman", return_value=subprocess.CompletedProcess([], 1, b"", b"")),
                patch.object(session_broker, "_run_admitted_session", return_value=0) as mock_admit,
            ):
                rc1 = session_broker.run_interactive_session(
                    spec, term1, config_dir=cfg_root, adapters={"claude": _make_adapter()}, lock_dir=lock_dir,
                )
            self.assertEqual(rc1, 1)
            mock_admit.assert_not_called()
            self.assertTrue(any("cwd_2:claude_settings_json" in line for line in term1.lines), term1.lines)
            (sub_claude / "settings.json").unlink()
            sub_claude.rmdir()

            # 2. Point 6 real-entry home_vol hit test: clean sandbox, competing credential ONLY in home_vol!
            term2 = _AutoTerminal()

            def _podman_vol_hit(*args, **_kw):
                if args[:2] == ("volume", "exists"):
                    return subprocess.CompletedProcess(args, 0, b"", b"")
                return subprocess.CompletedProcess(args, 0, b'["competing_cred:claude_credentials_json"]\n', b"")

            with (
                patch.object(session_broker, "check_devbox"),
                patch.object(session_broker, "check_host"),
                patch.object(session_broker, "podman", side_effect=_podman_vol_hit),
                patch.object(session_broker, "_run_admitted_session", return_value=0) as mock_admit2,
            ):
                rc2 = session_broker.run_interactive_session(
                    spec, term2, config_dir=cfg_root, adapters={"claude": _make_adapter()}, lock_dir=lock_dir,
                )
            self.assertEqual(rc2, 1)
            mock_admit2.assert_not_called()
            self.assertTrue(any("home_vol:competing_cred:claude_credentials_json" in line for line in term2.lines), term2.lines)

            # Also verify home_vol_scanner raising an exception fails closed.
            ad_exc = _make_adapter()
            ad_exc.configure_preflight_context(
                derived_cwd="/sandbox/proj/sub", mounted_homes=(sbox,),
                home_vol_scanner=lambda: (_ for _ in ()).throw(RuntimeError("scanner crash")),
            )
            pf_exc = ad_exc.preflight_instance(ProviderInstanceSpec(kind="claude", label="work", enabled=True, auth_mode="subscription"))
            self.assertEqual(pf_exc.readiness, ReadinessState.NEEDS_VERIFY)
            self.assertIn("home_vol_scan_failed", pf_exc.route_policy)

            # 3. Point 8 real-entry test: clean sandbox + clean home_vol + admitted Claude slot ->
            #    workstation preflight failure refuses BEFORE _run_admitted_session!
            term3 = _AutoTerminal()
            with (
                patch.object(session_broker, "check_devbox"),
                patch.object(session_broker, "check_host"),
                patch.object(session_broker, "podman", return_value=subprocess.CompletedProcess([], 1, b"", b"")),
                patch.object(
                    t2c_preflight, "verify_workstation_claude_preflight",
                    side_effect=t2c_preflight.WorkstationClaudePreflightError(
                        "claude_systemd_bus_unavailable", "systemd user bus down", "start systemd --user",
                    ),
                ) as mock_wpf,
                patch.object(session_broker, "_run_admitted_session", return_value=0) as mock_admit3,
            ):
                rc3 = session_broker.run_interactive_session(
                    spec, term3, config_dir=cfg_root, adapters={"claude": _make_adapter()}, lock_dir=lock_dir,
                )
            self.assertEqual(rc3, 1)
            mock_wpf.assert_called_once()
            mock_admit3.assert_not_called()
            self.assertTrue(any("systemd user bus down" in line for line in term3.lines), term3.lines)

            # Passing workstation preflight proceeds to _run_admitted_session.
            term4 = _AutoTerminal()
            with (
                patch.object(session_broker, "check_devbox"),
                patch.object(session_broker, "check_host"),
                patch.object(session_broker, "podman", return_value=subprocess.CompletedProcess([], 1, b"", b"")),
                patch.object(t2c_preflight, "verify_workstation_claude_preflight") as mock_wpf_ok,
                patch.object(session_broker, "_run_admitted_session", return_value=0) as mock_admit4,
            ):
                rc4 = session_broker.run_interactive_session(
                    spec, term4, config_dir=cfg_root, adapters={"claude": _make_adapter()}, lock_dir=lock_dir,
                )
            self.assertEqual(rc4, 0)
            mock_wpf_ok.assert_called_once()
            mock_admit4.assert_called_once()

            # 4. OpenAI-only launch skips Claude preflight cleanly.
            (cfg_root / "providers.toml").write_text(
                '[providers.openai.main]\nenabled = true\nauth_mode = "subscription"\n',
                encoding="utf-8",
            )
            (cfg_root / "providers.toml").chmod(0o600)
            term5 = _AutoTerminal()
            oa = _StubHttpProviderAdapter("openai", "main", ("gpt-5.4",))
            with (
                patch.object(session_broker, "check_devbox"),
                patch.object(session_broker, "check_host"),
                patch.object(t2c_preflight, "verify_workstation_claude_preflight") as mock_wpf_skip,
                patch.object(session_broker, "_run_admitted_session", return_value=0) as mock_admit5,
            ):
                rc5 = session_broker.run_interactive_session(
                    spec, term5, config_dir=cfg_root, adapters={"openai": oa}, lock_dir=lock_dir,
                )
            self.assertEqual(rc5, 0)
            mock_wpf_skip.assert_not_called()
            mock_admit5.assert_called_once()

            # 5. Direct unit coverage for shared verify_workstation_claude_preflight & claude_unit_paths_for_plan.
            fake_bin = base / "bin"
            fake_bin.mkdir(mode=0o700)
            for bname in ("bwrap", "python3"):
                bf = fake_bin / bname
                bf.write_text("#!/bin/sh\n", encoding="ascii")
                bf.chmod(0o700)
            ok_sys = lambda *_a, **_kw: subprocess.CompletedProcess([], 0, b"Version=255\n", b"")
            t2c_preflight.verify_workstation_claude_preflight(
                [inst_dir, cfg_acct],
                sandbox_root=sbox,
                bus_env_fn=lambda: {"XDG_RUNTIME_DIR": "/run/user/1000"},
                run_cmd=ok_sys,
                run_host_root=base / "no-run-host",
                host_bin_dir=fake_bin,
            )
            with self.assertRaises(t2c_preflight.WorkstationClaudePreflightError) as err_sb:
                t2c_preflight.verify_workstation_claude_preflight(
                    [sbox / "proj"],
                    sandbox_root=sbox,
                    bus_env_fn=lambda: {"XDG_RUNTIME_DIR": "/run/user/1000"},
                    run_cmd=ok_sys,
                    run_host_root=base / "no-run-host",
                    host_bin_dir=fake_bin,
                )
            self.assertEqual(err_sb.exception.code, "claude_path_inside_sandbox")
            fake_plan = type("P", (), {
                "admitted": (
                    InstancePreflight(
                        spec=ProviderInstanceSpec(kind="claude", label="work", enabled=True, auth_mode="subscription"),
                        readiness=ReadinessState.READY,
                        models=("claude-sonnet-4-6",),
                        handle=snap,
                    ),
                    InstancePreflight(
                        spec=ProviderInstanceSpec(kind="claude", label="nohandle", enabled=True, auth_mode="subscription"),
                        readiness=ReadinessState.READY,
                        models=("claude-sonnet-4-6",),
                        handle=None,
                    ),
                    InstancePreflight(
                        spec=ProviderInstanceSpec(kind="openai", label="main", enabled=True, auth_mode="subscription"),
                        readiness=ReadinessState.READY,
                        models=("gpt-5.4",),
                    ),
                ),
            })()
            paths_default = t2c_preflight.claude_unit_paths_for_plan(fake_plan, script_dir=base / "no-repo")
            self.assertIn(inst_dir, paths_default)
            self.assertIn(cfg_acct, paths_default)
            self.assertEqual(paths_default[0].name, "t2c_egress_bridge.py")
            paths_fb = t2c_preflight.claude_unit_paths_for_plan(
                fake_plan, script_dir=base / "no-repo", fallback_bridge=inst_dir / "fb.py",
            )
            self.assertEqual(paths_fb[0], inst_dir / "fb.py")

            # Full branch coverage for workstation preflight helpers (in-container + mountinfo + host binaries).
            with self.assertRaises(t2c_preflight.WorkstationClaudePreflightError) as err_bus_exc:
                t2c_preflight.verify_workstation_claude_host(
                    bus_env_fn=lambda: {"XDG_RUNTIME_DIR": "/run/user/1000"},
                    run_cmd=lambda *_a, **_kw: (_ for _ in ()).throw(OSError("no systemctl")),
                    run_host_root=base / "no-run-host",
                    host_bin_dir=fake_bin,
                )
            self.assertEqual(err_bus_exc.exception.code, "claude_systemd_bus_unavailable")
            with self.assertRaises(t2c_preflight.WorkstationClaudePreflightError) as err_bus_rc:
                t2c_preflight.verify_workstation_claude_host(
                    bus_env_fn=lambda: {"XDG_RUNTIME_DIR": "/run/user/1000"},
                    run_cmd=lambda *_a, **_kw: subprocess.CompletedProcess([], 1, b"", b""),
                    run_host_root=base / "no-run-host",
                    host_bin_dir=fake_bin,
                )
            self.assertEqual(err_bus_rc.exception.code, "claude_systemd_bus_unavailable")
            empty_bin = base / "empty-bin"
            empty_bin.mkdir(mode=0o700)
            with self.assertRaises(t2c_preflight.WorkstationClaudePreflightError) as err_bin_miss:
                t2c_preflight.verify_workstation_claude_host(
                    bus_env_fn=lambda: {"XDG_RUNTIME_DIR": "/run/user/1000"},
                    run_cmd=ok_sys,
                    run_host_root=base / "no-run-host",
                    host_bin_dir=empty_bin,
                )
            self.assertEqual(err_bin_miss.exception.code, "claude_host_binary_missing")
            nonexec_bin = base / "nonexec-bin"
            nonexec_bin.mkdir(mode=0o700)
            (nonexec_bin / "bwrap").write_text("x", encoding="ascii")
            (nonexec_bin / "bwrap").chmod(0o600)
            with self.assertRaises(t2c_preflight.WorkstationClaudePreflightError) as err_bin_nx:
                t2c_preflight.verify_workstation_claude_host(
                    bus_env_fn=lambda: {"XDG_RUNTIME_DIR": "/run/user/1000"},
                    run_cmd=ok_sys,
                    run_host_root=base / "no-run-host",
                    host_bin_dir=nonexec_bin,
                )
            self.assertEqual(err_bin_nx.exception.code, "claude_host_binary_missing")

            # In-container path provenance, mountinfo parsing, overlay refusal, symlink refusal, and inode match.
            fake_run_host = base / "run-host"
            (fake_run_host / "usr" / "bin").mkdir(parents=True, mode=0o700)
            for bname in ("bwrap", "python3"):
                bf = fake_run_host / "usr" / "bin" / bname
                bf.write_text("#!/bin/sh\n", encoding="ascii")
                bf.chmod(0o700)
            with self.assertRaises(t2c_preflight.WorkstationClaudePreflightError):
                t2c_preflight._read_mountinfo_fstypes(base / "no-mountinfo")
            mi_file = base / "mountinfo"
            mi_file.write_text(
                "bad line\n"
                "1 2 3 - ext4 /dev/sda1\n"
                f"10 1 0:1 / {inst_dir} rw - ext4 /dev/sda1 rw\n"
                "11 1 0:2 / / - overlay overlay rw\n",
                encoding="utf-8",
            )
            mounts = t2c_preflight._read_mountinfo_fstypes(mi_file)
            self.assertEqual(t2c_preflight._mount_fstype_for(inst_dir, mounts), "ext4")
            self.assertIsNone(t2c_preflight._mount_fstype_for(Path("/unmatched"), (("/other", "ext4"),)))
            self.assertIsNone(t2c_preflight._open_path_nofollow_stat(base / "no-such-file"))
            # Relative / missing / unopenable paths refuse.
            for bad_p in (Path("rel/path"), base / "missing-unit-path"):
                with self.assertRaises(t2c_preflight.WorkstationClaudePreflightError):
                    t2c_preflight.verify_workstation_claude_preflight(
                        [bad_p], sandbox_root=sbox,
                        bus_env_fn=lambda: {"XDG_RUNTIME_DIR": "/run/user/1000"},
                        run_cmd=ok_sys, run_host_root=base / "no-run-host", host_bin_dir=fake_bin,
                    )
            with self.assertRaises(t2c_preflight.WorkstationClaudePreflightError):
                t2c_preflight.verify_workstation_claude_preflight(
                    [inst_dir], sandbox_root=sbox,
                    bus_env_fn=lambda: {"XDG_RUNTIME_DIR": "/run/user/1000"},
                    run_cmd=ok_sys, run_host_root=base / "no-run-host", host_bin_dir=fake_bin,
                    open_path_stat_fn=lambda _p: None,
                )
            # Overlay path refuses inside container.
            with self.assertRaises(t2c_preflight.WorkstationClaudePreflightError):
                t2c_preflight.verify_workstation_claude_preflight(
                    [cfg_acct], sandbox_root=sbox,
                    bus_env_fn=lambda: {"XDG_RUNTIME_DIR": "/run/user/1000"},
                    run_cmd=ok_sys, run_host_root=fake_run_host, mountinfo_path=mi_file,
                )
            # Inode mismatch refuses; matching inode passes; user symlink in host twin refuses.
            with self.assertRaises(t2c_preflight.WorkstationClaudePreflightError):
                t2c_preflight.verify_workstation_claude_preflight(
                    [inst_dir], sandbox_root=sbox,
                    bus_env_fn=lambda: {"XDG_RUNTIME_DIR": "/run/user/1000"},
                    run_cmd=ok_sys, run_host_root=fake_run_host, mountinfo_path=mi_file,
                )
            inst_st = os.stat(inst_dir)
            t2c_preflight.verify_workstation_claude_preflight(
                [inst_dir], sandbox_root=sbox,
                bus_env_fn=lambda: {"XDG_RUNTIME_DIR": "/run/user/1000"},
                run_cmd=ok_sys, run_host_root=fake_run_host, mountinfo_path=mi_file,
                open_path_stat_fn=lambda _p: inst_st,
            )
            host_twin = fake_run_host / inst_dir.resolve().relative_to("/")
            host_twin.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
            host_twin.symlink_to(inst_dir)
            with self.assertRaises(t2c_preflight.WorkstationClaudePreflightError):
                t2c_preflight.verify_workstation_claude_preflight(
                    [inst_dir], sandbox_root=sbox,
                    bus_env_fn=lambda: {"XDG_RUNTIME_DIR": "/run/user/1000"},
                    run_cmd=ok_sys, run_host_root=fake_run_host, mountinfo_path=mi_file,
                    open_path_stat_fn=lambda _p: inst_st,
                )

    def test_pkg1_points6_7_8_real_run_admission_session_wiring(self):
        """Real local production entry: oc_openai.session_admission.run_admission_session()."""
        from contextlib import nullcontext
        import io
        from oc_openai import session_admission, session_broker
        from oc_openai.cli import StreamTerminal
        from oc_providers.config import load_managed_provider_config_with_digest

        class _FakeStreamTerminal(StreamTerminal):
            def __init__(self) -> None:
                super().__init__(io.StringIO("y\n"), io.StringIO(), io.StringIO())

            def attended(self) -> bool:
                return True

            @property
            def lines(self) -> list[str]:
                return (self.writer.getvalue() + "\n" + self.errors.getvalue()).splitlines()

        with tempfile.TemporaryDirectory(prefix="oc-pkg1-adm-") as td:
            base = Path(td)
            base.chmod(0o700)
            sbox = base / "opencode-sandbox"
            (sbox / "proj" / "sub").mkdir(parents=True, mode=0o700)
            cfg_root = base / "cfg"
            cfg_root.mkdir(mode=0o700)
            state_root = base / "state"
            state_root.mkdir(mode=0o700)
            (cfg_root / "providers.toml").write_text(
                '[providers.claude.work]\nenabled = true\nauth_mode = "subscription"\n',
                encoding="utf-8",
            )
            (cfg_root / "providers.toml").chmod(0o600)

            inst_dir, pin = _make_fake_claude_install(base)
            cfg_acct = base / "claude-cfg"
            cfg_acct.mkdir(mode=0o700)
            holds_root = state_root / "holds"
            holds_root.mkdir(mode=0o700)
            skey = OrdinaryHoldStore(holds_root, "claude", require_scope_key=True, sandbox_root=sbox).load_or_create_scope_key()
            ak = derive_keyed_account_key("claude", skey, b"pkg1-adm")
            pdir = state_root / "profiles" / "work"
            pdir.mkdir(parents=True, mode=0o700, exist_ok=True)
            (state_root / "profiles").chmod(0o700)
            pdir.chmod(0o700)
            t2c_profiles.write_billing_attestation(
                pdir,
                t2c_profiles.prompt_billing_attestation(
                    label="work", account_hold_key=ak, prompt_fn=lambda _p: "y", ttl_days=30,
                ),
                sandbox_root=sbox,
            )
            snap = t2c_session_adapter.ClaudeProfileSnapshot(
                label="work", account_hold_key=ak, install_root=inst_dir,
                binary_pin=pin, observed_claude_version="2.1.257",
                models=("claude-sonnet-4-6",), config_dir=cfg_acct,
            )
            seccomp_sha = "a" * 64
            seccomp_path = base / f"seccomp-{seccomp_sha[:32]}.json"
            seccomp_path.write_text("{}", encoding="ascii")
            lock_dir = base / "locks"
            lock_dir.mkdir(mode=0o700)

            def _make_adapter():
                return t2c_session_adapter.ClaudeT2cSessionAdapter(
                    config_root=cfg_root, sandbox_root=sbox, state_root=state_root, home_dir=base,
                    mounted_homes=(),  # intentionally empty to prove admission configures it BEFORE preflight!
                    profile_loader=lambda: {"work": snap},
                    runner_factory=_fake_runner_factory,
                    allow_closed_live_route_for_testing=True,
                )

            def _make_intent(*, cwd="proj/sub", workspace_mode="explicit", instance="default"):
                return {
                    "instance": instance,
                    "cwd": cwd,
                    "provider_filter": "",
                    "cli_ui_mode": "default",
                    "workspace_mode": workspace_mode,
                    "caller_cwd": str(sbox),
                    "lifecycle_dir": str(state_root),
                    "sandbox": str(sbox),
                    "worktree_repo": "",
                    "worktree_branch": "",
                }

            def _make_placement(*, cwd="proj/sub", instance="default"):
                pod = "oc" if instance == "default" else f"oc-{instance}"
                return {
                    "spec": {
                        "instance": instance,
                        "pod": pod,
                        "agent": f"{pod}-agent",
                        "relay": f"{pod}-openai-relay",
                        "chromium": f"{pod}-chromium",
                        "home_vol": f"{pod}-openai-home",
                        "postgres": "",
                        "pg_secret": "",
                        "dind": "",
                        "dind_run": "",
                        "level": "s0:c7,c9",
                        "relay_image": "a" * 64,
                        "agent_image": "b" * 64,
                        "agent_mem": "1g",
                        "sandbox": str(sbox),
                        "cwd": cwd,
                        "seccomp": str(seccomp_path),
                        "seccomp_digest": seccomp_sha,
                        "hardening": f"seccomp-{seccomp_sha[:32]}-core0",
                        "provider_filter": "",
                        "cli_ui_mode": "default",
                    },
                    "pod_id": "c" * 64,
                    "lifecycle_pid": os.getpid(),
                    "fresh_pod": False,
                }

            def _run_admission(intent, placement=None, *, on_admitted=None, podman_fn=None, wpf_fn=None):
                in_r, in_w = os.pipe()
                out_r, out_w = os.pipe()
                acks: list[bytes] = []

                def _driver():
                    try:
                        os.write(in_w, (json.dumps(intent) + "\n").encode("ascii"))
                        chunk = os.read(out_r, 64)
                        if chunk:
                            acks.append(chunk)
                        if chunk == b"ADMITTED\n" and placement is not None:
                            if on_admitted is not None:
                                on_admitted()
                            os.write(in_w, (json.dumps(placement) + "\n").encode("ascii"))
                            tail = os.read(out_r, 64)
                            if tail:
                                acks.append(tail)
                    finally:
                        os.close(in_w)
                        os.close(out_r)

                t = threading.Thread(target=_driver, daemon=True)
                t.start()
                term = _FakeStreamTerminal()
                channel = session_admission.AdmissionChannel(in_r, out_w, parent=os.getppid())
                adapter = _make_adapter()
                podman_mock = podman_fn or (lambda *_a, **_kw: subprocess.CompletedProcess([], 1, b"", b""))
                wpf_mock = wpf_fn or (lambda *_a, **_kw: None)
                try:
                    with (
                        patch.object(session_broker, "check_devbox"),
                        patch.object(session_broker, "check_host"),
                        patch.object(
                            session_admission, "load_managed_provider_config_with_digest",
                            side_effect=lambda: load_managed_provider_config_with_digest(config_dir=cfg_root),
                        ),
                        patch.object(
                            session_broker, "_resolve_adapters_and_lock_dir",
                            return_value=({"claude": adapter}, lock_dir),
                        ),
                        patch.object(session_admission, "_lifecycle_guard", return_value=nullcontext()),
                        patch.object(session_admission, "_report_prepared_workspace"),
                        patch.object(session_admission.AdmissionTerminal, "attended", return_value=True),
                        patch.object(session_admission.AdmissionTerminal, "confirm", return_value=True),
                        patch.object(session_broker, "podman", side_effect=podman_mock),
                        patch.object(t2c_preflight, "verify_workstation_claude_preflight", side_effect=wpf_mock) as mock_wpf,
                        patch.object(session_broker, "_run_admitted_session", return_value=0) as mock_admit,
                    ):
                        rc = session_admission.run_admission_session(channel, term)
                finally:
                    os.close(in_r)
                    os.close(out_w)
                    t.join(timeout=5.0)
                return rc, term.lines, acks, mock_wpf, mock_admit

            # 1. Point 7 on REAL admission path: competing credential ONLY inside <sandbox>/proj/sub/.claude/settings.json
            #    MUST refuse BEFORE ADMITTED is ever sent.
            sub_claude = sbox / "proj" / "sub" / ".claude"
            sub_claude.mkdir(mode=0o700)
            (sub_claude / "settings.json").write_text('{"apiKeyHelper":"/bin/true"}', encoding="utf-8")
            rc1, lines1, acks1, _wpf1, admit1 = _run_admission(_make_intent(), _make_placement())
            self.assertEqual(rc1, 1)
            self.assertEqual(acks1, [])
            admit1.assert_not_called()
            self.assertTrue(any("cwd_2:claude_settings_json" in line for line in lines1), lines1)
            (sub_claude / "settings.json").unlink()
            sub_claude.rmdir()

            # 2. Point 8 on REAL admission path (pre-ADMITTED): workstation preflight failure refuses BEFORE ADMITTED.
            def _fail_wpf(*_a, **_kw):
                raise t2c_preflight.WorkstationClaudePreflightError(
                    "claude_systemd_bus_unavailable", "systemd user bus down", "start systemd --user",
                )

            rc2, lines2, acks2, wpf2, admit2 = _run_admission(_make_intent(), _make_placement(), wpf_fn=_fail_wpf)
            self.assertEqual(rc2, 1)
            self.assertEqual(acks2, [])
            wpf2.assert_called_once()
            admit2.assert_not_called()
            self.assertTrue(any("systemd user bus down" in line for line in lines2), lines2)

            # 3. Point 6 home_vol on REAL admission path: clean sandbox passes ADMITTED, then competing cred ONLY in
            #    spec["home_vol"] refuses during verify_approved_routes() BEFORE _run_admitted_session!
            def _podman_vol_hit(*args, **_kw):
                if args[:2] == ("volume", "exists"):
                    return subprocess.CompletedProcess(args, 0, b"", b"")
                return subprocess.CompletedProcess(args, 0, b'["competing_cred:claude_credentials_json"]\n', b"")

            rc3, lines3, acks3, _wpf3, admit3 = _run_admission(
                _make_intent(), _make_placement(), podman_fn=_podman_vol_hit,
            )
            self.assertEqual(rc3, 1)
            self.assertEqual(acks3, [b"ADMITTED\n"])
            admit3.assert_not_called()
            self.assertTrue(any("changed during setup" in line for line in lines3), lines3)

            # 4. Point 8 post-placement re-verification on REAL admission path: passes ADMITTED, fails before _run_admitted_session.
            wpf_calls = {"n": 0}

            def _fail_wpf_second(*_a, **_kw):
                wpf_calls["n"] += 1
                if wpf_calls["n"] == 2:
                    raise t2c_preflight.WorkstationClaudePreflightError(
                        "claude_host_binary_missing", "bwrap vanished", "install bubblewrap",
                    )

            rc4, lines4, acks4, wpf4, admit4 = _run_admission(
                _make_intent(), _make_placement(), wpf_fn=_fail_wpf_second,
            )
            self.assertEqual(rc4, 1)
            self.assertEqual(acks4, [b"ADMITTED\n"])
            self.assertEqual(wpf4.call_count, 2)
            admit4.assert_not_called()
            self.assertTrue(any("bwrap vanished" in line for line in lines4), lines4)

            # 5. Clean automatic workspace (not yet created before ADMITTED): passes ADMITTED, then created workspace
            #    with clean home_vol succeeds; competing cred appearing in newly-created automatic worktree refuses!
            auto_intent = _make_intent(cwd="wt/work", workspace_mode="automatic", instance="work")
            auto_place = _make_placement(cwd="wt/work", instance="work")
            rc5, _lines5, acks5, wpf5, admit5 = _run_admission(
                auto_intent, auto_place,
                on_admitted=lambda: (sbox / "wt" / "work").mkdir(parents=True, mode=0o700, exist_ok=True),
            )
            self.assertEqual(rc5, 0)
            self.assertEqual(acks5, [b"ADMITTED\n"])
            self.assertEqual(wpf5.call_count, 2)
            admit5.assert_called_once()

            auto_claude = sbox / "wt" / "work" / ".claude"
            auto_claude.mkdir(mode=0o700)
            (auto_claude / "settings.json").write_text('{"apiKeyHelper":"/bin/true"}', encoding="utf-8")
            rc6, lines6, acks6, _wpf6, admit6 = _run_admission(auto_intent, auto_place)
            self.assertEqual(rc6, 1)
            self.assertEqual(acks6, [])
            admit6.assert_not_called()
            self.assertTrue(any("cwd_2:claude_settings_json" in line for line in lines6), lines6)
            (auto_claude / "settings.json").unlink()
            auto_claude.rmdir()

            # Cover _existing_workspace_prefix non-dir & OSError branches plus non-claude adapter no-op branch.
            (sbox / "wt" / "link").symlink_to(base / "nowhere")
            self.assertEqual(session_broker._existing_workspace_prefix(sbox, "wt/link/deep"), "wt/link")
            with patch.object(session_broker.os, "lstat", side_effect=PermissionError("denied")):
                self.assertEqual(session_broker._existing_workspace_prefix(sbox, "wt/work"), "wt")
            session_broker._configure_claude_preflight_context_for_intent({"openai": object()}, auto_intent)
            self.assertEqual(session_broker._existing_workspace_prefix(sbox, "wt/work"), "wt/work")


if __name__ == "__main__":
    unittest.main()
