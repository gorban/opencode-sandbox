"""Offline multi-provider E2E for Claude T2c: GPT + Gemini + TWO Claude instances with sandbox tools.

Strictly offline under Stage 0: uses a fake `claude` Python executable and loopback TCP/UDS only.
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

from oc_claude import t2c_accounting, t2c_egress, t2c_holder, t2c_launch, t2c_pin, t2c_preflight, t2c_protocol, t2c_relay, t2c_session_adapter, t2c_shim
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
                    "permissionMode": "dontAsk", "slash_commands": [], "plugins": [],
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
                "model": model, "permissionMode": "dontAsk",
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
            stage0 = cfg_root / "claude-stage0.toml"
            stage0.write_text("authorized = true\n", encoding="ascii")
            stage0.chmod(0o600)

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


if __name__ == "__main__":
    unittest.main()
