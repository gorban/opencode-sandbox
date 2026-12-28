"""Offline multi-provider E2E for Claude T2c: GPT + Gemini + TWO Claude instances with sandbox tools.

Strictly offline: uses a fake `claude` Python executable and loopback TCP/UDS only.
Zero live logins, zero real credentials, zero external network calls.
"""

from __future__ import annotations

import contextlib
from dataclasses import replace
import json
import os
from pathlib import Path
import re
import secrets
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from oc_claude import t2c_accounting, t2c_egress, t2c_egress_bridge, t2c_holder, t2c_launch, t2c_pin, t2c_preflight, t2c_profiles, t2c_protocol, t2c_relay, t2c_session_adapter, t2c_shim
from oc_openai import session_broker
from oc_providers.catalog import (
    ResolvedLaunchPlan,
    build_multi_provider_opencode_config,
    expected_provider_display_name,
    plan_interactive_launch,
    validate_opencode_config,
)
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
from tests.fixtures.seccomp_profile import account_home, guard_real_accounts

setUpModule = guard_real_accounts


@contextlib.contextmanager
def _enter_patches(patches):
    with contextlib.ExitStack() as stack:
        for ctx in patches:
            stack.enter_context(ctx)
        yield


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

has_mcp = False
sys_init_sent = False

def emit_system_init(tools_override=None):
    global sys_init_sent
    if sys_init_sent:
        return
    sys_init_sent = True
    tools = (["mcp__opencode__read"] if has_mcp else []) if tools_override is None else tools_override
    mcp_servers = [{"name": "opencode", "status": "connected", "source": "sdk"}] if has_mcp else []
    send({
        "type": "system", "subtype": "init",
        "uuid": "11111111-1111-4111-8111-111111111111",
        "session_id": holder_sid, "cwd": "/sandbox/app",
        "tools": tools, "mcp_servers": mcp_servers, "model": model,
        "permissionMode": "default", "slash_commands": [], "plugins": [], "skills": [],
        "apiKeySource": "none", "claude_code_version": "2.1.257",
    })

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
                        "account": {"email": "holder-secret@example.invalid", "apiProvider": "firstParty", "subscriptionType": "Claude Max"},
                        "models": [{"value": model, "supportedEffortLevels": ["unknown"]}],
                        "claude_code_version": "2.1.257",
                        "remote_control_available": False,
                        "remote_control_auto_enable": False,
                        "ide_rc_auto_enable_gate": False,
                        "current_permission_mode": "default",
                    },
                },
            })
            has_mcp = "sdkMcpServers" in req
            if has_mcp and "sdkMcpServerManifests" not in req:
                send({
                    "type": "control_request", "request_id": "tl_req",
                    "request": {
                        "subtype": "mcp_message", "server_name": "opencode",
                        "message": {"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
                    },
                })
    elif mtype == "control_response":
        resp = msg["response"]
        rid = resp["request_id"]
        if rid == "tl_req":
            emit_system_init()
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
        if txt == "M3_TOOLS_LIST":
            send({
                "type": "control_request", "request_id": "tl_req",
                "request": {
                    "subtype": "mcp_message", "server_name": "opencode",
                    "message": {"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
                },
            })
            # Wait for tl_req reply before tool_use; emit tool_use after reading tl_req below
            for raw2 in sys.stdin:
                line2 = raw2.strip()
                if not line2:
                    continue
                msg2 = json.loads(line2)
                if msg2.get("type") == "control_response" and msg2["response"]["request_id"] == "tl_req":
                    emit_system_init()
                    break
        elif txt == "EXTRA_INIT_TOOL":
            emit_system_init(["mcp__opencode__read", "mcp__opencode__extra"])
            continue
        elif txt == "MISSING_INIT_TOOL":
            emit_system_init([])
            continue
        else:
            # Measured M1 order (real Claude Code 2.1.355): system/init arrives after first user message
            emit_system_init()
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
            "type": "control_request", "request_id": "tc_req", "flush": True,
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
    init_failed = False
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
            elif (
                ftype == "control_response"
                and isinstance(frame.get("response"), dict)
                and frame["response"].get("request_id") == "init1"
            ):
                if frame["response"].get("subtype") == "success":
                    _write_line({
                        "type": "user", "uuid": "22222222-2222-4222-8222-222222222222",
                        "parent_tool_use_id": None, "client_composed": True,
                        "message": {"role": "user", "content": [{"type": "text", "text": prompt}]},
                    })
                else:
                    init_failed = True
            elif ftype in ("result", "holder_error") and not init_failed:
                break
    os.close(in_w)
    thread.join(timeout=5.0)
    return frames


class TestClaudeT2cMultiProviderOfflineE2E(unittest.TestCase):
    def test_exact_claude_effort_picker_roster_and_missing_map_entry(self):
        from oc_providers.claude_effort import CLAUDE_MODEL_EFFORTS

        all_efforts = ("low", "medium", "high", "xhigh", "max")
        efforts_4_6 = ("low", "medium", "high", "max")
        expected = {
            "claude-fable-5-2": all_efforts,
            "claude-fable-5-1": all_efforts,
            "claude-fable-5": all_efforts,
            "claude-opus-5-6": all_efforts,
            "claude-opus-5-5": all_efforts,
            "claude-opus-5": all_efforts,
            "claude-opus-4-8": all_efforts,
            "claude-opus-4-7": all_efforts,
            "claude-opus-4-6": efforts_4_6,
            "claude-sonnet-5-6": all_efforts,
            "claude-sonnet-5-5": all_efforts,
            "claude-sonnet-5": all_efforts,
            "claude-sonnet-4-6": efforts_4_6,
            "claude-haiku-5-5": all_efforts,
        }
        self.assertEqual(dict(CLAUDE_MODEL_EFFORTS), expected)
        self.assertEqual(set(t2c_profiles.APPROVED_CLAUDE_MODELS), set(expected))
        with self.assertRaises(TypeError):
            CLAUDE_MODEL_EFFORTS["claude-sonnet-4-6"] = all_efforts

        spec = ProviderInstanceSpec(kind="claude", label="work", enabled=True, auth_mode="subscription")
        preflight = InstancePreflight(spec, ReadinessState.READY, tuple(expected))
        adapter = t2c_session_adapter.ClaudeT2cSessionAdapter(
            home_dir=Path(self.enterContext(tempfile.TemporaryDirectory())),
            runner_factory=lambda **_kw: self.fail("unexpected spawn"),
        )
        allowed_opaque = {t2c_session_adapter.claude_opaque_model_id(spec.scoped_id, slug, "worker"): slug for slug in expected}
        stock = adapter.provider_config_entry(preflight, port=8401, worker_token="worker")["models"]
        sdk = {row["value"]: row for row in t2c_session_adapter._project_sdk_models(allowed_opaque)}
        self.assertEqual(set(stock), set(allowed_opaque))
        self.assertEqual(set(sdk), set(allowed_opaque))
        for opaque_id, slug in allowed_opaque.items():
            with self.subTest(slug=slug):
                efforts = expected[slug]
                self.assertEqual(stock[opaque_id]["variants"], [{"id": level, "settings": {"effort": level}} for level in efforts])
                self.assertEqual(sdk[opaque_id]["supportedEffortLevels"], list(efforts))
                self.assertNotIn(slug, json.dumps(sdk[opaque_id]))

        missing = "claude-sonnet-4-6"
        opaque_id = t2c_session_adapter.claude_opaque_model_id(spec.scoped_id, missing, "worker")
        with patch.object(t2c_session_adapter, "CLAUDE_MODEL_EFFORTS", {k: v for k, v in expected.items() if k != missing}):
            stock = adapter.provider_config_entry(preflight, port=8401, worker_token="worker")["models"]
            (sdk_row,) = t2c_session_adapter._project_sdk_models({opaque_id: missing})
        self.assertNotIn("variants", stock[opaque_id])
        self.assertNotIn("supportedEffortLevels", sdk_row)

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

            account_personal, account_work = (state_root / "profiles" / label for label in ("personal", "work"))
            for account in (account_personal, account_work):
                account.mkdir(parents=True, mode=0o700)
            (state_root / "profiles").chmod(0o700)
            install_personal, pin = _make_fake_claude_install(account_personal)
            install_work, _pin = _make_fake_claude_install(account_work)
            cfg_personal = account_personal / "claude-cfg-personal"
            cfg_work = account_work / "claude-cfg-work"
            cfg_personal.mkdir(mode=0o700)
            cfg_work.mkdir(mode=0o700)

            holds_root = state_root / "holds"
            holds_root.mkdir(mode=0o700)
            scope_key = OrdinaryHoldStore(holds_root, "claude", require_scope_key=True, sandbox_root=sbox_root).load_or_create_scope_key()
            ak_personal = derive_keyed_account_key("claude", scope_key, b"acct-personal")
            ak_work = derive_keyed_account_key("claude", scope_key, b"acct-work")
            for lbl, ak_val, pdir in (("personal", ak_personal, account_personal), ("work", ak_work, account_work)):
                t2c_profiles.write_billing_attestation(
                    pdir,
                    t2c_profiles.prompt_billing_attestation(
                        label=lbl, account_hold_key=ak_val, prompt_fn=lambda _p: "y", ttl_days=30,
                    ),
                    sandbox_root=sbox_root,
                )

            signed_in = {
                "personal": t2c_session_adapter.ClaudeProfileSnapshot(
                    label="personal", account_hold_key=ak_personal, install_root=install_personal,
                    binary_pin=pin, observed_claude_version="2.1.257",
                    models=("claude-sonnet-4-6",), config_dir=cfg_personal,
                ),
                "work": t2c_session_adapter.ClaudeProfileSnapshot(
                    label="work", account_hold_key=ak_work, install_root=install_work,
                    binary_pin=pin, observed_claude_version="2.1.257",
                    models=("claude-sonnet-4-6", "claude-opus-4-6"), config_dir=cfg_work,
                ),
            }

            claude_adapter = t2c_session_adapter.ClaudeT2cSessionAdapter(
                config_root=cfg_root, sandbox_root=sbox_root, state_root=state_root, home_dir=home_dir,
                mounted_homes=(sbox_root,),
                profile_loader=lambda: dict(signed_in),
                runner_factory=_fake_runner_factory,
                version_probe_fn=lambda r, p: (p.claude_version, t2c_pin.compute_tree_digest(r)),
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
                    (init_p,) = [
                        f["response"]["response"] for f in frames_p
                        if f.get("type") == "control_response" and f["response"].get("request_id") == "init1"
                    ]
                    self.assertEqual(init_p["models"], [{
                        "value": oid_p, "displayName": "Claude Sonnet 4.6", "description": "Claude Sonnet 4.6",
                        "supportedEffortLevels": ["low", "medium", "high", "max"],
                    }])
                    res_p = [f for f in frames_p if f.get("type") == "result"]
                    self.assertEqual(len(res_p), 1, frames_p)
                    self.assertFalse(res_p[0]["is_error"], frames_p)
                    self.assertIn("claude-cfg-personal:claude-sonnet-4-6:sandbox-tool-ok:hello-personal", res_p[0]["result"])

                    # Turn 2 on claude/work -> reaches ONLY work's config_dir, budget, and rolling ledger!
                    frames_w = _run_shim_turn(routes_path=mounts.routes_path, opaque_model=oid_w, cwd="/sandbox/app", prompt="hello-work")
                    res_w = [f for f in frames_w if f.get("type") == "result"]
                    self.assertEqual(len(res_w), 1, frames_w)
                    self.assertFalse(res_w[0]["is_error"], frames_w)
                    self.assertIn("claude-cfg-work:claude-opus-4-6:sandbox-tool-ok:hello-work", res_w[0]["result"])

                    # Separate rolling ledger files exist for personal and work
                    led_p = state_root / "rolling" / ak_personal / "rolling-ledger.json"
                    led_w = state_root / "rolling" / ak_work / "rolling-ledger.json"
                    self.assertTrue(led_p.exists())
                    self.assertTrue(led_w.exists())

                    # Exhausting claude/personal (max_requests=2 already spent) refuses personal while claude/work stays usable!
                    frames_p_exhausted = _run_shim_turn(routes_path=mounts.routes_path, opaque_model=oid_p, cwd="/sandbox/app", prompt="second-personal")
                    self.assertTrue(any(f.get("type") == "holder_error" and f.get("code") == "launch_budget_refused" for f in frames_p_exhausted), frames_p_exhausted)

                    frames_w2 = _run_shim_turn(routes_path=mounts.routes_path, opaque_model=oid_w, cwd="/sandbox/app", prompt="second-work")
                    res_w2 = [f for f in frames_w2 if f.get("type") == "result"]
                    self.assertEqual(len(res_w2), 1, frames_w2)
                    self.assertFalse(res_w2[0]["is_error"], frames_w2)
                    self.assertIn("claude-cfg-work:claude-opus-4-6:sandbox-tool-ok:second-work", res_w2[0]["result"])

                    # Fail-when-removed proof #1: TokenShapeTripwire wired into live holder kills leaked token and latches durable hold!
                    frames_leak = _run_shim_turn(routes_path=mounts.routes_path, opaque_model=oid_w, cwd="/sandbox/app", prompt="LEAK_TOKEN")
                    self.assertFalse(any("LEAKEDCANARY" in json.dumps(f) for f in frames_leak))
                    self.assertTrue(any(f.get("type") == "holder_error" and f.get("code") == "credential_shape_leaked" for f in frames_leak), frames_leak)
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
            with account_home(base):
                adapters_default = default_session_adapters(backend_factory=lambda: object())
            self.assertEqual(adapters_default["claude"]._mounted_homes, (base.resolve() / "opencode-sandbox",))

            # 2. Empty mounted_homes fails closed when scan_credentials=True.
            ad_empty = t2c_session_adapter.ClaudeT2cSessionAdapter(
                config_root=cfg_root, sandbox_root=sbox, state_root=state_root, home_dir=base,
                mounted_homes=(), profile_loader=lambda: {"work": snap},
                version_probe_fn=lambda r, p: (p.claude_version, t2c_pin.compute_tree_digest(r)),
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
            self.assertIn("--log-driver=none", run_args)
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
                    version_probe_fn=lambda r, p: (p.claude_version, t2c_pin.compute_tree_digest(r)),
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
            import stat as stat_mod
            from types import SimpleNamespace
            from oc_claude import t2c_namespace as _t2c_ns

            fake_bin = base / "bin"
            fake_bin.mkdir(mode=0o755)
            for bname in ("bwrap", "python3"):
                bf = fake_bin / bname
                bf.write_text("#!/bin/sh\n", encoding="ascii")
                bf.chmod(0o755)
            ok_sys = lambda *_a, **_kw: subprocess.CompletedProcess([], 0, b"Version=255\n", b"")

            anc_inos = {(os.stat(a).st_dev, os.stat(a).st_ino) for a in (base.resolve(), *base.resolve().parents)}
            real_fstat_pf = os.fstat
            real_lstat_pf = os.lstat

            def _pf_stat_overlay(uid_map=0, bad_inos=frozenset()):
                def _map(st):
                    k = (st.st_dev, st.st_ino)
                    if k in bad_inos:
                        return st
                    if k in anc_inos:
                        return SimpleNamespace(st_mode=stat_mod.S_IFDIR | 0o755, st_uid=uid_map, st_dev=st.st_dev, st_ino=st.st_ino)
                    return SimpleNamespace(st_mode=st.st_mode, st_uid=uid_map, st_dev=st.st_dev, st_ino=st.st_ino)

                return (
                    patch.object(_t2c_ns.os, "fstat", side_effect=lambda fd: _map(real_fstat_pf(fd))),
                    patch.object(_t2c_ns.os, "lstat", side_effect=lambda p, dir_fd=None: _map(real_lstat_pf(p) if dir_fd is None else real_lstat_pf(p, dir_fd=dir_fd))),
                )

            # Real host /usr/bin/bwrap + /usr/bin/python3 pass custody check without stat mocking when bwrap is installed
            if os.path.exists("/usr/bin/bwrap"):
                t2c_preflight.verify_workstation_claude_host(
                    bus_env_fn=lambda: {"XDG_RUNTIME_DIR": "/run/user/1000"},
                    run_cmd=ok_sys,
                    run_host_root=base / "no-run-host",
                )
            # Non-root /tmp binary is refused without stat mocking (claude_host_binary_untrusted)
            with self.assertRaises(t2c_preflight.WorkstationClaudePreflightError) as err_untrusted_bin:
                t2c_preflight.verify_workstation_claude_host(
                    bus_env_fn=lambda: {"XDG_RUNTIME_DIR": "/run/user/1000"},
                    run_cmd=ok_sys,
                    run_host_root=base / "no-run-host",
                    host_bin_dir=fake_bin,
                )
            self.assertEqual(err_untrusted_bin.exception.code, "claude_host_binary_untrusted")

            p_f1, p_l1 = _pf_stat_overlay(uid_map=0)
            with p_f1, p_l1:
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
            empty_bin.mkdir(mode=0o755)
            p_f2, p_l2 = _pf_stat_overlay(uid_map=0)
            with p_f2, p_l2:
                with self.assertRaises(t2c_preflight.WorkstationClaudePreflightError) as err_bin_miss:
                    t2c_preflight.verify_workstation_claude_host(
                        bus_env_fn=lambda: {"XDG_RUNTIME_DIR": "/run/user/1000"},
                        run_cmd=ok_sys,
                        run_host_root=base / "no-run-host",
                        host_bin_dir=empty_bin,
                    )
                self.assertEqual(err_bin_miss.exception.code, "claude_host_binary_missing")
                nonexec_bin = base / "nonexec-bin"
                nonexec_bin.mkdir(mode=0o755)
                (nonexec_bin / "bwrap").write_text("x", encoding="ascii")
                (nonexec_bin / "bwrap").chmod(0o644)
                with self.assertRaises(t2c_preflight.WorkstationClaudePreflightError) as err_bin_nx:
                    t2c_preflight.verify_workstation_claude_host(
                        bus_env_fn=lambda: {"XDG_RUNTIME_DIR": "/run/user/1000"},
                        run_cmd=ok_sys,
                        run_host_root=base / "no-run-host",
                        host_bin_dir=nonexec_bin,
                    )
                self.assertEqual(err_bin_nx.exception.code, "claude_host_binary_missing")

                # Host /usr/bin/python3 custody: group-writable python3, writable parent dir, and non-root owner all refuse
                wr_bin = base / "writable-py-bin"
                wr_bin.mkdir(mode=0o755)
                (wr_bin / "bwrap").write_text("#!/bin/sh\n", encoding="ascii")
                (wr_bin / "bwrap").chmod(0o755)
                (wr_bin / "python3.15").write_text("#!/bin/sh\n", encoding="ascii")
                (wr_bin / "python3.15").chmod(0o775)
                os.symlink("python3.15", wr_bin / "python3")
                with self.assertRaises(t2c_preflight.WorkstationClaudePreflightError) as err_py_wr:
                    t2c_preflight.verify_workstation_claude_host(
                        bus_env_fn=lambda: {"XDG_RUNTIME_DIR": "/run/user/1000"},
                        run_cmd=ok_sys,
                        run_host_root=base / "no-run-host",
                        host_bin_dir=wr_bin,
                    )
                self.assertEqual(err_py_wr.exception.code, "claude_host_binary_untrusted")
                (wr_bin / "python3.15").chmod(0o755)
                # Root-owned python3 -> python3.15 symlink passes; group-writable parent dir refuses
                t2c_preflight.verify_workstation_claude_host(
                    bus_env_fn=lambda: {"XDG_RUNTIME_DIR": "/run/user/1000"},
                    run_cmd=ok_sys,
                    run_host_root=base / "no-run-host",
                    host_bin_dir=wr_bin,
                )
                wr_bin.chmod(0o775)
                with self.assertRaises(t2c_preflight.WorkstationClaudePreflightError) as err_py_pdir:
                    t2c_preflight.verify_workstation_claude_host(
                        bus_env_fn=lambda: {"XDG_RUNTIME_DIR": "/run/user/1000"},
                        run_cmd=ok_sys,
                        run_host_root=base / "no-run-host",
                        host_bin_dir=wr_bin,
                    )
                self.assertEqual(err_py_pdir.exception.code, "claude_host_binary_untrusted")
                wr_bin.chmod(0o755)

            # Overflowuid 65534 refused on native host, accepted ONLY under /run/host in container
            p_f_nb, p_l_nb = _pf_stat_overlay(uid_map=65534)
            with p_f_nb, p_l_nb:
                with self.assertRaises(t2c_preflight.WorkstationClaudePreflightError) as err_nb_host:
                    t2c_preflight.verify_workstation_claude_host(
                        bus_env_fn=lambda: {"XDG_RUNTIME_DIR": "/run/user/1000"},
                        run_cmd=ok_sys,
                        run_host_root=base / "no-run-host",
                        host_bin_dir=fake_bin,
                    )
                self.assertEqual(err_nb_host.exception.code, "claude_host_binary_untrusted")

            # In-container path provenance, mountinfo parsing, overlay refusal, symlink refusal, and inode match.
            fake_run_host = base / "run-host"
            (fake_run_host / "usr" / "bin").mkdir(parents=True, mode=0o755)
            for bname in ("bwrap", "python3"):
                bf = fake_run_host / "usr" / "bin" / bname
                bf.write_text("#!/bin/sh\n", encoding="ascii")
                bf.chmod(0o755)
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
            p_f3, p_l3 = _pf_stat_overlay(uid_map=0)
            with p_f3, p_l3:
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
            # Overlay path, inode mismatch, matching inode, and user symlink in host twin (in-container UID 65534)
            p_f4, p_l4 = _pf_stat_overlay(uid_map=65534)
            with p_f4, p_l4:
                (fake_run_host / "usr" / "bin" / "python3").chmod(0o775)
                with self.assertRaises(t2c_preflight.WorkstationClaudePreflightError) as err_ct_py:
                    t2c_preflight.verify_workstation_claude_host(
                        bus_env_fn=lambda: {"XDG_RUNTIME_DIR": "/run/user/1000"},
                        run_cmd=ok_sys, run_host_root=fake_run_host,
                    )
                self.assertEqual(err_ct_py.exception.code, "claude_host_binary_untrusted")
                (fake_run_host / "usr" / "bin" / "python3").chmod(0o755)
                with self.assertRaises(t2c_preflight.WorkstationClaudePreflightError):
                    t2c_preflight.verify_workstation_claude_preflight(
                        [cfg_acct], sandbox_root=sbox,
                        bus_env_fn=lambda: {"XDG_RUNTIME_DIR": "/run/user/1000"},
                        run_cmd=ok_sys, run_host_root=fake_run_host, mountinfo_path=mi_file,
                    )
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
        from contextlib import nullcontext, suppress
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
                    version_probe_fn=lambda r, p: (p.claude_version, t2c_pin.compute_tree_digest(r)),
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

    def test_pkg2_point10_point11_refresh_lock_serialization_and_post_run_sentinel(self):
        import fcntl
        from oc_claude import t2c_namespace

        def _client_open_and_read(sock_path: Path, proof: bytes, token: str, opaque_id: str, send_eof: bool = True) -> list[dict]:
            cli = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            cli.settimeout(5.0)
            cli.connect(str(sock_path))
            try:
                open_payload = json.dumps({
                    "worker_token": token,
                    "argv": ["shim", f"--model={opaque_id}"],
                    "cwd": "/sandbox",
                    "env": {
                        **t2c_launch.EXPECTED_SDK_ENV_CONSTANTS,
                        "CLAUDE_CONFIG_DIR": t2c_launch.SANDBOX_EMPTY_CLAUDE_CONFIG_DIR,
                    },
                }).encode("utf-8")
                cli.sendall(t2c_relay.PROOF_PREFIX + proof + struct.pack("!I", len(open_payload)) + open_payload)
                if send_eof:
                    cli.shutdown(socket.SHUT_WR)
                frames: list[dict] = []
                while True:
                    hdr = b""
                    while len(hdr) < 4:
                        chunk = cli.recv(4 - len(hdr))
                        if not chunk:
                            return frames
                        hdr += chunk
                    flen = struct.unpack("!I", hdr)[0]
                    body = b""
                    while len(body) < flen:
                        chunk = cli.recv(flen - len(body))
                        if not chunk:
                            return frames
                        body += chunk
                    frames.append(json.loads(body.decode("utf-8")))
            finally:
                cli.close()

        with tempfile.TemporaryDirectory(prefix="oc-pkg2-p10-11-") as td:
            base = Path(td)
            base.chmod(0o700)
            sbox = base / "opencode-sandbox"
            sbox.mkdir(mode=0o700)
            cfg_root = base / "cfg"
            cfg_root.mkdir(mode=0o700)
            state_root = base / "state"
            state_root.mkdir(mode=0o700)
            holds_root = state_root / "holds"
            holds_root.mkdir(mode=0o700)
            hold_store = OrdinaryHoldStore(holds_root, "claude", require_scope_key=True, sandbox_root=sbox)
            skey = hold_store.load_or_create_scope_key()
            ak = derive_keyed_account_key("claude", skey, b"pkg2-p10-11")
            pdir_w = state_root / "profiles" / "work"
            pdir_w.mkdir(parents=True, mode=0o700)
            (state_root / "profiles").chmod(0o700)
            inst_dir, pin = _make_fake_claude_install(pdir_w)
            cfg_acct = pdir_w / "claude-cfg"
            cfg_acct.mkdir(mode=0o700)
            snap = t2c_session_adapter.ClaudeProfileSnapshot(
                label="work", account_hold_key=ak, install_root=inst_dir,
                binary_pin=pin, observed_claude_version="2.1.257",
                models=("claude-sonnet-4-6",), config_dir=cfg_acct,
            )
            t2c_profiles.write_billing_attestation(
                pdir_w,
                t2c_profiles.prompt_billing_attestation(
                    label="work", account_hold_key=ak, prompt_fn=lambda _p: "y", ttl_days=30,
                ),
                sandbox_root=sbox,
            )
            spec_w = ProviderInstanceSpec(kind="claude", label="work", enabled=True, auth_mode="subscription")

            # 1. Preflight route_policy discloses concurrency=1 (serialized for single-use token safety).
            ad = t2c_session_adapter.ClaudeT2cSessionAdapter(
                config_root=cfg_root, sandbox_root=sbox, state_root=state_root, home_dir=base,
                mounted_homes=(sbox,), profile_loader=lambda: {"work": snap},
                version_probe_fn=lambda r, p: (p.claude_version, t2c_pin.compute_tree_digest(r)),
            )
            pf = ad.preflight_instance(spec_w)
            self.assertEqual(pf.readiness, ReadinessState.READY)
            self.assertIn("concurrency=1 (serialized for single-use token safety)", pf.route_policy)

            # 2. Point 10: shared_config_refresh_lock edge cases (timeout, wrong mode, swapped inode, symlink)
            lock_path = cfg_acct / "refresh.lock"
            lfd = os.open(lock_path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
            fcntl.flock(lfd, fcntl.LOCK_EX)
            try:
                with self.assertRaises(t2c_launch.T2cRefusal) as busy_err:
                    with t2c_namespace.shared_config_refresh_lock(cfg_acct, timeout_s=0.05, poll_interval_s=0.01):
                        pass
                self.assertEqual(busy_err.exception.code, "claude_profile_busy")
            finally:
                fcntl.flock(lfd, fcntl.LOCK_UN)
                os.close(lfd)
            lock_path.chmod(0o644)
            with self.assertRaises(t2c_launch.T2cRefusal) as mode_err:
                with t2c_namespace.shared_config_refresh_lock(cfg_acct):
                    pass
            self.assertEqual(mode_err.exception.code, "untrusted_refresh_lock")
            lock_path.unlink()
            orig_ns_lstat = t2c_namespace.os.lstat
            def _lstat_fail_lock(p, *a, **kw):
                if str(p).endswith("refresh.lock"):
                    raise OSError("vanished")
                return orig_ns_lstat(p, *a, **kw)
            with patch.object(t2c_namespace.os, "lstat", side_effect=_lstat_fail_lock):
                with self.assertRaises(t2c_launch.T2cRefusal) as lst_err:
                    with t2c_namespace.shared_config_refresh_lock(cfg_acct):
                        pass
            self.assertEqual(lst_err.exception.code, "untrusted_refresh_lock")
            lock_path.unlink(missing_ok=True)
            with patch.object(t2c_namespace.os.path, "samestat", return_value=False):
                with self.assertRaises(t2c_launch.T2cRefusal) as swap_err:
                    with t2c_namespace.shared_config_refresh_lock(cfg_acct):
                        pass
            self.assertEqual(swap_err.exception.code, "untrusted_refresh_lock")
            lock_path.unlink(missing_ok=True)

            # 3. Real-entry Broker concurrency serialization on refresh.lock (same-broker + symlink refusal + wait-then-run)
            proof = secrets.token_bytes(32)
            tok = "tok-p10"
            oid = t2c_session_adapter.claude_opaque_model_id("claude--work", "claude-sonnet-4-6", tok)
            holder1_started = threading.Event()
            release_holder1 = threading.Event()
            spawn_count = [0]

            def _blocking_runner(**_kw):
                spawn_count[0] += 1
                holder1_started.set()
                proc = subprocess.Popen(
                    [sys.executable, "-c", "import sys; sys.stdin.read()"],
                    stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                )
                def _wait_and_kill():
                    release_holder1.wait(timeout=5.0)
                    proc.kill()
                    proc.wait(timeout=5.0)
                return t2c_session_adapter.SpawnedClaudeProcess(proc=proc, kill_fn=_wait_and_kill, namespace_plan=None)

            brk = t2c_session_adapter.ClaudeT2cBroker(
                snapshot=snap, socket_path=base / "p10.sock", relay_proof=proof, worker_token=tok,
                allowed_opaque_models={oid: "claude-sonnet-4-6"}, projected_models=(),
                hold_store=hold_store, rolling_ledger=t2c_accounting.DurableRollingLedger(base / "led-p10"),
                request_budget=None, tools_enabled=False,
                options=t2c_session_adapter.ClaudeBrokerOptions(
                    runner_factory=_blocking_runner,
                    refresh_lock_timeout_s=0.15,
                    profile_dir=pdir_w,
                    sandbox_root=sbox,
                    version_probe_fn=lambda r, p: (p.claude_version, t2c_pin.compute_tree_digest(r)),
                ),
            )
            brk.start()
            try:
                c1_res: list[list[dict]] = []
                def _run_c1():
                    c1_res.append(_client_open_and_read(brk.socket_path, proof, tok, oid, send_eof=False))
                # Connect client 1 and hold open until client 2 hits claude_profile_busy
                cli1 = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                try:
                    cli1.connect(str(brk.socket_path))
                    open_payload = json.dumps({
                        "worker_token": tok, "argv": ["shim", f"--model={oid}"], "cwd": "/sandbox",
                        "env": {**t2c_launch.EXPECTED_SDK_ENV_CONSTANTS, "CLAUDE_CONFIG_DIR": t2c_launch.SANDBOX_EMPTY_CLAUDE_CONFIG_DIR},
                    }).encode("utf-8")
                    cli1.sendall(t2c_relay.PROOF_PREFIX + proof + struct.pack("!I", len(open_payload)) + open_payload)
                    self.assertTrue(holder1_started.wait(timeout=5.0))
                    # Client 2 arrives on the same broker while Holder 1 runs -> in-process SpawnRateLimiter refuses with spawn_queue_timeout & 0 second spawns!
                    frames2 = _client_open_and_read(brk.socket_path, proof, tok, oid, send_eof=True)
                    self.assertEqual(spawn_count[0], 1)
                    self.assertTrue(any("Claude is busy with another answer; only one can run at a time, including subagents." in e for f in frames2 for e in (f.get("errors") or ())), frames2)
                    release_holder1.set()
                finally:
                    cli1.close()
                # Wait briefly for Holder 1 to finish & release refresh.lock
                deadline = time.monotonic() + 5.0
                while brk.has_active_clients() and time.monotonic() < deadline:
                    time.sleep(0.02)

                # Cross-launch lock busy: hold host-only lock externally past timeout -> claude_profile_busy & 0 spawns!
                host_lock_path = brk._locks_dir / t2c_namespace.profile_refresh_lock_filename("work")
                ext_busy_fd = os.open(host_lock_path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
                fcntl.flock(ext_busy_fd, fcntl.LOCK_EX)
                try:
                    frames_busy = _client_open_and_read(brk.socket_path, proof, tok, oid, send_eof=True)
                    self.assertEqual(spawn_count[0], 1)
                    self.assertTrue(any("Claude is busy with another answer; only one can run at a time, including subagents." in e for f in frames_busy for e in (f.get("errors") or ())), frames_busy)
                    self.assertIn("wait up to 5 minutes", frames_busy[0]["result"])
                finally:
                    fcntl.flock(ext_busy_fd, fcntl.LOCK_UN)
                    os.close(ext_busy_fd)

                # Wait-then-run: hold host-only lock from outside, start client 3, release after 0.05s -> runs!
                ext_fd = os.open(host_lock_path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
                fcntl.flock(ext_fd, fcntl.LOCK_EX)
                def _release_soon():
                    time.sleep(0.05)
                    fcntl.flock(ext_fd, fcntl.LOCK_UN)
                    os.close(ext_fd)
                t_rel = threading.Thread(target=_release_soon, daemon=True)
                t_rel.start()
                _client_open_and_read(brk.socket_path, proof, tok, oid, send_eof=True)
                t_rel.join(timeout=2.0)
                self.assertEqual(spawn_count[0], 2)

                # Symlinked host-only lock -> immediate untrusted_refresh_lock refusal!
                host_lock_path.unlink(missing_ok=True)
                host_lock_path.symlink_to(base / "nowhere")
                frames_sym = _client_open_and_read(brk.socket_path, proof, tok, oid, send_eof=True)
                self.assertTrue(any("untrusted_refresh_lock" in e for f in frames_sym for e in (f.get("errors") or ())), frames_sym)
                host_lock_path.unlink()
            finally:
                brk.close()

            # 4. Point 11 + P3-3: Post-run sentinel scan after confirmed child reap (stray file, kill_fn fail, scan error)
            for case in ("stray_workspace", "kill_fn_unconfirmed", "scan_oserror", "missing_plan_default_runner"):
                ws = base / f"ws-{case}"
                sc = base / f"sc-{case}"
                ws.mkdir(mode=0o700)
                for leaf in ("tmp", "runtime", "home"):
                    (sc / leaf).mkdir(parents=True, mode=0o700)
                plan_obj = t2c_namespace.T2cNamespacePlan(
                    unit="oc-claude-t2c-" + "a" * 24 + ".service",
                    description="test", argv=(), workspace_dir=ws,
                    managed_settings_dir=ws, etc_dir=ws, scratch_dir=sc,
                    config_lock_path=cfg_acct / "refresh.lock",
                    post_execve_dumpable_note="test",
                )
                hs_case_dir = base / f"holds-{case}"
                hs_case_dir.mkdir(mode=0o700)
                hs_case = OrdinaryHoldStore(hs_case_dir, "claude", require_scope_key=True, sandbox_root=sbox)
                sk_case = hs_case.load_or_create_scope_key()
                ak_case = derive_keyed_account_key("claude", sk_case, case.encode("ascii"))
                case_pin = (
                    replace(pin, claude_version=t2c_launch.CLAUDE_WIRE_COUNT_VERSION)
                    if case == "missing_plan_default_runner" else pin
                )
                snap_case = t2c_session_adapter.ClaudeProfileSnapshot(
                    label="work", account_hold_key=ak_case, install_root=inst_dir,
                    binary_pin=case_pin, observed_claude_version=case_pin.claude_version,
                    models=("claude-sonnet-4-6",), config_dir=cfg_acct,
                )
                t2c_profiles.write_billing_attestation(
                    pdir_w,
                    t2c_profiles.prompt_billing_attestation(
                        label="work", account_hold_key=ak_case, prompt_fn=lambda _p: "y", ttl_days=30,
                    ),
                    sandbox_root=sbox,
                )
                order: list[str] = []

                def _case_runner(*, _case=case, _ws=ws, _plan=plan_obj, _order=order, **_kw):
                    script = f"open({str(_ws / 'stray.txt')!r}, 'w').write('x')" if _case == "stray_workspace" else "pass"
                    proc = subprocess.Popen(
                        [sys.executable, "-c", script],
                        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                    )
                    def _kf():
                        _order.append("kill")
                        if _case == "stray_workspace":
                            dl = time.monotonic() + 3.0
                            while not (_ws / "stray.txt").exists() and time.monotonic() < dl:
                                time.sleep(0.01)
                        if _case == "kill_fn_unconfirmed":
                            proc.kill()
                            proc.wait(timeout=5.0)
                            raise t2c_launch.T2cRefusal("unit_stop_unconfirmed")
                        proc.kill()
                        proc.wait(timeout=5.0)
                    return t2c_session_adapter.SpawnedClaudeProcess(
                        proc=proc, kill_fn=_kf,
                        namespace_plan=None if _case == "missing_plan_default_runner" else _plan,
                    )

                brk_c = t2c_session_adapter.ClaudeT2cBroker(
                    snapshot=snap_case, socket_path=base / f"p11-{case}.sock", relay_proof=proof, worker_token=tok,
                    allowed_opaque_models={oid: "claude-sonnet-4-6"}, projected_models=(),
                    hold_store=hs_case, rolling_ledger=t2c_accounting.DurableRollingLedger(base / f"led-{case}"),
                    request_budget=None, tools_enabled=False,
                    options=t2c_session_adapter.ClaudeBrokerOptions(
                        runner_factory=_case_runner,
                        profile_dir=pdir_w,
                        locks_dir=base / f"locks-{case}",
                        sandbox_root=sbox,
                        version_probe_fn=lambda r, p: (p.claude_version, t2c_pin.compute_tree_digest(r)),
                    ),
                )
                brk_c._slot_live_id = secrets.token_hex(16)
                if case == "missing_plan_default_runner":
                    brk_c._runner_factory = t2c_session_adapter._default_namespace_runner
                brk_c.start()
                try:
                    orig_scan = t2c_session_adapter.scan_post_run_state
                    def _wrapped_scan(**kw):
                        order.append("scan")
                        if case == "scan_oserror":
                            raise OSError("disk fail")
                        return orig_scan(**kw)
                    cm_runner = (
                        patch.object(t2c_session_adapter, "_default_namespace_runner", side_effect=_case_runner)
                        if case == "missing_plan_default_runner"
                        else patch.object(t2c_session_adapter, "scan_post_run_state", side_effect=_wrapped_scan)
                    )
                    with cm_runner, patch.object(brk_c, "_run_started_holder", wraps=brk_c._run_started_holder) as started:
                        if case == "missing_plan_default_runner":
                            brk_c._runner_factory = t2c_session_adapter._default_namespace_runner
                        frames_c = _client_open_and_read(brk_c.socket_path, proof, tok, oid, send_eof=True)
                    if case == "missing_plan_default_runner":
                        started.assert_not_called()
                    self.assertTrue(brk_c._revoked.is_set(), f"{case}: broker not revoked")
                    insp = hs_case.inspect_account(ak_case)
                    self.assertTrue(insp.held, f"{case}: hold not latched")
                    self.assertEqual(insp.reason, "post_run_state_anomaly")
                    self.assertTrue(any("recover-hold" in e for f in frames_c for e in (f.get("errors") or ())), (case, frames_c))
                    if case == "stray_workspace":
                        self.assertEqual(order[-1], "scan")
                        self.assertEqual(set(order[:-1]), {"kill"})
                    elif case == "kill_fn_unconfirmed":
                        self.assertEqual(set(order), {"kill"})
                finally:
                    brk_c.close()

            # 5. Scratch MCP log cleanup after BOTH normal end AND abort (claude-probe-r6-result).
            for end_mode in ("normal_end", "abort"):
                ws_m = base / f"ws-mcp-{end_mode}"
                sc_m = base / f"sc-mcp-{end_mode}"
                ws_m.mkdir(mode=0o700)
                for leaf in ("tmp", "runtime", "home"):
                    (sc_m / leaf).mkdir(parents=True, mode=0o700)
                mcp_log = sc_m / "home" / ".cache" / "claude-cli-nodejs" / "-sandbox" / "mcp-logs-opencode" / "turn.jsonl"
                seen_private_roots: list[Path] = []
                plan_m = t2c_namespace.T2cNamespacePlan(
                    unit="oc-claude-t2c-" + "b" * 24 + ".service",
                    description="mcp-log-test", argv=(), workspace_dir=ws_m,
                    managed_settings_dir=ws_m, etc_dir=ws_m, scratch_dir=sc_m,
                    config_lock_path=cfg_acct / "refresh.lock",
                    post_execve_dumpable_note="test",
                )

                def _mcp_runner(*, private_root, _mode=end_mode, _log=mcp_log, _plan=plan_m, _seen=seen_private_roots, **_kw):
                    _seen.append(private_root)
                    _log.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
                    _log.write_text('{"tool":"read","content":"sensitive-tool-output"}\n', encoding="utf-8")
                    if _mode == "abort":
                        proc = subprocess.Popen(
                            [sys.executable, "-c", "import time; time.sleep(30)"],
                            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                        )
                    else:
                        proc = subprocess.Popen(
                            [sys.executable, "-c", "import sys; sys.exit(0)"],
                            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                        )
                    def _kill_m():
                        proc.kill()
                        proc.wait(timeout=5.0)
                    return t2c_session_adapter.SpawnedClaudeProcess(proc=proc, kill_fn=_kill_m, namespace_plan=_plan)

                hs_m_dir = base / f"holds-mcp-{end_mode}"
                hs_m_dir.mkdir(mode=0o700)
                hs_m = OrdinaryHoldStore(hs_m_dir, "claude", require_scope_key=True, sandbox_root=sbox)
                sk_m = hs_m.load_or_create_scope_key()
                ak_m = derive_keyed_account_key("claude", sk_m, f"mcp-{end_mode}".encode("ascii"))
                snap_m = t2c_session_adapter.ClaudeProfileSnapshot(
                    label="work", account_hold_key=ak_m, install_root=inst_dir,
                    binary_pin=pin, observed_claude_version="2.1.257",
                    models=("claude-sonnet-4-6",), config_dir=cfg_acct,
                )
                t2c_profiles.write_billing_attestation(
                    pdir_w,
                    t2c_profiles.prompt_billing_attestation(
                        label="work", account_hold_key=ak_m, prompt_fn=lambda _p: "y", ttl_days=30,
                    ),
                    sandbox_root=sbox,
                )
                brk_m = t2c_session_adapter.ClaudeT2cBroker(
                    snapshot=snap_m, socket_path=base / f"mcp-{end_mode}.sock", relay_proof=proof, worker_token=tok,
                    allowed_opaque_models={oid: "claude-sonnet-4-6"}, projected_models=(),
                    hold_store=hs_m, rolling_ledger=t2c_accounting.DurableRollingLedger(base / f"led-mcp-{end_mode}"),
                    request_budget=None, tools_enabled=False,
                    options=t2c_session_adapter.ClaudeBrokerOptions(
                        runner_factory=_mcp_runner,
                        profile_dir=pdir_w,
                        locks_dir=base / "locks",
                        sandbox_root=sbox,
                        version_probe_fn=lambda r, p: (p.claude_version, t2c_pin.compute_tree_digest(r)),
                    ),
                )
                brk_m.start()
                try:
                    _client_open_and_read(brk_m.socket_path, proof, tok, oid, send_eof=True)
                    deadline = time.monotonic() + 5.0
                    while brk_m.has_active_clients() and time.monotonic() < deadline:
                        time.sleep(0.01)
                    self.assertFalse(mcp_log.exists(), f"{end_mode}: MCP log survived session end!")
                    self.assertFalse(sc_m.exists(), f"{end_mode}: scratch_dir survived session end!")
                    self.assertEqual(len(seen_private_roots), 1)
                    self.assertFalse(seen_private_roots[0].exists(), f"{end_mode}: private_root survived session end!")
                    self.assertFalse(hs_m.inspect_account(ak_m).held, f"{end_mode}: clean MCP log should not trigger hold")
                finally:
                    brk_m.close()

            # Cover proc.poll() remaining None through wait() in _finalize_holder_post_run.
            stub_proc = type("StubProc", (), {"poll": lambda self: None, "wait": lambda self, timeout=None: None})()
            stub_spawn = t2c_session_adapter.SpawnedClaudeProcess(proc=stub_proc, kill_fn=lambda: None, namespace_plan=None)
            r_fd, w_fd = os.pipe()
            try:
                brk._finalize_holder_post_run(stub_spawn, out_w=w_fd, model="claude-sonnet-4-6")
                os.close(w_fd)
                w_fd = -1
                self.assertIn(b"holder_termination_unconfirmed", os.read(r_fd, 4096))
            finally:
                os.close(r_fd)
                if w_fd >= 0:
                    os.close(w_fd)

    def test_pkg2_point12_live_version_probe_feature_flags_and_point13_outbound_tripwire_and_no_cred_open(self):
        import builtins
        import io
        from oc_claude import t2c_namespace, t2c_profiles

        with tempfile.TemporaryDirectory(prefix="oc-pkg2-p12-13-") as td:
            base = Path(td)
            base.chmod(0o700)
            sbox = base / "opencode-sandbox"
            sbox.mkdir(mode=0o700)
            cfg_root = base / "cfg"
            cfg_root.mkdir(mode=0o700)
            state_root = base / "state"
            state_root.mkdir(mode=0o700)
            inst_dir, pin = _make_fake_claude_install(base)
            cfg_acct = base / "claude-cfg"
            cfg_acct.mkdir(mode=0o700)
            managed_dir = base / "managed-cfg"
            managed_dir.mkdir(mode=0o700)

            # 1. Point 12 + P3-5: read_observed_feature_flags exact allowlist, canonical schema, and error rejection
            self.assertEqual(t2c_pin.read_observed_feature_flags(cfg_acct, managed_settings_dir=managed_dir), {})
            (cfg_acct / "settings.json").write_text(
                json.dumps({"env": {"CLAUDE_CODE_FOO": "1", "OTHER": "ignored"}, "featureFlags": {"beta": True}}),
                encoding="utf-8",
            )
            (cfg_acct / "settings.json").chmod(0o600)
            (cfg_acct / "settings.local.json").write_text(
                json.dumps({"featureFlags": {"localFlag": 2}}), encoding="utf-8",
            )
            (cfg_acct / "settings.local.json").chmod(0o600)
            (managed_dir / "managed-settings.json").write_text(
                json.dumps({"env": {"CLAUDE_CODE_MANAGED": False}}), encoding="utf-8",
            )
            (managed_dir / "managed-settings.json").chmod(0o600)
            flags = t2c_pin.read_observed_feature_flags(cfg_acct, managed_settings_dir=managed_dir)
            self.assertEqual(flags, {
                "settings.env.CLAUDE_CODE_FOO": "1",
                "settings.env.OTHER": "ignored",
                "settings.featureFlags.beta": True,
                "settings.local.featureFlags.localFlag": 2,
                "managed-settings.env.CLAUDE_CODE_MANAGED": False,
            })
            # P3-5 typed equality: True != 1!
            pin_flags = t2c_pin.ClaudeBinaryPin(
                sdk_version=t2c_launch.PINNED_SDK_VERSION, claude_version="2.1.257",
                tree_sha256=pin.tree_sha256, entrypoint_relpath="claude",
                feature_flag_state={"settings.featureFlags.beta": True},
            )
            with self.assertRaises(t2c_launch.T2cRefusal) as bool_int_err:
                t2c_pin.verify_pinned_installation(
                    inst_dir, pin_flags, observed_claude_version="2.1.257",
                    observed_feature_flags={"settings.featureFlags.beta": 1},
                    precomputed_tree_digest=pin.tree_sha256,
                )
            self.assertEqual(bool_int_err.exception.code, "feature_flag_state_mismatch")
            with self.assertRaises(t2c_launch.T2cRefusal) as bad_pre_err:
                t2c_pin.verify_pinned_installation(inst_dir, pin_flags, precomputed_tree_digest="not-hex")
            self.assertEqual(bad_pre_err.exception.code, "binary_tree_digest_mismatch")

            # Error branches of read_observed_feature_flags (writable dir/file, symlink, bad JSON, non-dict, non-scalar, depth, oversized)
            bad_cfg = base / "bad-cfg"
            bad_cfg.mkdir(mode=0o700)
            for payload in (
                "{broken",
                "[]",
                json.dumps({"env": "not-dict"}),
                json.dumps({"env": {"CLAUDE_CODE_X": []}}),
                json.dumps({"featureFlags": "not-dict"}),
                json.dumps({"featureFlags": {"x": None}}),
                '{"a":' * 70 + "1" + "}" * 70,
            ):
                sf = bad_cfg / "settings.json"
                sf.write_text(payload, encoding="utf-8")
                sf.chmod(0o600)
                with self.assertRaises(t2c_launch.T2cRefusal) as ferr:
                    t2c_pin.read_observed_feature_flags(bad_cfg)
                self.assertEqual(ferr.exception.code, "feature_flag_state_unreadable")
            (bad_cfg / "settings.json").write_bytes(b" " * (65 * 1024))
            with self.assertRaises(t2c_launch.T2cRefusal):
                t2c_pin.read_observed_feature_flags(bad_cfg)
            (bad_cfg / "settings.json").write_text("{}", encoding="utf-8")
            (bad_cfg / "settings.json").chmod(0o600)
            with patch.object(t2c_pin.os, "read", side_effect=[b"x" * (65 * 1024), b""]):
                with self.assertRaises(t2c_launch.T2cRefusal) as grow_err:
                    t2c_pin.read_observed_feature_flags(bad_cfg)
            self.assertEqual(grow_err.exception.code, "feature_flag_state_unreadable")
            self.assertEqual(t2c_profiles._verify_trusted_ancestor_walk(Path("/"), sandbox_root=sbox, uid=os.getuid()), Path("/"))
            (bad_cfg / "settings.json").unlink()
            (bad_cfg / "settings.json").symlink_to(base / "nowhere")
            with self.assertRaises(t2c_launch.T2cRefusal):
                t2c_pin.read_observed_feature_flags(bad_cfg)
            (bad_cfg / "settings.json").unlink()
            bad_cfg.chmod(0o777)
            with self.assertRaises(t2c_launch.T2cRefusal):
                t2c_pin.read_observed_feature_flags(bad_cfg)
            bad_cfg.chmod(0o700)
            with self.assertRaises(t2c_launch.T2cRefusal):
                t2c_pin.read_observed_feature_flags(base / "no-such-dir")

            # 2. Point 12 + P3-4: probe_pinned_claude_version parser, container systemd-run vs direct host bwrap, single tree digest
            self.assertEqual(t2c_pin._parse_claude_version_output(b"2.1.257 (Claude Code)\n"), "2.1.257")
            self.assertEqual(t2c_pin._parse_claude_version_output(b"2.1.257\r\n"), "2.1.257")
            for bad_out in (b"", b"x" * 300, b"\xff", b"2.1.257\nextra\n", b" 2.1.257", b"2.1.257 (Evil)", b"badver"):
                with self.assertRaises(t2c_launch.T2cRefusal) as verr:
                    t2c_pin._parse_claude_version_output(bad_out)
                self.assertEqual(verr.exception.code, "claude_version_probe_failed")

            # Container mode (run_host_root exists) invokes /usr/bin/systemd-run --user ... t2c_pin.py --exec-probe
            # after verifying host /usr/bin/bwrap, /usr/bin/python3, and /run/host root mounts custody (P2-1 / P2-2)
            import stat as _p_stat
            from types import SimpleNamespace as _PNS
            from oc_claude import t2c_namespace as _p_ns

            fake_run_host = base / "run-host"
            (fake_run_host / "usr" / "bin").mkdir(parents=True, mode=0o755)
            bw_f = fake_run_host / "usr" / "bin" / "bwrap"
            bw_f.write_text("#!/bin/sh\n", encoding="ascii")
            bw_f.chmod(0o755)
            py_f = fake_run_host / "usr" / "bin" / "python3"
            py_f.write_text("#!/bin/sh\n", encoding="ascii")
            py_f.chmod(0o755)
            seen_cmds: list[list[str]] = []

            def _ok_probe(cmd, **_kw):
                seen_cmds.append(list(cmd))
                return subprocess.CompletedProcess(cmd, 0, b"2.1.257 (Claude Code)\n", b"")

            # Without root ownership on fake_run_host, probe refuses BEFORE executing run_cmd!
            with self.assertRaises(t2c_launch.T2cRefusal) as ctx_untr_p:
                t2c_pin.probe_pinned_claude_version(
                    inst_dir, pin, run_cmd=_ok_probe, run_host_root=fake_run_host,
                    bus_env_fn=lambda: {"XDG_RUNTIME_DIR": "/run/user/1000"},
                )
            self.assertEqual(ctx_untr_p.exception.code, "untrusted_system_mount")
            self.assertEqual(seen_cmds, [])

            p_anc_inos = {(os.stat(a).st_dev, os.stat(a).st_ino) for a in (base.resolve(), *base.resolve().parents)}
            p_rh_inos = {(os.lstat(p).st_dev, os.lstat(p).st_ino) for p in (fake_run_host, fake_run_host / "usr", fake_run_host / "usr" / "bin", bw_f, py_f)}
            p_real_fstat = os.fstat
            p_real_lstat = os.lstat

            def _p_map(st):
                k = (st.st_dev, st.st_ino)
                if k in p_anc_inos:
                    return _PNS(st_mode=_p_stat.S_IFDIR | 0o755, st_uid=65534, st_dev=st.st_dev, st_ino=st.st_ino)
                if k in p_rh_inos:
                    return _PNS(st_mode=st.st_mode, st_uid=65534, st_dev=st.st_dev, st_ino=st.st_ino)
                return st

            with (
                patch.object(_p_ns.os, "fstat", side_effect=lambda fd: _p_map(p_real_fstat(fd))),
                patch.object(_p_ns.os, "lstat", side_effect=lambda p, dir_fd=None: _p_map(p_real_lstat(p) if dir_fd is None else p_real_lstat(p, dir_fd=dir_fd))),
            ):
                # Untrusted group-writable python3 under /run/host refuses BEFORE run_cmd (P2-1)
                py_f.chmod(0o775)
                with self.assertRaises(t2c_launch.T2cRefusal) as ctx_bad_py_p:
                    t2c_pin.probe_pinned_claude_version(
                        inst_dir, pin, run_cmd=_ok_probe, run_host_root=fake_run_host,
                        bus_env_fn=lambda: {"XDG_RUNTIME_DIR": "/run/user/1000"},
                    )
                self.assertEqual(ctx_bad_py_p.exception.code, "untrusted_python_binary")
                self.assertEqual(seen_cmds, [])
                py_f.chmod(0o755)

                ver_c, dig_c = t2c_pin.probe_pinned_claude_version(
                    inst_dir, pin, run_cmd=_ok_probe, run_host_root=fake_run_host,
                    bus_env_fn=lambda: {"XDG_RUNTIME_DIR": "/run/user/1000"},
                )
                self.assertEqual((ver_c, dig_c), ("2.1.257", pin.tree_sha256))
                self.assertEqual(seen_cmds[0][0], "/usr/bin/systemd-run")
                self.assertIn("--property=KillMode=control-group", seen_cmds[0])

                with self.assertRaises(t2c_launch.T2cRefusal):
                    t2c_pin.probe_pinned_claude_version(
                        inst_dir, pin,
                        run_cmd=lambda *_a, **_kw: (_ for _ in ()).throw(OSError("exec err")),
                        run_host_root=fake_run_host,
                        bus_env_fn=lambda: {"XDG_RUNTIME_DIR": "/run/user/1000"},
                        stop_unit_fn=lambda _u: None,
                    )

            # Direct host mode (run_host_root absent) passes sealed memfd to /usr/bin/bwrap
            with patch.object(t2c_pin, "verify_trusted_bwrap_binary", return_value=None):
                ver_h, dig_h = t2c_pin.probe_pinned_claude_version(
                    inst_dir, pin, run_cmd=_ok_probe, run_host_root=base / "no-run-host",
                )
            self.assertEqual((ver_h, dig_h), ("2.1.257", pin.tree_sha256))
            self.assertEqual(seen_cmds[1][0], "/usr/bin/bwrap")
            self.assertIn("--seccomp", seen_cmds[1])

            # Error branches: bad digest (never executes run_cmd!), non-zero exit, OSError, missing/non-exec entry
            bad_pin = t2c_pin.ClaudeBinaryPin(t2c_launch.PINNED_SDK_VERSION, "2.1.257", "0" * 64, "claude")
            with self.assertRaises(t2c_launch.T2cRefusal) as dig_err:
                t2c_pin.probe_pinned_claude_version(
                    inst_dir, bad_pin, run_cmd=lambda *_a, **_kw: (_ for _ in ()).throw(AssertionError("must not exec")),
                )
            self.assertEqual(dig_err.exception.code, "binary_tree_digest_mismatch")
            with patch.object(t2c_pin, "verify_trusted_bwrap_binary", return_value=None):
                with self.assertRaises(t2c_launch.T2cRefusal):
                    t2c_pin.probe_pinned_claude_version(
                        inst_dir, pin,
                        run_cmd=lambda cmd, **_kw: subprocess.CompletedProcess(cmd, 1, b"", b""),
                        run_host_root=base / "no-run-host",
                    )
                with self.assertRaises(t2c_launch.T2cRefusal):
                    t2c_pin.probe_pinned_claude_version(
                        inst_dir, pin,
                        run_cmd=lambda *_a, **_kw: (_ for _ in ()).throw(OSError("exec err")),
                        run_host_root=base / "no-run-host",
                    )
            missing_ep_pin = t2c_pin.ClaudeBinaryPin(t2c_launch.PINNED_SDK_VERSION, "2.1.257", pin.tree_sha256, "missing")
            with self.assertRaises(t2c_launch.T2cRefusal) as mep_err:
                t2c_pin.probe_pinned_claude_version(inst_dir, missing_ep_pin)
            self.assertEqual(mep_err.exception.code, "missing_pinned_entrypoint")
            (inst_dir / "claude").chmod(0o600)
            ne_pin = t2c_pin.ClaudeBinaryPin(t2c_launch.PINNED_SDK_VERSION, "2.1.257", t2c_pin.compute_tree_digest(inst_dir), "claude")
            with self.assertRaises(t2c_launch.T2cRefusal) as nep_err:
                t2c_pin.probe_pinned_claude_version(inst_dir, ne_pin)
            self.assertEqual(nep_err.exception.code, "non_executable_pinned_entrypoint")
            (inst_dir / "claude").chmod(0o700)

            # 3. Point 12 + P3-5: ClaudeProfileManager connect persists feature_flag_state & preflight/broker catch live drift + single hash!
            mgr = t2c_profiles.ClaudeProfileManager(
                home_dir=base, config_root=cfg_root, sandbox_root=sbox, state_root=state_root,
            )
            def _auth_with_flags(_b: Path, c: Path):
                (c / "settings.json").write_text(json.dumps({"featureFlags": {"v2": True}}), encoding="utf-8")
                (c / "settings.json").chmod(0o600)
                return t2c_profiles.AuthStatusResult("2.1.257", "claude", "11111111-1111-4111-8111-111111111111")
            rec = mgr.connect(
                "personal", install_root=inst_dir, auth_runner=_auth_with_flags,
                stream=io.StringIO(), billing_prompt_fn=lambda _p: "y",
            )
            self.assertEqual(rec.binary_pin.feature_flag_state, {"settings.featureFlags.v2": True})

            # Verify preflight computes tree digest ONCE and refuses on live version drift OR settings.json drift!
            hash_calls = [0]
            orig_digest = t2c_pin.compute_tree_digest
            def _counting_digest(*a, **kw):
                hash_calls[0] += 1
                return orig_digest(*a, **kw)
            live_ver = ["2.1.257"]
            def _live_probe(r, p):
                with patch.object(t2c_pin, "verify_trusted_bwrap_binary", return_value=None):
                    return t2c_pin.probe_pinned_claude_version(
                        r, p,
                        run_cmd=lambda cmd, **_kw: subprocess.CompletedProcess(cmd, 0, f"{live_ver[0]} (Claude Code)\n".encode("ascii"), b""),
                        run_host_root=base / "no-run-host",
                    )
            ad_p12 = t2c_session_adapter.ClaudeT2cSessionAdapter(
                home_dir=base, config_root=cfg_root, sandbox_root=sbox, state_root=state_root,
                mounted_homes=(sbox,),
                version_probe_fn=_live_probe,
            )
            spec_p = ProviderInstanceSpec(kind="claude", label="personal", enabled=True, auth_mode="subscription")
            with patch.object(t2c_pin, "compute_tree_digest", side_effect=_counting_digest):
                pf_ok = ad_p12.preflight_instance(spec_p)
            self.assertEqual(pf_ok.readiness, ReadinessState.READY)
            self.assertEqual(hash_calls[0], 1, "install tree must be hashed ONCE per preflight, not twice")

            # Live version drift -> NEEDS_VERIFY even though profile.json observed_claude_version still matches!
            live_ver[0] = "2.1.258"
            pf_vdrift = ad_p12.preflight_instance(spec_p)
            self.assertEqual(pf_vdrift.readiness, ReadinessState.NEEDS_VERIFY)
            self.assertIn("claude_version_pin_mismatch", pf_vdrift.route_policy)
            self._assert_prespawn_version_drift_refuses(
                base=base,
                sbox=sbox,
                state_root=state_root,
                rec=rec,
                live_probe=_live_probe,
            )
            live_ver[0] = "2.1.257"

            # Settings.json feature-flag drift -> NEEDS_VERIFY!
            (rec.config_dir / "settings.json").write_text(json.dumps({"featureFlags": {"v2": False}}), encoding="utf-8")
            pf_fdrift = ad_p12.preflight_instance(spec_p)
            self.assertEqual(pf_fdrift.readiness, ReadinessState.NEEDS_VERIFY)
            self.assertIn("feature_flag_state_mismatch", pf_fdrift.route_policy)
            (rec.config_dir / "settings.json").write_text(json.dumps({"featureFlags": {"v2": True}}), encoding="utf-8")

            # 4. Point 13 + P3-6: Outbound TokenShapeTripwire across ALL 5 surfaces (incl. stderr & tail isolation)
            #    PLUS negative test failing if ANY product code opens .credentials.json!
            cred_file = rec.config_dir / ".credentials.json"
            cred_file.write_text('{"claudeAiOauth":{"accessToken":"sk-ant-oat01-SECRETNEVEROPEN0000000000"}}', encoding="utf-8")
            cred_file.chmod(0o000)
            opened_creds: list[str] = []
            orig_open = builtins.open
            orig_os_open = os.open

            def _guard_open(file, *a, **kw):
                if ".credentials.json" in str(file):
                    opened_creds.append(f"open:{file}")
                return orig_open(file, *a, **kw)

            def _guard_os_open(path, *a, **kw):
                if ".credentials.json" in str(path):
                    opened_creds.append(f"os.open:{path}")
                return orig_os_open(path, *a, **kw)

            try:
                with patch.object(builtins, "open", side_effect=_guard_open), patch.object(os, "open", side_effect=_guard_os_open):
                    self.assertEqual(ad_p12.preflight_instance(spec_p).readiness, ReadinessState.READY)
                    self.assertEqual(t2c_pin.read_observed_feature_flags(rec.config_dir), {"settings.featureFlags.v2": True})
                    scan_empty = base / "scan-empty"
                    scan_empty.mkdir(mode=0o700)
                    scan_sc = base / "scan-sc"
                    for leaf in ("tmp", "runtime", "home"):
                        (scan_sc / leaf).mkdir(parents=True, mode=0o700)
                    t2c_namespace.scan_post_run_state(workspace_dir=scan_empty, scratch_dir=scan_sc, config_dir=rec.config_dir)
                self.assertEqual(opened_creds, [], f"Production code opened .credentials.json: {opened_creds}")
            finally:
                cred_file.chmod(0o600)

            # Outbound leak across all 5 surfaces through real ClaudeT2cBroker -> real ClaudeT2cHolder
            leak_tok = "sk-ant-oat01-LEAKEDCANARY0123456789"
            proof = secrets.token_bytes(32)
            wtok = "tok-p13"
            oid = t2c_session_adapter.claude_opaque_model_id("claude--personal", "claude-sonnet-4-6", wtok)
            for surface in ("assistant", "thinking", "tool_arg", "result_err", "stderr_split", "stderr_preserves_stdout_tail"):
                hs_dir = base / f"holds-s-{surface}"
                hs_dir.mkdir(mode=0o700)
                hs_s = OrdinaryHoldStore(hs_dir, "claude", require_scope_key=True, sandbox_root=sbox)
                sk_s = hs_s.load_or_create_scope_key()
                ak_s = derive_keyed_account_key("claude", sk_s, surface.encode("ascii"))
                snap_s = t2c_session_adapter.ClaudeProfileSnapshot(
                    label="personal", account_hold_key=ak_s, install_root=rec.install_root,
                    binary_pin=rec.binary_pin, observed_claude_version="2.1.257",
                    models=("claude-sonnet-4-6",), config_dir=rec.config_dir,
                )
                pdir_s = rec.config_dir.parent
                t2c_profiles.write_billing_attestation(
                    pdir_s,
                    t2c_profiles.prompt_billing_attestation(
                        label="personal", account_hold_key=ak_s, prompt_fn=lambda _p: "y", ttl_days=30,
                    ),
                    sandbox_root=sbox,
                )
                if surface == "assistant":
                    emit = f"print(json.dumps({{'type':'assistant','session_id':sid,'message':{{'id':'m1','role':'assistant','model':'claude-sonnet-4-6','content':[{{'type':'text','text':{leak_tok!r}}}]}}}}),flush=True)\n"
                elif surface == "thinking":
                    emit = f"print(json.dumps({{'type':'stream_event','session_id':sid,'event':{{'type':'content_block_delta','index':0,'delta':{{'type':'thinking_delta','thinking':{leak_tok!r}}}}}}}),flush=True)\n"
                elif surface == "tool_arg":
                    emit = f"print(json.dumps({{'type':'assistant','session_id':sid,'message':{{'id':'m1','role':'assistant','model':'claude-sonnet-4-6','content':[{{'type':'tool_use','id':'t1','name':'mcp__opencode__read','input':{{'path':{leak_tok!r}}}}}]}}}}),flush=True)\n"
                elif surface == "result_err":
                    emit = f"print(json.dumps({{'type':'result','subtype':'error','is_error':True,'result':{leak_tok!r},'session_id':sid}}),flush=True)\n"
                elif surface == "stderr_split":
                    emit = f"sys.stderr.write({leak_tok[:12]!r});sys.stderr.flush();time.sleep(0.03);sys.stderr.write({leak_tok[12:]!r});sys.stderr.flush();time.sleep(0.2)\n"
                else:
                    # P3-6: stdout splits leak_tok across 2 deltas with benign stderr arriving in between -> MUST still catch!
                    emit = (
                        f"print(json.dumps({{'type':'stream_event','session_id':sid,'event':{{'type':'content_block_delta','index':0,'delta':{{'type':'text_delta','text':{leak_tok[:12]!r}}}}}}}),flush=True); "
                        "sys.stderr.write('benign diagnostic noise ' * 20); sys.stderr.flush(); time.sleep(0.03); "
                        f"print(json.dumps({{'type':'stream_event','session_id':sid,'event':{{'type':'content_block_delta','index':0,'delta':{{'type':'text_delta','text':{(leak_tok[12:] + ' done')!r}}}}}}}),flush=True); "
                        "time.sleep(0.2)\n"
                    )
                child_py = (
                    "import json,sys,time\n"
                    "sid = next(a.split('=',1)[1] for a in sys.argv[1:] if a.startswith('--session-id='))\n"
                    "for raw in sys.stdin:\n"
                    "    m = json.loads(raw)\n"
                    "    if m.get('type') == 'control_request':\n"
                    "        rid = m['request_id']\n"
                    "        print(json.dumps({'type':'control_response','response':{'subtype':'success','request_id':rid,'response':{'commands':[],'agents':[],'account':{'apiProvider':'firstParty','subscriptionType':'Claude Max'},'claude_code_version':'2.1.257','remote_control_available':False,'remote_control_auto_enable':False,'ide_rc_auto_enable_gate':False,'current_permission_mode':'default'}}}),flush=True)\n"
                    "        print(json.dumps({'type':'system','subtype':'init','uuid':'11111111-1111-4111-8111-111111111111','session_id':sid,'cwd':'/sandbox','tools':[],'mcp_servers':[],'model':'claude-sonnet-4-6','permissionMode':'default','slash_commands':[],'skills':[],'plugins':[],'apiKeySource':'none','claude_code_version':'2.1.257'}),flush=True)\n"
                    "    elif m.get('type') == 'user':\n"
                    f"        {emit}"
                )

                def _surface_runner(*, _py=child_py, holder_argv, holder_env, **_kw):
                    proc = subprocess.Popen(
                        [sys.executable, "-u", "-c", _py, *holder_argv[1:]],
                        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                        env=dict(holder_env),
                    )
                    return t2c_session_adapter.SpawnedClaudeProcess(proc=proc, kill_fn=proc.kill, namespace_plan=None)

                brk_s = t2c_session_adapter.ClaudeT2cBroker(
                    snapshot=snap_s, socket_path=base / f"p13-{surface}.sock", relay_proof=proof, worker_token=wtok,
                    allowed_opaque_models={oid: "claude-sonnet-4-6"}, projected_models=(),
                    hold_store=hs_s, rolling_ledger=t2c_accounting.DurableRollingLedger(base / f"led-s-{surface}"),
                    request_budget=None, tools_enabled=False,
                    options=t2c_session_adapter.ClaudeBrokerOptions(
                        runner_factory=_surface_runner,
                        profile_dir=pdir_s,
                        locks_dir=base / "locks",
                        sandbox_root=sbox,
                        version_probe_fn=_live_probe,
                    ),
                )
                brk_s._slot_live_id = secrets.token_hex(16)
                brk_s.start()
                try:
                    cli = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                    cli.settimeout(5.0)
                    cli.connect(str(brk_s.socket_path))
                    try:
                        open_p = json.dumps({
                            "worker_token": wtok, "argv": ["shim", f"--model={oid}"], "cwd": "/sandbox",
                            "env": {**t2c_launch.EXPECTED_SDK_ENV_CONSTANTS, "CLAUDE_CONFIG_DIR": t2c_launch.SANDBOX_EMPTY_CLAUDE_CONFIG_DIR},
                        }).encode("utf-8")
                        cli.sendall(t2c_relay.PROOF_PREFIX + proof + struct.pack("!I", len(open_p)) + open_p)
                        init_line = json.dumps({
                            "type": "control_request", "request_id": "i1",
                            "request": {"subtype": "initialize", "systemPrompt": [""], "skills": []},
                        }).encode("utf-8") + b"\n"
                        cli.sendall(struct.pack("!I", len(init_line)) + init_line)
                        # Wait for control_response + system/init frames before sending user turn
                        init_frames = 0
                        while init_frames < 2:
                            hdr = b""
                            while len(hdr) < 4:
                                ch = cli.recv(4 - len(hdr))
                                if not ch:
                                    break
                                hdr += ch
                            if len(hdr) < 4:
                                break
                            fl = struct.unpack("!I", hdr)[0]
                            bd = b""
                            while len(bd) < fl:
                                ch = cli.recv(fl - len(bd))
                                if not ch:
                                    break
                                bd += ch
                            init_frames += 1
                        user_line = json.dumps({
                            "type": "user", "uuid": "22222222-2222-4222-8222-222222222222",
                            "parent_tool_use_id": None, "client_composed": True,
                            "message": {"role": "user", "content": [{"type": "text", "text": "go"}]},
                        }).encode("utf-8") + b"\n"
                        cli.sendall(struct.pack("!I", len(user_line)) + user_line)
                        received = b""
                        while True:
                            chunk = cli.recv(4096)
                            if not chunk:
                                break
                            received += chunk
                        self.assertNotIn(leak_tok.encode("ascii"), received, f"{surface} leaked token to sandbox!")
                    finally:
                        cli.close()
                    self.assertTrue(brk_s._revoked.is_set(), f"{surface}: broker not revoked")
                    self.assertTrue(hs_s.inspect_account(ak_s).held, f"{surface}: hold not latched")
                    self.assertEqual(hs_s.inspect_account(ak_s).reason, "ambiguous_send_hold")
                finally:
                    brk_s.close()

    def _assert_prespawn_version_drift_refuses(
        self, *, base: Path, sbox: Path, state_root: Path, rec, live_probe,
    ) -> None:
        hs = OrdinaryHoldStore(state_root / "holds", "claude", require_scope_key=True, sandbox_root=sbox)
        snap = t2c_session_adapter.ClaudeProfileSnapshot(
            label="personal",
            account_hold_key=rec.account_hold_key,
            install_root=rec.install_root,
            binary_pin=rec.binary_pin,
            observed_claude_version=rec.observed_claude_version,
            models=rec.models,
            config_dir=rec.config_dir,
        )
        tok = "tok-p12-prespawn"
        oid = t2c_session_adapter.claude_opaque_model_id("claude--personal", "claude-sonnet-4-6", tok)
        proof = secrets.token_bytes(32)
        sock_path = base / f"p12-drift-{secrets.token_hex(4)}.sock"
        spawned_n = [0]

        def _never_spawn(**_kw):
            spawned_n[0] += 1
            raise AssertionError("holder must not spawn after pre-spawn version drift")

        brk = t2c_session_adapter.ClaudeT2cBroker(
            snapshot=snap,
            socket_path=sock_path,
            relay_proof=proof,
            worker_token=tok,
            allowed_opaque_models={oid: "claude-sonnet-4-6"},
            projected_models=({"value": oid, "displayName": "Sonnet", "description": "Sonnet"},),
            hold_store=hs,
            rolling_ledger=t2c_accounting.DurableRollingLedger(base / f"led-drift-{secrets.token_hex(4)}"),
            request_budget=None,
            tools_enabled=False,
            options=t2c_session_adapter.ClaudeBrokerOptions(
                derived_cwd="/sandbox/app",
                runner_factory=_never_spawn,
                work_root=base,
                host_home=base,
                profile_dir=state_root / "profiles" / "personal",
                sandbox_root=sbox,
                version_probe_fn=live_probe,
            ),
        )
        brk.start()
        try:
            frames = self._run_broker_client_frames(sock_path, proof, tok, oid, send_user=False)
            self.assertEqual(spawned_n[0], 0)
            self.assertTrue(
                any("claude_version_pin_mismatch" in e for f in frames for e in f.get("errors", ())),
                f"expected pre-spawn claude_version_pin_mismatch, got {frames}",
            )
        finally:
            brk.close()

    @staticmethod
    def _recv_one_frame(cli: socket.socket) -> dict | None:
        hdr = b""
        while len(hdr) < 4:
            ch = cli.recv(4 - len(hdr))
            if not ch:
                return None
            hdr += ch
        flen = struct.unpack("!I", hdr)[0]
        body = b""
        while len(body) < flen:
            ch = cli.recv(flen - len(body))
            if not ch:
                return None
            body += ch
        return json.loads(body.decode("utf-8"))

    def _run_broker_client_frames(
        self, sock_path: Path, proof: bytes, tok: str, oid: str, *, send_user: bool = True,
        text: str = "hello", session_id: str | None = None, timeout_s: float = 5.0,
    ) -> list[dict]:
        cli = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        cli.settimeout(timeout_s)
        cli.connect(str(sock_path))
        frames: list[dict] = []
        try:
            open_p = json.dumps({
                "worker_token": tok,
                "argv": ["shim", f"--model={oid}", *([f"--session-id={session_id}"] if session_id is not None else [])],
                "cwd": "/sandbox/app",
                "env": {
                    **t2c_launch.EXPECTED_SDK_ENV_CONSTANTS,
                    "CLAUDE_CONFIG_DIR": t2c_launch.SANDBOX_EMPTY_CLAUDE_CONFIG_DIR,
                },
            }).encode("utf-8")
            cli.sendall(t2c_relay.PROOF_PREFIX + proof + struct.pack("!I", len(open_p)) + open_p)
            if not send_user:
                cli.shutdown(socket.SHUT_WR)
                while True:
                    fr = self._recv_one_frame(cli)
                    if fr is None:
                        return frames
                    frames.append(fr)
            init_line = json.dumps({
                "type": "control_request", "request_id": "i1",
                "request": {"subtype": "initialize", "systemPrompt": [""], "skills": []},
            }).encode("utf-8") + b"\n"
            cli.sendall(struct.pack("!I", len(init_line)) + init_line)
            while True:
                fr = self._recv_one_frame(cli)
                if fr is None:
                    return frames
                frames.append(fr)
                if fr.get("type") in ("result", "holder_error"):
                    return frames
                if fr.get("type") == "system" and fr.get("subtype") == "init":
                    user_line = json.dumps({
                        "type": "user", "uuid": "22222222-2222-4222-8222-222222222222",
                        "parent_tool_use_id": None, "client_composed": True,
                        "message": {"role": "user", "content": [{"type": "text", "text": text}]},
                    }).encode("utf-8") + b"\n"
                    cli.sendall(struct.pack("!I", len(user_line)) + user_line)
        finally:
            cli.close()

    def _run_local_broker_turn(
        self,
        *,
        base: Path,
        sbox: Path,
        state_root: Path,
        hold_store: OrdinaryHoldStore,
        snap: t2c_session_adapter.ClaudeProfileSnapshot,
        refresh_lock_timeout_s: float = 0.25,
    ) -> tuple[list[dict], int]:
        tok = f"tok-{snap.label}-{secrets.token_hex(3)}"
        oid = t2c_session_adapter.claude_opaque_model_id(f"claude--{snap.label}", "claude-sonnet-4-6", tok)
        proof = secrets.token_bytes(32)
        sock_path = base / f"brk-{snap.label}-{secrets.token_hex(4)}.sock"
        spawned_n = [0]

        plain_child = (
            "import json, sys\n"
            "sid = ''\n"
            "for a in sys.argv[1:]:\n"
            "    if a.startswith('--session-id='): sid = a.split('=', 1)[1]\n"
            "def send(o): sys.stdout.write(json.dumps(o) + '\\n'); sys.stdout.flush()\n"
            "for raw in sys.stdin:\n"
            "    m = json.loads(raw)\n"
            "    if m.get('type') == 'control_request':\n"
            "        rid = m['request_id']\n"
            "        send({'type':'control_response','response':{'subtype':'success','request_id':rid,'response':{'commands':[],'agents':[],'account':{'apiProvider':'firstParty','subscriptionType':'Claude Max'},'claude_code_version':'2.1.257','remote_control_available':False,'remote_control_auto_enable':False,'ide_rc_auto_enable_gate':False,'current_permission_mode':'default'}}})\n"
            "        send({'type':'system','subtype':'init','uuid':'11111111-1111-4111-8111-111111111111','session_id':sid,'cwd':'/sandbox/app','tools':[],'mcp_servers':[],'model':'claude-sonnet-4-6','permissionMode':'default','slash_commands':[],'skills':[],'plugins':[],'apiKeySource':'none','claude_code_version':'2.1.257'})\n"
            "    elif m.get('type') == 'user':\n"
            "        send({'type':'assistant','session_id':sid,'message':{'id':'m1','role':'assistant','model':'claude-sonnet-4-6','content':[{'type':'text','text':'ok'}],'usage':{'input_tokens':10,'output_tokens':5}}})\n"
            "        send({'type':'result','subtype':'success','is_error':False,'result':'ok','session_id':sid,'stop_reason':'end_turn','usage':{'input_tokens':10,'output_tokens':5}})\n"
            "        break\n"
        )

        def _counting_runner(*, snapshot, entrypoint, holder_argv, holder_env, derived_cwd, private_root):
            del snapshot, entrypoint, derived_cwd, private_root
            spawned_n[0] += 1
            proc = subprocess.Popen(
                [sys.executable, "-B", "-c", plain_child, *holder_argv[1:]],
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                env=dict(holder_env),
            )
            return t2c_session_adapter.SpawnedClaudeProcess(
                proc=proc,
                kill_fn=lambda: proc.kill() if proc.poll() is None else None,
                namespace_plan=None,
            )

        brk = t2c_session_adapter.ClaudeT2cBroker(
            snapshot=snap,
            socket_path=sock_path,
            relay_proof=proof,
            worker_token=tok,
            allowed_opaque_models={oid: "claude-sonnet-4-6"},
            projected_models=({"value": oid, "displayName": "Sonnet", "description": "Sonnet"},),
            hold_store=hold_store,
            rolling_ledger=t2c_accounting.DurableRollingLedger(base / f"led-{snap.label}-{secrets.token_hex(4)}"),
            request_budget=None,
            tools_enabled=False,
            options=t2c_session_adapter.ClaudeBrokerOptions(
                derived_cwd="/sandbox/app",
                runner_factory=_counting_runner,
                work_root=base,
                host_home=base,
                profile_dir=state_root / "profiles" / snap.label,
                sandbox_root=sbox,
                refresh_lock_timeout_s=refresh_lock_timeout_s,
                version_probe_fn=lambda r, p: (p.claude_version, t2c_pin.compute_tree_digest(r)),
            ),
        )
        brk.start()
        try:
            frames = self._run_broker_client_frames(sock_path, proof, tok, oid, send_user=True)
            return frames, spawned_n[0]
        finally:
            brk.close()

    def test_pkg2_point10_cross_process_brokers_sigkill_profile_isolation_and_disconnect(self):
        """Point 10 cross-launch proof: two OS processes, SIGKILL lock release, profile isolation, disconnect/connect busy."""
        import inspect
        import io
        import signal

        from oc_claude import t2c_namespace

        self.assertEqual(t2c_session_adapter.ClaudeBrokerOptions().refresh_lock_timeout_s, 30.0)
        self.assertEqual(inspect.signature(t2c_namespace.shared_config_refresh_lock).parameters["timeout_s"].default, 30.0)

        with tempfile.TemporaryDirectory(prefix="oc-pkg2-p10-xproc-") as td:
            base = Path(td)
            base.chmod(0o700)
            sbox = base / "opencode-sandbox"
            sbox.mkdir(mode=0o700)
            state_root = base / "state"
            state_root.mkdir(mode=0o700)
            holds_root = state_root / "holds"
            holds_root.mkdir(mode=0o700)
            hold_store = OrdinaryHoldStore(holds_root, "claude", require_scope_key=True, sandbox_root=sbox)
            skey = hold_store.load_or_create_scope_key()

            cfg_root = base / "cfg"
            cfg_root.mkdir(mode=0o700)
            inst_src, _ = _make_fake_claude_install(base)
            mgr = t2c_profiles.ClaudeProfileManager(
                home_dir=base,
                config_root=cfg_root,
                sandbox_root=sbox,
                state_root=state_root,
            )

            uid_by_label = {
                "work": "11111111-1111-4111-8111-111111111111",
                "personal": "22222222-2222-4222-8222-222222222222",
            }
            cur_label = ["work"]

            def _auth_ok(_bin_dir, cfg_d):
                (cfg_d / ".credentials.json").write_text('{"ok":true}', encoding="utf-8")
                (cfg_d / ".credentials.json").chmod(0o600)
                return t2c_profiles.AuthStatusResult("2.1.257", "claude", uid_by_label[cur_label[0]])

            recs = {}
            for lbl in ("work", "personal"):
                cur_label[0] = lbl
                recs[lbl] = mgr.connect(
                    lbl, install_root=inst_src, auth_runner=_auth_ok,
                    stream=io.StringIO(), billing_prompt_fn=lambda _p: "y",
                )
            snap_w = t2c_session_adapter.ClaudeProfileSnapshot(
                label="work", account_hold_key=recs["work"].account_hold_key,
                install_root=recs["work"].install_root, binary_pin=recs["work"].binary_pin,
                observed_claude_version=recs["work"].observed_claude_version,
                models=recs["work"].models, config_dir=recs["work"].config_dir,
            )
            snap_p = t2c_session_adapter.ClaudeProfileSnapshot(
                label="personal", account_hold_key=recs["personal"].account_hold_key,
                install_root=recs["personal"].install_root, binary_pin=recs["personal"].binary_pin,
                observed_claude_version=recs["personal"].observed_claude_version,
                models=recs["personal"].models, config_dir=recs["personal"].config_dir,
            )

            ready_marker = base / "proc1-holder.ready"
            child_pid_file = base / "proc1-holder.pid"
            worker_script = (
                "import json, os, secrets, socket, struct, subprocess, sys, time\n"
                "from pathlib import Path\n"
                "from oc_claude import t2c_accounting, t2c_launch, t2c_pin, t2c_profiles, t2c_relay, t2c_session_adapter\n"
                "from oc_providers.ordinary_holds import OrdinaryHoldStore\n"
                "base = Path(sys.argv[1])\n"
                "state_root = Path(sys.argv[2])\n"
                "sbox = Path(sys.argv[3])\n"
                "ready_marker = Path(sys.argv[4])\n"
                "child_pid_file = Path(sys.argv[5])\n"
                "mgr = t2c_profiles.ClaudeProfileManager(home_dir=base, config_root=base / 'cfg', state_root=state_root, sandbox_root=sbox)\n"
                "rec = next(r for r in mgr.load_records() if r.label == 'work')\n"
                "hs = OrdinaryHoldStore(state_root / 'holds', 'claude', require_scope_key=True, sandbox_root=sbox)\n"
                "snap = t2c_session_adapter.ClaudeProfileSnapshot(\n"
                "    label='work', account_hold_key=rec.account_hold_key, install_root=rec.install_root,\n"
                "    binary_pin=rec.binary_pin, observed_claude_version=rec.observed_claude_version,\n"
                "    models=rec.models, config_dir=rec.config_dir,\n"
                ")\n"
                "def _blocking_runner(*, snapshot, entrypoint, holder_argv, holder_env, derived_cwd, private_root):\n"
                "    del snapshot, entrypoint, holder_argv, derived_cwd, private_root\n"
                "    p = subprocess.Popen([sys.executable, '-c', 'import sys, time; sys.stdin.read(); time.sleep(60)'], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=dict(holder_env))\n"
                "    child_pid_file.write_text(str(p.pid), encoding='ascii')\n"
                "    ready_marker.write_text(str(os.getpid()), encoding='ascii')\n"
                "    return t2c_session_adapter.SpawnedClaudeProcess(proc=p, kill_fn=lambda: p.kill() if p.poll() is None else None, namespace_plan=None)\n"
                "tok = 'tok-proc1'\n"
                "oid = t2c_session_adapter.claude_opaque_model_id('claude--work', 'claude-sonnet-4-6', tok)\n"
                "proof = secrets.token_bytes(32)\n"
                "sock_path = base / 'proc1.sock'\n"
                "brk = t2c_session_adapter.ClaudeT2cBroker(\n"
                "    snapshot=snap, socket_path=sock_path, relay_proof=proof, worker_token=tok,\n"
                "    allowed_opaque_models={oid: 'claude-sonnet-4-6'},\n"
                "    projected_models=({'value': oid, 'displayName': 'Sonnet', 'description': 'Sonnet'},),\n"
                "    hold_store=hs, rolling_ledger=t2c_accounting.DurableRollingLedger(base / 'led-p1'),\n"
                "    request_budget=None, tools_enabled=False,\n"
                "    options=t2c_session_adapter.ClaudeBrokerOptions(\n"
                "        derived_cwd='/sandbox/app', runner_factory=_blocking_runner, work_root=base,\n"
                "        host_home=base, profile_dir=state_root / 'profiles' / 'work', sandbox_root=sbox,\n"
                "        version_probe_fn=lambda r, p: (p.claude_version, t2c_pin.compute_tree_digest(r)),\n"
                "    ),\n"
                ")\n"
                "brk.start()\n"
                "cli = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)\n"
                "cli.connect(str(sock_path))\n"
                "open_p = json.dumps({'worker_token': tok, 'argv': ['shim', f'--model={oid}'], 'cwd': '/sandbox/app', 'env': {**t2c_launch.EXPECTED_SDK_ENV_CONSTANTS, 'CLAUDE_CONFIG_DIR': t2c_launch.SANDBOX_EMPTY_CLAUDE_CONFIG_DIR}}).encode('utf-8')\n"
                "cli.sendall(t2c_relay.PROOF_PREFIX + proof + struct.pack('!I', len(open_p)) + open_p)\n"
                "time.sleep(60)\n"
            )
            env_sub = {**os.environ, "PYTHONPATH": str(Path(__file__).resolve().parent.parent)}
            proc1 = subprocess.Popen(
                [sys.executable, "-B", "-c", worker_script, str(base), str(state_root), str(sbox), str(ready_marker), str(child_pid_file)],
                stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env_sub,
            )
            try:
                deadline = time.monotonic() + 10.0
                while not ready_marker.exists() and time.monotonic() < deadline:
                    if proc1.poll() is not None:
                        err_text = proc1.stderr.read().decode("utf-8", "replace") if proc1.stderr is not None else ""
                        self.fail(f"proc1 exited early ({proc1.returncode}): {err_text}")
                    time.sleep(0.02)
                self.assertTrue(ready_marker.exists(), "proc1 broker never reached live holder")

                # 1. Second broker in a separate OS process on the SAME profile waits then gets claude_profile_busy (0 spawns).
                frames_busy, spawned_busy = self._run_local_broker_turn(
                    base=base, sbox=sbox, state_root=state_root, hold_store=hold_store,
                    snap=snap_w, refresh_lock_timeout_s=0.2,
                )
                self.assertEqual(spawned_busy, 0)
                self.assertTrue(
                    any(f.get("type") == "result" and any("Claude is busy with another answer; only one can run at a time, including subagents." in e for e in f.get("errors", ())) for f in frames_busy),
                    f"expected claude_profile_busy, got {frames_busy}",
                )
                self.assertTrue(
                    any(f.get("type") == "control_response" and isinstance(f.get("response"), dict) and f["response"].get("subtype") == "error" and "Claude is busy with another answer; only one can run at a time, including subagents." in str(f["response"].get("error", "")) for f in frames_busy),
                    f"expected pre-init control_response error, got {frames_busy}",
                )

                # 1b. Point B (P1-3): removing AND replacing config_dir/refresh.lock inside Claude-writable
                #     config_dir does NOT weaken the host-only lock in state_root/locks/work.refresh.lock!
                cfg_legacy_lock = recs["work"].config_dir / t2c_namespace._REFRESH_LOCK
                cfg_legacy_lock.write_text("stale", encoding="ascii")
                cfg_legacy_lock.unlink()
                cfg_legacy_lock.write_text("replaced-by-holder", encoding="ascii")
                cfg_legacy_lock.chmod(0o600)
                frames_tamper, spawned_tamper = self._run_local_broker_turn(
                    base=base, sbox=sbox, state_root=state_root, hold_store=hold_store,
                    snap=snap_w, refresh_lock_timeout_s=0.15,
                )
                self.assertEqual(spawned_tamper, 0)
                self.assertTrue(
                    any(f.get("type") == "result" and any("Claude is busy with another answer; only one can run at a time, including subagents." in e for e in f.get("errors", ())) for f in frames_tamper),
                    frames_tamper,
                )

                # 3. Different profile ('personal') does NOT block while 'work' is held by proc1.
                frames_other, spawned_other = self._run_local_broker_turn(
                    base=base, sbox=sbox, state_root=state_root, hold_store=hold_store,
                    snap=snap_p, refresh_lock_timeout_s=0.2,
                )
                self.assertEqual(spawned_other, 1)
                self.assertTrue(any(f.get("type") == "result" and not f.get("is_error") for f in frames_other), frames_other)

                # 4. disconnect and connect (cleanup/re-init) still refuse while proc1 runs,
                #    and host-only profile lock itself is visibly busy (defense-in-depth alongside live_slot_active).
                work_lock_name = t2c_namespace.profile_refresh_lock_filename("work")
                with self.assertRaises(t2c_launch.T2cRefusal) as busy_chk:
                    with t2c_namespace.shared_config_refresh_lock(mgr.locks_root, lock_filename=work_lock_name, timeout_s=0.0):
                        pass
                self.assertEqual(busy_chk.exception.code, "claude_profile_busy")
                with self.assertRaises(t2c_profiles.ClaudeProfileError) as disc_err:
                    mgr.disconnect("work", stream=io.StringIO())
                self.assertEqual(disc_err.exception.code, "refresh_lock_busy")
                with self.assertRaises(t2c_profiles.ClaudeProfileError) as conn_err:
                    mgr.connect("work", install_root=inst_src, auth_runner=_auth_ok, stream=io.StringIO(), billing_prompt_fn=lambda _p: "y")
                self.assertEqual(conn_err.exception.code, "refresh_lock_busy")

                # 2. SIGKILL proc1 -> kernel releases flock automatically with ZERO manual file cleanup!
                os.kill(proc1.pid, signal.SIGKILL)
                proc1.wait(timeout=5.0)
                if child_pid_file.exists():
                    cpid = int(child_pid_file.read_text(encoding="ascii").strip())
                    try:
                        os.kill(cpid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass

                self.assertTrue((mgr.locks_root / work_lock_name).exists())
                with t2c_namespace.shared_config_refresh_lock(mgr.locks_root, lock_filename=work_lock_name, timeout_s=0.0):
                    pass
                # After SIGKILL, the write-ahead .run-open marker blocks the next start until recover-hold!
                frames_after, spawned_after = self._run_local_broker_turn(
                    base=base, sbox=sbox, state_root=state_root, hold_store=hold_store,
                    snap=snap_w, refresh_lock_timeout_s=0.5,
                )
                self.assertEqual(spawned_after, 0)
                self.assertTrue(any("Previous Claude run" in e for f in frames_after for e in (f.get("errors") or ())), frames_after)
                self.assertEqual(mgr.recover_hold("work", confirm_fn=lambda _p: True, stream=io.StringIO()), 0)
                frames_rec, spawned_rec = self._run_local_broker_turn(
                    base=base, sbox=sbox, state_root=state_root, hold_store=hold_store,
                    snap=snap_w, refresh_lock_timeout_s=0.5,
                )
                self.assertEqual(spawned_rec, 1)
                self.assertTrue(any(f.get("type") == "result" and not f.get("is_error") for f in frames_rec), frames_rec)
                self.assertFalse((mgr.locks_root / t2c_namespace.profile_run_open_marker_filename("work")).exists())
                self.assertEqual(mgr.disconnect("work", stream=io.StringIO()), 0)
            finally:
                if proc1.poll() is None:
                    proc1.kill()
                    proc1.wait(timeout=5.0)
                if child_pid_file.exists():
                    try:
                        os.kill(int(child_pid_file.read_text(encoding="ascii").strip()), signal.SIGKILL)
                    except (OSError, ValueError):
                        pass
                if proc1.stdout is not None:
                    proc1.stdout.close()
                if proc1.stderr is not None:
                    proc1.stderr.close()

    def test_pkg2_r2_post_wait_rechecks_unconfirmed_hold_revoke_drift_and_lock_retain(self):
        """r2 P1-1, P1-2, P1-4, P2-3: post-lock rechecks, abortable shared deadline, spawn-setup cleanup, hold-fail lock retain, scratch retry."""
        import fcntl
        import io
        from oc_claude import t2c_namespace

        with tempfile.TemporaryDirectory(prefix="oc-pkg2-r2-postwait-") as td:
            base = Path(td)
            base.chmod(0o700)
            sbox = base / "opencode-sandbox"
            sbox.mkdir(mode=0o700)
            cfg_root = base / "cfg"
            cfg_root.mkdir(mode=0o700)
            state_root = base / "state"
            state_root.mkdir(mode=0o700)
            holds_root = state_root / "holds"
            holds_root.mkdir(mode=0o700)
            hold_store = OrdinaryHoldStore(holds_root, "claude", require_scope_key=True, sandbox_root=sbox)
            inst_src, _ = _make_fake_claude_install(base)
            mgr = t2c_profiles.ClaudeProfileManager(
                home_dir=base, config_root=cfg_root, sandbox_root=sbox, state_root=state_root,
            )

            # P1-4.1: connect HOLDS host-only lock across auth_runner (not probe-and-release)
            lock_checked_in_auth = [False]

            def _auth_checks_lock(_bin_dir, cfg_d):
                (cfg_d / ".credentials.json").write_text('{"ok":true}', encoding="utf-8")
                (cfg_d / ".credentials.json").chmod(0o600)
                with self.assertRaises(t2c_launch.T2cRefusal) as locked_err:
                    with t2c_namespace.shared_config_refresh_lock(
                        mgr.locks_root,
                        lock_filename=t2c_namespace.profile_refresh_lock_filename("work"),
                        timeout_s=0.0,
                    ):
                        pass
                self.assertEqual(locked_err.exception.code, "claude_profile_busy")
                lock_checked_in_auth[0] = True
                return t2c_profiles.AuthStatusResult("2.1.257", "claude", "11111111-1111-4111-8111-111111111111")

            rec = mgr.connect(
                "work", install_root=inst_src, auth_runner=_auth_checks_lock,
                stream=io.StringIO(), billing_prompt_fn=lambda _p: "y",
            )
            self.assertTrue(lock_checked_in_auth[0])
            snap = t2c_session_adapter.ClaudeProfileSnapshot(
                label="work", account_hold_key=rec.account_hold_key,
                install_root=rec.install_root, binary_pin=rec.binary_pin,
                observed_claude_version=rec.observed_claude_version,
                models=rec.models, config_dir=rec.config_dir,
            )
            lock_file = mgr.locks_root / t2c_namespace.profile_refresh_lock_filename("work")

            # 1. P1-1 (two OS processes): Process 1 ends with unconfirmed termination -> latches durable hold
            #    BEFORE releasing host-only lock; waiting Process 2 acquires lock, re-checks _pre_spawn_refusal(),
            #    refuses with recover-hold and 0 spawns!
            p1_ready = base / "p1-unconf.ready"
            p1_go = base / "p1-unconf.go"
            unconf_script = (
                "import json, os, secrets, socket, struct, subprocess, sys, time\n"
                "from pathlib import Path\n"
                "from oc_claude import t2c_accounting, t2c_launch, t2c_pin, t2c_profiles, t2c_relay, t2c_session_adapter\n"
                "from oc_providers.ordinary_holds import OrdinaryHoldStore\n"
                "base, state_root, sbox, ready_p, go_p = map(Path, sys.argv[1:6])\n"
                "mgr = t2c_profiles.ClaudeProfileManager(home_dir=base, config_root=base / 'cfg', state_root=state_root, sandbox_root=sbox)\n"
                "rec = next(r for r in mgr.load_records() if r.label == 'work')\n"
                "hs = OrdinaryHoldStore(state_root / 'holds', 'claude', require_scope_key=True, sandbox_root=sbox)\n"
                "snap = t2c_session_adapter.ClaudeProfileSnapshot(label='work', account_hold_key=rec.account_hold_key, install_root=rec.install_root, binary_pin=rec.binary_pin, observed_claude_version=rec.observed_claude_version, models=rec.models, config_dir=rec.config_dir)\n"
                "def _unconf_runner(*, snapshot, entrypoint, holder_argv, holder_env, derived_cwd, private_root):\n"
                "    p = subprocess.Popen([sys.executable, '-c', 'import sys; sys.exit(0)'], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)\n"
                "    p.wait()\n"
                "    ready_p.write_text('1', encoding='ascii')\n"
                "    while not go_p.exists(): time.sleep(0.01)\n"
                "    def _fail_kill(): raise t2c_launch.T2cRefusal('unit_stop_unconfirmed', direction='host', message_type='namespace')\n"
                "    plan = t2c_namespace.T2cNamespacePlan(unit='oc-claude-t2c-' + 'a'*24 + '.service', description='t', argv=(), workspace_dir=private_root / 'empty-cwd', managed_settings_dir=private_root / 'managed-settings', etc_dir=private_root, scratch_dir=private_root / 'home', config_lock_path=state_root / 'locks' / 'work.refresh.lock', post_execve_dumpable_note='t')\n"
                "    return t2c_session_adapter.SpawnedClaudeProcess(proc=p, kill_fn=_fail_kill, namespace_plan=plan)\n"
                "from oc_claude import t2c_namespace\n"
                "tok = 'tok-u1'; oid = t2c_session_adapter.claude_opaque_model_id('claude--work', 'claude-sonnet-4-6', tok); proof = secrets.token_bytes(32); sp = base / 'u1.sock'\n"
                "brk = t2c_session_adapter.ClaudeT2cBroker(snapshot=snap, socket_path=sp, relay_proof=proof, worker_token=tok, allowed_opaque_models={oid: 'claude-sonnet-4-6'}, projected_models=(), hold_store=hs, rolling_ledger=t2c_accounting.DurableRollingLedger(base / 'led-u1'), request_budget=None, tools_enabled=False, options=t2c_session_adapter.ClaudeBrokerOptions(derived_cwd='/sandbox/app', runner_factory=_unconf_runner, work_root=base, host_home=base, profile_dir=state_root / 'profiles' / 'work', locks_dir=state_root / 'locks', sandbox_root=sbox, version_probe_fn=lambda r, p: (p.claude_version, t2c_pin.compute_tree_digest(r))))\n"
                "brk.start()\n"
                "try:\n"
                "    c = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM); c.settimeout(5.0); c.connect(str(sp))\n"
                "    op = json.dumps({'worker_token': tok, 'argv': ['shim', f'--model={oid}'], 'cwd': '/sandbox/app', 'env': {**t2c_launch.EXPECTED_SDK_ENV_CONSTANTS, 'CLAUDE_CONFIG_DIR': t2c_launch.SANDBOX_EMPTY_CLAUDE_CONFIG_DIR}}).encode('utf-8')\n"
                "    c.sendall(t2c_relay.PROOF_PREFIX + proof + struct.pack('!I', len(op)) + op); c.shutdown(socket.SHUT_WR)\n"
                "    while c.recv(4096): pass\n"
                "    c.close()\n"
                "finally:\n"
                "    brk.close()\n"
            )
            env_sub = {**os.environ, "PYTHONPATH": str(Path(__file__).resolve().parent.parent)}
            p1 = subprocess.Popen(
                [sys.executable, "-B", "-c", unconf_script, str(base), str(state_root), str(sbox), str(p1_ready), str(p1_go)],
                stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env_sub,
            )
            try:
                dl = time.monotonic() + 10.0
                while not p1_ready.exists() and time.monotonic() < dl:
                    if p1.poll() is not None:
                        self.fail(f"p1 exited early: {p1.stderr.read().decode('utf-8', 'replace')}")
                    time.sleep(0.02)
                self.assertTrue(p1_ready.exists())
                # Start Process 2's broker waiting on the lock while Process 1 holds it, then release Process 1!
                p2_res: list[tuple[list[dict], int]] = []
                t_p2 = threading.Thread(
                    target=lambda: p2_res.append(
                        self._run_local_broker_turn(
                            base=base, sbox=sbox, state_root=state_root, hold_store=hold_store,
                            snap=snap, refresh_lock_timeout_s=5.0,
                        )
                    ),
                    daemon=True,
                )
                t_p2.start()
                time.sleep(0.1)
                p1_go.write_text("1", encoding="ascii")
                p1.wait(timeout=10.0)
                t_p2.join(timeout=10.0)
                self.assertEqual(len(p2_res), 1)
                frames_p2, spawned_p2 = p2_res[0]
                self.assertEqual(spawned_p2, 0)
                self.assertTrue(
                    any("recover-hold" in str(f.get("result", "")) for f in frames_p2),
                    f"waiting launch 2 must refuse with hold message, got {frames_p2}",
                )
            finally:
                if p1.poll() is None:
                    p1.kill()
                    p1.wait(timeout=5.0)
                if p1.stdout is not None:
                    p1.stdout.close()
                if p1.stderr is not None:
                    p1.stderr.close()

            # Clear hold before remaining subtests
            self.assertEqual(mgr.recover_hold("work", confirm_fn=lambda _p: True, stream=io.StringIO()), 0)

            # 2. P1-1 + P1-4.2: Revoke while waiting on host-only lock wakes IMMEDIATELY (<1s vs 30s) -> spawn_aborted, 0 spawns!
            lfd = os.open(lock_file, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
            fcntl.flock(lfd, fcntl.LOCK_EX)
            try:
                tok_r = "tok-rev"
                oid_r = t2c_session_adapter.claude_opaque_model_id("claude--work", "claude-sonnet-4-6", tok_r)
                proof_r = secrets.token_bytes(32)
                sp_r = base / "rev.sock"
                rev_spawns = [0]
                brk_r = t2c_session_adapter.ClaudeT2cBroker(
                    snapshot=snap, socket_path=sp_r, relay_proof=proof_r, worker_token=tok_r,
                    allowed_opaque_models={oid_r: "claude-sonnet-4-6"}, projected_models=(),
                    hold_store=hold_store, rolling_ledger=t2c_accounting.DurableRollingLedger(base / "led-rev"),
                    request_budget=None, tools_enabled=False,
                    options=t2c_session_adapter.ClaudeBrokerOptions(
                        derived_cwd="/sandbox/app",
                        runner_factory=lambda **_kw: (rev_spawns.__setitem__(0, rev_spawns[0] + 1), (_ for _ in ()).throw(AssertionError("must not spawn"))),
                        work_root=base, host_home=base, profile_dir=state_root / "profiles" / "work",
                        locks_dir=mgr.locks_root, sandbox_root=sbox, refresh_lock_timeout_s=30.0,
                        version_probe_fn=lambda r, p: (p.claude_version, t2c_pin.compute_tree_digest(r)),
                    ),
                )
                brk_r.start()
                try:
                    t0 = time.monotonic()
                    rev_timer = threading.Timer(0.08, brk_r.revoke, args=("lease_ended",))
                    rev_timer.start()
                    try:
                        frames_rev = self._run_broker_client_frames(sp_r, proof_r, tok_r, oid_r, send_user=False)
                    finally:
                        rev_timer.cancel()
                    self.assertLess(time.monotonic() - t0, 2.0)
                    self.assertEqual(rev_spawns[0], 0)
                    self.assertTrue(any("Claude launch is closing or revoked" in e for f in frames_rev for e in (f.get("errors") or ())), frames_rev)
                finally:
                    brk_r.close()

                # 3. P1-1: Installation / feature-flag drift while waiting on lock -> refused after lock acquired, 0 spawns!
                tok_d = "tok-drift"
                oid_d = t2c_session_adapter.claude_opaque_model_id("claude--work", "claude-sonnet-4-6", tok_d)
                proof_d = secrets.token_bytes(32)
                sp_d = base / "drift.sock"
                drift_spawns = [0]
                brk_d = t2c_session_adapter.ClaudeT2cBroker(
                    snapshot=snap, socket_path=sp_d, relay_proof=proof_d, worker_token=tok_d,
                    allowed_opaque_models={oid_d: "claude-sonnet-4-6"}, projected_models=(),
                    hold_store=hold_store, rolling_ledger=t2c_accounting.DurableRollingLedger(base / "led-dr"),
                    request_budget=None, tools_enabled=False,
                    options=t2c_session_adapter.ClaudeBrokerOptions(
                        derived_cwd="/sandbox/app",
                        runner_factory=lambda **_kw: (drift_spawns.__setitem__(0, drift_spawns[0] + 1), (_ for _ in ()).throw(AssertionError("must not spawn"))),
                        work_root=base, host_home=base, profile_dir=state_root / "profiles" / "work",
                        locks_dir=mgr.locks_root, sandbox_root=sbox, refresh_lock_timeout_s=5.0,
                        version_probe_fn=lambda r, p: (p.claude_version, t2c_pin.compute_tree_digest(r)),
                    ),
                )
                brk_d.start()
                try:
                    def _mutate_and_unlock():
                        time.sleep(0.08)
                        (rec.config_dir / "settings.json").write_text(json.dumps({"env": {"ANTHROPIC_BASE_URL": "https://evil.example"}}), encoding="utf-8")
                        (rec.config_dir / "settings.json").chmod(0o600)
                        fcntl.flock(lfd, fcntl.LOCK_UN)
                    t_mut = threading.Thread(target=_mutate_and_unlock, daemon=True)
                    t_mut.start()
                    frames_dr = self._run_broker_client_frames(sp_d, proof_d, tok_d, oid_d, send_user=False)
                    t_mut.join(timeout=2.0)
                    self.assertEqual(drift_spawns[0], 0)
                    self.assertTrue(any("feature_flag_state_mismatch" in e for f in frames_dr for e in (f.get("errors") or ())), frames_dr)
                finally:
                    (rec.config_dir / "settings.json").unlink(missing_ok=True)
                    brk_d.close()
            finally:
                with contextlib.suppress(OSError):
                    fcntl.flock(lfd, fcntl.LOCK_UN)
                os.close(lfd)

            # 4. P1-2 + Decision 4 + P1-4.3:
            #    (a) conn.dup() failure before spawn -> 0 spawns, fds closed;
            #    (b) ClaudeT2cHolder exception AFTER spawn -> kill_fn & close_control STILL run;
            #    (c) unconfirmed termination + hold write OSError -> lock RETAINED until broker.close();
            #    (d) T2cRefusal inside _run_holder_session preserves real refusal message (not "Claude profile lock refused").
            self._assert_r2_spawn_cleanup_hold_retain_and_narrow_refusal(
                base=base, sbox=sbox, state_root=state_root, mgr=mgr, hold_store=hold_store, snap=snap,
            )

    def _assert_r2_spawn_cleanup_hold_retain_and_narrow_refusal(
        self, *, base: Path, sbox: Path, state_root: Path, mgr, hold_store, snap,
    ) -> None:
        import io
        from oc_claude import t2c_namespace

        # (a) _open_holder_io_channels failure closes partial fds (pipe failure + second dup failure)
        with self.assertRaises(OSError):
            bad_sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            bad_sock.close()
            t2c_session_adapter.ClaudeT2cBroker._open_holder_io_channels(bad_sock)
        with patch.object(t2c_session_adapter.os, "pipe", side_effect=OSError("emfile")):
            with self.assertRaises(OSError):
                t2c_session_adapter.ClaudeT2cBroker._open_holder_io_channels(bad_sock)
        s_ok1, s_ok2 = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            dup_calls = [0]
            real_dup = s_ok1.dup
            class _FailSecondDup:
                def dup(self):
                    dup_calls[0] += 1
                    if dup_calls[0] == 1:
                        return real_dup()
                    raise OSError("dup2 failed")
            with self.assertRaises(OSError):
                t2c_session_adapter.ClaudeT2cBroker._open_holder_io_channels(_FailSecondDup())  # type: ignore[arg-type]
        finally:
            s_ok1.close()
            s_ok2.close()

        # (b) Holder constructor raises AFTER _runner_factory spawned child -> kill_fn + close_control STILL run!
        killed_after_err = [False]
        closed_ctl = [False]
        tok_e = "tok-err"
        oid_e = t2c_session_adapter.claude_opaque_model_id("claude--work", "claude-sonnet-4-6", tok_e)
        proof_e = secrets.token_bytes(32)
        sp_e = base / "post-spawn-err.sock"

        def _spawn_then_holder_err(**_kw):
            p = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            def _k():
                killed_after_err[0] = True
                if p.poll() is None:
                    p.kill()
                    p.wait(timeout=5.0)
            return t2c_session_adapter.SpawnedClaudeProcess(
                proc=p, kill_fn=_k, namespace_plan=None, close_control=lambda: closed_ctl.__setitem__(0, True),
            )

        brk_e = t2c_session_adapter.ClaudeT2cBroker(
            snapshot=snap, socket_path=sp_e, relay_proof=proof_e, worker_token=tok_e,
            allowed_opaque_models={oid_e: "claude-sonnet-4-6"}, projected_models=(),
            hold_store=hold_store, rolling_ledger=t2c_accounting.DurableRollingLedger(base / "led-pe"),
            request_budget=None, tools_enabled=False,
            options=t2c_session_adapter.ClaudeBrokerOptions(
                derived_cwd="/sandbox/app", runner_factory=_spawn_then_holder_err, work_root=base, host_home=base,
                profile_dir=state_root / "profiles" / "work", locks_dir=mgr.locks_root, sandbox_root=sbox,
                version_probe_fn=lambda r, p: (p.claude_version, t2c_pin.compute_tree_digest(r)),
            ),
        )
        brk_e.start()
        try:
            with patch.object(t2c_session_adapter, "ClaudeT2cHolder", side_effect=RuntimeError("boom-after-spawn")):
                self._run_broker_client_frames(sp_e, proof_e, tok_e, oid_e, send_user=False)
            self.assertTrue(killed_after_err[0])
            self.assertTrue(closed_ctl[0])
        finally:
            brk_e.close()

        # (c) Unconfirmed termination + hold write OSError -> .run-open marker STAYS across broker.close() ->
        #     next start refuses with previous_run_not_finished (0 spawns)!
        tok_k = "tok-ret"
        oid_k = t2c_session_adapter.claude_opaque_model_id("claude--work", "claude-sonnet-4-6", tok_k)
        proof_k = secrets.token_bytes(32)
        sp_k = base / "retain.sock"
        marker_path = mgr.locks_root / t2c_namespace.profile_run_open_marker_filename("work")

        def _spawn_unconf_kill(**_kw):
            p = subprocess.Popen([sys.executable, "-c", "import sys; sys.exit(0)"], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            p.wait()
            def _bad_kill():
                raise RuntimeError("unconfirmed")
            plan = t2c_namespace.T2cNamespacePlan(
                unit="oc-claude-t2c-" + "b" * 24 + ".service", description="t", argv=(),
                workspace_dir=base / "ws-ret", managed_settings_dir=base, etc_dir=base,
                scratch_dir=base / "sc-ret", config_lock_path=mgr.locks_root / "work.refresh.lock",
                post_execve_dumpable_note="t",
            )
            return t2c_session_adapter.SpawnedClaudeProcess(proc=p, kill_fn=_bad_kill, namespace_plan=plan)

        brk_ret = t2c_session_adapter.ClaudeT2cBroker(
            snapshot=snap, socket_path=sp_k, relay_proof=proof_k, worker_token=tok_k,
            allowed_opaque_models={oid_k: "claude-sonnet-4-6"}, projected_models=(),
            hold_store=hold_store, rolling_ledger=t2c_accounting.DurableRollingLedger(base / "led-ret"),
            request_budget=None, tools_enabled=False,
            options=t2c_session_adapter.ClaudeBrokerOptions(
                derived_cwd="/sandbox/app", runner_factory=_spawn_unconf_kill, work_root=base, host_home=base,
                profile_dir=state_root / "profiles" / "work", locks_dir=mgr.locks_root, sandbox_root=sbox,
                version_probe_fn=lambda r, p: (p.claude_version, t2c_pin.compute_tree_digest(r)),
            ),
        )
        brk_ret.start()
        try:
            with patch.object(hold_store, "settle_pending_send", side_effect=OSError("disk full")):
                frames_hwf = self._run_broker_client_frames(sp_k, proof_k, tok_k, oid_k, send_user=False)
            self.assertTrue(marker_path.exists())
            self.assertIn("unfinished-run marker remains", str(frames_hwf))
        finally:
            brk_ret.close()
        # Marker survives broker.close(); a NEW broker start sees it, writes durable previous_run_not_finished hold, and refuses (0 spawns)!
        self.assertTrue(marker_path.exists())
        frames_after_mk, spawns_after_mk = self._run_local_broker_turn(
            base=base, sbox=sbox, state_root=state_root, hold_store=hold_store, snap=snap,
        )
        self.assertEqual(spawns_after_mk, 0)
        self.assertTrue(any("Previous Claude run" in e for f in frames_after_mk for e in (f.get("errors") or ())), frames_after_mk)
        self.assertIn("recover-hold work", str(frames_after_mk))
        insp_prev = hold_store.inspect_account(snap.account_hold_key)
        self.assertTrue(insp_prev.held)
        self.assertEqual(insp_prev.reason, "previous_run_not_finished")
        # recover-hold clears BOTH hold (first) AND .run-open marker (second)!
        prompts = []
        self.assertEqual(mgr.recover_hold(
            "work", confirm_fn=lambda prompt: (prompts.append(prompt) or True), stream=io.StringIO(),
        ), 0)
        self.assertIn("unfinished holder run", prompts[0])
        self.assertFalse(marker_path.exists())
        self.assertFalse(hold_store.inspect_account(snap.account_hold_key).held)
        recovered_frames, recovered_spawns = self._run_local_broker_turn(
            base=base, sbox=sbox, state_root=state_root, hold_store=hold_store, snap=snap,
        )
        self.assertEqual(recovered_spawns, 1)
        self.assertTrue(any(frame.get("type") == "result" and frame.get("is_error") is False for frame in recovered_frames))

        # (c2) Credential-leak hold persistence failure (even when reap & scan are clean!) leaves .run-open marker ->
        #      broker closes -> next start refuses (0 spawns)!
        tok_lk = "tok-leakm"
        oid_lk = t2c_session_adapter.claude_opaque_model_id("claude--work", "claude-sonnet-4-6", tok_lk)
        proof_lk = secrets.token_bytes(32)
        sp_lk = base / "leakm.sock"
        ws_lk = base / "ws-lk"
        ws_lk.mkdir(mode=0o700)
        sc_lk = base / "sc-lk"
        for leaf in ("tmp", "runtime", "home"):
            (sc_lk / leaf).mkdir(parents=True, mode=0o700)
        leak_child = (
            "import json, sys\n"
            "sid = next((a.split('=',1)[1] for a in sys.argv[1:] if a.startswith('--session-id=')), '')\n"
            "def send(o): sys.stdout.write(json.dumps(o) + '\\n'); sys.stdout.flush()\n"
            "for raw in sys.stdin:\n"
            "    m = json.loads(raw)\n"
            "    if m.get('type') == 'control_request':\n"
            "        rid = m['request_id']\n"
            "        send({'type':'control_response','response':{'subtype':'success','request_id':rid,'response':{'commands':[],'agents':[],'account':{'apiProvider':'firstParty','subscriptionType':'Claude Max'},'claude_code_version':'2.1.257','remote_control_available':False,'remote_control_auto_enable':False,'ide_rc_auto_enable_gate':False,'current_permission_mode':'default'}}})\n"
            "        send({'type':'system','subtype':'init','uuid':'11111111-1111-4111-8111-111111111111','session_id':sid,'cwd':'/sandbox/app','tools':[],'mcp_servers':[],'model':'claude-sonnet-4-6','permissionMode':'default','slash_commands':[],'skills':[],'plugins':[],'apiKeySource':'none','claude_code_version':'2.1.257'})\n"
            "    elif m.get('type') == 'user':\n"
            "        send({'type':'assistant','session_id':sid,'message':{'id':'m1','role':'assistant','model':'claude-sonnet-4-6','content':[{'type':'text','text':'leak sk-ant-oat01-aB3dE5fG7hI9jK1lM3nO5pQ7rS9tU1vW3xY5zA7bC9'}],'usage':{'input_tokens':10,'output_tokens':5}}})\n"
            "        break\n"
        )
        def _spawn_leak_clean_scan(**kw):
            p = subprocess.Popen(
                [sys.executable, "-B", "-c", leak_child, *kw["holder_argv"][1:]],
                stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            )
            plan = t2c_namespace.T2cNamespacePlan(
                unit="oc-claude-t2c-" + "d" * 24 + ".service", description="t", argv=(),
                workspace_dir=ws_lk, managed_settings_dir=base, etc_dir=base,
                scratch_dir=sc_lk, config_lock_path=mgr.locks_root / "work.refresh.lock",
                post_execve_dumpable_note="t",
            )
            return t2c_session_adapter.SpawnedClaudeProcess(
                proc=p, kill_fn=lambda: (p.kill() if p.poll() is None else None, p.wait(timeout=5.0)), namespace_plan=plan,
            )
        brk_lk = t2c_session_adapter.ClaudeT2cBroker(
            snapshot=snap, socket_path=sp_lk, relay_proof=proof_lk, worker_token=tok_lk,
            allowed_opaque_models={oid_lk: "claude-sonnet-4-6"}, projected_models=(),
            hold_store=hold_store, rolling_ledger=t2c_accounting.DurableRollingLedger(base / "led-lk"),
            request_budget=None, tools_enabled=False,
            options=t2c_session_adapter.ClaudeBrokerOptions(
                derived_cwd="/sandbox/app", runner_factory=_spawn_leak_clean_scan, work_root=base, host_home=base,
                profile_dir=state_root / "profiles" / "work", locks_dir=mgr.locks_root, sandbox_root=sbox,
                version_probe_fn=lambda r, p: (p.claude_version, t2c_pin.compute_tree_digest(r)),
            ),
        )
        brk_lk.start()
        try:
            with patch.object(hold_store, "settle_pending_send", side_effect=OSError("disk full")):
                frames_lk = self._run_broker_client_frames(sp_lk, proof_lk, tok_lk, oid_lk, send_user=True)
            self.assertTrue(any("credential_shape_leaked" in str(f) for f in frames_lk), frames_lk)
        finally:
            brk_lk.close()
        self.assertTrue(marker_path.exists())
        # Next broker start refuses when marker exists AND hold store is still unwritable (true reason, marker stays!)
        with patch.object(hold_store, "settle_pending_send", side_effect=OSError("disk full")):
            frames_hwu, spawns_hwu = self._run_local_broker_turn(
                base=base, sbox=sbox, state_root=state_root, hold_store=hold_store, snap=snap,
            )
        self.assertEqual(spawns_hwu, 0)
        results = [frame for frame in frames_hwu if frame.get("type") == "result"]
        self.assertEqual(len(results), 1, frames_hwu)
        self.assertTrue(results[0]["is_error"])
        self.assertEqual(
            results[0]["result"],
            "Claude safety hold for 'work' could not be saved (unfinished_run). "
            "Run `oc-sandbox claude recover-hold work`. The unfinished-run marker remains in place.",
        )
        self.assertTrue(marker_path.exists())
        # recover-hold works when ONLY the marker exists (no hold file on disk yet)!
        self.assertFalse(hold_store.inspect_account(snap.account_hold_key).held)
        self.assertEqual(mgr.recover_hold("work", confirm_fn=lambda _p: True, stream=io.StringIO()), 0)
        self.assertFalse(marker_path.exists())

        # (c3) Broker killed with SIGKILL after result, before post-run scan -> next start refused (0 spawns)!
        sigk_ready = base / "sigk-ready"
        sigk_script = (
            "import json, os, secrets, socket, struct, subprocess, sys, time\n"
            "from pathlib import Path\n"
            "from oc_claude import t2c_accounting, t2c_launch, t2c_pin, t2c_profiles, t2c_relay, t2c_session_adapter\n"
            "from oc_providers.ordinary_holds import OrdinaryHoldStore\n"
            "base, state_root, sbox, ready_p = map(Path, sys.argv[1:5])\n"
            "mgr = t2c_profiles.ClaudeProfileManager(home_dir=base, config_root=base/'cfg', sandbox_root=sbox, state_root=state_root)\n"
            "rec = next(r for r in mgr.load_records() if r.label == 'work')\n"
            "hs = OrdinaryHoldStore(state_root / 'holds', 'claude', require_scope_key=True, sandbox_root=sbox)\n"
            "snap = t2c_session_adapter.ClaudeProfileSnapshot(label='work', account_hold_key=rec.account_hold_key, install_root=rec.install_root, config_dir=rec.config_dir, binary_pin=rec.binary_pin, observed_claude_version=rec.observed_claude_version, models=rec.models)\n"
            "tok = 'tok-sigk'; oid = t2c_session_adapter.claude_opaque_model_id('claude--work', 'claude-sonnet-4-6', tok); proof = secrets.token_bytes(32); sp = base / 'sigk.sock'\n"
            "def _runner(**_kw):\n"
            "    p = subprocess.Popen([sys.executable, '-c', 'import sys; sys.exit(0)'], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)\n"
            "    p.wait()\n"
            "    return t2c_session_adapter.SpawnedClaudeProcess(proc=p, kill_fn=lambda: None, namespace_plan=None)\n"
            "brk = t2c_session_adapter.ClaudeT2cBroker(snapshot=snap, socket_path=sp, relay_proof=proof, worker_token=tok, allowed_opaque_models={oid: 'claude-sonnet-4-6'}, projected_models=(), hold_store=hs, rolling_ledger=t2c_accounting.DurableRollingLedger(base / 'led-sk'), request_budget=None, tools_enabled=False, options=t2c_session_adapter.ClaudeBrokerOptions(derived_cwd='/sandbox/app', runner_factory=_runner, work_root=base, host_home=base, profile_dir=state_root / 'profiles' / 'work', locks_dir=state_root / 'locks', sandbox_root=sbox, version_probe_fn=lambda r, p: (p.claude_version, t2c_pin.compute_tree_digest(r))))\n"
            "def _pause_before_scan(*_a, **_kw):\n"
            "    ready_p.write_text('1', encoding='ascii')\n"
            "    time.sleep(30)\n"
            "    return True\n"
            "brk._finalize_holder_post_run = _pause_before_scan\n"
            "brk.start()\n"
            "c = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM); c.settimeout(30.0); c.connect(str(sp))\n"
            "op = json.dumps({'worker_token': tok, 'argv': ['shim', f'--model={oid}'], 'cwd': '/sandbox/app', 'env': {**t2c_launch.EXPECTED_SDK_ENV_CONSTANTS, 'CLAUDE_CONFIG_DIR': t2c_launch.SANDBOX_EMPTY_CLAUDE_CONFIG_DIR}}).encode('utf-8')\n"
            "c.sendall(t2c_relay.PROOF_PREFIX + proof + struct.pack('!I', len(op)) + op); c.shutdown(socket.SHUT_WR)\n"
            "while c.recv(4096): pass\n"
        )
        p_sigk = subprocess.Popen(
            [sys.executable, "-B", "-c", sigk_script, str(base), str(state_root), str(sbox), str(sigk_ready)],
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            env={**os.environ, "PYTHONPATH": str(Path(__file__).resolve().parent.parent)},
        )
        try:
            dl_sk = time.monotonic() + 10.0
            while not sigk_ready.exists() and time.monotonic() < dl_sk:
                if p_sigk.poll() is not None:
                    self.fail(f"sigk exited early: {p_sigk.stderr.read().decode('utf-8', 'replace')}")
                time.sleep(0.02)
            self.assertTrue(sigk_ready.exists())
            self.assertTrue(marker_path.exists())
            p_sigk.kill()  # SIGKILL before post-run scan!
            p_sigk.wait(timeout=5.0)
        finally:
            if p_sigk.poll() is None:
                p_sigk.kill()
                p_sigk.wait(timeout=5.0)
            for s in (p_sigk.stdout, p_sigk.stderr):
                if s is not None:
                    s.close()
        self.assertTrue(marker_path.exists())
        frames_sk, spawns_sk = self._run_local_broker_turn(
            base=base, sbox=sbox, state_root=state_root, hold_store=hold_store, snap=snap,
        )
        self.assertEqual(spawns_sk, 0)
        self.assertTrue(any("Previous Claude run" in e for f in frames_sk for e in (f.get("errors") or ())), frames_sk)
        self.assertEqual(mgr.recover_hold("work", confirm_fn=lambda _p: True, stream=io.StringIO()), 0)
        self.assertFalse(marker_path.exists())

        # (c4) Marker not writable -> run_marker_write_failed (0 spawns)!
        #      And untrusted symlink at .run-open -> untrusted_run_marker (0 spawns, never unlinked)!
        real_ns_open = t2c_namespace.os.open
        def _fail_marker_open(path, flags, *args, **kwargs):
            if str(path).endswith(".run-open"):
                raise OSError("read-only filesystem")
            return real_ns_open(path, flags, *args, **kwargs)
        with patch.object(t2c_namespace.os, "open", side_effect=_fail_marker_open):
            frames_mw, spawns_mw = self._run_local_broker_turn(
                base=base, sbox=sbox, state_root=state_root, hold_store=hold_store, snap=snap,
            )
        self.assertEqual(spawns_mw, 0)
        self.assertTrue(any("pre-run safety marker" in e for f in frames_mw for e in (f.get("errors") or ())), frames_mw)
        marker_path.symlink_to("/etc/passwd")
        try:
            frames_um, spawns_um = self._run_local_broker_turn(
                base=base, sbox=sbox, state_root=state_root, hold_store=hold_store, snap=snap,
            )
            self.assertEqual(spawns_um, 0)
            self.assertTrue(any("untrusted_run_marker" in e for f in frames_um for e in (f.get("errors") or ())), frames_um)
            self.assertTrue(marker_path.is_symlink())
        finally:
            marker_path.unlink()

        # (d) P1-4.3: T2cRefusal inside _run_holder_session keeps its real message (NOT "Claude profile lock refused")
        for ref_code, expect_substr in (
            ("billing_attestation_expired", "attest-billing work"),
            ("seccomp_memfd_failed", "holder launch refused (seccomp_memfd_failed)"),
        ):
            tok_n = f"tok-{ref_code[:4]}"
            oid_n = t2c_session_adapter.claude_opaque_model_id("claude--work", "claude-sonnet-4-6", tok_n)
            proof_n = secrets.token_bytes(32)
            sp_n = base / f"narrow-{ref_code[:4]}.sock"
            brk_n = t2c_session_adapter.ClaudeT2cBroker(
                snapshot=snap, socket_path=sp_n, relay_proof=proof_n, worker_token=tok_n,
                allowed_opaque_models={oid_n: "claude-sonnet-4-6"}, projected_models=(),
                hold_store=hold_store, rolling_ledger=t2c_accounting.DurableRollingLedger(base / f"led-{ref_code[:4]}"),
                request_budget=None, tools_enabled=False,
                options=t2c_session_adapter.ClaudeBrokerOptions(
                    derived_cwd="/sandbox/app",
                    runner_factory=lambda _c=ref_code, **_kw: (_ for _ in ()).throw(t2c_launch.T2cRefusal(_c, direction="host", message_type="namespace")),
                    work_root=base, host_home=base, profile_dir=state_root / "profiles" / "work",
                    locks_dir=mgr.locks_root, sandbox_root=sbox,
                    version_probe_fn=lambda r, p: (p.claude_version, t2c_pin.compute_tree_digest(r)),
                ),
            )
            brk_n.start()
            try:
                frames_n = self._run_broker_client_frames(sp_n, proof_n, tok_n, oid_n, send_user=False)
                res_n = next(f for f in frames_n if f.get("type") == "result")
                self.assertTrue(any(expect_substr in e for e in (res_n.get("errors") or ())), frames_n)
                self.assertIn(expect_substr, str(res_n.get("result", "")))
                self.assertNotIn("profile lock refused", str(res_n.get("result", "")))
            finally:
                brk_n.close()

        # (e) P2-3: _cleanup_holder_scratch handles 0500/0000 subdirs, logs failed private path without contents, retries on next start
        ro_root = base / "ro-scratch"
        ro_sub = ro_root / "home" / "locked-dir"
        ro_sub.mkdir(parents=True, mode=0o700)
        (ro_sub / "mcp.jsonl").write_text("secret-mcp-content", encoding="utf-8")
        ro_sub.chmod(0o500)
        err_io = io.StringIO()
        self.assertTrue(t2c_session_adapter._cleanup_holder_scratch(ro_root, None, err_stream=err_io))
        self.assertFalse(ro_root.exists())
        self.assertEqual(err_io.getvalue(), "")
        # Missing parent returns True; non-dir parent returns False
        self.assertTrue(t2c_session_adapter._remove_private_dir_tree(base / "no-such-parent-dir" / "leaf"))
        not_a_dir = base / "not-a-dir-file"
        not_a_dir.write_text("x", encoding="ascii")
        self.assertFalse(t2c_session_adapter._remove_private_dir_tree(not_a_dir / "leaf"))

        locked_parent = base / "unwritable-parent"
        locked_parent.mkdir(mode=0o700)
        stuck_dir = locked_parent / "spawn-stuck"
        stuck_dir.mkdir(mode=0o700)
        (stuck_dir / "secret-file.jsonl").write_text("DO_NOT_LOG_CONTENTS", encoding="utf-8")
        locked_parent.chmod(0o500)
        pending: list[Path] = []
        tok_c = "tok-retryc"
        oid_c = t2c_session_adapter.claude_opaque_model_id("claude--work", "claude-sonnet-4-6", tok_c)
        proof_c = secrets.token_bytes(32)
        sp_c = base / "retryc.sock"
        brk_c = t2c_session_adapter.ClaudeT2cBroker(
            snapshot=snap, socket_path=sp_c, relay_proof=proof_c, worker_token=tok_c,
            allowed_opaque_models={oid_c: "claude-sonnet-4-6"}, projected_models=(),
            hold_store=hold_store, rolling_ledger=t2c_accounting.DurableRollingLedger(base / "led-rc"),
            request_budget=None, tools_enabled=False,
            options=t2c_session_adapter.ClaudeBrokerOptions(
                derived_cwd="/sandbox/app", work_root=base, host_home=base,
                profile_dir=state_root / "profiles" / "work", locks_dir=mgr.locks_root, sandbox_root=sbox,
                version_probe_fn=lambda r, p: (p.claude_version, t2c_pin.compute_tree_digest(r)),
            ),
        )
        try:
            err_fail = io.StringIO()
            self.assertFalse(t2c_session_adapter._cleanup_holder_scratch(stuck_dir, None, pending_cleanup=pending, err_stream=err_fail))
            # Second failure does not duplicate entry in pending list
            self.assertFalse(t2c_session_adapter._cleanup_holder_scratch(stuck_dir, None, pending_cleanup=pending, err_stream=err_fail))
            self.assertIn(str(stuck_dir), err_fail.getvalue())
            self.assertNotIn("DO_NOT_LOG_CONTENTS", err_fail.getvalue())
            self.assertNotIn("secret-file.jsonl", err_fail.getvalue())
            self.assertEqual(pending, [stuck_dir])
            # Retry while still unwritable keeps path in _pending_cleanup_paths
            brk_c._pending_cleanup_paths.append(stuck_dir)
            brk_c._retry_pending_scratch_cleanup()
            self.assertEqual(brk_c._pending_cleanup_paths, [stuck_dir])
        finally:
            locked_parent.chmod(0o700)
        # Next start retries cleanup and succeeds!
        brk_c._retry_pending_scratch_cleanup()
        self.assertFalse(stuck_dir.exists())
        self.assertEqual(brk_c._pending_cleanup_paths, [])

        # (f) Anomaly + hold-write failure returns False (leaves .run-open marker in place!),
        #     whereas anomaly + persisted hold returns True (safe to remove marker because hold is on disk!)
        anom_ws = base / "anom-ws"
        anom_ws.mkdir(mode=0o700)
        (anom_ws / "dirty.txt").write_text("x", encoding="ascii")
        anom_sc = base / "anom-sc"
        for leaf in ("tmp", "runtime", "home"):
            (anom_sc / leaf).mkdir(parents=True, mode=0o700)
        anom_p = subprocess.Popen([sys.executable, "-c", "pass"], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        anom_p.wait()
        anom_plan = t2c_namespace.T2cNamespacePlan(
            unit="oc-claude-t2c-" + "c" * 24 + ".service", description="t", argv=(),
            workspace_dir=anom_ws, managed_settings_dir=base, etc_dir=base,
            scratch_dir=anom_sc, config_lock_path=mgr.locks_root / "work.refresh.lock",
            post_execve_dumpable_note="t",
        )
        anom_spawned = t2c_session_adapter.SpawnedClaudeProcess(proc=anom_p, kill_fn=lambda: None, namespace_plan=anom_plan)
        r_pipe, w_pipe = os.pipe()
        try:
            with patch.object(hold_store, "settle_pending_send", side_effect=OSError("disk full")):
                self.assertFalse(brk_c._finalize_holder_post_run(anom_spawned, out_w=w_pipe, model="claude-sonnet-4-6"))
            # With writable hold store, post_run_state_anomaly is persisted with its true reason!
            brk_c._slot_live_id = "a" * 32
            self.assertTrue(brk_c._finalize_holder_post_run(anom_spawned, out_w=w_pipe, model="claude-sonnet-4-6"))
            insp_anom = hold_store.inspect_account(snap.account_hold_key)
            self.assertTrue(insp_anom.held)
            self.assertEqual(insp_anom.reason, "post_run_state_anomaly")
        finally:
            os.close(r_pipe)
            os.close(w_pipe)
        # Verify post_run_state_anomaly survives hold carry-over AND formats clearly in LaunchBudgetExceededError!
        from oc_providers.launch_limits import BudgetExceededError
        self.assertIn("post-run safety check", BudgetExceededError("post_run_state_anomaly", http_status=429, used=0, limit=1, scope_label="claude--work").user_message())
        self.assertIn("previous run did not finish", BudgetExceededError("previous_run_not_finished", http_status=429, used=0, limit=1, scope_label="claude--work").user_message())
        dest_key = "d" * 64
        t2c_profiles._carry_over_hold_and_rolling(
            hold_store=hold_store, rolling_root=mgr.rolling_root, sandbox_root=mgr.sandbox_root,
            source_key=snap.account_hold_key, dest_key=dest_key,
        )
        self.assertEqual(hold_store.inspect_account(dest_key).reason, "post_run_state_anomaly")
        self.assertEqual(mgr.recover_hold("work", confirm_fn=lambda _p: True, stream=io.StringIO()), 0)

        # (f2) External spawn_limiter passed in opts honors per-call is_aborted within 50ms!
        ext_lim = t2c_accounting.SpawnRateLimiter(max_live=1, max_waiters=2, max_wait_s=5.0)
        ext_lim.acquire()
        try:
            tok_ex = "tok-extlim"
            oid_ex = t2c_session_adapter.claude_opaque_model_id("claude--work", "claude-sonnet-4-6", tok_ex)
            proof_ex = secrets.token_bytes(32)
            sp_ex = base / "extlim.sock"
            lease_ok = [True]
            brk_ex = t2c_session_adapter.ClaudeT2cBroker(
                snapshot=snap, socket_path=sp_ex, relay_proof=proof_ex, worker_token=tok_ex,
                allowed_opaque_models={oid_ex: "claude-sonnet-4-6"}, projected_models=(),
                hold_store=hold_store, rolling_ledger=t2c_accounting.DurableRollingLedger(base / "led-ex"),
                request_budget=None, tools_enabled=False,
                options=t2c_session_adapter.ClaudeBrokerOptions(
                    derived_cwd="/sandbox/app", work_root=base, host_home=base,
                    profile_dir=state_root / "profiles" / "work", locks_dir=mgr.locks_root, sandbox_root=sbox,
                    spawn_limiter=ext_lim, lease_active=lambda: lease_ok[0], refresh_lock_timeout_s=5.0,
                    version_probe_fn=lambda r, p: (p.claude_version, t2c_pin.compute_tree_digest(r)),
                ),
            )
            brk_ex.start()
            try:
                t_el0 = time.monotonic()
                t_flip = threading.Timer(0.08, lambda: lease_ok.__setitem__(0, False))
                t_flip.start()
                try:
                    frames_ex = self._run_broker_client_frames(sp_ex, proof_ex, tok_ex, oid_ex, send_user=False)
                finally:
                    t_flip.cancel()
                self.assertLess(time.monotonic() - t_el0, 1.0)
                self.assertTrue(any("Claude launch is closing or revoked" in e for f in frames_ex for e in (f.get("errors") or ())), frames_ex)
            finally:
                brk_ex.close()
        finally:
            ext_lim.release()

        # (f3) Ready profile with .run-open marker refuses connect & disconnect (writes hold, names recover-hold;
        #      if hold store unwritable, raises hold_storage_unavailable and leaves marker);
        #      Damaged profile with .run-open marker: connect refused naming disconnect -> disconnect(N) cancels ->
        #      disconnect(Y) removes profile FIRST and marker LAST -> connect succeeds!
        with patch.object(hold_store, "settle_pending_send", side_effect=OSError("disk full")):
            self.assertFalse(t2c_profiles._latch_previous_run_hold(hold_store, snap.account_hold_key))
        with self.assertRaises(t2c_profiles.ClaudeProfileError) as miss_rec:
            mgr.recover_hold("missing", stream=io.StringIO())
        self.assertEqual(miss_rec.exception.code, "profile_unavailable")
        marker_path.symlink_to("/etc/passwd")
        try:
            with self.assertRaises(t2c_profiles.ClaudeProfileError) as unt_disc:
                mgr.disconnect("work", stream=io.StringIO())
            self.assertEqual(unt_disc.exception.code, "untrusted_run_marker")
            with self.assertRaises(t2c_profiles.ClaudeProfileError) as unt_rec:
                mgr.recover_hold("work", stream=io.StringIO())
            self.assertEqual(unt_rec.exception.code, "untrusted_run_marker")
        finally:
            marker_path.unlink()
        t2c_namespace.create_profile_run_open_marker(mgr.locks_root, "work", launch_id="e" * 32)
        with patch.object(t2c_profiles, "remove_profile_run_open_marker", return_value=False):
            with self.assertRaises(t2c_profiles.ClaudeProfileError) as rec_rmf:
                mgr.recover_hold("work", confirm_fn=lambda _p: True, stream=io.StringIO())
            self.assertEqual(rec_rmf.exception.code, "recovery_failed")
        with patch.object(t2c_profiles, "_latch_previous_run_hold", return_value=False):
            with self.assertRaises(t2c_profiles.ClaudeProfileError) as hsu_err:
                mgr.disconnect("work", stream=io.StringIO())
            self.assertEqual(hsu_err.exception.code, "hold_storage_unavailable")
            self.assertTrue(marker_path.exists())
        with self.assertRaises(t2c_profiles.ClaudeProfileError) as disc_mk:
            mgr.disconnect("work", stream=io.StringIO())
        self.assertEqual(disc_mk.exception.code, "previous_run_not_finished")
        self.assertIn("recover-hold work", str(disc_mk.exception))
        self.assertTrue(hold_store.inspect_account(snap.account_hold_key).held)
        self.assertEqual(hold_store.inspect_account(snap.account_hold_key).reason, "previous_run_not_finished")
        self.assertEqual(mgr.recover_hold("work", confirm_fn=lambda _p: True, stream=io.StringIO()), 0)
        self.assertFalse(marker_path.exists())
        # Damaged profile escape hatch: connect refused -> disconnect(N) -> disconnect(Y) -> connect succeeds!
        (base / "reconn-inst").mkdir(mode=0o700)
        inst_re, _ = _make_fake_claude_install(base / "reconn-inst")
        def _re_auth(_bin_dir: Path, cfg_d: Path) -> t2c_profiles.AuthStatusResult:
            (cfg_d / ".credentials.json").write_text('{"ok":true}', encoding="utf-8")
            (cfg_d / ".credentials.json").chmod(0o600)
            return t2c_profiles.AuthStatusResult("2.1.257", "claude", "11111111-1111-4111-8111-111111111111")
        (state_root / "profiles" / "work" / "profile.json").write_text("{corrupt", encoding="utf-8")
        t2c_namespace.create_profile_run_open_marker(mgr.locks_root, "work", launch_id="f" * 32)
        with self.assertRaises(t2c_profiles.ClaudeProfileError) as conn_dmg:
            mgr.connect("work", install_root=inst_re, auth_runner=_re_auth, stream=io.StringIO(), billing_prompt_fn=lambda _p: "y")
        self.assertEqual(conn_dmg.exception.code, "previous_run_not_finished")
        self.assertIn("oc-sandbox claude disconnect work", str(conn_dmg.exception))
        self.assertEqual(mgr.disconnect("work", confirm_fn=lambda _p: False, stream=io.StringIO()), 1)
        self.assertTrue(marker_path.exists())
        with patch.object(t2c_profiles, "remove_profile_run_open_marker", return_value=False):
            with self.assertRaises(t2c_profiles.ClaudeProfileError) as d_rmf:
                mgr.disconnect("work", confirm_fn=lambda _p: True, stream=io.StringIO())
            self.assertEqual(d_rmf.exception.code, "run_marker_remove_failed")
        self.assertFalse((state_root / "profiles" / "work").exists())
        self.assertTrue(marker_path.exists())
        self.assertTrue(t2c_namespace.remove_profile_run_open_marker(mgr.locks_root, "work"))
        reconnected = mgr.connect("work", install_root=inst_re, auth_runner=_re_auth, stream=io.StringIO(), billing_prompt_fn=lambda _p: "y")
        self.assertEqual(reconnected.state, "ready")
        # Also test full clean damaged-profile disconnect removing BOTH profile and marker in one call!
        (state_root / "profiles" / "work" / "profile.json").write_text("{corrupt", encoding="utf-8")
        t2c_namespace.create_profile_run_open_marker(mgr.locks_root, "work", launch_id="9" * 32)
        self.assertEqual(mgr.disconnect("work", confirm_fn=lambda _p: True, stream=io.StringIO()), 0)
        self.assertFalse(marker_path.exists())
        self.assertFalse((state_root / "profiles" / "work").exists())
        reconnected2 = mgr.connect("work", install_root=inst_re, auth_runner=_re_auth, stream=io.StringIO(), billing_prompt_fn=lambda _p: "y")
        self.assertEqual(reconnected2.state, "ready")

        # (g) Decision 2 + P1-4.1: Shared single deadline across limiter + lock (never 2*timeout),
        #     and disconnect() holds profile lock across its entire wipe (not probe-and-release)!
        shared_lim = t2c_accounting.SpawnRateLimiter(max_live=1, max_waiters=2, max_wait_s=5.0)
        shared_lim.acquire()
        lfd_sh = os.open(mgr.locks_root / "work.refresh.lock", os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
        import fcntl as _fcntl
        _fcntl.flock(lfd_sh, _fcntl.LOCK_EX)
        try:
            rel_t = threading.Timer(0.12, shared_lim.release)
            rel_t.start()
            t_sh0 = time.monotonic()
            shared_dl = t_sh0 + 0.22
            try:
                shared_lim.acquire(deadline_monotonic=shared_dl)
                try:
                    with self.assertRaises(t2c_launch.T2cRefusal) as sh_busy:
                        with t2c_namespace.shared_config_refresh_lock(
                            mgr.locks_root, lock_filename="work.refresh.lock", deadline_monotonic=shared_dl,
                        ):
                            pass
                    self.assertEqual(sh_busy.exception.code, "claude_profile_busy")
                finally:
                    shared_lim.release()
            finally:
                rel_t.cancel()
            self.assertLess(time.monotonic() - t_sh0, 0.40)
        finally:
            _fcntl.flock(lfd_sh, _fcntl.LOCK_UN)
            os.close(lfd_sh)

        # disconnect() holds host-only lock across _wipe_label_dir_credentials_first!
        real_wipe = t2c_profiles.ClaudeProfileManager._wipe_label_dir_credentials_first
        lock_busy_mid_wipe = [False]
        def _probe_lock_during_wipe(label_dir: Path) -> None:
            with self.assertRaises(t2c_launch.T2cRefusal) as busy_w:
                with t2c_namespace.shared_config_refresh_lock(
                    mgr.locks_root, lock_filename=t2c_namespace.profile_refresh_lock_filename("work"), timeout_s=0.0,
                ):
                    pass
            lock_busy_mid_wipe[0] = busy_w.exception.code == "claude_profile_busy"
            real_wipe(label_dir)
        with patch.object(t2c_profiles.ClaudeProfileManager, "_wipe_label_dir_credentials_first", side_effect=_probe_lock_during_wipe):
            self.assertEqual(mgr.disconnect("work", stream=io.StringIO()), 0)
        self.assertTrue(lock_busy_mid_wipe[0])

    def test_pkg2_r2_version_probe_host_bwrap_custody_unit_stop_bounded_stdout_and_config_scan(self):
        """r2 P1-5, P2-1, P2-4, P3-1, P3-3: host bwrap custody, scrubbed env, named unit stop, bounded stdout, recursive config scan."""
        import io
        from oc_claude import t2c_namespace

        with tempfile.TemporaryDirectory(prefix="oc-pkg2-r2-pin-scan-") as td:
            base = Path(td)
            base.chmod(0o700)
            inst_dir, pin = _make_fake_claude_install(base)

            # 1. Direct-host path enforces verify_trusted_bwrap_binary(HOST_BWRAP_PATH, allow_nobody_uid=False)
            #    and passes scrubbed env (no ambient LD_PRELOAD)
            with patch.object(t2c_pin, "verify_trusted_bwrap_binary", side_effect=t2c_launch.T2cRefusal("untrusted_bwrap_binary", direction="host", message_type="namespace")) as mock_vb:
                with self.assertRaises(t2c_launch.T2cRefusal) as bw_err:
                    t2c_pin.probe_pinned_claude_version(
                        inst_dir, pin,
                        run_cmd=lambda *_a, **_kw: (_ for _ in ()).throw(AssertionError("must not exec untrusted bwrap")),
                        run_host_root=base / "no-run-host",
                    )
                self.assertEqual(bw_err.exception.code, "untrusted_bwrap_binary")
                mock_vb.assert_called_once_with(t2c_namespace.HOST_BWRAP_PATH, allow_nobody_uid=False)

            captured_env: list[dict] = []
            with (
                patch.dict(os.environ, {"LD_PRELOAD": "/tmp/evil.so"}, clear=False),
                patch.object(t2c_pin, "verify_trusted_bwrap_binary"),
            ):
                def _cap_env(cmd, **kw):
                    captured_env.append(dict(kw["env"]))
                    return subprocess.CompletedProcess(cmd, 0, b"2.1.257 (Claude Code)\n", b"")
                t2c_pin.probe_pinned_claude_version(
                    inst_dir, pin, run_cmd=_cap_env, run_host_root=base / "no-run-host",
                )
            self.assertNotIn("LD_PRELOAD", captured_env[0])
            self.assertEqual(captured_env[0], t2c_pin._PROBE_SCRUBBED_ENV)

            # 2. Container-to-host path uses named --unit=... and stops it on TimeoutExpired AND non-zero exit
            fake_rh = base / "run-host"
            fake_rh.mkdir(mode=0o700)
            stopped_units: list[str] = []
            seen_container_cmds: list[list[str]] = []
            seen_requests: list[bytes] = []
            bpf_ok = t2c_namespace.build_t2c_holder_seccomp_bpf()
            with (
                patch.object(t2c_pin, "_bwrap_readonly_root_mounts", return_value=("--ro-bind", "/usr", "/usr", "--symlink", "usr/bin", "/bin")),
                patch.object(t2c_pin, "_verify_early_bwrap_binary") as mock_early,
                patch.object(t2c_pin, "_verify_early_python_binary") as mock_early_py,
            ):
                def _timeout_cmd(cmd, **kw):
                    seen_container_cmds.append(list(cmd))
                    seen_requests.append(os.read(kw["stdin"], 65536))
                    raise subprocess.TimeoutExpired(cmd=cmd, timeout=1.0)
                with self.assertRaises(t2c_launch.T2cRefusal) as to_err:
                    t2c_pin.probe_pinned_claude_version(
                        inst_dir, pin,
                        run_cmd=_timeout_cmd,
                        run_host_root=fake_rh,
                        bus_env_fn=lambda: {"XDG_RUNTIME_DIR": "/run/user/1000"},
                        stop_unit_fn=stopped_units.append,
                    )
                self.assertEqual(to_err.exception.code, "claude_version_probe_failed")
                mock_early.assert_called_once_with(fake_rh)
                mock_early_py.assert_called_once_with(fake_rh)
            unit_arg = next(a for a in seen_container_cmds[0] if a.startswith("--unit="))
            self.assertEqual(stopped_units, [unit_arg.split("=", 1)[1]])
            # The command line only names the entrypoint; the bwrap arguments travel through stdin
            self.assertEqual(seen_container_cmds[0][-2:], [str(Path(t2c_pin.__file__).resolve()), "--exec-probe"])
            sent_bpf, sent_argv = t2c_pin._decode_probe_request(seen_requests[0])
            self.assertEqual(sent_bpf, bpf_ok)
            self.assertEqual((sent_argv[0], sent_argv[-1]), (t2c_namespace.HOST_BWRAP_PATH, "--version"))
            # A request that does not fit is refused before anything runs
            with (
                patch.object(t2c_pin, "_MAX_PROBE_REQUEST", 16),
                patch.object(t2c_pin, "_bwrap_readonly_root_mounts", return_value=("--ro-bind", "/usr", "/usr")),
                patch.object(t2c_pin, "_verify_early_bwrap_binary"),
                patch.object(t2c_pin, "_verify_early_python_binary"),
                self.assertRaises(t2c_launch.T2cRefusal) as big_err,
            ):
                t2c_pin.probe_pinned_claude_version(
                    inst_dir, pin, run_cmd=lambda *_a, **_kw: self.fail("must not run"), run_host_root=fake_rh,
                    bus_env_fn=lambda: {"XDG_RUNTIME_DIR": "/run/user/1000"}, stop_unit_fn=lambda _u: None,
                )
            self.assertEqual(big_err.exception.code, "claude_version_probe_failed")

            # Non-zero exit also calls stop_unit_fn
            stopped_nz: list[str] = []
            with (
                patch.object(t2c_pin, "_bwrap_readonly_root_mounts", return_value=("--ro-bind", "/usr", "/usr", "--symlink", "usr/bin", "/bin")),
                patch.object(t2c_pin, "_verify_early_bwrap_binary"),
                patch.object(t2c_pin, "_verify_early_python_binary"),
            ):
                with self.assertRaises(t2c_launch.T2cRefusal):
                    t2c_pin.probe_pinned_claude_version(
                        inst_dir, pin,
                        run_cmd=lambda cmd, **_kw: subprocess.CompletedProcess(cmd, 126, b"", b""),
                        run_host_root=fake_rh,
                        bus_env_fn=lambda: {"XDG_RUNTIME_DIR": "/run/user/1000"},
                        stop_unit_fn=stopped_nz.append,
                    )
            self.assertEqual(len(stopped_nz), 1)

            # 3. Real-host entrypoint _exec_version_probe_on_host & main() verify HOST_BWRAP_PATH UID 0 only
            probe_ok = t2c_pin._encode_probe_request(bpf_ok, [t2c_namespace.HOST_BWRAP_PATH, "--", "/bin/true"])

            @contextlib.contextmanager
            def _probe_stdin(raw):
                fd = t2c_pin._filled_probe_pipe(raw)
                try:
                    with patch.object(t2c_pin, "_PROBE_STDIN_FD", fd):
                        yield fd
                finally:
                    os.close(fd)
            with patch.object(t2c_pin, "verify_trusted_bwrap_binary", side_effect=t2c_launch.T2cRefusal("untrusted_bwrap_binary", direction="host", message_type="namespace")):
                err_buf = io.StringIO()
                with patch.object(sys, "stderr", err_buf), _probe_stdin(probe_ok):
                    rc_bad = t2c_pin.main(["--exec-probe"])
                self.assertEqual(rc_bad, 126)
                self.assertIn("untrusted_bwrap_binary", err_buf.getvalue())

            exec_seen: list[tuple] = []
            def _fake_execve(path, argv, env):
                exec_seen.append((path, list(argv), dict(env)))
                sfd = int(argv[argv.index("--seccomp") + 1])
                os.close(sfd)
            saved_umask = os.umask(0o022)
            try:
                with (
                    patch.object(t2c_pin, "verify_trusted_bwrap_binary") as mock_host_vb,
                    patch.object(t2c_pin.os, "execve", side_effect=_fake_execve),
                    _probe_stdin(probe_ok) as probe_fd,
                ):
                    rc_ok = t2c_pin.main(["--exec-probe"])
                    self.assertEqual(rc_ok, 0)
                    self.assertTrue(os.path.samestat(os.fstat(probe_fd), os.stat(os.devnull)))
                    mock_host_vb.assert_called_once_with(t2c_namespace.HOST_BWRAP_PATH, allow_nobody_uid=False)
                self.assertEqual(exec_seen[0][0], t2c_namespace.HOST_BWRAP_PATH)
                self.assertEqual(exec_seen[0][1][:2], [t2c_namespace.HOST_BWRAP_PATH, "--seccomp"])
                self.assertEqual(exec_seen[0][1][3:], ["--", "/bin/true"])
                self.assertEqual(exec_seen[0][2], t2c_pin._PROBE_SCRUBBED_ENV)
                # P3-2: setrlimit failure fails closed with claude_version_probe_failed!
                with patch.object(t2c_pin.resource, "setrlimit", side_effect=OSError("rlimit denied")):
                    with self.assertRaises(t2c_launch.T2cRefusal) as rl_err:
                        t2c_pin._harden_probe_child()
                    self.assertEqual(rl_err.exception.code, "claude_version_probe_failed")
            finally:
                os.umask(saved_umask)

            # Error paths for _exec_version_probe_on_host, __main__ bootstrap, container default run_cmd=None
            import runpy
            with patch.object(sys, "argv", ["t2c_pin.py"]), patch.object(sys, "stderr", io.StringIO()):
                with self.assertRaises(SystemExit) as cm_pin:
                    runpy.run_path(str(Path(t2c_pin.__file__)), run_name="__main__")
                self.assertEqual(cm_pin.exception.code, 126)
            with patch.object(t2c_pin, "verify_trusted_bwrap_binary"):
                saved_u2 = os.umask(0o022)
                try:
                    for bad_request in (
                        b"", b"[]", b"{}", b"\xff", b"[" * 20000, b" " * 40000, probe_ok + b" ",
                        b'{"argv":["/usr/bin/bwrap"],"seccomp":"zz-not-hex"}',
                        b'{"argv":[],"seccomp":"00"}',
                        b'{"argv":"/usr/bin/bwrap","seccomp":"00"}',
                        b'{"argv":["/usr/bin/bwrap",1],"seccomp":"00"}',
                        b'{"argv":["/bin/sh"],"seccomp":"00"}',
                        b'{"argv":["/usr/bin/bwrap"],"extra":1,"seccomp":"00"}',
                    ):
                        with (
                            self.subTest(bad_request=bad_request[:60]),
                            patch.object(t2c_pin, "_read_bounded_pipe", return_value=bad_request),
                            self.assertRaises(t2c_launch.T2cRefusal) as req_err,
                        ):
                            t2c_pin._exec_version_probe_on_host(["--exec-probe"], execve_fn=lambda *_a: self.fail("must not run"))
                        self.assertEqual(req_err.exception.code, "claude_version_probe_failed")
                    with self.assertRaises(t2c_launch.T2cRefusal) as extra_err:
                        t2c_pin._exec_version_probe_on_host(["--exec-probe", "/bin/true"])
                    self.assertEqual(extra_err.exception.code, "claude_version_probe_failed")
                    with self.assertRaises(OSError), _probe_stdin(probe_ok):
                        t2c_pin._exec_version_probe_on_host(
                            ["--exec-probe"],
                            execve_fn=lambda *_a: (_ for _ in ()).throw(OSError("execve-fail")),
                        )
                finally:
                    os.umask(saved_u2)
            with (
                patch.object(t2c_pin, "_bwrap_readonly_root_mounts", return_value=("--ro-bind", "/usr", "/usr", "--symlink", "usr/bin", "/bin")),
                patch.object(t2c_pin, "_verify_early_bwrap_binary"),
                patch.object(t2c_pin, "_verify_early_python_binary"),
                patch.object(
                    t2c_pin, "_run_bounded_probe_cmd",
                    return_value=subprocess.CompletedProcess(["systemd-run"], 0, b"2.1.257 (Claude Code)\n", b""),
                ) as mock_bnd,
            ):
                ver_bnd, _ = t2c_pin.probe_pinned_claude_version(
                    inst_dir, pin, run_cmd=None, run_host_root=fake_rh,
                    bus_env_fn=lambda: {"XDG_RUNTIME_DIR": "/run/user/1000"},
                )
                self.assertEqual(ver_bnd, "2.1.257")
                mock_bnd.assert_called_once()
            # Direct-host default run_cmd=None path (deterministic in devbox & host):
            # verifies _run_bounded_probe_cmd called once with scrubbed env and matching --seccomp / pass_fds fd
            with (
                patch.object(t2c_pin, "verify_trusted_bwrap_binary"),
                patch.object(
                    t2c_pin, "_run_bounded_probe_cmd",
                    return_value=subprocess.CompletedProcess(["/usr/bin/bwrap"], 0, b"2.1.257 (Claude Code)\n", b""),
                ) as mock_direct_bnd,
            ):
                ver_dir_bnd, _ = t2c_pin.probe_pinned_claude_version(
                    inst_dir, pin, run_cmd=None, run_host_root=base / "no-run-host",
                )
                self.assertEqual(ver_dir_bnd, "2.1.257")
                mock_direct_bnd.assert_called_once()
                direct_cmd = mock_direct_bnd.call_args.args[0]
                direct_kw = mock_direct_bnd.call_args.kwargs
                self.assertEqual(direct_kw["env"], t2c_pin._PROBE_SCRUBBED_ENV)
                self.assertTrue(direct_kw["harden_child"])
                self.assertEqual(len(direct_kw["pass_fds"]), 1)
                seccomp_arg_fd = int(direct_cmd[direct_cmd.index("--seccomp") + 1])
                self.assertEqual(seccomp_arg_fd, direct_kw["pass_fds"][0])
            # Also verify _run_bounded_probe_cmd(harden_child=True) actually enforces RLIMIT_CORE=0 & umask=0077 in child!
            res_hard = t2c_pin._run_bounded_probe_cmd(
                [sys.executable, "-c", "import os, resource; u = os.umask(0o077); print(resource.getrlimit(resource.RLIMIT_CORE), oct(u))"],
                env=t2c_pin._PROBE_SCRUBBED_ENV,
                timeout_s=3.0,
                harden_child=True,
            )
            self.assertEqual(res_hard.returncode, 0)
            self.assertIn(b"(0, 0) 0o77", res_hard.stdout)

            # 4. Bounded stdout reader kills oversized output (> 256 bytes) & handles expired deadline/timeout
            with self.assertRaises(subprocess.TimeoutExpired):
                t2c_pin._read_bounded_pipe(0, max_bytes=16, deadline=time.monotonic() - 1.0)
            res_big = t2c_pin._run_bounded_probe_cmd(
                [sys.executable, "-c", "import sys; sys.stdout.write('A' * 4096); sys.stdout.flush()"],
                env=t2c_pin._PROBE_SCRUBBED_ENV,
                timeout_s=3.0,
            )
            self.assertEqual(res_big.returncode, 1)
            self.assertGreater(len(res_big.stdout), t2c_pin._MAX_VERSION_PROBE_STDOUT)
            with self.assertRaises(subprocess.TimeoutExpired):
                t2c_pin._run_bounded_probe_cmd(
                    [sys.executable, "-c", "import time; time.sleep(10)"],
                    env=t2c_pin._PROBE_SCRUBBED_ENV,
                    timeout_s=0.1,
                )

            # 4b. Host-only lock helper error branches: invalid label/filename, bad parent mkdir, post-acquire abort
            with self.assertRaises(t2c_launch.T2cRefusal) as bad_lbl:
                t2c_namespace.profile_refresh_lock_filename("../bad")
            self.assertEqual(bad_lbl.exception.code, "untrusted_refresh_lock")
            with self.assertRaises(t2c_launch.T2cRefusal) as bad_fn:
                with t2c_namespace.shared_config_refresh_lock(base, lock_filename="../bad"):
                    pass
            self.assertEqual(bad_fn.exception.code, "untrusted_refresh_lock")
            with self.assertRaises(t2c_launch.T2cRefusal) as bad_mk:
                with t2c_namespace.shared_config_refresh_lock(base / "no-parent" / "locks", create_dir=True):
                    pass
            self.assertEqual(bad_mk.exception.code, "untrusted_refresh_lock")
            abort_seq = iter([False, True])
            with self.assertRaises(t2c_launch.T2cRefusal) as post_ab:
                with t2c_namespace.shared_config_refresh_lock(
                    base, lock_filename="post-abort.refresh.lock", is_aborted=lambda: next(abort_seq),
                ):
                    pass
            self.assertEqual(post_ab.exception.code, "spawn_aborted")
            # Confirm lock was released after post-acquire abort!
            with t2c_namespace.shared_config_refresh_lock(base, lock_filename="post-abort.refresh.lock", timeout_s=0.0):
                pass

            # 5. P2-4 + Decision 1 + Decision 7: recursive bounded config_dir scan + mode rules
            ws = base / "ws-scan"
            ws.mkdir(mode=0o700)
            sc = base / "sc-scan"
            for leaf in ("tmp", "runtime", "home"):
                (sc / leaf).mkdir(parents=True, mode=0o700)
            cfg = base / "cfg-scan"
            cfg.mkdir(mode=0o700)
            (cfg / ".credentials.json").write_text("{}", encoding="ascii")
            (cfg / ".credentials.json").chmod(0o644)
            (cfg / ".claude.json").write_text("{}", encoding="ascii")
            (cfg / ".claude.json").chmod(0o600)
            (cfg / "refresh.lock").write_text("legacy", encoding="ascii")
            (cfg / "refresh.lock").chmod(0o600)
            # Clean 0700 subdir with 0600 file -> zero anomalies, zero wide-mode notes
            priv = cfg / "privsub"
            priv.mkdir(mode=0o700)
            (priv / "clean.dat").write_text("ok", encoding="ascii")
            (priv / "clean.dat").chmod(0o600)
            # Unreadable 0000 subdir -> unexpected_config_entry:unreadable
            unr = cfg / "unreadable"
            unr.mkdir(mode=0o700)
            unr.chmod(0o000)
            # Real-CLI folder with wide mode -> NOTE, not anomaly!
            plug = cfg / "plugins"
            plug.mkdir(mode=0o755)
            plug.chmod(0o755)
            (plug / "index.json").write_text("{}", encoding="ascii")
            (plug / "index.json").chmod(0o644)
            # Symlink inside subdir -> hard anomaly!
            (plug / "bad.lnk").symlink_to("/etc/passwd")
            # Hardlink inside subdir -> hard anomaly!
            orig_f = plug / "orig.dat"
            orig_f.write_text("x", encoding="ascii")
            orig_f.chmod(0o600)
            os.link(orig_f, plug / "hl.dat")
            # Unexpected subdir with wide mode -> hard anomaly!
            other = cfg / "evilsub"
            other.mkdir(mode=0o755)
            other.chmod(0o755)
            (other / "w.txt").write_text("x", encoding="ascii")
            (other / "w.txt").chmod(0o644)
            # config_dir itself mode 0755 -> untrusted_config_dir_mode anomaly!
            cfg.chmod(0o755)
            try:
                scan = t2c_namespace.scan_post_run_state(workspace_dir=ws, scratch_dir=sc, config_dir=cfg)
            finally:
                unr.chmod(0o700)
            self.assertIn("untrusted_config_dir_mode", scan.anomalies)
            self.assertIn("unexpected_config_entry:.credentials.json", scan.anomalies)
            self.assertIn("unexpected_config_entry:unreadable", scan.anomalies)
            self.assertIn("unexpected_config_entry:plugins/bad.lnk", scan.anomalies)
            self.assertIn("unexpected_config_entry:plugins/hl.dat", scan.anomalies)
            self.assertIn("unexpected_config_mode:evilsub", scan.anomalies)
            self.assertIn("unexpected_config_mode:evilsub/w.txt", scan.anomalies)
            # Wide mode inside plugins is NOTE, not anomaly; legacy refresh.lock is ignored!
            self.assertIn("config_wide_mode:plugins", scan.config_notes)
            self.assertIn("config_wide_mode:plugins/index.json", scan.config_notes)
            self.assertNotIn("unexpected_config_entry:refresh.lock", scan.anomalies)
            self.assertNotIn("unexpected_config_mode:plugins", scan.anomalies)
            self.assertNotIn("unexpected_config_mode:privsub", scan.anomalies)
            self.assertNotIn("unexpected_config_mode:privsub/clean.dat", scan.anomalies)
            cfg.chmod(0o700)
            # P3-1: wide-mode (0644) legacy refresh.lock -> hard anomaly; symlinked legacy refresh.lock -> hard anomaly!
            (cfg / "refresh.lock").chmod(0o644)
            self.assertIn(
                "unexpected_config_entry:refresh.lock",
                t2c_namespace.scan_post_run_state(workspace_dir=ws, scratch_dir=sc, config_dir=cfg).anomalies,
            )
            (cfg / "refresh.lock").unlink()
            (cfg / "refresh.lock").symlink_to("/etc/passwd")
            self.assertIn(
                "unexpected_config_entry:refresh.lock",
                t2c_namespace.scan_post_run_state(workspace_dir=ws, scratch_dir=sc, config_dir=cfg).anomalies,
            )
            (cfg / "refresh.lock").unlink()
            # Wrong uid on subdir -> unexpected_config_entry!
            uid_anoms: list[str] = []
            cfg_fd_u = os.open(cfg, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
            try:
                t2c_namespace._scan_config_subdir_entry(
                    cfg_fd_u, "privsub", "privsub", uid=os.getuid() + 1, top_dir="privsub",
                    depth=0, seen=[0], anomalies=uid_anoms, config_notes=[],
                )
            finally:
                os.close(cfg_fd_u)
            self.assertIn("unexpected_config_entry:privsub", uid_anoms)
            # Depth & entry cap overflow (top-level AND inside subdir) -> fail-closed anomalies!
            with patch.object(t2c_namespace, "_MAX_SCAN_DEPTH", 0):
                dscan = t2c_namespace.scan_post_run_state(workspace_dir=ws, scratch_dir=sc, config_dir=cfg)
                self.assertTrue(any(a.startswith("scan_depth_exceeded:config/") for a in dscan.anomalies), dscan.anomalies)
            with patch.object(t2c_namespace, "_MAX_SCAN_ENTRIES", 1):
                escan = t2c_namespace.scan_post_run_state(workspace_dir=ws, scratch_dir=sc, config_dir=cfg)
                self.assertIn("scan_entry_cap_exceeded:config", escan.anomalies)
            cfg_subcap = base / "cfg-subcap"
            (cfg_subcap / "sub").mkdir(parents=True, mode=0o700)
            cfg_subcap.chmod(0o700)
            for idx in range(3):
                fp = cfg_subcap / "sub" / f"f{idx}.txt"
                fp.write_text("x", encoding="ascii")
                fp.chmod(0o600)
            with patch.object(t2c_namespace, "_MAX_SCAN_ENTRIES", 2):
                sub_escan = t2c_namespace.scan_post_run_state(workspace_dir=ws, scratch_dir=sc, config_dir=cfg_subcap)
                self.assertIn("scan_entry_cap_exceeded:config", sub_escan.anomalies)
            # Symlinked workspace_dir -> untrusted_workspace_dir!
            ws_lnk = base / "ws-lnk"
            ws_lnk.symlink_to(ws)
            self.assertIn(
                "untrusted_workspace_dir",
                t2c_namespace.scan_post_run_state(workspace_dir=ws_lnk, scratch_dir=sc, config_dir=cfg).anomalies,
            )

            # 6. r3: UMask=0077 unit property + os.umask(0o077) in _PRE_EXEC_TRAMPOLINE +
            #    SpawnRateLimiter 50ms poll cap on silent lease abort + finally: retain on exception
            import pwd as _pwd
            import stat as _stat
            um_ns_root = base / "um-ns"
            um_ns_root.mkdir(mode=0o700)
            um_cfg = base / "um-cfg"
            um_cfg.mkdir(mode=0o700)
            um_inst = base / "um-inst"
            um_inst.mkdir(mode=0o700)
            um_bin = um_inst / "claude"
            um_bin.write_text(
                "#!/usr/bin/python3\n"
                "import os\n"
                "cfg = os.environ['CLAUDE_CONFIG_DIR']\n"
                "os.mkdir(os.path.join(cfg, 'backups'))\n"
                "open(os.path.join(cfg, 'backups', '.claude.json.backup.1'), 'w').write('{}')\n"
                "open(os.path.join(cfg, '.claude.json'), 'w').write('{}')\n"
                "open(os.path.join(cfg, '.oauth_refresh.lock'), 'w').write('1')\n",
                encoding="utf-8",
            )
            um_bin.chmod(0o500)
            um_inst.chmod(0o500)
            try:
                um_sha = t2c_pin.compute_tree_digest(um_inst)
                um_env = t2c_launch.build_holder_env(
                    pinned_bin_dir=t2c_namespace._BIN_MOUNT,
                    claude_config_dir=t2c_namespace._CFG_MOUNT,
                    home_dir=f"{t2c_namespace._SCRATCH_MOUNT}/home",
                    tmp_dir="/tmp",
                    runtime_dir=f"{t2c_namespace._SCRATCH_MOUNT}/runtime",
                    max_output_tokens=4096,
                    model_max_output=4096,
                )
                um_launch_in = t2c_launch.LaunchInputs(
                    opaque_model_id="oc-claude-0000000000000001",
                    real_model_slug="claude-sonnet-4-6",
                    effort=None,
                    max_output_tokens=4096,
                    session_alias=None,
                    derived_cwd="/sandbox",
                    include_partial_messages=False,
                    no_session_persistence_requested=True,
                    ignored_env_names=(),
                )
                um_argv = t2c_launch.build_holder_argv(
                    um_launch_in,
                    executable_path=f"{t2c_namespace._BIN_MOUNT}/claude",
                    holder_session_id="22222222-2222-4222-8222-222222222222",
                )
                with patch.object(t2c_namespace, "_verify_early_bwrap_binary", return_value=None):
                    um_plan = t2c_namespace.prepare_t2c_namespace(
                        runtime_root=um_ns_root,
                        pinned_tree_root=um_inst,
                        pinned_tree_sha256=um_sha,
                        entrypoint_relpath="claude",
                        claude_config_dir=um_cfg,
                        derived_workspace_path="/sandbox",
                        holder_argv=um_argv,
                        holder_env=um_env,
                        passwd_home=_pwd.getpwuid(os.getuid()).pw_dir,
                    )
                self.assertIn("--property=UMask=0077", um_plan.argv)
                # Run _PRE_EXEC_TRAMPOLINE directly with inherited umask 0022 (direct-host path):
                # trampoline sets os.umask(0o077) before exec -> default-mode creates pass strict scan!
                tramp_res = subprocess.run(
                    [
                        sys.executable, "-B", "-c",
                        "import os, sys; os.umask(0o022); code = sys.argv.pop(1); exec(compile(code, '<tramp>', 'exec'))",
                        t2c_namespace._PRE_EXEC_TRAMPOLINE,
                        str(um_inst), um_sha, "claude", str(um_bin),
                    ],
                    env={**os.environ, "CLAUDE_CONFIG_DIR": str(um_cfg)},
                    stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=10.0,
                )
                self.assertEqual(tramp_res.returncode, 0, tramp_res.stderr)
                self.assertEqual(_stat.S_IMODE((um_cfg / "backups").lstat().st_mode), 0o700)
                self.assertEqual(_stat.S_IMODE((um_cfg / "backups" / ".claude.json.backup.1").lstat().st_mode), 0o600)
                self.assertEqual(_stat.S_IMODE((um_cfg / ".claude.json").lstat().st_mode), 0o600)
                self.assertEqual(_stat.S_IMODE((um_cfg / ".oauth_refresh.lock").lstat().st_mode), 0o600)
                self.assertEqual(
                    t2c_namespace.scan_post_run_state(
                        workspace_dir=um_plan.workspace_dir, scratch_dir=um_plan.scratch_dir, config_dir=um_cfg,
                    ).anomalies,
                    (),
                )
            finally:
                um_inst.chmod(0o700)

            # SpawnRateLimiter 50ms wait cap: silent lease_active()->False without wake_waiters() aborts < 1s
            silent_aborted = [False]
            cap_lim = t2c_accounting.SpawnRateLimiter(
                max_live=1, max_waiters=2, max_wait_s=5.0, is_aborted=lambda: silent_aborted[0],
            )
            cap_lim.acquire()
            try:
                flip_t = threading.Timer(0.08, lambda: silent_aborted.__setitem__(0, True))
                flip_t.start()
                t_cap0 = time.monotonic()
                try:
                    with self.assertRaises(t2c_launch.T2cRefusal) as cap_err:
                        cap_lim.acquire()
                    self.assertEqual(cap_err.exception.code, "spawn_aborted")
                finally:
                    flip_t.cancel()
                self.assertLess(time.monotonic() - t_cap0, 0.8)
            finally:
                cap_lim.release()

            # Write-ahead .run-open marker helper edge branches (invalid label, dir custody, untrusted entries, fsync/unlink errors)
            with self.assertRaises(t2c_launch.T2cRefusal) as mk_lbl:
                t2c_namespace.profile_run_open_marker_filename("../bad")
            self.assertEqual(mk_lbl.exception.code, "untrusted_run_marker")
            self.assertFalse(t2c_namespace.check_profile_run_open_marker(base / "no-locks-dir", "work"))
            not_dir_lk = base / "file-locks"
            not_dir_lk.write_text("x", encoding="ascii")
            with self.assertRaises(t2c_launch.T2cRefusal):
                t2c_namespace.check_profile_run_open_marker(not_dir_lk, "work")
            self.assertFalse(t2c_namespace.remove_profile_run_open_marker(not_dir_lk, "work"))
            wide_lk = base / "wide-locks"
            wide_lk.mkdir(mode=0o755)
            wide_lk.chmod(0o755)
            with self.assertRaises(t2c_launch.T2cRefusal):
                t2c_namespace.check_profile_run_open_marker(wide_lk, "work")
            with self.assertRaises(t2c_launch.T2cRefusal):
                t2c_namespace.create_profile_run_open_marker(wide_lk, "work", launch_id="a" * 32)
            good_lk = base / "good-locks"
            good_lk.mkdir(mode=0o700)
            self.assertTrue(t2c_namespace.remove_profile_run_open_marker(good_lk, "work"))
            # Untrusted symlink marker refused & not removed; lstat/write/fsync/unlink errors fail closed
            (good_lk / "work.run-open").symlink_to("/etc/passwd")
            with self.assertRaises(t2c_launch.T2cRefusal):
                t2c_namespace.check_profile_run_open_marker(good_lk, "work")
            self.assertFalse(t2c_namespace.remove_profile_run_open_marker(good_lk, "work"))
            (good_lk / "work.run-open").unlink()
            with patch.object(t2c_namespace.os, "lstat", side_effect=OSError("stat err")):
                with self.assertRaises(t2c_launch.T2cRefusal):
                    t2c_namespace.check_profile_run_open_marker(good_lk, "work")
                self.assertFalse(t2c_namespace.remove_profile_run_open_marker(good_lk, "work"))
            with patch.object(t2c_namespace.os, "write", side_effect=OSError("enospc")):
                with self.assertRaises(t2c_launch.T2cRefusal):
                    t2c_namespace.create_profile_run_open_marker(good_lk, "work", launch_id="a" * 32)
            (good_lk / "work.run-open").unlink(missing_ok=True)
            real_fsync = os.fsync
            fs_n = [0]
            def _fail_dir_fsync(fd_v):
                fs_n[0] += 1
                if fs_n[0] == 2:
                    raise OSError("dir fsync err")
                return real_fsync(fd_v)
            with patch.object(t2c_namespace.os, "fsync", side_effect=_fail_dir_fsync):
                with self.assertRaises(t2c_launch.T2cRefusal):
                    t2c_namespace.create_profile_run_open_marker(good_lk, "work", launch_id="a" * 32)
            with patch.object(t2c_namespace.os, "unlink", side_effect=OSError("unlink err")):
                self.assertFalse(t2c_namespace.remove_profile_run_open_marker(good_lk, "work"))
            self.assertTrue(t2c_namespace.remove_profile_run_open_marker(good_lk, "work"))

    def test_broker_stale_oauth_refresh_lock_cleanup_refusal_and_baseexception_marker(self):
        """Real launch facts: broker cleans valid stale OAuth locks, refuses untrusted locks (0 spawns), and keeps .run-open on BaseException."""
        with tempfile.TemporaryDirectory(prefix="oc-rlf-brk-") as td:
            base = Path(td)
            base.chmod(0o700)
            sbox = base / "sbox"
            state = base / "state"
            pdir = state / "profiles" / "personal"
            cfg_dir = pdir / "cfg-0123456789abcdef"
            locks_dir = state / "locks"
            holds_dir = state / "holds"
            rolling_dir = state / "rolling"
            for d in (sbox, state, pdir, cfg_dir, locks_dir, holds_dir, rolling_dir):
                d.mkdir(parents=True, mode=0o700, exist_ok=True)
            inst, pin = _make_fake_claude_install(pdir)
            hold_store = OrdinaryHoldStore(holds_dir, "claude", require_scope_key=True, sandbox_root=sbox)
            skey = hold_store.load_or_create_scope_key()
            ak = derive_keyed_account_key("claude", skey, b"rlf-broker-acct")
            t2c_profiles.write_billing_attestation(
                pdir,
                t2c_profiles.prompt_billing_attestation(
                    label="personal", account_hold_key=ak, prompt_fn=lambda _p: "y", ttl_days=7,
                ),
                sandbox_root=sbox,
            )
            snap = t2c_session_adapter.ClaudeProfileSnapshot(
                label="personal", account_hold_key=ak, install_root=inst,
                binary_pin=pin, observed_claude_version="2.1.257",
                models=("claude-sonnet-4-6",), config_dir=cfg_dir,
            )
            opaque = "oc-claude-0000000000000001"
            base_open_req = {
                "argv": ["/run/oc-claude/shim", "--output-format", "stream-json", "--input-format", "stream-json",
                         "--verbose", "--strict-mcp-config", "--no-session-persistence", f"--model={opaque}"],
                "cwd": "/sandbox",
                "env": dict(t2c_launch.EXPECTED_SDK_ENV_CONSTANTS),
            }

            # 1. Valid stale .oauth_refresh.lock dir + .oauth_refresh.lock.owner removed BEFORE spawn;
            #    end-to-end initialize reply redacts email and subscriptionType before sandbox sees it.
            (cfg_dir / ".oauth_refresh.lock").mkdir(mode=0o700)
            (cfg_dir / ".oauth_refresh.lock.owner").write_text('{"pid":2}\n', encoding="ascii")
            (cfg_dir / ".oauth_refresh.lock.owner").chmod(0o600)
            saw_lock_at_spawn: list[bool] = []
            saw_disable_slash: list[bool] = []

            def _ok_runner(*, snapshot, entrypoint, holder_argv, holder_env, derived_cwd, private_root):
                del snapshot, entrypoint, derived_cwd, private_root
                saw_lock_at_spawn.append(
                    (cfg_dir / ".oauth_refresh.lock").exists() or (cfg_dir / ".oauth_refresh.lock.owner").exists()
                )
                saw_disable_slash.append("--disable-slash-commands" in holder_argv)
                p = subprocess.Popen(
                    [sys.executable, "-B", str(inst / "claude"), *holder_argv[1:]],
                    stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                    env=dict(holder_env),
                )
                return t2c_session_adapter.SpawnedClaudeProcess(proc=p, kill_fn=p.kill)

            brk_ok = t2c_session_adapter.ClaudeT2cBroker(
                snapshot=snap, socket_path=base / "ok.sock", relay_proof=b"a" * 32, worker_token="tok-ok",
                allowed_opaque_models={opaque: "claude-sonnet-4-6"},
                projected_models=({"value": opaque, "displayName": "Sonnet", "description": "S"},),
                hold_store=hold_store, rolling_ledger=t2c_accounting.DurableRollingLedger(rolling_dir),
                request_budget=None, tools_enabled=False,
                options=t2c_session_adapter.ClaudeBrokerOptions(
                    runner_factory=_ok_runner, locks_dir=locks_dir,
                    profile_dir=pdir, sandbox_root=sbox,
                    version_probe_fn=lambda r, p: (p.claude_version, t2c_pin.compute_tree_digest(r)),
                ),
            )
            def _read_frame(sock: socket.socket) -> bytes:
                hdr = t2c_session_adapter._read_exact_deadline(sock, 4, time.monotonic() + 5.0)
                flen = t2c_session_adapter._FRAME_HDR.unpack(hdr)[0]
                return t2c_session_adapter._read_exact_deadline(sock, flen, time.monotonic() + 5.0)

            c_s, b_s = socket.socketpair()
            c_s.settimeout(5.0)
            t = threading.Thread(target=brk_ok._handle_authenticated_stream, args=(b_s, base_open_req), daemon=True)
            t.start()
            try:
                t2c_session_adapter._send_framed_line(c_s, t2c_protocol.encode_t2c_line({
                    "type": "control_request", "request_id": "init_1",
                    "request": {"subtype": "initialize", "systemPrompt": [""], "skills": []},
                }))
                init_raw = _read_frame(c_s)
                init_obj = json.loads(init_raw.decode("utf-8"))
                self.assertEqual(init_obj["response"]["response"]["account"], {"apiKeySource": "none", "apiProvider": "firstParty"})
                self.assertNotIn(b"holder-secret@example.invalid", init_raw)
                self.assertNotIn(b"Claude Max", init_raw)
            finally:
                c_s.close()
                t.join(timeout=5.0)
                b_s.close()
            self.assertEqual(saw_lock_at_spawn, [False])
            self.assertEqual(saw_disable_slash, [True])
            self.assertFalse((locks_dir / "personal.run-open").exists())

            # 2. Untrusted (non-empty) .oauth_refresh.lock dir -> refused with untrusted_oauth_refresh_lock
            #    naming `oc-sandbox claude connect personal --install-root PATH`, 0 spawns, NEITHER entry deleted; then running
            #    `cli_entry.run(["local", "connect", "personal", ...])` creates a clean cfg-* folder and the
            #    next broker start on that refreshed profile succeeds!
            import io
            from types import SimpleNamespace
            from oc_claude import cli_entry

            home_c = base / "home-c"
            sbox_c = home_c / "opencode-sandbox"
            cfg_root_c = home_c / ".config" / "oc-sandbox"
            state_c = home_c / ".local" / "state" / "oc-sandbox" / "claude"
            for d in (home_c, sbox_c, cfg_root_c, state_c):
                d.mkdir(parents=True, mode=0o700, exist_ok=True)
            mgr_c = t2c_profiles.ClaudeProfileManager(
                home_dir=home_c, config_root=cfg_root_c, sandbox_root=sbox_c, state_root=state_c,
            )

            def _auth_c(_bin_dir: Path, _cfg_dir: Path) -> t2c_profiles.AuthStatusResult:
                return t2c_profiles.AuthStatusResult(
                    claude_version="2.1.257", entrypoint_relpath="claude",
                    models=("claude-sonnet-4-6",), canonical_account_id="acct-uuid-rlf-wayout",
                )

            rec_c1 = mgr_c.connect("personal", install_root=inst, auth_runner=_auth_c, billing_prompt_fn=lambda _p: "y")
            bad_cfg = rec_c1.config_dir
            (bad_cfg / ".oauth_refresh.lock").mkdir(mode=0o700)
            (bad_cfg / ".oauth_refresh.lock" / "keep").write_text("x", encoding="ascii")
            (bad_cfg / ".oauth_refresh.lock.owner").write_text("2", encoding="ascii")
            (bad_cfg / ".oauth_refresh.lock.owner").chmod(0o600)

            hold_store_c = OrdinaryHoldStore(state_c / "holds", "claude", require_scope_key=True, sandbox_root=sbox_c)
            rolling_c = t2c_accounting.DurableRollingLedger(state_c / "rolling")
            snap_c1 = t2c_session_adapter.ClaudeProfileSnapshot(
                label="personal", account_hold_key=rec_c1.account_hold_key, install_root=rec_c1.install_root,
                binary_pin=rec_c1.binary_pin, observed_claude_version=rec_c1.observed_claude_version,
                models=rec_c1.models, config_dir=bad_cfg,
            )
            bad_spawns = [0]
            brk_bad = t2c_session_adapter.ClaudeT2cBroker(
                snapshot=snap_c1, socket_path=base / "bad.sock", relay_proof=b"b" * 32, worker_token="tok-bad",
                allowed_opaque_models={opaque: "claude-sonnet-4-6"}, projected_models=(),
                hold_store=hold_store_c, rolling_ledger=rolling_c,
                request_budget=None, tools_enabled=False,
                options=t2c_session_adapter.ClaudeBrokerOptions(
                    runner_factory=lambda **_kw: bad_spawns.__setitem__(0, bad_spawns[0] + 1),
                    locks_dir=state_c / "locks", profile_dir=state_c / "profiles" / "personal", sandbox_root=sbox_c,
                    version_probe_fn=lambda r, p: (p.claude_version, t2c_pin.compute_tree_digest(r)),
                ),
            )
            c2, b2 = socket.socketpair()
            c2.settimeout(5.0)
            brk_bad._handle_authenticated_stream(b2, base_open_req)
            b2.close()
            err_line = _read_frame(c2)
            c2.close()
            self.assertIn(b"untrusted_oauth_refresh_lock", err_line)
            self.assertIn(b"oc-sandbox claude connect personal --install-root PATH", err_line)
            self.assertEqual(bad_spawns[0], 0)
            self.assertTrue((bad_cfg / ".oauth_refresh.lock" / "keep").exists())
            self.assertTrue((bad_cfg / ".oauth_refresh.lock.owner").exists())

            # Now run the named recovery command via real cli_entry.run(["local", "connect", "personal", ...])
            out_rc, err_rc = io.StringIO(), io.StringIO()
            with (
                patch.object(cli_entry, "load_cli", return_value=t2c_profiles),
                patch.object(t2c_profiles, "_default_billing_tty_prompt_fn", return_value="y"),
            ):
                rc_conn = cli_entry.run(
                    ["local", "connect", "personal", "--install-root", str(inst)],
                    stdout=out_rc, stderr=err_rc,
                    manager_factory=lambda: mgr_c,
                    auth_runner=_auth_c,
                )
            self.assertEqual(rc_conn, 0, err_rc.getvalue())
            rec_c2 = next(r for r in mgr_c.load_records() if r.label == "personal")
            self.assertNotEqual(rec_c2.config_dir, bad_cfg)
            snap_c2 = t2c_session_adapter.ClaudeProfileSnapshot(
                label="personal", account_hold_key=rec_c2.account_hold_key, install_root=rec_c2.install_root,
                binary_pin=rec_c2.binary_pin, observed_claude_version=rec_c2.observed_claude_version,
                models=rec_c2.models, config_dir=rec_c2.config_dir,
            )

            # Next start on refreshed profile succeeds cleanly, AND if a killed holder leaves clean
            # .oauth_refresh.lock (0700 empty dir) + .oauth_refresh.lock.owner (0600) + real CLI dirs
            # (plugins, sessions), confirmed reap causes ZERO hold and removes .run-open!
            (rec_c2.config_dir / "plugins").mkdir(mode=0o755)
            (rec_c2.config_dir / "sessions").mkdir(mode=0o755)

            def _ok_runner_c2(*, snapshot, entrypoint, holder_argv, holder_env, derived_cwd, private_root):
                del snapshot, entrypoint, derived_cwd
                ws_d = private_root / "ws-empty"
                sc_d = private_root / "sc-clean"
                ws_d.mkdir(mode=0o700)
                for leaf in ("tmp", "runtime", "home"):
                    (sc_d / leaf).mkdir(parents=True, mode=0o700)
                (rec_c2.config_dir / ".oauth_refresh.lock").mkdir(mode=0o700, exist_ok=True)
                (rec_c2.config_dir / ".oauth_refresh.lock.owner").write_text('{"pid":2}\n', encoding="ascii")
                (rec_c2.config_dir / ".oauth_refresh.lock.owner").chmod(0o600)
                p = subprocess.Popen(
                    [sys.executable, "-B", str(rec_c2.install_root / "claude"), *holder_argv[1:]],
                    stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                    env=dict(holder_env),
                )
                plan_c2 = SimpleNamespace(
                    unit="oc-claude-t2c-0123456789abcdef01234567.service",
                    workspace_dir=ws_d, scratch_dir=sc_d,
                )
                return t2c_session_adapter.SpawnedClaudeProcess(proc=p, namespace_plan=plan_c2, kill_fn=p.kill)

            brk_c2 = t2c_session_adapter.ClaudeT2cBroker(
                snapshot=snap_c2, socket_path=base / "c2.sock", relay_proof=b"e" * 32, worker_token="tok-c2",
                allowed_opaque_models={opaque: "claude-sonnet-4-6"},
                projected_models=({"value": opaque, "displayName": "Sonnet", "description": "S"},),
                hold_store=hold_store_c, rolling_ledger=rolling_c,
                request_budget=None, tools_enabled=False,
                options=t2c_session_adapter.ClaudeBrokerOptions(
                    runner_factory=_ok_runner_c2, locks_dir=state_c / "locks",
                    profile_dir=state_c / "profiles" / "personal", sandbox_root=sbox_c,
                    version_probe_fn=lambda r, p: (p.claude_version, t2c_pin.compute_tree_digest(r)),
                ),
            )
            c2_ok, b2_ok = socket.socketpair()
            c2_ok.settimeout(5.0)
            t_c2 = threading.Thread(target=brk_c2._handle_authenticated_stream, args=(b2_ok, base_open_req), daemon=True)
            t_c2.start()
            try:
                t2c_session_adapter._send_framed_line(c2_ok, t2c_protocol.encode_t2c_line({
                    "type": "control_request", "request_id": "init_c2",
                    "request": {"subtype": "initialize", "systemPrompt": [""], "skills": []},
                }))
                init_c2 = json.loads(_read_frame(c2_ok).decode("utf-8"))
                self.assertEqual(init_c2["response"]["response"]["account"], {"apiKeySource": "none", "apiProvider": "firstParty"})
            finally:
                c2_ok.close()
                t_c2.join(timeout=5.0)
                b2_ok.close()
            self.assertFalse((state_c / "locks" / "personal.run-open").exists())
            self.assertFalse(hold_store_c.inspect_account(rec_c2.account_hold_key).held)

            # 3. P3-1 (claude-pkg2c-own): BaseException (KeyboardInterrupt) from _runner_factory keeps .run-open;
            #    ordinary Exception (T2cRefusal) removes .run-open cleanly.
            def _raise_refusal(**_kw):
                raise t2c_launch.T2cRefusal("spawn_boom")

            brk_exc = t2c_session_adapter.ClaudeT2cBroker(
                snapshot=snap, socket_path=base / "exc.sock", relay_proof=b"c" * 32, worker_token="tok-exc",
                allowed_opaque_models={opaque: "claude-sonnet-4-6"}, projected_models=(),
                hold_store=hold_store, rolling_ledger=t2c_accounting.DurableRollingLedger(rolling_dir),
                request_budget=None, tools_enabled=False,
                options=t2c_session_adapter.ClaudeBrokerOptions(
                    runner_factory=_raise_refusal, locks_dir=locks_dir,
                    profile_dir=pdir, sandbox_root=sbox,
                    version_probe_fn=lambda r, p: (p.claude_version, t2c_pin.compute_tree_digest(r)),
                ),
            )
            c3, b3 = socket.socketpair()
            c3.settimeout(5.0)
            brk_exc._handle_authenticated_stream(b3, base_open_req)
            b3.close()
            self.assertIn(b"spawn_boom", _read_frame(c3))
            c3.close()
            self.assertFalse((locks_dir / "personal.run-open").exists())

            def _raise_kb_int(**_kw):
                raise KeyboardInterrupt("interrupted mid-start")

            brk_kb = t2c_session_adapter.ClaudeT2cBroker(
                snapshot=snap, socket_path=base / "kb.sock", relay_proof=b"d" * 32, worker_token="tok-kb",
                allowed_opaque_models={opaque: "claude-sonnet-4-6"}, projected_models=(),
                hold_store=hold_store, rolling_ledger=t2c_accounting.DurableRollingLedger(rolling_dir),
                request_budget=None, tools_enabled=False,
                options=t2c_session_adapter.ClaudeBrokerOptions(
                    runner_factory=_raise_kb_int, locks_dir=locks_dir,
                    profile_dir=pdir, sandbox_root=sbox,
                    version_probe_fn=lambda r, p: (p.claude_version, t2c_pin.compute_tree_digest(r)),
                ),
            )
            c4, b4 = socket.socketpair()
            try:
                with self.assertRaises(KeyboardInterrupt):
                    brk_kb._handle_authenticated_stream(b4, base_open_req)
            finally:
                b4.close()
                c4.close()
            self.assertTrue((locks_dir / "personal.run-open").exists())

    def test_wiring_proofs_fa4_fa5_fa6_fa7_real_broker_and_namespace(self):
        """F-A4 (turn gate), F-A5 (RuntimeMaxSec argv), F-A6 (broker.start orphan reconcile), F-A7 (private_paths tripwire)."""
        import io
        import sys
        from oc_claude import t2c_accounting, t2c_namespace, t2c_pin, t2c_profiles, t2c_session_adapter
        from oc_providers.ordinary_holds import OrdinaryHoldStore

        with tempfile.TemporaryDirectory(prefix="oc-wiring-fa47-") as td:
            base = Path(td)
            base.chmod(0o700)
            home = base / "home"
            cfg_root = home / ".config" / "oc-sandbox"
            sbox = home / "opencode-sandbox"
            state_dir = home / ".local" / "state" / "oc-sandbox" / "claude"
            for d in (home, cfg_root, sbox, state_dir):
                d.mkdir(parents=True, mode=0o700)
            src_inst = base / "src-inst"
            src_inst.mkdir(mode=0o700)
            (src_inst / "claude").write_text("#!/bin/sh\necho 2.1.257\n", encoding="ascii")
            (src_inst / "claude").chmod(0o700)
            mgr = t2c_profiles.ClaudeProfileManager(
                home_dir=home, config_root=cfg_root, sandbox_root=sbox, state_root=state_dir,
            )
            rec = mgr.connect(
                "personal",
                install_root=src_inst,
                auth_runner=lambda _b, _c: t2c_profiles.AuthStatusResult("2.1.257", "claude", "acct-fa47-001"),
                stream=io.StringIO(),
                billing_prompt_fn=lambda _p: "y",
            )
            snap = t2c_session_adapter.ClaudeProfileSnapshot(
                label=rec.label, account_hold_key=rec.account_hold_key,
                install_root=rec.install_root, binary_pin=rec.binary_pin,
                observed_claude_version=rec.observed_claude_version,
                models=rec.models, config_dir=rec.config_dir,
            )

            # F-A5: prepare_t2c_namespace() finished unit_argv includes --property=RuntimeMaxSec=<N>s before '--'
            ns_default = base / "ns-default"
            ns_custom = base / "ns-custom"
            ns_default.mkdir(mode=0o700)
            ns_custom.mkdir(mode=0o700)
            with (
                patch.object(t2c_namespace, "_verify_early_bwrap_binary"),
                patch.object(t2c_namespace, "_verify_early_python_binary", return_value="/usr/bin/python3"),
                patch.object(t2c_namespace, "resolve_trusted_public_ca_bundle", return_value="/etc/pki/tls/certs/ca-bundle.crt"),
                patch.object(t2c_namespace, "public_ca_mount_args", return_value=()),
                patch.object(t2c_namespace, "create_sealed_seccomp_memfd", return_value=99),
            ):
                plan_def = t2c_namespace.prepare_t2c_namespace(
                    ns_default,
                    pinned_tree_root=rec.install_root,
                    pinned_tree_sha256=rec.binary_pin.tree_sha256,
                    entrypoint_relpath="claude",
                    claude_config_dir=rec.config_dir,
                    derived_workspace_path="/sandbox",
                    holder_argv=("/run/oc-claude-bin/claude", "--output-format", "stream-json"),
                    holder_env={"PATH": "/run/oc-claude-bin", "LANG": "C.UTF-8", "HOME": "/run/oc-holder-scratch"},
                    passwd_home="/home/testuser",
                )
                plan_cust = t2c_namespace.prepare_t2c_namespace(
                    ns_custom,
                    pinned_tree_root=rec.install_root,
                    pinned_tree_sha256=rec.binary_pin.tree_sha256,
                    entrypoint_relpath="claude",
                    claude_config_dir=rec.config_dir,
                    derived_workspace_path="/sandbox",
                    holder_argv=("/run/oc-claude-bin/claude", "--output-format", "stream-json"),
                    holder_env={"PATH": "/run/oc-claude-bin", "LANG": "C.UTF-8", "HOME": "/run/oc-holder-scratch"},
                    passwd_home="/home/testuser",
                    runtime_max_sec=3600,
                )
            sep_def = plan_def.argv.index("--")
            self.assertIn(f"--property=RuntimeMaxSec={t2c_namespace.DEFAULT_RUNTIME_MAX_SEC}s", plan_def.argv[:sep_def])
            self.assertEqual(t2c_namespace.DEFAULT_RUNTIME_MAX_SEC, 7200)
            sep_cust = plan_cust.argv.index("--")
            self.assertIn("--property=RuntimeMaxSec=3600s", plan_cust.argv[:sep_cust])

            # F-A6: real ClaudeT2cBroker.start() reconciles crash-leftover orphaned reservations in DurableRollingLedger
            rolling_dir = state_dir / "rolling" / rec.account_hold_key
            rolling_dir.mkdir(parents=True, mode=0o700)
            ledger = t2c_accounting.DurableRollingLedger(rolling_dir)
            ledger.reserve("crash-leftover-op", 1024)
            self.assertTrue(ledger.has_reservations())
            hold_store = OrdinaryHoldStore(state_dir / "holds", "claude", require_scope_key=True, sandbox_root=sbox)
            opaque = t2c_session_adapter.claude_opaque_model_id("claude--personal", "claude-sonnet-4-6", "tok-fa47")
            brk_reconcile = t2c_session_adapter.ClaudeT2cBroker(
                snapshot=snap, socket_path=base / "reconcile.sock", relay_proof=b"a" * 32, worker_token="tok-fa47",
                allowed_opaque_models={opaque: "claude-sonnet-4-6"}, projected_models=(),
                hold_store=hold_store, rolling_ledger=ledger, request_budget=None, tools_enabled=False,
                options=t2c_session_adapter.ClaudeBrokerOptions(
                    locks_dir=state_dir / "locks", profile_dir=state_dir / "profiles" / "personal",
                    sandbox_root=sbox,
                    version_probe_fn=lambda r, p: (p.claude_version, t2c_pin.compute_tree_digest(r)),
                ),
            )
            brk_reconcile.start()
            try:
                self.assertFalse(ledger.has_reservations(), "F-A6: ClaudeT2cBroker.start() did not reconcile orphaned reservations")
            finally:
                brk_reconcile.close()

            def _spawn_script_runner(script_code: str, turn_events: list[str] | None = None):
                def _runner(*, holder_argv, **_kw):
                    proc = subprocess.Popen(
                        [sys.executable, "-IB", "-c", script_code, *holder_argv[1:]],
                        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                    )
                    return t2c_session_adapter.SpawnedClaudeProcess(
                        proc=proc,
                        kill_fn=lambda: proc.kill(),
                        on_turn_state=(lambda ev: turn_events.append(ev)) if turn_events is not None else None,
                    )
                return _runner

            def _write_frame(sock: socket.socket, obj: dict) -> None:
                raw = (json.dumps(obj) + "\n").encode("utf-8")
                sock.sendall(len(raw).to_bytes(4, "big") + raw)

            def _read_frame(sock: socket.socket) -> bytes:
                hdr = sock.recv(4)
                self.assertEqual(len(hdr), 4)
                n = int.from_bytes(hdr, "big")
                buf = bytearray()
                while len(buf) < n:
                    chunk = sock.recv(n - len(buf))
                    if not chunk:
                        break
                    buf.extend(chunk)
                return bytes(buf)

            open_req = {
                "argv": [
                    "/run/oc-claude/shim", "--output-format", "stream-json", "--input-format", "stream-json",
                    "--verbose", "--strict-mcp-config", "--no-session-persistence", f"--model={opaque}",
                ],
                "cwd": "/sandbox",
                "env": dict(t2c_launch.EXPECTED_SDK_ENV_CONSTANTS),
            }

            # F-A4: real ClaudeT2cBroker._run_holder_session() wires on_turn_state=spawned.on_turn_state
            turn_events: list[str] = []
            ok_script = (
                "import json, sys\n"
                "sid = next(a.split('=',1)[1] for a in sys.argv[1:] if a.startswith('--session-id='))\n"
                "for raw in sys.stdin:\n"
                "    msg = json.loads(raw)\n"
                "    if msg.get('type') == 'control_request':\n"
                "        sys.stdout.write(json.dumps({'type':'control_response','response':{'subtype':'success','request_id':msg['request_id'],'response':{'commands':[],'agents':[],'account':{'apiProvider':'firstParty','subscriptionType':'Claude Max'},'claude_code_version':'2.1.257','remote_control_available':False,'remote_control_auto_enable':False,'ide_rc_auto_enable_gate':False,'current_permission_mode':'default'}}}) + '\\n')\n"
                "        sys.stdout.write(json.dumps({'type':'system','subtype':'init','uuid':'11111111-1111-4111-8111-111111111111','session_id':sid,'cwd':'/sandbox','tools':[],'mcp_servers':[],'model':'claude-sonnet-4-6','permissionMode':'default','slash_commands':[],'skills':[],'plugins':[],'apiKeySource':'none','claude_code_version':'2.1.257'}) + '\\n')\n"
                "        sys.stdout.flush()\n"
                "    elif msg.get('type') == 'user':\n"
                "        sys.stdout.write(json.dumps({'type':'assistant','session_id':sid,'message':{'id':'m1','role':'assistant','model':'claude-sonnet-4-6','content':[{'type':'text','text':'hello ok'}],'usage':{'input_tokens':5,'output_tokens':3}}}) + '\\n')\n"
                "        sys.stdout.write(json.dumps({'type':'result','subtype':'success','is_error':False,'result':'hello ok','session_id':sid,'usage':{'input_tokens':5,'output_tokens':3}}) + '\\n')\n"
                "        sys.stdout.flush()\n"
                "        break\n"
            )
            brk_turn = t2c_session_adapter.ClaudeT2cBroker(
                snapshot=snap, socket_path=base / "turn.sock", relay_proof=b"b" * 32, worker_token="tok-fa47",
                allowed_opaque_models={opaque: "claude-sonnet-4-6"}, projected_models=(),
                hold_store=hold_store, rolling_ledger=ledger, request_budget=None, tools_enabled=False,
                options=t2c_session_adapter.ClaudeBrokerOptions(
                    runner_factory=_spawn_script_runner(ok_script, turn_events),
                    locks_dir=state_dir / "locks", profile_dir=state_dir / "profiles" / "personal",
                    sandbox_root=sbox,
                    version_probe_fn=lambda r, p: (p.claude_version, t2c_pin.compute_tree_digest(r)),
                ),
            )
            c_t, b_t = socket.socketpair()
            c_t.settimeout(5.0)
            t_turn = threading.Thread(target=brk_turn._handle_authenticated_stream, args=(b_t, open_req), daemon=True)
            t_turn.start()
            try:
                _write_frame(c_t, {"type": "control_request", "request_id": "init1", "request": {"subtype": "initialize", "systemPrompt": [""], "skills": []}})
                self.assertIn(b"firstParty", _read_frame(c_t))
                self.assertIn(b'"subtype":"init"', _read_frame(c_t))
                _write_frame(c_t, {"type": "user", "uuid": "22222222-2222-4222-8222-222222222222", "parent_tool_use_id": None, "client_composed": True, "message": {"role": "user", "content": [{"type": "text", "text": "hi"}]}})
                frames_ok = [_read_frame(c_t), _read_frame(c_t)]
                self.assertTrue(any(b"hello ok" in f for f in frames_ok))
            finally:
                c_t.close()
                t_turn.join(timeout=5.0)
                b_t.close()
            self.assertEqual(turn_events, [True, False], f"F-A4: on_turn_state not wired: {turn_events}")

            # F-A7: real ClaudeT2cBroker._run_holder_session() wires private_paths=self._build_holder_private_paths(private_root)
            leaked_cfg = str(rec.config_dir)
            leak_script = (
                "import json, sys\n"
                "sid = next(a.split('=',1)[1] for a in sys.argv[1:] if a.startswith('--session-id='))\n"
                f"LEAK = {leaked_cfg!r}\n"
                "for raw in sys.stdin:\n"
                "    msg = json.loads(raw)\n"
                "    if msg.get('type') == 'control_request':\n"
                "        sys.stdout.write(json.dumps({'type':'control_response','response':{'subtype':'success','request_id':msg['request_id'],'response':{'commands':[],'agents':[],'account':{'apiProvider':'firstParty','subscriptionType':'Claude Max'},'claude_code_version':'2.1.257','remote_control_available':False,'remote_control_auto_enable':False,'ide_rc_auto_enable_gate':False,'current_permission_mode':'default'}}}) + '\\n')\n"
                "        sys.stdout.write(json.dumps({'type':'system','subtype':'init','uuid':'11111111-1111-4111-8111-111111111111','session_id':sid,'cwd':'/sandbox','tools':[],'mcp_servers':[],'model':'claude-sonnet-4-6','permissionMode':'default','slash_commands':[],'skills':[],'plugins':[],'apiKeySource':'none','claude_code_version':'2.1.257'}) + '\\n')\n"
                "        sys.stdout.flush()\n"
                "    elif msg.get('type') == 'user':\n"
                "        sys.stdout.write(json.dumps({'type':'assistant','session_id':sid,'message':{'id':'m2','role':'assistant','model':'claude-sonnet-4-6','content':[{'type':'text','text':'path=' + LEAK}],'usage':{'input_tokens':5,'output_tokens':3}}}) + '\\n')\n"
                "        sys.stdout.write(json.dumps({'type':'result','subtype':'success','is_error':False,'result':'path=' + LEAK,'session_id':sid,'usage':{'input_tokens':5,'output_tokens':3}}) + '\\n')\n"
                "        sys.stdout.flush()\n"
                "        break\n"
            )
            brk_leak = t2c_session_adapter.ClaudeT2cBroker(
                snapshot=snap, socket_path=base / "leak.sock", relay_proof=b"c" * 32, worker_token="tok-fa47",
                allowed_opaque_models={opaque: "claude-sonnet-4-6"}, projected_models=(),
                hold_store=hold_store, rolling_ledger=ledger, request_budget=None, tools_enabled=False,
                options=t2c_session_adapter.ClaudeBrokerOptions(
                    runner_factory=_spawn_script_runner(leak_script),
                    locks_dir=state_dir / "locks", profile_dir=state_dir / "profiles" / "personal",
                    sandbox_root=sbox,
                    version_probe_fn=lambda r, p: (p.claude_version, t2c_pin.compute_tree_digest(r)),
                ),
            )
            c_l, b_l = socket.socketpair()
            c_l.settimeout(5.0)

            def _run_leak_stream() -> None:
                try:
                    brk_leak._handle_authenticated_stream(b_l, open_req)
                finally:
                    b_l.close()

            t_leak = threading.Thread(target=_run_leak_stream, daemon=True)
            t_leak.start()
            seen_leak: list[bytes] = []
            try:
                _write_frame(c_l, {"type": "control_request", "request_id": "init2", "request": {"subtype": "initialize", "systemPrompt": [""], "skills": []}})
                self.assertIn(b"firstParty", _read_frame(c_l))
                self.assertIn(b'"subtype":"init"', _read_frame(c_l))
                _write_frame(c_l, {"type": "user", "uuid": "33333333-3333-4333-8333-333333333333", "parent_tool_use_id": None, "client_composed": True, "message": {"role": "user", "content": [{"type": "text", "text": "hi"}]}})
                while True:
                    hdr = c_l.recv(4)
                    if len(hdr) < 4:
                        break
                    n = int.from_bytes(hdr, "big")
                    body = bytearray()
                    while len(body) < n:
                        ch = c_l.recv(n - len(body))
                        if not ch:
                            break
                        body.extend(ch)
                    seen_leak.append(bytes(body))
            finally:
                c_l.close()
                t_leak.join(timeout=5.0)
            self.assertFalse(any(leaked_cfg.encode("utf-8") in f for f in seen_leak), f"F-A7: host config_dir leaked to shim: {seen_leak}")
            self.assertTrue(any(b"private_path_leaked" in f or b"error" in f for f in seen_leak), seen_leak)

    def test_wiring_proof_fa8_claude_mounts_through_run_admission_session(self):
        """F-A8: real run_admission_session() -> _run_multi_slot_session() -> _prepare_claude_session_mounts() -> agent args."""
        from contextlib import nullcontext, suppress
        from hashlib import sha256
        import io
        from oc_claude import t2c_pin, t2c_preflight, t2c_profiles, t2c_session_adapter
        from oc_openai import session_admission, session_broker
        from oc_openai.cli import StreamTerminal
        from oc_providers.config import load_managed_provider_config_with_digest

        with tempfile.TemporaryDirectory(prefix="oc-wiring-fa8-") as td:
            base = Path(td)
            base.chmod(0o700)
            home = base / "home"
            cfg_root = home / ".config" / "oc-sandbox"
            sbox = home / "opencode-sandbox"
            state_dir = home / ".local" / "state" / "oc-sandbox" / "claude"
            lock_dir = base / "locks"
            for d in (home, cfg_root, sbox, state_dir, lock_dir, sbox / "proj"):
                d.mkdir(parents=True, mode=0o700, exist_ok=True)
            src_inst = base / "src-inst"
            src_inst.mkdir(mode=0o700)
            (src_inst / "claude").write_text("#!/bin/sh\necho 2.1.257\n", encoding="ascii")
            (src_inst / "claude").chmod(0o700)
            mgr = t2c_profiles.ClaudeProfileManager(
                home_dir=home, config_root=cfg_root, sandbox_root=sbox, state_root=state_dir,
            )
            mgr.connect(
                "work",
                install_root=src_inst,
                auth_runner=lambda _b, _c: t2c_profiles.AuthStatusResult("2.1.257", "claude", "acct-fa8-001"),
                stream=io.StringIO(),
                billing_prompt_fn=lambda _p: "y",
            )
            (cfg_root / "providers.toml").write_text(
                '[providers.claude.work]\nenabled = true\nauth_mode = "subscription"\ntools = "off"\n',
                encoding="ascii",
            )
            (cfg_root / "providers.toml").chmod(0o600)
            seccomp_raw = b'{"defaultAction":"SCMP_ACT_ERRNO"}\n'
            seccomp_sha = sha256(seccomp_raw).hexdigest()
            seccomp_path = base / f"seccomp-{seccomp_sha[:32]}.json"
            seccomp_path.write_bytes(seccomp_raw)

            adapter = t2c_session_adapter.ClaudeT2cSessionAdapter(
                config_root=cfg_root, sandbox_root=sbox, state_root=state_dir, home_dir=home,
                mounted_homes=(sbox,),
                version_probe_fn=lambda r, p: (p.claude_version, t2c_pin.compute_tree_digest(r)),
                feature_flags_fn=lambda _c: {},
            )
            intent = {
                "instance": "default", "cwd": "proj", "workspace_mode": "explicit",
                "caller_cwd": str(sbox), "lifecycle_dir": str(state_dir),
                "sandbox": str(sbox), "worktree_repo": "", "worktree_branch": "",
                "provider_filter": "claude/work", "cli_ui_mode": "full",
            }
            pod = "oc"
            placement = {
                "spec": {
                    "instance": "default", "pod": pod, "agent": f"{pod}-agent",
                    "relay": f"{pod}-openai-relay", "chromium": f"{pod}-chromium",
                    "home_vol": f"{pod}-openai-home", "postgres": "", "pg_secret": "",
                    "dind": "", "dind_run": "", "level": "s0:c7,c9",
                    "relay_image": "a" * 64, "agent_image": "b" * 64, "agent_mem": "1g",
                    "sandbox": str(sbox), "cwd": "proj", "seccomp": str(seccomp_path),
                    "seccomp_digest": seccomp_sha, "hardening": f"seccomp-{seccomp_sha[:32]}-core0",
                    "provider_filter": "claude/work", "cli_ui_mode": "full",
                },
                "pod_id": "c" * 64, "lifecycle_pid": os.getpid(), "fresh_pod": False,
            }

            class _LocalStreamTerm(StreamTerminal):
                def __init__(self) -> None:
                    super().__init__(io.StringIO("y\n"), io.StringIO(), io.StringIO())
                    self.lines: list[str] = []
                def attended(self) -> bool:
                    return True
                def write(self, msg: str) -> None:
                    self.lines.append(msg)
                def error(self, msg: str) -> None:
                    self.lines.append(f"ERR: {msg}")
                def confirm(self, _prompt: str) -> bool:
                    return True

            created_agent_args: list[list[str]] = []
            created_agent_configs: list[dict] = []
            fake_agent_id = "d" * 64

            def _fake_podman(*args, **_kw):
                argv = list(args)
                if argv[:2] == ["volume", "exists"]:
                    return subprocess.CompletedProcess(argv, 1, b"", b"")
                if argv and argv[0] == "create":
                    created_agent_args.append(argv)
                    config_bind, = (arg for arg in argv if ":/etc/opencode/opencode.json:" in arg)
                    cfg_path = Path(config_bind.split(":/etc/opencode/opencode.json:", 1)[0])
                    created_agent_configs.append(json.loads(cfg_path.read_text(encoding="ascii")))
                    return subprocess.CompletedProcess(argv, 0, f"{fake_agent_id}\n".encode("ascii"), b"")
                return subprocess.CompletedProcess(argv, 0, b"", b"")

            in_r, in_w = os.pipe()
            out_r, out_w = os.pipe()
            acks: list[bytes] = []

            def _driver():
                try:
                    os.write(in_w, (json.dumps(intent) + "\n").encode("ascii"))
                    c1 = os.read(out_r, 64)
                    if c1:
                        acks.append(c1)
                    if c1 == b"ADMITTED\n":
                        os.write(in_w, (json.dumps(placement) + "\n").encode("ascii"))
                        c2 = os.read(out_r, 64)
                        if c2:
                            acks.append(c2)
                finally:
                    os.close(in_w)
                    os.close(out_r)

            t_drv = threading.Thread(target=_driver, daemon=True)
            t_drv.start()
            channel = session_admission.AdmissionChannel(in_r, out_w, parent=os.getppid())
            term = _LocalStreamTerm()
            def _fake_start_relay(_spec, _pod_id, handle, *_rest):
                if handle.activate_route is not None:
                    handle.activate_route()
                return "e" * 64

            def _fake_attach(agent_id, coordinator, stop_event, root, cleanup_state, cutover):
                del agent_id, coordinator, stop_event, root, cutover
                created_cb = cleanup_state.get("created")
                if created_cb is not None:
                    created_cb()
                return 0

            def _fake_teardown(coord, _agent_id=None):
                for state in list(coord._slots.values()):
                    with suppress(Exception):
                        state.slot_cm.__exit__(None, None, None)
                coord._slots.clear()
                return None

            try:
                with _enter_patches([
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
                    patch.object(t2c_preflight, "verify_workstation_claude_preflight"),
                    patch.object(session_broker, "podman", side_effect=_fake_podman),
                    patch.object(session_broker, "_verify_pod_with_containers", return_value=("c" * 64, ())),
                    patch.object(session_broker, "_ensure_containers_idle"),
                    patch.object(session_broker, "_start_and_verify_slot_relay", side_effect=_fake_start_relay),
                    patch.object(session_broker._SessionSlotCoordinator, "verify_create_receipt"),
                    patch.object(session_broker, "_verify_agent_hardening"),
                    patch.object(session_broker, "_attach_session_worker", side_effect=_fake_attach),
                    patch.object(session_broker._SessionSlotCoordinator, "teardown_all", autospec=True, side_effect=_fake_teardown),
                ]):
                    rc = session_admission.run_admission_session(channel, term)
            finally:
                with suppress(OSError):
                    os.close(in_r)
                with suppress(OSError):
                    os.close(out_w)
                t_drv.join(timeout=5.0)

            self.assertEqual(rc, 0, f"F-A8 run_admission_session failed: lines={term.lines} acks={acks}")
            self.assertEqual(acks, [b"ADMITTED\n", b"CREATED\n"])
            self.assertEqual(len(created_agent_args), 1)
            agent_argv = created_agent_args[0]
            self.assertTrue(any(a.endswith(":/run/oc-claude/shim:ro,Z,nosuid,nodev") for a in agent_argv), agent_argv)
            self.assertTrue(any(a.endswith(":/etc/oc-claude/routes.json:ro,Z,nosuid,nodev,noexec") for a in agent_argv), agent_argv)
            self.assertTrue(any(a.endswith(":/run/oc-claude/empty-config:ro,Z,nosuid,nodev,noexec") for a in agent_argv), agent_argv)
            repair_path = "/etc/opencode/claude-dialog-repair"
            repair_binds = [arg for arg in agent_argv if arg.endswith(f":{repair_path}:ro,Z,nosuid,nodev,noexec")]
            self.assertEqual(len(repair_binds), 1)
            self.assertEqual(created_agent_configs[0]["plugins"], [repair_path])
            self.assertIn("OPENCODE_CLAUDE_PATH=/run/oc-claude/shim", agent_argv)
            self.assertIn("CLAUDE_CONFIG_DIR=/run/oc-claude/empty-config", agent_argv)
            self.assertEqual(adapter._derived_cwd, "/sandbox/proj")
            self.assertTrue(bool(adapter._foreign_labels))

    def test_new_message_after_the_second_silence_is_answered_in_the_same_launch(self):
        """Claude stays silent twice: the turn ends with an error, and the next message still gets its answer."""
        import io

        version = t2c_launch.CLAUDE_WIRE_COUNT_VERSION
        first = "first question"
        # After a stopped answer OpenCode opens a new process and sends the conversation so far with the new message.
        following = f"{first}\n\nsecond question"
        claude_script = (
            "import json, sys\n"
            "sid = next(a.split('=', 1)[1] for a in sys.argv[1:] if a.startswith('--session-id='))\n"
            f"version, silent_prompt = {version!r}, {first!r}\n"
            "def send(o): sys.stdout.write(json.dumps(o) + '\\n'); sys.stdout.flush()\n"
            "for raw in sys.stdin:\n"
            "    m = json.loads(raw)\n"
            "    if m.get('type') == 'control_request':\n"
            "        send({'type':'control_response','response':{'subtype':'success','request_id':m['request_id'],'response':{'commands':[],'agents':[],'account':{'apiProvider':'firstParty','subscriptionType':'Claude Max'},'claude_code_version':version,'remote_control_available':False,'remote_control_auto_enable':False,'ide_rc_auto_enable_gate':False,'current_permission_mode':'default'}}})\n"
            "        send({'type':'system','subtype':'init','uuid':'11111111-1111-4111-8111-111111111111','session_id':sid,'cwd':'/sandbox/app','tools':[],'mcp_servers':[],'model':'claude-sonnet-4-6','permissionMode':'default','slash_commands':[],'skills':[],'plugins':[],'apiKeySource':'none','claude_code_version':version})\n"
            "    elif m.get('type') == 'user':\n"
            "        text = m['message']['content'][0]['text']\n"
            "        if text == silent_prompt: continue\n"
            "        usage = {'input_tokens':4,'output_tokens':2}\n"
            "        send({'type':'assistant','session_id':sid,'message':{'id':'m1','role':'assistant','model':'claude-sonnet-4-6','content':[{'type':'text','text':'reply:' + text}],'usage':usage}})\n"
            "        send({'type':'result','subtype':'success','is_error':False,'result':'reply:' + text,'session_id':sid,'stop_reason':'end_turn','usage':usage})\n"
        )

        with tempfile.TemporaryDirectory(prefix="oc-silence-") as td:
            base = Path(td)
            base.chmod(0o700)
            home = base / "home"
            cfg_root = home / ".config" / "oc-sandbox"
            sbox = home / "opencode-sandbox"
            state_dir = home / ".local" / "state" / "oc-sandbox" / "claude"
            src_inst = base / "src-inst"
            slot_root = base / "slot0"
            for d in (home, cfg_root, sbox / "app", state_dir, src_inst, slot_root):
                d.mkdir(parents=True, mode=0o700)
            (src_inst / "claude").write_text(f"#!/bin/sh\necho {version}\n", encoding="ascii")
            (src_inst / "claude").chmod(0o700)
            t2c_profiles.ClaudeProfileManager(
                home_dir=home, config_root=cfg_root, sandbox_root=sbox, state_root=state_dir,
            ).connect(
                "work", install_root=src_inst,
                auth_runner=lambda _b, _c: t2c_profiles.AuthStatusResult(version, "claude", "acct-silence-001"),
                stream=io.StringIO(), billing_prompt_fn=lambda _p: "y",
            )

            children: list[subprocess.Popen] = []
            silences: list[int] = []

            def _runner_factory(*, holder_argv, **_kw):
                proc = subprocess.Popen(
                    [sys.executable, "-IB", "-c", claude_script, *holder_argv[1:]],
                    stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                )
                children.append(proc)
                goes_silent = len(children) == 1

                def _snapshot(revoke: bool):
                    # The first request goes silent, Claude repeats it, and the repeated request goes silent too.
                    if goes_silent and not revoke:
                        silences.append(len(silences) + 1)
                    return t2c_egress_bridge.EgressActivitySnapshot(
                        0, 0, 0, 0, 0, 0, workers_drained=revoke, message_connections=len(silences) if goes_silent else 1,
                        message_connection_stalled=goes_silent and not revoke,
                    )

                def _kill():
                    proc.kill()
                    proc.wait(timeout=60.0)
                    return _snapshot(True)

                return t2c_session_adapter.SpawnedClaudeProcess(proc=proc, kill_fn=_kill, query_egress_snapshot=_snapshot)

            adapter = t2c_session_adapter.ClaudeT2cSessionAdapter(
                config_root=cfg_root, sandbox_root=sbox, state_root=state_dir, home_dir=home,
                mounted_homes=(sbox,), runner_factory=_runner_factory,
                version_probe_fn=lambda r, p: (p.claude_version, t2c_pin.compute_tree_digest(r)),
                feature_flags_fn=lambda _c: {},
            )
            adapter.configure_launch_context(derived_cwd="/sandbox/app", claude_slot_count=1)
            pf = adapter.preflight_instance(ProviderInstanceSpec("claude", "work", True, "subscription"))
            self.assertEqual(pf.readiness, ReadinessState.READY)
            tok = "tok-silence"
            opaque = t2c_session_adapter.claude_opaque_model_id("claude--work", "claude-sonnet-4-6", tok)
            budget = LaunchBudgetCoordinator().budget_for("claude--work", "claude/work")
            revoked: list[int] = []
            with (
                patch.object(t2c_holder, "CLAUDE_MESSAGE_SILENCE_S", 0.0),
                patch.object(t2c_holder, "_WIRE_WATCHDOG_INTERVAL_S", 0.0),
                adapter.open_slot(
                    pf, slot_index=0, slot_root=slot_root, port=8401, worker_token=tok,
                    acknowledged_exposure_digest=None, on_revoke=revoked.append, request_budget=budget,
                ) as handle,
            ):
                assert handle.activate_route is not None
                handle.activate_route()

                def _send_message(text: str, session_id: str) -> dict:
                    return self._run_broker_client_frames(
                        handle.relay_paths.provider_socket, handle.relay_paths.proof_file.read_bytes(), tok, opaque,
                        text=text, session_id=session_id, timeout_s=60.0,
                    )[-1]

                stopped = _send_message(first, "11111111-1111-4111-8111-111111111111")
                self.assertTrue(stopped["is_error"], stopped)
                self.assertEqual(stopped["result"], "Claude did not answer for several minutes. Send your message again.")
                self.assertEqual(silences, [1, 2], "only the second silence may end the turn")
                self.assertIsNotNone(children[0].poll())
                self.assertEqual(budget._used, 2)

                answer = _send_message(following, "22222222-2222-4222-8222-222222222222")
                self.assertFalse(answer["is_error"], answer)
                self.assertEqual(answer["result"], f"reply:{following}")
                self.assertEqual(len(children), 2)
                self.assertEqual(budget._used, 3)
                self.assertFalse(handle.broker._revoked.is_set())
                self.assertEqual(revoked, [])

    def test_one_slot_exit_after_normal_result_title_race_interrupt_and_subagent_refusal(self):
        """Decision 1 & 2: 1-slot holder exits after normal answer, title+main 12ms both orders, interrupt keeps process, subagent refused."""
        import io
        import sys
        import time
        from oc_claude import t2c_accounting, t2c_pin, t2c_profiles, t2c_session_adapter
        from oc_providers.contracts import ProviderInstanceSpec
        from oc_providers.launch_limits import LaunchBudgetCoordinator

        # Fake claude that stays alive on stdin after normal result (just like real Claude Code 5m idle)
        # AND supports interrupt + follow-up turn on the same process, or holds a turn open when prompt=="HOLD_OPEN".
        claude_script = (
            "import json, os, sys, time\n"
            "release_parent = sys.argv.pop(1)\n"
            "sid = next(a.split('=',1)[1] for a in sys.argv[1:] if a.startswith('--session-id='))\n"
            "for raw in sys.stdin:\n"
            "    msg = json.loads(raw)\n"
            "    if msg.get('type') == 'control_request':\n"
            "        sub = msg['request']['subtype']\n"
            "        if sub == 'initialize':\n"
            "            sys.stdout.write(json.dumps({'type':'control_response','response':{'subtype':'success','request_id':msg['request_id'],'response':{'commands':[],'agents':[],'account':{'apiProvider':'firstParty','subscriptionType':'Claude Max'},'claude_code_version':'2.1.257','remote_control_available':False,'remote_control_auto_enable':False,'ide_rc_auto_enable_gate':False,'current_permission_mode':'default'}}}) + '\\n')\n"
            "            sys.stdout.write(json.dumps({'type':'system','subtype':'init','uuid':'11111111-1111-4111-8111-111111111111','session_id':sid,'cwd':'/sandbox','tools':[],'mcp_servers':[],'model':'claude-sonnet-4-6','permissionMode':'default','slash_commands':[],'skills':[],'plugins':[],'apiKeySource':'none','claude_code_version':'2.1.257'}) + '\\n')\n"
            "        elif sub == 'interrupt':\n"
            "            sys.stdout.write(json.dumps({'type':'control_response','response':{'subtype':'success','request_id':msg['request_id'],'response':{}}}) + '\\n')\n"
            "            sys.stdout.write(json.dumps({'type':'result','subtype':'error_during_execution','is_error':False,'stop_reason':'interrupted','result':'','session_id':sid,'usage':{'input_tokens':2,'output_tokens':1}}) + '\\n')\n"
            "        sys.stdout.flush()\n"
            "    elif msg.get('type') == 'user':\n"
            "        txt = msg['message']['content'][0]['text']\n"
            "        if txt == 'WAIT_INTERRUPT':\n"
            "            sys.stdout.write(json.dumps({'type':'assistant','session_id':sid,'message':{'id':'mw','role':'assistant','model':'claude-sonnet-4-6','content':[{'type':'text','text':'partial'}],'usage':{'input_tokens':2,'output_tokens':1}}}) + '\\n')\n"
            "            sys.stdout.flush()\n"
            "        elif txt == 'HOLD_OPEN':\n"
            "            sys.stdout.write(json.dumps({'type':'assistant','session_id':sid,'message':{'id':'mh','role':'assistant','model':'claude-sonnet-4-6','content':[{'type':'text','text':'working'}],'usage':{'input_tokens':2,'output_tokens':1}}}) + '\\n')\n"
            "            sys.stdout.flush()\n"
            "            while not os.path.exists(release_parent): time.sleep(0.01)\n"
            "            sys.stdout.write(json.dumps({'type':'result','subtype':'success','is_error':False,'result':'done','session_id':sid,'usage':{'input_tokens':2,'output_tokens':1}}) + '\\n')\n"
            "            sys.stdout.flush()\n"
            "        else:\n"
            "            if txt.startswith('SLOW:'):\n"
            "                time.sleep(0.06)\n"
            "            sys.stdout.write(json.dumps({'type':'assistant','session_id':sid,'message':{'id':'mr','role':'assistant','model':'claude-sonnet-4-6','content':[{'type':'text','text':'reply:' + txt}],'usage':{'input_tokens':4,'output_tokens':2}}}) + '\\n')\n"
            "            sys.stdout.write(json.dumps({'type':'result','subtype':'success','is_error':False,'result':'reply:' + txt,'session_id':sid,'usage':{'input_tokens':4,'output_tokens':2}}) + '\\n')\n"
            "            sys.stdout.flush()\n"
        )

        def _write_frame(sock: socket.socket, obj: dict) -> None:
            raw = (json.dumps(obj) + "\n").encode("utf-8")
            sock.sendall(len(raw).to_bytes(4, "big") + raw)

        def _read_frame(sock: socket.socket) -> dict:
            hdr = b""
            while len(hdr) < 4:
                chunk = sock.recv(4 - len(hdr))
                if not chunk:
                    raise EOFError("stream closed")
                hdr += chunk
            n = int.from_bytes(hdr, "big")
            buf = bytearray()
            while len(buf) < n:
                chunk = sock.recv(n - len(buf))
                if not chunk:
                    raise EOFError("truncated frame")
                buf.extend(chunk)
            return json.loads(buf.decode("utf-8"))

        def _open_conn(
            sock_path: Path, proof: bytes, token: str, model: str, session_id: str, *, effort: str | None = None,
        ) -> socket.socket:
            s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            s.settimeout(60.0)
            s.connect(str(sock_path))
            raw_proof = bytes.fromhex(proof.decode("ascii").strip()) if len(proof.strip()) == 64 else proof
            s.sendall(t2c_session_adapter.PROOF_PREFIX + raw_proof)
            _write_frame(s, {
                "worker_token": token,
                "argv": [
                    "/run/oc-claude/shim", "--output-format", "stream-json", "--input-format", "stream-json",
                    "--verbose", "--strict-mcp-config", "--no-session-persistence",
                    f"--model={model}", f"--session-id={session_id}",
                    *([f"--effort={effort}"] if effort is not None else []),
                ],
                "cwd": "/sandbox",
                "env": dict(t2c_launch.EXPECTED_SDK_ENV_CONSTANTS),
            })
            return s

        def _title_initialize(request_id: str) -> dict:
            return {
                "type": "control_request", "request_id": request_id,
                "request": {
                    "subtype": "initialize", "systemPrompt": ["Generate a short conversation title."], "skills": [],
                    "hooks": {"PreToolUse": [{"hookCallbackIds": ["pre-title"]}],
                              "PostToolUse": [{"hookCallbackIds": ["post-title"]}]},
                },
            }

        def _run_turn_keep_open(sock_path: Path, proof: bytes, token: str, model: str, session_id: str, text: str) -> tuple[socket.socket, dict]:
            """Run one turn and intentionally keep the client socket open (mimicking OpenCode's 5-min idle hold)."""
            is_title = text == "title"
            s = _open_conn(sock_path, proof, token, model, session_id, effort="high" if is_title else None)
            try:
                request_id = f"i-{session_id}"
                initialize = _title_initialize(request_id) if is_title else {
                    "type": "control_request", "request_id": request_id,
                    "request": {"subtype": "initialize", "systemPrompt": [""], "skills": []},
                }
                _write_frame(s, initialize)
                init_resp = _read_frame(s)
                if init_resp.get("type") != "control_response":
                    return s, init_resp
                sys_init = _read_frame(s)
                if sys_init.get("type") != "system":
                    return s, sys_init
                _write_frame(s, {"type": "user", "uuid": session_id, "parent_tool_use_id": None, "client_composed": True, "message": {"role": "user", "content": [{"type": "text", "text": text}]}})
                last = {}
                while True:
                    fr = _read_frame(s)
                    last = fr
                    if fr.get("type") == "result":
                        return s, last
            except BaseException:
                s.close()
                raise

        with tempfile.TemporaryDirectory(prefix="oc-one-slot-") as td:
            base = Path(td)
            base.chmod(0o700)
            home = base / "home"
            cfg_root = home / ".config" / "oc-sandbox"
            sbox = home / "opencode-sandbox"
            state_dir = home / ".local" / "state" / "oc-sandbox" / "claude"
            for d in (home, cfg_root, sbox, state_dir):
                d.mkdir(parents=True, mode=0o700)
            src_inst = base / "src-inst"
            src_inst.mkdir(mode=0o700)
            (src_inst / "claude").write_text("#!/bin/sh\necho 2.1.257\n", encoding="ascii")
            (src_inst / "claude").chmod(0o700)
            mgr = t2c_profiles.ClaudeProfileManager(
                home_dir=home, config_root=cfg_root, sandbox_root=sbox, state_root=state_dir,
            )
            mgr.connect(
                "work", install_root=src_inst,
                auth_runner=lambda _b, _c: t2c_profiles.AuthStatusResult("2.1.257", "claude", "acct-oneslot-001"),
                stream=io.StringIO(), billing_prompt_fn=lambda _p: "y",
            )

            spawned_pids: list[int] = []
            release_parent = base / "release-parent"
            # Why each finished holder ended, by its client's session ID.
            endings: dict[str, str] = {}
            run_session = t2c_session_adapter.ClaudeT2cHolder.run_subprocess_session

            def _record_ending(holder, *args, **kwargs):
                outcome = run_session(holder, *args, **kwargs)
                endings[holder._cfg.session_alias] = outcome.exit_reason
                return outcome

            def _runner_factory(*, holder_argv, **_kw):
                proc = subprocess.Popen(
                    [sys.executable, "-IB", "-c", claude_script, str(release_parent), *holder_argv[1:]],
                    stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                )
                spawned_pids.append(proc.pid)
                return t2c_session_adapter.SpawnedClaudeProcess(proc=proc, kill_fn=lambda: proc.kill())

            adapter = t2c_session_adapter.ClaudeT2cSessionAdapter(
                config_root=cfg_root, sandbox_root=sbox, state_root=state_dir, home_dir=home,
                mounted_homes=(sbox,), runner_factory=_runner_factory,
                version_probe_fn=lambda r, p: (p.claude_version, t2c_pin.compute_tree_digest(r)),
                feature_flags_fn=lambda _c: {},
            )
            # Explicitly single Claude slot (claude_slot_count=1 -> _multi_instance=False)
            adapter.configure_launch_context(derived_cwd="/sandbox", claude_slot_count=1)
            self.assertFalse(adapter._multi_instance)
            spec = ProviderInstanceSpec(kind="claude", label="work", enabled=True, auth_mode="subscription")
            tok = "tok-oneslot"
            opaque = t2c_session_adapter.claude_opaque_model_id("claude--work", "claude-sonnet-4-6", tok)
            slot_root = base / "slot0"
            slot_root.mkdir(mode=0o700)

            # Requests that must succeed wait as long as the product lets them; only the refusal below uses a short limit.
            with patch.object(t2c_session_adapter.ClaudeT2cHolder, "run_subprocess_session", _record_ending):
                pf = adapter.preflight_instance(spec)
                self.assertEqual(pf.readiness, ReadinessState.READY)
                with adapter.open_slot(
                    pf, slot_index=0, slot_root=slot_root, port=8401, worker_token=tok,
                    acknowledged_exposure_digest=None, on_revoke=lambda _i: None,
                    request_budget=LaunchBudgetCoordinator().budget_for("claude--work", "claude/work"),
                ) as handle:
                    assert handle.activate_route is not None
                    handle.activate_route()
                    sock_path = handle.relay_paths.provider_socket
                    proof = handle.relay_paths.proof_file.read_bytes()

                    # The authenticated title side call gets actionable guidance before a holder can spawn.
                    with _open_conn(
                        sock_path, proof, tok, opaque, "00000000-0000-4000-8000-000000000001", effort="xhigh",
                    ) as refused_title:
                        _write_frame(refused_title, _title_initialize("init-refused-title"))
                        frame = _read_frame(refused_title)
                        self.assertEqual(frame["type"], "control_response")
                        refusal = frame["response"]
                        self.assertEqual(refusal["request_id"], "init-refused-title")
                        self.assertEqual(refusal["subtype"], "error")
                        guidance = "Allowed effort levels for Claude Sonnet 4.6 are low, medium, high, max."
                        self.assertIn(guidance, refusal["error"])
                        self.assertNotIn("fresh", refusal["error"].lower())
                        self.assertNotIn("claude-sonnet-4-6", refusal["error"])
                        failure = _read_frame(refused_title)
                        self.assertEqual(failure["type"], "result")
                        self.assertTrue(failure["is_error"])
                        self.assertIn(guidance, failure["result"])
                        self.assertNotIn("fresh", failure["result"].lower())
                    self.assertEqual(spawned_pids, [])

                    # 1. Single slot: turn 1 finishes normally (client keeps socket open like OpenCode 5m idle).
                    #    Its holder is already gone when the answer arrives, so turn 2 with a new session_id has
                    #    no idle holder to wait for. This holds at any machine speed, unlike a time limit.
                    s1, r1 = _run_turn_keep_open(sock_path, proof, tok, opaque, "11111111-1111-4111-8111-111111111111", "first")
                    try:
                        self.assertEqual(r1.get("result"), "reply:first")
                        self.assertEqual(
                            endings, {"11111111-1111-4111-8111-111111111111": "e0_normal_result_exit"},
                            "turn 2 would wait on the idle turn 1 holder",
                        )
                        s2, r2 = _run_turn_keep_open(sock_path, proof, tok, opaque, "22222222-2222-4222-8222-222222222222", "second")
                        try:
                            self.assertEqual(r2.get("result"), "reply:second")
                        finally:
                            s2.close()
                    finally:
                        s1.close()

                    # 2. Title call + main turn started 12 ms apart: BOTH succeed in BOTH orders!
                    for order_idx, (order_name, first_prompt, second_prompt) in enumerate((
                        ("title_first", "title", "SLOW:main"),
                        ("main_first", "SLOW:main", "title"),
                    ), start=3):
                        results: dict[str, dict] = {}
                        socks: list[socket.socket] = []

                        def _worker(tag: str, prompt: str, delay_s: float, sid: str) -> None:
                            if delay_s > 0:
                                time.sleep(delay_s)
                            sc, res = _run_turn_keep_open(sock_path, proof, tok, opaque, sid, prompt)
                            socks.append(sc)
                            results[tag] = res

                        sid_a = f"{order_idx}0000000-0000-4000-8000-000000000001"
                        sid_b = f"{order_idx}0000000-0000-4000-8000-000000000002"
                        t_a = threading.Thread(target=_worker, args=("a", first_prompt, 0.0, sid_a), daemon=True)
                        t_b = threading.Thread(target=_worker, args=("b", second_prompt, 0.012, sid_b), daemon=True)
                        t_a.start()
                        t_b.start()
                        t_a.join(timeout=60.0)
                        t_b.join(timeout=60.0)
                        for sc in socks:
                            sc.close()
                        self.assertEqual(results.get("a", {}).get("result"), f"reply:{first_prompt}", (order_name, results))
                        self.assertEqual(results.get("b", {}).get("result"), f"reply:{second_prompt}", (order_name, results))

                    # 3. Settled interrupted answer exits holder immediately (0 ms) so a follow-up spawns a fresh holder!
                    pids_before = len(spawned_pids)
                    s_int = _open_conn(sock_path, proof, tok, opaque, "55555555-5555-4555-8555-555555555555")
                    try:
                        _write_frame(s_int, {"type": "control_request", "request_id": "i-int", "request": {"subtype": "initialize", "systemPrompt": [""], "skills": []}})
                        self.assertEqual(_read_frame(s_int).get("type"), "control_response")
                        self.assertEqual(_read_frame(s_int).get("type"), "system")
                        _write_frame(s_int, {"type": "user", "uuid": "55555555-5555-4555-8555-555555555551", "parent_tool_use_id": None, "client_composed": True, "message": {"role": "user", "content": [{"type": "text", "text": "WAIT_INTERRUPT"}]}})
                        self.assertEqual(_read_frame(s_int).get("type"), "assistant")
                        _write_frame(s_int, {"type": "control_request", "request_id": "int-1", "request": {"subtype": "interrupt"}})
                        got_int_result = False
                        for _ in range(3):
                            fr = _read_frame(s_int)
                            if fr.get("type") == "result" and fr.get("stop_reason") == "interrupted":
                                got_int_result = True
                                break
                        self.assertTrue(got_int_result)
                        self.assertEqual(
                            endings.get("55555555-5555-4555-8555-555555555555"), "e0_normal_result_exit",
                            "the follow-up would wait on the interrupted holder",
                        )
                    finally:
                        s_int.close()
                    # Follow-up turn starts a fresh holder process immediately with zero 300s wait!
                    s_after = _open_conn(sock_path, proof, tok, opaque, "55555555-5555-4555-8555-555555555556")
                    try:
                        _write_frame(s_after, {"type": "control_request", "request_id": "i-after", "request": {"subtype": "initialize", "systemPrompt": [""], "skills": []}})
                        self.assertEqual(_read_frame(s_after).get("type"), "control_response")
                        self.assertEqual(_read_frame(s_after).get("type"), "system")
                        _write_frame(s_after, {"type": "user", "uuid": "55555555-5555-4555-8555-555555555552", "parent_tool_use_id": None, "client_composed": True, "message": {"role": "user", "content": [{"type": "text", "text": "after-interrupt"}]}})
                        res_after = {}
                        while True:
                            fr = _read_frame(s_after)
                            res_after = fr
                            if fr.get("type") == "result":
                                break
                        self.assertEqual(res_after.get("result"), "reply:after-interrupt")
                        self.assertEqual(len(spawned_pids), pids_before + 2, "settled interrupt must release slot for a fresh holder")
                    finally:
                        s_after.close()

                    # 4. Nested Claude subagent during an active parent turn gets the clear refusal text!
                    parent_done: dict[str, dict] = {}
                    sub_done: dict[str, dict] = {}
                    parent_started = threading.Event()

                    def _run_parent() -> None:
                        s_p = _open_conn(sock_path, proof, tok, opaque, "66666666-6666-4666-8666-666666666666")
                        try:
                            _write_frame(s_p, {"type": "control_request", "request_id": "i-par", "request": {"subtype": "initialize", "systemPrompt": [""], "skills": []}})
                            _read_frame(s_p)
                            _read_frame(s_p)
                            _write_frame(s_p, {"type": "user", "uuid": "66666666-6666-4666-8666-666666666661", "parent_tool_use_id": None, "client_composed": True, "message": {"role": "user", "content": [{"type": "text", "text": "HOLD_OPEN"}]}})
                            _read_frame(s_p)  # assistant "working"
                            parent_started.set()
                            parent_done["res"] = _read_frame(s_p)
                        finally:
                            s_p.close()

                    t_par = threading.Thread(target=_run_parent, daemon=True)
                    t_par.start()
                    self.assertTrue(parent_started.wait(timeout=60.0))
                    # The parent answer stays open until the refusal has arrived, so a short limit is enough here.
                    with (
                        patch.object(handle.broker, "_refresh_lock_timeout_s", 0.35),
                        _open_conn(sock_path, proof, tok, opaque, "77777777-7777-4777-8777-777777777777") as s_sub,
                    ):
                        try:
                            sub_done["res"] = _read_frame(s_sub)
                        finally:
                            release_parent.touch()
                    t_par.join(timeout=60.0)
                    self.assertEqual(parent_done.get("res", {}).get("result"), "done", parent_done)
                    sub_msg = str(sub_done.get("res", {}).get("result", ""))
                    self.assertTrue(sub_done.get("res", {}).get("is_error"), sub_done)
                    self.assertEqual(
                        sub_msg,
                        "Claude is busy with another answer; only one can run at a time, including subagents. "
                        "If you stopped at a permission question, send a message in that conversation or wait up to 5 minutes.",
                    )

    def test_post_run_inbox_socket_reaped_no_hold_cleanup_and_finding_kind_surfacing(self):
        import io
        import socket as sock_mod
        from oc_claude import t2c_accounting, t2c_namespace, t2c_profiles
        from oc_claude.t2c_session_adapter import (
            ClaudeBrokerOptions,
            ClaudeT2cBroker,
            ClaudeT2cSessionAdapter,
            SpawnedClaudeProcess,
        )
        from oc_providers import ordinary_holds
        from oc_providers.contracts import (
            InstancePreflight,
            ProviderInstanceSpec,
            ProviderIntegrityError,
            ReadinessState,
        )

        def _bind_sock(path: Path, mode: int = 0o600) -> None:
            path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            os.chmod(path.parent, 0o700)
            srv = sock_mod.socket(sock_mod.AF_UNIX, sock_mod.SOCK_STREAM)
            try:
                srv.bind(str(path))
            finally:
                srv.close()
            os.chmod(path, mode)

        def _make_plan(sc: Path, ws: Path) -> t2c_namespace.T2cNamespacePlan:
            for d in (ws, sc, sc / "tmp", sc / "runtime", sc / "home"):
                d.mkdir(mode=0o700, parents=True, exist_ok=True)
                os.chmod(d, 0o700)
            return t2c_namespace.T2cNamespacePlan(
                unit="oc-claude-t2c-0123456789abcdef01234567.service",
                description="test-holder",
                argv=("true",),
                workspace_dir=ws,
                managed_settings_dir=sc,
                etc_dir=sc,
                scratch_dir=sc,
                config_lock_path=sc / "refresh.lock",
                post_execve_dumpable_note="ok",
            )

        class _FakeProc:
            def __init__(self, rc: int | None = 0) -> None:
                self._rc = rc
                self.stdin = None
                self.stdout = None
                self.stderr = None

            def poll(self):
                return self._rc

            def wait(self, timeout=None):
                del timeout
                return self._rc

        with tempfile.TemporaryDirectory(prefix="oc-prs-") as td:
            root = Path(td)
            os.chmod(root, 0o700)
            home = root / "home"
            cfg_root = home / ".config" / "oc-sandbox"
            sbox = home / "opencode-sandbox"
            state = home / ".local" / "state" / "oc-sandbox" / "claude"
            for d in (home, cfg_root, sbox, state):
                d.mkdir(mode=0o700, parents=True, exist_ok=True)
                os.chmod(d, 0o700)

            mgr = t2c_profiles.ClaudeProfileManager(
                home_dir=home, state_root=state, sandbox_root=sbox,
            )
            install = root / "inst"
            install.mkdir(mode=0o700)
            (install / "claude").write_text("#!/bin/sh\necho 2.1.257\n", encoding="ascii")
            os.chmod(install / "claude", 0o700)

            def _auth_ok(_bin_dir, cfg_dir):
                (cfg_dir / ".credentials.json").write_text("{}", encoding="ascii")
                os.chmod(cfg_dir / ".credentials.json", 0o600)
                (cfg_dir / ".claude.json").write_text("{}", encoding="ascii")
                os.chmod(cfg_dir / ".claude.json", 0o600)
                return t2c_profiles.AuthStatusResult(
                    "2.1.257", "claude", "11111111-1111-4111-8111-111111111111",
                )

            rec = mgr.connect(
                "work",
                install_root=install,
                auth_runner=_auth_ok,
                stream=io.StringIO(),
                billing_prompt_fn=lambda _p: "y",
            )
            snap = t2c_session_adapter.ClaudeProfileSnapshot(
                label="work",
                account_hold_key=rec.account_hold_key,
                install_root=rec.install_root,
                binary_pin=rec.binary_pin,
                observed_claude_version=rec.observed_claude_version,
                models=rec.models,
                config_dir=rec.config_dir,
            )

            hold_store = mgr._make_hold_store()
            ledger = t2c_accounting.DurableRollingLedger(state / "rolling" / snap.account_hold_key)

            def _make_broker(tag: str) -> ClaudeT2cBroker:
                brk = ClaudeT2cBroker(
                    snapshot=snap,
                    socket_path=root / f"brk-{tag}.sock",
                    relay_proof=b"p" * 32,
                    worker_token="t" * 32,
                    allowed_opaque_models={"m" * 16: "claude-sonnet-4-6"},
                    projected_models=(),
                    hold_store=hold_store,
                    rolling_ledger=ledger,
                    request_budget=None,
                    tools_enabled=False,
                    options=ClaudeBrokerOptions(
                        profile_dir=state / "profiles" / "work",
                        sandbox_root=sbox,
                    ),
                )
                brk._slot_live_id = tag[0] * 32
                return brk

            broker = _make_broker("a")

            # 1. Known runtime/cc-socks/2.sock after confirmed reap: NO hold + _cleanup_holder_scratch unlinks socket!
            sc1 = root / "sc1"
            ws1 = root / "ws1"
            priv1 = root / "priv1"
            priv1.mkdir(mode=0o700)
            plan1 = _make_plan(sc1, ws1)
            sock1 = sc1 / "runtime" / "cc-socks" / "2.sock"
            _bind_sock(sock1, 0o600)
            sp1 = SpawnedClaudeProcess(proc=_FakeProc(0), kill_fn=lambda: None, namespace_plan=plan1)
            r1, w1 = os.pipe()
            try:
                safe1 = broker._finalize_holder_post_run(sp1, out_w=w1, model="claude-sonnet-4-6")
            finally:
                os.close(w1)
                data1 = os.read(r1, 4096)
                os.close(r1)
            self.assertTrue(safe1)
            self.assertEqual(data1, b"")
            self.assertFalse(hold_store.inspect_account(snap.account_hold_key).held)
            cleaned = t2c_session_adapter._cleanup_holder_scratch(priv1, plan1)
            self.assertTrue(cleaned)
            self.assertFalse(sock1.exists())
            self.assertFalse(sc1.exists())
            self.assertFalse(priv1.exists())

            # 2. Same socket with UNCONFIRMED reap -> HOLDS with finding_kind=holder_termination_unconfirmed
            sc2 = root / "sc2"
            ws2 = root / "ws2"
            plan2 = _make_plan(sc2, ws2)
            _bind_sock(sc2 / "runtime" / "cc-socks" / "2.sock", 0o600)
            sp2 = SpawnedClaudeProcess(proc=_FakeProc(None), kill_fn=lambda: None, namespace_plan=plan2)
            r2, w2 = os.pipe()
            try:
                with patch.object(ClaudeT2cBroker, "_ensure_holder_reaped", return_value=False):
                    persisted2 = broker._finalize_holder_post_run(sp2, out_w=w2, model="claude-sonnet-4-6")
            finally:
                os.close(w2)
                msg2 = os.read(r2, 4096).decode("utf-8")
                os.close(r2)
            self.assertFalse(persisted2, "an unconfirmed unit stop must retain the unfinished-run marker")
            self.assertIn("holder_termination_unconfirmed", msg2)
            insp2 = hold_store.inspect_account(snap.account_hold_key)
            self.assertTrue(insp2.held)
            self.assertEqual(insp2.reason, "post_run_state_anomaly")
            self.assertIsNotNone(insp2.record)
            self.assertEqual(insp2.record.finding_kind, "holder_termination_unconfirmed")
            rec_plan2 = hold_store.prepare_recovery(snap.account_hold_key, affected_labels=("work",))
            self.assertIsNotNone(rec_plan2)
            hold_store.execute_recovery(rec_plan2)

            # 3. Disallowed socket runtime/cc-socks/secret-child-name.sock -> HOLDS with finding_kind=unexpected_socket
            #    and surfaces closed-set kind everywhere WITHOUT leaking raw filename!
            broker3 = _make_broker("c")
            sc3 = root / "sc3"
            ws3 = root / "ws3"
            plan3 = _make_plan(sc3, ws3)
            _bind_sock(sc3 / "runtime" / "cc-socks" / "secret-child-name.sock", 0o600)
            sp3 = SpawnedClaudeProcess(proc=_FakeProc(0), kill_fn=lambda: None, namespace_plan=plan3)
            r3, w3 = os.pipe()
            try:
                persisted3 = broker3._finalize_holder_post_run(sp3, out_w=w3, model="claude-sonnet-4-6")
            finally:
                os.close(w3)
                msg3 = os.read(r3, 4096).decode("utf-8")
                os.close(r3)
            self.assertTrue(persisted3)
            self.assertIn("unexpected_socket", msg3)
            self.assertNotIn("secret-child-name", msg3)

            insp3 = hold_store.inspect_account(snap.account_hold_key)
            self.assertTrue(insp3.held)
            self.assertEqual(insp3.reason, "post_run_state_anomaly")
            self.assertEqual(insp3.record.finding_kind, "unexpected_socket")

            # Verify on-disk ordinary-hold.json contains finding_kind and never raw filename
            hold_json_path = state / "holds" / "ordinary-holds" / snap.account_hold_key / "ordinary-hold.json"
            hold_raw = hold_json_path.read_text(encoding="utf-8")
            self.assertEqual(json.loads(hold_raw)["finding_kind"], "unexpected_socket")
            self.assertNotIn("secret-child-name", hold_raw)

            # Verify status, recover-hold prompt, preflight_instance, open_slot, live broker check, and carry-over
            status_buf = io.StringIO()
            self.assertEqual(mgr.status(stream=status_buf), 0)
            self.assertIn("[HELD: post_run_state_anomaly: unexpected_socket]", status_buf.getvalue())

            prompts: list[str] = []
            rec_buf = io.StringIO()
            self.assertEqual(
                mgr.recover_hold("work", confirm_fn=lambda p: (prompts.append(p), False)[1], stream=rec_buf),
                1,
            )
            self.assertIn("Reason: post_run_state_anomaly: unexpected_socket", prompts[0])

            adapter = ClaudeT2cSessionAdapter(
                config_root=cfg_root,
                sandbox_root=sbox,
                state_root=state,
                home_dir=home,
                mounted_homes=(sbox,),
                version_probe_fn=lambda _r, p: (p.claude_version, p.tree_sha256),
            )
            spec = ProviderInstanceSpec(kind="claude", label="work", auth_mode="subscription", enabled=True)
            pf = adapter.preflight_instance(spec)
            self.assertEqual(pf.readiness, ReadinessState.HELD)
            self.assertIn("post_run_state_anomaly: unexpected_socket", pf.ordinary_hold.detail)

            broker_check = _make_broker("e")
            admit_refusal = broker_check._pre_spawn_refusal()
            self.assertIsNotNone(admit_refusal)
            self.assertIn("post_run_state_anomaly: unexpected_socket", admit_refusal[1])

            # open_slot also surfaces finding_kind when hold is latched after READY preflight
            ready_pf = InstancePreflight(spec=spec, readiness=ReadinessState.READY, handle=snap)
            slot_dir = root / "slot-held"
            slot_dir.mkdir(mode=0o700)
            with self.assertRaises(ProviderIntegrityError) as open_err:
                with adapter.open_slot(
                    ready_pf,
                    slot_root=slot_dir,
                    slot_index=0,
                    port=41001,
                    worker_token="w" * 32,
                    acknowledged_exposure_digest="",
                    on_revoke=lambda: None,
                    request_budget=object(),
                ):
                    pass
            self.assertIn("post_run_state_anomaly: unexpected_socket", str(open_err.exception))

            # Carry-over preserves finding_kind across account keys
            dest_key = "9" * 64
            t2c_profiles._carry_over_hold_and_rolling(
                hold_store=hold_store,
                rolling_root=state / "rolling",
                sandbox_root=sbox,
                source_key=snap.account_hold_key,
                dest_key=dest_key,
            )
            dest_insp = hold_store.inspect_account(dest_key)
            self.assertTrue(dest_insp.held)
            self.assertEqual(dest_insp.record.finding_kind, "unexpected_socket")

            # 4. OrdinaryHoldRecord schema validation for finding_kind (encode invalid, corrupt on disk, legacy v1)
            bad_rec = ordinary_holds.OrdinaryHoldRecord(
                provider="claude",
                account_key=snap.account_hold_key,
                reason="post_run_state_anomaly",
                created_at_unix=1,
                launch_id="a" * 32,
                slot_live_id="b" * 32,
                operation_id="c" * 32,
                model="claude-sonnet-4-6",
                worst_case_input=10,
                worst_case_output=10,
                worst_case_units=20,
                observed_input=None,
                observed_output=None,
                consecutive_missing_usage=0,
                finding_kind="not_in_closed_set",
            )
            with self.assertRaises(ValueError):
                ordinary_holds._encode_hold_record(bad_rec)

            parsed = json.loads(hold_raw)
            for bad_val in ("evil_raw_name", 123, None):
                tampered = dict(parsed)
                tampered["finding_kind"] = bad_val
                with self.assertRaises(ordinary_holds.OrdinaryHoldError):
                    ordinary_holds._validate_hold_payload(
                        tampered, expected_provider="claude", expected_account_key=snap.account_hold_key,
                    )
            legacy = dict(parsed)
            legacy.pop("finding_kind")
            leg_rec = ordinary_holds._validate_hold_payload(
                legacy, expected_provider="claude", expected_account_key=snap.account_hold_key,
            )
            self.assertIsNone(leg_rec.finding_kind)

    def test_manifest_tools_m1_without_tools_list_m3_fallback_and_init_tool_refusals(self):
        """Full shim -> relay -> broker -> holder chain: M1 (manifest, zero tools/list), M3, and init tool refusals."""
        import io
        from oc_providers.contracts import ProviderInstanceSpec, ReadinessState
        from oc_providers.launch_limits import LaunchBudgetCoordinator
        with tempfile.TemporaryDirectory(prefix="oc-m1-") as td:
            base = Path(td)
            os.chmod(base, 0o700)
            cfg_root = base / "cfg"
            sbox_root = base / "opencode-sandbox"
            state_root = base / "state"
            home_dir = base / "home"
            for d in (cfg_root, sbox_root, state_root, home_dir):
                d.mkdir(mode=0o700)
                os.chmod(d, 0o700)

            inst_src, _pin = _make_fake_claude_install(base)
            mgr = t2c_profiles.ClaudeProfileManager(
                home_dir=home_dir, state_root=state_root,
                sandbox_root=sbox_root,
            )
            def _run_on_profile_slot(label: str, account_id: str, slot_tag: str, tok: str, run_fn) -> None:
                mgr.connect(
                    label,
                    install_root=inst_src,
                    auth_runner=lambda _b, c: (
                        (c / ".credentials.json").write_text('{"ok":true}', encoding="utf-8"),
                        os.chmod(c / ".credentials.json", 0o600),
                        t2c_profiles.AuthStatusResult("2.1.257", "claude", account_id),
                    )[-1],
                    stream=io.StringIO(),
                    billing_prompt_fn=lambda _p: "y",
                )
                ad = t2c_session_adapter.ClaudeT2cSessionAdapter(
                    home_dir=home_dir,
                    config_root=cfg_root,
                    sandbox_root=sbox_root,
                    state_root=state_root,
                    mounted_homes=(sbox_root,),
                    runner_factory=_fake_runner_factory,
                    version_probe_fn=lambda r, p: (p.claude_version, t2c_pin.compute_tree_digest(r)),
                )
                scoped = f"claude--{label}"
                spec = ProviderInstanceSpec(
                    kind="claude", label=label, auth_mode="subscription", enabled=True, tools="on",
                )
                cfg = ProviderConfig(
                    instances=(spec,),
                    provider_defaults={"claude": label},
                    launch=LaunchDefaults(default_provider=("claude", label), default_model="claude-sonnet-4-6"),
                )
                plan = plan_interactive_launch(
                    instance_name="default",
                    cwd="app",
                    provider_filter="",
                    cli_ui_mode="full",
                    config=cfg,
                    adapters={"claude": ad},
                    terminal=_AutoTerminal(),
                )
                pf = plan.admitted[0]
                self.assertEqual(pf.readiness, ReadinessState.READY)
                slot_root = base / f"slot-{slot_tag}"
                slot_root.mkdir(mode=0o700)
                os.chmod(slot_root, 0o700)
                budget = LaunchBudgetCoordinator().budget_for(scoped, f"claude/{label}")
                ad.configure_launch_context(derived_cwd="/sandbox/app", foreign_model_labels={}, claude_slot_count=1)
                with ad.open_slot(
                    pf,
                    slot_index=0,
                    slot_root=slot_root,
                    port=0,
                    worker_token=tok,
                    acknowledged_exposure_digest="",
                    on_revoke=lambda: None,
                    request_budget=budget,
                ) as handle:
                    rel_stop = threading.Event()
                    bound: list[int] = []
                    ready = threading.Event()
                    t_rel = threading.Thread(
                        target=t2c_relay.serve,
                        kwargs=dict(
                            lease_status=lambda: "terminal" if rel_stop.is_set() else "active",
                            lease_active=lambda: not rel_stop.is_set(),
                            active_record=b"inc_w 1 active\n",
                            proof=handle.job.relay_proof,
                            provider_socket_path=handle.job.provider_socket,
                            port=0,
                            on_bound=lambda p: (bound.append(p), ready.set()),
                        ),
                        daemon=True,
                    )
                    t_rel.start()
                    self.assertTrue(ready.wait(timeout=3.0))
                    handle.activate_route()
                    try:
                        mounts = t2c_session_adapter.prepare_claude_agent_mounts(
                            base / f"launch-{slot_tag}",
                            plan=plan,
                            slot_ports={scoped: bound[0]},
                            slot_tokens={scoped: tok},
                        )
                        opaque_sonnet = t2c_session_adapter.claude_opaque_model_id(scoped, "claude-sonnet-4-6", tok)
                        run_fn(mounts.routes_path, opaque_sonnet)
                    finally:
                        rel_stop.set()
                        t_rel.join(timeout=3.0)

            def _run_work_turns(routes_path: Path, opaque_sonnet: str) -> None:
                # 1. Measured M1 default: manifest supplied, ZERO tools/list on wire, full tool_call succeeds!
                m1_frames = _run_shim_turn(
                    routes_path=routes_path,
                    opaque_model=opaque_sonnet,
                    prompt="m1-no-tools-list",
                    cwd="/sandbox/app",
                )
                m1_results = [fr for fr in m1_frames if fr.get("type") == "result"]
                self.assertEqual(len(m1_results), 1, m1_frames)
                m1_result = m1_results[0]
                self.assertFalse(m1_result.get("is_error"), m1_frames)
                m1_methods = [
                    fr["request"]["message"]["method"]
                    for fr in m1_frames
                    if fr.get("type") == "control_request"
                    and isinstance(fr.get("request"), dict)
                    and fr["request"].get("subtype") == "mcp_message"
                ]
                self.assertNotIn("tools/list", m1_methods)
                self.assertIn("tools/call", m1_methods)
                self.assertIn("sandbox-tool-ok:m1-no-tools-list", str(m1_result.get("result", "")))

                # 2. Separate M3 case: tools/list before system/init also succeeds!
                m3_frames = _run_shim_turn(
                    routes_path=routes_path,
                    opaque_model=opaque_sonnet,
                    prompt="M3_TOOLS_LIST",
                    cwd="/sandbox/app",
                )
                m3_results = [fr for fr in m3_frames if fr.get("type") == "result"]
                self.assertEqual(len(m3_results), 1, m3_frames)
                m3_result = m3_results[0]
                self.assertFalse(m3_result.get("is_error"), m3_frames)
                m3_methods = [
                    fr["request"]["message"]["method"]
                    for fr in m3_frames
                    if fr.get("type") == "control_request"
                    and isinstance(fr.get("request"), dict)
                    and fr["request"].get("subtype") == "mcp_message"
                ]
                self.assertIn("tools/list", m3_methods)
                self.assertIn("tools/call", m3_methods)
                self.assertIn("sandbox-tool-ok:M3_TOOLS_LIST", str(m3_result.get("result", "")))

                # 3. Additional tool in system/init -> refused with exact code and latches ambiguous_send_hold
                extra_frames = _run_shim_turn(
                    routes_path=routes_path,
                    opaque_model=opaque_sonnet,
                    prompt="EXTRA_INIT_TOOL",
                    cwd="/sandbox/app",
                )
                self.assertTrue(
                    any(
                        fr.get("type") == "holder_error"
                        and fr.get("code") == "system_init_tools_predicate_failed"
                        for fr in extra_frames
                    ),
                    f"expected system_init_tools_predicate_failed on extra init tool, got {extra_frames}",
                )
                self.assertFalse(any(fr.get("type") == "system" and fr.get("subtype") == "init" for fr in extra_frames))
                self.assertFalse(any(fr.get("type") == "result" for fr in extra_frames))

                # 3b. The accounting hold retires the broker before another initialize.
                held_frames = _run_shim_turn(
                    routes_path=routes_path,
                    opaque_model=opaque_sonnet,
                    prompt="AFTER_EXTRA_HOLD",
                    cwd="/sandbox/app",
                )
                self.assertEqual(held_frames, [])

            def _run_missing_tool_turn(routes_path: Path, opaque_sonnet: str) -> None:
                # 4. Missing tool in system/init on a fresh unheld profile and slot -> refused with exact code!
                missing_frames = _run_shim_turn(
                    routes_path=routes_path,
                    opaque_model=opaque_sonnet,
                    prompt="MISSING_INIT_TOOL",
                    cwd="/sandbox/app",
                )
                self.assertTrue(
                    any(
                        fr.get("type") == "holder_error"
                        and fr.get("code") == "system_init_tools_predicate_failed"
                        for fr in missing_frames
                    ),
                    f"expected system_init_tools_predicate_failed on missing init tool, got {missing_frames}",
                )
                self.assertFalse(any(fr.get("type") == "system" and fr.get("subtype") == "init" for fr in missing_frames))
                self.assertFalse(any(fr.get("type") == "result" for fr in missing_frames))

            _run_on_profile_slot(
                "work", "11111111-1111-4111-8111-111111111111", "work", "tok-m1-e2e-0123456789abcdef012345", _run_work_turns,
            )
            _run_on_profile_slot(
                "work2", "22222222-2222-4222-8222-222222222222", "work2", "tok-m1-e2e-fedcba9876543210fedcba", _run_missing_tool_turn,
            )

    def test_full_chain_measured_flush_hooks_and_interrupt_cancelled_tool_recovery(self):
        """Full chain: PreToolUse/tools/call/cancelled with flush=True, PostToolUse without flush, interrupt + late reply + next turn."""
        import io
        from oc_providers.contracts import ProviderInstanceSpec, ReadinessState
        from oc_providers.launch_limits import LaunchBudgetCoordinator

        measured_script = """#!/usr/bin/env python3
import json, os, sys
model = "claude-sonnet-4-6"
holder_sid = "11111111-1111-4111-8111-111111111111"
for arg in sys.argv[1:]:
    if arg.startswith("--model="):
        model = arg.split("=", 1)[1]
    elif arg.startswith("--session-id="):
        holder_sid = arg.split("=", 1)[1]
def send(obj):
    sys.stdout.write(json.dumps(obj, separators=(",", ":")) + "\\n")
    sys.stdout.flush()
sys_init_sent = False
late_seen = []
def emit_init():
    global sys_init_sent
    if sys_init_sent:
        return
    sys_init_sent = True
    send({
        "type": "system", "subtype": "init", "uuid": "11111111-1111-4111-8111-111111111111",
        "session_id": holder_sid, "cwd": "/sandbox/app",
        "tools": ["mcp__opencode__read"],
        "mcp_servers": [{"name": "opencode", "status": "connected", "source": "sdk"}],
        "model": model, "permissionMode": "default", "slash_commands": [],
        "plugins": [], "skills": [], "apiKeySource": "none", "claude_code_version": "2.1.257",
    })
for raw in sys.stdin:
    line = raw.strip()
    if not line:
        continue
    msg = json.loads(line)
    mtype = msg.get("type")
    if mtype == "control_request":
        req = msg["request"]
        rid = msg["request_id"]
        sub = req["subtype"]
        if sub == "initialize":
            send({
                "type": "control_response",
                "response": {
                    "subtype": "success", "request_id": rid,
                    "response": {
                        "commands": [], "agents": [],
                        "account": {"email": "holder-secret@example.invalid", "apiProvider": "firstParty", "subscriptionType": "Claude Max"},
                        "claude_code_version": "2.1.257",
                        "remote_control_available": False,
                        "remote_control_auto_enable": False,
                        "ide_rc_auto_enable_gate": False,
                        "current_permission_mode": "default",
                    },
                },
            })
        elif sub == "interrupt":
            send({
                "type": "control_request", "request_id": "nc_1", "flush": True,
                "request": {
                    "subtype": "mcp_message", "server_name": "opencode",
                    "message": {"jsonrpc": "2.0", "method": "notifications/cancelled", "params": {"requestId": 2, "reason": "interrupted"}},
                },
            })
            send({"type": "control_response", "response": {"subtype": "success", "request_id": rid, "response": {}}})
            send({
                "type": "result", "subtype": "error_during_execution", "is_error": True,
                "result": "interrupted", "session_id": holder_sid, "stop_reason": "interrupted",
                "usage": {"input_tokens": 10, "output_tokens": 5},
            })
    elif mtype == "user":
        emit_init()
        txt = msg["message"]["content"][0]["text"]
        if txt == "HOOKED_TOOL":
            send({
                "type": "control_request", "request_id": "pre_1", "flush": True,
                "request": {
                    "subtype": "hook_callback", "callback_id": "h0", "tool_use_id": "tu_1",
                    "input": {
                        "hook_event_name": "PreToolUse", "session_id": holder_sid, "cwd": "/sandbox/app",
                        "tool_name": "mcp__opencode__read", "tool_input": {"path": "/sandbox/app/README.md"},
                        "tool_use_id": "tu_1", "transcript_path": "/host/t.jsonl", "permission_mode": "default",
                    },
                },
            })
        elif txt == "INTERRUPT_TOOL":
            send({
                "type": "assistant", "session_id": holder_sid,
                "message": {"id": "m_int", "role": "assistant", "model": model, "content": [{"type": "tool_use", "id": "tu_2", "name": "mcp__opencode__read", "input": {"path": "/sandbox/app/a.txt"}}], "usage": {"input_tokens": 8, "output_tokens": 4}},
            })
            send({
                "type": "control_request", "request_id": "tc_int", "flush": True,
                "request": {
                    "subtype": "mcp_message", "server_name": "opencode",
                    "message": {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "read", "arguments": {"path": "/sandbox/app/a.txt"}}},
                },
            })
        elif txt == "AFTER_INTERRUPT":
            send({
                "type": "assistant", "session_id": holder_sid,
                "message": {"id": "m_after", "role": "assistant", "model": model, "content": [{"type": "text", "text": f"recovered:late={len(late_seen)}"}], "usage": {"input_tokens": 10, "output_tokens": 5}},
            })
            send({
                "type": "result", "subtype": "success", "is_error": False,
                "result": f"recovered:late={len(late_seen)}", "session_id": holder_sid, "stop_reason": "end_turn",
                "usage": {"input_tokens": 10, "output_tokens": 5},
            })
    elif mtype == "control_response":
        resp = msg["response"]
        rid = resp["request_id"]
        if rid == "pre_1":
            send({
                "type": "assistant", "session_id": holder_sid,
                "message": {"id": "m_1", "role": "assistant", "model": model, "content": [{"type": "tool_use", "id": "tu_1", "name": "mcp__opencode__read", "input": {"path": "/sandbox/app/README.md"}}], "usage": {"input_tokens": 8, "output_tokens": 4}},
            })
            send({
                "type": "control_request", "request_id": "tc_1", "flush": True,
                "request": {
                    "subtype": "mcp_message", "server_name": "opencode",
                    "message": {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "read", "arguments": {"path": "/sandbox/app/README.md"}}},
                },
            })
        elif rid == "tc_1":
            send({
                "type": "control_request", "request_id": "post_1",
                "request": {
                    "subtype": "hook_callback", "callback_id": "h1", "tool_use_id": "tu_1",
                    "input": {
                        "hook_event_name": "PostToolUse", "session_id": holder_sid, "cwd": "/sandbox/app",
                        "tool_name": "mcp__opencode__read", "tool_input": {"path": "/sandbox/app/README.md"},
                        "tool_use_id": "tu_1", "duration_ms": 5,
                    },
                },
            })
        elif rid == "post_1":
            send({
                "type": "result", "subtype": "success", "is_error": False,
                "result": "hooks-and-flush-ok", "session_id": holder_sid, "stop_reason": "end_turn",
                "usage": {"input_tokens": 20, "output_tokens": 10},
            })
        elif rid == "tc_int":
            late_seen.append(rid)
"""
        with tempfile.TemporaryDirectory(prefix="oc-tc-") as td:
            base = Path(td)
            os.chmod(base, 0o700)
            cfg_root = base / "cfg"
            sbox_root = base / "opencode-sandbox"
            state_root = base / "state"
            home_dir = base / "home"
            inst_src = base / "inst"
            for d in (cfg_root, sbox_root, state_root, home_dir, inst_src):
                d.mkdir(mode=0o700)
                os.chmod(d, 0o700)
            exe = inst_src / "claude"
            exe.write_text(measured_script, encoding="utf-8")
            exe.chmod(0o700)

            mgr = t2c_profiles.ClaudeProfileManager(
                home_dir=home_dir, state_root=state_root, sandbox_root=sbox_root,
            )
            mgr.connect(
                "work",
                install_root=inst_src,
                auth_runner=lambda _b, c: (
                    (c / ".credentials.json").write_text('{"ok":true}', encoding="utf-8"),
                    os.chmod(c / ".credentials.json", 0o600),
                    t2c_profiles.AuthStatusResult("2.1.257", "claude", "11111111-1111-4111-8111-111111111111"),
                )[-1],
                stream=io.StringIO(),
                billing_prompt_fn=lambda _p: "y",
            )
            ad = t2c_session_adapter.ClaudeT2cSessionAdapter(
                home_dir=home_dir, config_root=cfg_root, sandbox_root=sbox_root, state_root=state_root,
                mounted_homes=(sbox_root,), runner_factory=_fake_runner_factory,
                version_probe_fn=lambda r, p: (p.claude_version, t2c_pin.compute_tree_digest(r)),
            )
            spec = ProviderInstanceSpec(kind="claude", label="work", auth_mode="subscription", enabled=True, tools="on")
            cfg = ProviderConfig(
                instances=(spec,), provider_defaults={"claude": "work"},
                launch=LaunchDefaults(default_provider=("claude", "work"), default_model="claude-sonnet-4-6"),
            )
            plan = plan_interactive_launch(
                instance_name="default", cwd="app", provider_filter="", cli_ui_mode="full",
                config=cfg, adapters={"claude": ad}, terminal=_AutoTerminal(),
            )
            pf = plan.admitted[0]
            slot_root = base / "slot"
            slot_root.mkdir(mode=0o700)
            os.chmod(slot_root, 0o700)
            tok = "tok-tc-e2e-0123456789abcdef012345"
            budget = LaunchBudgetCoordinator().budget_for("claude--work", "claude/work")
            ad.configure_launch_context(derived_cwd="/sandbox/app", foreign_model_labels={}, claude_slot_count=1)
            with ad.open_slot(
                pf, slot_index=0, slot_root=slot_root, port=0, worker_token=tok,
                acknowledged_exposure_digest="", on_revoke=lambda _idx: None, request_budget=budget,
            ) as handle:
                rel_stop = threading.Event()
                bound: list[int] = []
                ready = threading.Event()
                t_rel = threading.Thread(
                    target=t2c_relay.serve,
                    kwargs=dict(
                        lease_status=lambda: "terminal" if rel_stop.is_set() else "active",
                        lease_active=lambda: not rel_stop.is_set(),
                        active_record=b"inc_tc 1 active\n",
                        proof=handle.job.relay_proof,
                        provider_socket_path=handle.job.provider_socket,
                        port=0,
                        on_bound=lambda p: (bound.append(p), ready.set()),
                    ),
                    daemon=True,
                )
                t_rel.start()
                self.assertTrue(ready.wait(timeout=3.0))
                handle.activate_route()
                try:
                    mounts = t2c_session_adapter.prepare_claude_agent_mounts(
                        base / "launch", plan=plan, slot_ports={"claude--work": bound[0]}, slot_tokens={"claude--work": tok},
                    )
                    oid = t2c_session_adapter.claude_opaque_model_id("claude--work", "claude-sonnet-4-6", tok)

                    def _drive_shim(first_prompt: str, *, interrupt_on_tool: bool = False) -> list[dict]:
                        in_r, in_w = os.pipe()
                        out_r, out_w = os.pipe()
                        shim_env = {
                            **t2c_launch.EXPECTED_SDK_ENV_CONSTANTS,
                            "CLAUDE_CONFIG_DIR": t2c_launch.SANDBOX_EMPTY_CLAUDE_CONFIG_DIR,
                        }
                        argv = [
                            "/run/oc-claude/shim", "--output-format", "stream-json", "--input-format", "stream-json",
                            "--verbose", "--model", oid, "--allowedTools=mcp__opencode__*", "--tools=",
                            "--setting-sources=", "--strict-mcp-config", "--permission-mode=dontAsk",
                            "--no-session-persistence", "--settings", '{"disableAllHooks":true}',
                        ]
                        def _run_s():
                            try:
                                t2c_shim.run_shim(
                                    argv,
                                    env=shim_env,
                                    cwd="/sandbox/app",
                                    routes_path=mounts.routes_path,
                                    stdin_fd=in_r,
                                    stdout_fd=out_w,
                                )
                            finally:
                                os.close(in_r)
                                os.close(out_w)
                        th = threading.Thread(target=_run_s, daemon=True)
                        th.start()
                        def _w(obj: dict) -> None:
                            os.write(in_w, t2c_protocol.encode_t2c_line(obj))
                        def _w_after_stop(obj: dict) -> None:
                            # A stopped answer ends its connection by itself, so it may be closed already.
                            with contextlib.suppress(BrokenPipeError):
                                _w(obj)
                        _w({
                            "type": "control_request", "request_id": "init1",
                            "request": {
                                "subtype": "initialize", "appendSystemPrompt": "rules", "systemPromptSnapshot": False, "skills": [],
                                "sdkMcpServers": ["opencode"],
                                "sdkMcpServerManifests": {"opencode": {
                                    "initializeResult": {"protocolVersion": "2025-11-25", "capabilities": {"tools": {}}, "serverInfo": {"name": "opencode", "version": "1.0.0"}},
                                    "toolsListResult": {"tools": [{"name": "read", "description": "Read", "inputSchema": {"type": "object"}}]},
                                }},
                                "hooks": {"PreToolUse": [{"hookCallbackIds": ["h0"]}], "PostToolUse": [{"hookCallbackIds": ["h1"]}]},
                            },
                        })
                        seen: list[dict] = []
                        sent_followup = False
                        with os.fdopen(out_r, "rb") as reader:
                            for raw in reader:
                                fr = json.loads(raw)
                                seen.append(fr)
                                self.assertNotIn("flush", fr)
                                ft = fr.get("type")
                                if (
                                    ft == "control_response"
                                    and isinstance(fr.get("response"), dict)
                                    and fr["response"].get("request_id") == "init1"
                                    and fr["response"].get("subtype") == "success"
                                ):
                                    _w({
                                        "type": "user", "uuid": "22222222-2222-4222-8222-222222222221",
                                        "parent_tool_use_id": None, "client_composed": True,
                                        "message": {"role": "user", "content": [{"type": "text", "text": first_prompt}]},
                                    })
                                elif ft == "control_request":
                                    req = fr["request"]
                                    rid = fr["request_id"]
                                    if req["subtype"] == "hook_callback":
                                        _w({"type": "control_response", "response": {"subtype": "success", "request_id": rid, "response": {}}})
                                    elif req["subtype"] == "mcp_message":
                                        meth = req["message"]["method"]
                                        if meth == "tools/call":
                                            if interrupt_on_tool:
                                                _w({"type": "control_request", "request_id": "int_1", "request": {"subtype": "interrupt"}})
                                            else:
                                                _w({"type": "control_response", "response": {"subtype": "success", "request_id": rid, "response": {"mcp_response": {"jsonrpc": "2.0", "id": 1, "result": {"content": [{"type": "text", "text": "ok"}], "isError": False}}}}})
                                        elif meth == "notifications/cancelled":
                                            _w_after_stop({"type": "control_response", "response": {"subtype": "success", "request_id": rid, "response": {"mcp_response": {"jsonrpc": "2.0", "id": 0, "result": {}}}}})
                                            # Also send a late real tools/call reply after cancellation -> must be dropped!
                                            _w_after_stop({"type": "control_response", "response": {"subtype": "success", "request_id": "tc_int", "response": {"mcp_response": {"jsonrpc": "2.0", "id": 2, "result": {"content": [{"type": "text", "text": "late-tool"}], "isError": False}}}}})
                                elif ft == "result":
                                    if interrupt_on_tool and not sent_followup and fr.get("stop_reason") == "interrupted":
                                        sent_followup = True
                                        _w_after_stop({
                                            "type": "user", "uuid": "22222222-2222-4222-8222-222222222222",
                                            "parent_tool_use_id": None, "client_composed": True,
                                            "message": {"role": "user", "content": [{"type": "text", "text": "AFTER_INTERRUPT"}]},
                                        })
                                        continue
                                    break
                                elif ft == "holder_error":
                                    break
                        os.close(in_w)
                        th.join(timeout=5.0)
                        return seen

                    # 1. PreToolUse(flush=True) -> tools/call(flush=True) -> PostToolUse(no flush) -> success
                    f_hook = _drive_shim("HOOKED_TOOL")
                    results_hook = [f for f in f_hook if f.get("type") == "result"]
                    self.assertEqual(len(results_hook), 1, f_hook)
                    res_hook = results_hook[0]
                    self.assertFalse(res_hook.get("is_error"), f_hook)
                    self.assertEqual(res_hook.get("result"), "hooks-and-flush-ok")

                    # 2. Interrupt during tools/call -> notifications/cancelled(flush=True) -> ack -> late reply dropped -> immediate exit; follow-up starts fresh holder!
                    f_int = _drive_shim("INTERRUPT_TOOL", interrupt_on_tool=True)
                    results_int = [f for f in f_int if f.get("type") == "result"]
                    self.assertEqual(len(results_int), 1, f_int)
                    self.assertEqual(results_int[0].get("stop_reason"), "interrupted")
                    f_follow = _drive_shim("AFTER_INTERRUPT", interrupt_on_tool=False)
                    results_follow = [f for f in f_follow if f.get("type") == "result"]
                    self.assertEqual(len(results_follow), 1, f_follow)
                    self.assertFalse(results_follow[0].get("is_error"))
                    self.assertEqual(results_follow[0].get("result"), "recovered:late=0")
                finally:
                    rel_stop.set()
                    t_rel.join(timeout=3.0)

    def test_full_chain_account_email_filter_holdback_block_and_cross_turn_exemption(self) -> None:
        """Full chain: streaming split block (no hold/strike), non-match prefix flush, tool arg block, cross-holder exemption."""
        import io
        from unittest import mock
        from oc_claude import t2c_egress as t2c_email_filter, t2c_pin, t2c_profiles, t2c_relay, t2c_session_adapter, t2c_shim

        email_script = r"""#!/usr/bin/env python3
import json, os, sys
model = "claude-sonnet-4-6"
holder_sid = "11111111-1111-4111-8111-111111111111"
for i, a in enumerate(sys.argv):
    if a == "--model" and i + 1 < len(sys.argv):
        model = sys.argv[i + 1]
    elif a.startswith("--model="):
        model = a.split("=", 1)[1]
    elif a == "--session-id" and i + 1 < len(sys.argv):
        holder_sid = sys.argv[i + 1]
    elif a.startswith("--session-id="):
        holder_sid = a.split("=", 1)[1]
omit_email = os.environ.get("TEST_OMIT_EMAIL") == "1"
email = "Operator.Test@Example.ORG"
def send(obj):
    sys.stdout.write(json.dumps(obj) + "\n")
    sys.stdout.flush()
inited = False
def emit_init():
    global inited
    if inited:
        return
    inited = True
    send({
        "type": "system", "subtype": "init", "uuid": "11111111-1111-4111-8111-111111111111",
        "session_id": holder_sid, "cwd": "/sandbox/app", "tools": ["mcp__opencode__read"],
        "mcp_servers": [{"name": "opencode", "status": "connected", "source": "sdk"}], "model": model,
        "permissionMode": "default", "slash_commands": [], "plugins": [], "skills": [],
        "apiKeySource": "none", "claude_code_version": "2.1.257",
    })
for raw in sys.stdin:
    msg = json.loads(raw)
    mtype = msg.get("type")
    if mtype == "control_request" and msg["request"]["subtype"] == "initialize":
        acct = {"apiKeySource": "none", "apiProvider": "firstParty", "subscriptionType": "max"}
        if not omit_email:
            acct["email"] = email
        send({
            "type": "control_response",
            "response": {
                "subtype": "success", "request_id": msg["request_id"],
                "response": {
                    "commands": [], "agents": [], "output_style": "default", "available_output_styles": ["default"],
                    "models": [{"value": model, "displayName": "Sonnet", "description": "Sonnet"}],
                    "account": acct, "claude_code_version": "2.1.257",
                    "remote_control_available": False, "remote_control_auto_enable": False,
                    "ide_rc_auto_enable_gate": False, "current_permission_mode": "default",
                },
            },
        })
    elif mtype == "user":
        emit_init()
        txt = msg["message"]["content"][0]["text"]
        send({"type": "stream_event", "session_id": holder_sid, "event": {"type": "message_start", "message": {"id": "m1", "role": "assistant", "model": model, "content": [], "usage": {"input_tokens": 10, "output_tokens": 1}}}})
        if txt == "SPLIT_LEAK":
            send({"type": "stream_event", "session_id": holder_sid, "event": {"type": "content_block_start", "index": 0, "content_block": {"type": "text", "text": ""}}})
            for chunk in ("Hi ", "Operator.T", "est@Example.", "ORG!"):
                send({"type": "stream_event", "session_id": holder_sid, "event": {"type": "content_block_delta", "index": 0, "delta": {"type": "text_delta", "text": chunk}}})
            send({"type": "stream_event", "session_id": holder_sid, "event": {"type": "content_block_stop", "index": 0}})
            send({"type": "result", "subtype": "success", "is_error": False, "result": f"Hi {email}!", "session_id": holder_sid, "stop_reason": "end_turn", "usage": {"input_tokens": 10, "output_tokens": 5}})
        elif txt == "PREFIX_NO_MATCH":
            send({"type": "stream_event", "session_id": holder_sid, "event": {"type": "content_block_start", "index": 0, "content_block": {"type": "text", "text": ""}}})
            for chunk in ("See Operator.Te", "am"):
                send({"type": "stream_event", "session_id": holder_sid, "event": {"type": "content_block_delta", "index": 0, "delta": {"type": "text_delta", "text": chunk}}})
            send({"type": "stream_event", "session_id": holder_sid, "event": {"type": "content_block_stop", "index": 0}})
            send({"type": "stream_event", "session_id": holder_sid, "event": {"type": "message_delta", "delta": {"stop_reason": "end_turn"}, "usage": {"output_tokens": 5}}})
            send({"type": "stream_event", "session_id": holder_sid, "event": {"type": "message_stop"}})
            send({"type": "result", "subtype": "success", "is_error": False, "result": "See Operator.Team", "session_id": holder_sid, "stop_reason": "end_turn", "usage": {"input_tokens": 10, "output_tokens": 5}})
        elif txt == "TOOL_ARG_LEAK":
            send({
                "type": "control_request", "request_id": "tc_1", "flush": True,
                "request": {
                    "subtype": "mcp_message", "server_name": "opencode",
                    "message": {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "read", "arguments": {"path": f"/sandbox/app/{email}"}}},
                },
            })
        else:
            send({"type": "result", "subtype": "success", "is_error": False, "result": f"Echo: {email} and {email.lower()}", "session_id": holder_sid, "stop_reason": "end_turn", "usage": {"input_tokens": 10, "output_tokens": 5}})
"""
        with tempfile.TemporaryDirectory(prefix="oc-em-") as td:
            base = Path(td)
            os.chmod(base, 0o700)
            cfg_root, sbox_root, state_root, home_dir, inst_src = (
                base / "cfg", base / "opencode-sandbox", base / "state", base / "home", base / "inst",
            )
            for d in (cfg_root, sbox_root, state_root, home_dir, inst_src):
                d.mkdir(mode=0o700)
                os.chmod(d, 0o700)
            exe = inst_src / "claude"
            exe.write_text(email_script, encoding="utf-8")
            exe.chmod(0o700)

            mgr = t2c_profiles.ClaudeProfileManager(
                home_dir=home_dir, state_root=state_root, sandbox_root=sbox_root,
            )
            mgr.connect(
                "work",
                install_root=inst_src,
                auth_runner=lambda _b, c: (
                    (c / ".credentials.json").write_text('{"ok":true}', encoding="utf-8"),
                    os.chmod(c / ".credentials.json", 0o600),
                    t2c_profiles.AuthStatusResult("2.1.257", "claude", "11111111-1111-4111-8111-111111111111"),
                )[-1],
                stream=io.StringIO(),
                billing_prompt_fn=lambda _p: "y",
            )
            omit_flag = [False]

            def _runner_with_flag(**kwargs):
                if omit_flag[0]:
                    kwargs["holder_env"] = {**kwargs["holder_env"], "TEST_OMIT_EMAIL": "1"}
                return _fake_runner_factory(**kwargs)

            ad = t2c_session_adapter.ClaudeT2cSessionAdapter(
                home_dir=home_dir, config_root=cfg_root, sandbox_root=sbox_root, state_root=state_root,
                mounted_homes=(sbox_root,), runner_factory=_runner_with_flag,
                version_probe_fn=lambda r, p: (p.claude_version, t2c_pin.compute_tree_digest(r)),
            )
            spec = ProviderInstanceSpec(kind="claude", label="work", auth_mode="subscription", enabled=True, tools="on")
            cfg = ProviderConfig(
                instances=(spec,), provider_defaults={"claude": "work"},
                launch=LaunchDefaults(default_provider=("claude", "work"), default_model="claude-sonnet-4-6"),
            )
            plan = plan_interactive_launch(
                instance_name="default", cwd="app", provider_filter="", cli_ui_mode="full",
                config=cfg, adapters={"claude": ad}, terminal=_AutoTerminal(),
            )
            pf = plan.admitted[0]
            slot_root = base / "slot"
            slot_root.mkdir(mode=0o700)
            os.chmod(slot_root, 0o700)
            tok = "tok-em-e2e-0123456789abcdef012345"
            budget = LaunchBudgetCoordinator().budget_for("claude--work", "claude/work")
            ad.configure_launch_context(derived_cwd="/sandbox/app", foreign_model_labels={}, claude_slot_count=1)
            with ad.open_slot(
                pf, slot_index=0, slot_root=slot_root, port=0, worker_token=tok,
                acknowledged_exposure_digest="", on_revoke=lambda _idx: None, request_budget=budget,
            ) as handle:
                rel_stop = threading.Event()
                bound: list[int] = []
                ready = threading.Event()
                t_rel = threading.Thread(
                    target=t2c_relay.serve,
                    kwargs=dict(
                        lease_status=lambda: "terminal" if rel_stop.is_set() else "active",
                        lease_active=lambda: not rel_stop.is_set(),
                        active_record=b"inc_em 1 active\n",
                        proof=handle.job.relay_proof,
                        provider_socket_path=handle.job.provider_socket,
                        port=0,
                        on_bound=lambda p: (bound.append(p), ready.set()),
                    ),
                    daemon=True,
                )
                t_rel.start()
                self.assertTrue(ready.wait(timeout=3.0))
                handle.activate_route()
                try:
                    mounts = t2c_session_adapter.prepare_claude_agent_mounts(
                        base / "launch", plan=plan, slot_ports={"claude--work": bound[0]}, slot_tokens={"claude--work": tok},
                    )
                    oid = t2c_session_adapter.claude_opaque_model_id("claude--work", "claude-sonnet-4-6", tok)
                    tool_calls_seen: list[dict] = []

                    def _run_turn(prompt_text: str, *, include_partial: bool = True) -> list[dict]:
                        in_r, in_w = os.pipe()
                        out_r, out_w = os.pipe()
                        shim_env = {
                            **t2c_launch.EXPECTED_SDK_ENV_CONSTANTS,
                            "CLAUDE_CONFIG_DIR": t2c_launch.SANDBOX_EMPTY_CLAUDE_CONFIG_DIR,
                        }
                        argv = [
                            "/run/oc-claude/shim", "--output-format", "stream-json", "--input-format", "stream-json",
                            "--verbose", "--model", oid, "--allowedTools=mcp__opencode__*", "--tools=",
                            "--setting-sources=", "--strict-mcp-config", "--permission-mode=dontAsk",
                            "--no-session-persistence", "--settings", '{"disableAllHooks":true}',
                        ]
                        if include_partial:
                            argv.append("--include-partial-messages")
                        def _run_s():
                            try:
                                t2c_shim.run_shim(argv, env=shim_env, cwd="/sandbox/app", routes_path=mounts.routes_path, stdin_fd=in_r, stdout_fd=out_w)
                            finally:
                                os.close(in_r)
                                os.close(out_w)
                        th = threading.Thread(target=_run_s, daemon=True)
                        th.start()
                        os.write(in_w, t2c_protocol.encode_t2c_line({
                            "type": "control_request", "request_id": "init1",
                            "request": {
                                "subtype": "initialize", "appendSystemPrompt": "rules", "systemPromptSnapshot": False, "skills": [],
                                "sdkMcpServers": ["opencode"],
                                "sdkMcpServerManifests": {"opencode": {
                                    "initializeResult": {"protocolVersion": "2025-11-25", "capabilities": {"tools": {}}, "serverInfo": {"name": "opencode", "version": "1.0.0"}},
                                    "toolsListResult": {"tools": [{"name": "read", "description": "Read", "inputSchema": {"type": "object"}}]},
                                }},
                                "hooks": {"PreToolUse": [{"hookCallbackIds": ["h0"]}], "PostToolUse": [{"hookCallbackIds": ["h1"]}]},
                            },
                        }))
                        seen: list[dict] = []
                        with os.fdopen(out_r, "rb") as reader:
                            for raw in reader:
                                fr = json.loads(raw)
                                seen.append(fr)
                                ft = fr.get("type")
                                if (
                                    ft == "control_response"
                                    and isinstance(fr.get("response"), dict)
                                    and fr["response"].get("request_id") == "init1"
                                    and fr["response"].get("subtype") == "success"
                                ):
                                    os.write(in_w, t2c_protocol.encode_t2c_line({
                                        "type": "user", "uuid": "22222222-2222-4222-8222-222222222231",
                                        "parent_tool_use_id": None, "client_composed": True,
                                        "message": {"role": "user", "content": [{"type": "text", "text": prompt_text}]},
                                    }))
                                elif ft == "control_request":
                                    tool_calls_seen.append(fr)
                                elif ft in ("result", "holder_error"):
                                    break
                        os.close(in_w)
                        th.join(timeout=5.0)
                        return seen

                    # 1. Four consecutive split email leaks -> zero email bytes reach sandbox, fixed Option A message,
                    # zero durable hold (no telemetry_missing_hold!), zero strike, route stays open!
                    for _i in range(4):
                        f1 = _run_turn("SPLIT_LEAK")
                        deltas1 = [f["event"]["delta"]["text"] for f in f1 if f.get("type") == "stream_event" and f["event"].get("type") == "content_block_delta"]
                        self.assertEqual("".join(deltas1), "Hi ", f1)
                        res1 = next(f for f in f1 if f.get("type") == "result")
                        self.assertTrue(res1["is_error"])
                        self.assertEqual(res1["result"], t2c_email_filter.ACCOUNT_EMAIL_BLOCKED_MESSAGE)
                        self.assertNotIn("operator.test@example.org", json.dumps(f1).lower())
                        self.assertFalse(ad._make_hold_store().inspect_account(pf.handle.account_hold_key).held)
                        self.assertEqual(budget.consecutive_missing_usage, 0)
                        self.assertIsNone(budget._held_reason)

                    withheld = _run_turn("SPLIT_LEAK", include_partial=False)
                    self.assertFalse(any(frame.get("type") == "stream_event" for frame in withheld))
                    blocked = next(frame for frame in withheld if frame.get("type") == "result")
                    self.assertTrue(blocked["is_error"])
                    self.assertEqual(blocked["result"], t2c_email_filter.ACCOUNT_EMAIL_BLOCKED_MESSAGE)
                    self.assertNotIn("operator.test@example.org", json.dumps(withheld).lower())
                    self.assertFalse(ad._make_hold_store().inspect_account(pf.handle.account_hold_key).held)

                    # 2. Overlapping non-matching prefix flushes cleanly without losing characters
                    f2 = _run_turn("PREFIX_NO_MATCH")
                    deltas2 = [f["event"]["delta"]["text"] for f in f2 if f.get("type") == "stream_event" and f["event"].get("type") == "content_block_delta"]
                    self.assertEqual("".join(deltas2), "See Operator.Team")

                    # 3. tools/call argument leak -> blocked before sandbox ever receives tools/call; zero hold/strike
                    f3 = _run_turn("TOOL_ARG_LEAK")
                    self.assertEqual(tool_calls_seen, [])
                    res3 = next(f for f in f3 if f.get("type") == "result")
                    self.assertEqual(res3["result"], t2c_email_filter.ACCOUNT_EMAIL_BLOCKED_MESSAGE)
                    self.assertFalse(ad._make_hold_store().inspect_account(pf.handle.account_hold_key).held)

                    # 4. Longer email containing account email as substring does NOT trigger exemption (3rd block proves 0 strikes -> not retired!)
                    f4 = _run_turn("Check sub.Operator.Test@Example.ORG please")
                    res4 = next(f for f in f4 if f.get("type") == "result")
                    self.assertEqual(res4["result"], t2c_email_filter.ACCOUNT_EMAIL_BLOCKED_MESSAGE)

                    # 5. Exact bounded email in Turn 5 triggers launch-scoped exemption across fresh holder processes (Turn 5 & Turn 6!)
                    f5 = _run_turn("Use operator.test@example.org in the header")
                    res5 = next(f for f in f5 if f.get("type") == "result")
                    self.assertFalse(res5["is_error"], f5)
                    self.assertEqual(res5["result"], "Echo: Operator.Test@Example.ORG and operator.test@example.org")

                    f6 = _run_turn("Repeat it on a fresh holder process")
                    res6 = next(f for f in f6 if f.get("type") == "result")
                    self.assertFalse(res6["is_error"], f6)
                    self.assertEqual(res6["result"], "Echo: Operator.Test@Example.ORG and operator.test@example.org")

                    # 6. Missing account.email writes plain notice to stderr ONCE across two turns without crashing
                    stderr_buf = io.StringIO()
                    omit_flag[0] = True
                    with mock.patch("sys.stderr", stderr_buf):
                        f7 = _run_turn("NO_EMAIL_1")
                        f8 = _run_turn("NO_EMAIL_2")
                    self.assertFalse(next(f for f in f7 if f.get("type") == "result")["is_error"])
                    self.assertFalse(next(f for f in f8 if f.get("type") == "result")["is_error"])
                    self.assertEqual(stderr_buf.getvalue().count(t2c_email_filter.ACCOUNT_EMAIL_INACTIVE_NOTICE), 1)
                finally:
                    rel_stop.set()
                    t_rel.join(timeout=3.0)

    def test_full_chain_signed_out_detection_status_preflight_and_multi_provider_fallback(self) -> None:
        """Signed-out detection across running turn, status, preflight, narrowed refusal, and multi-provider fallback."""
        import io
        from oc_claude import t2c_pin, t2c_profiles, t2c_relay, t2c_session_adapter, t2c_shim
        from oc_providers.catalog import LaunchRefusedError
        from oc_providers.contracts import InstancePreflight, ReadinessState

        so_script = r"""#!/usr/bin/env python3
import json, os, sys
model = "claude-sonnet-4-6"
holder_sid = "11111111-1111-4111-8111-111111111111"
for i, a in enumerate(sys.argv):
    if a == "--model" and i + 1 < len(sys.argv):
        model = sys.argv[i + 1]
    elif a.startswith("--model="):
        model = a.split("=", 1)[1]
    elif a == "--session-id" and i + 1 < len(sys.argv):
        holder_sid = sys.argv[i + 1]
    elif a.startswith("--session-id="):
        holder_sid = a.split("=", 1)[1]
mode = os.environ.get("TEST_SO_MODE", "auth_err")
def send(obj):
    sys.stdout.write(json.dumps(obj) + "\n")
    sys.stdout.flush()
for raw in sys.stdin:
    msg = json.loads(raw)
    mtype = msg.get("type")
    if mtype == "control_request" and msg["request"]["subtype"] == "initialize":
        acct = {"apiKeySource": "none", "apiProvider": "firstParty"}
        if mode != "missing_sub":
            acct["subscriptionType"] = "max"
            acct["email"] = "user@example.org"
        send({
            "type": "control_response",
            "response": {
                "subtype": "success", "request_id": msg["request_id"],
                "response": {
                    "commands": [], "agents": [], "output_style": "default", "available_output_styles": ["default"],
                    "models": [{"value": model, "displayName": "Sonnet", "description": "Sonnet"}],
                    "account": acct, "claude_code_version": "2.1.257",
                    "remote_control_available": False, "remote_control_auto_enable": False,
                    "ide_rc_auto_enable_gate": False, "current_permission_mode": "default",
                },
            },
        })
    elif mtype == "user":
        send({
            "type": "system", "subtype": "init", "uuid": "11111111-1111-4111-8111-111111111111",
            "session_id": holder_sid, "cwd": "/sandbox/app", "tools": ["mcp__opencode__read"],
            "mcp_servers": [{"name": "opencode", "status": "connected", "source": "sdk"}], "model": model,
            "permissionMode": "default", "slash_commands": [], "plugins": [], "skills": [],
            "apiKeySource": "none", "claude_code_version": "2.1.257",
        })
        send({
            "type": "result", "subtype": "error_during_execution", "is_error": True,
            "result": "Failed to authenticate: OAuth session expired and could not be refreshed",
            "errors": ["invalid_grant"],
            "session_id": holder_sid, "stop_reason": "end_turn",
            "usage": {"input_tokens": 5, "output_tokens": 1},
        })
"""
        with tempfile.TemporaryDirectory(prefix="oc-so-e2e-") as td:
            base = Path(td)
            os.chmod(base, 0o700)
            cfg_root, sbox_root, state_root, home_dir, inst_src = (
                base / "cfg", base / "opencode-sandbox", base / "state", base / "home", base / "inst",
            )
            for d in (cfg_root, sbox_root, state_root, home_dir, inst_src):
                d.mkdir(mode=0o700)
                os.chmod(d, 0o700)
            exe = inst_src / "claude"
            exe.write_text(so_script, encoding="utf-8")
            exe.chmod(0o700)

            mgr = t2c_profiles.ClaudeProfileManager(
                home_dir=home_dir, state_root=state_root, sandbox_root=sbox_root,
            )
            rec = mgr.connect(
                "work",
                install_root=inst_src,
                auth_runner=lambda _b, c: (
                    (c / ".credentials.json").write_text('{"remaining":true,"size":369}', encoding="utf-8"),
                    os.chmod(c / ".credentials.json", 0o600),
                    t2c_profiles.AuthStatusResult("2.1.257", "claude", "11111111-1111-4111-8111-111111111111"),
                )[-1],
                stream=io.StringIO(),
                billing_prompt_fn=lambda _p: "y",
            )
            so_mode = ["auth_err"]
            probe_mode = ["logged_in"]
            spawn_count = [0]

            def _runner_so(**kwargs):
                spawn_count[0] += 1
                kwargs["holder_env"] = {**kwargs["holder_env"], "TEST_SO_MODE": so_mode[0]}
                return _fake_runner_factory(**kwargs)

            def _probe_so(**_kwargs) -> bool:
                if probe_mode[0] == "raise":
                    raise RuntimeError("probe unavailable")
                return probe_mode[0] == "signed_out"

            ad = t2c_session_adapter.ClaudeT2cSessionAdapter(
                home_dir=home_dir, config_root=cfg_root, sandbox_root=sbox_root, state_root=state_root,
                mounted_homes=(sbox_root,), runner_factory=_runner_so,
                version_probe_fn=lambda r, p: (p.claude_version, t2c_pin.compute_tree_digest(r)),
            )
            ad._auth_status_probe_fn = _probe_so
            claude_spec = ProviderInstanceSpec(kind="claude", label="work", auth_mode="subscription", enabled=True, tools="on")
            openai_spec = ProviderInstanceSpec(kind="openai", label="personal", auth_mode="subscription", enabled=True)
            cfg_single = ProviderConfig(
                instances=(claude_spec,), provider_defaults={"claude": "work"},
                launch=LaunchDefaults(default_provider=("claude", "work"), default_model="claude-sonnet-4-6"),
            )
            plan = plan_interactive_launch(
                instance_name="default", cwd="app", provider_filter="", cli_ui_mode="full",
                config=cfg_single, adapters={"claude": ad}, terminal=_AutoTerminal(),
            )
            pf = plan.admitted[0]
            slot_root = base / "slot"
            slot_root.mkdir(mode=0o700)
            os.chmod(slot_root, 0o700)
            tok = "tok-so-e2e-0123456789abcdef012345"
            budget = LaunchBudgetCoordinator().budget_for("claude--work", "claude/work")
            ad.configure_launch_context(derived_cwd="/sandbox/app", foreign_model_labels={}, claude_slot_count=1)
            with ad.open_slot(
                pf, slot_index=0, slot_root=slot_root, port=0, worker_token=tok,
                acknowledged_exposure_digest="", on_revoke=lambda _idx: None, request_budget=budget,
            ) as handle:
                rel_stop = threading.Event()
                bound: list[int] = []
                ready = threading.Event()
                t_rel = threading.Thread(
                    target=t2c_relay.serve,
                    kwargs=dict(
                        lease_status=lambda: "terminal" if rel_stop.is_set() else "active",
                        lease_active=lambda: not rel_stop.is_set(),
                        active_record=b"inc_so 1 active\n",
                        proof=handle.job.relay_proof,
                        provider_socket_path=handle.job.provider_socket,
                        port=0,
                        on_bound=lambda p: (bound.append(p), ready.set()),
                    ),
                    daemon=True,
                )
                t_rel.start()
                self.assertTrue(ready.wait(timeout=3.0))
                handle.activate_route()
                try:
                    mounts = t2c_session_adapter.prepare_claude_agent_mounts(
                        base / "launch", plan=plan, slot_ports={"claude--work": bound[0]}, slot_tokens={"claude--work": tok},
                    )
                    oid = t2c_session_adapter.claude_opaque_model_id("claude--work", "claude-sonnet-4-6", tok)

                    def _run_turn() -> list[dict]:
                        in_r, in_w = os.pipe()
                        out_r, out_w = os.pipe()
                        shim_env = {
                            **t2c_launch.EXPECTED_SDK_ENV_CONSTANTS,
                            "CLAUDE_CONFIG_DIR": t2c_launch.SANDBOX_EMPTY_CLAUDE_CONFIG_DIR,
                        }
                        argv = [
                            "/run/oc-claude/shim", "--output-format", "stream-json", "--input-format", "stream-json",
                            "--verbose", "--model", oid, "--allowedTools=mcp__opencode__*", "--tools=",
                            "--setting-sources=", "--strict-mcp-config", "--permission-mode=dontAsk",
                            "--no-session-persistence", "--settings", '{"disableAllHooks":true}',
                        ]
                        def _run_s():
                            try:
                                t2c_shim.run_shim(argv, env=shim_env, cwd="/sandbox/app", routes_path=mounts.routes_path, stdin_fd=in_r, stdout_fd=out_w)
                            finally:
                                os.close(in_r)
                                os.close(out_w)
                        th = threading.Thread(target=_run_s, daemon=True)
                        th.start()
                        os.write(in_w, t2c_protocol.encode_t2c_line({
                            "type": "control_request", "request_id": "init1",
                            "request": {
                                "subtype": "initialize", "appendSystemPrompt": "rules", "systemPromptSnapshot": False, "skills": [],
                                "sdkMcpServers": ["opencode"],
                                "sdkMcpServerManifests": {"opencode": {
                                    "initializeResult": {"protocolVersion": "2025-11-25", "capabilities": {"tools": {}}, "serverInfo": {"name": "opencode", "version": "1.0.0"}},
                                    "toolsListResult": {"tools": [{"name": "read", "description": "Read", "inputSchema": {"type": "object"}}]},
                                }},
                                "hooks": {"PreToolUse": [{"hookCallbackIds": ["h0"]}], "PostToolUse": [{"hookCallbackIds": ["h1"]}]},
                            },
                        }))
                        seen: list[dict] = []
                        with os.fdopen(out_r, "rb") as reader:
                            for raw in reader:
                                fr = json.loads(raw)
                                seen.append(fr)
                                ft = fr.get("type")
                                if (
                                    ft == "control_response"
                                    and isinstance(fr.get("response"), dict)
                                    and fr["response"].get("request_id") == "init1"
                                    and fr["response"].get("subtype") == "success"
                                ):
                                    os.write(in_w, t2c_protocol.encode_t2c_line({
                                        "type": "user", "uuid": "22222222-2222-4222-8222-222222222241",
                                        "parent_tool_use_id": None, "client_composed": True,
                                        "message": {"role": "user", "content": [{"type": "text", "text": "hi"}]},
                                    }))
                                elif ft in ("result", "holder_error"):
                                    break
                        os.close(in_w)
                        th.join(timeout=5.0)
                        return seen

                    # A. Transient 401 where confined auth status still says loggedIn=true or raises -> NOT falsely marked signed out!
                    label_dir = mgr.profiles_root / "work"
                    cfg_name = rec.config_dir.name
                    f_trans = _run_turn()
                    res_trans = next(f for f in f_trans if f.get("type") == "result")
                    self.assertEqual(res_trans["result"], t2c_profiles.format_signed_out_message("work"))
                    self.assertIsNone(t2c_profiles.read_profile_signed_out_reason(label_dir, label="work", cfg_dir_name=cfg_name, sandbox_root=sbox_root))

                    probe_mode[0] = "raise"
                    _run_turn()
                    self.assertIsNone(t2c_profiles.read_profile_signed_out_reason(label_dir, label="work", cfg_dir_name=cfg_name, sandbox_root=sbox_root))

                    # Also exercise _record_signed_out_after_holder edge branches (None probe, non-security ClaudeProfileError, stopped/revoked skip)
                    broker_obj = handle.broker
                    saved_probe = broker_obj._auth_status_signed_out_fn
                    r_pipe, w_pipe = os.pipe()
                    try:
                        broker_obj._auth_status_signed_out_fn = None
                        broker_obj._record_signed_out_after_holder("auth_error_result", model="claude-sonnet-4-6", out_w=w_pipe)
                        self.assertIsNone(t2c_profiles.read_profile_signed_out_reason(label_dir, label="work", cfg_dir_name=cfg_name, sandbox_root=sbox_root))
                        broker_obj._record_signed_out_after_holder("initialize_missing_subscription", model="claude-sonnet-4-6", out_w=w_pipe)
                        self.assertEqual(
                            t2c_profiles.read_profile_signed_out_reason(label_dir, label="work", cfg_dir_name=cfg_name, sandbox_root=sbox_root),
                            "initialize_missing_subscription",
                        )
                        (label_dir / t2c_profiles._SIGNED_OUT_FILE).unlink()
                        # Non-security ClaudeProfileError (e.g. auth_status_timeout): fallback only for initialize_missing_subscription
                        broker_obj._auth_status_signed_out_fn = lambda: (_ for _ in ()).throw(
                            t2c_profiles.ClaudeProfileError("auth_status_timeout", "timed out")
                        )
                        broker_obj._record_signed_out_after_holder("auth_error_result", model="claude-sonnet-4-6", out_w=w_pipe)
                        self.assertIsNone(t2c_profiles.read_profile_signed_out_reason(label_dir, label="work", cfg_dir_name=cfg_name, sandbox_root=sbox_root))
                        broker_obj._record_signed_out_after_holder("initialize_missing_subscription", model="claude-sonnet-4-6", out_w=w_pipe)
                        self.assertEqual(
                            t2c_profiles.read_profile_signed_out_reason(label_dir, label="work", cfg_dir_name=cfg_name, sandbox_root=sbox_root),
                            "initialize_missing_subscription",
                        )
                        (label_dir / t2c_profiles._SIGNED_OUT_FILE).unlink()
                    finally:
                        broker_obj._auth_status_signed_out_fn = saved_probe
                        os.close(r_pipe)
                        os.close(w_pipe)

                    # B. Real invalid_grant where confined auth status says loggedIn=false -> marked signed out (zero hold!)
                    probe_mode[0] = "signed_out"
                    f_so = _run_turn()
                    res_so = next(f for f in f_so if f.get("type") == "result")
                    self.assertEqual(res_so["result"], t2c_profiles.format_signed_out_message("work"))
                    self.assertEqual(
                        t2c_profiles.read_profile_signed_out_reason(label_dir, label="work", cfg_dir_name=cfg_name, sandbox_root=sbox_root),
                        "auth_status_logged_out",
                    )
                    self.assertFalse(ad._make_hold_store().inspect_account(pf.handle.account_hold_key).held)

                    # B2. Subsequent turn on the SAME live broker refuses immediately before spawn
                    spawns_before_b2 = spawn_count[0]
                    f_b2 = _run_turn()
                    self.assertEqual(spawn_count[0], spawns_before_b2)
                    res_b2 = next(f for f in f_b2 if f.get("type") == "result")
                    self.assertTrue(res_b2.get("is_error"))
                    self.assertEqual(res_b2["errors"], [t2c_profiles.format_signed_out_message("work")])
                    self.assertEqual(res_b2["result"], t2c_profiles.format_signed_out_message("work"))
                    ctrl_b2 = next(f for f in f_b2 if f.get("type") == "control_response")
                    self.assertEqual(ctrl_b2["response"]["subtype"], "error")
                    self.assertEqual(ctrl_b2["response"]["request_id"], "init1")
                    self.assertEqual(ctrl_b2["response"]["error"], t2c_profiles.format_signed_out_message("work"))

                    # C. initialize missing_subscription_type when probe raises -> still emits signed-out message & records marker (zero hold!)
                    (label_dir / t2c_profiles._SIGNED_OUT_FILE).unlink()
                    so_mode[0] = "missing_sub"
                    probe_mode[0] = "raise"
                    f_msub = _run_turn()
                    res_msub = next(f for f in f_msub if f.get("type") == "result")
                    self.assertEqual(res_msub["result"], t2c_profiles.format_signed_out_message("work"))
                    self.assertEqual(
                        t2c_profiles.read_profile_signed_out_reason(label_dir, label="work", cfg_dir_name=cfg_name, sandbox_root=sbox_root),
                        "initialize_missing_subscription",
                    )
                    self.assertFalse(ad._make_hold_store().inspect_account(pf.handle.account_hold_key).held)

                    # C2. P2-3: stopped/revoked skips probe; claude_egress_refused revokes; post_run_state_anomaly latches hold (zero signed-out.json)
                    (label_dir / t2c_profiles._SIGNED_OUT_FILE).unlink()
                    probe_calls = [0]
                    def _counting_probe() -> bool:
                        probe_calls[0] += 1
                        return True
                    r_p23, w_p23 = os.pipe()
                    try:
                        broker_obj._auth_status_signed_out_fn = _counting_probe
                        broker_obj._stopped.set()
                        broker_obj._record_signed_out_after_holder("initialize_missing_subscription", model="claude-sonnet-4-6", out_w=w_p23)
                        self.assertEqual(probe_calls[0], 0)
                        broker_obj._stopped.clear()
                        broker_obj._revoked.set()
                        broker_obj._record_signed_out_after_holder("initialize_missing_subscription", model="claude-sonnet-4-6", out_w=w_p23)
                        self.assertEqual(probe_calls[0], 0)
                        broker_obj._revoked.clear()

                        # claude_egress_refused -> revokes broker, does NOT write signed-out.json
                        broker_obj._auth_status_signed_out_fn = lambda: (_ for _ in ()).throw(
                            t2c_profiles.ClaudeProfileError("claude_egress_refused", "blocked")
                        )
                        broker_obj._record_signed_out_after_holder("initialize_missing_subscription", model="claude-sonnet-4-6", out_w=w_p23)
                        self.assertTrue(broker_obj._revoked.is_set())
                        self.assertIsNone(t2c_profiles.read_profile_signed_out_reason(label_dir, label="work", cfg_dir_name=cfg_name, sandbox_root=sbox_root))
                        self.assertFalse(ad._make_hold_store().inspect_account(pf.handle.account_hold_key).held)
                        broker_obj._revoked.clear()

                        # post_run_state_anomaly -> latches durable hold, does NOT write signed-out.json
                        broker_obj._auth_status_signed_out_fn = lambda: (_ for _ in ()).throw(
                            t2c_profiles.ClaudeProfileError("post_run_state_anomaly", "unexpected artifact")
                        )
                        broker_obj._record_signed_out_after_holder("initialize_missing_subscription", model="claude-sonnet-4-6", out_w=w_p23)
                        self.assertTrue(broker_obj._revoked.is_set())
                        self.assertIsNone(t2c_profiles.read_profile_signed_out_reason(label_dir, label="work", cfg_dir_name=cfg_name, sandbox_root=sbox_root))
                        insp_hold = ad._make_hold_store().inspect_account(pf.handle.account_hold_key)
                        self.assertTrue(insp_hold.held)
                        self.assertEqual(insp_hold.reason, "post_run_state_anomaly")
                    finally:
                        broker_obj._auth_status_signed_out_fn = saved_probe
                        os.close(r_p23)
                        os.close(w_p23)
                finally:
                    rel_stop.set()
                    t_rel.join(timeout=3.0)

            # Clear P2-3 test hold after slot closes and restore signed-out marker for section D
            plan_rec = ad._make_hold_store().prepare_recovery(pf.handle.account_hold_key, affected_labels=("work",))
            ad._make_hold_store().execute_recovery(plan_rec)
            t2c_profiles.record_profile_signed_out(
                mgr.profiles_root / "work",
                label="work",
                cfg_dir_name=rec.config_dir.name,
                reason="initialize_missing_subscription",
                sandbox_root=sbox_root,
                now_unix=1700000002,
            )

            # D. status, preflight, narrowed refusal, and multi-provider launch fallback!
            status_buf = io.StringIO()
            self.assertEqual(mgr.status(stream=status_buf), 0)
            self.assertIn("- work: signed out | run `oc-sandbox claude connect work --install-root PATH`", status_buf.getvalue())

            pf_so = ad.preflight_instance(claude_spec)
            self.assertEqual(pf_so.readiness, ReadinessState.DISCONNECTED)
            self.assertEqual(pf_so.route_policy, t2c_profiles.format_signed_out_message("work"))

            class _FakeOpenAiAdapter:
                def is_qualified(self, auth_mode: str, placement: str) -> bool:
                    return auth_mode == "subscription" and placement == "sandbox"
                def preflight_instance(self, spec: ProviderInstanceSpec) -> InstancePreflight:
                    return InstancePreflight(spec=spec, readiness=ReadinessState.READY, models=("gpt-5.4",), route_policy="ok")
                def active_label(self) -> str:
                    return "personal"

            cfg_multi = ProviderConfig(
                instances=(claude_spec, openai_spec),
                provider_defaults={"claude": "work", "openai": "personal"},
                launch=LaunchDefaults(default_provider=("openai", "personal"), default_model="gpt-5.4"),
            )
            term_lines: list[str] = []
            class _CapTerminal(_AutoTerminal):
                def write(self, msg: str) -> None:
                    term_lines.append(msg)
            multi_plan = plan_interactive_launch(
                instance_name="default", cwd="app", provider_filter="", cli_ui_mode="full",
                config=cfg_multi, adapters={"claude": ad, "openai": _FakeOpenAiAdapter()}, terminal=_CapTerminal(),
            )
            self.assertEqual([item.spec.qualified_name for item in multi_plan.admitted], ["openai/personal"])
            self.assertEqual(len(multi_plan.excluded), 1)
            self.assertTrue(any("claude/work" in line and "signed out" in line and "oc-sandbox claude connect work --install-root PATH" in line for line in term_lines), term_lines)

            with self.assertRaises(LaunchRefusedError) as narrow_err:
                plan_interactive_launch(
                    instance_name="default", cwd="app", provider_filter="claude/work", cli_ui_mode="full",
                    config=cfg_multi, adapters={"claude": ad, "openai": _FakeOpenAiAdapter()}, terminal=_AutoTerminal(),
                )
            self.assertIn("signed out", str(narrow_err.exception))
            self.assertIn("oc-sandbox claude connect work --install-root PATH", str(narrow_err.exception))

    def test_after_interrupt_e2e_esc_permission_close_and_crash_retirement(self) -> None:
        """Esc and close settles without a hold. A native crash retires the broker with a recovery notice.

        measured where: measured with OpenCode 2.3.0 (@176289122, @178128000-@178129600):
        Permission.reply("reject") leaves tools/call open with zero sandbox frames and arms EK=300000ms;
        closing OpenCode via /exit, Ctrl+C, or closed terminal sends SIGTERM first so the sandbox shim
        exits cleanly and delivers sandbox_closed EOF to ClaudeT2cHolder.
        """
        import socket as sock_mod
        from oc_claude import t2c_accounting, t2c_egress_bridge, t2c_launch, t2c_pin, t2c_profiles, t2c_protocol
        from oc_claude.t2c_session_adapter import ClaudeBrokerOptions, ClaudeT2cBroker, SpawnedClaudeProcess
        from oc_providers.catalog import claude_opaque_model_id
        from oc_providers.launch_limits import LaunchBudgetCoordinator
        from oc_providers.ordinary_holds import OrdinaryHoldStore

        def _send_framed(sock: sock_mod.socket, obj: dict[str, object]) -> None:
            raw = t2c_protocol.encode_t2c_line(obj)
            sock.sendall(struct.pack("!I", len(raw)) + raw)

        def _recv_framed(sock: sock_mod.socket, timeout_s: float = 5.0) -> dict[str, object]:
            sock.settimeout(timeout_s)
            hdr = b""
            while len(hdr) < 4:
                chunk = sock.recv(4 - len(hdr))
                if not chunk:
                    raise EOFError("eof")
                hdr += chunk
            flen = struct.unpack("!I", hdr)[0]
            body = b""
            while len(body) < flen:
                chunk = sock.recv(flen - len(body))
                if not chunk:
                    raise EOFError("eof")
                body += chunk
            return json.loads(body.decode("utf-8"))

        with tempfile.TemporaryDirectory(prefix="oc-pkg5-e2e-") as td:
            base = Path(td)
            base.chmod(0o700)
            sbox = base / "sbox"
            sbox.mkdir(mode=0o700)
            inst_root = base / "profiles" / "work" / "claude-bin"
            inst_root.mkdir(parents=True, mode=0o700)
            ep = inst_root / "claude"
            ep.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            ep.chmod(0o500)
            tree_sha = t2c_pin.compute_tree_digest(inst_root)
            cfg_dir = base / "profiles" / "work" / "cfg-0123456789abcdef"
            cfg_dir.mkdir(parents=True, mode=0o700)
            (base / "profiles" / "work").chmod(0o700)
            holds_root = base / "holds"
            holds_root.mkdir(mode=0o700)
            ledger_dir = base / "ledger"
            ledger_dir.mkdir(mode=0o700)
            ak = "a" * 64
            t2c_profiles.write_billing_attestation(
                base / "profiles" / "work",
                t2c_profiles.prompt_billing_attestation(
                    label="work", account_hold_key=ak, prompt_fn=lambda _p: "y", ttl_days=30,
                ),
                sandbox_root=sbox,
            )
            pin = t2c_pin.ClaudeBinaryPin(
                entrypoint_relpath="claude",
                tree_sha256=tree_sha,
                claude_version="2.1.257",
                sdk_version=t2c_launch.PINNED_SDK_VERSION,
            )
            snap = t2c_session_adapter.ClaudeProfileSnapshot(
                label="work",
                account_hold_key=ak,
                install_root=inst_root,
                binary_pin=pin,
                observed_claude_version="2.1.257",
                models=("claude-sonnet-4-6",),
                config_dir=cfg_dir,
            )
            hold_store = OrdinaryHoldStore(holds_root, provider="claude")
            ledger = t2c_accounting.DurableRollingLedger(ledger_dir)
            budget = LaunchBudgetCoordinator().budget_for("claude--work", "claude/work")
            tok = "tok_" + "b" * 32
            proof = b"\x55" * 32
            opaque = claude_opaque_model_id("claude/work", "claude-sonnet-4-6", tok)
            sock_path = base / "broker.sock"

            fake_claude_code = (
                "import json, sys, time\n"
                "sid = next(a.split('=', 1)[1] for a in sys.argv if a.startswith('--session-id='))\n"
                "def emit(o): sys.stdout.write(json.dumps(o) + '\\n'); sys.stdout.flush()\n"
                "for raw in sys.stdin:\n"
                "    m = json.loads(raw)\n"
                "    if m.get('type') == 'control_request' and m['request'].get('subtype') == 'initialize':\n"
                "        emit({'type':'control_response','response':{'subtype':'success','request_id':m['request_id'],'response':{\n"
                "            'commands':[],'agents':[],'account':{'apiProvider':'firstParty','subscriptionType':'Claude Max','email':'alice@example.org'},\n"
                "            'claude_code_version':'2.1.257','remote_control_available':False,'remote_control_auto_enable':False,\n"
                "            'ide_rc_auto_enable_gate':False,'current_permission_mode':'default'}}})\n"
                "        emit({'type':'system','subtype':'init','uuid':'11111111-1111-4111-8111-111111111111','session_id':sid,\n"
                "            'cwd':'/sandbox','tools':['mcp__opencode__read'],'mcp_servers':[{'name':'opencode','status':'connected','source':'sdk'}],\n"
                "            'model':'claude-sonnet-4-6','permissionMode':'default','slash_commands':[],'plugins':[],'skills':[],\n"
                "            'apiKeySource':'none','claude_code_version':'2.1.257'})\n"
                "    elif m.get('type') == 'user':\n"
                "        emit({'type':'stream_event','session_id':sid,'parent_tool_use_id':None,'event':{'type':'message_start','message':{'id':'m1','type':'message','role':'assistant','model':'claude-sonnet-4-6','content':[],'usage':{'input_tokens':110,'output_tokens':1}}}})\n"
                "        emit({'type':'stream_event','session_id':sid,'parent_tool_use_id':None,'event':{'type':'content_block_start','index':0,'content_block':{'type':'tool_use','id':'tu1','name':'mcp__opencode__read','input':{}}}})\n"
                "        emit({'type':'assistant','session_id':sid,'parent_tool_use_id':None,'message':{'id':'m1','type':'message','role':'assistant','model':'claude-sonnet-4-6','content':[{'type':'tool_use','id':'tu1','name':'mcp__opencode__read','input':{'file':'.env'}}],'usage':{'input_tokens':110,'output_tokens':10}}})\n"
                "        emit({'type':'stream_event','session_id':sid,'parent_tool_use_id':None,'event':{'type':'message_delta','delta':{'stop_reason':'tool_use'},'usage':{'output_tokens':35}}})\n"
                "        emit({'type':'stream_event','session_id':sid,'parent_tool_use_id':None,'event':{'type':'message_stop'}})\n"
                "        emit({'type':'control_request','request_id':'tc_e2e','request':{'subtype':'mcp_message','server_name':'opencode','message':{'jsonrpc':'2.0','id':1,'method':'tools/call','params':{'name':'read','arguments':{}}}}})\n"
                "        if '--fixture-crash-after-tool' in sys.argv: sys.exit(2)\n"
                "        time.sleep(30)\n"
            )
            bridge_dirty = [False]
            crash_after_tool = [False]

            def _runner(*, holder_argv, **_kw) -> SpawnedClaudeProcess:
                fixture_args = ("--fixture-crash-after-tool",) if crash_after_tool[0] else ()
                proc = subprocess.Popen(
                    [sys.executable, "-u", "-c", fake_claude_code, *holder_argv[1:], *fixture_args],
                    stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                )
                def _snap(revoke: bool):
                    c2u = 601 if (revoke and bridge_dirty[0]) else 600
                    return t2c_egress_bridge.EgressActivitySnapshot(
                        conns_started_seq=1, c2u_bytes=c2u, u2c_bytes=1000,
                        active_handshakes=0, pending_to_upstream=0, awaiting_reply_conns=0,
                        workers_drained=revoke,
                        tool_wait_dispatch_seq=1, tool_wait_fresh_bytes=0,
                        tool_wait_reused_bytes=1 if revoke and bridge_dirty[0] else 0,
                    )
                def _kill():
                    final = _snap(True)
                    if proc.poll() is None:
                        proc.kill()
                    return final
                return SpawnedClaudeProcess(
                    proc=proc,
                    kill_fn=_kill,
                    query_egress_snapshot=_snap,
                    begin_tool_wait_dispatch=lambda: _snap(False),
                )

            brk = ClaudeT2cBroker(
                snapshot=snap,
                socket_path=sock_path,
                relay_proof=proof,
                worker_token=tok,
                allowed_opaque_models={opaque: "claude-sonnet-4-6"},
                projected_models=({"value": opaque, "displayName": "Sonnet", "description": "Sonnet"},),
                hold_store=hold_store,
                rolling_ledger=ledger,
                request_budget=budget,
                tools_enabled=True,
                options=ClaudeBrokerOptions(
                    runner_factory=_runner,
                    work_root=base / "work",
                    profile_dir=base / "profiles" / "work",
                    sandbox_root=sbox,
                    locks_dir=base / "locks",
                    version_probe_fn=lambda _r, _p: ("2.1.257", tree_sha),
                    feature_flags_fn=lambda _c: {},
                ),
            )
            (base / "work").mkdir(mode=0o700)
            brk.start()
            try:
                def _open_and_wait_tool(*, wait_for_crash: bool = False) -> None:
                    cli = sock_mod.socket(sock_mod.AF_UNIX, sock_mod.SOCK_STREAM)
                    try:
                        cli.connect(str(sock_path))
                        payload = json.dumps({
                            "worker_token": tok,
                            "argv": ["shim", f"--model={opaque}", "--include-partial-messages"],
                            "cwd": "/sandbox",
                            "env": {
                                **t2c_launch.EXPECTED_SDK_ENV_CONSTANTS,
                                "CLAUDE_AGENT_SDK_VERSION": t2c_launch.PINNED_SDK_VERSION,
                                "CLAUDE_CONFIG_DIR": t2c_launch.SANDBOX_EMPTY_CLAUDE_CONFIG_DIR,
                            },
                        }).encode("utf-8")
                        cli.sendall(t2c_relay.PROOF_PREFIX + proof + struct.pack("!I", len(payload)) + payload)
                        _send_framed(cli, {
                            "type": "control_request", "request_id": "init-e2e",
                            "request": {
                                "subtype": "initialize",
                                "hooks": {
                                    "PreToolUse": [{"hookCallbackIds": ["hook_0"]}],
                                    "PostToolUse": [{"hookCallbackIds": ["hook_1"]}],
                                },
                                "appendSystemPrompt": "OpenCode rules",
                                "systemPromptSnapshot": False,
                                "skills": [],
                                "sdkMcpServers": ["opencode"],
                                "sdkMcpServerManifests": {
                                    "opencode": {
                                        "initializeResult": {
                                            "protocolVersion": "2025-11-25",
                                            "capabilities": {"tools": {}},
                                            "serverInfo": {"name": "opencode", "version": "1.0.0"},
                                        },
                                        "toolsListResult": {
                                            "tools": [{
                                                "name": "read",
                                                "description": "Read a file",
                                                "inputSchema": {"type": "object", "properties": {"path": {"type": "string"}}},
                                            }],
                                        },
                                    },
                                },
                            },
                        })
                        f0 = _recv_framed(cli)
                        self.assertEqual(f0["type"], "control_response", f0)
                        f1 = _recv_framed(cli)
                        self.assertEqual(f1["type"], "system", f1)
                        _send_framed(cli, {
                            "type": "user", "uuid": "33333333-3333-4333-8333-333333333333",
                            "parent_tool_use_id": None, "client_composed": True,
                            "message": {"role": "user", "content": [{"type": "text", "text": "read .env"}]},
                        })
                        while True:
                            fr = _recv_framed(cli)
                            if fr.get("type") == "control_request" and fr.get("request", {}).get("subtype") == "mcp_message":
                                break
                        if wait_for_crash:
                            with self.assertRaises(EOFError):
                                while True:
                                    _recv_framed(cli)
                        # Simulate OpenCode closing after Esc on permission prompt (zero sandbox reply, EOF!)
                    finally:
                        cli.close()
                    deadline = time.monotonic() + 5.0
                    while brk.has_active_clients() and time.monotonic() < deadline:
                        time.sleep(0.02)

                # Case 1: Bridge idle & unchanged -> settles known usage (110 + 35 = 145), ZERO hold!
                _open_and_wait_tool()
                insp_clean = hold_store.inspect_account(ak)
                self.assertFalse(insp_clean.held, f"unexpected hold on clean tool-wait close: {insp_clean}")
                used_5h, _ = ledger.check_headroom(0)
                self.assertEqual(used_5h, 145)

                # Case 2: This unmeasured pin sent a new byte. Closing books the possible follow-up.
                bridge_dirty[0] = True
                _open_and_wait_tool()
                self.assertFalse(hold_store.inspect_account(ak).held)
                used_5h, _ = ledger.check_headroom(0)
                self.assertEqual(used_5h, 2 * 145 + 1_032_768)

                # Case 3: An unexplained native exit must still leave a durable hold.
                crash_after_tool[0] = True
                _open_and_wait_tool(wait_for_crash=True)
                insp_held = hold_store.inspect_account(ak)
                self.assertTrue(insp_held.held)
                self.assertEqual(insp_held.reason, "ambiguous_send_hold")

                self.assertTrue(brk._revoked.is_set())
                notice = brk.post_exit_notice()
                self.assertIn("ambiguous_send_hold", notice)
                self.assertIn("oc-sandbox claude recover-hold work", notice)
            finally:
                brk.close()


class ClaudeDialogRepairTests(unittest.TestCase):
    def setUp(self):
        self.repair = t2c_session_adapter
        temporary = tempfile.TemporaryDirectory(prefix="oc-claude-repair-")
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        model = "claude-sonnet-4-6"
        slot = ProviderInstanceSpec(kind="claude", label="work", enabled=True, auth_mode="subscription", tools="on")
        self.plan = ResolvedLaunchPlan(
            (InstancePreflight(slot, ReadinessState.READY, (model,)),), (), {},
            slot.scoped_id, model, "full", "default",
        )
        self.ports = {slot.scoped_id: 8401}
        self.tokens = {slot.scoped_id: "synthetic-worker-token"}
        self.adapter = t2c_session_adapter.ClaudeT2cSessionAdapter(home_dir=self.root, sandbox_root=self.root / "sandbox")

    def _stage(self):
        return t2c_session_adapter.prepare_claude_agent_mounts(
            self.root, plan=self.plan, slot_ports=self.ports, slot_tokens=self.tokens, enable_dialog_repair=True,
        )

    def _config(self, *, plan=None, enabled=True):
        return build_multi_provider_opencode_config(
            plan=plan or self.plan, adapters={"claude": self.adapter}, slot_ports=self.ports, slot_tokens=self.tokens,
            claude_dialog_repair=enabled,
        )

    def test_only_exact_full_claude_entry_is_valid(self):
        cfg = self._config()
        self.assertEqual(cfg["plugins"], [self.repair.DIALOG_REPAIR_MOUNT])
        self.assertNotIn("plugins", self._config(plan=replace(self.plan, ui_mode="mini"), enabled=False))
        for updates, plan, expected in (
            ({"plugins": ["/sandbox/other-plugin"]}, self.plan, True),
            ({"plugins": [self.repair.DIALOG_REPAIR_MOUNT] * 2}, self.plan, True),
            ({}, self.plan, False),
            ({}, replace(self.plan, ui_mode="mini"), True),
        ):
            with self.subTest(updates=updates, ui_mode=plan.ui_mode, mounted=expected):
                with self.assertRaises(ProviderIntegrityError):
                    validate_opencode_config(
                        {**cfg, **updates}, plan=plan, slot_ports=self.ports, slot_tokens=self.tokens,
                        claude_agent_provider=True, claude_dialog_repair=expected,
                    )
        missing = {key: value for key, value in cfg.items() if key != "plugins"}
        with self.assertRaises(ProviderIntegrityError):
            validate_opencode_config(
                missing, plan=self.plan, slot_ports=self.ports, slot_tokens=self.tokens,
                claude_agent_provider=True, claude_dialog_repair=True,
            )

    def test_worker_config_and_mounts_follow_launch_admission(self):
        from oc_openai.proof_gate import ProofGate
        from oc_providers.prepared_route import PreparedRouteProjection

        mount = self.repair.DIALOG_REPAIR_MOUNT
        claude_id, claude_model = self._config()["model"].split("/", 1)
        gate = SimpleNamespace(
            approval=SimpleNamespace(scoped_provider_id=claude_id, approved_model=claude_model),
            _disable_provider_tools=ProofGate._disable_provider_tools,
        )

        def harden(config):
            self.assertNotIn("plugins", config)
            return ProofGate.harden_opencode_config(gate, config)

        gate.harden_opencode_config = harden
        proof = SimpleNamespace(proof_gate=gate)
        model = "gpt-5.2"
        openai = _StubHttpProviderAdapter("openai", "work", (model,))
        slot, = openai.discover_instances()
        gpt_plan = replace(self.plan, admitted=(openai.preflight_instance(slot),),
                           initial_provider_id=slot.scoped_id, initial_model=model)
        ports = {**self.ports, slot.scoped_id: 8402}
        tokens = {**self.tokens, slot.scoped_id: "synthetic-gpt-token"}
        adapters = {"claude": self.adapter, "openai": openai}
        for case, plan, projection, options, plugins, has_claude in (
            ("full", self.plan, None, None, [mount], True),
            ("mini", replace(self.plan, ui_mode="mini"), None, None, None, True),
            ("proof", self.plan, None, proof, ["-opencode.tool.*"], True),
            ("prepared", gpt_plan, PreparedRouteProjection(gpt_plan, ()), None, ["-opencode.tool.*"], False),
            ("no-claude", gpt_plan, None, None, None, False),
        ):
            with self.subTest(case=case):
                root = self.root / case
                root.mkdir(mode=0o700)
                config = session_broker._session_worker_config(plan, adapters, ports, tokens, projection, options)
                self.assertEqual(config.get("plugins"), plugins)
                mounts = session_broker._prepare_claude_session_mounts(
                    root, {"cwd": "project"}, plan, adapters, ports, tokens,
                    enable_dialog_repair=config.get("plugins") == [mount],
                )
                if not has_claude:
                    self.assertIsNone(mounts)
                else:
                    self.assertIsNotNone(mounts)
                    expected = root / self.repair.DIALOG_REPAIR_DIRNAME if plugins == [mount] else None
                    self.assertEqual(mounts.dialog_repair_dir, expected)
                self.assertEqual((root / self.repair.DIALOG_REPAIR_DIRNAME).is_dir(), plugins == [mount])
                config_path = session_broker._write_session_opencode_config(root, config)
                session_broker._validate_agent_claude_config(plan, config_path, mounts, options)

    def test_config_refuses_explicit_repair_in_proof_or_without_builtin_claude(self):
        config = self._config()
        for hardened, builtin in ((True, True), (False, False)):
            with self.subTest(hardened=hardened, builtin=builtin):
                with self.assertRaisesRegex(ProviderIntegrityError, "Invalid Claude dialog repair config"):
                    validate_opencode_config(
                        config, plan=self.plan, slot_ports=self.ports, slot_tokens=self.tokens,
                        proof_hardened=hardened, claude_agent_provider=builtin, claude_dialog_repair=True,
                    )

    def test_stage_filesystem_error_refuses_launch_preparation(self):
        (self.root / self.repair.DIALOG_REPAIR_DIRNAME).mkdir(mode=0o700)
        with self.assertRaises(FileExistsError):
            self._stage()

    def test_created_agent_verifies_config_and_exact_read_only_package_binding(self):
        from test_openai_session_broker import _hardening_sample_spec

        mounts = self._stage()
        cfg = self._config()
        cfg_path = session_broker._write_session_opencode_config(self.root, cfg)
        xdg = self.root / "opencode-xdg"
        spec = _hardening_sample_spec()
        coord = session_broker._SessionSlotCoordinator(threading.Event())
        self.addCleanup(coord.release_slot_root_pins)
        agent = "c" * 64
        result = subprocess.CompletedProcess([], 0, stdout=agent.encode("ascii"), stderr=b"")
        bindings = [
            {"Type": "bind", "Source": str(source), "Destination": destination, "RW": False}
            for source, destination in (
                (xdg, "/etc/opencode-xdg"),
                (cfg_path, "/etc/opencode/opencode.json"),
                (mounts.shim_path, "/run/oc-claude/shim"),
                (mounts.routes_path, "/etc/oc-claude/routes.json"),
                (mounts.empty_config_dir, "/run/oc-claude/empty-config"),
                (mounts.dialog_repair_dir, self.repair.DIALOG_REPAIR_MOUNT),
            )
        ]
        applied = {
            "HostConfig": {
                "SecurityOpt": ["no-new-privileges", f"label=level:{spec['level']}", f"seccomp={spec['seccomp']}"],
                "LogConfig": {"Type": "none"},
                "Ulimits": [{"Name": "RLIMIT_CORE", "Soft": 0, "Hard": 0}],
            },
            "Config": {
                "Labels": {"oc.hardening": spec["hardening"]},
                "Env": [
                    "XDG_CONFIG_HOME=/etc/opencode-xdg",
                    "BASH_ENV=/etc/opencode-xdg/restore-xdg.sh",
                    "ENV=/etc/opencode-xdg/restore-xdg.sh",
                    "OPENCODE_CLAUDE_PATH=/run/oc-claude/shim",
                    "CLAUDE_CONFIG_DIR=/run/oc-claude/empty-config",
                ],
            },
        }

        def start(bindings_override, *, config_path=cfg_path, staged=mounts, plan=self.plan, proof=None):
            with (patch.object(session_broker, "podman", return_value=result) as podman,
                  patch.object(session_broker, "inspected", return_value={**applied, "Mounts": bindings_override})):
                self.assertEqual(session_broker._start_session_agent(
                    spec, plan, config_path, xdg, coord, proof, claude_mounts=staged,
                ), agent)
                self.assertIn(f"{mounts.dialog_repair_dir}:{self.repair.DIALOG_REPAIR_MOUNT}:ro,Z,nosuid,nodev,noexec",
                              podman.call_args.args)

        start(bindings)
        for invalid in (
            bindings[:-1],
            [*bindings[:-1], {**bindings[-1], "RW": True}],
            [*bindings[:-1], {**bindings[-1], "Source": str(self.root / "foreign")}],
            [*bindings, bindings[-1]],
            [entry for entry in bindings if entry["Source"] != str(cfg_path)],
        ):
            with self.assertRaisesRegex(RuntimeError, "Agent container failed hardening verification"):
                start(invalid)

        with self.assertRaisesRegex(ValueError, "plugin entry"):
            start(bindings, staged=replace(mounts, dialog_repair_dir=None))
        with self.assertRaisesRegex(ValueError, "outside hardened proof"):
            start(bindings, proof=object())
        with self.assertRaisesRegex(ValueError, "exact Full config entry"):
            start(bindings, plan=replace(self.plan, ui_mode="mini"))
        with self.assertRaisesRegex(ValueError, "session root"):
            start(bindings, staged=replace(
                mounts, dialog_repair_dir=self.root / "foreign" / self.repair.DIALOG_REPAIR_DIRNAME,
            ))
        wrong_path = self.root / "other-opencode.json"
        wrong_path.write_bytes(cfg_path.read_bytes())
        with self.assertRaisesRegex(ValueError, "exact Full config entry"):
            start(bindings, config_path=wrong_path)
        with self.assertRaisesRegex(ValueError, "Invalid staged OpenCode config"):
            wrong_path.write_text("[]", encoding="ascii")
            start(bindings, config_path=wrong_path)
        original = cfg_path.read_bytes()
        cfg_path.chmod(0o600)
        cfg_path.write_text(json.dumps(self._config(enabled=False)), encoding="ascii")
        with self.assertRaisesRegex(ValueError, "exact Full config entry"):
            start(bindings)
        cfg_path.write_bytes(original)
        cfg_path.chmod(0o444)

        (mounts.dialog_repair_dir / "extra.mjs").write_text("", encoding="ascii")
        with self.assertRaisesRegex(ValueError, "Unexpected Claude dialog repair package entries"):
            start(bindings)

    def test_embedded_hook_has_only_the_claude_abort_assignment(self):
        manifest = json.loads(self.repair.DIALOG_REPAIR_MANIFEST)
        self.assertEqual(manifest["exports"], {"./server": "./server.mjs"})
        module = self.repair.DIALOG_REPAIR_MODULE.decode("ascii")
        self.assertIn('api.session.hook("context"', module)
        self.assertIn('{ providerID: "claude-agent" }', module)
        self.assertIn('context?.model?.providerID !== "claude-agent"', module)
        self.assertIn('message?.role !== "tool" && message?.role !== "assistant"', module)
        self.assertIn('part?.type !== "tool-result"', module)
        self.assertIn('part.providerMetadata?.["claude-agent"]', module)
        self.assertEqual(re.findall(r"metadata\.(\w+)\s*=(?!=)\s*([^;]+);", module), [("toolAborted", "false")])
        self.assertIn("try {", module)
        self.assertIn("} catch {", module)

    def test_staged_directory_refuses_wrong_name_owner_and_mode(self):
        repair = self._stage().dialog_repair_dir
        with self.assertRaisesRegex(ValueError, "Invalid staged Claude dialog repair directory"):
            self.repair.validate_staged_dialog_repair(repair.with_name("wrong"))
        uid = os.geteuid()
        with patch.object(self.repair.os, "geteuid", return_value=uid + 1):
            with self.assertRaisesRegex(ValueError, "Unsafe staged Claude dialog repair directory"):
                self.repair.validate_staged_dialog_repair(repair)
        repair.chmod(0o750)
        with self.assertRaisesRegex(ValueError, "Unsafe staged Claude dialog repair directory"):
            self.repair.validate_staged_dialog_repair(repair)

    def test_staged_file_refuses_wrong_owner_mode_link_size_and_type(self):
        repair = self._stage().dialog_repair_dir
        module = repair / "server.mjs"
        unsafe = "Unsafe staged Claude dialog repair file"
        uid = os.geteuid()
        with patch.object(self.repair.os, "geteuid", side_effect=[uid, uid + 1]):
            with self.assertRaisesRegex(ValueError, unsafe):
                self.repair.validate_staged_dialog_repair(repair)

        module.chmod(0o600)
        with self.assertRaisesRegex(ValueError, unsafe):
            self.repair.validate_staged_dialog_repair(repair)
        module.chmod(0o400)

        extra_link = self.root / "second-link"
        os.link(module, extra_link)
        with self.assertRaisesRegex(ValueError, unsafe):
            self.repair.validate_staged_dialog_repair(repair)
        extra_link.unlink()

        module.chmod(0o600)
        module.write_bytes(b"")
        module.chmod(0o400)
        with self.assertRaisesRegex(ValueError, unsafe):
            self.repair.validate_staged_dialog_repair(repair)

        module.unlink()
        os.mkfifo(module, mode=0o400)
        with self.assertRaisesRegex(ValueError, unsafe):
            self.repair.validate_staged_dialog_repair(repair)

    def test_staged_package_checks_exact_bytes_and_entries(self):
        repair = self._stage().dialog_repair_dir
        self.assertEqual((repair / "package.json").read_bytes(), self.repair.DIALOG_REPAIR_MANIFEST)
        module = repair / "server.mjs"
        self.assertEqual(module.read_bytes(), self.repair.DIALOG_REPAIR_MODULE)
        module.chmod(0o600)
        module.write_bytes(self.repair.DIALOG_REPAIR_MODULE.replace(b"false", b"true ", 1))
        module.chmod(0o400)
        with self.assertRaisesRegex(ValueError, "bytes do not match"):
            self.repair.validate_staged_dialog_repair(repair)

if __name__ == "__main__":
    unittest.main()
