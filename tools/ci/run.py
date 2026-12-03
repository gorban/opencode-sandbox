#!/usr/bin/env python3
"""Run the portable CI checks against the current working files."""

import argparse
from contextlib import contextmanager
from dataclasses import dataclass
import os
from pathlib import Path
import re
import shutil
import stat
import sys
import tempfile

if __package__:
    from .supervisor import CheckError, supervise
else:
    from supervisor import CheckError, supervise


ROOT = Path(__file__).resolve().parents[2]
SYSTEM_PATH = '/usr/bin:/bin'
SUITE_TIMEOUT = 120
SECURITY_SUITE_TIMEOUT = 240
TOOL_TIMEOUT = 30
SHELLCHECK_VERSION = '0.9.0'
MAX_LOG_BYTES = 1024 * 1024
ORDINARY_DUAL_PROVIDER_SPIKE = 'docs/prds/spikes/i4f/ordinary-dual-provider'


@dataclass(frozen=True)
class Suite:
    name: str
    path: str
    command: tuple[str, ...]
    unittest: bool = False
    stub_security: bool = False


def discover(name, filename):
    command = ('python3', '-B', '-m', 'unittest', 'discover', '-s', 'tests', '-p', filename)
    return Suite(name, f'tests/{filename}', command, unittest=True)


def script(name, path, *interpreter, unittest=False, stub_security=False):
    return Suite(name, path, (*interpreter, path), unittest=unittest, stub_security=stub_security)


SUITES = (
    discover('Controller core', 'test_controller_core.py'),
    discover('Restricted orchestrator text proof', 'test_orchestrator_text.py'),
    discover('Orchestrator proof module refusals', 'test_orchestrator_module_edges.py'),
    discover('Google account binding', 'test_google_account_binding.py'),
    discover('Google authorization callback', 'test_google_auth_offer.py'),
    discover('Google workstation enrollment command', 'test_google_connect.py'),
    discover('Google fixture case custody', 'test_google_case_custody.py'),
    discover('Google initial enrollment', 'test_google_enrollment.py'),
    discover('Google LOAD metadata projection', 'test_google_load_projection.py'),
    discover('Google initial native session', 'test_google_enrollment_session.py'),
    discover('Google metadata transport', 'test_google_metadata_destination.py'),
    discover('Google native metadata ingress', 'test_google_metadata_ingress.py'),
    discover('Google owner metadata workflow', 'test_google_metadata_workflow.py'),
    discover('Google native artifact staging', 'test_google_native_artifacts.py'),
    discover('Google CLI offline artifact verifier', 'test_google_native_cli_verifier.py'),
    discover('Google native browser handoff', 'test_google_native_browser.py'),
    discover('Google native enrollment dialogue', 'test_google_native_enrollment_acp.py'),
    discover('Google offline ACP fixture', 'test_google_offline_acp.py'),
    discover('Google native namespace fd mount', 'test_google_native_namespace.py'),
    discover('Google native peer authority', 'test_google_native_peer.py'),
    discover('Google native private connector', 'test_google_native_proxy.py'),
    discover('Google native service retirement', 'test_google_native_service.py'),
    discover('Google native metadata transport', 'test_google_native_transport.py'),
    discover('Google OAuth exchange', 'test_google_oauth_exchange.py'),
    discover('Google module refusals', 'test_google_module_edges.py'),
    discover('Google registration storage', 'test_google_registration.py'),
    discover('Google synthetic ACP text adapter', 'test_google_text_adapter.py'),
    discover('Google inert text relay construction', 'test_google_text_relay.py'),
    Suite(
        'Google native holder evidence offline',
        'docs/prds/spikes/i4c/native-holder/test_evidence.py',
        ('python3', '-B', '-m', 'unittest', 'discover',
         '-s', 'docs/prds/spikes/i4c/native-holder', '-p', 'test_evidence.py'),
        unittest=True,
    ),
    Suite(
        'Google native holder owner offline',
        'docs/prds/spikes/i4c/native-holder/test_owner.py',
        ('python3', '-B', '-m', 'unittest', 'discover',
         '-s', 'docs/prds/spikes/i4c/native-holder', '-p', 'test_owner.py'),
        unittest=True,
    ),
    Suite(
        'UI contract generated code',
        'docs/prds/spikes/m/ui-contract/harness/test_generated.py',
        ('python3', '-B', '-m', 'unittest', 'discover',
         '-s', 'docs/prds/spikes/m/ui-contract/harness', '-p', 'test_generated.py'),
        unittest=True,
    ),
    discover('Bridge merge core', 'bridge_merge_core.py'),
    discover('Bridge unit records and setup lock', 'test_bridge_unit_and_setup_lock.py'),
    script('Launcher and setup lifecycle', 'tests/setup-lifecycle.py', 'python3', '-B', unittest=True),
    discover('Launch recovery and OpenCode runner', 'test_launch_recovery_and_opencode_run.py'),
    script('Host state leaves', 'tests/host_state_leaves.py', 'python3', '-B'),
    script('Worktree shell', 'tests/worktrees.sh', 'bash'),
    script('Worktree review regressions', 'tests/worktree_review_regressions.py', 'python3', '-B'),
    script('Worktree state regressions', 'tests/worktree_state_regressions.py', 'python3', '-B'),
    discover('OpenCode update supervisor', 'test_opencode_supervisor.py'),
    discover('OpenCode update frames and promotion', 'test_opencode_update.py'),
    script('Postgres host stubs', 'tests/postgres-host.sh', 'bash'),
    script('Isolated parallel runner mocks', 'tests/parallel-isolated-test.py', 'python3', '-B'),
    script('Isolated parallel runner source audit', 'tests/parallel-isolated.py', 'python3', '-B'),
    discover('Host bridge script coverage', 'test_bridge_script.py'),
    script('Security stubs', 'tests/security.sh', 'bash', stub_security=True),
    discover('CI runner contract', 'test_ci.py'),
    discover('CI supervisor contract', 'test_ci_supervisor.py'),
    discover('CI toolchain contract', 'test_ci_toolchain.py'),
    discover('CI and Sonar tooling refusals', 'test_ci_module_edges.py'),
    discover('Sonar publisher contract', 'test_sonar_publisher.py'),
    discover('Sonar CI consumer contract', 'test_sonar_ci.py'),
    discover('OpenAI operator consent', 'test_openai_cli.py'),
    discover('OpenAI launcher dispatch', 'test_openai_cli_launcher.py'),
    discover('Root provider entry points', 'test_root_entry_points.py'),
    discover('OpenAI attended test harness', 'test_openai_proof_harness.py'),
    discover('OpenAI workstation connection', 'test_openai_connection.py'),
    discover('OpenAI managed retirement', 'test_openai_connection_job.py'),
    discover('OpenAI provider transport', 'test_openai_connection_transport.py'),
    discover('OpenAI inference exposure', 'test_openai_exposure.py'),
    discover('Scoped OpenAI inference exposure', 'test_openai_scoped_exposure.py'),
    discover('OpenAI acceptance integration', 'test_openai_live.py'),
    discover('OpenAI recovery proof', 'test_openai_recovery.py'),
    discover('OpenAI registry integration', 'test_openai_profile_backend.py'),
    discover('OpenAI saved registrations', 'test_openai_profiles.py'),
    discover('OpenAI managed worker', 'test_openai_worker.py'),
    discover('OpenAI managed module refusals', 'test_openai_managed_edges.py'),
    discover('OpenAI canary module refusals', 'test_openai_canary_edges.py'),
    discover('OpenAI session module refusals', 'test_openai_session_edges.py'),
    discover('OpenAI connection and route refusals', 'test_openai_connection_edges.py'),
    discover('OpenAI admission, proof gate and relay refusals', 'test_openai_admission_edges.py'),
    discover('OpenAI worker and cleanup owner refusals', 'test_openai_owner_edges.py'),
    discover('Shared provider contracts', 'test_provider_contracts.py'),
    discover('Provider TOML config', 'test_provider_config.py'),
    discover('Provider profile set schema', 'test_provider_profile_sets.py'),
    discover('Multi-provider catalog', 'test_provider_catalog.py'),
    discover('Canonical ordinary exposure accounting', 'test_exposure_accounting.py'),
    discover('Protected ordinary discovery reader', 'test_ordinary_discovery_reader.py'),
    discover('Strict relay invocation readback', 'test_relay_launch_identity.py'),
    discover('Strict relay container observations', 'test_relay_launch_observation.py'),
    discover('Prepared provider routes and original worker sockets', 'test_prepared_provider_route.py'),
    discover('Mixed-provider launcher and synthetic proof contracts', 'test_mixed_provider_launch.py'),
    discover('Closed Claude stock picker fixture', 'test_claude_picker_fixture.py'),
    Suite(
        'Offline Claude picker source staging',
        'docs/prds/spikes/i4f/claude-picker/source-archive/test_materialize_source.py',
        ('python3', '-B', '-m', 'unittest', 'discover',
         '-s', 'docs/prds/spikes/i4f/claude-picker/source-archive', '-p', 'test_*.py'),
        unittest=True,
    ),
    discover('Google picker fixture', 'test_google_picker_fixture.py'),
    discover('Standing provider approval', 'test_standing_approval.py'),
    discover('Standing subscription policy', 'test_standing_policy.py'),
    discover('OpenAI interactive session leases', 'test_openai_session_leases.py'),
    discover('OpenAI interactive session protocol', 'test_openai_session_protocol.py'),
    discover('OpenAI interactive session broker', 'test_openai_session_broker.py'),
    discover('OpenAI interactive session admission', 'test_openai_session_admission.py'),
    discover('Launcher seccomp profile and container options', 'test_launcher_seccomp.py'),
    discover('Named Claude text fixture protocol', 'test_claude_named_text_protocol.py'),
    discover('Private Claude text turn', 'test_claude_text_turn.py'),
    discover('Named Claude subprocess custody fixture', 'test_claude_named_text_launcher.py'),
    discover('Synthetic named Claude text fixture', 'test_claude_text_fixture.py'),
    discover('Claude offline native holder invariants', 'test_claude_native_holder.py'),
    discover('Claude offline upstream admission', 'test_claude_offline_upstream.py'),
    discover('OpenAI zero-tool canary', 'test_openai_canary.py'),
    discover('OpenAI interactive shell e2e harness', 'test_openai_shell_e2e_harness.py'),
    script('Offline stock Full archive intake',
           'docs/prds/spikes/i4f/stock-text-envelope/check_musl_intake.py',
           'python3', '-B', unittest=True),
    script('Offline musl split package closure',
           'docs/prds/spikes/i4f/stock-text-envelope/check_split_package.py',
           'python3', '-B', unittest=True),
    script('Offline held musl record validation',
           'docs/prds/spikes/i4f/stock-text-envelope/check_held_musl_records.py',
           'python3', '-B', unittest=True),
    Suite(
        'Offline held marker effect preflight',
        'tests/e2e/test_marker_effect_preflight.py',
        ('python3', '-IB', '-m', 'unittest', 'discover',
         '-s', 'tests/e2e', '-p', 'test_marker_effect_preflight.py'),
        unittest=True,
    ),
    script('Offline stock worker tool fixture guards', 'tests/e2e/test_stock_worker_tools_guards.py',
           'python3', '-IB', unittest=True),
    script('Offline stock worker tool-loop turns', 'tests/e2e/test_stock_worker_tools_turns.py',
           'python3', '-IB', unittest=True),
    Suite(
        'Offline stock launcher release custody',
        'docs/prds/spikes/i4f/public-text-admission/test_release_custody.py',
        ('python3', '-B', '-m', 'unittest', 'discover',
         '-s', 'docs/prds/spikes/i4f/public-text-admission', '-p', 'test_release_*.py'),
        unittest=True,
    ),
    script('Offline stock phase replay evidence',
           'docs/prds/spikes/i4f/stock-text-envelope/check_reconcile_phase.py', 'python3', '-B', unittest=True),
    script('Offline stock first-reply evidence',
           'docs/prds/spikes/i4f/stock-text-envelope/check_reconcile_first_reply.py',
           'python3', '-B', unittest=True),
    script('Offline split stock observer evidence',
           'docs/prds/spikes/i4f/stock-text-envelope/check_observer_adapter.py',
           'python3', '-B', unittest=True),
    script('Offline split stock role frame',
           'docs/prds/spikes/i4f/stock-text-envelope/check_stock_role_frame.py',
           'python3', '-B', unittest=True),
    script('Offline split stock session export',
           'docs/prds/spikes/i4f/stock-text-envelope/check_split_export_proof.py',
           'python3', '-B', unittest=True),
    Suite(
        'Offline ordinary launch two-turn evidence',
        'docs/prds/spikes/i4f/ordinary-dual-provider/test_two_turn_lifecycle.py',
        ('python3', '-B', '-m', 'unittest', 'discover',
         '-s', ORDINARY_DUAL_PROVIDER_SPIKE, '-p', 'test_two_turn_lifecycle.py'),
        unittest=True,
    ),
    Suite(
        'Offline Full fake-pair controller',
        'docs/prds/spikes/i4f/ordinary-dual-provider/test_fake_pair_controller.py',
        ('python3', '-B', '-m', 'unittest', 'discover',
         '-s', ORDINARY_DUAL_PROVIDER_SPIKE, '-p', 'test_fake_pair_controller.py'),
        unittest=True,
    ),
    Suite(
        'Offline Full fake-pair attempt closure',
        'docs/prds/spikes/i4f/ordinary-dual-provider/test_attempt_closure.py',
        ('python3', '-B', '-m', 'unittest', 'discover',
         '-s', ORDINARY_DUAL_PROVIDER_SPIKE, '-p', 'test_attempt_closure.py'),
        unittest=True,
    ),
    discover('Supply-chain pinning and image age invariants', 'test_supply_chain_pins.py'),
    discover('Workflow module refusals', 'test_oc_workflow_module_edges.py'),
    discover('Workflow schema and plan compiler', 'test_oc_workflow_schema_plan.py'),
    discover('Workflow hardened SQLite store', 'test_oc_workflow_store.py'),
    discover('Workflow atomic staging and markers', 'test_oc_workflow_staging.py'),
    discover('Workflow statechart engine', 'test_oc_workflow_engine.py'),
    discover('Workflow Option A restart and batch resume', 'test_oc_workflow_restart.py'),
    discover('Workflow built-in pipeline and synthetic routes', 'test_oc_workflow_builtin_pipeline.py'),
    discover('Workflow hardened workspace probe and spool', 'test_oc_workflow_probe.py'),
    discover('Workflow Tier-B Human Inbox resolve and coverage', 'test_oc_workflow_inbox.py'),
    discover('Workflow Wave 1C rulings, migration, GC, and wire adapter', 'test_oc_workflow_wave1c.py'),
    discover('Workflow Wave 1D controller adapter and DP-47 boottime expiry', 'test_oc_workflow_controller_adapter.py'),
    discover('Workflow Wave 2A supervision schema and compiler', 'test_oc_workflow_supervision_schema.py'),
    discover('Workflow Wave 2A supervision policies and host metering', 'test_oc_workflow_supervision_policy.py'),
    discover('Workflow Wave 2A supervision throttler and fairness', 'test_oc_workflow_supervision_throttler.py'),
    discover('Workflow Wave 2A observe-only supervisor runtime', 'test_oc_workflow_supervision_runtime.py'),
    discover('Egress policy and config engine', 'test_oc_egress_policy.py'),
    discover('Egress host view and control IPC', 'test_oc_egress_host_view.py'),
    discover('Egress L7 relay, TLS inspection, and shim', 'test_oc_egress_relay.py'),
    discover('Egress seccomp profile and launcher args', 'test_oc_egress_seccomp_launcher.py'),
    discover('Host tools lockfile comparator', 'test_lockcmp.py'),
    discover('Host tools mise runner and path validation', 'test_host_tools.py'),
    discover('Host tools direct certutil NSS trust management', 'test_nss_trust.py'),
)

SHELL_FILES = (
    'oc-sandbox',
    'tests/host-tools-mise.sh',
    'tests/parallel.sh',
    'tests/postgres-host.sh',
    'tests/bridge-manager-fixture.sh',
    'tests/security.sh',
    'tests/worktrees.sh',
)

PYTHON_FILES = (
    'oc-bridge.py',
    'oc-bridge-unit.py',
    'oc-launch-recovery.py',
    'oc-opencode-run.py',
    'oc-opencode-supervisor.py',
    'oc-opencode-update.py',
    'oc-orchestrate.py',
    'oc-setup-lock.py',
    'oc_bridge_merge.py',
    'oc_controller.py',
    'oc-openai.py',
    'oc-openai-session.py',
    'oc_claude/__init__.py',
    'oc_claude/fixture.py',
    'oc_claude/fixture_custody.py',
    'oc_claude/fixture_protocol.py',
    'oc_claude/native_dispatch.py',
    'oc_claude/native_text.py',
    'oc_claude/session_adapter.py',
    'oc_claude/text_protocol.py',
    'oc_claude/text_turn.py',
    'oc_google/__init__.py',
    'oc_egress/__init__.py',
    'oc_egress/config.py',
    'oc_egress/control_ipc.py',
    'oc_egress/host_view.py',
    'oc_egress/launcher.py',
    'oc_egress/policy.py',
    'oc_egress/relay.py',
    'oc_egress/seccomp.py',
    'oc_egress/shim.py',
    'oc_egress/tls_inspect.py',
    'oc_google/account_binding.py',
    'oc_google/auth_offer.py',
    'oc_google/cold_catalog.py',
    'oc_google/connect.py',
    'oc_google/enrollment.py',
    'oc_google/enrollment_session.py',
    'oc_google/metadata_destination.py',
    'oc_google/metadata_ingress.py',
    'oc_google/metadata_workflow.py',
    'oc_google/native_artifacts.py',
    'oc_google/native_cli_elf.py',
    'oc_google/native_cli_verifier.py',
    'oc_google/native_browser.py',
    'oc_google/native_enrollment_acp.py',
    'oc_google/_offline_acp.py',
    'oc_google/native_namespace.py',
    'oc_google/native_peer.py',
    'oc_google/native_proxy.py',
    'oc_google/native_service.py',
    'oc_google/native_transport.py',
    'oc_google/oauth_exchange.py',
    'oc_google/registration.py',
    'oc_google/text_adapter.py',
    'oc_google/text_broker.py',
    'oc_google/text_delivery.py',
    'oc_google/text_relay.py',
    'oc_google/google_relay_entry.py',
    'oc_google/text_protocol.py',
    'oc_google/text_turn.py',
    'oc_google/tool_continuation.py',
    'oc_google/token_diagnostic.py',
    'oc_google/workstation_io.py',
    'oc_orchestrator/__init__.py',
    'oc_orchestrator/capture.py',
    'oc_orchestrator/claude.py',
    'oc_orchestrator/claude_fixture.py',
    'oc_orchestrator/claude_launch.py',
    'oc_orchestrator/claude_protocol.py',
    'oc_orchestrator/owner.py',
    'oc_orchestrator/protocol.py',
    'oc_orchestrator/relay.py',
    'oc_orchestrator/runtime.py',
    'oc_providers/__init__.py',
    'oc_providers/catalog.py',
    'oc_providers/config.py',
    'oc_providers/contracts.py',
    'oc_providers/exposure_accounting.py',
    'oc_providers/ordinary_discovery_config.py',
    'oc_providers/ordinary_discovery_reader.py',
    'oc_providers/prepared_route.py',
    'oc_providers/registry.py',
    'oc_providers/relay_launch_identity.py',
    'oc_providers/relay_launch_observation.py',
    'oc_providers/standing_approval.py',
    'oc_providers/standing_policy.py',
    'oc_providers/standing_policy_fs.py',
    'oc_providers/standing_policy_records.py',
    'oc_providers/worker_handoff.py',
    'oc_openai/__init__.py',
    'oc_openai/acceptance.py',
    'oc_openai/canary.py',
    'oc_openai/canary_ledger.py',
    'oc_openai/canary_protocol.py',
    'oc_openai/canary_relay.py',
    'oc_openai/canary_runtime.py',
    'oc_openai/cli.py',
    'oc_openai/connection.py',
    'oc_openai/connection_job.py',
    'oc_openai/connection_state.py',
    'oc_openai/exposure.py',
    'oc_openai/scoped_exposure.py',
    'oc_openai/live.py',
    'oc_openai/managed/__init__.py',
    'oc_openai/managed/broker.py',
    'oc_openai/managed/client.py',
    'oc_openai/managed/protocol.py',
    'oc_openai/managed/relay.py',
    'oc_openai/managed/relay_receipt.py',
    'oc_openai/managed/runtime.py',
    'oc_openai/historical_catalog.py',
    'oc_openai/profile_backend.py',
    'oc_openai/profiles.py',
    'oc_openai/proof_gate.py',
    'oc_openai/recovery.py',
    'oc_openai/responses.py',
    'oc_openai/session_adapter.py',
    'oc_openai/ordinary_foreground_owner.py',
    'oc_openai/session_admission.py',
    'oc_openai/session_attach.py',
    'oc_openai/session_broker.py',
    'oc_openai/session_protocol.py',
    'oc_openai/session_relay.py',
    'oc_openai/shell_cleanup_owner.py',
    'oc_openai/worker.py',
    'oc_workflow/__init__.py',
    'oc_workflow/builtin_pipeline.py',
    'oc_workflow/builtin_supervisor.py',
    'oc_workflow/calibration.py',
    'oc_workflow/canonical.py',
    'oc_workflow/controller_adapter.py',
    'oc_workflow/dashboard_adapter.py',
    'oc_workflow/diagram.py',
    'oc_workflow/engine.py',
    'oc_workflow/errors.py',
    'oc_workflow/inbox.py',
    'oc_workflow/metrics.py',
    'oc_workflow/plan.py',
    'oc_workflow/ports.py',
    'oc_workflow/probe.py',
    'oc_workflow/queue.py',
    'oc_workflow/restart.py',
    'oc_workflow/schema.py',
    'oc_workflow/spool.py',
    'oc_workflow/staging.py',
    'oc_workflow/statechart_v2.py',
    'oc_workflow/store.py',
    'oc_workflow/supervision_actions.py',
    'oc_workflow/supervision_policy.py',
    'oc_workflow/supervision_schema.py',
    'oc_workflow/supervisor.py',
    'oc_workflow/throttler.py',
    'tests/bridge_merge_core.py',
    'tests/test_bridge_unit_and_setup_lock.py',
    'tests/claude_picker_fixture.py',
    'tests/claude_picker_guest.py',
    'tests/bridge-staging-isolated.py',
    'tests/test_bridge_script.py',
    'tests/e2e/claude_named_text_child.py',
    'tests/e2e/claude_named_text_launcher.py',
    'tests/e2e/live/conftest.py',
    'tests/e2e/live/openai_canary_driver.py',
    'tests/e2e/live/openai_driver.py',
    'tests/e2e/live/openai_shell_driver.py',
    'tests/e2e/live/run_openai_shell_live.py',
    'tests/e2e/live/test_openai_canary_e2e.py',
    'tests/e2e/live/test_openai_proof.py',
    'tests/e2e/live/test_openai_shell_e2e.py',
    'tests/e2e/marker_effect_preflight.py',
    'tests/e2e/prepared_route_descriptor.py',
    'tests/e2e/stock_worker_tools_capture.py',
    'tests/e2e/stock_worker_tools_guest.py',
    'tests/e2e/stock_worker_tools_host.py',
    'tests/e2e/stock_worker_tools_peer.py',
    'tests/e2e/stock_worker_tools_projection.py',
    'tests/e2e/stock_worker_tools_protocol.py',
    'tests/e2e/stock_worker_tools_history.py',
    'tests/e2e/stock_worker_tools_stream.py',
    'tests/e2e/stock_worker_tools_turns.py',
    'tests/e2e/test_marker_effect_preflight.py',
    'tests/e2e/test_stock_worker_tools_guards.py',
    'tests/e2e/test_stock_worker_tools_turns.py',
    'tests/fixtures/claude_kernel.py',
    'tests/fixtures/claude_native_fixture.py',
    'tests/host_state_leaves.py',
    'tests/orchestrator-owner-loss.py',
    'tests/parallel-isolated-test.py',
    'tests/parallel-isolated.py',
    'tests/postgres-host-real.py',
    'tests/setup-lifecycle.py',
    'tests/test_launch_recovery_and_opencode_run.py',
    'tests/managed-launch-podman-fixture.py',
    'tests/test_ci.py',
    'tests/test_ci_module_edges.py',
    'tests/test_ci_supervisor.py',
    'tests/test_ci_toolchain.py',
    'tests/e2e/claude_native_holder.py',
    'tests/test_claude_native_holder.py',
    'tests/claude_offline_upstream.py',
    'tests/test_claude_offline_upstream.py',
    'tests/test_claude_named_text_launcher.py',
    'tests/test_claude_named_text_protocol.py',
    'tests/test_claude_picker_fixture.py',
    'tests/test_claude_text_fixture.py',
    'tests/test_claude_text_turn.py',
    'tests/test_exposure_accounting.py',
    'tests/test_controller_core.py',
    'tests/google_picker_fixture.py',
    'tests/google_picker_guest.py',
    'tests/test_google_picker_fixture.py',
    'tests/test_mixed_provider_launch.py',
    'tests/test_oc_egress_host_view.py',
    'tests/test_oc_egress_policy.py',
    'tests/test_oc_egress_relay.py',
    'tests/test_oc_egress_seccomp_launcher.py',
    'tests/test_oc_workflow_builtin_pipeline.py',
    'tests/test_oc_workflow_controller_adapter.py',
    'tests/test_oc_workflow_engine.py',
    'tests/test_oc_workflow_inbox.py',
    'tests/test_oc_workflow_module_edges.py',
    'tests/test_oc_workflow_probe.py',
    'tests/test_oc_workflow_restart.py',
    'tests/test_oc_workflow_schema_plan.py',
    'tests/test_oc_workflow_staging.py',
    'tests/test_oc_workflow_store.py',
    'tests/test_oc_workflow_supervision_policy.py',
    'tests/test_oc_workflow_supervision_runtime.py',
    'tests/test_oc_workflow_supervision_schema.py',
    'tests/test_oc_workflow_supervision_throttler.py',
    'tests/test_oc_workflow_wave1c.py',
    'tests/test_openai_canary.py',
    'tests/test_prepared_provider_route.py',
    'tests/test_openai_cli.py',
    'tests/test_openai_cli_launcher.py',
    'tests/test_root_entry_points.py',
    'tests/test_openai_connection.py',
    'tests/test_openai_connection_job.py',
    'tests/test_openai_connection_transport.py',
    'tests/test_openai_connection_edges.py',
    'tests/test_openai_exposure.py',
    'tests/test_openai_scoped_exposure.py',
    'tests/test_openai_canary_edges.py',
    'tests/test_openai_live.py',
    'tests/test_openai_managed_edges.py',
    'tests/test_openai_owner_edges.py',
    'tests/test_openai_profile_backend.py',
    'tests/test_openai_profiles.py',
    'tests/test_openai_proof_harness.py',
    'tests/test_openai_recovery.py',
    'tests/test_openai_session_admission.py',
    'tests/test_launcher_seccomp.py',
    'tests/test_ordinary_discovery_reader.py',
    'tests/test_openai_session_broker.py',
    'tests/test_openai_session_edges.py',
    'tests/test_openai_admission_edges.py',
    'tests/test_openai_session_leases.py',
    'tests/test_openai_session_protocol.py',
    'tests/test_openai_shell_e2e_harness.py',
    'tests/test_openai_worker.py',
    'tests/test_orchestrator_module_edges.py',
    'tests/test_orchestrator_text.py',
    'tests/test_google_account_binding.py',
    'tests/test_google_auth_offer.py',
    'tests/test_google_connect.py',
    'tests/test_google_case_custody.py',
    'tests/test_google_enrollment.py',
    'tests/test_google_enrollment_session.py',
    'tests/test_google_load_projection.py',
    'tests/test_google_metadata_destination.py',
    'tests/test_google_metadata_ingress.py',
    'tests/test_google_metadata_workflow.py',
    'tests/test_google_native_artifacts.py',
    'tests/test_google_native_cli_verifier.py',
    'tests/test_google_native_browser.py',
    'tests/test_google_native_enrollment_acp.py',
    'tests/test_google_offline_acp.py',
    'tests/test_google_native_namespace.py',
    'tests/test_google_native_peer.py',
    'tests/test_google_native_proxy.py',
    'tests/test_google_native_service.py',
    'tests/test_google_native_transport.py',
    'tests/test_google_oauth_exchange.py',
    'tests/test_google_module_edges.py',
    'tests/test_google_registration.py',
    'tests/test_google_text_adapter.py',
    'tests/test_google_text_relay.py',
    'tests/google_tool_continuation_cases.py',
    'tests/google_connect_driver.py',
    'tests/google_home_controller.py',
    'tests/google_registration_fixture.py',
    'tests/google_acp_fixture_child.py',
    'tests/google_acp_fixture_owner.py',
    'tests/google-connect-fixture.py',
    'tests/test_provider_catalog.py',
    'tests/test_provider_config.py',
    'tests/test_provider_contracts.py',
    'tests/test_provider_profile_sets.py',
    'tests/test_relay_launch_identity.py',
    'tests/test_relay_launch_observation.py',
    'tests/test_sonar_ci.py',
    'tests/test_sonar_publisher.py',
    'tests/test_standing_approval.py',
    'tests/test_standing_policy.py',
    'tests/test_supply_chain_pins.py',
    'tests/test_host_tools.py',
    'tests/test_lockcmp.py',
    'tests/test_nss_trust.py',
    'tests/worktree_review_regressions.py',
    'tests/worktree_state_regressions.py',
    'tests/test_opencode_supervisor.py',
    'tests/test_opencode_update.py',
    'tools/host_tools.py',
    'tools/lockcmp.py',
    'tools/nss_trust.py',
    'tools/ci/core_coverage.py',
    'tools/ci/coverage_check.py',
    'tools/ci/run.py',
    'tools/ci/sonar_checkout.py',
    'tools/ci/sonar_ci.py',
    'tools/ci/sonar_cloud.py',
    'tools/ci/sonar_http.py',
    'tools/ci/sonar_coverage.py',
    'tools/ci/sonar_exec.py',
    'tools/ci/sonar_publish.py',
    'tools/ci/sonar_sandbox.py',
    'tools/ci/sonar_state.py',
    'tools/ci/supervisor.py',
    'tools/ci/toolchain.py',
)

SCRATCH_DIRS = {
    'HOME': 'home',
    'TMPDIR': 'tmp',
    'XDG_CACHE_HOME': 'cache',
    'XDG_CONFIG_HOME': 'config',
    'XDG_DATA_HOME': 'data',
    'XDG_STATE_HOME': 'state',
    'XDG_RUNTIME_DIR': 'runtime',
    'XDG_CONFIG_DIRS': 'config-dirs',
    'XDG_DATA_DIRS': 'data-dirs',
}


def file_required(name):
    path = ROOT / name
    if not path.is_file():
        raise CheckError(f'Missing required file {name}')
    return path


def tool_required(name, path):
    executable = shutil.which(name, path=path)
    if executable is None:
        raise CheckError(f'Missing required tool {name}')
    return str(Path(executable).absolute())


def suite_environment(scratch):
    env = {
        'PATH': SYSTEM_PATH,
        'LC_ALL': 'C.UTF-8',
        'PYTHONDONTWRITEBYTECODE': '1',
        'GIT_CONFIG_NOSYSTEM': '1',
        'GIT_CONFIG_GLOBAL': '/dev/null',
        'GIT_CONFIG_COUNT': '0',
        'GIT_TERMINAL_PROMPT': '0',
    }
    for key, name in SCRATCH_DIRS.items():
        directory = scratch / name
        directory.mkdir(mode=0o700)
        env[key] = str(directory)
    return env


def run(command, env, timeout, supervisor, *, scratch, print_output=True):
    # A file avoids a pipe-reading wait if a descendant keeps the log open.
    with tempfile.TemporaryFile(dir=scratch) as log:
        status = None
        try:
            status = supervisor.execute(command, cwd=ROOT, env=env, log=log, timeout=timeout)
        finally:
            log.seek(0)
            data = log.read(MAX_LOG_BYTES + 1)
            output = data[:MAX_LOG_BYTES].decode('utf-8', errors='replace')
            if print_output or status != 0:
                print(output, end='', flush=True)
        if len(data) > MAX_LOG_BYTES:
            raise CheckError(f'Command exceeded the {MAX_LOG_BYTES}-byte log limit: {command!r}')
        if status != 0:
            raise CheckError(f'Command exited with status {status}: {command!r}')
    return output


def scratch_identity(directory):
    info = directory.lstat()
    if not stat.S_ISDIR(info.st_mode) or stat.S_IMODE(info.st_mode) != 0o700 or info.st_uid != os.getuid():
        raise CheckError(f'Scratch directory has unsafe ownership or permissions: {directory}')
    return info.st_dev, info.st_ino


def remove_scratch(directory, identity, supervisor):
    if not supervisor.drained:
        raise CheckError(f'Child exit could not be verified. Retained scratch {directory}')
    if scratch_identity(directory) != identity or not shutil.rmtree.avoids_symlink_attacks:
        raise CheckError(f'Scratch identity could not be verified. Retained scratch {directory}')
    shutil.rmtree(directory)


@contextmanager
def suite_scratch(supervisor):
    directory = Path(tempfile.mkdtemp(prefix='oc-ci-', dir='/tmp'))
    identity = scratch_identity(directory)
    try:
        yield directory
    except BaseException as exc:
        try:
            remove_scratch(directory, identity, supervisor)
        except BaseException as cleanup:
            exc.add_note(str(cleanup))
        raise
    else:
        remove_scratch(directory, identity, supervisor)


def tests(supervisor):
    for name in ('python3', 'bash', 'git'):
        tool_required(name, SYSTEM_PATH)
    for suite in SUITES:
        supervisor.check_interrupted()
        file_required(suite.path)
        print(f'== {suite.name} ==', flush=True)
        with suite_scratch(supervisor) as directory:
            env = suite_environment(directory)
            if suite.stub_security:
                env['OC_TEST_NO_PODMAN'] = '1'
            timeout = SECURITY_SUITE_TIMEOUT if suite.stub_security else SUITE_TIMEOUT
            output = run(suite.command, env, timeout, supervisor, scratch=directory)
        if suite.unittest:
            counts = re.findall(r'^Ran (\d+) tests? in [\d.]+s$', output, re.ASCII | re.MULTILINE)
            if len(counts) != 1 or int(counts[0]) < 1:
                raise CheckError(f'{suite.name} did not report a positive unittest count')
    print('SKIP real Podman security checks (portable profile has no configured isolated fixture)')
    print('SKIP real Postgres acceptance (portable profile has no configured isolated fixture)')
    print('SKIP SELinux/Wayland acceptance (portable profile has no configured isolated fixture)')
    print('SKIP remote acceptance (unavailable in the portable profile)')


def validate_scope():
    # Keep additions to the active source directories visible without scanning archived probes.
    declared = set(SHELL_FILES + PYTHON_FILES)
    scopes = ((ROOT, ''), (ROOT / 'tests', '**/'), (ROOT / 'tools', ''), (ROOT / 'tools/ci', '**/'),
              (ROOT / 'oc_claude', '**/'), (ROOT / 'oc_egress', '**/'), (ROOT / 'oc_google', '**/'),
              (ROOT / 'oc_openai', '**/'), (ROOT / 'oc_providers', '**/'), (ROOT / 'oc_workflow', '**/'))
    for directory, prefix in scopes:
        for pattern in ('*.sh', '*.py'):
            for path in sorted(directory.glob(prefix + pattern)):
                name = path.relative_to(ROOT).as_posix()
                if path.is_file() and name not in declared:
                    raise CheckError(f'Unlisted quality source {name}')


def quality(supervisor):
    validate_scope()
    bash = tool_required('bash', SYSTEM_PATH)
    shellcheck = tool_required('shellcheck', os.environ.get('PATH', os.defpath))
    env = {'PATH': SYSTEM_PATH, 'LC_ALL': 'C.UTF-8'}
    with suite_scratch(supervisor) as scratch:
        print(sys.version.splitlines()[0], flush=True)
        bash_version = run((bash, '--version'), env, TOOL_TIMEOUT, supervisor, scratch=scratch, print_output=False)
        print(bash_version.partition('\n')[0], flush=True)
        version = run((shellcheck, '--version'), env, TOOL_TIMEOUT, supervisor, scratch=scratch)
        versions = re.findall(r'^version: (\S+)$', version, re.MULTILINE)
        if versions != [SHELLCHECK_VERSION]:
            raise CheckError(f'Quality requires ShellCheck {SHELLCHECK_VERSION}')

        for name in SHELL_FILES:
            file_required(name)
            run((bash, '-n', '--', name), env, TOOL_TIMEOUT, supervisor, scratch=scratch)
        for name in PYTHON_FILES:
            supervisor.check_interrupted()
            path = file_required(name)
            compile(path.read_bytes(), name, 'exec', dont_inherit=True)
        run((shellcheck, '--norc', '--severity=error', '--', *SHELL_FILES),
            env, TOOL_TIMEOUT, supervisor, scratch=scratch)
    print(f'Checked {len(SHELL_FILES)} shell files and {len(PYTHON_FILES)} Python files')


def run_supervised(phase):
    supervisor = None
    try:
        with supervise() as supervisor:
            phase(supervisor)
            supervisor.check_interrupted()
        # A handler can still latch a signal during supervisor teardown.
        supervisor.check_interrupted()
    except (CheckError, OSError, SyntaxError, ValueError) as exc:
        print(f'FAIL {exc}', file=sys.stderr)
        for note in getattr(exc, '__notes__', ()):
            print(note, file=sys.stderr)
        return 128 + supervisor.pending if supervisor and supervisor.pending else getattr(exc, 'status', 1)
    return 0


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('phase', choices=('tests', 'quality'))
    args = parser.parse_args()
    return run_supervised({'tests': tests, 'quality': quality}[args.phase])


if __name__ == '__main__':
    sys.exit(main())
