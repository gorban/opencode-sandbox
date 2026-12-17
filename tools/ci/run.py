#!/usr/bin/env python3
"""Run the portable CI checks against the current working files."""

import argparse
import ast
from collections import deque
from contextlib import contextmanager
from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import re
import select
import selectors
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import time

if __package__:
    from .supervisor import CheckError, Children, signal_child, supervise
else:
    from supervisor import CheckError, Children, signal_child, supervise


ROOT = Path(__file__).resolve().parents[2]
SYSTEM_PATH = '/usr/bin:/bin'
CI_LOCALE = 'C.UTF-8'
SUITE_TIMEOUT = 120
SECURITY_SUITE_TIMEOUT = 360
TOOL_TIMEOUT = 30
SHELLCHECK_VERSION = '0.9.0'
MAX_LOG_BYTES = 1024 * 1024
DEFAULT_MAX_WORKERS = 4
MAX_WORKERS = 8
WORKER_LOG_LIMIT = MAX_LOG_BYTES + 64 * 1024
TOTAL_LOG_BUDGET = 32 * 1024 * 1024
PIPE_READ_CHUNK = 65536
WORKER_STOP_GRACE = 4.0
WORKER_TIMEOUT_SLACK = 30
WORKER_POLL_INTERVAL = 0.025
PLAN_PHASE = 'plan-tests'
COHORT_PHASE = 'plan-cohort'
PLAN_TIMEOUT = 15
PLAN_OUTPUT_LIMIT = 128 * 1024
PLAN_PATH_LIMIT = 1024
PLAN_PATH_BYTES = 4096
PLAN_FILE_LIMIT = 4 * 1024 * 1024
PLAN_BLOB_BUDGET = 16 * 1024 * 1024
SUITE_INDEX_TOKEN = re.compile(r'[0-9]+', re.ASCII)
PLAN_BLOB_SIZE = re.compile(rb'[0-9]+\n')
PLAN_SHA = re.compile(rb'[0-9a-f]{40}')
PLAN_NULL_ID = b'0' * 40
PLAN_TREE_ROW = re.compile(rb'(100644|100755) blob ([0-9a-f]{40})')
PLAN_MODE = rb'(000000|100644|100755|120000|160000)'
PLAN_DIFF_ROW = re.compile(rb':' + PLAN_MODE + b' ' + PLAN_MODE + rb' ([0-9a-f]{40}) ([0-9a-f]{40}) ([ADMT])')
PLAN_ELIGIBLE_PATH = 'tests/test_google_text_adapter.py'
PLAN_SUITE_PATHS = frozenset({
    PLAN_ELIGIBLE_PATH, 'tests/test_prepared_provider_route.py', 'tests/test_mixed_provider_launch.py',
})
PLAN_GIT = (
    '/usr/bin/git', '--no-optional-locks', '--no-replace-objects', '--literal-pathspecs',
    '-c', 'core.hooksPath=/dev/null', '-c', 'core.fsmonitor=false', '-c', 'core.quotepath=false',
    '-c', 'core.attributesFile=/dev/null', '-c', 'diff.renames=false', '-c', 'protocol.allow=never',
)
PLAN_GIT_ENV = {
    'PATH': SYSTEM_PATH, 'LC_ALL': CI_LOCALE, 'GIT_CONFIG_NOSYSTEM': '1',
    'GIT_CONFIG_GLOBAL': '/dev/null', 'GIT_NO_LAZY_FETCH': '1', 'GIT_ATTR_NOSYSTEM': '1',
    'GIT_NO_REPLACE_OBJECTS': '1', 'GIT_TERMINAL_PROMPT': '0', 'GIT_OPTIONAL_LOCKS': '0',
    'GIT_PROTOCOL_FROM_USER': '0',
}
ORDINARY_DUAL_PROVIDER_SPIKE = 'docs/prds/spikes/i4f/ordinary-dual-provider'
COHORT_MANDATORY_INTEGRATION_PATHS = frozenset({
    'tests/security.sh',
    'tests/test_provider_contracts.py',
    'tests/test_prepared_provider_route.py',
    'tests/test_mixed_provider_launch.py',
    f'{ORDINARY_DUAL_PROVIDER_SPIKE}/test_two_turn_lifecycle.py',
    f'{ORDINARY_DUAL_PROVIDER_SPIKE}/test_fake_pair_controller.py',
})
COHORT_MANDATORY_SMOKE_PATH = 'tests/e2e/test_stock_worker_tools_turns.py'
COHORT_MANDATORY_SMOKE_TESTS = (
    'SocketHandoffTests.test_durable_pending_precedes_every_byte_and_submission_precedes_continuation',
    'SocketHandoffTests.test_partial_socket_submission_never_qualifies_batch',
    'FixtureTurnsTests.test_cumulative_prefix_comparison_and_exact_one_suffix_per_durable_claim',
)
_COHORT_FAMILY1_SUITES = (
    'tests/test_google_text_adapter.py',
    'tests/test_prepared_provider_route.py',
    'tests/test_ordinary_discovery_reader.py',
    'tests/test_mixed_provider_launch.py',
    'tests/test_exposure_accounting.py',
    'tests/test_openai_session_admission.py',
    'tests/test_google_text_relay.py',
    'tests/test_google_module_edges.py',
)
_COHORT_FAMILY2_SUITES = (
    'tests/test_ordinary_discovery_reader.py',
    'tests/test_prepared_provider_route.py',
    'tests/test_mixed_provider_launch.py',
    'tests/test_openai_session_admission.py',
    'tests/test_root_entry_points.py',
    f'{ORDINARY_DUAL_PROVIDER_SPIKE}/test_attempt_closure.py',
)
_COHORT_FAMILY3_SUITES = (
    'tests/test_prepared_provider_route.py',
    'tests/test_ordinary_discovery_reader.py',
    'tests/test_openai_session_admission.py',
    'tests/test_exposure_accounting.py',
    'tests/test_mixed_provider_launch.py',
    f'{ORDINARY_DUAL_PROVIDER_SPIKE}/test_attempt_closure.py',
)
_COHORT_FAMILY4_SUITES = (
    'tests/test_exposure_accounting.py',
    'tests/test_prepared_provider_route.py',
    'tests/test_ordinary_discovery_reader.py',
    'tests/test_mixed_provider_launch.py',
)
COHORT_MODULE_SUITES = {
    PLAN_ELIGIBLE_PATH: (PLAN_ELIGIBLE_PATH,),
    **dict.fromkeys((
        'oc_google/text_adapter.py',
        'oc_google/text_protocol.py',
        'oc_google/text_turn.py',
        'oc_google/text_relay.py',
        'oc_google/text_delivery.py',
        'oc_google/tool_continuation.py',
    ), _COHORT_FAMILY1_SUITES),
    **dict.fromkeys((
        'oc_providers/ordinary_initial_authorization.py',
        'oc_providers/ordinary_installed_acquisition.py',
        'oc_providers/ordinary_installed_client.py',
        'oc_providers/ordinary_entry_transport.py',
        'oc_providers/ordinary_discovery_reader.py',
        'oc_providers/ordinary_parent_entry.py',
    ), _COHORT_FAMILY2_SUITES),
    **dict.fromkeys((
        'oc_providers/ordinary_composer.py',
        'oc_providers/ordinary_first_dispatch.py',
        'oc_providers/ordinary_first_request.py',
        'oc_providers/ordinary_first_read_capture.py',
        'oc_providers/ordinary_generation_switch.py',
        'oc_providers/ordinary_initial_cutover.py',
        'oc_providers/ordinary_selected_route.py',
        'oc_providers/ordinary_text_delivery.py',
        'oc_providers/ordinary_text_result.py',
        'oc_providers/ordinary_gemini_tool_ingress.py',
        'oc_providers/prepared_route.py',
        'oc_providers/worker_handoff.py',
    ), _COHORT_FAMILY3_SUITES),
    **dict.fromkeys((
        'oc_providers/ordinary_charge_publication.py',
        'oc_providers/ordinary_charged_candidate.py',
        'oc_providers/ordinary_exposure_reservation.py',
        'oc_providers/exposure_accounting.py',
    ), _COHORT_FAMILY4_SUITES),
}


@dataclass(frozen=True)
class Suite:
    name: str
    path: str
    command: tuple[str, ...]
    unittest: bool = False
    stub_security: bool = False
    serial: bool = False


def discover(name, filename, *, serial=False):
    command = ('python3', '-B', '-m', 'unittest', 'discover', '-s', 'tests', '-p', filename)
    return Suite(name, f'tests/{filename}', command, unittest=True, serial=serial)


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
    # Pins /tmp parent st_nlink in tests; run sequentially while no sibling worker mutates /tmp.
    discover('Google inert text relay construction', 'test_google_text_relay.py', serial=True),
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
    discover('Per-instance loopback address and netfilter verification', 'test_oc_net.py'),
    discover('Loopback DNS responder and split-DNS routing', 'test_oc_dns.py'),
)

SHELL_FILES = (
    'oc-sandbox',
    'tests/host-tools-mise.sh',
    'tests/parallel.sh',
    'tests/postgres-host.sh',
    'tests/bridge-manager-fixture.sh',
    'tests/security.sh',
    'tests/worktrees.sh',
    'tools/desktop-entry/oc-sandbox',
    'tools/ordinary-entry/oc-sandbox',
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
    'oc_claude/agent_text_envelope.py',
    'oc_claude/fixture.py',
    'oc_claude/fixture_custody.py',
    'oc_claude/fixture_protocol.py',
    'oc_claude/native_dispatch.py',
    'oc_claude/native_text.py',
    'oc_claude/session_adapter.py',
    'oc_claude/text_protocol.py',
    'oc_claude/text_turn.py',
    'oc_claude/tool_continuation.py',
    'oc_google/__init__.py',
    'oc_egress/__init__.py',
    'oc_egress/config.py',
    'oc_egress/control_ipc.py',
    'oc_egress/host_view.py',
    'oc_egress/launcher.py',
    'oc_egress/loopback_splicer.py',
    'oc_egress/policy.py',
    'oc_egress/relay.py',
    'oc_egress/seccomp.py',
    'oc_egress/shim.py',
    'oc_egress/tls_inspect.py',
    'oc_egress/tun_bridge.py',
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
    'oc_providers/ordinary_active_turn.py',
    'oc_providers/ordinary_charge_publication.py',
    'oc_providers/ordinary_charged_candidate.py',
    'oc_providers/ordinary_composer.py',
    'oc_providers/ordinary_desktop_entry.py',
    'oc_providers/ordinary_discovery_config.py',
    'oc_providers/ordinary_discovery_reader.py',
    'oc_providers/ordinary_entry_client.py',
    'oc_providers/ordinary_entry_codec.py',
    'oc_providers/ordinary_entry_transport.py',
    'oc_providers/ordinary_exposure_reservation.py',
    'oc_providers/ordinary_first_dispatch.py',
    'oc_providers/ordinary_first_read_capture.py',
    'oc_providers/ordinary_first_request.py',
    'oc_providers/ordinary_gemini_tool_ingress.py',
    'oc_providers/ordinary_generation_switch.py',
    'oc_providers/ordinary_initial_authorization.py',
    'oc_providers/ordinary_initial_cutover.py',
    'oc_providers/ordinary_installed_acquisition.py',
    'oc_providers/ordinary_installed_client.py',
    'oc_providers/ordinary_issuer_peer.py',
    'oc_providers/ordinary_parent_entry.py',
    'oc_providers/ordinary_selected_route.py',
    'oc_providers/ordinary_text_delivery.py',
    'oc_providers/ordinary_text_result.py',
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
    'tests/coverage/c_native_namespace.py',
    'tests/coverage/test_c_native_namespace.py',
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
    'tests/go-tls-coverage/prove.py',
    'tests/host_state_leaves.py',
    'tests/js-generator-coverage/prove.py',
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
    'tests/test_oc_dns.py',
    'tests/test_oc_net.py',
    'tests/worktree_review_regressions.py',
    'tests/worktree_state_regressions.py',
    'tests/test_opencode_supervisor.py',
    'tests/test_opencode_update.py',
    'tools/host_tools.py',
    'tools/lockcmp.py',
    'tools/nss_trust.py',
    'tools/oc_dns.py',
    'tools/oc_dns_route.py',
    'tools/oc_net.py',
    'tools/ci/core_coverage.py',
    'tools/ci/coverage_check.py',
    'tools/ci/run.py',
    'tools/ci/sonar_c.py',
    'tools/ci/sonar_checkout.py',
    'tools/ci/sonar_ci.py',
    'tools/ci/sonar_cloud.py',
    'tools/ci/sonar_http.py',
    'tools/ci/sonar_coverage.py',
    'tools/ci/sonar_exec.py',
    'tools/ci/sonar_go.py',
    'tools/ci/sonar_js.py',
    'tools/ci/sonar_publish.py',
    'tools/ci/sonar_r5_python_copy.py',
    'tools/ci/sonar_r5_roles.py',
    'tools/ci/sonar_r5_source.py',
    'tools/ci/sonar_r5_stage.py',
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
        'LC_ALL': CI_LOCALE,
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


def require_tools():
    for name in ('python3', 'bash', 'git'):
        tool_required(name, SYSTEM_PATH)


def run_suites(suites, supervisor):
    for suite in suites:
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


def tests(supervisor, *, jobs=1, selected=None):
    if jobs < 1 or jobs > MAX_WORKERS:
        raise CheckError(f'Invalid worker count {jobs}; expected 1..{MAX_WORKERS}')
    require_tools()
    if selected is not None:
        print(
            f'NOTICE selected diagnostic cohort ({len(selected)}/{len(SUITES)} suites); '
            'full suite remains authoritative',
            flush=True,
        )
    if jobs == 1:
        target = SUITES if selected is None else tuple(SUITES[index] for index in selected)
        run_suites(target, supervisor)
    else:
        run_parallel_tests(supervisor, jobs, indices=selected)
    print('SKIP real Podman security checks (portable profile has no configured isolated fixture)')
    print('SKIP real Postgres acceptance (portable profile has no configured isolated fixture)')
    print('SKIP SELinux/Wayland acceptance (portable profile has no configured isolated fixture)')
    print('SKIP remote acceptance (unavailable in the portable profile)')


@dataclass
class ActiveWorker:
    index: int
    suite: Suite
    proc: subprocess.Popen
    pipe_fd: int | None
    output: bytearray
    deadline: float

    def close_pipe(self):
        if self.pipe_fd is not None:
            fd, self.pipe_fd = self.pipe_fd, None
            os.close(fd)


@dataclass(frozen=True)
class WorkerFailure:
    index: int
    output: bytearray
    message: str
    status: int


def default_jobs():
    return min(DEFAULT_MAX_WORKERS, max(1, os.cpu_count() or 2))


def exit_status(code):
    return 128 - code if code < 0 else code


def dispatch_order(parallel_indices):
    slow = [index for index in parallel_indices if SUITES[index].stub_security]
    rest = [index for index in parallel_indices if not SUITES[index].stub_security]
    return slow + rest


def worker_environment():
    return {'PATH': SYSTEM_PATH, 'LC_ALL': CI_LOCALE, 'PYTHONDONTWRITEBYTECODE': '1'}


def single_suite(supervisor, index):
    require_tools()
    run_suites((SUITES[index],), supervisor)


def spawn_worker(python, script_path, index, env, supervisor):
    suite = SUITES[index]
    read_fd, write_fd = os.pipe()
    try:
        os.set_blocking(read_fd, False)
        supervisor.drained = False
        proc = subprocess.Popen(
            (python, '-B', script_path, 'tests', '--suite', str(index)),
            cwd=ROOT, env=env, stdin=subprocess.DEVNULL,
            stdout=write_fd, stderr=subprocess.STDOUT, start_new_session=True,
        )
    except BaseException:
        os.close(read_fd)
        raise
    finally:
        os.close(write_fd)
    timeout = SECURITY_SUITE_TIMEOUT if suite.stub_security else SUITE_TIMEOUT
    return ActiveWorker(index, suite, proc, read_fd, bytearray(),
                        time.monotonic() + timeout + WORKER_TIMEOUT_SLACK)


def drain_worker_pipe(worker, max_extra):
    added = 0
    while worker.pipe_fd is not None:
        per_worker_left = WORKER_LOG_LIMIT + 1 - len(worker.output)
        limit = min(PIPE_READ_CHUNK, per_worker_left, max_extra - added)
        if limit <= 0:
            break
        try:
            chunk = os.read(worker.pipe_fd, limit)
        except BlockingIOError:
            break
        if not chunk:
            worker.close_pipe()
            break
        worker.output.extend(chunk)
        added += len(chunk)
        if len(worker.output) > WORKER_LOG_LIMIT:
            worker.close_pipe()
            return added, True, False
        if added >= max_extra:
            worker.close_pipe()
            return added, False, True
    return added, False, False


def flush_ready_logs(completed, parallel_indices, next_pos):
    freed = 0
    while next_pos < len(parallel_indices) and parallel_indices[next_pos] in completed:
        data = completed.pop(parallel_indices[next_pos])
        freed += len(data)
        print(data[:WORKER_LOG_LIMIT].decode('utf-8', errors='replace'), end='', flush=True)
        next_pos += 1
    return next_pos, freed


def flush_failure_output(data, exc):
    try:
        print(data[:WORKER_LOG_LIMIT].decode('utf-8', errors='replace'), end='', flush=True)
    except OSError as log_error:
        exc.add_note(f'Failure log could not be reported: {log_error}')


def flush_pending_on_failure(completed, parallel_indices, next_pos, failure, exc):
    while next_pos < len(parallel_indices) and parallel_indices[next_pos] in completed:
        idx = parallel_indices[next_pos]
        flush_failure_output(completed.pop(idx), exc)
        next_pos += 1
    flush_failure_output(failure.output, exc)


def check_active_worker(worker, now, max_extra):
    code = worker.proc.poll()
    added, over_worker, over_total = drain_worker_pipe(worker, max_extra)
    if code is not None:
        worker.close_pipe()
    if over_worker:
        return added, code, WorkerFailure(
            worker.index, worker.output,
            f'Worker log exceeded the {WORKER_LOG_LIMIT}-byte limit: {worker.suite.name}', 1,
        )
    if over_total:
        return added, code, WorkerFailure(
            worker.index, worker.output,
            f'Parallel worker logs exceeded the {TOTAL_LOG_BUDGET}-byte total budget', 1,
        )
    if code is None:
        if now >= worker.deadline:
            return added, None, WorkerFailure(
                worker.index, worker.output,
                f'Worker timed out for {worker.suite.name}', 124,
            )
        return added, None, None
    if code == 0:
        return added, 0, None
    status = exit_status(code)
    return added, code, WorkerFailure(
        worker.index, worker.output,
        f'Suite {worker.suite.name} failed with status {status}', status,
    )


def poll_active_workers(active, completed, total_bytes):
    now = time.monotonic()
    failure = None
    for idx in sorted(active):
        worker = active[idx]
        max_extra = TOTAL_LOG_BUDGET + 1 - total_bytes
        added, code, worker_failure = check_active_worker(worker, now, max_extra)
        total_bytes += added
        if code is not None:
            active.pop(idx)
            if code == 0 and worker_failure is None:
                completed[idx] = worker.output
        if worker_failure is not None and failure is None:
            failure = worker_failure
    return failure, total_bytes


def wait_for_workers(active, pending, jobs):
    if not active or (pending and len(active) < jobs):
        return
    poller = select.poll()
    count = 0
    for worker in active.values():
        if worker.pipe_fd is not None:
            poller.register(worker.pipe_fd, select.POLLIN)
            count += 1
    if count:
        poller.poll(int(WORKER_POLL_INTERVAL * 1000))
    else:
        time.sleep(WORKER_POLL_INTERVAL)


def confirm_drained(supervisor):
    while True:
        state = supervisor.reap(None, set())
        if state is Children.DRAINED:
            return
        if state is Children.LIVE:
            raise CheckError('Parallel workers exited with live children')


def _signal_or_reap_active(active, signalled):
    done = []
    for idx, worker in active.items():
        if worker.proc.poll() is not None:
            done.append(idx)
        elif worker.proc.pid not in signalled:
            signal_child(worker.proc.pid, signal.SIGTERM)
            signalled.add(worker.proc.pid)
    for idx in done:
        active.pop(idx)


def _finalize_stopped_workers(active, drained):
    for worker in active.values():
        if drained and worker.proc.returncode is None:
            worker.proc.returncode = -signal.SIGKILL
    if drained:
        active.clear()


def stop_workers(active, supervisor):
    if not active and supervisor.drained:
        return
    for worker in active.values():
        worker.close_pipe()
    signalled = set()
    deadline = time.monotonic() + WORKER_STOP_GRACE
    while active and time.monotonic() < deadline:
        _signal_or_reap_active(active, signalled)
        if active:
            time.sleep(WORKER_POLL_INTERVAL)
    try:
        supervisor.drain(None)
    finally:
        _finalize_stopped_workers(active, supervisor.drained)


def _cleanup_parallel_failure(active, completed, parallel_indices, next_pos, failure, supervisor, exc):
    try:
        stop_workers(active, supervisor)
    except BaseException as cleanup:
        exc.add_note(f'Worker cleanup could not be verified: {cleanup}')
        raise exc from None
    finally:
        if failure is not None:
            flush_pending_on_failure(completed, parallel_indices, next_pos, failure, exc)


def run_parallel_tests(supervisor, jobs, *, indices=None):
    chosen = tuple(range(len(SUITES))) if indices is None else tuple(indices)
    for index in chosen:
        file_required(SUITES[index].path)
    python = tool_required('python3', SYSTEM_PATH)
    script_path = str(Path(__file__).resolve())
    env = worker_environment()
    parallel_indices = [index for index in chosen if not SUITES[index].serial]
    serial_suites = [SUITES[index] for index in chosen if SUITES[index].serial]
    pending = deque(dispatch_order(parallel_indices))
    active = {}
    completed = {}
    next_pos = 0
    total_bytes = 0
    failure = None

    try:
        while pending or active:
            supervisor.check_interrupted()
            while pending and len(active) < jobs:
                idx = pending.popleft()
                active[idx] = spawn_worker(python, script_path, idx, env, supervisor)
            failure, total_bytes = poll_active_workers(active, completed, total_bytes)
            if failure is not None:
                raise CheckError(failure.message, status=failure.status)
            next_pos, freed = flush_ready_logs(completed, parallel_indices, next_pos)
            total_bytes -= freed
            wait_for_workers(active, pending, jobs)
        confirm_drained(supervisor)
    except BaseException as exc:
        _cleanup_parallel_failure(active, completed, parallel_indices, next_pos, failure, supervisor, exc)
        raise

    run_suites(serial_suites, supervisor)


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
    env = {'PATH': SYSTEM_PATH, 'LC_ALL': CI_LOCALE}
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


def positive_jobs(value):
    if value == 'auto':
        return default_jobs()
    try:
        count = int(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(f'Invalid worker count {value!r}') from exc
    if count < 1 or count > MAX_WORKERS:
        raise argparse.ArgumentTypeError(f'Worker count must be between 1 and {MAX_WORKERS}')
    return count


def suite_index(value):
    try:
        index = int(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(f'Invalid suite index {value!r}') from exc
    if index < 0 or index >= len(SUITES):
        raise argparse.ArgumentTypeError(f'Suite index must be between 0 and {len(SUITES) - 1}')
    return index


def suite_indices(value):
    if not value:
        raise argparse.ArgumentTypeError('Suite index list must not be empty')
    parsed = []
    seen = set()
    for part in value.split(','):
        if not SUITE_INDEX_TOKEN.fullmatch(part):
            raise argparse.ArgumentTypeError(f'Invalid suite index {part!r}')
        index = int(part)
        if index >= len(SUITES):
            raise argparse.ArgumentTypeError(f'Suite index must be between 0 and {len(SUITES) - 1}')
        if index in seen:
            raise argparse.ArgumentTypeError(f'Duplicate suite index {index}')
        seen.add(index)
        parsed.append(index)
    return tuple(sorted(parsed))


class PlanError(RuntimeError):
    pass


class _OncePlanOption(argparse.Action):
    def __call__(self, parser, namespace, values, option_string=None):
        if getattr(namespace, self.dest) is not None:
            parser.error(f'{option_string} may only be set once')
        setattr(namespace, self.dest, values)


def _plan_sha(value):
    if not PLAN_SHA.fullmatch(value.encode('utf-8', 'surrogatepass')):
        raise argparse.ArgumentTypeError('expected a lowercase 40-character commit ID')
    return value


class _PlanGit:
    def __init__(self, supervisor):
        self.supervisor = supervisor
        self.deadline = time.monotonic() + PLAN_TIMEOUT
        self.budget = PLAN_OUTPUT_LIMIT
        self.blob_budget = PLAN_BLOB_BUDGET

    def remaining(self):
        self.supervisor.check_interrupted()
        remaining = self.deadline - time.monotonic()
        if remaining <= 0:
            raise PlanError()
        return remaining

    def __call__(self, *args, payload=b''):
        self.remaining()
        with tempfile.TemporaryFile(dir='/tmp') as source:
            source.write(payload)
            source.seek(0)
            return self._execute(args, source)

    def read_blob(self, oid):
        size_raw = self('cat-file', '-s', oid)
        if not PLAN_BLOB_SIZE.fullmatch(size_raw):
            raise PlanError()
        size = int(size_raw[:-1])
        if size > PLAN_FILE_LIMIT or size > self.blob_budget:
            return None
        self.remaining()
        with tempfile.TemporaryFile(dir='/tmp') as source:
            data = self._execute(('cat-file', 'blob', oid), source, limit=min(PLAN_FILE_LIMIT, self.blob_budget))
        self.blob_budget -= len(data)
        return data

    def _execute(self, args, source, *, limit=None):
        process = None
        self.supervisor.drained = False
        try:
            process = subprocess.Popen(
                (*PLAN_GIT, *args), cwd=ROOT, env=PLAN_GIT_ENV, stdin=source,
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, start_new_session=True,
            )
            output = self._collect(process, limit=limit)
            self._wait(process)
            if process.returncode != 0:
                raise PlanError()
            return output
        finally:
            try:
                if process is not None:
                    try:
                        process.stdout.close()
                    finally:
                        process.stderr.close()
            finally:
                if not self.supervisor.drained:
                    self.supervisor.drain(process)

    def _collect(self, process, *, limit=None):
        output = bytearray()
        remaining = self.budget if limit is None else limit
        with selectors.DefaultSelector() as poller:
            poller.register(process.stdout, selectors.EVENT_READ, output)
            poller.register(process.stderr, selectors.EVENT_READ)
            while poller.get_map():
                for key, _ in poller.select(min(self.remaining(), WORKER_POLL_INTERVAL)):
                    chunk = os.read(key.fd, min(PIPE_READ_CHUNK, remaining + 1))
                    if not chunk:
                        poller.unregister(key.fileobj)
                        continue
                    remaining -= len(chunk)
                    if remaining < 0:
                        raise PlanError()
                    if key.data is not None:
                        key.data.extend(chunk)
        if limit is None:
            self.budget = remaining
        return bytes(output)

    def _wait(self, process):
        signalled = set()
        while True:
            remaining = self.remaining()
            state = self.supervisor.reap(process, signalled)
            if state is Children.DRAINED:
                return
            if state is Children.LIVE and process.returncode is not None:
                raise PlanError()
            time.sleep(min(remaining, WORKER_POLL_INTERVAL))


def _plan_records(raw, width=1):
    if not raw:
        return ()
    records = raw.split(b'\0')
    if records.pop() or len(records) % width or len(records) > width * PLAN_PATH_LIMIT:
        raise PlanError()
    return records


def _plan_path(raw):
    path = raw.decode('utf-8', 'strict')
    if len(raw) > PLAN_PATH_BYTES or any(part in ('', '.', '..') for part in path.split('/')):
        raise PlanError()
    return path


def _plan_unsafe_config(key):
    return key.startswith((b'include.', b'includeif.', b'extensions.partialclone')) or (
        key.startswith(b'remote.') and key.endswith((b'.promisor', b'.partialclonefilter'))
    )


def _plan_exists(path):
    try:
        path.lstat()
    except FileNotFoundError:
        return False
    return True


def _plan_repository(git):
    metadata = git('rev-parse', '--show-object-format', '--is-shallow-repository', '--show-toplevel')
    if metadata != b'sha1\nfalse\n' + os.fsencode(ROOT) + b'\n':
        raise PlanError()
    _plan_config(git, '--local')
    git_dir = _plan_git_directory(git, '--absolute-git-dir')
    if _plan_exists(git_dir / 'config.worktree'):
        _plan_config(git, '--worktree')
    _plan_object_store(_plan_git_directory(git, '--git-common-dir'))


def _plan_config(git, location):
    config = git('config', location, '--no-includes', '--name-only', '-z', '--list')
    if any(_plan_unsafe_config(key.lower()) for key in _plan_records(config)):
        raise PlanError()


def _plan_git_directory(git, option):
    raw = git('rev-parse', '--path-format=absolute', option)
    if not raw.startswith(b'/') or raw.count(b'\n') != 1 or not raw.endswith(b'\n'):
        raise PlanError()
    return Path(os.fsdecode(raw[:-1]))


def _plan_object_store(common):
    unsafe = ('info/grafts', 'objects/info/alternates', 'objects/info/http-alternates')
    if any(_plan_exists(common / name) for name in unsafe):
        raise PlanError()
    with os.scandir(common / 'objects' / 'pack') as entries:
        if any(entry.name.endswith('.promisor') for entry in entries):
            raise PlanError()


@contextmanager
def _plan_open(path, flags, dir_fd=None):
    fd = os.open(path, flags | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=dir_fd)
    try:
        yield fd
    finally:
        os.close(fd)


def _plan_clean_tree(git):
    scope = Path('tools', 'ci').as_posix()
    # Compare the index and held working bytes separately. Git status can hide ignored
    # files and tracked modifications marked assume-unchanged.
    if git('diff-index', '--cached', '--raw', '-z', 'HEAD', '--', scope):
        raise PlanError()
    expected = {}
    tree = git('ls-tree', '-r', '-z', '--full-tree', 'HEAD', '--', scope)
    for record in _plan_records(tree):
        metadata, _, raw_path = record.partition(b'\t')
        entry = PLAN_TREE_ROW.fullmatch(metadata)
        if not entry or not raw_path.startswith(os.fsencode(scope) + b'/'):
            raise PlanError()
        path = _plan_path(raw_path)[len(scope) + 1:]
        if path in expected:
            raise PlanError()
        expected[path] = entry.groups()
    if not expected:
        raise PlanError()
    with (
        _plan_open(ROOT / 'tools', os.O_RDONLY | os.O_DIRECTORY) as tools,
        _plan_open('ci', os.O_RDONLY | os.O_DIRECTORY, tools) as directory,
    ):
        _plan_compare_checkout(git, directory, expected)


def _plan_compare_checkout(git, directory, expected):
    parents = set()
    for name in expected:
        parents.update(str(parent) for parent in Path(name).parents)
    for root, directories, files, dir_fd in os.fwalk('.', dir_fd=directory):
        for name in directories:
            rel = str(Path(root, name))
            if rel not in parents or not stat.S_ISDIR(os.stat(name, dir_fd=dir_fd, follow_symlinks=False).st_mode):
                raise PlanError()
        for name in files:
            git.remaining()
            entry = expected.pop(str(Path(root, name)), None)
            if entry is None or _plan_file_identity(name, dir_fd) != entry:
                raise PlanError()
    if expected:
        raise PlanError()


def _plan_file_identity(name, directory):
    with _plan_open(name, os.O_RDONLY | os.O_NONBLOCK, directory) as fd:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_size > PLAN_FILE_LIMIT:
            raise PlanError()
        with os.fdopen(fd, 'rb', closefd=False) as source:
            data = source.read(info.st_size + 1)
        if len(data) != info.st_size:
            raise PlanError()
    blob = b'blob ' + str(len(data)).encode('ascii') + b'\0'
    digest = hashlib.sha1(blob + data, usedforsecurity=False).hexdigest().encode('ascii')
    mode = b'100755' if info.st_mode & stat.S_IXUSR else b'100644'
    return mode, digest


def _plan_object_id(raw):
    if not PLAN_SHA.fullmatch(raw) or raw == PLAN_NULL_ID:
        raise PlanError()
    return raw.decode('ascii')


def _plan_preview(git, args):
    revisions = (args.base, args.head, args.merge)
    if len(set(revisions)) != len(revisions):
        raise PlanError()
    objects = dict.fromkeys(revisions, 'commit')
    _plan_objects(git, objects)
    header, separator, _ = git('cat-file', 'commit', args.merge).partition(b'\n\n')
    lines = header.split(b'\n')
    parents = [line[7:] for line in lines if line.startswith(b'parent ')]
    if not separator or parents != [args.base.encode('ascii'), args.head.encode('ascii')]:
        raise PlanError()
    if not lines[0].startswith(b'tree '):
        raise PlanError()
    tree = _plan_object_id(lines[0][5:])
    _plan_objects(git, {tree: 'tree'})
    merge_base = _plan_object_id(git('merge-base', '--all', args.base, args.head).removesuffix(b'\n'))
    return tree, merge_base


def _plan_objects(git, objects):
    if not objects:
        return
    payload = ''.join(f'{oid}\n' for oid in objects).encode('ascii')
    expected = ''.join(f'{oid} {kind}\n' for oid, kind in objects.items()).encode('ascii')
    if git('cat-file', '--batch-check=%(objectname) %(objecttype)', payload=payload) != expected:
        raise PlanError()


def _plan_record_objects(objects, sides):
    for mode, oid in sides:
        if (mode == b'000000') != (oid == PLAN_NULL_ID):
            raise PlanError()
        # A gitlink refers to a commit in another store. It already forces the full plan.
        if mode not in (b'000000', b'160000'):
            objects[oid.decode('ascii')] = 'blob'


def _plan_body(status, before, after):
    if status == b'A' and before[0] == b'000000' and after[0] != b'000000':
        return False
    if status == b'D' and after[0] == b'000000' and before[0] != b'000000':
        return False
    if status not in (b'M', b'T') or b'000000' in (before[0], after[0]) or before == after:
        raise PlanError()
    same_type = before[0][:3] == after[0][:3]
    if same_type != (status == b'M'):
        raise PlanError()
    return same_type and before[0] == after[0] == b'100644'


def _parse_plan_diff_entries(raw):
    entries = _plan_records(raw, width=2)
    changes = {}
    objects = {}
    pairs = {}
    for descriptor, raw_path in zip(entries[::2], entries[1::2]):
        matched = PLAN_DIFF_ROW.fullmatch(descriptor)
        if not matched:
            raise PlanError()
        old_mode, new_mode, old_oid, new_oid, status = matched.groups()
        before, after = (old_mode, old_oid), (new_mode, new_oid)
        path = _plan_path(raw_path)
        if path in changes:
            raise PlanError()
        changes[path] = _plan_body(status, before, after)
        _plan_record_objects(objects, (before, after))
        pairs[path] = (old_oid.decode('ascii'), new_oid.decode('ascii'))
    return changes, objects, pairs


def _parse_plan_diff(raw):
    changes, objects, _ = _parse_plan_diff_entries(raw)
    return changes, objects


def _plan_changes_with_pairs(git, args, merge_base):
    changes = {}
    objects = {}
    pairs_by_leg = []
    for left, right in ((merge_base, args.head), (args.base, args.merge)):
        raw = git('diff', '--raw', '-z', '--no-abbrev', '--no-renames', '--no-ext-diff',
                  '--no-textconv', '--no-relative', '--ignore-submodules=none', left, right, '--')
        paths, blobs, pairs = _parse_plan_diff_entries(raw)
        objects.update(blobs)
        pairs_by_leg.append(pairs)
        for path, body in paths.items():
            changes[path] = changes.get(path, True) and body
    if len(changes) > PLAN_PATH_LIMIT:
        raise PlanError()
    _plan_objects(git, objects)
    return changes, pairs_by_leg


def _plan_changes(git, args, merge_base):
    changes, _ = _plan_changes_with_pairs(git, args, merge_base)
    return changes


def _plan_suite_indices(suite_paths=PLAN_SUITE_PATHS):
    expected = frozenset(suite_paths)
    indices = [index for index, suite in enumerate(SUITES) if suite.path in expected]
    paths = {SUITES[index].path for index in indices}
    if len(indices) != len(expected) or paths != expected:
        raise PlanError()
    return indices


def _plan_tree_blobs(git, tree, required_paths):
    remaining = set(required_paths)
    objects = {}
    raw = git('ls-tree', '-r', '-z', '--full-tree', tree, '--', *sorted(remaining))
    for record in _plan_records(raw):
        metadata, _, raw_path = record.partition(b'\t')
        entry = PLAN_TREE_ROW.fullmatch(metadata)
        path = _plan_path(raw_path)
        if entry is None or path not in remaining:
            raise PlanError()
        remaining.remove(path)
        objects[_plan_object_id(entry[2])] = 'blob'
    if remaining:
        raise PlanError()
    _plan_objects(git, objects)


def _plan_shadow_suites(git, tree):
    _plan_tree_blobs(git, tree, PLAN_SUITE_PATHS)


def _ast_import_signature(tree):
    imports = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            aliases = tuple(sorted((alias.name, alias.asname or '') for alias in node.names))
            imports.append(('import', aliases))
        elif isinstance(node, ast.ImportFrom):
            aliases = tuple(sorted((alias.name, alias.asname or '') for alias in node.names))
            imports.append(('from', node.level, node.module or '', aliases))
    return tuple(sorted(imports))


def _ast_dynamic_imports(tree):
    calls = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        func = node.func
        if isinstance(func, ast.Name) and func.id == '__import__':
            calls.append(ast.dump(node))
        elif isinstance(func, ast.Attribute) and isinstance(func.value, ast.Name) and func.value.id == 'importlib':
            calls.append(ast.dump(node))
    return tuple(sorted(calls))


def _ast_scrub_bodies(node):
    for child in ast.iter_child_nodes(node):
        if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)):
            child.body = [ast.Pass()]
        else:
            _ast_scrub_bodies(child)


def _ast_structural_signature(raw):
    try:
        tree = ast.parse(raw.decode('utf-8', 'strict'))
    except (SyntaxError, ValueError, RecursionError, UnicodeDecodeError):
        return None
    imports = _ast_import_signature(tree)
    dynamic = _ast_dynamic_imports(tree)
    _ast_scrub_bodies(tree)
    return (imports, dynamic, ast.dump(tree))


def _plan_cohort_structure_unchanged(git, pairs_by_leg):
    cache = {}
    for pairs in pairs_by_leg:
        for before_oid, after_oid in pairs.values():
            for oid in (before_oid, after_oid):
                if oid not in cache:
                    raw = git.read_blob(oid)
                    cache[oid] = None if raw is None else _ast_structural_signature(raw)
            if cache[before_oid] is None or cache[before_oid] != cache[after_oid]:
                return False
    return True


def _plan_cohort(git, args):
    mandatory_indices = _plan_suite_indices(COHORT_MANDATORY_INTEGRATION_PATHS)
    _plan_repository(git)
    _plan_clean_tree(git)
    tree, merge_base = _plan_preview(git, args)
    changes, pairs_by_leg = _plan_changes_with_pairs(git, args, merge_base)
    reasons = []
    if not changes:
        reasons.append('no_changes')
    if not all(changes.values()):
        reasons.append('non_body_change')
    if changes.keys() - COHORT_MODULE_SUITES.keys():
        reasons.append('unmapped_path')
    if not reasons and not _plan_cohort_structure_unchanged(git, pairs_by_leg):
        reasons.append('structural_change')
    selected_paths = set(COHORT_MANDATORY_INTEGRATION_PATHS)
    if not reasons:
        for path in changes:
            selected_paths.update(COHORT_MODULE_SUITES[path])
    _plan_tree_blobs(git, tree, selected_paths | {COHORT_MANDATORY_SMOKE_PATH})
    selected_indices = [] if reasons else _plan_suite_indices(selected_paths)
    return {
        'schema': 1,
        'authoritative_mode': 'full',
        'skip_authority': False,
        'base': args.base,
        'head': args.head,
        'merge': args.merge,
        'merge_base': merge_base,
        'tree': tree,
        'changed_paths': sorted(changes),
        'mode': 'full' if reasons else 'advisory_cohort',
        'reasons': reasons,
        'mandatory_integration_suites': mandatory_indices,
        'mandatory_smoke': {
            'path': COHORT_MANDATORY_SMOKE_PATH,
            'tests': list(COHORT_MANDATORY_SMOKE_TESTS),
        },
        'selected_suites': selected_indices,
        'registered_suite_count': len(SUITES),
    }


def _plan_tests(git, args):
    indices = _plan_suite_indices()
    _plan_repository(git)
    _plan_clean_tree(git)
    tree, merge_base = _plan_preview(git, args)
    changes = _plan_changes(git, args, merge_base)
    reasons = []
    if not changes:
        reasons.append('no_changes')
    if not all(changes.values()):
        reasons.append('non_body_change')
    if changes.keys() - {PLAN_ELIGIBLE_PATH}:
        reasons.append('unmapped_path')
    if not reasons:
        # Unchanged selected paths may not appear in either raw diff.
        _plan_shadow_suites(git, tree)
    return {
        'schema': 1, 'base': args.base, 'head': args.head, 'merge': args.merge,
        'merge_base': merge_base, 'tree': tree, 'changed_paths': sorted(changes),
        'mode': 'full' if reasons else 'shadow', 'reasons': reasons,
        'selected_suites': [] if reasons else indices, 'registered_suite_count': len(SUITES),
    }


def _run_plan(args):
    try:
        with supervise() as supervisor:
            git = _PlanGit(supervisor)
            result = _plan_cohort(git, args) if args.phase == COHORT_PHASE else _plan_tests(git, args)
            output = json.dumps(result, sort_keys=True, separators=(',', ':')) + '\n'
            if len(output) > PLAN_OUTPUT_LIMIT:
                raise PlanError()
            git.remaining()
        supervisor.check_interrupted()
    except (PlanError, CheckError, OSError, ValueError, subprocess.SubprocessError):
        print('FAIL test planning unavailable', file=sys.stderr)
        return 1
    print(output, end='')
    return 0


def parse_args(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv and argv[0] in (PLAN_PHASE, COHORT_PHASE):
        phase = argv[0]
        plan = argparse.ArgumentParser(prog=f'{Path(sys.argv[0]).name} {phase}', allow_abbrev=False)
        for flag in ('base', 'head', 'merge'):
            plan.add_argument('--' + flag, type=_plan_sha, action=_OncePlanOption, required=True)
        return plan.parse_args(argv[1:], namespace=argparse.Namespace(phase=phase))
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('phase', choices=('tests', 'quality'))
    parser.add_argument('--jobs', type=positive_jobs, default=None,
                        help=f'parallel worker processes for tests (1..{MAX_WORKERS} or auto)')
    parser.add_argument('--suite', type=suite_index, default=None,
                        help='run a single suite by index (internal worker mode)')
    parser.add_argument('--suites', type=suite_indices, default=None,
                        help='run selected suites by comma-separated indices (advisory cohort)')
    args = parser.parse_args(argv)
    if args.phase != 'tests' and (args.jobs is not None or args.suite is not None or args.suites is not None):
        parser.error('--jobs, --suite, and --suites apply only to the tests phase')
    if args.suite is not None and (args.jobs is not None or args.suites is not None):
        parser.error('--suite cannot be combined with --jobs or --suites')
    if args.phase == 'tests' and args.suite is None and args.jobs is None:
        args.jobs = 1
    return args


def main():
    args = parse_args()
    if args.phase in (PLAN_PHASE, COHORT_PHASE):
        return _run_plan(args)
    if args.phase == 'quality':
        return run_supervised(quality)
    if args.suite is not None:
        return run_supervised(lambda supervisor: single_suite(supervisor, args.suite))
    if args.suites is not None:
        return run_supervised(lambda supervisor: tests(supervisor, jobs=args.jobs, selected=args.suites))
    return run_supervised(lambda supervisor: tests(supervisor, jobs=args.jobs))


if __name__ == '__main__':
    sys.exit(main())
