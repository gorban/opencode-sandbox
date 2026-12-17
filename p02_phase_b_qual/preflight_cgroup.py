"""Phase B bounded systemd cgroup observer, positive custody/teardown barrier, and pure ZIP external verifier."""

import ast
from contextlib import contextmanager, suppress
from dataclasses import dataclass
from decimal import Decimal, ROUND_FLOOR
from functools import partial
import hashlib
import importlib
import io
import json
import math
import os
from pathlib import Path
import posixpath
import re
import select
import selectors
import signal
import stat
import subprocess
import sys
import threading
import time
import zipfile


PODMAN = '/usr/bin/podman'
CONTAINER_NAME = 'sonar-publisher'
HEX64 = re.compile(r'[0-9a-f]{64}')
HEX40 = re.compile(r'[0-9a-f]{40}')
RUN_ID_RE = re.compile(r'[1-9][0-9]{0,19}')
RUN_ATTEMPT_RE = re.compile(r'[1-9][0-9]{0,9}')
IMAGE_META_RE = re.compile(r'[A-Za-z0-9._-]{1,64}')
NONNEG_INT_RE = re.compile(r'[0-9]{1,20}')
CPU_STAT_LINE_RE = re.compile(r'[a-z0-9_.]{1,64} [0-9]{1,20}')

PUBLIC_REPO = 'gorban/opencode-sandbox'
PUBLIC_BRANCH_REF = 'refs/heads/codex/p02-phase-b-4vcpu-qual-v1'
PUBLIC_WORKFLOW_PATH = '.github/workflows/p02-phase-b-4vcpu-qual.yml'
HOST_ENV = 'github-hosted'

# Proposed protected DB anchor pins (db932fce; pending independent S/G amendment+source CLEAR and queue allocation)
SNAPSHOT_COMMIT = 'db932fce2b5f72f056ce2c87fe5fbad369098649'
SNAPSHOT_TREE = 'daee747f276be14354eec3e41536395d9445fb93'
SNAPSHOT_SERIAL_SANDBOX_SHA256 = 'aef827c1547a74b1b5d3ddace220158e515664305684344187c3db02d8a8f37c'
SNAPSHOT_CORE_COVERAGE_SHA256 = '2c9b4ca9acce749d1908e9168d2a0c67ff8824147a7e0117b07fb7a463943f70'
SNAPSHOT_SONAR_COVERAGE_SHA256 = '585d2498c6896cb18e182e8b83c2b68c9e7093f08a9e7133db1cda585f363225'
SNAPSHOT_SONAR_PROPERTIES_SHA256 = 'b9f2c1930bb0d7a6ace6ce4689b1211c7a4b2627c1a745b90d4f397dfa6e8217'
SNAPSHOT_SERIAL_TEST_SCRIPT_SHA256 = 'ddfeabe58ab61e139f740c8a833f94e3511e8d9dec70eee1dc59762e2800e711'
EXPECTED_CANDIDATE_SANDBOX_SHA256 = '814d353d77addf10da50e7e084f33a3ee54e77a1b2e77fe53dcbe28cfbe1776f'
EXPECTED_ROOT_CONTROLLER_SHA256 = '766dadf6789a61f0f36e025b68cf589a24c89d41ebde6126d2c5c8ae1bbc56e6'
EXPECTED_ROOT_BOOTSTRAP_SHA256 = '6a22b2a30b5ce795a5c4e2c193f18061ea212c54e46f7e8cd9157bc636f1c044'

# Exact 15-file transitive tools/ci closure verified byte-identical on db932fce (authenticated BEFORE any tools/ci import)
PINNED_TOOLING_FILES = {
    'core_coverage.py': SNAPSHOT_CORE_COVERAGE_SHA256,
    'sonar-project.properties': SNAPSHOT_SONAR_PROPERTIES_SHA256,
    'sonar_c.py': 'c20b4b1bfb47076897dd93f384622a034b2bd963e4094ac638ed771518463797',
    'sonar_checkout.py': 'c3bddf5dfaebbe95384d879bcd52bd10085ce1a0e6305a99ed8d083a1ab3480b',
    'sonar_cloud.py': 'd4131a8f98df7928f6f1659f5ac62932d1ddf76e536a2ec9fbe8df1e2643c753',
    'sonar_coverage.py': SNAPSHOT_SONAR_COVERAGE_SHA256,
    'sonar_exec.py': '1e5c9bb017aeb8b6aa90ad2edb363c896ae93ebd79ac0ee9cde1837d411d0561',
    'sonar_go.py': '985f42bf0135384a15b4deb35f0d2749500485939988250783dd9aaa19dac6d0',
    'sonar_js.py': '5e784402ebb0695c2ecd18dca362cf49fd86e5512bccff8511dbe9b32c73b479',
    'sonar_r5_python_copy.py': 'b35bf48f098a94812e1ae6e961112e4f57aef00e9a7f79c418e2c48df569dafd',
    'sonar_r5_roles.py': 'd37747174121a2b1013eba48ba44e1e92f41fe16bf9dd5ad778ec3f038002f2b',
    'sonar_r5_source.py': 'fd51aaea1d563adfd924fad9c197eecfb52443de124852f6b6c4385e628a0cd1',
    'sonar_r5_stage.py': 'f116a53797f19f566c6b9397f1aefa69eae2c3c7255b6bfe61df8b51fdafb78f',
    'sonar_sandbox.py': SNAPSHOT_SERIAL_SANDBOX_SHA256,
    'sonar_state.py': 'eac284548590435f79357117d1e63b6efc85e4bb26e4e43b122f8748e58c9ea8',
}
PINNED_TOOLING_MAX_FILE_BYTES = 262_144
CONTROL_TIMEOUT_NS = 90 * 1_000_000_000
DBUS_ADDR_RE = re.compile(r'unix:path=/run/user/[0-9]{1,10}/bus')
EFFECTIVE_SYSTEMD_INFO_TEMPLATE = (
    '{{.Store.GraphRoot}}|{{.Store.RunRoot}}|{{.Store.GraphDriverName}}|'
    '{{.Host.Security.Rootless}}|{{.Host.CgroupManager}}|{{.Host.CgroupsVersion}}|'
    '{{join .Host.CgroupControllers ","}}'
)
EXPECTED_CONTAINERS_CONF = '[engine]\nlock_type="file"\ncgroup_manager="systemd"\n'
EXPECTED_STORAGE_CONF_NONPATH = ['[storage]', 'driver="vfs"']
EXPECTED_STORE_ENV_KEYS = [
    'CONTAINERS_CONF', 'CONTAINERS_STORAGE_CONF', 'DBUS_SESSION_BUS_ADDRESS',
    'HOME', 'LANG', 'PATH', 'REGISTRY_AUTH_FILE', 'TMPDIR',
    'XDG_CONFIG_HOME', 'XDG_RUNTIME_DIR',
]
EXPECTED_FLAGS_NONPATH_REQUIRED = (PODMAN, '--storage-driver=vfs', '--events-backend=file')

SNAPSHOT_ROOT_IMAGE_REF = (
    'docker.io/library/python:3.12-bookworm@sha256:'
    '5f0cc9bc924d72614831d2b1575de5d7c4114609a0d42ca60dfc2f0abca10dd6'
)
SNAPSHOT_ROOT_LEAF_MANIFEST = '5e965ab0300c6aed2ba5f7446df50334c6895177533418954f4ab5f72cefb9a7'
SNAPSHOT_ROOT_IMAGE_CONFIG = '238b27dd9ffcc8b9af6654ed3bb07b6dd304c619416b8429eb43de50306c2cd8'
SNAPSHOT_OWN_IMAGE_REF = (
    'docker.io/library/python:3.14.9-bookworm@sha256:'
    '7742c7daca5b166a5a81795531dee9701c032bc0ea00027740e5e9eabfed17c6'
)
SNAPSHOT_OWN_LEAF_MANIFEST = '5d7d2c69a0da64494a7b8d41adb4765c174902da0aba01ce3a07505548e13072'
SNAPSHOT_OWN_IMAGE_CONFIG = 'f7a7d7e4cb616f490f095fa2fb8fc703bd40cc9784cf61ab2b4933d650ca31fd'
SNAPSHOT_IMAGE_OS = 'ubuntu24'
REPORT_LIMIT = 4_000_000
MAX_NS = 6 * 60 * 60 * 10**9

REQUIRED_TRANSFER_DIFFERENCES = (
    'live_main_cgroupfs_to_option2a_systemd_manager_delta',
    'host_observer_overhead_absent_in_production',
    'r4_residual_per_tmpfs_high_water_occupancy',
    'r4_residual_physical_non_c1_cancellation_phases',
    'r4_residual_store_run_rm_exit_tail_scope',
)

STDERR_CATEGORIES = frozenset({
    'none', 'disk_space', 'container_name', 'user_namespace', 'cgroup',
    'resource_limit', 'image', 'mount', 'permission', 'oci_runtime',
    'device_busy', 'output_limit', 'unclassified',
})
EXIT_TAIL_SCOPES = frozenset({
    'unobserved', 'post_exit_before_cgroup_teardown', 'through_last_live_sample_before_exit',
})

# Exact A1:92 + A6 §3 inspect & discovery bounds (599 discovery + 1 reserved post-pidfd_open recheck = 600 TOTAL; 15s wall retained)
DISCOVERY_INTERVAL_S = 0.1
DISCOVERY_DEADLINE_S = 15.0
INSPECT_TOTAL_MAX_CALLS = 600
DISCOVERY_MAX_ATTEMPTS = 599
INSPECT_TIMEOUT_S = 5.0
INSPECT_LIMIT_B = 16_384
DISCOVERY_LAUNCH_MAX_B = INSPECT_TOTAL_MAX_CALLS * INSPECT_LIMIT_B  # 9,830,400 B (9.375 MiB)
CGROUP_RETIRE_WAIT_S = 2.0
OBSERVER_JOIN_TIMEOUT_S = 5.0
CONTROL_C1_WORKERS = frozenset(f'test_c1_worker_{i}.py' for i in range(1, 5))
CONTROL_C2_WORKERS = frozenset({'test_c2_worker_a.py', 'test_c2_worker_b.py', 'test_google_text_relay.py'})

# Exact A6 §3 per-file & sample bounds (bytes)
TICK_INTERVAL_S = 0.25
PEAK_OR_CURRENT_MAX_B = 64
CPU_STAT_MAX_B = 4_096
CGROUP_METRICS_MAX_B = 4 * PEAK_OR_CURRENT_MAX_B + CPU_STAT_MAX_B  # 4,352 B
CGROUP_PATH_LIMIT_FILE_MAX_B = 4_096
INIT_PREFIX_MAX_B = 128
INIT_FULL_CMDLINE_MAX_B = 16_384
STAT_MAX_B = 512
WORKER_CMDLINE_MAX_B = 512
MAX_ANCESTRY_DEPTH = 16
EXIT_TAIL_MAX_MS = 1_000
EXIT_TAIL_MAX_NS = EXIT_TAIL_MAX_MS * 1_000_000
MAX_PHASE_B_RECEIPT_BYTES = 65_536

# Source-faithful grammar, accounting, and default Linux/CPython poll(2)/monotonic timing constants
MIN_PROC_STAT_B = 41                  # parse_proc_stat: ') ' + 20 non-empty tokens + 19 spaces
RECENSUS_EXTRA_PASS1_MIN_B = 3 + MIN_PROC_STAT_B  # 44 B: Pass-1 cgroup.procs (live init + vanished non-init >=3 B) + init_stat (>=41 B)
MIN_METRICS_5_B = 16                  # 4 non-empty numeric metric files + 'usage_usec 0' in cpu.stat
MIN_STARTUP_FIXED_B = 120             # 2*41 init stat + 4 obs cgroup + 3 '0::' + 15 controllers + 16 init metrics
FINAL_STRICT_EOF_SLOTS = 6            # cgroup.procs + 5 metric files under strict <allowance EOF
WORKER_ARGV_FIXED_B = 111             # 12 fixed NUL-terminated args (100 B) + '--pattern=' (10 B) + NUL (1 B)
DISCOVERY_ROUNDING_ALLOWANCE_NS = 500  # half of round(disc_ms, 3)'s 0.001 ms (1000 ns) quantum
CONTINUATION_POLL_MIN_NS = int(TICK_INTERVAL_S * 1_000_000_000)  # 250,000,000 ns default select.poll(250)/monotonic floor
C2_FIXED_WORKLOAD_MIN_NS = 2_500_000_000  # C2 fixed sequential Worker B (1.5s) + barrier + Google (1.0s)
C2_GOOGLE_SERIAL_SLEEP_MIN_NS = 1_000_000_000  # C2 fixed Google serial time.sleep(1.0) strictly after parallel+orphan barrier

# Exact A6 §3 startup allowance (46,336 B):
# 6 path/controller/limit files (24,576) + 2 post-pidfd_open init_pid stat reads straddling inspect #2 (1,024)
# + 1 reserved full init_pid cmdline check (16,384) + 1 initial 5-metric read (4,352)
STARTUP_TOTAL_B = 6 * CGROUP_PATH_LIMIT_FILE_MAX_B + 2 * STAT_MAX_B + INIT_FULL_CMDLINE_MAX_B + CGROUP_METRICS_MAX_B
STARTUP_OTHER_MAX_STRICT_EOF_B = (STARTUP_TOTAL_B - INIT_FULL_CMDLINE_MAX_B) - 13  # 29,939 B across other 13 startup slots

# Role-class limits & proposed caps (A6 §3.3)
MAX_LIVE_TICKS_FULL = 4_800
MAX_LIVE_TICKS_CONTROL = 360

PROCS_MAX_B_256 = 4_096
MAX_PIDS_256 = 256
MAX_STAT_READS_256 = 320
TICK_CEILING_256_B = 2 * PROCS_MAX_B_256 + MAX_STAT_READS_256 * STAT_MAX_B + INIT_PREFIX_MAX_B + CGROUP_METRICS_MAX_B  # 176,512 B
TICK_SUCCESS_MAX_256_B = TICK_CEILING_256_B - (2 + MAX_STAT_READS_256 + 5)  # 176,185 B (strict <allowance EOF; prefix 128 can fill)
FINAL_RESERVE_256_B = PROCS_MAX_B_256 + CGROUP_METRICS_MAX_B  # 8,448 B
CAP_SERIAL_OWN_B = 128 * 1024 * 1024  # 134,217,728 B (128 MiB)

PROCS_MAX_B_512 = 8_192
MAX_PIDS_512 = 512
MAX_STAT_READS_512 = 640
MAX_DIRECT_CMDLINE_READS = 64
TICK_CEILING_512_B = (
    2 * PROCS_MAX_B_512
    + MAX_STAT_READS_512 * STAT_MAX_B
    + INIT_PREFIX_MAX_B
    + MAX_DIRECT_CMDLINE_READS * WORKER_CMDLINE_MAX_B
    + CGROUP_METRICS_MAX_B
)  # 381,312 B
TICK_SUCCESS_MAX_512_B = TICK_CEILING_512_B - (2 + MAX_STAT_READS_512 + MAX_DIRECT_CMDLINE_READS + 5)  # 380,601 B (strict <allowance EOF)
FINAL_RESERVE_512_B = PROCS_MAX_B_512 + CGROUP_METRICS_MAX_B  # 12,544 B
CAP_CONTROL_B = 144 * 1024 * 1024  # 150,994,944 B (144 MiB PER control)
CAP_CANDIDATE_ROOT_B = 256 * 1024 * 1024  # 268,435,456 B (256 MiB)

# Exact 67-byte 4-argument NUL-terminated ROOT_CONTROLLER prefix
CONTROLLER_PREFIX_4ARGS = b'/measure/venv/bin/python\x00-IB\x00/inputs/root-controller.py\x00controller\x00'
SHELL_PREFIX_2ARGS = b'/bin/sh\x00-ec\x00'
MIN_INIT_PROCS_B = 1                  # live non-zombie init_pid in dedicated leaf cgroup.procs (>=1 PID digit)
MIN_CONSERVATIVE_SERIAL_PREFIX_B = len(SHELL_PREFIX_2ARGS) + 2  # '/bin/sh\0-ec\0' + >=1 script byte + NUL
MIN_CONTROLLER_TICK_B = MIN_INIT_PROCS_B + MIN_PROC_STAT_B + len(CONTROLLER_PREFIX_4ARGS) + MIN_METRICS_5_B  # 125 B
GOOGLE_SERIAL_BASENAME = 'test_google_text_relay.py'
C2_ORPHAN_MARKER = '--c2-setsid-orphan'
C2_ORPHAN_MIN_CMDLINE_B = len(C2_ORPHAN_MARKER) + 1  # 19 B including required trailing NUL

ARM_ARTIFACT_MEMBERS = frozenset({'receipt.json', 'root.xml', 'dashboard.xml', 'report.xml'})
COMPARE_ARTIFACT_MEMBERS = frozenset({'compare-receipt.json'})

EXPECTED_STATVFS_CHECKPOINTS_SERIAL = (
    'pre_root_pull', 'post_root_measure', 'pre_own_pull', 'post_own_measure', 'post_main_cleanup',
)
EXPECTED_STATVFS_CHECKPOINTS_CANDIDATE = (
    *EXPECTED_STATVFS_CHECKPOINTS_SERIAL,
    'pre_c1_store', 'post_c1_cleanup', 'pre_c2_store', 'post_c2_cleanup',
)


class ChildReapError(RuntimeError):
    """Fatal custody error raised when a spawned child process group does not retire after SIGKILL."""


class BudgetExceededError(RuntimeError):
    """Fail-closed refusal raised when a per-tick or lifetime byte allowance is exhausted."""


class FileReadLimitError(ValueError):
    """Fail-closed refusal raised when a complete file reaches its allowance without genuine EOF."""


class InspectOutputLimitError(RuntimeError):
    """Terminal mandatory refusal raised when podman inspect reaches the 16,384 B combined output limit."""


class InspectTimeoutError(RuntimeError):
    """Terminal mandatory refusal raised when a podman inspect call exceeds its per-call deadline."""


def classify_bounded_stderr_category(data: bytes) -> str:
    """Return ONLY a fixed allowlisted category from at most 16,384 B of stderr (never retains raw text/paths)."""
    if not isinstance(data, (bytes, bytearray)):
        return 'none'
    bounded = bytes(data[:16_384]).lower()
    if not bounded.strip():
        return 'none'
    categories = (
        ('disk_space', (b'no space left on device', b'disk quota exceeded', b'enospc')),
        ('container_name', (b'name is already in use', b'already exists')),
        ('user_namespace', (b'newuidmap', b'newgidmap', b'subuid', b'subgid', b'userns')),
        ('cgroup', (b'cgroup', b'systemd', b'dbus')),
        ('resource_limit', (b'oom', b'cannot allocate memory', b'pids', b'resource temporarily unavailable')),
        ('image', (b'manifest unknown', b'pull', b'unauthorized', b'image not known')),
        ('mount', (b'mount', b'tmpfs', b'overlay')),
        ('permission', (b'permission denied', b'operation not permitted', b'eacces', b'eperm')),
        ('oci_runtime', (b'crun', b'runc', b'oci runtime')),
        ('device_busy', (b'device or resource busy', b'ebusy')),
        ('output_limit', (b'output_limit', b'exceeded the output limit')),
    )
    for name, needles in categories:
        if any(needle in bounded for needle in needles):
            return name
    return 'unclassified'


_UNSETTLED_CHILD_REAP_ATTR = '_oc_unsettled_child_reap'
_ACTIVE_CUSTODY = threading.local()


def new_custody_record():
    """Independent caller-visible child-process custody record (never relies on exception mutation)."""
    return {'pending_tokens': set(), 'unsettled': False, 'reason': None}


def custody_is_unsettled(custody):
    if custody is None:
        return False
    return bool(custody.get('unsettled') or custody.get('pending_tokens'))


def _active_custody_records(explicit=None):
    records = []
    stack = getattr(_ACTIVE_CUSTODY, 'stack', None)
    if stack:
        records.extend(stack)
    if explicit is not None and not any(r is explicit for r in records):
        records.append(explicit)
    return records


def _custody_begin_pending(records, token):
    for rec in records:
        rec.setdefault('pending_tokens', set()).add(token)


def _custody_confirm_retired(records, token):
    for rec in records:
        tokens = rec.get('pending_tokens')
        if tokens is not None:
            tokens.discard(token)


def _custody_mark_unsettled(records, reason=None):
    for rec in records:
        rec['unsettled'] = True
        if reason and not rec.get('reason'):
            rec['reason'] = reason


@contextmanager
def bind_custody_scope(custody):
    stack = getattr(_ACTIVE_CUSTODY, 'stack', None)
    if stack is None:
        stack = []
        _ACTIVE_CUSTODY.stack = stack
    stack.append(custody)
    try:
        yield custody
    finally:
        if stack and stack[-1] is custody:
            stack.pop()
        else:
            for idx in range(len(stack) - 1, -1, -1):
                if stack[idx] is custody:
                    stack.pop(idx)
                    break


def mark_unsettled_child_reap(exc):
    try:
        setattr(exc, _UNSETTLED_CHILD_REAP_ATTR, True)
    except BaseException:
        pass
    return exc


def _best_effort_mark_unsettled(primary, cause=None):
    try:
        setattr(primary, _UNSETTLED_CHILD_REAP_ATTR, True)
    except BaseException:
        pass
    if cause is not None and cause is not primary:
        try:
            setattr(cause, _UNSETTLED_CHILD_REAP_ATTR, True)
        except BaseException:
            pass
    return primary


def has_unsettled_child_reap(exc):
    if exc is None:
        return False
    seen = set()
    stack = [exc]
    while stack:
        cur = stack.pop()
        if cur is None or id(cur) in seen:
            continue
        seen.add(id(cur))
        try:
            is_child_reap = isinstance(cur, ChildReapError)
        except BaseException:
            return True
        if is_child_reap:
            return True
        try:
            marked = bool(getattr(cur, _UNSETTLED_CHILD_REAP_ATTR, False))
        except BaseException:
            return True
        if marked:
            return True
        for attr in ('__cause__', '__context__'):
            try:
                nxt = getattr(cur, attr, None)
            except BaseException:
                return True
            if nxt is not None:
                stack.append(nxt)
    return False


def _best_effort_add_note(exc, note):
    try:
        add_note = getattr(exc, 'add_note', None)
        if callable(add_note):
            add_note(note)
    except BaseException:
        pass


def build_expected_shell_prefix(script: str) -> bytes:
    """Bind the exact pinned role shell/ROOT_BOOTSTRAP prefix (up to 128 B) from trusted script bytes."""
    if not isinstance(script, str) or not script:
        raise ValueError('Pinned shell script must be a non-empty string')
    full = SHELL_PREFIX_2ARGS + script.encode('utf-8') + b'\x00'
    return full[:INIT_PREFIX_MAX_B]


def build_expected_shell_full_cmdline(script: str, jobs) -> bytes:
    """Build exact NUL-terminated /proc/<pid>/cmdline for a shell-executed role launch."""
    if not isinstance(script, str) or not script:
        raise ValueError('Pinned shell script must be a non-empty string')
    parts = [b'/bin/sh', b'-ec', script.encode('utf-8'), b'measure']
    for job in jobs:
        for item in job:
            parts.append(str(item).encode('utf-8'))
    return b'\x00'.join(parts) + b'\x00'


def build_expected_controller_full_cmdline(jobs) -> bytes:
    """Build exact NUL-terminated /proc/<pid>/cmdline for the exec'd root-controller.py PID 1."""
    parts = [b'/measure/venv/bin/python', b'-IB', b'/inputs/root-controller.py', b'controller']
    for job in jobs:
        for item in job:
            parts.append(str(item).encode('utf-8'))
    return b'\x00'.join(parts) + b'\x00'


CONTROL_C1_JOBS = tuple(sorted(('tests', 'tests', name) for name in CONTROL_C1_WORKERS))
CONTROL_C2_JOBS = tuple(sorted(('tests', 'tests', name) for name in CONTROL_C2_WORKERS))
CONTROL_C1_FULL_CMDLINE_B = len(build_expected_controller_full_cmdline(CONTROL_C1_JOBS))
CONTROL_C2_FULL_CMDLINE_B = len(build_expected_controller_full_cmdline(CONTROL_C2_JOBS))


def _extract_serial_test_script_from_source(source_bytes: bytes) -> str:
    """Pure-AST extraction of the exact literal test_script string from authenticated tools/ci/sonar_sandbox.py."""
    tree = ast.parse(source_bytes.decode('utf-8'))
    measure_fns = [n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == 'measure']
    if len(measure_fns) != 1:
        raise ValueError('Authenticated sonar_sandbox.py must define exactly one top-level measure() function')
    found = [
        stmt.value.value
        for stmt in measure_fns[0].body
        if isinstance(stmt, ast.Assign)
        and any(isinstance(t, ast.Name) and t.id == 'test_script' for t in stmt.targets)
        and isinstance(stmt.value, ast.Constant)
        and isinstance(stmt.value.value, str)
    ]
    if len(found) != 1 or not found[0]:
        raise ValueError('Authenticated sonar_sandbox.py measure() must assign exactly one non-empty literal test_script')
    return found[0]


def _conservative_min_full_cmdline_bytes(profile: 'RoleProfile') -> int:
    """Guaranteed conservative bound on required complete bound PID-1 argv when exact workload lengths are absent."""
    if profile.name == 'control_c1':
        return CONTROL_C1_FULL_CMDLINE_B
    if profile.name == 'control_c2':
        return CONTROL_C2_FULL_CMDLINE_B
    if profile.name == 'candidate_root':
        return len(CONTROLLER_PREFIX_4ARGS)
    return len(SHELL_PREFIX_2ARGS) + len(b'x\x00measure\x00')


def _discovery_ms_lower_bound_ns(disc_ms: int | float) -> int:
    """Rounding-safe integer nanosecond lower bound matching round(elapsed_ns / 1_000_000.0, 3)."""
    rounded_ns = int((Decimal(str(disc_ms)) * Decimal(1_000_000)).to_integral_value(rounding=ROUND_FLOOR))
    return max(0, rounded_ns - DISCOVERY_ROUNDING_ALLOWANCE_NS)


def _controller_witness_tick_floor_b(worker_name_lens: list[int], *, orphan_count: int = 0) -> int:
    """Source-faithful per-tick live byte floor for live init_pid + witnessed direct workers and/or C2 orphan children."""
    k = len(worker_name_lens) + orphan_count
    procs_extra_b = 2 * k  # each distinct non-init PID adds >=1 separator + >=1 PID digit beyond live init_pid in cgroup.procs
    stats_b = k * MIN_PROC_STAT_B
    cmdlines_b = sum(WORKER_ARGV_FIXED_B + nlen for nlen in worker_name_lens) + orphan_count * C2_ORPHAN_MIN_CMDLINE_B
    return MIN_CONTROLLER_TICK_B + procs_extra_b + stats_b + cmdlines_b


@dataclass(frozen=True)
class RoleProfile:
    name: str
    cpus: int
    pids: int
    memory_flag: str
    cpu_max: str
    memory_max: str
    pids_max: str
    max_live_ticks: int
    procs_max_b: int
    max_stat_reads: int
    max_direct_cmdline_reads: int
    tick_ceiling_b: int
    final_reserve_b: int
    total_cap_b: int
    expects_controller_exec: bool


SERIAL_ROOT_PROFILE = RoleProfile(
    name='serial_root', cpus=2, pids=256, memory_flag='2g',
    cpu_max='200000 100000', memory_max='2147483648', pids_max='256',
    max_live_ticks=MAX_LIVE_TICKS_FULL, procs_max_b=PROCS_MAX_B_256,
    max_stat_reads=MAX_STAT_READS_256, max_direct_cmdline_reads=0,
    tick_ceiling_b=TICK_CEILING_256_B, final_reserve_b=FINAL_RESERVE_256_B,
    total_cap_b=CAP_SERIAL_OWN_B, expects_controller_exec=False,
)
SERIAL_DASHBOARD_PROFILE = RoleProfile(
    name='serial_dashboard', cpus=2, pids=256, memory_flag='2g',
    cpu_max='200000 100000', memory_max='2147483648', pids_max='256',
    max_live_ticks=MAX_LIVE_TICKS_FULL, procs_max_b=PROCS_MAX_B_256,
    max_stat_reads=MAX_STAT_READS_256, max_direct_cmdline_reads=0,
    tick_ceiling_b=TICK_CEILING_256_B, final_reserve_b=FINAL_RESERVE_256_B,
    total_cap_b=CAP_SERIAL_OWN_B, expects_controller_exec=False,
)
CANDIDATE_DASHBOARD_PROFILE = RoleProfile(
    name='candidate_dashboard', cpus=2, pids=256, memory_flag='2g',
    cpu_max='200000 100000', memory_max='2147483648', pids_max='256',
    max_live_ticks=MAX_LIVE_TICKS_FULL, procs_max_b=PROCS_MAX_B_256,
    max_stat_reads=MAX_STAT_READS_256, max_direct_cmdline_reads=0,
    tick_ceiling_b=TICK_CEILING_256_B, final_reserve_b=FINAL_RESERVE_256_B,
    total_cap_b=CAP_SERIAL_OWN_B, expects_controller_exec=False,
)
CANDIDATE_ROOT_PROFILE = RoleProfile(
    name='candidate_root', cpus=4, pids=512, memory_flag='4g',
    cpu_max='400000 100000', memory_max='4294967296', pids_max='512',
    max_live_ticks=MAX_LIVE_TICKS_FULL, procs_max_b=PROCS_MAX_B_512,
    max_stat_reads=MAX_STAT_READS_512, max_direct_cmdline_reads=MAX_DIRECT_CMDLINE_READS,
    tick_ceiling_b=TICK_CEILING_512_B, final_reserve_b=FINAL_RESERVE_512_B,
    total_cap_b=CAP_CANDIDATE_ROOT_B, expects_controller_exec=True,
)
CONTROL_C1_PROFILE = RoleProfile(
    name='control_c1', cpus=4, pids=512, memory_flag='4g',
    cpu_max='400000 100000', memory_max='4294967296', pids_max='512',
    max_live_ticks=MAX_LIVE_TICKS_CONTROL, procs_max_b=PROCS_MAX_B_512,
    max_stat_reads=MAX_STAT_READS_512, max_direct_cmdline_reads=MAX_DIRECT_CMDLINE_READS,
    tick_ceiling_b=TICK_CEILING_512_B, final_reserve_b=FINAL_RESERVE_512_B,
    total_cap_b=CAP_CONTROL_B, expects_controller_exec=True,
)
CONTROL_C2_PROFILE = RoleProfile(
    name='control_c2', cpus=4, pids=512, memory_flag='4g',
    cpu_max='400000 100000', memory_max='4294967296', pids_max='512',
    max_live_ticks=MAX_LIVE_TICKS_CONTROL, procs_max_b=PROCS_MAX_B_512,
    max_stat_reads=MAX_STAT_READS_512, max_direct_cmdline_reads=MAX_DIRECT_CMDLINE_READS,
    tick_ceiling_b=TICK_CEILING_512_B, final_reserve_b=FINAL_RESERVE_512_B,
    total_cap_b=CAP_CONTROL_B, expects_controller_exec=True,
)

PROFILES_BY_NAME = {
    p.name: p for p in (
        SERIAL_ROOT_PROFILE, SERIAL_DASHBOARD_PROFILE,
        CANDIDATE_ROOT_PROFILE, CANDIDATE_DASHBOARD_PROFILE,
        CONTROL_C1_PROFILE, CONTROL_C2_PROFILE,
    )
}


class ObserverBudget:
    """Explicit all-attempt /proc + cgroup byte budget with reserved startup and final pools."""

    def __init__(self, profile: RoleProfile):
        self.profile = profile
        self.total_cap_b = profile.total_cap_b
        self.startup_remaining = STARTUP_TOTAL_B
        self.final_remaining = profile.final_reserve_b
        self.live_remaining = profile.total_cap_b - STARTUP_TOTAL_B - profile.final_reserve_b
        if self.live_remaining <= 0:
            raise ValueError('Total cap does not cover reserved startup and final pools')
        self.tick_limit = profile.tick_ceiling_b
        self.tick_remaining = 0
        self.tick_bytes = 0
        self.bytes_read = 0
        self.max_tick_bytes = 0
        self.budget_exceeded = False

    def begin_tick(self):
        self.tick_remaining = self.tick_limit
        self.tick_bytes = 0

    def end_tick(self):
        if self.tick_bytes > self.max_tick_bytes:
            self.max_tick_bytes = self.tick_bytes

    def remaining_for(self, pool: str) -> int:
        if pool == 'startup':
            return self.startup_remaining
        if pool == 'final':
            return self.final_remaining
        if pool == 'live':
            return min(self.tick_remaining, self.live_remaining)
        raise ValueError(f'Unknown budget pool: {pool}')

    def charge(self, n: int, *, pool: str):
        if n < 0:
            raise ValueError('Negative byte charge')
        if n == 0:
            return
        self.bytes_read += n
        if pool == 'startup':
            self.startup_remaining -= n
            if self.startup_remaining < 0:
                self.budget_exceeded = True
                raise BudgetExceededError('observer_budget_exceeded')
        elif pool == 'final':
            self.final_remaining -= n
            if self.final_remaining < 0:
                self.budget_exceeded = True
                raise BudgetExceededError('observer_budget_exceeded')
        elif pool == 'live':
            self.tick_bytes += n
            self.tick_remaining -= n
            self.live_remaining -= n
            if self.tick_bytes > self.max_tick_bytes:
                self.max_tick_bytes = self.tick_bytes
            if self.tick_remaining < 0 or self.live_remaining < 0:
                self.budget_exceeded = True
                raise BudgetExceededError('observer_budget_exceeded')
        else:
            raise ValueError(f'Unknown budget pool: {pool}')


def _read_complete_bounded_file(path, allowance, *, budget: ObserverBudget | None = None, pool: str = 'live'):
    """Positive-size-read complete-file reader: zero os.read(fd, 0), zero +1 B overshoot, immediate in-helper charge."""
    if allowance <= 0:
        raise ValueError('allowance must be positive')
    if budget is not None:
        avail = budget.remaining_for(pool)
        if avail <= 0:
            budget.budget_exceeded = True
            raise BudgetExceededError('observer_budget_exceeded')
        eff_limit = min(allowance, avail)
    else:
        eff_limit = allowance

    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | getattr(os, 'O_CLOEXEC', 0)
    fd = os.open(path, flags)
    buf = bytearray()
    eof_seen = False
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f'Not a regular file: {path}')
        while len(buf) < eff_limit:
            to_read = eff_limit - len(buf)  # strictly >= 1; os.read(fd, 0) is forbidden
            part = os.read(fd, to_read)
            if not part:
                eof_seen = True
                break
            if budget is not None:
                budget.charge(len(part), pool=pool)
            buf.extend(part)
    finally:
        os.close(fd)

    if not eof_seen:
        if eff_limit < allowance:
            if budget is not None:
                budget.budget_exceeded = True
            raise BudgetExceededError('observer_budget_exceeded')
        raise FileReadLimitError('file_read_limit_exceeded')
    return bytes(buf)


def _read_bounded_prefix(path, max_bytes=INIT_PREFIX_MAX_B, *, budget: ObserverBudget | None = None, pool: str = 'live'):
    """Positive-size-read prefix reader: stops cleanly at max_bytes OR genuine EOF (no EOF required)."""
    if max_bytes <= 0:
        raise ValueError('max_bytes must be positive')
    if budget is not None and budget.remaining_for(pool) < max_bytes:
        budget.budget_exceeded = True
        raise BudgetExceededError('observer_budget_exceeded')

    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | getattr(os, 'O_CLOEXEC', 0)
    fd = os.open(path, flags)
    buf = bytearray()
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f'Not a regular file: {path}')
        while len(buf) < max_bytes:
            to_read = max_bytes - len(buf)  # strictly >= 1
            part = os.read(fd, to_read)
            if not part:
                break
            if budget is not None:
                budget.charge(len(part), pool=pool)
            buf.extend(part)
    finally:
        os.close(fd)
    return bytes(buf)


def expected_closed_options(role, mounted, tooling, *, cpus=2, pids=256, memory='2g'):
    """Exact closed 21/22-element container option tuple matching unchanged sonar_sandbox.py."""
    base = (
        '--network=none',
        f'--cpus={cpus}',
        f'--pids-limit={pids}',
        f'--memory={memory}',
        '--userns=keep-id:uid=1000,gid=1000',
        '--passwd-entry=measure:*:$UID:$GID:measure:/home/measure:/bin/sh',
        '--tmpfs=/home/measure:rw,nosuid,nodev,noexec,size=128m,mode=0700,U',
        '--tmpfs=/src:rw,exec,nosuid,nodev,size=256m,mode=0700,U',
        '--tmpfs=/measure:rw,exec,nosuid,nodev,size=512m,mode=1777',
        '--tmpfs=/tmp:rw,nosuid,nodev,size=256m,mode=1777',
        '--tmpfs=/dev/shm:rw,nosuid,nodev,noexec,size=64m,mode=1777',
        '--env=COVERAGE_RCFILE=/inputs/coverage.ini',
        '--env=COVERAGE_FILE=/measure/.coverage',
        '-v', f'{mounted}:/work:ro,Z',
        '-v', f'{tooling}:/inputs:ro,Z',
        '-w', '/work',
        '--env=HOME=/measure/home',
        '--env=TMPDIR=/tmp',
    )
    if role == 'dashboard':
        return (*base, '--env=COVERAGE_RCFILE=/inputs/own.ini')
    return base


def _host_mount_exposes_dbus_path(source: str) -> bool:
    """Return True if a host bind-mount source is /run/user or any ancestor that exposes it."""
    if not source:
        return False
    norm = posixpath.normpath(source)
    if norm.startswith('//'):
        norm = '/' + norm.lstrip('/')
    return (
        norm in ('/', '/run', '/run/user', '/var', '/var/run', '/var/run/user')
        or norm.startswith('/run/user/')
        or norm.startswith('/var/run/user/')
    )


def verify_no_dbus_in_container_options(options):
    tokens = tuple(str(x) for x in options)
    for idx, tok in enumerate(tokens):
        low = tok.lower()
        if 'dbus' in low or '/run/user' in low or '/var/run/user' in low:
            raise ValueError('Container option must never expose host D-Bus env or socket')
        if (
            low == '--env-host'
            or low.startswith('--env-host=')
            or low == '--env-file'
            or low.startswith('--env-file=')
            or low == '--env-file-host'
            or low.startswith('--env-file-host=')
        ):
            raise ValueError('Container option must never forward host environment or external env files')
        if tok in ('-e', '-v') or low in ('--env', '--volume', '--mount'):
            if idx + 1 >= len(tokens):
                raise ValueError('Container option missing required value')
            val = tokens[idx + 1]
            val_low = val.lower()
            if 'dbus' in val_low or '/run/user' in val_low or '/var/run/user' in val_low:
                raise ValueError('Container option must never expose host D-Bus env or socket')
            if tok == '-v' or low == '--volume':
                if _host_mount_exposes_dbus_path(val.split(':', 1)[0]):
                    raise ValueError('Container volume mount must never expose /run or host D-Bus ancestor')
            elif low == '--mount':
                for part in val.split(','):
                    key, sep, mval = part.partition('=')
                    if sep and key.strip().lower() in ('source', 'src') and _host_mount_exposes_dbus_path(mval.strip()):
                        raise ValueError('Container mount source must never expose /run or host D-Bus ancestor')
        elif low.startswith('--volume='):
            if _host_mount_exposes_dbus_path(tok.split('=', 1)[1].split(':', 1)[0]):
                raise ValueError('Container volume mount must never expose /run or host D-Bus ancestor')
        elif tok.startswith('-v') and len(tok) > 2:
            raw_v = tok[3:] if tok.startswith('-v=') else tok[2:]
            if _host_mount_exposes_dbus_path(raw_v.split(':', 1)[0]):
                raise ValueError('Container volume mount must never expose /run or host D-Bus ancestor')
        elif low.startswith('--mount='):
            for part in tok.split('=', 1)[1].split(','):
                key, sep, mval = part.partition('=')
                if sep and key.strip().lower() in ('source', 'src') and _host_mount_exposes_dbus_path(mval.strip()):
                    raise ValueError('Container mount source must never expose /run or host D-Bus ancestor')


def verify_host_dbus_socket():
    uid = os.geteuid()
    session = Path(f'/run/user/{uid}')
    st_dir = os.lstat(session)
    if stat.S_ISLNK(st_dir.st_mode) or not stat.S_ISDIR(st_dir.st_mode) or st_dir.st_uid != uid:
        raise ValueError('Host user runtime session directory is invalid')
    if st_dir.st_mode & 0o077:
        raise ValueError('Host user runtime session directory is not private')
    bus = session / 'bus'
    st_bus = os.lstat(bus)
    if stat.S_ISLNK(st_bus.st_mode) or not stat.S_ISSOCK(st_bus.st_mode) or st_bus.st_uid != uid:
        raise ValueError('Host user D-Bus path is not an owner-owned Unix socket')
    return f'unix:path={bus}'


def configure_systemd_cgroup_store(store):
    """Apply symmetric fail-closed rootless systemd + host-only D-Bus configuration to an unmodified Store."""
    dbus_addr = verify_host_dbus_socket()
    conf = Path(store.env['CONTAINERS_CONF'])
    conf.write_text(EXPECTED_CONTAINERS_CONF, encoding='ascii')
    xdg = Path(store.env['XDG_RUNTIME_DIR'])
    st_xdg = os.lstat(xdg)
    if not stat.S_ISDIR(st_xdg.st_mode) or (st_xdg.st_mode & 0o077):
        raise ValueError('Store XDG_RUNTIME_DIR is not a private 0700 directory')
    store.env['DBUS_SESSION_BUS_ADDRESS'] = dbus_addr
    return {
        'cgroup_manager': 'systemd',
        'storage_driver': 'vfs',
        'dbus_socket_verified': True,
        'xdg_runtime_dir_private': True,
    }


def verify_effective_systemd_store_metadata(store):
    """Symmetric fail-closed rootless/systemd/v2/cpu-memory-pids Podman metadata readback BEFORE yield/first pull."""
    expected = f'{store.root}/graph|{store.runtime}/run|vfs|true|systemd|v2'
    raw = store.require('info', '--format', EFFECTIVE_SYSTEMD_INFO_TEMPLATE).decode('ascii').strip()
    parts = raw.split('|')
    if len(parts) != 7 or '|'.join(parts[:6]) != expected:
        raise ValueError('Podman did not select the expected private rootless systemd v2 store')
    controllers = {item.strip() for item in parts[6].split(',') if item.strip()}
    if not {'cpu', 'memory', 'pids'}.issubset(controllers):
        raise ValueError('Podman systemd store does not expose required cpu/memory/pids controllers')
    return {
        'cgroup_manager': parts[4],
        'cgroups_version': parts[5],
        'controllers': sorted(controllers),
    }


def authenticate_and_load_tooling(
    git_dir: Path,
    module_names: tuple[str, ...],
    *,
    expected_commit: str = SNAPSHOT_COMMIT,
    expected_tree: str = SNAPSHOT_TREE,
    expected_serial_sandbox_sha256: str = SNAPSHOT_SERIAL_SANDBOX_SHA256,
    verify_git_head: bool = True,
):
    """Authenticate git commit/tree/cleanliness and complete 15-file tools/ci closure BEFORE importing any module."""
    phys_git = Path(git_dir).resolve(strict=True)
    if not phys_git.is_dir():
        raise ValueError('Supplied --git path is not a directory')

    if verify_git_head:
        git_env = {
            'PATH': '/usr/bin:/bin',
            'LANG': 'C',
            'GIT_CONFIG_NOSYSTEM': '1',
            'GIT_CONFIG_GLOBAL': '/dev/null',
            'GIT_TERMINAL_PROMPT': '0',
        }
        rev = subprocess.run(
            ['/usr/bin/git', '-C', str(phys_git), '-c', 'core.hooksPath=/dev/null', 'rev-parse', 'HEAD', 'HEAD^{tree}'],
            env=git_env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False, timeout=30,
        )
        expected_rev = f'{expected_commit}\n{expected_tree}\n'.encode('ascii')
        if rev.returncode != 0 or rev.stdout != expected_rev:
            raise ValueError('Source checkout commit/tree does not match pinned snapshot')
        status = subprocess.run(
            ['/usr/bin/git', '-C', str(phys_git), '-c', 'core.hooksPath=/dev/null', 'status', '--porcelain', '--untracked-files=all'],
            env=git_env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False, timeout=30,
        )
        if status.returncode != 0 or status.stdout != b'':
            raise ValueError('Source checkout has modified or untracked working-tree files')

    tooling_dir = (phys_git / 'tools' / 'ci').resolve(strict=True)
    if not tooling_dir.is_relative_to(phys_git):
        raise ValueError('tools/ci resolves outside supplied source directory')

    dir_flags = os.O_RDONLY | getattr(os, 'O_DIRECTORY', 0) | getattr(os, 'O_NOFOLLOW', 0) | getattr(os, 'O_CLOEXEC', 0)
    file_flags = os.O_RDONLY | getattr(os, 'O_NOFOLLOW', 0) | getattr(os, 'O_NONBLOCK', 0) | getattr(os, 'O_CLOEXEC', 0)
    verified_inodes = {}
    verified_digests = {}
    dir_fd = os.open(tooling_dir, dir_flags)
    try:
        for fname, expected_sha in PINNED_TOOLING_FILES.items():
            fd = os.open(fname, file_flags, dir_fd=dir_fd)
            try:
                st = os.fstat(fd)
                if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1 or not (0 < st.st_size <= PINNED_TOOLING_MAX_FILE_BYTES):
                    raise ValueError(f'Pinned tooling file tools/ci/{fname} failed regular/nlink/size checks')
                chunks = bytearray()
                while len(chunks) <= PINNED_TOOLING_MAX_FILE_BYTES:
                    part = os.read(fd, PINNED_TOOLING_MAX_FILE_BYTES + 1 - len(chunks))
                    if not part:
                        break
                    chunks.extend(part)
                if len(chunks) != st.st_size:
                    raise ValueError(f'Pinned tooling file tools/ci/{fname} changed during read')
                actual_sha = hashlib.sha256(chunks).hexdigest()
            finally:
                os.close(fd)
            if actual_sha != expected_sha:
                raise ValueError(f'Pinned tooling file tools/ci/{fname} digest mismatch')
            if fname == 'sonar_sandbox.py' and actual_sha != expected_serial_sandbox_sha256:
                raise ValueError('On-disk tools/ci/sonar_sandbox.py does not match expected_serial_sandbox_sha256')
            verified_inodes[fname] = (st.st_dev, st.st_ino)
            verified_digests[fname] = actual_sha
    finally:
        os.close(dir_fd)

    # Evict any foreign or mismatched sys.modules entry across the entire authenticated tooling closure
    tooling_str = str(tooling_dir)
    for fname, expected_id in verified_inodes.items():
        if not fname.endswith('.py'):
            continue
        mod_name = fname[:-3]
        existing = sys.modules.get(mod_name)
        if existing is not None:
            ex_file = getattr(existing, '__file__', None)
            keep = False
            if isinstance(ex_file, str):
                try:
                    ex_st = os.lstat(ex_file)
                    if stat.S_ISREG(ex_st.st_mode) and (ex_st.st_dev, ex_st.st_ino) == expected_id:
                        keep = True
                except OSError:
                    keep = False
            if not keep:
                sys.modules.pop(mod_name, None)

    sys.path[:] = [p for p in sys.path if not (p.endswith('/tools/ci') and p != tooling_str)]
    if tooling_str not in sys.path:
        sys.path.insert(0, tooling_str)

    loaded = {}
    for mod_name in module_names:
        fname = f'{mod_name}.py'
        if fname not in verified_inodes:
            raise ValueError(f'Requested tooling module {mod_name} is outside authenticated closure')
        mod = importlib.import_module(mod_name)
        mod_file = getattr(mod, '__file__', None)
        if not isinstance(mod_file, str):
            raise ValueError(f'Loaded module {mod_name} has no file origin')
        mod_st = os.lstat(mod_file)
        if not stat.S_ISREG(mod_st.st_mode) or (mod_st.st_dev, mod_st.st_ino) != verified_inodes[fname]:
            raise ValueError(f'Loaded module {mod_name} origin does not match authenticated tools/ci/{fname}')
        loaded[mod_name] = mod

    return loaded, verified_digests


def normalized_store_config_equivalence(store):
    """Return path-normalized Podman store config/env dict for exact cross-arm symmetry verification."""
    conf_text = Path(store.env['CONTAINERS_CONF']).read_text(encoding='ascii')
    storage_text = Path(store.env['CONTAINERS_STORAGE_CONF']).read_text(encoding='utf-8')
    norm_storage = [
        line for line in storage_text.splitlines()
        if not line.startswith(('graphroot=', 'runroot='))
    ]
    return {
        'containers_conf': conf_text,
        'storage_conf_nonpath': norm_storage,
        'env_keys': sorted(store.env.keys()),
        'dbus_address': store.env.get('DBUS_SESSION_BUS_ADDRESS'),
        'path': store.env.get('PATH'),
        'lang': store.env.get('LANG'),
        'xdg_is_private_subdir': Path(store.env['XDG_RUNTIME_DIR']) == Path(store.runtime) / 'xdg',
        'flags_nonpath': [
            f for f in store.flags
            if not f.startswith(str(store.root)) and not f.startswith(str(store.runtime))
        ],
    }


def _pid_ns_id(proc_root: Path, pid: int):
    st = os.stat(proc_root / str(pid) / 'ns' / 'pid')
    return (st.st_dev, st.st_ino)


def parse_proc_stat(raw: bytes):
    """Parse (state, ppid, sid, starttime) from /proc/<pid>/stat bytes."""
    text = raw.decode('ascii', errors='strict')
    rparen = text.rfind(')')
    if rparen < 0:
        raise ValueError('Malformed /proc/<pid>/stat')
    rest = text[rparen + 2:].split()
    if len(rest) < 20:
        raise ValueError('Truncated /proc/<pid>/stat')
    state = rest[0]
    ppid = int(rest[1])
    sid = int(rest[3])
    starttime = int(rest[19])
    return state, ppid, sid, starttime


def parse_cgroup_v2_path(raw: bytes, cgroup_root: Path):
    text = raw.decode('ascii', errors='strict')
    v2_paths = []
    for line in text.splitlines():
        parts = line.split(':', 2)
        if len(parts) == 3 and parts[0] == '0' and parts[1] == '':
            v2_paths.append(parts[2])
    if len(v2_paths) != 1 or not v2_paths[0].startswith('/'):
        raise ValueError('Unable to resolve unique cgroup v2 path')
    rel = v2_paths[0].lstrip('/')
    resolved = (cgroup_root / rel).resolve()
    root_resolved = cgroup_root.resolve()
    if not resolved.is_relative_to(root_resolved):
        raise ValueError('Resolved cgroup escapes cgroup v2 root')
    return v2_paths[0], resolved


def _validate_peaks(peaks) -> bool:
    """Exact retained v19 peak validator: closed 3 keys, memory.peak > 0, pids.peak >= 1, valid cpu.stat with usage_usec."""
    if type(peaks) is not dict or set(peaks.keys()) != {'memory.peak', 'pids.peak', 'cpu.stat'}:
        return False
    mem_peak = peaks.get('memory.peak')
    if not (type(mem_peak) is str and NONNEG_INT_RE.fullmatch(mem_peak) and int(mem_peak) > 0):
        return False
    pids_peak = peaks.get('pids.peak')
    if not (type(pids_peak) is str and NONNEG_INT_RE.fullmatch(pids_peak) and int(pids_peak) >= 1):
        return False
    cpu_stat = peaks.get('cpu.stat')
    if type(cpu_stat) is not str:
        return False
    has_usage = False
    for line in cpu_stat.splitlines():
        if not line:
            continue
        if not CPU_STAT_LINE_RE.fullmatch(line):
            return False
        if line.startswith('usage_usec '):
            has_usage = True
    return has_usage


def _read_metrics_5(container_cg: Path, *, budget: ObserverBudget, pool: str):
    """Read all 5 required cgroup metrics (4,352 B ceiling): peak, current, and cpu.stat."""
    mem_peak = _read_complete_bounded_file(container_cg / 'memory.peak', PEAK_OR_CURRENT_MAX_B, budget=budget, pool=pool).decode('ascii').strip()
    pids_peak = _read_complete_bounded_file(container_cg / 'pids.peak', PEAK_OR_CURRENT_MAX_B, budget=budget, pool=pool).decode('ascii').strip()
    mem_curr = _read_complete_bounded_file(container_cg / 'memory.current', PEAK_OR_CURRENT_MAX_B, budget=budget, pool=pool).decode('ascii').strip()
    pids_curr = _read_complete_bounded_file(container_cg / 'pids.current', PEAK_OR_CURRENT_MAX_B, budget=budget, pool=pool).decode('ascii').strip()
    cpu_stat = _read_complete_bounded_file(container_cg / 'cpu.stat', CPU_STAT_MAX_B, budget=budget, pool=pool).decode('ascii').strip()
    for val in (mem_peak, pids_peak, mem_curr, pids_curr):
        if not NONNEG_INT_RE.fullmatch(val):
            raise ValueError('Invalid integer metric in cgroup file')
    if not cpu_stat or any(not CPU_STAT_LINE_RE.fullmatch(ln) for ln in cpu_stat.splitlines()):
        raise ValueError('Invalid cpu.stat content')
    return {
        'memory.peak': mem_peak,
        'pids.peak': pids_peak,
        'memory.current': int(mem_curr),
        'pids.current': int(pids_curr),
        'cpu.stat': cpu_stat,
    }


def sample_backing_statvfs(path: Path, label: str):
    """Sample os.statvfs on path or its still-existing backing parent directory (never fails on retired leaf)."""
    probe = Path(path)
    while not probe.exists() and probe.parent != probe:
        probe = probe.parent
    sv = os.statvfs(probe)
    return {
        'label': label,
        'available_bytes': sv.f_bavail * sv.f_frsize,
        'free_bytes': sv.f_bfree * sv.f_frsize,
        'total_bytes': sv.f_blocks * sv.f_frsize,
    }


class ChildProcessRegistry:
    """Thread-safe active child-process-group tracker for positive observer settlement."""

    def __init__(self, custody=None):
        self._lock = threading.Lock()
        self._active = {}
        self._custody = custody

    def register(self, proc, token):
        with self._lock:
            self._active[token] = proc
        if self._custody is not None:
            _custody_begin_pending(_active_custody_records(self._custody), token)

    def poll_and_clear_if_reaped(self, proc, *, reap_token, custody_records=None):
        rc = proc.poll()
        if rc is not None:
            with self._lock:
                self._active.pop(reap_token, None)
            recs = custody_records if custody_records is not None else _active_custody_records(self._custody)
            if recs:
                _custody_confirm_retired(recs, reap_token)
        return rc

    def kill_all_active(self):
        with self._lock:
            items = list(self._active.items())
        for _, proc in items:
            with suppress(OSError):
                os.killpg(proc.pid, signal.SIGKILL)

    def has_active(self):
        with self._lock:
            return bool(self._active)


def _force_kill_and_reap(proc, child_registry=None, *, reap_token=None, custody=None, custody_records=None, reap_timeout=3.0):
    """SIGKILL process group and confirm reap; mark custody unsettled on timeout or interruption."""
    records = custody_records if custody_records is not None else _active_custody_records(custody)
    try:
        with suppress(OSError):
            os.killpg(proc.pid, signal.SIGKILL)
        deadline = time.monotonic() + reap_timeout
        while time.monotonic() < deadline:
            rc = proc.poll()
            if rc is not None:
                if child_registry is not None and reap_token is not None:
                    child_registry.poll_and_clear_if_reaped(proc, reap_token=reap_token, custody_records=records)
                elif reap_token is not None and records:
                    _custody_confirm_retired(records, reap_token)
                return rc
            time.sleep(0.02)
        _custody_mark_unsettled(records, 'Spawned child process group did not confirm retirement after SIGKILL')
        raise mark_unsettled_child_reap(ChildReapError('Spawned child process group did not confirm retirement'))
    except BaseException as exc:
        reaped = False
        try:
            if proc.poll() is not None:
                if child_registry is not None and reap_token is not None:
                    child_registry.poll_and_clear_if_reaped(proc, reap_token=reap_token, custody_records=records)
                elif reap_token is not None and records:
                    _custody_confirm_retired(records, reap_token)
                reaped = True
        except BaseException as cls_err:
            reaped = False
            _best_effort_add_note(exc, f'Child reap status query failed ({type(cls_err).__name__})')
        if not reaped:
            _custody_mark_unsettled(records, f'Child reap interrupted ({type(exc).__name__})')
            _best_effort_mark_unsettled(exc, exc)
        raise


def _run_bounded_command(
    cmd, *, env, cwd, timeout, limit, child_registry=None, custody=None, charge_fn=None,
    clock=time.monotonic, sleep=time.sleep,
):
    """Run subprocess in its own process group; enforce absolute per-call deadline across readiness & completion; never read past limit."""
    # Explicit known pre-dispatch validation BEFORE registering pending custody intent (Named G3)
    if not isinstance(cmd, (list, tuple)) or not cmd or any(not isinstance(arg, str) or not arg for arg in cmd):
        raise ValueError('cmd must be a non-empty sequence of non-empty strings')
    if not isinstance(timeout, (int, float)) or isinstance(timeout, bool) or not math.isfinite(timeout) or timeout <= 0:
        raise ValueError('timeout must be a positive finite number')
    if type(limit) is not int or limit <= 0:
        raise ValueError('limit must be a positive integer')
    if env is not None and not isinstance(env, dict):
        raise TypeError('env must be a dict or None')
    if cwd is not None and not isinstance(cwd, (str, os.PathLike)):
        raise TypeError('cwd must be a path-like object or None')

    custody_records = _active_custody_records(custody)
    if child_registry is not None and getattr(child_registry, '_custody', None) is not None:
        reg_custody = child_registry._custody
        if not any(r is reg_custody for r in custody_records):
            custody_records.append(reg_custody)
    custody_token = object()
    sel = selectors.DefaultSelector()
    proc = None
    reap_failed = False
    # Compute absolute deadline BEFORE subprocess.Popen (Named G3)
    deadline = clock() + float(timeout)

    # Pre-dispatch custody intent registered BEFORE subprocess.Popen (matching cleared v19 L518-550)
    _custody_begin_pending(custody_records, custody_token)
    try:
        try:
            proc = subprocess.Popen(
                cmd,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                env=env,
                cwd=cwd,
                start_new_session=True,
            )
        except BaseException as spawn_exc:
            pre_dispatch_proven = False
            try:
                # Only explicit dispatch_never_occurred or kernel exec/path refusal clears pending custody;
                # ambiguous ValueError/TypeError/RuntimeError/Interrupt from Popen retains unsettled custody.
                pre_dispatch_proven = (
                    getattr(spawn_exc, 'dispatch_never_occurred', False) is True
                    or isinstance(
                        spawn_exc,
                        (FileNotFoundError, NotADirectoryError, IsADirectoryError, PermissionError),
                    )
                )
            except BaseException as cls_err:
                pre_dispatch_proven = False
                _best_effort_add_note(
                    spawn_exc,
                    f'Bounded subprocess pre-dispatch classification failed ({type(cls_err).__name__})',
                )
            if pre_dispatch_proven:
                _custody_confirm_retired(custody_records, custody_token)
            else:
                _custody_mark_unsettled(
                    custody_records,
                    f'Bounded subprocess construction unsettled ({type(spawn_exc).__name__})',
                )
                _best_effort_mark_unsettled(spawn_exc, spawn_exc)
            raise

        if child_registry is not None:
            child_registry.register(proc, custody_token)

        out_buf = bytearray()
        err_buf = bytearray()
        os.set_blocking(proc.stdout.fileno(), False)
        os.set_blocking(proc.stderr.fileno(), False)
        sel.register(proc.stdout, selectors.EVENT_READ, data='out')
        sel.register(proc.stderr, selectors.EVENT_READ, data='err')
        while sel.get_map():
            remaining_t = deadline - clock()
            if remaining_t <= 0:
                try:
                    _force_kill_and_reap(
                        proc, child_registry, reap_token=custody_token,
                        custody=custody, custody_records=custody_records,
                    )
                except BaseException:
                    reap_failed = True
                    raise
                return -1, b'', b'timeout'
            ready = sel.select(min(0.05, remaining_t))
            # Enforce absolute per-call deadline AFTER readiness as well (reject late readiness/EOF)
            if clock() >= deadline:
                try:
                    _force_kill_and_reap(
                        proc, child_registry, reap_token=custody_token,
                        custody=custody, custody_records=custody_records,
                    )
                except BaseException:
                    reap_failed = True
                    raise
                return -1, b'', b'timeout'
            for key, _ in ready:
                if clock() >= deadline:
                    try:
                        _force_kill_and_reap(
                            proc, child_registry, reap_token=custody_token,
                            custody=custody, custody_records=custody_records,
                        )
                    except BaseException:
                        reap_failed = True
                        raise
                    return -1, b'', b'timeout'
                avail = limit - (len(out_buf) + len(err_buf))
                if avail <= 0:
                    try:
                        _force_kill_and_reap(
                            proc, child_registry, reap_token=custody_token,
                            custody=custody, custody_records=custody_records,
                        )
                    except BaseException:
                        reap_failed = True
                        raise
                    return -2, b'', b'output_limit'
                try:
                    chunk = os.read(key.fd, min(4096, avail))
                except BlockingIOError:
                    continue
                if not chunk:
                    sel.unregister(key.fileobj)
                    continue
                if charge_fn is not None:
                    charge_fn(len(chunk))
                if key.data == 'out':
                    out_buf.extend(chunk)
                else:
                    err_buf.extend(chunk)
                # Valid complete output must reach genuine EOF on BOTH streams strictly below limit.
                if len(out_buf) + len(err_buf) >= limit:
                    try:
                        _force_kill_and_reap(
                            proc, child_registry, reap_token=custody_token,
                            custody=custody, custody_records=custody_records,
                        )
                    except BaseException:
                        reap_failed = True
                        raise
                    return -2, b'', b'output_limit'
                if clock() >= deadline:
                    try:
                        _force_kill_and_reap(
                            proc, child_registry, reap_token=custody_token,
                            custody=custody, custody_records=custody_records,
                        )
                    except BaseException:
                        reap_failed = True
                        raise
                    return -1, b'', b'timeout'

        # Both streams reached genuine EOF strictly below limit; wait for exit within remaining absolute deadline
        while True:
            rc = (
                child_registry.poll_and_clear_if_reaped(proc, reap_token=custody_token, custody_records=custody_records)
                if child_registry is not None
                else proc.poll()
            )
            if rc is not None:
                if child_registry is None and custody_records:
                    _custody_confirm_retired(custody_records, custody_token)
                # Reject late already-reaped completion WITHOUT signaling the already-reaped PID!
                if clock() >= deadline:
                    return -1, b'', b'timeout'
                return rc, bytes(out_buf), bytes(err_buf)
            rem = deadline - clock()
            if rem <= 0:
                try:
                    _force_kill_and_reap(
                        proc, child_registry, reap_token=custody_token,
                        custody=custody, custody_records=custody_records,
                    )
                except BaseException:
                    reap_failed = True
                    raise
                return -1, b'', b'timeout'
            sleep(min(0.01, rem))
    except BaseException as exc:
        if proc is not None and not reap_failed:
            try:
                if proc.poll() is None:
                    _force_kill_and_reap(
                        proc, child_registry, reap_token=custody_token,
                        custody=custody, custody_records=custody_records,
                    )
                else:
                    if child_registry is not None:
                        child_registry.poll_and_clear_if_reaped(proc, reap_token=custody_token, custody_records=custody_records)
                    elif custody_records:
                        _custody_confirm_retired(custody_records, custody_token)
            except BaseException as cleanup_exc:
                _custody_mark_unsettled(custody_records, f'Child cleanup failed ({type(cleanup_exc).__name__})')
                _best_effort_mark_unsettled(exc, cleanup_exc)
                _best_effort_add_note(exc, f'Child cleanup failed ({type(cleanup_exc).__name__})')
        raise
    finally:
        with suppress(OSError):
            sel.close()
        if proc is not None:
            if proc.stdout is not None:
                with suppress(OSError):
                    proc.stdout.close()
            if proc.stderr is not None:
                with suppress(OSError):
                    proc.stderr.close()


def observer_settled(observer, *, require_result=True):
    """Positively confirm observer thread exited, pending start acknowledged exit, child custody settled, and result exists."""
    alive_fn = getattr(observer, 'is_alive', None)
    if callable(alive_fn) and alive_fn():
        return False
    thread_obj = getattr(observer, '_thread', None)
    if thread_obj is not None and thread_obj.is_alive():
        return False
    settled_fn = getattr(observer, 'is_settled', None)
    if callable(settled_fn) and not settled_fn():
        return False
    reg = getattr(observer, '_child_registry', None)
    if reg is not None and reg.has_active():
        return False
    if custody_is_unsettled(getattr(observer, '_custody', None)):
        return False
    if has_unsettled_child_reap(getattr(observer, 'error', None)):
        return False
    if getattr(observer, '_start_pending', False):
        run_exited = getattr(observer, '_run_exited', None)
        if run_exited is not None and not run_exited.is_set():
            return False
        require_result = True
    if require_result and getattr(observer, 'result', None) is None:
        return False
    return True


def teardown_gate_blocked(teardown_gate):
    """Return True iff client custody, observer/result custody, OR outer scope-retirement barrier is closed."""
    if teardown_gate is None:
        return False
    return bool(
        teardown_gate.get('client_blocked')
        or teardown_gate.get('blocked')
        or teardown_gate.get('scope_blocked')
    )


def teardown_gate_removal_blocked(teardown_gate):
    """Return True iff client or observer custody blocks bounded container removal (distinct from outer scope barrier)."""
    if teardown_gate is None:
        return False
    return bool(teardown_gate.get('client_blocked') or teardown_gate.get('blocked'))


def _teardown_gate_reason(teardown_gate):
    if teardown_gate is not None:
        if teardown_gate.get('client_blocked') and teardown_gate.get('client_reason'):
            return teardown_gate['client_reason']
        if teardown_gate.get('blocked') and teardown_gate.get('reason'):
            return teardown_gate['reason']
        if teardown_gate.get('scope_blocked') and teardown_gate.get('scope_reason'):
            return teardown_gate['scope_reason']
        if teardown_gate.get('reason'):
            return teardown_gate['reason']
        if teardown_gate.get('client_reason'):
            return teardown_gate['client_reason']
    return 'Observer/client/scope barrier unsettled; refusing destructive store cleanup and pin release'


def install_store_teardown_guard(store, teardown_gate=None):
    """Track independent Podman client custody on store.invoke; separate container removal from outer Store/pin release."""
    gate = teardown_gate if teardown_gate is not None else {
        'blocked': False, 'reason': None,
        'client_blocked': False, 'client_reason': None,
        'scope_blocked': False, 'scope_reason': None,
    }
    gate.setdefault('blocked', False)
    gate.setdefault('reason', None)
    gate.setdefault('client_blocked', False)
    gate.setdefault('client_reason', None)
    gate.setdefault('scope_blocked', False)
    gate.setdefault('scope_reason', None)
    gate.setdefault('settled_disk_space_observed', False)
    orig_invoke = getattr(store, 'invoke', None)
    orig_run = getattr(store, 'run', None)
    orig_require = getattr(store, 'require', None)
    orig_release = getattr(store, 'release', None)
    orig_cleanup = getattr(store, 'cleanup', None)

    def _blocked_err():
        return RuntimeError(_teardown_gate_reason(gate))

    def _record_settled_disk_fact(result):
        """Monotonically latch settled nonzero engine ENOSPC fact BEFORE require/removal/cleanup can discard stderr."""
        if isinstance(result, tuple) and len(result) == 3:
            st_code, _, err_bytes = result
            if (
                type(st_code) is int
                and st_code > 0
                and isinstance(err_bytes, (bytes, bytearray))
                and classify_bounded_stderr_category(err_bytes) == 'disk_space'
            ):
                gate['settled_disk_space_observed'] = True

    if callable(orig_invoke):
        def guarded_invoke(*args, **kwargs):
            if gate.get('client_blocked'):
                raise _blocked_err()
            cmd_label = str(args[0]) if args else 'podman'
            gate['client_blocked'] = True
            gate['client_reason'] = (
                f'Podman client {cmd_label} retirement is uncertain; refusing destructive store cleanup and pin release'
            )
            try:
                result = orig_invoke(*args, **kwargs)
            except BaseException as exc:
                _best_effort_mark_unsettled(exc, exc)
                raise
            gate['client_blocked'] = False
            gate['client_reason'] = None
            _record_settled_disk_fact(result)
            return result
        store.invoke = guarded_invoke

    if callable(orig_run):
        def guarded_run(*args, **kwargs):
            result = orig_run(*args, **kwargs)
            _record_settled_disk_fact(result)
            return result
        store.run = guarded_run

    if callable(orig_require):
        def guarded_require(*args, **kwargs):
            # Allow bounded container removal (rm/ps) once observer+client settle, even while outer scope_blocked awaits scope ENOENT.
            if teardown_gate_removal_blocked(gate):
                raise _blocked_err()
            return orig_require(*args, **kwargs)
        store.require = guarded_require

    if callable(orig_release):
        def guarded_release():
            if teardown_gate_blocked(gate):
                return None
            return orig_release()
        store.release = guarded_release

    if callable(orig_cleanup):
        def guarded_cleanup():
            if teardown_gate_blocked(gate):
                raise _blocked_err()
            return orig_cleanup()
        store.cleanup = guarded_cleanup

    return gate


@contextmanager
def open_guarded_private_store(
    sandbox, store_root, teardown_gate, *, generic_measurement=True, configure_systemd=False, owned_paths=None
):
    """Acquire private Store while registering owned paths pre-setup, installing client custody BEFORE verify(), and gating outer cleanup."""
    store_root = Path(store_root)
    if owned_paths is not None:
        owned_paths['store_root'] = store_root
        owned_paths.setdefault('store_runtime', None)

    real_ps = getattr(sandbox, 'private_store', None)
    ps_mod = getattr(real_ps, '__module__', None)
    use_real_seam = (
        hasattr(sandbox, 'Store')
        and hasattr(sandbox, 'owner_directory')
        and hasattr(sandbox, 'measurement_mounts')
        and hasattr(sandbox, 'preserve_failure')
        and ps_mod in ('sonar_sandbox', 'candidate_sonar_sandbox', 'candidate_sonar_sandbox_copy')
    )
    if not use_real_seam:
        with sandbox.private_store(store_root, generic_measurement=generic_measurement) as store:
            if owned_paths is not None:
                owned_paths['store_runtime'] = getattr(store, 'runtime', None)
            install_store_teardown_guard(store, teardown_gate)
            if configure_systemd:
                configure_systemd_cgroup_store(store)
                verify_effective_systemd_store_metadata(store)
            yield store
        return

    store_root.mkdir(mode=0o700)
    runtime = store = orig_cleanup = None
    try:
        session = Path(f'/run/user/{os.getuid()}')
        sandbox.owner_directory(session, private=True)
        runtime = Path(sandbox.tempfile.mkdtemp(prefix='oc-sonar-runtime-', dir=session))
        if owned_paths is not None:
            owned_paths['store_runtime'] = runtime
        store = sandbox.Store(store_root, runtime)
        orig_cleanup = store.cleanup
        install_store_teardown_guard(store, teardown_gate)
        if generic_measurement:
            sandbox.measurement_mounts(store)
        if configure_systemd:
            configure_systemd_cgroup_store(store)
        store.verify()
        if configure_systemd:
            verify_effective_systemd_store_metadata(store)
    except BaseException as failure:
        if teardown_gate_blocked(teardown_gate):
            raise
        if store is not None:
            release_failed = False
            try:
                store.release()
            except BaseException as rel_err:
                release_failed = True
                _best_effort_add_note(
                    failure,
                    f'Private Podman store pin release during init cleanup failed ({type(rel_err).__name__})',
                )
            if release_failed or isinstance(getattr(store, 'pin_failure', None), str):
                if teardown_gate is not None:
                    teardown_gate['blocked'] = True
                    teardown_gate['reason'] = 'Pre-yield store pin release failed; retaining uncertainty'
                raise
        cleanup_incomplete = False
        for directory in (runtime, store_root):
            if directory is None:
                continue
            try:
                sandbox.shutil.rmtree(directory)
            except BaseException as error:
                cleanup_incomplete = True
                note = f'Could not remove private publisher directory ({type(error).__name__})'
                _best_effort_add_note(failure, note)
            try:
                os.lstat(directory)
                cleanup_incomplete = True
            except FileNotFoundError:
                pass
            except OSError:
                cleanup_incomplete = True
        if cleanup_incomplete and teardown_gate is not None:
            teardown_gate['blocked'] = True
            teardown_gate['reason'] = 'Pre-yield private Podman store/runtime cleanup failed; retaining uncertainty'
        raise

    def guarded_outer_cleanup():
        if teardown_gate_blocked(teardown_gate):
            raise RuntimeError(_teardown_gate_reason(teardown_gate))
        orig_cleanup()

    with sandbox.preserve_failure(guarded_outer_cleanup, 'Private Podman store cleanup failed'):
        yield store


def install_remove_guard(store, observer, teardown_gate=None, *, started_box=None):
    """Exact cleared v19 barrier: destructive orig_remove runs ONLY after positive observer+child AND client custody settlement."""
    orig_remove = store.remove_container
    state = {'ran': False, 'observer_error': None, 'remove_blocked': False}

    def _block_teardown(reason):
        state['remove_blocked'] = True
        if teardown_gate is not None:
            teardown_gate['blocked'] = True
            teardown_gate['reason'] = reason

    def guarded_remove():
        state['ran'] = True
        observer_error = None
        try:
            observer.stop_and_join(timeout=OBSERVER_JOIN_TIMEOUT_S)
        except BaseException as exc:
            observer_error = exc
            state['observer_error'] = exc
        settled = False
        settle_exc = None
        try:
            thread_obj = getattr(observer, '_thread', None)
            unstarted_proven = bool(
                (started_box is not None and not started_box[0])
                and getattr(observer, 'dispatch_never_occurred', False) is True
                and not getattr(observer, '_start_pending', False)
                and not getattr(observer, '_started', False)
                and getattr(thread_obj, 'ident', None) is None
            )
            require_result = not unstarted_proven
            settled = observer_settled(observer, require_result=require_result)
        except BaseException as exc:
            settled = False
            if observer_error is not None:
                _best_effort_add_note(observer_error, f'Observer settlement check also failed ({type(exc).__name__})')
            else:
                settle_exc = exc
        if observer_error is not None or not settled:
            reason = 'Observer/inspect-child barrier did not settle; refusing destructive container/store teardown and pin release'
            _block_teardown(reason)
            if observer_error is not None:
                raise observer_error
            err = None
            try:
                err = getattr(observer, 'error', None)
            except BaseException:
                err = None
            err_or_custody_unsettled = True
            try:
                err_or_custody_unsettled = (
                    has_unsettled_child_reap(err)
                    or custody_is_unsettled(getattr(observer, '_custody', None))
                )
            except BaseException:
                err_or_custody_unsettled = True
            if err_or_custody_unsettled and err is not None:
                if settle_exc is not None:
                    _best_effort_add_note(err, f'Observer settlement check also failed ({type(settle_exc).__name__})')
                state['observer_error'] = err
                raise err
            if settle_exc is not None:
                state['observer_error'] = settle_exc
                raise settle_exc
            err = RuntimeError(reason)
            state['observer_error'] = err
            raise err
        if teardown_gate is not None and teardown_gate.get('client_blocked'):
            state['remove_blocked'] = True
            raise RuntimeError(_teardown_gate_reason(teardown_gate))
        if teardown_gate is not None:
            teardown_gate['blocked'] = False
            teardown_gate['reason'] = None
        orig_remove()

    store.remove_container = guarded_remove
    return orig_remove, state


def extract_bound_cgroup_scope_and_leaf(cg_rel: str, container_id: str, cgroup_root: Path | None = None):
    """Bind observed cgroup v2 path to inspected libpod-<id>.scope and optional .../container leaf without guessing parents."""
    if not isinstance(cg_rel, str) or not cg_rel.startswith('/') or not isinstance(container_id, str) or not HEX64.fullmatch(container_id):
        raise ValueError('Invalid cgroup path or inspected container_id')
    expected_scope = f'libpod-{container_id}.scope'
    parts = [seg for seg in cg_rel.split('/') if seg]
    if not parts or any(seg in ('.', '..') for seg in parts):
        raise ValueError('Malformed cgroup v2 path segments')
    if parts[-1] == expected_scope:
        scope_rel = '/' + '/'.join(parts)
        leaf_rel = None
    elif len(parts) >= 2 and parts[-2] == expected_scope and parts[-1] == 'container':
        scope_rel = '/' + '/'.join(parts[:-1])
        leaf_rel = '/' + '/'.join(parts)
    else:
        raise ValueError('Observed container cgroup path is not bound to inspected libpod-<id>.scope')
    scope_path = None
    if cgroup_root is not None:
        root_resolved = Path(cgroup_root).resolve()
        scope_path = (Path(cgroup_root) / scope_rel.lstrip('/')).resolve()
        if not scope_path.is_relative_to(root_resolved):
            raise ValueError('Resolved libpod scope escapes cgroup v2 root')
    return scope_rel, leaf_rel, scope_path


def verify_cgroup_retired(
    container_cg: Path,
    *,
    timeout_s: float = CGROUP_RETIRE_WAIT_S,
    extra_paths=(),
    clock=time.monotonic,
    sleep=time.sleep,
) -> bool:
    """Confirm timely ENOENT of all applicable cgroup paths (bound scope and optional leaf) within one absolute deadline."""
    paths = []
    for raw_p in (container_cg, *tuple(extra_paths)):
        if raw_p is None:
            continue
        p = Path(raw_p)
        if p not in paths:
            paths.append(p)
    if not paths:
        return False
    deadline = clock() + timeout_s
    while True:
        if clock() > deadline:
            return False
        all_missing = True
        for p in paths:
            try:
                os.lstat(p)
                all_missing = False
                break
            except FileNotFoundError:
                continue
            except OSError:
                return False
        if all_missing:
            # Enforce absolute deadline at successful completion as well (reject late disappearance / oversleep).
            return clock() <= deadline
        rem = deadline - clock()
        if rem <= 0:
            return False
        sleep(min(0.05, rem))


class PhaseBObserver:
    """Bounded Phase B cgroup/process/exec/control observer implementing A6 §3."""

    def __init__(
        self,
        profile: RoleProfile,
        *,
        podman_flags,
        podman_env,
        cwd,
        expected_worker_basenames=frozenset(),
        expected_shell_prefix: bytes | None = None,
        expected_full_cmdline: bytes | None = None,
        c1_signal_enabled: bool = False,
        c2_orphan_check: bool = False,
        proc_root: Path = Path('/proc'),
        cgroup_root: Path = Path('/sys/fs/cgroup'),
        clock_ns=time.monotonic_ns,
        inspect_runner=None,
        kill_runner=None,
        pidfd_opener=None,
        poller_factory=None,
        close_fn=os.close,
    ):
        self.profile = profile
        self._podman_flags = tuple(podman_flags)
        self._podman_env = dict(podman_env)
        self._cwd = Path(cwd)
        self._expected_workers = frozenset(expected_worker_basenames)
        self._expected_shell_prefix = expected_shell_prefix
        self._expected_full_cmdline = expected_full_cmdline
        self._c1_signal_enabled = c1_signal_enabled
        self._c2_orphan_check = c2_orphan_check
        self._proc_root = Path(proc_root)
        self._cgroup_root = Path(cgroup_root)
        self._clock_ns = clock_ns
        self._inspect_runner = inspect_runner
        self._kill_runner = kill_runner
        self._pidfd_opener = pidfd_opener or (lambda pid: os.pidfd_open(pid, 0))
        self._poller_factory = poller_factory or select.poll
        self._close_fn = close_fn

        self._custody = new_custody_record()
        self._child_registry = ChildProcessRegistry(self._custody)
        self._stop_event = threading.Event()
        self._run_entered = threading.Event()
        self._run_exited = threading.Event()
        self._thread = None
        self._started = False
        self._start_pending = False
        self.dispatch_never_occurred = True
        self.result = None
        self.error = None

        self.budget = ObserverBudget(profile)
        self.inspect_calls = 0
        self.discovery_bytes = 0
        self._pid1_state = 'bootstrap' if profile.expects_controller_exec else 'shell'
        self._full_cmdline_verified = False
        self._prev_verified_pids: set[int] = set()
        self._seen_worker_basenames: set[str] = set()
        self._c1_signal_sent = False
        self._c2_worker_a_pid: int | None = None
        self._c2_worker_a_ident: tuple[int, int] | None = None
        self._c2_orphan_identities: set[tuple[int, int]] = set()

    def is_alive(self) -> bool:
        return self._thread is not None and self._thread.is_alive()

    def is_settled(self) -> bool:
        return (
            not self.is_alive()
            and not self._child_registry.has_active()
            and not custody_is_unsettled(self._custody)
        )

    def _charge_discovery(self, n: int):
        self.discovery_bytes += n

    def _inspect_once(self, *, timeout_s: float = INSPECT_TIMEOUT_S):
        """Execute ONE bounded podman inspect call within the hard 600-call total launch allowance."""
        if self.inspect_calls >= INSPECT_TOTAL_MAX_CALLS:
            raise BudgetExceededError('inspect_calls_bound_exceeded')
        if timeout_s <= 0:
            return None
        self.inspect_calls += 1
        cmd = [
            *self._podman_flags,
            'inspect',
            '--format', '{{.Id}}|{{.State.Running}}|{{.State.Pid}}',
            CONTAINER_NAME,
        ]
        if self._inspect_runner is not None:
            rc, out, err = self._inspect_runner(
                cmd, env=self._podman_env, cwd=self._cwd,
                timeout=timeout_s, limit=INSPECT_LIMIT_B,
                charge_fn=self._charge_discovery,
            )
        else:
            rc, out, err = _run_bounded_command(
                cmd, env=self._podman_env, cwd=self._cwd,
                timeout=timeout_s, limit=INSPECT_LIMIT_B,
                child_registry=self._child_registry, custody=self._custody,
                charge_fn=self._charge_discovery,
            )
        if rc == -2:
            raise InspectOutputLimitError('Podman inspect exceeded 16,384 B combined output limit')
        if rc == -1:
            raise InspectTimeoutError('Podman inspect exceeded per-call deadline')
        if rc != 0:
            return None
        parts = out.decode('ascii', errors='replace').strip().split('|')
        if len(parts) != 3:
            return None
        cid, running, pid_str = parts
        if not HEX64.fullmatch(cid) or running not in ('true', 'false') or not NONNEG_INT_RE.fullmatch(pid_str):
            return None
        return cid, running == 'true', int(pid_str)

    def _discover_container(self):
        """Reserve 1 inspect call BEFORE discovery (599 + 1 = 600 TOTAL) and enforce absolute deadline BEFORE dispatch."""
        start_ns = self._clock_ns()
        deadline_ns = start_ns + int(DISCOVERY_DEADLINE_S * 1_000_000_000)
        attempts = 0
        while attempts < DISCOVERY_MAX_ATTEMPTS and not self._stop_event.is_set():
            rem_ns = deadline_ns - self._clock_ns()
            if rem_ns <= 0:
                break
            attempts += 1
            attempt_timeout = min(INSPECT_TIMEOUT_S, rem_ns / 1_000_000_000.0)
            info = self._inspect_once(timeout_s=attempt_timeout)
            now_ns = self._clock_ns()
            if info is not None and info[1] and info[2] > 0:
                elapsed_ns = now_ns - start_ns
                if 0 <= elapsed_ns <= int(DISCOVERY_DEADLINE_S * 1_000_000_000):
                    return info[0], info[2], attempts, elapsed_ns / 1_000_000.0
                return None, None, attempts, None
            rem_after_ns = deadline_ns - now_ns
            if rem_after_ns <= 0:
                break
            self._stop_event.wait(min(DISCOVERY_INTERVAL_S, rem_after_ns / 1_000_000_000.0))
        return None, None, attempts, None

    def _send_c1_sigterm(self, cid: str):
        cmd = [*self._podman_flags, 'kill', '--signal=TERM', cid]
        if self._kill_runner is not None:
            rc, _, _ = self._kill_runner(
                cmd, env=self._podman_env, cwd=self._cwd,
                timeout=15.0, limit=4_096,
            )
        else:
            rc, _, _ = _run_bounded_command(
                cmd, env=self._podman_env, cwd=self._cwd,
                timeout=15.0, limit=4_096,
                child_registry=self._child_registry, custody=self._custody,
            )
        return rc == 0

    def _verify_pid1_prefix_and_state(self, init_pid: int):
        """Enforce 128 B pinned shell/bootstrap prefix reader and role-specific PID-1 shell/controller state machine."""
        if (
            self._expected_shell_prefix is None
            or not self._expected_shell_prefix.startswith(SHELL_PREFIX_2ARGS)
            or len(self._expected_shell_prefix) <= len(SHELL_PREFIX_2ARGS)
            or self._expected_full_cmdline is None
        ):
            return False, 'pid1_expected_binding_missing'

        prefix = _read_bounded_prefix(
            self._proc_root / str(init_pid) / 'cmdline',
            INIT_PREFIX_MAX_B,
            budget=self.budget,
            pool='live',
        )
        if not self.profile.expects_controller_exec:
            if not prefix.startswith(self._expected_shell_prefix):
                if prefix.startswith(SHELL_PREFIX_2ARGS):
                    return False, 'pid1_shell_prefix_mismatch'
                return False, 'pid1_unexpected_exec_transition'
            if not self._full_cmdline_verified:
                full = _read_complete_bounded_file(
                    self._proc_root / str(init_pid) / 'cmdline',
                    INIT_FULL_CMDLINE_MAX_B,
                    budget=self.budget,
                    pool='startup',
                )
                if full != self._expected_full_cmdline:
                    return False, 'pid1_full_cmdline_mismatch'
                self._full_cmdline_verified = True
            return True, 'ok'

        # candidate/root, C1, C2 ordered state machine: pinned bootstrap -> controller
        if prefix.startswith(CONTROLLER_PREFIX_4ARGS):
            if self._pid1_state == 'bootstrap':
                self._pid1_state = 'controller'
            if not self._full_cmdline_verified:
                full = _read_complete_bounded_file(
                    self._proc_root / str(init_pid) / 'cmdline',
                    INIT_FULL_CMDLINE_MAX_B,
                    budget=self.budget,
                    pool='startup',
                )
                if not full.startswith(CONTROLLER_PREFIX_4ARGS):
                    return False, 'pid1_controller_prefix_mismatch'
                if full != self._expected_full_cmdline:
                    return False, 'pid1_full_cmdline_mismatch'
                self._full_cmdline_verified = True
            return True, 'ok'

        if prefix.startswith(self._expected_shell_prefix):
            if self._pid1_state == 'controller':
                return False, 'pid1_reversed_exec_transition'
            return True, 'ok'

        if prefix.startswith(SHELL_PREFIX_2ARGS):
            if self._pid1_state == 'controller':
                return False, 'pid1_reversed_exec_transition'
            return False, 'pid1_shell_prefix_mismatch'

        return False, 'pid1_ambiguous_or_missing_nul_prefix'

    def _run_ancestry_pass(self, container_cg: Path, init_pid: int, init_starttime: int, init_ns, stat_reads_box):
        """Execute ONE complete cgroup.procs + (dev, ino) ns/pid + memoized PPID ancestry pass."""
        raw_procs = _read_complete_bounded_file(
            container_cg / 'cgroup.procs',
            self.profile.procs_max_b,
            budget=self.budget,
            pool='live',
        )
        toks = raw_procs.decode('ascii').split()
        if len(toks) > self.profile.pids:
            return 'fail', None, None, 'cgroup_pids_bound_exceeded'
        pids = [int(t) for t in toks]
        tick_stat = {}

        # Pre-seed init_pid stat inside MAX_STAT_READS (slot #1 of this pass)
        if stat_reads_box[0] >= self.profile.max_stat_reads:
            return 'fail', None, None, 'cgroup_ancestry_reads_bound_exceeded'
        stat_reads_box[0] += 1
        try:
            raw_init = _read_complete_bounded_file(
                self._proc_root / str(init_pid) / 'stat',
                STAT_MAX_B,
                budget=self.budget,
                pool='live',
            )
            cur_ns = _pid_ns_id(self._proc_root, init_pid)
        except (FileNotFoundError, ProcessLookupError):
            return 'init_gone', None, None, 'init_gone'
        ist, ippid, isid, istart = parse_proc_stat(raw_init)
        if istart != init_starttime or cur_ns != init_ns or ist == 'Z':
            return 'fail', None, None, 'init_pid_incarnation_changed'
        tick_stat[init_pid] = (ist, ippid, isid, istart)

        # Read ns/pid and /proc/<p>/stat AT MOST ONCE per unique PID in cgroup.procs
        for p in pids:
            if p == init_pid:
                continue
            try:
                p_ns = _pid_ns_id(self._proc_root, p)
            except (FileNotFoundError, ProcessLookupError):
                if p in self._prev_verified_pids:
                    return 'retry_recensus', p, None, 'vanished_prev_verified'
                return 'fail', None, None, 'cgroup_pid_observation_incomplete'
            if p_ns != init_ns:
                return 'fail', None, None, 'cgroup_foreign_pid_ns'
            if stat_reads_box[0] >= self.profile.max_stat_reads:
                return 'fail', None, None, 'cgroup_ancestry_reads_bound_exceeded'
            stat_reads_box[0] += 1
            try:
                raw_p = _read_complete_bounded_file(
                    self._proc_root / str(p) / 'stat',
                    STAT_MAX_B,
                    budget=self.budget,
                    pool='live',
                )
            except (FileNotFoundError, ProcessLookupError):
                if p in self._prev_verified_pids:
                    return 'retry_recensus', p, None, 'vanished_prev_verified'
                return 'fail', None, None, 'cgroup_pid_observation_incomplete'
            tick_stat[p] = parse_proc_stat(raw_p)

        # Memoized PPID ancestry walk to init_pid (max depth 16, at most 1 bounded retry for ppid<=1/missing parent)
        for p in pids:
            if p == init_pid:
                continue
            cur = p
            reached = False
            for _ in range(MAX_ANCESTRY_DEPTH):
                if cur == init_pid:
                    reached = True
                    break
                entry = tick_stat.get(cur)
                if entry is None:
                    return 'fail', None, None, 'cgroup_foreign_pid_ancestry'
                _, ppid, _, old_start = entry
                if ppid == init_pid:
                    reached = True
                    break
                if ppid <= 1 or ppid not in tick_stat:
                    # One bounded retry re-reading cur's namespace and stat (revalidating SAME incarnation/ns, Named S2)
                    if stat_reads_box[0] >= self.profile.max_stat_reads:
                        return 'fail', None, None, 'cgroup_ancestry_reads_bound_exceeded'
                    stat_reads_box[0] += 1
                    try:
                        retry_ns = _pid_ns_id(self._proc_root, cur)
                        if retry_ns != init_ns:
                            return 'fail', None, None, 'cgroup_foreign_pid_ns'
                        raw_retry = _read_complete_bounded_file(
                            self._proc_root / str(cur) / 'stat',
                            STAT_MAX_B,
                            budget=self.budget,
                            pool='live',
                        )
                    except (FileNotFoundError, ProcessLookupError):
                        if cur in self._prev_verified_pids:
                            return 'retry_recensus', cur, None, 'vanished_prev_verified'
                        return 'fail', None, None, 'cgroup_pid_observation_incomplete'
                    retry_parsed = parse_proc_stat(raw_retry)
                    if retry_parsed[3] != old_start:
                        return 'fail', None, None, 'cgroup_pid_incarnation_changed'
                    tick_stat[cur] = retry_parsed
                    _, ppid2, _, _ = tick_stat[cur]
                    if ppid2 == init_pid:
                        reached = True
                        break
                    if ppid2 <= 1 or ppid2 not in tick_stat:
                        return 'fail', None, None, 'cgroup_foreign_pid_ancestry'
                    cur = ppid2
                else:
                    cur = ppid
            if not reached:
                return 'fail', None, None, 'cgroup_ancestry_depth_bound_exceeded'

        return 'ok', pids, tick_stat, 'ok'

    @staticmethod
    def _parse_worker_argv(raw: bytes):
        if not raw.endswith(b'\x00'):
            return None
        args = [tok.decode('utf-8', errors='strict') for tok in raw[:-1].split(b'\x00')]
        return args

    @staticmethod
    def _pidfd_poll_status(events, pidfd):
        """Return 'exited' iff pidfd signaled POLLIN without POLLNVAL/POLLERR, 'error' on invalid/error/other masks, else 'none'."""
        mask = 0
        for fd, ev in events:
            if fd == pidfd:
                mask |= ev
        if mask == 0:
            return 'none'
        if mask & (select.POLLNVAL | select.POLLERR):
            return 'error'
        if mask & select.POLLIN:
            return 'exited'
        return 'error'

    @staticmethod
    def _cgroup_dir_confirmed_missing(container_cg: Path) -> bool:
        """Return True iff os.lstat(container_cg) affirmatively reports FileNotFoundError; propagate InterruptedError."""
        try:
            os.lstat(container_cg)
        except InterruptedError:
            raise
        except FileNotFoundError:
            return True
        except OSError:
            return False
        return False

    def sample_live_tick(self, container_cg: Path, init_pid: int, init_starttime: int, init_ns, state: dict, cid: str):
        """Execute ONE bounded live tick adhering to A6 §3 (ancestry BEFORE direct-child cmdline, Pass-2 discard)."""
        if state['live_ticks'] >= self.profile.max_live_ticks:
            state['reason'] = 'observer_tick_bound_exceeded'
            return False, 'tick_bound'
        state['live_ticks'] += 1
        self.budget.begin_tick()
        try:
            stat_reads_box = [0]
            try:
                status, payload, tick_stat, reason = self._run_ancestry_pass(
                    container_cg, init_pid, init_starttime, init_ns, stat_reads_box
                )
            except (FileNotFoundError, ProcessLookupError):
                if self._cgroup_dir_confirmed_missing(container_cg):
                    return True, 'dir_gone'
                state['reason'] = 'cgroup_pid_observation_incomplete'
                return False, 'fail'

            if status == 'init_gone':
                return True, 'init_gone'
            if status == 'retry_recensus':
                vanished_pid = payload
                # Discard ALL Pass-1 state and execute at most ONE fresh Pass-2 census under SAME stat_reads_box
                try:
                    status2, pids2, tick_stat2, reason2 = self._run_ancestry_pass(
                        container_cg, init_pid, init_starttime, init_ns, stat_reads_box
                    )
                except (FileNotFoundError, ProcessLookupError):
                    if self._cgroup_dir_confirmed_missing(container_cg):
                        return True, 'dir_gone'
                    state['reason'] = 'cgroup_pid_observation_incomplete'
                    return False, 'fail'
                if status2 == 'init_gone':
                    return True, 'init_gone'
                if status2 != 'ok':
                    state['reason'] = reason2 if reason2 != 'vanished_prev_verified' else 'cgroup_pid_observation_incomplete'
                    return False, 'fail'
                if vanished_pid in pids2:
                    state['reason'] = 'cgroup_pid_observation_incomplete'
                    return False, 'fail'
                pids, tick_stat = pids2, tick_stat2
                state['recensus_count'] += 1
            elif status != 'ok':
                state['reason'] = reason
                return False, 'fail'
            else:
                pids = payload

            # Update verified PID set ONLY after complete accepted ancestry pass
            self._prev_verified_pids = set(pids)
            if len(pids) > state['max_pids_seen']:
                state['max_pids_seen'] = len(pids)

            # Verify 128 B pinned PID-1 prefix & shell/controller state machine
            try:
                ok_p1, p1_reason = self._verify_pid1_prefix_and_state(init_pid)
            except (FileNotFoundError, ProcessLookupError):
                return True, 'init_gone'
            if not ok_p1:
                state['reason'] = p1_reason
                return False, 'fail'

            # Sample all 5 cgroup metrics (peak + current + cpu.stat)
            try:
                metrics = _read_metrics_5(container_cg, budget=self.budget, pool='live')
            except (FileNotFoundError, ProcessLookupError):
                if self._cgroup_dir_confirmed_missing(container_cg):
                    return True, 'dir_gone'
                state['reason'] = 'cgroup_live_metrics_unavailable'
                return False, 'fail'
            now_ns = self._clock_ns()
            live_peaks = {
                'memory.peak': metrics['memory.peak'],
                'pids.peak': metrics['pids.peak'],
                'cpu.stat': metrics['cpu.stat'],
            }
            if not _validate_peaks(live_peaks):
                if state['reason'] == 'ok':
                    state['reason'] = 'cgroup_metrics_invalid'
                return False, 'fail'
            if state['reason'] != 'cgroup_metrics_invalid':
                state['observed_peaks'] = live_peaks
                if metrics['memory.current'] > state['memory_current_max']:
                    state['memory_current_max'] = metrics['memory.current']
                if metrics['pids.current'] > state['pids_current_max']:
                    state['pids_current_max'] = metrics['pids.current']
                state['last_live_ns'] = now_ns

            # Direct-child cmdline inspection runs STRICTLY AFTER accepted ancestry pass and verified controller state
            if self.profile.max_direct_cmdline_reads > 0 and self._pid1_state == 'controller' and self._full_cmdline_verified:
                direct_children = [
                    p for p in pids
                    if p != init_pid and tick_stat[p][1] == init_pid and tick_stat[p][0] != 'Z'
                ]
                if len(direct_children) > self.profile.max_direct_cmdline_reads:
                    state['reason'] = 'observer_direct_children_bound_exceeded'
                    return False, 'fail'
                active_parallel = set()
                google_seen_now = False
                orphan_marker_present_now = False
                for child_pid in direct_children:
                    try:
                        raw_cmd = _read_complete_bounded_file(
                            self._proc_root / str(child_pid) / 'cmdline',
                            WORKER_CMDLINE_MAX_B,
                            budget=self.budget,
                            pool='live',
                        )
                    except (FileNotFoundError, ProcessLookupError):
                        state['reason'] = 'cgroup_pid_observation_incomplete'
                        return False, 'fail'
                    argv = self._parse_worker_argv(raw_cmd)
                    if not argv:
                        state['reason'] = 'direct_child_cmdline_incomplete'
                        return False, 'fail'
                    if self._c2_orphan_check and C2_ORPHAN_MARKER in argv:
                        # Negative Google-survival check tracks marker presence separately from positive origin proof.
                        orphan_marker_present_now = True
                        _, c_ppid, c_sid, c_start = tick_stat[child_pid]
                        if (
                            c_ppid == init_pid
                            and c_sid == child_pid
                            and self._c2_worker_a_ident is not None
                            and (child_pid, c_start) != self._c2_worker_a_ident
                            and not any((p, tick_stat[p][3]) == self._c2_worker_a_ident for p in pids)
                        ):
                            self._c2_orphan_identities.add((child_pid, c_start))
                            state['orphan_reparented_seen'] = True
                            state['orphan_last_seen_ns'] = now_ns
                        continue
                    if (
                        len(argv) == 13
                        and argv[:12] == [
                            '/measure/venv/bin/python', '-IB', '/inputs/measure.py',
                            'run', '--append', '-m', 'unittest', 'discover',
                            '-s', 'tests', '-t', 'tests',
                        ]
                        and argv[12].startswith('--pattern=')
                    ):
                        basename = argv[12].removeprefix('--pattern=')
                        if self._c2_orphan_check and basename == 'test_c2_worker_a.py' and self._c2_worker_a_pid is None:
                            self._c2_worker_a_pid = child_pid
                            self._c2_worker_a_ident = (child_pid, tick_stat[child_pid][3])
                        if self._expected_workers and basename not in self._expected_workers:
                            state['unknown_worker_count'] += 1
                            state['reason'] = 'unknown_worker_basename'
                            return False, 'fail'
                        self._seen_worker_basenames.add(basename)
                        if basename == GOOGLE_SERIAL_BASENAME:
                            google_seen_now = True
                        else:
                            active_parallel.add(basename)
                    else:
                        state['unknown_worker_count'] += 1
                        state['reason'] = 'unknown_worker_basename'
                        return False, 'fail'

                # Persistent zero-PID identity check across ALL accepted census PIDs (including zombies!) during/after Google
                orphan_identity_present_now = bool(
                    self._c2_orphan_check
                    and self._c2_orphan_identities
                    and any((p, tick_stat[p][3]) in self._c2_orphan_identities for p in pids if p != init_pid)
                )

                n_parallel = len(active_parallel)
                if n_parallel > state['active_parallel_peak']:
                    state['active_parallel_peak'] = n_parallel
                if n_parallel == 4 and state['four_workers_first_seen_ns'] is None:
                    state['four_workers_first_seen_ns'] = now_ns
                    state['four_workers_names'] = sorted(active_parallel)
                if n_parallel > 0:
                    state['last_parallel_worker_seen_ns'] = now_ns

                # Monotonic Google-serial ordering check (A1 §3.5(4))
                if google_seen_now:
                    if state['google_serial_first_seen_ns'] is None:
                        state['google_serial_first_seen_ns'] = now_ns
                    if n_parallel > 0:
                        state['reason'] = 'google_serial_violation'
                        return False, 'fail'
                    if not self._c2_orphan_check and state['four_workers_first_seen_ns'] is None:
                        state['reason'] = 'google_serial_violation'
                        return False, 'fail'
                    if orphan_marker_present_now or orphan_identity_present_now:
                        state['reason'] = 'c2_orphan_survived_into_google'
                        return False, 'fail'
                elif state['google_serial_first_seen_ns'] is not None:
                    if n_parallel > 0:
                        state['reason'] = 'google_serial_violation'
                        return False, 'fail'
                    if orphan_marker_present_now or orphan_identity_present_now:
                        state['reason'] = 'c2_orphan_survived_into_google'
                        return False, 'fail'

                if self._c1_signal_enabled and not self._c1_signal_sent and n_parallel == 4:
                    self._c1_signal_sent = True
                    state['c1_signal_sent'] = True
                    if not self._send_c1_sigterm(cid):
                        state['reason'] = 'c1_signal_delivery_failed'
                        return False, 'fail'

            state['accepted_live_ticks'] = state.get('accepted_live_ticks', 0) + 1
            return True, 'ok'
        except BudgetExceededError:
            state['reason'] = 'observer_budget_exceeded'
            return False, 'fail'
        except FileReadLimitError:
            state['reason'] = 'file_read_limit_exceeded'
            return False, 'fail'
        finally:
            self.budget.end_tick()

    def record_final_exit(self, container_cg: Path, state: dict, *, pending_dir_gone_reason: str | None = None):
        """Use reserved final pool (8,448 / 12,544 B) for final empty cgroup.procs + 5-metric read, or confirmed gone dir + raw integer tail bound."""
        exit_ns = self._clock_ns()
        state['container_exit_ns'] = exit_ns
        procs_raw = None
        try:
            procs_raw = _read_complete_bounded_file(
                container_cg / 'cgroup.procs',
                self.profile.procs_max_b,
                budget=self.budget,
                pool='final',
            )
        except InterruptedError:
            raise
        except FileNotFoundError:
            if not self._cgroup_dir_confirmed_missing(container_cg):
                state['exit_tail_scope'] = 'unobserved'
                state['exit_tail_gap_ms'] = None
                if state['reason'] == 'ok':
                    state['reason'] = 'post_exit_cgroup_read_error'
                return False
            procs_raw = None
        except BudgetExceededError:
            state['exit_tail_scope'] = 'unobserved'
            state['exit_tail_gap_ms'] = None
            if state['reason'] == 'ok':
                state['reason'] = 'observer_budget_exceeded'
            return False
        except FileReadLimitError:
            state['exit_tail_scope'] = 'unobserved'
            state['exit_tail_gap_ms'] = None
            if state['reason'] == 'ok':
                state['reason'] = 'file_read_limit_exceeded'
            return False
        except OSError:
            state['exit_tail_scope'] = 'unobserved'
            state['exit_tail_gap_ms'] = None
            if state['reason'] == 'ok':
                state['reason'] = 'post_exit_cgroup_read_error'
            return False

        if procs_raw is not None:
            if pending_dir_gone_reason is not None and state['reason'] == 'ok':
                state['reason'] = pending_dir_gone_reason
            is_empty = not procs_raw.strip()
            state['final_procs_empty'] = is_empty
            if not is_empty:
                state['exit_tail_scope'] = 'unobserved'
                state['exit_tail_gap_ms'] = None
                if state['reason'] == 'ok':
                    state['reason'] = 'post_exit_cgroup_procs_nonempty'
                return False
            try:
                metrics = _read_metrics_5(container_cg, budget=self.budget, pool='final')
            except InterruptedError:
                raise
            except FileNotFoundError:
                if not self._cgroup_dir_confirmed_missing(container_cg):
                    state['exit_tail_scope'] = 'unobserved'
                    state['exit_tail_gap_ms'] = None
                    if state['reason'] == 'ok':
                        state['reason'] = 'post_exit_cgroup_read_error'
                    return False
                metrics = None
            except BudgetExceededError:
                state['exit_tail_scope'] = 'unobserved'
                state['exit_tail_gap_ms'] = None
                if state['reason'] == 'ok':
                    state['reason'] = 'observer_budget_exceeded'
                return False
            except FileReadLimitError:
                state['exit_tail_scope'] = 'unobserved'
                state['exit_tail_gap_ms'] = None
                if state['reason'] == 'ok':
                    state['reason'] = 'file_read_limit_exceeded'
                return False
            except (OSError, ValueError):
                state['exit_tail_scope'] = 'unobserved'
                state['exit_tail_gap_ms'] = None
                if state['reason'] == 'ok':
                    state['reason'] = 'post_exit_cgroup_read_error'
                return False

            if metrics is not None:
                final_peaks = {
                    'memory.peak': metrics['memory.peak'],
                    'pids.peak': metrics['pids.peak'],
                    'cpu.stat': metrics['cpu.stat'],
                }
                if not _validate_peaks(final_peaks):
                    state['exit_tail_scope'] = 'unobserved'
                    state['exit_tail_gap_ms'] = None
                    if state['reason'] == 'ok':
                        state['reason'] = 'cgroup_metrics_invalid'
                    return False
                if state['reason'] == 'cgroup_metrics_invalid':
                    state['exit_tail_scope'] = 'unobserved'
                    state['exit_tail_gap_ms'] = None
                    return False
                state['observed_peaks'] = final_peaks
                if metrics['memory.current'] > state['memory_current_max']:
                    state['memory_current_max'] = metrics['memory.current']
                if metrics['pids.current'] > state['pids_current_max']:
                    state['pids_current_max'] = metrics['pids.current']
                state['exit_tail_scope'] = 'post_exit_before_cgroup_teardown'
                state['exit_tail_gap_ms'] = 0.0
                return True

        # Confirmed directory disappearance fallback (ONLY reached when _cgroup_dir_confirmed_missing is True)
        if state['reason'] == 'cgroup_metrics_invalid':
            state['exit_tail_scope'] = 'unobserved'
            state['exit_tail_gap_ms'] = None
            return False
        if state['last_live_ns'] is not None and _validate_peaks(state['observed_peaks']):
            gap_ns = exit_ns - state['last_live_ns']
            gap_ms = round(gap_ns / 1_000_000.0, 3)
            state['exit_tail_gap_ms'] = gap_ms
            if 0 <= gap_ns <= EXIT_TAIL_MAX_NS:
                state['exit_tail_scope'] = 'through_last_live_sample_before_exit'
                return True
            state['exit_tail_scope'] = 'unobserved'
            if state['reason'] == 'ok':
                state['reason'] = 'exit_tail_gap_exceeded'
            return False
        state['exit_tail_scope'] = 'unobserved'
        state['exit_tail_gap_ms'] = None
        if state['reason'] == 'ok':
            state['reason'] = 'cgroup_metrics_unobserved'
        return False

    def _run_loop(self):
        self._run_entered.set()
        state = {
            'profile': self.profile.name,
            'passed': False,
            'reason': 'ok',
            'container_id': None,
            'container_cgroup': None,
            'container_cgroup_scope': None,
            'container_cgroup_leaf': None,
            'dedicated_cgroup': False,
            'controllers_present': [],
            'expected_limits': {
                'cpu.max': self.profile.cpu_max,
                'memory.max': self.profile.memory_max,
                'pids.max': self.profile.pids_max,
            },
            'observed_limits': {},
            'observed_peaks': None,
            'memory_current_max': 0,
            'pids_current_max': 0,
            'discovery_attempts': 0,
            'discovery_ms': None,
            'inspect_calls_total': 0,
            'discovery_bytes_read': 0,
            'live_ticks': 0,
            'accepted_live_ticks': 0,
            'max_pids_seen': 0,
            'recensus_count': 0,
            'observer_bytes_read': 0,
            'observer_max_tick_bytes': 0,
            'active_parallel_peak': 0,
            'four_workers_first_seen_ns': None,
            'four_workers_names': None,
            'last_parallel_worker_seen_ns': None,
            'google_serial_first_seen_ns': None,
            'seen_worker_count': 0,
            'unknown_worker_count': 0,
            'c1_signal_sent': False,
            'orphan_reparented_seen': False,
            'orphan_last_seen_ns': None,
            'last_live_ns': None,
            'container_exit_ns': None,
            'exit_tail_scope': 'unobserved',
            'exit_tail_gap_ms': None,
            'final_procs_empty': None,
            'post_pidfd_recheck_passed': False,
            'controller_exec_verified': False,
        }
        pidfd = None
        container_cg = None
        try:
            try:
                cid, init_pid, attempts, disc_ms = self._discover_container()
            except InspectOutputLimitError:
                state['discovery_attempts'] = self.inspect_calls
                state['reason'] = 'inspect_output_limit_exceeded'
                return
            except InspectTimeoutError:
                state['discovery_attempts'] = self.inspect_calls
                state['reason'] = 'inspect_timeout'
                return
            except BudgetExceededError:
                state['discovery_attempts'] = self.inspect_calls
                state['reason'] = 'observer_budget_exceeded'
                return
            state['discovery_attempts'] = attempts
            if cid is None:
                state['reason'] = 'discovery_failed'
                return
            state['container_id'] = cid
            state['discovery_ms'] = round(disc_ms, 3)

            # Open pidfd, then run BOTH startup init_pid stat reads straddling reserved inspect #2 (v19 L1852-1863)
            pidfd = self._pidfd_opener(init_pid)
            raw_s1 = _read_complete_bounded_file(
                self._proc_root / str(init_pid) / 'stat', STAT_MAX_B, budget=self.budget, pool='startup'
            )
            _, _, _, start1 = parse_proc_stat(raw_s1)
            ns1 = _pid_ns_id(self._proc_root, init_pid)

            try:
                recheck = self._inspect_once()
            except InspectOutputLimitError:
                state['reason'] = 'inspect_output_limit_exceeded'
                return
            except InspectTimeoutError:
                state['reason'] = 'inspect_timeout'
                return
            except BudgetExceededError:
                state['reason'] = 'observer_budget_exceeded'
                return
            if recheck is None or recheck[0] != cid or not recheck[1] or recheck[2] != init_pid:
                state['reason'] = 'post_pidfd_recheck_failed'
                return

            raw_s2 = _read_complete_bounded_file(
                self._proc_root / str(init_pid) / 'stat', STAT_MAX_B, budget=self.budget, pool='startup'
            )
            _, _, _, start2 = parse_proc_stat(raw_s2)
            ns2 = _pid_ns_id(self._proc_root, init_pid)
            if start1 != start2 or ns1 != ns2:
                state['reason'] = 'post_pidfd_recheck_failed'
                return
            state['post_pidfd_recheck_passed'] = True

            # One-time cgroup path, inspected-ID scope/leaf binding, controller, and exact limit readback
            obs_rel, obs_cg = parse_cgroup_v2_path(
                _read_complete_bounded_file(self._proc_root / 'self' / 'cgroup', CGROUP_PATH_LIMIT_FILE_MAX_B, budget=self.budget, pool='startup'),
                self._cgroup_root,
            )
            cg_rel, container_cg = parse_cgroup_v2_path(
                _read_complete_bounded_file(self._proc_root / str(init_pid) / 'cgroup', CGROUP_PATH_LIMIT_FILE_MAX_B, budget=self.budget, pool='startup'),
                self._cgroup_root,
            )
            state['container_cgroup'] = cg_rel
            try:
                scope_rel, leaf_rel, scope_cg = extract_bound_cgroup_scope_and_leaf(cg_rel, cid, self._cgroup_root)
            except ValueError:
                state['reason'] = 'cgroup_scope_id_mismatch'
                return
            state['container_cgroup_scope'] = scope_rel
            state['container_cgroup_leaf'] = leaf_rel
            dedicated = (
                container_cg != obs_cg
                and scope_cg != obs_cg
                and container_cg != self._cgroup_root.resolve()
                and scope_cg != self._cgroup_root.resolve()
                and not obs_cg.is_relative_to(container_cg)
                and not obs_cg.is_relative_to(scope_cg)
            )
            state['dedicated_cgroup'] = dedicated
            if not dedicated:
                state['reason'] = 'cgroup_not_dedicated'
                return

            ctrls = sorted(
                _read_complete_bounded_file(container_cg / 'cgroup.controllers', CGROUP_PATH_LIMIT_FILE_MAX_B, budget=self.budget, pool='startup')
                .decode('ascii').split()
            )
            state['controllers_present'] = ctrls
            if not {'cpu', 'memory', 'pids'}.issubset(ctrls):
                state['reason'] = 'cgroup_controllers_unavailable'
                return

            obs_limits = {}
            for lf in ('cpu.max', 'memory.max', 'pids.max'):
                obs_limits[lf] = _read_complete_bounded_file(
                    container_cg / lf, CGROUP_PATH_LIMIT_FILE_MAX_B, budget=self.budget, pool='startup'
                ).decode('ascii').strip()
            state['observed_limits'] = obs_limits
            if obs_limits != state['expected_limits']:
                state['reason'] = 'cgroup_limits_not_enforced'
                return

            # Initial 5-metric sample (charged to startup pool per A6 §3.3)
            init_m = _read_metrics_5(container_cg, budget=self.budget, pool='startup')
            init_peaks = {
                'memory.peak': init_m['memory.peak'],
                'pids.peak': init_m['pids.peak'],
                'cpu.stat': init_m['cpu.stat'],
            }
            if not _validate_peaks(init_peaks):
                state['reason'] = 'cgroup_metrics_invalid'
                return
            now_ns = self._clock_ns()
            state['observed_peaks'] = init_peaks
            state['memory_current_max'] = init_m['memory.current']
            state['pids_current_max'] = init_m['pids.current']
            state['last_live_ns'] = now_ns

            poller = self._poller_factory()
            poller.register(pidfd, select.POLLIN)
            pending_init_miss = False
            pending_dir_gone_reason = None

            while True:
                if self._stop_event.is_set():
                    stop_status = self._pidfd_poll_status(poller.poll(0), pidfd)
                    if stop_status == 'exited':
                        self.record_final_exit(container_cg, state, pending_dir_gone_reason=pending_dir_gone_reason)
                    else:
                        if pending_dir_gone_reason is not None and state['reason'] == 'ok':
                            state['reason'] = pending_dir_gone_reason
                        if pending_init_miss and state['reason'] == 'ok':
                            state['reason'] = 'cgroup_pid_observation_incomplete'
                        if stop_status == 'error' and state['reason'] == 'ok':
                            state['reason'] = 'pidfd_poll_error'
                    break

                ok, tag = self.sample_live_tick(container_cg, init_pid, start2, ns2, state, cid)
                if tag == 'init_gone':
                    pending_init_miss = True
                elif tag == 'dir_gone':
                    if pending_dir_gone_reason is None:
                        pending_dir_gone_reason = 'cgroup_pid_observation_incomplete'
                elif not ok:
                    if pending_dir_gone_reason is not None and state['reason'] == 'ok':
                        state['reason'] = pending_dir_gone_reason
                    if pending_init_miss and state['reason'] == 'ok':
                        state['reason'] = 'cgroup_pid_observation_incomplete'
                    fail_status = self._pidfd_poll_status(poller.poll(0), pidfd)
                    if fail_status == 'exited':
                        self.record_final_exit(container_cg, state, pending_dir_gone_reason=pending_dir_gone_reason)
                    break
                else:
                    if pending_init_miss:
                        # Process was observed alive AFTER an intermediate init read miss -> incomplete observation!
                        if state['reason'] == 'ok':
                            state['reason'] = 'cgroup_pid_observation_incomplete'
                        pending_init_miss = False
                        break
                    if pending_dir_gone_reason is not None:
                        if state['reason'] == 'ok':
                            state['reason'] = pending_dir_gone_reason
                        pending_dir_gone_reason = None
                        break

                events = poller.poll(int(TICK_INTERVAL_S * 1000))
                status = self._pidfd_poll_status(events, pidfd)
                if status == 'exited':
                    self.record_final_exit(container_cg, state, pending_dir_gone_reason=pending_dir_gone_reason)
                    break
                if status == 'error':
                    if pending_dir_gone_reason is not None and state['reason'] == 'ok':
                        state['reason'] = pending_dir_gone_reason
                    if pending_init_miss and state['reason'] == 'ok':
                        state['reason'] = 'cgroup_pid_observation_incomplete'
                    if state['reason'] == 'ok':
                        state['reason'] = 'pidfd_poll_error'
                    break
        except BaseException as exc:
            self.error = exc
            if state['reason'] == 'ok':
                state['reason'] = type(exc).__name__
            raise
        finally:
            if pidfd is not None:
                with suppress(OSError):
                    self._close_fn(pidfd)
            state['inspect_calls_total'] = self.inspect_calls
            state['discovery_bytes_read'] = self.discovery_bytes
            state['observer_bytes_read'] = self.budget.bytes_read
            state['observer_max_tick_bytes'] = self.budget.max_tick_bytes
            state['seen_worker_count'] = len(self._seen_worker_basenames)
            state['controller_exec_verified'] = self._full_cmdline_verified and (
                (not self.profile.expects_controller_exec) or self._pid1_state == 'controller'
            )
            peaks_valid = _validate_peaks(state['observed_peaks'])
            if self.error is None and state['reason'] == 'ok':
                if not peaks_valid:
                    state['reason'] = 'cgroup_metrics_invalid'
                elif state['accepted_live_ticks'] < 1:
                    state['reason'] = 'no_live_ticks_observed'
                elif not (1 <= state['max_pids_seen'] <= self.profile.pids):
                    state['reason'] = 'cgroup_pids_unobserved'
                elif state['container_exit_ns'] is None:
                    state['reason'] = 'container_exit_unobserved'
                elif state['exit_tail_scope'] not in (
                    'post_exit_before_cgroup_teardown',
                    'through_last_live_sample_before_exit',
                ):
                    state['reason'] = 'exit_tail_unobserved'
                elif not state['controller_exec_verified']:
                    state['reason'] = (
                        'controller_exec_never_observed'
                        if self.profile.expects_controller_exec
                        else 'pid1_full_cmdline_unverified'
                    )
                elif self.profile.name == 'candidate_root':
                    if (
                        state['four_workers_first_seen_ns'] is None
                        or state['active_parallel_peak'] != 4
                        or not (isinstance(state.get('four_workers_names'), list) and len(state['four_workers_names']) == 4)
                        or state['max_pids_seen'] < 5
                    ):
                        state['reason'] = 'four_workers_unobserved'
                    elif state['google_serial_first_seen_ns'] is None:
                        state['reason'] = 'google_serial_unobserved'
                    elif (
                        state['last_parallel_worker_seen_ns'] is None
                        or state['last_parallel_worker_seen_ns'] >= state['google_serial_first_seen_ns']
                    ):
                        state['reason'] = 'google_serial_violation'
                elif self.profile.name == 'control_c1':
                    if (
                        not state['c1_signal_sent']
                        or state['active_parallel_peak'] != 4
                        or not (isinstance(state.get('four_workers_names'), list) and len(state['four_workers_names']) == 4)
                        or state['max_pids_seen'] < 5
                    ):
                        state['reason'] = 'c1_four_worker_gate_unreached'
                elif self.profile.name == 'control_c2':
                    if not state['orphan_reparented_seen']:
                        state['reason'] = 'c2_orphan_never_observed_reparented'
                    elif state['google_serial_first_seen_ns'] is None:
                        state['reason'] = 'google_serial_unobserved'
                    elif (
                        state['last_parallel_worker_seen_ns'] is None
                        or state['last_parallel_worker_seen_ns'] >= state['google_serial_first_seen_ns']
                    ):
                        state['reason'] = 'google_serial_violation'
                    elif state['orphan_last_seen_ns'] >= state['google_serial_first_seen_ns']:
                        state['reason'] = 'c2_orphan_survived_into_google'

            state['passed'] = (
                self.error is None
                and state['reason'] == 'ok'
                and state['post_pidfd_recheck_passed'] is True
                and state['dedicated_cgroup'] is True
                and state['observed_limits'] == state['expected_limits']
                and peaks_valid
                and state['accepted_live_ticks'] >= 1
                and 1 <= state['max_pids_seen'] <= self.profile.pids
                and state['container_exit_ns'] is not None
                and state['exit_tail_scope'] in (
                    'post_exit_before_cgroup_teardown',
                    'through_last_live_sample_before_exit',
                )
                and state['controller_exec_verified'] is True
            )
            self.result = state
            self._run_exited.set()

    def _thread_entry(self):
        """Catch at actual thread boundary so Python never prints raw tracebacks to public stderr while retaining private error/custody."""
        try:
            self._run_loop()
        except BaseException as exc:
            self.error = exc

    def start(self):
        self._start_pending = True
        self.dispatch_never_occurred = False
        self._thread = threading.Thread(target=self._thread_entry, name=f'obs-{self.profile.name}', daemon=False)
        self._thread.start()
        self._started = True
        self._start_pending = False

    def stop_and_join(self, timeout=OBSERVER_JOIN_TIMEOUT_S):
        self._stop_event.set()
        self._child_registry.kill_all_active()
        if self._thread is not None:
            self._thread.join(timeout=timeout)
            if self._thread.is_alive():
                raise RuntimeError('Observer thread did not exit within join timeout')


def _reject_duplicate_keys(pairs):
    out = {}
    for k, v in pairs:
        if k in out:
            raise ValueError(f'Duplicate JSON key: {k}')
        out[k] = v
    return out


def _reject_non_finite(tok):
    raise ValueError(f'Non-finite JSON constant: {tok}')


def _assert_finite_json_tree(obj):
    if isinstance(obj, float):
        if not math.isfinite(obj):
            raise ValueError('Non-finite JSON float rejected')
    elif isinstance(obj, dict):
        for v in obj.values():
            _assert_finite_json_tree(v)
    elif isinstance(obj, list):
        for v in obj:
            _assert_finite_json_tree(v)


def _parse_strict_json(raw: bytes, *, limit: int = MAX_PHASE_B_RECEIPT_BYTES):
    if not isinstance(raw, (bytes, bytearray)) or len(raw) == 0 or len(raw) > limit:
        raise ValueError('Receipt bytes empty or exceed cap')
    parsed = json.loads(
        raw.decode('ascii'),
        object_pairs_hook=_reject_duplicate_keys,
        parse_constant=_reject_non_finite,
    )
    _assert_finite_json_tree(parsed)
    return parsed


def _inspect_original_zip(zip_bytes: bytes, *, expected_sha256: str, expected_members: frozenset[str], size_caps: dict[str, int]):
    """Verify original artifact ZIP digest, exact unnormalized central-dir orig_filename, duplicates, regular modes, and bounds."""
    actual_sha = hashlib.sha256(zip_bytes).hexdigest()
    if actual_sha != expected_sha256:
        raise ValueError(f'ZIP digest mismatch: {actual_sha} != {expected_sha256}')
    members = {}
    with zipfile.ZipFile(io.BytesIO(zip_bytes)) as zf:
        infos = zf.infolist()
        names = []
        for info in infos:
            orig_name = getattr(info, 'orig_filename', None)
            norm_name = info.filename
            if (
                not isinstance(orig_name, str)
                or not isinstance(norm_name, str)
                or orig_name != norm_name
                or not orig_name
                or '\x00' in orig_name
                or '/' in orig_name
                or '\\' in orig_name
                or orig_name in ('.', '..')
                or orig_name.strip() != orig_name
                or not orig_name.isascii()
            ):
                raise ValueError(f'Artifact ZIP invalid, normalized, or traversal member name rejected: {orig_name!r}')
            names.append(orig_name)
        if len(names) != len(set(names)):
            raise ValueError('Artifact ZIP contains duplicate member names')
        if frozenset(names) != expected_members:
            raise ValueError(f'Artifact ZIP member roster mismatch: {sorted(names)}')
        for info in infos:
            name = info.orig_filename
            mode = (info.external_attr >> 16) & 0o170000
            if info.is_dir() or (mode != 0 and not stat.S_ISREG(mode)):
                raise ValueError(f'Artifact ZIP non-regular/symlink/directory member rejected: {name}')
            cap = size_caps[name]
            if info.file_size <= 0 or info.file_size > cap:
                raise ValueError(f'Artifact ZIP member {name} declared size exceeds cap {cap}')
            data = zf.read(info)
            if len(data) != info.file_size or len(data) > cap:
                raise ValueError(f'Artifact ZIP member {name} actual size mismatch or overflow')
            members[name] = data
    return members


def _validate_hosted_identity(hosted: dict, *, run_id: str, run_attempt: str, head_sha: str,
                              workflow_path: str, expected_workflow_sha256: str, label: str):
    if type(hosted) is not dict:
        raise ValueError(f'{label} hosted identity must be a dict')
    if (
        hosted.get('run_id') != run_id
        or hosted.get('run_attempt') != run_attempt
        or hosted.get('github_sha') != head_sha
        or hosted.get('workflow_path') != workflow_path
        or hosted.get('workflow_sha256') != expected_workflow_sha256
        or hosted.get('github_repository') != PUBLIC_REPO
        or hosted.get('github_event_name') != 'push'
        or hosted.get('github_ref') != PUBLIC_BRANCH_REF
        or hosted.get('runner_environment') != HOST_ENV
        or hosted.get('image_os') != SNAPSHOT_IMAGE_OS
    ):
        raise ValueError(f'{label} receipt hosted identity mismatch')
    img_ver = hosted.get('image_version')
    if type(img_ver) is not str or not IMAGE_META_RE.fullmatch(img_ver):
        raise ValueError(f'{label} receipt missing valid ImageVersion')
    if hosted.get('cpu_count') != 4 or hosted.get('sched_affinity_count') != 4:
        raise ValueError(f'{label} receipt does not prove 4-vCPU / 4-affinity public hardware')


def _validate_arm_timings(arm_name: str, timings: dict):
    if type(timings) is not dict:
        raise ValueError(f'{arm_name} timings must be a dict')
    required = (
        'root_pull_ns', 'root_measure_ns', 'root_only_ns',
        'own_pull_ns', 'own_measure_ns', 'dashboard_only_ns',
        'retire_ns', 'store_cleanup_ns', 'c3_ns', 'c1_ns', 'c2_ns',
        'arm_comparable_ns', 'full_job_elapsed_ns',
    )
    for key in required:
        val = timings.get(key)
        if type(val) is not int or not (0 <= val <= MAX_NS):
            raise ValueError(f'{arm_name} invalid timing value for {key}')
    if timings['retire_ns'] != 0:
        raise ValueError(f'{arm_name} expected retire_ns == 0 under retained two-image VFS')
    if arm_name == 'serial' and (timings['c1_ns'] != 0 or timings['c2_ns'] != 0):
        raise ValueError('serial arm must not include C1/C2 control durations')
    root_only = timings['root_pull_ns'] + timings['root_measure_ns']
    dash_only = timings['own_pull_ns'] + timings['own_measure_ns']
    if timings['root_only_ns'] != root_only:
        raise ValueError(f'{arm_name} root_only_ns mismatch')
    if timings['dashboard_only_ns'] != dash_only:
        raise ValueError(f'{arm_name} dashboard_only_ns mismatch')
    expected_comp = root_only + dash_only + timings['store_cleanup_ns']
    if timings['arm_comparable_ns'] != expected_comp:
        raise ValueError(f'{arm_name} arm_comparable_ns mismatch')
    if expected_comp + timings['c3_ns'] + timings['c1_ns'] + timings['c2_ns'] > timings['full_job_elapsed_ns']:
        raise ValueError(f'{arm_name} phase sum exceeds full_job_elapsed_ns')
    return expected_comp, root_only, dash_only


def _validate_store_config_equivalence(cfg: dict, label: str):
    if type(cfg) is not dict:
        raise ValueError(f'{label} store_config_equivalence missing or not a dict')
    if cfg.get('containers_conf') != EXPECTED_CONTAINERS_CONF:
        raise ValueError(f'{label} store_config_equivalence containers_conf must pin systemd manager')
    if cfg.get('storage_conf_nonpath') != EXPECTED_STORAGE_CONF_NONPATH:
        raise ValueError(f'{label} store_config_equivalence storage_conf_nonpath must pin vfs driver')
    if cfg.get('xdg_is_private_subdir') is not True:
        raise ValueError(f'{label} store_config_equivalence xdg_is_private_subdir must be True')
    dbus_addr = cfg.get('dbus_address')
    if type(dbus_addr) is not str or not DBUS_ADDR_RE.fullmatch(dbus_addr):
        raise ValueError(f'{label} store_config_equivalence dbus_address invalid')
    if cfg.get('path') != '/usr/bin:/bin' or cfg.get('lang') != 'C':
        raise ValueError(f'{label} store_config_equivalence PATH/LANG mismatch')
    if cfg.get('env_keys') != EXPECTED_STORE_ENV_KEYS:
        raise ValueError(f'{label} store_config_equivalence env_keys mismatch')
    flags_nonpath = cfg.get('flags_nonpath')
    if type(flags_nonpath) is not list or any(type(f) is not str for f in flags_nonpath):
        raise ValueError(f'{label} store_config_equivalence flags_nonpath invalid')
    for req_flag in EXPECTED_FLAGS_NONPATH_REQUIRED:
        if req_flag not in flags_nonpath:
            raise ValueError(f'{label} store_config_equivalence missing required flag {req_flag}')


def _validate_statvfs_checkpoints(checkpoints, expected_labels: tuple[str, ...], label: str):
    if type(checkpoints) is not list or len(checkpoints) != len(expected_labels):
        raise ValueError(f'{label} statvfs_checkpoints length/type mismatch')
    for idx, (entry, expected_label) in enumerate(zip(checkpoints, expected_labels)):
        if type(entry) is not dict or entry.get('label') != expected_label:
            raise ValueError(f'{label} statvfs checkpoint[{idx}] label mismatch')
        avail = entry.get('available_bytes')
        free = entry.get('free_bytes')
        total = entry.get('total_bytes')
        if not (type(avail) is int and type(free) is int and type(total) is int):
            raise ValueError(f'{label} statvfs checkpoint {expected_label} non-integer byte counts')
        if not (0 <= avail <= free <= total and total > 0):
            raise ValueError(f'{label} statvfs checkpoint {expected_label} invalid byte bounds')


def derive_expected_common_inputs_manifest(wheel_mod) -> dict[str, str]:
    """Derive exact 5 common /inputs member names and SHA-256 digests from authenticated core_coverage."""
    wheel_name = Path(wheel_mod.WHEEL).name
    wheel_hash = wheel_mod.WHEEL_HASH
    if (
        type(wheel_name) is not str
        or not wheel_name
        or '/' in wheel_name
        or '\\' in wheel_name
        or not wheel_name.endswith('.whl')
        or type(wheel_hash) is not str
        or not HEX64.fullmatch(wheel_hash)
    ):
        raise ValueError('Authenticated core_coverage WHEEL/WHEEL_HASH is invalid')
    return {
        wheel_name: wheel_hash,
        'requirements.txt': hashlib.sha256(
            f'/inputs/{wheel_name} --hash=sha256:{wheel_hash}\n'.encode('ascii')
        ).hexdigest(),
        'measure.py': hashlib.sha256(wheel_mod.COVERAGE_ENTRY.encode('ascii')).hexdigest(),
        'coverage.ini': hashlib.sha256(wheel_mod.coverage_config('root').encode('ascii')).hexdigest(),
        'own.ini': hashlib.sha256(wheel_mod.coverage_config('own').encode('ascii')).hexdigest(),
    }


def _validate_arm_inputs_manifest(
    arm_name: str,
    rec: dict,
    *,
    expected_root_controller_sha256: str,
    expected_common_inputs: dict[str, str] | None,
):
    required_common = {'requirements.txt', 'measure.py', 'coverage.ini', 'own.ini'}
    if type(expected_common_inputs) is not dict or len(expected_common_inputs) != 5:
        raise ValueError(f'{arm_name} missing independently derived 5-file expected_common_inputs')
    for k, v in expected_common_inputs.items():
        if type(k) is not str or not k or type(v) is not str or not HEX64.fullmatch(v):
            raise ValueError(f'{arm_name} expected_common_inputs invalid entry for {k!r}')
    if not required_common.issubset(expected_common_inputs.keys()):
        raise ValueError(f'{arm_name} expected_common_inputs missing required common input files')
    exp_whl_keys = [k for k in expected_common_inputs if k.endswith('.whl')]
    if len(exp_whl_keys) != 1 or 'root-controller.py' in expected_common_inputs:
        raise ValueError(f'{arm_name} expected_common_inputs must contain exactly one wheel and no root-controller.py')

    manifest = rec.get('inputs_manifest')
    expected_count = 5 if arm_name == 'serial' else 6
    if type(manifest) is not dict or len(manifest) != expected_count:
        raise ValueError(f'{arm_name} inputs_manifest missing or wrong member count (expected {expected_count})')
    if rec.get('inputs_manifest_count') != expected_count:
        raise ValueError(f'{arm_name} inputs_manifest_count mismatch')
    for k, v in manifest.items():
        if type(k) is not str or not k or type(v) is not str or not HEX64.fullmatch(v):
            raise ValueError(f'{arm_name} inputs_manifest invalid entry for {k!r}')
    if not required_common.issubset(manifest.keys()):
        raise ValueError(f'{arm_name} inputs_manifest missing required common input files')
    whl_keys = [k for k in manifest if k.endswith('.whl')]
    if len(whl_keys) != 1:
        raise ValueError(f'{arm_name} inputs_manifest must contain exactly one coverage wheel')
    if arm_name == 'serial':
        if 'root-controller.py' in manifest:
            raise ValueError('serial inputs_manifest must not include candidate root-controller.py')
        expected_manifest = dict(expected_common_inputs)
    else:
        if manifest.get('root-controller.py') != expected_root_controller_sha256:
            raise ValueError('candidate inputs_manifest root-controller.py digest mismatch')
        expected_manifest = {**expected_common_inputs, 'root-controller.py': expected_root_controller_sha256}
    if manifest != expected_manifest:
        raise ValueError(f'{arm_name} inputs_manifest does not match independently authenticated common/controller inputs')
    expected_sha = hashlib.sha256(
        json.dumps(manifest, sort_keys=True, separators=(',', ':'), allow_nan=False).encode('ascii')
    ).hexdigest()
    if rec.get('inputs_sha256') != expected_sha:
        raise ValueError(f'{arm_name} inputs_sha256 does not match inputs_manifest')


def _validate_observer_record(
    obs: dict,
    expected_profile: RoleProfile,
    label: str,
    *,
    expected_enrolled_workers: frozenset[str] | None = None,
    expected_full_cmdline_bytes: int | None = None,
    expected_serial_shell_prefix_bytes: int | None = None,
    enclosing_launch_ns: int | None = None,
):
    if type(obs) is not dict:
        raise ValueError(f'{label} observer record missing')
    if obs.get('profile') != expected_profile.name or obs.get('passed') is not True or obs.get('reason') != 'ok':
        raise ValueError(f'{label} observer record did not pass for {expected_profile.name}')
    if obs.get('post_pidfd_recheck_passed') is not True or obs.get('dedicated_cgroup') is not True:
        raise ValueError(f'{label} observer missing post-pidfd recheck or dedicated cgroup')
    cid = obs.get('container_id')
    cg_rel = obs.get('container_cgroup')
    scope_rel, leaf_rel, _ = extract_bound_cgroup_scope_and_leaf(cg_rel, cid)
    if obs.get('container_cgroup_scope') != scope_rel or obs.get('container_cgroup_leaf') != leaf_rel:
        raise ValueError(f'{label} observer container_cgroup_scope/leaf binding mismatch')
    if obs.get('container_cgroup_retired') is not True or obs.get('controller_exec_verified') is not True:
        raise ValueError(f'{label} observer missing cgroup retirement or PID-1 cmdline/exec verification')
    ctrls = obs.get('controllers_present')
    if (
        type(ctrls) is not list
        or any(type(c) is not str for c in ctrls)
        or not {'cpu', 'memory', 'pids'}.issubset(ctrls)
    ):
        raise ValueError(f'{label} observer missing required cpu/memory/pids controllers')
    expected_limits = {
        'cpu.max': expected_profile.cpu_max,
        'memory.max': expected_profile.memory_max,
        'pids.max': expected_profile.pids_max,
    }
    if obs.get('observed_limits') != expected_limits:
        raise ValueError(f'{label} observer observed_limits mismatch')
    if not _validate_peaks(obs.get('observed_peaks')):
        raise ValueError(f'{label} observer observed_peaks invalid')
    mem_peak = int(obs['observed_peaks']['memory.peak'])
    pids_peak = int(obs['observed_peaks']['pids.peak'])

    # Strict integer budget/tick/discovery/inspect/PID/worker bounds & distinct metric kinds
    exact_full_cmdline_b: int | None
    if expected_full_cmdline_bytes is not None:
        if type(expected_full_cmdline_bytes) is not int or not (1 <= expected_full_cmdline_bytes <= INIT_FULL_CMDLINE_MAX_B):
            raise ValueError(f'{label} expected_full_cmdline_bytes invalid')
        min_full_cmdline_b = expected_full_cmdline_bytes
        exact_full_cmdline_b = expected_full_cmdline_bytes
    elif expected_profile.name == 'control_c1':
        min_full_cmdline_b = CONTROL_C1_FULL_CMDLINE_B
        exact_full_cmdline_b = CONTROL_C1_FULL_CMDLINE_B
    elif expected_profile.name == 'control_c2':
        min_full_cmdline_b = CONTROL_C2_FULL_CMDLINE_B
        exact_full_cmdline_b = CONTROL_C2_FULL_CMDLINE_B
    else:
        min_full_cmdline_b = _conservative_min_full_cmdline_bytes(expected_profile)
        exact_full_cmdline_b = None
    if expected_serial_shell_prefix_bytes is not None:
        if (
            type(expected_serial_shell_prefix_bytes) is not int
            or not (MIN_CONSERVATIVE_SERIAL_PREFIX_B <= expected_serial_shell_prefix_bytes <= INIT_PREFIX_MAX_B)
        ):
            raise ValueError(f'{label} expected_serial_shell_prefix_bytes invalid')
        serial_prefix_min_b = expected_serial_shell_prefix_bytes
    else:
        serial_prefix_min_b = MIN_CONSERVATIVE_SERIAL_PREFIX_B
    obs_bytes = obs.get('observer_bytes_read')
    if type(obs_bytes) is not int or not (0 < obs_bytes <= expected_profile.total_cap_b):
        raise ValueError(f'{label} observer_bytes_read out of bounds')
    max_tick_b = obs.get('observer_max_tick_bytes')
    if type(max_tick_b) is not int or not (0 < max_tick_b <= expected_profile.tick_ceiling_b):
        raise ValueError(f'{label} observer_max_tick_bytes out of bounds')
    if max_tick_b > obs_bytes:
        raise ValueError(f'{label} observer_max_tick_bytes exceeds observer_bytes_read')
    disc_attempts = obs.get('discovery_attempts')
    if type(disc_attempts) is not int or not (1 <= disc_attempts <= DISCOVERY_MAX_ATTEMPTS):
        raise ValueError(f'{label} discovery_attempts out of [1, {DISCOVERY_MAX_ATTEMPTS}] bound')
    inspect_calls = obs.get('inspect_calls_total')
    if type(inspect_calls) is not int or inspect_calls != disc_attempts + 1:
        raise ValueError(f'{label} inspect_calls_total must equal discovery_attempts + 1 reserved recheck')
    disc_ms = obs.get('discovery_ms')
    max_disc_ms = DISCOVERY_DEADLINE_S * 1000.0
    min_disc_ms = (disc_attempts - 1) * (DISCOVERY_INTERVAL_S * 1000.0)
    if (
        type(disc_ms) not in (int, float)
        or not math.isfinite(disc_ms)
        or not (0.0 <= disc_ms <= max_disc_ms)
        or min_disc_ms >= max_disc_ms
        or disc_ms + 0.001 < min_disc_ms
    ):
        raise ValueError(
            f'{label} discovery_attempts={disc_attempts} / discovery_ms={disc_ms} '
            f'incoherent with {DISCOVERY_INTERVAL_S}s miss interval and {DISCOVERY_DEADLINE_S}s wall'
        )
    # Passing calls must each finish strictly below INSPECT_LIMIT_B (16,384), so passing aggregate <= calls * 16,383;
    # two mandatory successful inspect identities (64-hex + "|true|" + >=1 PID digit = >=71 B each) require >= 142 B.
    disc_bytes = obs.get('discovery_bytes_read')
    max_pass_disc_bytes = inspect_calls * (INSPECT_LIMIT_B - 1)
    if type(disc_bytes) is not int or not (142 <= disc_bytes <= max_pass_disc_bytes):
        raise ValueError(f'{label} discovery_bytes_read out of reachable passing bound (142..{max_pass_disc_bytes})')
    live_ticks = obs.get('live_ticks')
    if type(live_ticks) is not int or not (1 <= live_ticks <= expected_profile.max_live_ticks):
        raise ValueError(f'{label} live_ticks out of bounds')
    acc_ticks = obs.get('accepted_live_ticks')
    if type(acc_ticks) is not int or not (1 <= acc_ticks <= live_ticks):
        raise ValueError(f'{label} accepted_live_ticks out of bounds')
    partial_ticks = live_ticks - acc_ticks
    max_part_r = 1 if partial_ticks >= 1 else 0
    max_feasible_recensus = (acc_ticks - 1) + max_part_r
    recensus_c = obs.get('recensus_count')
    if type(recensus_c) is not int or not (0 <= recensus_c <= max_feasible_recensus):
        raise ValueError(
            f'{label} recensus_count ({recensus_c}) out of feasible [0, {max_feasible_recensus}] bound '
            f'(initial _prev_verified_pids is empty on attempt 1 and at most one partial tick can retry before terminal loss)'
        )
    mem_cur_max = obs.get('memory_current_max')
    if type(mem_cur_max) is not int or not (0 <= mem_cur_max <= mem_peak):
        raise ValueError(f'{label} memory_current_max invalid or exceeds memory.peak')
    pids_cur_max = obs.get('pids_current_max')
    if type(pids_cur_max) is not int or not (1 <= pids_cur_max <= expected_profile.pids) or pids_cur_max > pids_peak:
        raise ValueError(f'{label} pids_current_max invalid or exceeds pids.peak / limit')
    max_pids = obs.get('max_pids_seen')
    if type(max_pids) is not int or not (1 <= max_pids <= expected_profile.pids) or max_pids > pids_peak:
        raise ValueError(f'{label} max_pids_seen invalid or exceeds pids.peak / limit')
    if recensus_c > 0 and max_pids < 2:
        raise ValueError(
            f'{label} recensus_count ({recensus_c}) requires prior verified non-init PID (max_pids_seen >= 2, got {max_pids})'
        )
    seen_wc = obs.get('seen_worker_count')
    if type(seen_wc) is not int or seen_wc < 0:
        raise ValueError(f'{label} seen_worker_count invalid')
    if type(obs.get('unknown_worker_count')) is not int or obs['unknown_worker_count'] != 0:
        raise ValueError(f'{label} observer unknown_worker_count must be 0')

    # Exit timestamp, last_live_ns, explicit final_procs_empty, and honest rounded-gap exit-tail scope coherence
    exit_ns = obs.get('container_exit_ns')
    if type(exit_ns) is not int or exit_ns < 0:
        raise ValueError(f'{label} observer missing affirmative container_exit_ns')
    last_live_ns = obs.get('last_live_ns')
    if type(last_live_ns) is not int or not (0 <= last_live_ns <= exit_ns):
        raise ValueError(f'{label} observer last_live_ns invalid or after container_exit_ns')
    if 'final_procs_empty' not in obs:
        raise ValueError(f'{label} observer missing explicit final_procs_empty')
    final_empty = obs['final_procs_empty']
    scope = obs.get('exit_tail_scope')
    gap_ms = obs.get('exit_tail_gap_ms')
    if type(gap_ms) not in (int, float) or not math.isfinite(gap_ms):
        raise ValueError(f'{label} observer exit_tail_gap_ms must be finite number')
    if scope == 'post_exit_before_cgroup_teardown':
        if final_empty is not True:
            raise ValueError(f'{label} observer post_exit_before_cgroup_teardown requires final_procs_empty=True')
        if gap_ms != 0:
            raise ValueError(f'{label} observer post_exit_before_cgroup_teardown requires exit_tail_gap_ms == 0')
    elif scope == 'through_last_live_sample_before_exit':
        if final_empty is not None and final_empty is not True:
            raise ValueError(f'{label} observer through_last_live_sample_before_exit requires final_procs_empty in (None, True)')
        raw_gap_ns = exit_ns - last_live_ns
        if not (0 <= raw_gap_ns <= EXIT_TAIL_MAX_NS):
            raise ValueError(f'{label} observer recorded exit_ns - last_live_ns exceeds {EXIT_TAIL_MAX_NS} ns')
        expected_gap_ms = round(raw_gap_ns / 1_000_000.0, 3)
        if not (0.0 <= gap_ms <= float(EXIT_TAIL_MAX_MS)) or gap_ms != expected_gap_ms:
            raise ValueError(f'{label} observer exit_tail_gap_ms does not match timestamp-derived rounded gap')
    else:
        raise ValueError(f'{label} observer invalid exit_tail_scope')

    # Tight strict-EOF passing tick ceilings per class (single-pass accepted, retrying accepted, partial):
    # - single-pass accepted: strictly 1 procs pass, <= min(max_stat_reads, 2*K - 1) stats, <= min(max_cmd, K - 1) cmdlines.
    # - retrying accepted: 2 procs passes + up to max_stat_reads stats + Pass-2 cmdlines <= min(max_cmd, K - 1).
    # - passing partial ticks return ('init_gone' / 'dir_gone') strictly before direct-child cmdline reads:
    #   whenever final_procs_empty is True (both post_exit and through_last), record_final_exit read procs_raw and would
    #   have failed if pending_dir_gone_reason was set, so ONLY through_last with final_procs_empty=None permits dir_gone
    #   at _read_metrics_5. After terminal loss on partial tick 1, subsequent partial ticks p >= 2 read 0 B (dir_gone) or
    #   at most (procs_max_b - 1) + (STAT_MAX_B - 1) before init_gone without reseeding, retrying, or updating K.
    allow_partial_dir_gone = (
        scope == 'through_last_live_sample_before_exit' and final_empty is None
    )
    partial_metrics_max_b = (CGROUP_METRICS_MAX_B - 5) if allow_partial_dir_gone else 0
    tick_single_pass_max_b = (
        1 * (expected_profile.procs_max_b - 1)
        + min(expected_profile.max_stat_reads, 2 * max_pids - 1) * (STAT_MAX_B - 1)
        + INIT_PREFIX_MAX_B
        + min(expected_profile.max_direct_cmdline_reads, max_pids - 1) * (WORKER_CMDLINE_MAX_B - 1)
        + (CGROUP_METRICS_MAX_B - 5)
    )
    tick_retry_acc_max_b = (
        2 * (expected_profile.procs_max_b - 1)
        + expected_profile.max_stat_reads * (STAT_MAX_B - 1)
        + INIT_PREFIX_MAX_B
        + min(expected_profile.max_direct_cmdline_reads, max_pids - 1) * (WORKER_CMDLINE_MAX_B - 1)
        + (CGROUP_METRICS_MAX_B - 5)
    )
    tick_partial_single_init_max_b = (
        1 * (expected_profile.procs_max_b - 1)
        + min(expected_profile.max_stat_reads, 2 * max_pids - 1) * (STAT_MAX_B - 1)
        + INIT_PREFIX_MAX_B
    )
    tick_partial_single_dir_max_b = tick_partial_single_init_max_b + partial_metrics_max_b
    tick_partial_interrupted_p2_max_b = (
        2 * (expected_profile.procs_max_b - 1)
        + expected_profile.max_stat_reads * (STAT_MAX_B - 1)
        if max_pids >= 2 else 0
    )
    tick_partial_no_retry_max_b = max(tick_partial_single_dir_max_b, tick_partial_interrupted_p2_max_b)
    tick_partial_retry_init_max_b = (
        2 * (expected_profile.procs_max_b - 1)
        + expected_profile.max_stat_reads * (STAT_MAX_B - 1)
        + INIT_PREFIX_MAX_B
    )
    tick_partial_retry_dir_max_b = tick_partial_retry_init_max_b + partial_metrics_max_b
    tick_partial_p2plus_init_max_b = (expected_profile.procs_max_b - 1) + (STAT_MAX_B - 1)
    early_h_ceilings = [tick_single_pass_max_b]
    if acc_ticks >= 2 and recensus_c > 0:
        early_h_ceilings.append(tick_retry_acc_max_b)
    if partial_ticks > 0:
        early_h_ceilings.append(tick_partial_no_retry_max_b)
        if recensus_c > 0:
            early_h_ceilings.append(tick_partial_retry_dir_max_b)
    tick_success_max_b = max(early_h_ceilings)
    if max_tick_b > tick_success_max_b:
        raise ValueError(
            f'{label} observer_max_tick_bytes ({max_tick_b}) exceeds passing strict-EOF slot bound '
            f'({tick_success_max_b} for N={live_ticks}, A={acc_ticks}, R={recensus_c}, K={max_pids})'
        )

    # Role-specific predicates, bounded 4-worker witness, feasible census (>=5 incl. PID 1), and chronology
    peak_par = obs.get('active_parallel_peak')
    four_ns = obs.get('four_workers_first_seen_ns')
    four_names = obs.get('four_workers_names')
    last_par_ns = obs.get('last_parallel_worker_seen_ns')
    google_ns = obs.get('google_serial_first_seen_ns')
    if expected_profile.name == 'candidate_root':
        if (
            type(peak_par) is not int or peak_par != 4
            or max_pids < 5 or pids_cur_max < 5 or pids_peak < 5
            or type(four_ns) is not int or four_ns < 0
            or type(last_par_ns) is not int or last_par_ns < four_ns
            or type(google_ns) is not int or last_par_ns >= google_ns or google_ns > last_live_ns
            or obs.get('c1_signal_sent') is not False
            or obs.get('orphan_reparented_seen') is not False
            or obs.get('orphan_last_seen_ns') is not None
        ):
            raise ValueError(f'{label} candidate_root observer failed 4-worker, feasible census, or Google chronology check')
        if acc_ticks < len({four_ns, last_par_ns, google_ns, last_live_ns}):
            raise ValueError(f'{label} candidate_root accepted_live_ticks smaller than distinct retained event timestamps')
        if (
            type(four_names) is not list
            or len(four_names) != 4
            or len(set(four_names)) != 4
            or any(type(n) is not str or not n or n == GOOGLE_SERIAL_BASENAME for n in four_names)
        ):
            raise ValueError(f'{label} candidate_root observer missing exact 4 distinct non-Google four_workers_names')
        if expected_enrolled_workers is not None:
            allowed_parallel = expected_enrolled_workers - {GOOGLE_SERIAL_BASENAME}
            if not set(four_names).issubset(allowed_parallel):
                raise ValueError(f'{label} candidate_root four_workers_names contains unenrolled worker')
            if not (5 <= seen_wc <= len(expected_enrolled_workers)):
                raise ValueError(f'{label} candidate_root seen_worker_count out of feasible enrolled range')
        elif not (5 <= seen_wc <= expected_profile.pids):
            raise ValueError(f'{label} candidate_root seen_worker_count out of feasible range')
        # First-four worker capacity bound: F is the FIRST 4-worker tick, so earlier parallel slots hold <=3,
        # F holds 4, and at most y_max = min(p_slots - 1, floor((L - F) / p)) later parallel slots hold <=4.
        cand_reserved = 1 + (1 if last_live_ns > google_ns else 0)
        cand_p_slots = acc_ticks - cand_reserved
        cand_y_max = (
            min(cand_p_slots - 1, (last_par_ns - four_ns) // CONTINUATION_POLL_MIN_NS)
            if cand_p_slots >= 1 else 0
        )
        cand_max_seen = 3 * cand_p_slots + 2 + cand_y_max
        if cand_p_slots < 1 or seen_wc > cand_max_seen:
            raise ValueError(
                f'{label} candidate_root accepted_live_ticks ({acc_ticks}) with F->L later-slot cap y_max={cand_y_max} '
                f'allows at most seen_worker_count={cand_max_seen} (got {seen_wc})'
            )
    elif expected_profile.name == 'control_c1':
        if (
            obs.get('c1_signal_sent') is not True
            or type(peak_par) is not int or peak_par != 4
            or max_pids < 5 or pids_cur_max < 5 or pids_peak < 5
            or type(four_ns) is not int or four_ns < 0
            or type(last_par_ns) is not int or not (four_ns <= last_par_ns <= last_live_ns)
            or google_ns is not None
            or obs.get('orphan_reparented_seen') is not False
            or obs.get('orphan_last_seen_ns') is not None
            or seen_wc != 4
        ):
            raise ValueError(f'{label} control_c1 observer failed 4-worker, feasible census, or C1 chronology check')
        if acc_ticks < len({four_ns, last_par_ns, last_live_ns}):
            raise ValueError(f'{label} control_c1 accepted_live_ticks smaller than distinct retained event timestamps')
        if (
            type(four_names) is not list
            or len(four_names) != 4
            or len(set(four_names)) != 4
            or set(four_names) != CONTROL_C1_WORKERS
        ):
            raise ValueError(f'{label} control_c1 observer missing exact enrolled 4-worker witness')
    elif expected_profile.name == 'control_c2':
        orphan_ns = obs.get('orphan_last_seen_ns')
        if (
            obs.get('orphan_reparented_seen') is not True
            or obs.get('c1_signal_sent') is not False
            or type(peak_par) is not int or not (1 <= peak_par <= 2)
            or max_pids < peak_par + 1 or pids_cur_max < peak_par + 1
            or four_ns is not None or four_names is not None
            or type(last_par_ns) is not int or last_par_ns < 0
            or type(orphan_ns) is not int or orphan_ns < 0
            or type(google_ns) is not int or last_par_ns >= google_ns or orphan_ns >= google_ns or google_ns > last_live_ns
            or not (peak_par + 1 <= seen_wc <= 3)
        ):
            raise ValueError(f'{label} control_c2 observer failed reparented-orphan, 2-worker bound, or pre-Google chronology check')
        min_c2_acc = max(
            3,
            len({last_par_ns, orphan_ns, google_ns, last_live_ns}) + (1 if last_par_ns >= orphan_ns else 0),
        )
        if acc_ticks < min_c2_acc:
            raise ValueError(f'{label} control_c2 accepted_live_ticks smaller than required origin/orphan/Google event history')
        # Worker capacity lower bound: A >= R + ceil(W / P), R = 1 (Google) + I(T > G) + I(O > L)
        c2_reserved = 1 + (1 if last_live_ns > google_ns else 0) + (1 if orphan_ns > last_par_ns else 0)
        c2_non_google = seen_wc - 1
        if acc_ticks < c2_reserved or (acc_ticks - c2_reserved) * peak_par < c2_non_google:
            raise ValueError(
                f'{label} control_c2 accepted_live_ticks ({acc_ticks}) insufficient for '
                f'seen_worker_count={seen_wc} at active_parallel_peak={peak_par}'
            )
        # C2 identity implication: orphan requires prior Worker A seen & now absent, so any parallel worker at/after O
        # must be Worker B -> A + B + Google requires seen_worker_count == 3; when O == L, orphan and Worker B are
        # distinct simultaneous direct children alongside live init_pid in the same cgroup.procs census -> max_pids_seen >= 3.
        if orphan_ns <= last_par_ns and seen_wc < 3:
            raise ValueError(
                f'{label} control_c2 orphan_last_seen_ns ({orphan_ns}) <= last_parallel_worker_seen_ns ({last_par_ns}) '
                f'requires seen_worker_count >= 3 (got {seen_wc})'
            )
        if orphan_ns == last_par_ns and max_pids < 3:
            raise ValueError(
                f'{label} control_c2 orphan_last_seen_ns == last_parallel_worker_seen_ns ({orphan_ns}) '
                f'requires simultaneous init + orphan + worker B census (max_pids_seen >= 3, got {max_pids})'
            )
    else:
        if (
            type(peak_par) is not int or peak_par != 0
            or seen_wc != 0
            or four_ns is not None or four_names is not None
            or last_par_ns is not None or google_ns is not None
            or obs.get('c1_signal_sent') is not False
            or obs.get('orphan_reparented_seen') is not False
            or obs.get('orphan_last_seen_ns') is not None
        ):
            raise ValueError(f'{label} non-controller observer must not carry controller worker/control fields')

    # G6 chronology & timestamp-gap pre-check BEFORE byte/retry branch intersection so every surviving
    # branch satisfies timestamp-gap feasibility, enclosing launch duration, read-stage ceilings, and byte floors jointly.
    if expected_profile.name == 'candidate_root':
        live_events = (four_ns, last_par_ns, google_ns, last_live_ns)
    elif expected_profile.name == 'control_c1':
        live_events = (four_ns, last_par_ns, last_live_ns)
    elif expected_profile.name == 'control_c2':
        live_events = (last_par_ns, orphan_ns, google_ns, last_live_ns)
    else:
        live_events = (last_live_ns,)
    distinct_live_ns = sorted(set(live_events))
    for prev_ns, next_ns in zip(distinct_live_ns, distinct_live_ns[1:]):
        if next_ns - prev_ns < CONTINUATION_POLL_MIN_NS:
            raise ValueError(
                f'{label} distinct retained live timestamps ({prev_ns} -> {next_ns}) '
                f'separated by less than {CONTINUATION_POLL_MIN_NS} ns continuation poll floor'
            )

    partial_tail_min_ns = partial_ticks * CONTINUATION_POLL_MIN_NS
    if exit_ns - last_live_ns < partial_tail_min_ns:
        raise ValueError(
            f'{label} exit_ns - last_live_ns ({exit_ns - last_live_ns} ns) is smaller than '
            f'required trailing partial-attempt poll tail ({partial_tail_min_ns} ns for {partial_ticks} partial attempt(s))'
        )

    if expected_profile.name == 'control_c2':
        # Non-zombie parallel worker (L) and non-zombie reparented orphan (O) both precede controller's quiescent
        # barrier() (candidate_sonar_sandbox.py:386-396), which precedes Google's full 1.0s sleep (measure.py:536-543).
        # Do NOT require E - G >= 1s (Google may be first observed mid-sleep) or add B's 1.5s to E - max(L, O).
        if exit_ns - max(last_par_ns, orphan_ns) < C2_GOOGLE_SERIAL_SLEEP_MIN_NS:
            raise ValueError(
                f'{label} control_c2 exit_ns - max(last_parallel_worker_seen_ns, orphan_last_seen_ns) '
                f'({exit_ns - max(last_par_ns, orphan_ns)} ns) is smaller than mandatory Google 1.0s serial sleep '
                f'({C2_GOOGLE_SERIAL_SLEEP_MIN_NS} ns)'
            )

    earliest_live_ns = distinct_live_ns[0]
    capacity_between = sum(
        (next_ns - prev_ns) // CONTINUATION_POLL_MIN_NS
        for prev_ns, next_ns in zip(distinct_live_ns, distinct_live_ns[1:])
    )
    pre_needed_from_gaps = max(0, (acc_ticks - 1) - capacity_between)
    disc_lb_ns = _discovery_ms_lower_bound_ns(disc_ms)
    min_last_live_from_origin_ns = disc_lb_ns + (acc_ticks - 1) * CONTINUATION_POLL_MIN_NS
    if last_live_ns < min_last_live_from_origin_ns:
        raise ValueError(
            f'{label} last_live_ns ({last_live_ns} ns) is smaller than required nonnegative clock-origin '
            f'discovery+poll floor ({min_last_live_from_origin_ns} ns for A={acc_ticks})'
        )
    k_pre_origin_max = (
        (earliest_live_ns - disc_lb_ns) // CONTINUATION_POLL_MIN_NS
        if earliest_live_ns >= disc_lb_ns else -1
    )
    if enclosing_launch_ns is not None:
        if type(enclosing_launch_ns) is not int or not (0 <= enclosing_launch_ns <= MAX_NS):
            raise ValueError(f'{label} enclosing_launch_ns invalid')
        prefix_plus_tail_ns = disc_lb_ns + (acc_ticks - 1) * CONTINUATION_POLL_MIN_NS + (exit_ns - last_live_ns)
        wait_floor_ns = disc_lb_ns + (live_ticks - 1) * CONTINUATION_POLL_MIN_NS
    else:
        prefix_plus_tail_ns = 0
        wait_floor_ns = 0

    # S3 strong startup/live/final byte-pool accounting (source-faithful grammar, witnessed identities, fixed live pool)
    peaks = obs['observed_peaks']
    stored_peaks_metrics_b = max(
        MIN_METRICS_5_B,
        len(peaks['memory.peak']) + len(peaks['pids.peak']) + len(peaks['cpu.stat']) + 2,
    )
    s_min_b = (
        min_full_cmdline_b
        + MIN_STARTUP_FIXED_B
        + len(cg_rel.encode('ascii'))
        + len(expected_profile.cpu_max)
        + len(expected_profile.memory_max)
        + len(expected_profile.pids_max)
    )
    if scope == 'post_exit_before_cgroup_teardown':
        f_min_b = stored_peaks_metrics_b
        last_live_metrics_extra_b = 0
    else:
        f_min_b = 0
        # On confirmed directory loss, retained observed_peaks belong to the last completed live _read_metrics_5 sample.
        last_live_metrics_extra_b = stored_peaks_metrics_b - MIN_METRICS_5_B

    mem_cur_extra_b = len(str(mem_cur_max)) - 1
    pids_cur_extra_b = len(str(pids_cur_max)) - 1
    # Every completed ancestry pass verifies live non-zombie init_pid in dedicated leaf cgroup.procs (>=1 B) + init_stat (>=41 B);
    # each of the (max_pids - 1) distinct non-init processes adds >=2 B (separator + PID digit) + >=41 B stat = 43 B.
    census_non_init_b = (max_pids - 1) * (2 + MIN_PROC_STAT_B)
    partial_census_min_b = MIN_INIT_PROCS_B + MIN_PROC_STAT_B + census_non_init_b
    partial_retry_min_b = MIN_INIT_PROCS_B + MIN_PROC_STAT_B + RECENSUS_EXTRA_PASS1_MIN_B

    is_ctrl_role = expected_profile.name in ('candidate_root', 'control_c1', 'control_c2')
    part_prefix_min_b = len(CONTROLLER_PREFIX_4ARGS) if is_ctrl_role else serial_prefix_min_b
    fixed_live_pool_b = expected_profile.total_cap_b - STARTUP_TOTAL_B - expected_profile.final_reserve_b
    # On all-accepted success, the final live complete read must leave >=1 byte in the fixed live pool for positive-size EOF.
    live_pool_max_b = fixed_live_pool_b - 1 if partial_ticks == 0 else fixed_live_pool_b
    fallback_f_max_b = (
        expected_profile.procs_max_b if allow_partial_dir_gone else expected_profile.final_reserve_b
    )
    if exact_full_cmdline_b is not None:
        s_max_b = exact_full_cmdline_b + STARTUP_OTHER_MAX_STRICT_EOF_B
        f_max_b = (
            expected_profile.procs_max_b
            if allow_partial_dir_gone
            else expected_profile.final_reserve_b - FINAL_STRICT_EOF_SLOTS
        )
    else:
        s_max_b = None
        f_max_b = None

    def _obs_upper_bound(split_live_max: int) -> int:
        capped_live = min(split_live_max, live_pool_max_b)
        if s_max_b is not None and f_max_b is not None:
            return s_max_b + f_max_b + capped_live
        return min(
            expected_profile.total_cap_b,
            STARTUP_TOTAL_B + fallback_f_max_b + capped_live,
        )

    def _split_h_ceiling_only(r_acc: int, r_part: int, c_a_out: int = 1) -> int:
        c_list = [tick_retry_acc_max_b if r_acc > 0 else tick_single_pass_max_b]
        if partial_ticks > 0:
            if r_part == 1:
                if c_a_out == 1 and max_pids >= 2:
                    c_list.append(tick_partial_retry_dir_max_b)
            elif r_part == 0:
                c_list.append(tick_partial_single_dir_max_b)
                if c_a_out == 1 and max_pids >= 2:
                    c_list.append(tick_partial_interrupted_p2_max_b)
        return max(c_list)

    # Shared exact O(1) bare-zone, single-tick, whole-field metric placement, and terminal-loss partial-tail solvers.
    _pid_ex_b = 2 + MIN_PROC_STAT_B
    _part_init_b = MIN_INIT_PROCS_B + MIN_PROC_STAT_B
    _can_any_child = (max_pids >= 2)
    _metric_cur_extra_b = mem_cur_extra_b + pids_cur_extra_b
    _metric_subsets = tuple(sorted({
        (0, _metric_cur_extra_b),
        (mem_cur_extra_b, pids_cur_extra_b),
        (pids_cur_extra_b, mem_cur_extra_b),
        (_metric_cur_extra_b, 0),
    }))

    def _min_metric_outside_h(slack_b: int) -> int:
        best_out = _metric_cur_extra_b
        for in_h, out_h in _metric_subsets:
            if in_h <= slack_b and out_h < best_out:
                best_out = out_h
        return best_out

    def _partial_tail_modes(
        c_a_out: int, r_part: int, need_h: bool, need_k: bool
    ) -> list[tuple[int, int, int]]:
        """Return feasible (min_part_live, max_part_live, part_h_ceil) tuples across actual terminal-loss histories."""
        if partial_ticks == 0:
            return [(0, 0, 0)] if (r_part == 0 and not need_h and not need_k) else []
        if r_part not in (0, 1):
            return []
        modes: list[tuple[int, int, int]] = []
        tail_n = partial_ticks - 1

        def _add_mode(p1_min: int, p1_ceil: int, p2p_ceil: int):
            if need_h:
                if not (p1_min <= max_tick_b <= p1_ceil):
                    return
                min_p = max_tick_b + _metric_cur_extra_b
            else:
                if p1_min > max_tick_b:
                    return
                min_p = p1_min
            max_p = min(max_tick_b, p1_ceil) + tail_n * min(max_tick_b, p2p_ceil)
            modes.append((min_p, max_p, p1_ceil))

        if r_part == 1:
            if c_a_out == 1 and max_pids >= 2:
                p1_min_r = partial_retry_min_b + (((max_pids - 1) * _pid_ex_b) if need_k else 0)
                _add_mode(p1_min_r, tick_partial_retry_init_max_b, tick_partial_p2plus_init_max_b)
                if allow_partial_dir_gone:
                    _add_mode(p1_min_r + part_prefix_min_b, tick_partial_retry_dir_max_b, 0)
            return modes

        if c_a_out == 1 and max_pids >= 2 and not need_k:
            _add_mode(RECENSUS_EXTRA_PASS1_MIN_B, tick_partial_interrupted_p2_max_b, tick_partial_p2plus_init_max_b)
        p1_min_c = (_part_init_b + (max_pids - 1) * _pid_ex_b) if need_k else 0
        _add_mode(p1_min_c, tick_partial_single_init_max_b, tick_partial_p2plus_init_max_b)
        if allow_partial_dir_gone:
            p1_min_c_dir = (_part_init_b + (((max_pids - 1) * _pid_ex_b) if need_k else 0)) + part_prefix_min_b
            _add_mode(p1_min_c_dir, tick_partial_single_dir_max_b, 0)
        return modes

    def _s_run_bare_cost(m: int, base_b: int, ci: int, co: int, rr: int) -> int | None:
        if rr < 0 or rr > m or (co and not _can_any_child):
            return None
        if m == 0:
            return 0 if (rr == 0 and ci == co) else None
        if base_b > max_tick_b:
            return None
        if m == 1:
            if rr == 1 and not ci:
                return None
            c_b = base_b + rr * RECENSUS_EXTRA_PASS1_MIN_B + co * _pid_ex_b
            return c_b if c_b <= max_tick_b else None
        can_c = _can_any_child and (base_b + _pid_ex_b <= max_tick_b)
        can_r = (base_b + RECENSUS_EXTRA_PASS1_MIN_B <= max_tick_b)
        can_ch = _can_any_child and (base_b + RECENSUS_EXTRA_PASS1_MIN_B + _pid_ex_b <= max_tick_b)
        if co and not can_c:
            return None
        if rr == 0:
            return m * base_b + co * _pid_ex_b
        if not can_r:
            return None
        if can_ch:
            rm = m if ci else (m - 1)
            if rr > rm:
                return None
            return m * base_b + rr * RECENSUS_EXTRA_PASS1_MIN_B + (rr - (1 if ci else 0) + co) * _pid_ex_b
        avail = m - co
        rm = ((avail + 1) // 2) if ci else (avail // 2)
        if rr > rm or (rr > (1 if ci else 0) and not can_c):
            return None
        return m * base_b + rr * RECENSUS_EXTRA_PASS1_MIN_B + (rr - (1 if ci else 0) + co) * _pid_ex_b

    def _s_run_bare_rmax(m: int, base_b: int, ci: int, co: int) -> int:
        if co and not _can_any_child:
            return -1
        if m == 0:
            return 0 if ci == co else -1
        if base_b > max_tick_b:
            return -1
        if m == 1:
            best_r = -1
            for rr in (0, 1):
                if rr == 1 and not ci:
                    continue
                if base_b + rr * RECENSUS_EXTRA_PASS1_MIN_B + co * _pid_ex_b <= max_tick_b:
                    best_r = rr
            return best_r
        can_c = _can_any_child and (base_b + _pid_ex_b <= max_tick_b)
        can_r = (base_b + RECENSUS_EXTRA_PASS1_MIN_B <= max_tick_b)
        can_ch = _can_any_child and (base_b + RECENSUS_EXTRA_PASS1_MIN_B + _pid_ex_b <= max_tick_b)
        if co and not can_c:
            return -1
        if not can_r:
            return 0
        if can_ch:
            return m if ci else (m - 1)
        avail = m - co
        rm = ((avail + 1) // 2) if ci else (avail // 2)
        return min(rm, 1 if ci else 0) if not can_c else rm

    def _s_single_cost(
        base_b: int, priced_c: int, ci: int, co: int, rr: int, has_h: bool, has_k: bool
    ) -> int | None:
        if rr not in (0, 1) or (rr == 1 and not ci) or (co and not _can_any_child):
            return None
        # Accepted tick (worker ticks with priced_c >= 1 always leave co == 1 free).
        if priced_c >= 1 and co == 0:
            return None
        if has_k and max_pids >= 2 and co == 0:
            return None
        extra_pids = max(0, max(co, (max_pids - 1) if has_k else 0) - priced_c)
        mc = base_b + extra_pids * _pid_ex_b + rr * RECENSUS_EXTRA_PASS1_MIN_B
        t_ceil = tick_retry_acc_max_b if rr else tick_single_pass_max_b
        if mc > max_tick_b:
            return None
        if has_h:
            if max_tick_b > t_ceil:
                return None
            # Whole-field metric placement: each current-maximum field either fits completely inside H
            # (within slack max_tick_b - mc) or is paid whole in an eligible completed sample (startup/final/other tick).
            return max_tick_b + _min_metric_outside_h(max_tick_b - mc)
        return mc

    _zone_cache: dict[tuple[int, int, int, int, int, bool, bool], int | None] = {}

    def _s_zone_cost(
        length: int, base_b: int, ci: int, co: int, r_z: int, has_h: bool, has_k: bool
    ) -> int | None:
        if r_z < 0 or r_z > length:
            return None
        if not has_h and not has_k:
            return _s_run_bare_cost(length, base_b, ci, co, r_z)
        if length == 0:
            return None
        zk = (length, base_b, ci, co, r_z, has_h, has_k)
        if zk in _zone_cache:
            return _zone_cache[zk]
        best_z = None

        def _try_one(sh: bool, sk: bool):
            nonlocal best_z
            pos_set = {
                0, 1, 2, 3, 4,
                r_z - 1, r_z, length - 1 - r_z,
                length - 3, length - 2, length - 1,
            }
            for pos in sorted(p for p in pos_set if 0 <= p < length):
                m1, m2 = pos, length - 1 - pos
                for cm1 in (0, 1):
                    rm1 = _s_run_bare_rmax(m1, base_b, ci, cm1)
                    if rm1 < 0:
                        continue
                    for rs in (0, 1):
                        for cm2 in (0, 1):
                            sc = _s_single_cost(base_b, 0, cm1, cm2, rs, sh, sk)
                            if sc is None:
                                continue
                            rm2 = _s_run_bare_rmax(m2, base_b, cm2, co)
                            if rm2 < 0:
                                continue
                            rem_r = r_z - rs
                            lo, hi = max(0, rem_r - rm2), min(rm1, rem_r)
                            if lo > hi:
                                continue
                            for r1 in {lo, hi, 0, 1, rm1 - 1, rm1, rem_r - 1, rem_r - rm2 + 1}:
                                if lo <= r1 <= hi:
                                    v1 = _s_run_bare_cost(m1, base_b, ci, cm1, r1)
                                    if v1 is None:
                                        continue
                                    v2 = _s_run_bare_cost(m2, base_b, cm2, co, rem_r - r1)
                                    if v2 is None:
                                        continue
                                    tot = v1 + sc + v2
                                    if best_z is None or tot < best_z:
                                        best_z = tot

        if has_h and not has_k:
            _try_one(True, False)
            _zone_cache[zk] = best_z
            return best_z
        if has_k and not has_h:
            _try_one(False, True)
            _zone_cache[zk] = best_z
            return best_z
        _try_one(True, True)
        if length >= 2:
            rem_len = length - 2
            # Precompute feasible single-tick H and K placements once (independent of (m1, m2, m3)).
            h_opts = []
            k_opts = []
            for c_in in (0, 1):
                for rs in (0, 1):
                    for c_out in (0, 1):
                        vh = _s_single_cost(base_b, 0, c_in, c_out, rs, True, False)
                        if vh is not None:
                            h_opts.append((c_in, rs, c_out, vh))
                        vk = _s_single_cost(base_b, 0, c_in, c_out, rs, False, True)
                        if vk is not None:
                            k_opts.append((c_in, rs, c_out, vk))
            if h_opts and k_opts:
                triples = set()
                m1_cands = {0, 1, 2, r_z - 1, r_z, rem_len - r_z, rem_len - 2, rem_len - 1, rem_len}
                for m1 in m1_cands:
                    if not (0 <= m1 <= rem_len):
                        continue
                    rem_after_1 = rem_len - m1
                    m2_cands = {0, 1, 2, r_z - 1, r_z, rem_after_1 - r_z, rem_after_1 - 1, rem_after_1}
                    for m2 in m2_cands:
                        if 0 <= m2 <= rem_after_1:
                            triples.add((m1, m2, rem_after_1 - m2))
                for first_opts, second_opts in ((h_opts, k_opts), (k_opts, h_opts)):
                    for m1, m2, m3 in triples:
                        rm1_t = (_s_run_bare_rmax(m1, base_b, ci, 0), _s_run_bare_rmax(m1, base_b, ci, 1))
                        rm3_t = (_s_run_bare_rmax(m3, base_b, 0, co), _s_run_bare_rmax(m3, base_b, 1, co))
                        if rm1_t[0] < 0 and rm1_t[1] < 0:
                            continue
                        if rm3_t[0] < 0 and rm3_t[1] < 0:
                            continue
                        for c1, rs1, c2, sc1 in first_opts:
                            rm1 = rm1_t[c1]
                            if rm1 < 0:
                                continue
                            for c3, rs2, c4, sc2 in second_opts:
                                rm3 = rm3_t[c4]
                                if rm3 < 0:
                                    continue
                                rm2 = _s_run_bare_rmax(m2, base_b, c2, c3)
                                if rm2 < 0:
                                    continue
                                rem_r = r_z - rs1 - rs2
                                if rem_r < 0 or rem_r > rm1 + rm2 + rm3:
                                    continue
                                sc12 = sc1 + sc2
                                lo1, hi1 = max(0, rem_r - rm2 - rm3), min(rm1, rem_r)
                                for r1 in {lo1, hi1, 0, 1, rm1 - 1, rm1}:
                                    if not (lo1 <= r1 <= hi1):
                                        continue
                                    v1 = _s_run_bare_cost(m1, base_b, ci, c1, r1)
                                    if v1 is None:
                                        continue
                                    rem23 = rem_r - r1
                                    lo2, hi2 = max(0, rem23 - rm3), min(rm2, rem23)
                                    for r2 in {lo2, hi2, 0, 1, rm2 - 1, rm2, rem23 - 1}:
                                        if not (lo2 <= r2 <= hi2):
                                            continue
                                        v2 = _s_run_bare_cost(m2, base_b, c2, c3, r2)
                                        if v2 is None:
                                            continue
                                        v3 = _s_run_bare_cost(m3, base_b, c4, co, rem23 - r2)
                                        if v3 is None:
                                            continue
                                        tot = v1 + sc12 + v2 + v3
                                        if best_z is None or tot < best_z:
                                            best_z = tot
        _zone_cache[zk] = best_z
        return best_z

    if is_ctrl_role:
        ell_base = MIN_CONTROLLER_TICK_B

        def _mixed_bare_c(
            ne: int, nb: int, ci: int, co: int, re: int, rb: int,
            *, pin_end_ex: bool = False, real_ne: int | None = None, real_re: int | None = None,
        ) -> int | None:
            tot_l = ne + nb
            if tot_l == 0:
                if pin_end_ex:
                    return None
                return 0 if (re == 0 and rb == 0 and ci == co) else None
            if re < 0 or re > ne or rb < 0 or rb > nb:
                return None
            if ci == 0 and re + rb >= tot_l:
                return None
            a, b, c, d = re, ne - re, rb, nb - rb
            counts = (a, b, c, d)
            r_ne = ne if real_ne is None else real_ne
            r_re = re if real_re is None else real_re
            best_bc = None
            for st in range(4):
                if counts[st] == 0 or (ci == 0 and st in (0, 2)):
                    continue
                for en in range(4):
                    if counts[en] == 0 or (st == en and counts[st] == 1 and tot_l > 1) or (tot_l == 1 and st != en):
                        continue
                    if pin_end_ex:
                        if en in (2, 3):
                            continue
                        if en == 0 and r_re == 0:
                            continue
                        if en == 1 and (r_ne - r_re) == 0:
                            continue
                    ex_out = (a + b) - (1 if en in (0, 1) else 0)
                    r_in = (a + c) - (1 if st in (0, 2) else 0)
                    max_match = min(ex_out, r_in)
                    if a > 0 and b == 0 and c == 0 and d > 0:
                        if st != 0 and en != 0:
                            max_match = min(max_match, a - 1)
                        elif st == 0 and en == 0:
                            max_match = min(max_match, a - 2)
                    free_used = (
                        (1 if (ci == 1 and st in (0, 2)) else 0)
                        + (1 if (co == 1 and en in (0, 1)) else 0)
                        + max_match
                    )
                    bc = (a + c + co) - free_used
                    if bc <= nb and (best_bc is None or bc < best_bc):
                        best_bc = bc
            return best_bc

        def _mixed_seg_cost(
            ne: int, nb: int, r_ex: int, pin_end_ex: bool, ci: int, co: int, r_bare: int, has_h: bool, has_k: bool
        ) -> int | None:
            if r_bare < 0 or r_bare > nb:
                return None
            if ne == 0:
                if pin_end_ex or r_ex != 0:
                    return None
                return _s_zone_cost(nb, ell_base, ci, co, r_bare, has_h, has_k)
            if nb == 0:
                if has_h or has_k or r_bare != 0 or co == 0:
                    return None
                if ci == 0 and r_ex >= ne:
                    return None
                return 0
            if not has_h and not has_k:
                bc = _mixed_bare_c(ne, nb, ci, co, r_ex, r_bare, pin_end_ex=pin_end_ex)
                if bc is None:
                    return None
                return nb * ell_base + r_bare * RECENSUS_EXTRA_PASS1_MIN_B + bc * _pid_ex_b
            best_m = None
            # Single bare tick hosts H, K, or both H and K (promoted into free-child set since c_out=1 fits inside H/K).
            for r_s in (0, 1):
                if (r_s == 1 and r_bare < 1) or (r_s == 0 and nb - r_bare < 1):
                    continue
                sc = _s_single_cost(ell_base, 0, 1, 1, r_s, has_h, has_k)
                if sc is None:
                    continue
                bc = _mixed_bare_c(
                    ne + 1, nb - 1, ci, co, r_ex + r_s, r_bare - r_s,
                    pin_end_ex=pin_end_ex, real_ne=ne, real_re=r_ex,
                )
                if bc is not None:
                    val = sc + (nb - 1) * ell_base + (r_bare - r_s) * RECENSUS_EXTRA_PASS1_MIN_B + bc * _pid_ex_b
                    if best_m is None or val < best_m:
                        best_m = val
            # Two distinct bare ticks host H and K separately (requires nb >= 2).
            if has_h and has_k and nb >= 2:
                for r_h in (0, 1):
                    for r_k in (0, 1):
                        if r_h + r_k > r_bare or (1 - r_h) + (1 - r_k) > nb - r_bare:
                            continue
                        sc_h = _s_single_cost(ell_base, 0, 1, 1, r_h, True, False)
                        if sc_h is None:
                            continue
                        sc_k = _s_single_cost(ell_base, 0, 1, 1, r_k, False, True)
                        if sc_k is None:
                            continue
                        bc = _mixed_bare_c(
                            ne + 2, nb - 2, ci, co, r_ex + r_h + r_k, r_bare - r_h - r_k,
                            pin_end_ex=pin_end_ex, real_ne=ne, real_re=r_ex,
                        )
                        if bc is not None:
                            val = (
                                sc_h + sc_k + (nb - 2) * ell_base
                                + (r_bare - r_h - r_k) * RECENSUS_EXTRA_PASS1_MIN_B
                                + bc * _pid_ex_b
                            )
                            if best_m is None or val < best_m:
                                best_m = val
            return best_m

        import heapq

        def _forced_subset_bounds_ok(
            items_asc: list[int], bin_types: list[tuple[int, int, int, bool]]
        ) -> bool:
            # bin_types entries: (count, cap_w, cap_b, exact_flag), each count > 0.
            n_it = len(items_asc)
            if not bin_types:
                return n_it == 0
            m_tot = sum(c for c, _, _, _ in bin_types)
            if n_it < m_tot:
                return False
            if any(cb < 0 or mw < 1 for _, mw, cb, _ in bin_types):
                return False
            max_cb_all = max(cb for _, _, cb, _ in bin_types)
            if items_asc[-1] > max_cb_all:
                return False
            pref = [0] * (n_it + 1)
            for idx_p, w_p in enumerate(items_asc):
                pref[idx_p + 1] = pref[idx_p] + w_p
            if pref[n_it] > sum(c * cb for c, _, cb, _ in bin_types):
                return False
            # Tighten each bin type's effective max item count using lightest prefix sums.
            eff_types: list[tuple[int, int, int, int]] = []
            tot_min_c = 0
            tot_max_c = 0
            for c, mw, cb, ex_f in bin_types:
                hk = 0
                for k_try in range(1, min(mw, n_it) + 1):
                    if pref[k_try] <= cb:
                        hk = k_try
                    else:
                        break
                min_c = mw if ex_f else 1
                if hk < min_c:
                    return False
                eff_mw = mw if ex_f else min(mw, hk)
                eff_types.append((c, min_c, eff_mw, cb))
                tot_min_c += c * min_c
                tot_max_c += c * eff_mw
            if n_it < tot_min_c or n_it > tot_max_c:
                return False
            # Forced-4 pigeonhole bound (+ joint check with disjoint eff_mw <= 3 bin types):
            # because items_asc is non-decreasing and capacities are non-increasing, if pref[4*forced_4] > cap_4
            # then every larger n_4 >= forced_4 fails by an even wider margin.
            cap_at_3 = sum(c * min(eff_mw, 3) for c, _, eff_mw, _ in eff_types)
            fixed_4_caps: list[int] = []
            opt_4_caps: list[int] = []
            le3_types: list[tuple[int, int, int, int]] = []
            for c, min_c, eff_mw, cb in eff_types:
                if min_c >= 4:
                    fixed_4_caps.extend([cb] * c)
                elif eff_mw >= 4:
                    opt_4_caps.extend([cb] * c)
                else:
                    le3_types.append((c, min_c, eff_mw, cb))
            forced_4 = max(len(fixed_4_caps), n_it - cap_at_3)
            if forced_4 > 0:
                need_opt_4 = forced_4 - len(fixed_4_caps)
                if need_opt_4 > len(opt_4_caps):
                    return False
                opt_4_caps.sort(reverse=True)
                cap_4 = sum(fixed_4_caps) + sum(opt_4_caps[:max(0, need_opt_4)])
                if 4 * forced_4 > n_it or pref[4 * forced_4] > cap_4:
                    return False
                if le3_types:
                    n_le3 = len(le3_types)
                    for m_le3 in range(1, 1 << n_le3):
                        add_cnt = 0
                        add_cap = 0
                        for j_le3 in range(n_le3):
                            if (m_le3 >> j_le3) & 1:
                                cj, mnj, _, cbj = le3_types[j_le3]
                                add_cnt += cj * mnj
                                add_cap += cj * cbj
                        if 4 * forced_4 + add_cnt > n_it or pref[4 * forced_4 + add_cnt] > cap_4 + add_cap:
                            return False
            elif not fixed_4_caps and not opt_4_caps:
                # Forced-3 pigeonhole bound when no 4-capable bins exist.
                cap_at_2 = sum(c * min(eff_mw, 2) for c, _, eff_mw, _ in eff_types)
                fixed_3_caps: list[int] = []
                opt_3_caps: list[int] = []
                for c, min_c, eff_mw, cb in eff_types:
                    if min_c >= 3:
                        fixed_3_caps.extend([cb] * c)
                    elif eff_mw >= 3:
                        opt_3_caps.extend([cb] * c)
                forced_3 = max(len(fixed_3_caps), n_it - cap_at_2)
                if forced_3 > 0:
                    need_opt_3 = forced_3 - len(fixed_3_caps)
                    if need_opt_3 > len(opt_3_caps):
                        return False
                    opt_3_caps.sort(reverse=True)
                    cap_3 = sum(fixed_3_caps) + sum(opt_3_caps[:max(0, need_opt_3)])
                    if 3 * forced_3 > n_it or pref[3 * forced_3] > cap_3:
                        return False
            # Exact provably-concave effective-capacity bound: a bin receiving k items holds at most
            # min(cb, sum of heaviest k items). Because items_asc is non-decreasing and positive,
            # min(cb, suf_max[k]) is always non-decreasing and concave in k, so greedy descending
            # marginal gains gives an exact, sound upper bound across all cardinality splits.
            suf_max = [0] * (min(4, n_it) + 1)
            for k_s in range(1, len(suf_max)):
                suf_max[k_s] = suf_max[k_s - 1] + items_asc[n_it - k_s]
            base_cap = 0
            marg_gains: list[int] = []
            for c, min_c, eff_mw, cb in eff_types:
                row = [0] * (eff_mw + 1)
                for k_s in range(1, eff_mw + 1):
                    row[k_s] = cb if cb < suf_max[k_s] else suf_max[k_s]
                base_cap += c * row[min_c]
                for k_s in range(min_c, eff_mw):
                    marg_gains.extend([row[k_s + 1] - row[k_s]] * c)
            rem_slots_to_fill = n_it - tot_min_c
            if rem_slots_to_fill > len(marg_gains):
                return False
            if rem_slots_to_fill > 0:
                marg_gains.sort(reverse=True)
                max_eff_tot_cap = base_cap + sum(marg_gains[:rem_slots_to_fill])
            else:
                max_eff_tot_cap = base_cap
            if pref[n_it] > max_eff_tot_cap:
                return False
            n_t = len(eff_types)
            for mask in range(1, 1 << n_t):
                s_min = 0
                s_max_cnt = 0
                s_cap_b = 0
                o_max_cnt = 0
                o_max_cb = -1
                for ti_m in range(n_t):
                    c, min_c, eff_mw, cb = eff_types[ti_m]
                    if (mask >> ti_m) & 1:
                        s_min += c * min_c
                        s_max_cnt += c * eff_mw
                        s_cap_b += c * cb
                    else:
                        o_max_cnt += c * eff_mw
                        if cb > o_max_cb:
                            o_max_cb = cb
                forced_cnt = max(s_min, n_it - o_max_cnt)
                if forced_cnt > s_max_cnt or pref[forced_cnt] > s_cap_b:
                    return False
                if o_max_cb < items_asc[-1]:
                    lo_h, hi_h = 0, n_it
                    while lo_h < hi_h:
                        mid_h = (lo_h + hi_h) // 2
                        if items_asc[mid_h] > o_max_cb:
                            hi_h = mid_h
                        else:
                            lo_h = mid_h + 1
                    heavy_cnt = n_it - lo_h
                    heavy_sum = pref[n_it] - pref[lo_h]
                    if heavy_cnt > s_max_cnt or heavy_sum > s_cap_b:
                        return False
                    rem_forced = forced_cnt - heavy_cnt
                    if rem_forced > 0 and heavy_sum + pref[rem_forced] > s_cap_b:
                        return False
            return True

        def _try_constructive_pack(
            items_asc: list[int], bin_specs: list[tuple[int, int, int]]
        ) -> bool:
            # bin_specs entries: (min_c, max_c, cap_b). Returns True ONLY with a verified exact partition.
            n_it = len(items_asc)
            n_b = len(bin_specs)
            if n_b == 0:
                return n_it == 0
            # Tier 1: O(E) unconstrained fast path (heaviest max_c items fit in every bin).
            if all(sum(items_asc[-mc:]) <= cb for _, mc, cb in bin_specs):
                if sum(mn for mn, _, _ in bin_specs) <= n_it <= sum(mc for _, mc, _ in bin_specs):
                    return True
            items_desc = list(reversed(items_asc))
            # Tier 2A: Greedy descending placement with cardinality-floor reservation (two tie-breakers).
            for mode in (0, 1):
                bins_items: list[list[int]] = [[] for _ in range(n_b)]
                rem_b = [cb for _, _, cb in bin_specs]
                rem_min = [mn for mn, _, _ in bin_specs]
                tot_min_need = sum(rem_min)
                ok_g = True
                for idx_i, w in enumerate(items_desc):
                    rem_after = n_it - 1 - idx_i
                    best_bi = -1
                    best_key = None
                    for bi, (_, mc, _) in enumerate(bin_specs):
                        used_b = len(bins_items[bi])
                        if used_b >= mc or rem_b[bi] < w:
                            continue
                        new_tot_need = tot_min_need - (1 if rem_min[bi] > 0 else 0)
                        if new_tot_need > rem_after:
                            continue
                        if mode == 0:
                            # Prefer bins still needing minimum items, then tightest residual slack (best-fit).
                            key = (0 if rem_min[bi] > 0 else 1, rem_b[bi] - w, mc - used_b)
                        else:
                            # Prefer bins with largest average remaining budget per remaining slot.
                            rem_slots = max(1, mc - used_b)
                            key = (0 if rem_min[bi] > 0 else 1, -(rem_b[bi] - w) * 4 // rem_slots, -rem_b[bi])
                        if best_key is None or key < best_key:
                            best_key = key
                            best_bi = bi
                    if best_bi < 0:
                        ok_g = False
                        break
                    bins_items[best_bi].append(w)
                    rem_b[best_bi] -= w
                    if rem_min[best_bi] > 0:
                        rem_min[best_bi] -= 1
                        tot_min_need -= 1
                if ok_g and tot_min_need == 0:
                    if (
                        all(
                            mn <= len(bins_items[bi]) <= mc and sum(bins_items[bi]) <= cb
                            for bi, (mn, mc, cb) in enumerate(bin_specs)
                        )
                        and sorted(w for b in bins_items for w in b) == items_asc
                    ):
                        return True
            # Tier 2B/2C: Ratio-tiered lightest-chunk serpentine + global serpentine with bounded move/swap/2-swap/relay repair.
            order_b = sorted(range(n_b), key=lambda bi: (bin_specs[bi][2], bin_specs[bi][1]), reverse=True)
            tgts = [bin_specs[bi][0] for bi in range(n_b)]
            rem_cnt = n_it - sum(tgts)
            while rem_cnt > 0:
                best_bi = -1
                best_score = -1.0
                for bi in order_b:
                    if tgts[bi] < bin_specs[bi][1]:
                        sc = bin_specs[bi][2] / (tgts[bi] + 1)
                        if sc > best_score:
                            best_score = sc
                            best_bi = bi
                if best_bi < 0:
                    return False
                tgts[best_bi] += 1
                rem_cnt -= 1

            def _serpentine_fill(items_sub_desc: list[int], bis: list[int], bins_out: list[list[int]]) -> bool:
                idx_w = 0
                cur_dir = 1
                while idx_w < len(items_sub_desc) and bis:
                    seq = bis if cur_dir == 1 else list(reversed(bis))
                    prog = False
                    for bi in seq:
                        if idx_w < len(items_sub_desc) and len(bins_out[bi]) < tgts[bi]:
                            bins_out[bi].append(items_sub_desc[idx_w])
                            idx_w += 1
                            prog = True
                    if not prog:
                        break
                    cur_dir = -cur_dir
                return idx_w == len(items_sub_desc)

            def _repair_and_verify(bins_r: list[list[int]]) -> bool:
                b_sums = [sum(b) for b in bins_r]
                for _ in range(4 * n_it + 24):
                    over_bi = -1
                    worst_ov = 0
                    for bi in range(n_b):
                        ov = b_sums[bi] - bin_specs[bi][2]
                        if ov > worst_ov:
                            worst_ov = ov
                            over_bi = bi
                    if over_bi < 0:
                        if (
                            all(
                                bin_specs[bi][0] <= len(bins_r[bi]) <= bin_specs[bi][1]
                                and sum(bins_r[bi]) <= bin_specs[bi][2]
                                for bi in range(n_b)
                            )
                            and sorted(w for b in bins_r for w in b) == items_asc
                        ):
                            return True
                        return False
                    improved = False
                    # 1. Single-item move from over_bi to any bin with room.
                    if len(bins_r[over_bi]) > bin_specs[over_bi][0]:
                        best_mv = None
                        best_gain = 0
                        for xi, x in enumerate(bins_r[over_bi]):
                            for bi2 in range(n_b):
                                if bi2 == over_bi or len(bins_r[bi2]) >= bin_specs[bi2][1]:
                                    continue
                                new_ov2 = max(0, b_sums[bi2] + x - bin_specs[bi2][2])
                                old_ov2 = max(0, b_sums[bi2] - bin_specs[bi2][2])
                                new_ov1 = max(0, b_sums[over_bi] - x - bin_specs[over_bi][2])
                                gain = (worst_ov + old_ov2) - (new_ov1 + new_ov2)
                                if gain > best_gain:
                                    best_gain = gain
                                    best_mv = (xi, bi2)
                        if best_mv is not None:
                            xi, bi2 = best_mv
                            x = bins_r[over_bi].pop(xi)
                            b_sums[over_bi] -= x
                            bins_r[bi2].append(x)
                            b_sums[bi2] += x
                            improved = True
                    if improved:
                        continue
                    # 2. 1-for-1 swap between over_bi and another bin reducing total overflow.
                    best_sw = None
                    best_gain = 0
                    for xi, x in enumerate(bins_r[over_bi]):
                        for bi2 in range(n_b):
                            if bi2 == over_bi:
                                continue
                            old_ov2 = max(0, b_sums[bi2] - bin_specs[bi2][2])
                            for yi, y in enumerate(bins_r[bi2]):
                                if y >= x:
                                    continue
                                new_ov1 = max(0, b_sums[over_bi] - x + y - bin_specs[over_bi][2])
                                new_ov2 = max(0, b_sums[bi2] - y + x - bin_specs[bi2][2])
                                gain = (worst_ov + old_ov2) - (new_ov1 + new_ov2)
                                if gain > best_gain:
                                    best_gain = gain
                                    best_sw = (xi, bi2, yi)
                    if best_sw is not None:
                        xi, bi2, yi = best_sw
                        x = bins_r[over_bi][xi]
                        y = bins_r[bi2][yi]
                        bins_r[over_bi][xi] = y
                        bins_r[bi2][yi] = x
                        b_sums[over_bi] += y - x
                        b_sums[bi2] += x - y
                        improved = True
                    if improved:
                        continue
                    # 3. 2-for-2 swap between over_bi and another bin reducing total overflow (<=6 pairs per bin).
                    b1 = bins_r[over_bi]
                    l1 = len(b1)
                    if l1 >= 2:
                        best_sw2 = None
                        best_gain2 = 0
                        for xi1 in range(l1):
                            for xi2 in range(xi1 + 1, l1):
                                sx = b1[xi1] + b1[xi2]
                                for bi2 in range(n_b):
                                    if bi2 == over_bi or len(bins_r[bi2]) < 2:
                                        continue
                                    b2 = bins_r[bi2]
                                    l2 = len(b2)
                                    old_ov2 = max(0, b_sums[bi2] - bin_specs[bi2][2])
                                    for yi1 in range(l2):
                                        for yi2 in range(yi1 + 1, l2):
                                            sy = b2[yi1] + b2[yi2]
                                            if sy >= sx:
                                                continue
                                            new_ov1 = max(0, b_sums[over_bi] - sx + sy - bin_specs[over_bi][2])
                                            new_ov2 = max(0, b_sums[bi2] - sy + sx - bin_specs[bi2][2])
                                            gain = (worst_ov + old_ov2) - (new_ov1 + new_ov2)
                                            if gain > best_gain2:
                                                best_gain2 = gain
                                                best_sw2 = (xi1, xi2, bi2, yi1, yi2)
                        if best_sw2 is not None:
                            xi1, xi2, bi2, yi1, yi2 = best_sw2
                            x1, x2 = bins_r[over_bi][xi1], bins_r[over_bi][xi2]
                            y1, y2 = bins_r[bi2][yi1], bins_r[bi2][yi2]
                            bins_r[over_bi][xi1], bins_r[over_bi][xi2] = y1, y2
                            bins_r[bi2][yi1], bins_r[bi2][yi2] = x1, x2
                            d2 = (y1 + y2) - (x1 + x2)
                            b_sums[over_bi] += d2
                            b_sums[bi2] -= d2
                            improved = True
                    if improved:
                        continue
                    # 4. 3-bin relay swap (over_bi <-> mid <-> under_bi) breaking 1-byte zero-slack deadlocks.
                    under_bis = [bi for bi in range(n_b) if b_sums[bi] < bin_specs[bi][2]]
                    if under_bis:
                        found_relay = False
                        for xi, x in enumerate(bins_r[over_bi]):
                            for mid in range(n_b):
                                if mid == over_bi:
                                    continue
                                for mi, m_val in enumerate(bins_r[mid]):
                                    if m_val >= x:
                                        continue
                                    dm = x - m_val
                                    need_shed = b_sums[mid] + dm - bin_specs[mid][2]
                                    if need_shed <= 0:
                                        continue
                                    for u_bi in under_bis:
                                        if u_bi == mid or u_bi == over_bi:
                                            continue
                                        u_slack = bin_specs[u_bi][2] - b_sums[u_bi]
                                        if u_slack < need_shed:
                                            continue
                                        for mi2, m2 in enumerate(bins_r[mid]):
                                            if mi2 == mi:
                                                continue
                                            for ui, u_val in enumerate(bins_r[u_bi]):
                                                diff2 = m2 - u_val
                                                if need_shed <= diff2 <= u_slack:
                                                    bins_r[over_bi][xi] = m_val
                                                    bins_r[mid][mi] = x
                                                    bins_r[mid][mi2] = u_val
                                                    bins_r[u_bi][ui] = m2
                                                    b_sums[over_bi] -= dm
                                                    b_sums[mid] += dm - diff2
                                                    b_sums[u_bi] += diff2
                                                    found_relay = True
                                                    break
                                            if found_relay:
                                                break
                                        if found_relay:
                                            break
                                    if found_relay:
                                        break
                                if found_relay:
                                    break
                            if found_relay:
                                break
                        if found_relay:
                            improved = True
                    if not improved:
                        break
                return False

            # Ratio-tiered lightest-chunk serpentine plans (tightest avg capacity per item gets lightest items first).
            ratios = sorted(set((bin_specs[bi][2] * 12) // tgts[bi] for bi in range(n_b)))
            split_plans: list[list[list[int]]] = []
            if len(ratios) > 1:
                tiers = [
                    sorted(
                        [bi for bi in range(n_b) if (bin_specs[bi][2] * 12) // tgts[bi] == r_val],
                        key=lambda bi: (bin_specs[bi][2], tgts[bi]), reverse=True,
                    )
                    for r_val in ratios
                ]
                split_plans.append(tiers)
                max_r = ratios[-1]
                tight_all = sorted(
                    [bi for bi in range(n_b) if (bin_specs[bi][2] * 12) // tgts[bi] < max_r],
                    key=lambda bi: (bin_specs[bi][2] / tgts[bi], bin_specs[bi][2]), reverse=True,
                )
                loose_all = sorted(
                    [bi for bi in range(n_b) if (bin_specs[bi][2] * 12) // tgts[bi] == max_r],
                    key=lambda bi: (bin_specs[bi][2], tgts[bi]), reverse=True,
                )
                if tight_all and loose_all:
                    split_plans.append([tight_all, loose_all])
            split_plans.append([order_b])
            for tiers in split_plans:
                bins_r = [[] for _ in range(n_b)]
                pos = 0
                ok_fill = True
                for tier_bis in tiers:
                    k_tier = sum(tgts[bi] for bi in tier_bis)
                    chunk_desc = list(reversed(items_asc[pos:pos + k_tier]))
                    pos += k_tier
                    if not _serpentine_fill(chunk_desc, tier_bis, bins_r):
                        ok_fill = False
                        break
                if ok_fill and pos == n_it and _repair_and_verify(bins_r):
                    return True
            return False

        def _exact_pack_bins(items_asc: list[int], bin_specs: list[tuple[int, int, int]]) -> bool:
            n_it = len(items_asc)
            n_b = len(bin_specs)
            if n_b == 0:
                return n_it == 0
            items_desc = list(reversed(items_asc))
            pref_asc = [0] * (n_it + 1)
            for idx_p, w_p in enumerate(items_asc):
                pref_asc[idx_p + 1] = pref_asc[idx_p] + w_p
            suf_desc = [0] * (n_it + 1)
            for idx_p in range(n_it - 1, -1, -1):
                suf_desc[idx_p] = suf_desc[idx_p + 1] + items_desc[idx_p]
            init_state = tuple(sorted((mn, mc, cb, 0) for mn, mc, cb in bin_specs))
            max_memo = 50_000
            max_nodes = 50_000
            memo: set[tuple] = set()
            nodes = 0
            hit_budget = False

            def _memo_add(k: tuple):
                if len(memo) < max_memo:
                    memo.add(k)

            def _dfs(idx: int, state: tuple) -> bool:
                nonlocal nodes, hit_budget
                if idx == n_it:
                    return all(used >= mn for mn, _, _, used in state)
                nodes += 1
                if nodes > max_nodes:
                    hit_budget = True
                    return False
                key = (idx, state)
                if key in memo:
                    return False
                w = items_desc[idx]
                rem_items = n_it - idx
                rem_sum = suf_desc[idx]
                min_need = 0
                active_rem_b = 0
                rem_slots = 0
                for mn, mc, rem_b, used in state:
                    if used < mn:
                        need_b = mn - used
                        if need_b > rem_items or rem_b < pref_asc[need_b]:
                            _memo_add(key)
                            return False
                        min_need += need_b
                    if used < mc:
                        active_rem_b += rem_b
                        rem_slots += mc - used
                if min_need > rem_items or rem_items > rem_slots or active_rem_b < rem_sum:
                    _memo_add(key)
                    return False
                seen_b = set()
                cands = []
                for bi, (mn, mc, rem_b, used) in enumerate(state):
                    if used >= mc or rem_b < w:
                        continue
                    sig = (mn, mc, rem_b, used)
                    if sig in seen_b:
                        continue
                    seen_b.add(sig)
                    cands.append((0 if used < mn else 1, rem_b - w, bi))
                cands.sort()
                for _, _, bi in cands:
                    mn, mc, rem_b, used = state[bi]
                    nxt = list(state)
                    nxt[bi] = (mn, mc, rem_b - w, used + 1)
                    if _dfs(idx + 1, tuple(sorted(nxt))):
                        return True
                    if hit_budget:
                        return False
                _memo_add(key)
                return False

            return _dfs(0, init_state)

        def _certify_partition(
            items_asc: list[int], bin_types: list[tuple[int, int, int, bool]]
        ) -> bool:
            if not _forced_subset_bounds_ok(items_asc, bin_types):
                return False
            if not bin_types:
                return len(items_asc) == 0
            n_it = len(items_asc)
            pref_c = [0] * (min(4, n_it) + 1)
            for idx_p in range(1, len(pref_c)):
                pref_c[idx_p] = pref_c[idx_p - 1] + items_asc[idx_p - 1]
            bin_specs: list[tuple[int, int, int]] = []
            for c, mw, cb, ex_f in bin_types:
                if ex_f:
                    mn = eff_mw = mw
                else:
                    mn = 1
                    hk = 0
                    for k_try in range(1, min(mw, n_it) + 1):
                        if pref_c[k_try] <= cb:
                            hk = k_try
                        else:
                            break
                    eff_mw = min(mw, hk)
                for _ in range(c):
                    bin_specs.append((mn, eff_mw, cb))
            if _try_constructive_pack(items_asc, bin_specs):
                return True
            return _exact_pack_bins(items_asc, bin_specs)

        def _build_bin_types(
            n_pre_nr: int, n_pre_r: int, n_post_nr: int, n_post_r: int,
            c_nr: int, c_r: int, exact_bins: tuple[tuple[int, int], ...] = (),
        ) -> list[tuple[int, int, int, bool]]:
            bt: list[tuple[int, int, int, bool]] = []
            if n_pre_nr > 0:
                bt.append((n_pre_nr, 3, c_nr, False))
            if n_pre_r > 0:
                bt.append((n_pre_r, 3, c_r, False))
            if n_post_nr > 0:
                bt.append((n_post_nr, 4, c_nr, False))
            if n_post_r > 0:
                bt.append((n_post_r, 4, c_r, False))
            for ec, cb in exact_bins:
                bt.append((1, ec, cb, True))
            return bt

        def _max_subset_sum_k_fast(
            sorted_items: list[int], k: int, cap: int
        ) -> tuple[int | None, list[int] | None]:
            n = len(sorted_items)
            if k < 0 or k > n or sum(sorted_items[:k]) > cap:
                return None, None
            if k == 0:
                return 0, list(sorted_items)
            if k == n:
                return sum(sorted_items), []
            if k == 1:
                for i in range(n - 1, -1, -1):
                    if sorted_items[i] <= cap:
                        return sorted_items[i], sorted_items[:i] + sorted_items[i + 1:]
                return None, None
            if k == 2:
                lo, hi = 0, n - 1
                best_s = -1
                best_pair = None
                while lo < hi:
                    s = sorted_items[lo] + sorted_items[hi]
                    if s <= cap:
                        if s > best_s:
                            best_s = s
                            best_pair = (lo, hi)
                        lo += 1
                    else:
                        hi -= 1
                if best_pair is None:
                    return None, None
                i0, i1 = best_pair
                return best_s, [sorted_items[i] for i in range(n) if i != i0 and i != i1]
            if k == 3:
                best_s = -1
                best_t = None
                for i in range(n - 2):
                    if sorted_items[i] + sorted_items[i + 1] + sorted_items[i + 2] > cap:
                        break
                    lo, hi = i + 1, n - 1
                    while lo < hi:
                        s = sorted_items[i] + sorted_items[lo] + sorted_items[hi]
                        if s <= cap:
                            if s > best_s:
                                best_s = s
                                best_t = (i, lo, hi)
                            lo += 1
                        else:
                            hi -= 1
                if best_t is None:
                    return None, None
                drop = set(best_t)
                return best_s, [sorted_items[i] for i in range(n) if i not in drop]
            # k == 4: exact 4-sum across full roster (no n <= 24 cap).
            best_s = -1
            best_q = None
            for i in range(n - 3):
                if sorted_items[i] + sorted_items[i + 1] + sorted_items[i + 2] + sorted_items[i + 3] > cap:
                    break
                if i > 0 and sorted_items[i] == sorted_items[i - 1]:
                    continue
                for j in range(i + 1, n - 2):
                    if sorted_items[i] + sorted_items[j] + sorted_items[j + 1] + sorted_items[j + 2] > cap:
                        break
                    if j > i + 1 and sorted_items[j] == sorted_items[j - 1]:
                        continue
                    lo, hi = j + 1, n - 1
                    while lo < hi:
                        s = sorted_items[i] + sorted_items[j] + sorted_items[lo] + sorted_items[hi]
                        if s <= cap:
                            if s > best_s:
                                best_s = s
                                best_q = (i, j, lo, hi)
                            lo += 1
                        else:
                            hi -= 1
            if best_q is None:
                return None, None
            drop = set(best_q)
            return best_s, [sorted_items[i] for i in range(n) if i not in drop]

        def _remove_multiset(items_asc: list[int], chosen_weights: tuple[int, ...]) -> list[int]:
            need: dict[int, int] = {}
            for w in chosen_weights:
                need[w] = need.get(w, 0) + 1
            rem: list[int] = []
            for w in items_asc:
                c = need.get(w, 0)
                if c > 0:
                    need[w] = c - 1
                else:
                    rem.append(w)
            return rem

        def _max_compatible_subset_k(
            items_asc: list[int], m_s: int, c_bin: int,
            rem_bin_types: list[tuple[int, int, int, bool]],
        ) -> int | None:
            n_it = len(items_asc)
            if m_s < 1 or m_s > n_it or c_bin < 0:
                return None
            if not _forced_subset_bounds_ok(items_asc, rem_bin_types + [(1, m_s, c_bin, True)]):
                return None
            if not rem_bin_types:
                s_all = sum(items_asc)
                return s_all if (n_it == m_s and s_all <= c_bin) else None
            # Fast path: unconstrained max-sum subset certifies the remaining bins directly.
            w_fast, rem_fast = _max_subset_sum_k_fast(items_asc, m_s, c_bin)
            if w_fast is None:
                return None
            if _certify_partition(rem_fast, rem_bin_types):
                return w_fast
            # Exact descending search over distinct-weight m_s-multisets in [min_w_abs..c_bin].
            rem_cap_b = sum(c * cb for c, _, cb, _ in rem_bin_types)
            min_w_abs = max(sum(items_asc[:m_s]), sum(items_asc) - rem_cap_b)
            if min_w_abs > c_bin:
                return None
            freq: dict[int, int] = {}
            for w in items_asc:
                freq[w] = freq.get(w, 0) + 1
            uniq = sorted(freq.items(), key=lambda kv: kv[0], reverse=True)
            u = len(uniq)
            weights_u = [kv[0] for kv in uniq]
            counts_u = [kv[1] for kv in uniq]

            def _valid_mult(idxs: tuple[int, ...]) -> bool:
                used_u: dict[int, int] = {}
                for ii in idxs:
                    nv = used_u.get(ii, 0) + 1
                    if nv > counts_u[ii]:
                        return False
                    used_u[ii] = nv
                return True

            if m_s == 1:
                for i0 in range(u):
                    w0 = weights_u[i0]
                    if w0 > c_bin:
                        continue
                    if w0 < min_w_abs:
                        break
                    if _certify_partition(_remove_multiset(items_asc, (w0,)), rem_bin_types):
                        return w0
                return None

            # Best-first max-heap over non-decreasing index tuples (i_0 <= ... <= i_{m_s-1}).
            # Seed the largest feasible last index for every prefix so zero tuples > c_bin enter the heap.
            heap: list[tuple[int, tuple[int, ...]]] = []

            def _first_ge_idx(lo_i: int, rem_cap: int) -> int:
                # Smallest idx in [lo_i..u-1] with weights_u[idx] <= rem_cap (weights_u is strictly descending).
                lo, hi = lo_i, u
                while lo < hi:
                    mid = (lo + hi) // 2
                    if weights_u[mid] <= rem_cap:
                        hi = mid
                    else:
                        lo = mid + 1
                return lo

            if m_s == 2:
                for i0 in range(u):
                    w0 = weights_u[i0]
                    if w0 + weights_u[-1] > c_bin:
                        continue
                    if w0 + w0 < min_w_abs:
                        break
                    i1 = _first_ge_idx(i0, c_bin - w0)
                    if i1 < u:
                        s2 = w0 + weights_u[i1]
                        if s2 >= min_w_abs:
                            heapq.heappush(heap, (-s2, (i0, i1)))
                while heap:
                    neg_s, tup = heapq.heappop(heap)
                    s_cur = -neg_s
                    if s_cur < min_w_abs:
                        break
                    i0, i1 = tup
                    if i1 + 1 < u:
                        ns = weights_u[i0] + weights_u[i1 + 1]
                        if ns >= min_w_abs:
                            heapq.heappush(heap, (-ns, (i0, i1 + 1)))
                    if _valid_mult(tup):
                        if _certify_partition(
                            _remove_multiset(items_asc, (weights_u[i0], weights_u[i1])),
                            rem_bin_types,
                        ):
                            return s_cur
                return None

            if m_s == 3:
                for i0 in range(u):
                    w0 = weights_u[i0]
                    if w0 + 2 * weights_u[-1] > c_bin:
                        continue
                    if 3 * w0 < min_w_abs:
                        break
                    for i1 in range(i0, u):
                        w01 = w0 + weights_u[i1]
                        if w01 + weights_u[-1] > c_bin:
                            continue
                        if w01 + weights_u[i1] < min_w_abs:
                            break
                        i2 = _first_ge_idx(i1, c_bin - w01)
                        if i2 < u:
                            s3 = w01 + weights_u[i2]
                            if s3 >= min_w_abs:
                                heapq.heappush(heap, (-s3, (i0, i1, i2)))
                while heap:
                    neg_s, tup = heapq.heappop(heap)
                    s_cur = -neg_s
                    if s_cur < min_w_abs:
                        break
                    i0, i1, i2 = tup
                    if i2 + 1 < u:
                        ns = weights_u[i0] + weights_u[i1] + weights_u[i2 + 1]
                        if ns >= min_w_abs:
                            heapq.heappush(heap, (-ns, (i0, i1, i2 + 1)))
                    if _valid_mult(tup):
                        if _certify_partition(
                            _remove_multiset(items_asc, (weights_u[i0], weights_u[i1], weights_u[i2])),
                            rem_bin_types,
                        ):
                            return s_cur
                return None

            # m_s == 4
            for i0 in range(u):
                w0 = weights_u[i0]
                if w0 + 3 * weights_u[-1] > c_bin:
                    continue
                if 4 * w0 < min_w_abs:
                    break
                for i1 in range(i0, u):
                    w01 = w0 + weights_u[i1]
                    if w01 + 2 * weights_u[-1] > c_bin:
                        continue
                    if w01 + 2 * weights_u[i1] < min_w_abs:
                        break
                    for i2 in range(i1, u):
                        w012 = w01 + weights_u[i2]
                        if w012 + weights_u[-1] > c_bin:
                            continue
                        if w012 + weights_u[i2] < min_w_abs:
                            break
                        i3 = _first_ge_idx(i2, c_bin - w012)
                        if i3 < u:
                            s4 = w012 + weights_u[i3]
                            if s4 >= min_w_abs:
                                heapq.heappush(heap, (-s4, (i0, i1, i2, i3)))
            while heap:
                neg_s, tup = heapq.heappop(heap)
                s_cur = -neg_s
                if s_cur < min_w_abs:
                    break
                i0, i1, i2, i3 = tup
                if i3 + 1 < u:
                    ns = weights_u[i0] + weights_u[i1] + weights_u[i2] + weights_u[i3 + 1]
                    if ns >= min_w_abs:
                        heapq.heappush(heap, (-ns, (i0, i1, i2, i3 + 1)))
                if _valid_mult(tup):
                    if _certify_partition(
                        _remove_multiset(items_asc, (weights_u[i0], weights_u[i1], weights_u[i2], weights_u[i3])),
                        rem_bin_types,
                    ):
                        return s_cur
            return None

        def _extra_block_min_cost(
            items_asc: list[int], n_pre: int, n_post: int, r_pre: int, r_post: int, ex_h: bool, ex_k: bool
        ) -> int | None:
            m_tot = n_pre + n_post
            n_it = len(items_asc)
            if m_tot == 0:
                return 0 if (n_it == 0 and r_pre == 0 and r_post == 0 and not ex_h and not ex_k) else None
            if n_it < m_tot or r_pre < 0 or r_pre > n_pre or r_post < 0 or r_post > n_post:
                return None
            c_nr = max_tick_b - ell_base
            c_r = c_nr - RECENSUS_EXTRA_PASS1_MIN_B
            n_pre_nr, n_post_nr = n_pre - r_pre, n_post - r_post
            w_tot = sum(items_asc)
            r_tot = r_pre + r_post
            if not ex_h and not ex_k:
                bt = _build_bin_types(n_pre_nr, r_pre, n_post_nr, r_post, c_nr, c_r)
                if _certify_partition(items_asc, bt):
                    return m_tot * ell_base + w_tot + r_tot * RECENSUS_EXTRA_PASS1_MIN_B
                return None
            slot_types = [
                (False, False, n_pre_nr, 3),
                (False, True, r_pre, 3),
                (True, False, n_post_nr, 4),
                (True, True, r_post, 4),
            ]
            best_c = None
            base_c4 = [n_pre_nr, r_pre, n_post_nr, r_post]

            def _dec_counts(t_idx: int, counts4: list[int]) -> list[int]:
                nc = list(counts4)
                nc[t_idx] -= 1
                return nc

            for ti, (_, is_r, cnt_t, cap_w) in enumerate(slot_types):
                if cnt_t <= 0:
                    continue
                if ex_h and max_tick_b > (tick_retry_acc_max_b if is_r else tick_single_pass_max_b):
                    continue
                rem_c4 = _dec_counts(ti, base_c4)
                rem_bt = _build_bin_types(rem_c4[0], rem_c4[1], rem_c4[2], rem_c4[3], c_nr, c_r)
                max_m = min(cap_w, n_it - (m_tot - 1))
                for m_s in range(1, max_m + 1):
                    k_ex_b = max(0, (max_pids - 1) - m_s) * _pid_ex_b if ex_k else 0
                    c_bin = (c_r if is_r else c_nr) - k_ex_b
                    if c_bin < 0:
                        continue
                    if ex_h:
                        for in_h, out_h in _metric_subsets:
                            c_bin_eff = c_bin - in_h
                            if c_bin_eff < 0:
                                continue
                            w_abs = _max_compatible_subset_k(items_asc, m_s, c_bin_eff, rem_bt)
                            if w_abs is None:
                                continue
                            val = (
                                max_tick_b + (m_tot - 1) * ell_base + (w_tot - w_abs)
                                + (r_tot - (1 if is_r else 0)) * RECENSUS_EXTRA_PASS1_MIN_B + out_h
                            )
                            if best_c is None or val < best_c:
                                best_c = val
                    else:
                        if not _certify_partition(items_asc, rem_bt + [(1, m_s, c_bin, True)]):
                            continue
                        val = m_tot * ell_base + w_tot + r_tot * RECENSUS_EXTRA_PASS1_MIN_B + k_ex_b
                        if best_c is None or val < best_c:
                            best_c = val

            if ex_h and ex_k and m_tot >= 2:
                for ti_h, (_, is_rh, cnt_h, cap_wh) in enumerate(slot_types):
                    if cnt_h <= 0 or max_tick_b > (tick_retry_acc_max_b if is_rh else tick_single_pass_max_b):
                        continue
                    c4_after_h = _dec_counts(ti_h, base_c4)
                    c_h = c_r if is_rh else c_nr
                    for ti_k, (_, is_rk, _, cap_wk) in enumerate(slot_types):
                        if c4_after_h[ti_k] <= 0:
                            continue
                        rem_c4 = _dec_counts(ti_k, c4_after_h)
                        rem_bt_base = _build_bin_types(rem_c4[0], rem_c4[1], rem_c4[2], rem_c4[3], c_nr, c_r)
                        for m_h in range(1, min(cap_wh, n_it - (m_tot - 1)) + 1):
                            for m_k in range(1, min(cap_wk, n_it - m_h - (m_tot - 2)) + 1):
                                k_ex_b = max(0, (max_pids - 1) - m_k) * _pid_ex_b
                                c_k = (c_r if is_rk else c_nr) - k_ex_b
                                if c_k < 0:
                                    continue
                                for in_h, out_h in _metric_subsets:
                                    c_h_eff = c_h - in_h
                                    if c_h_eff < 0:
                                        continue
                                    w_abs = _max_compatible_subset_k(
                                        items_asc, m_h, c_h_eff, rem_bt_base + [(1, m_k, c_k, True)]
                                    )
                                    if w_abs is None:
                                        continue
                                    val = (
                                        max_tick_b + (m_tot - 1) * ell_base + (w_tot - w_abs)
                                        + (r_tot - (1 if is_rh else 0)) * RECENSUS_EXTRA_PASS1_MIN_B + k_ex_b + out_h
                                    )
                                    if best_c is None or val < best_c:
                                        best_c = val
            return best_c

        _chain_cache: dict[tuple, dict[tuple[int, int, int], int]] = {}

        def _eval_ctrl_chain(
            segments: list[tuple], r_target: int, h_init: int, k_init: int, want_h: bool, want_k: bool
        ) -> dict[tuple[int, int, int], int]:
            ck_c = (tuple(segments), r_target, h_init, k_init, want_h, want_k)
            if ck_c in _chain_cache:
                return _chain_cache[ck_c]
            n_seg = len(segments)
            seg_max_r = []
            for seg in segments:
                if seg[0] == 'single':
                    seg_max_r.append(1)
                elif seg[0] == 'bare':
                    seg_max_r.append(seg[1])
                else:
                    seg_max_r.append(seg[2])
            suf_max_r = [0] * (n_seg + 1)
            for idx_s in range(n_seg - 1, -1, -1):
                suf_max_r[idx_s] = suf_max_r[idx_s + 1] + seg_max_r[idx_s]
            dp: dict[tuple[int, int, int, int], int] = {(0, h_init, k_init, 0): 0}
            for idx_s, seg in enumerate(segments):
                kind = seg[0]
                rem_after_max = suf_max_r[idx_s + 1]
                ndp: dict[tuple[int, int, int, int], int] = {}
                for (ci, hd, kd, ru), cur_cost in dp.items():
                    rem_r = r_target - ru
                    lo_r = max(0, rem_r - rem_after_max)
                    hi_r = min(seg_max_r[idx_s], rem_r)
                    if lo_r > hi_r:
                        continue
                    h_choices = (0, 1) if (want_h and hd == 0) else (0,)
                    k_choices = (0, 1) if (want_k and kd == 0) else (0,)
                    if kind == 'single':
                        _, base_b, priced_c = seg
                        for rr in range(lo_r, hi_r + 1):
                            for co in (0, 1):
                                for dh in h_choices:
                                    for dk in k_choices:
                                        sc = _s_single_cost(base_b, priced_c, ci, co, rr, dh == 1, dk == 1)
                                        if sc is None:
                                            continue
                                        nk = (co, hd | dh, kd | dk, ru + rr)
                                        nv = cur_cost + sc
                                        if nk not in ndp or nv < ndp[nk]:
                                            ndp[nk] = nv
                    elif kind == 'bare':
                        _, length = seg
                        for co in (0, 1):
                            if hi_r - lo_r <= 32 or r_target <= 32:
                                r_iter = range(lo_r, hi_r + 1)
                            else:
                                rm_b = _s_run_bare_rmax(length, ell_base, ci, co)
                                r_pts = {
                                    lo_r, lo_r + 1, hi_r - 1, hi_r,
                                    0, 1, 2, rm_b - 1, rm_b, rm_b + 1,
                                    rem_r - 2, rem_r - 1, rem_r,
                                }
                                r_iter = sorted(x for x in r_pts if lo_r <= x <= hi_r)
                            for rr in r_iter:
                                for dh in h_choices:
                                    for dk in k_choices:
                                        zc = _s_zone_cost(length, ell_base, ci, co, rr, dh == 1, dk == 1)
                                        if zc is None:
                                            continue
                                        nk = (co, hd | dh, kd | dk, ru + rr)
                                        nv = cur_cost + zc
                                        if nk not in ndp or nv < ndp[nk]:
                                            ndp[nk] = nv
                    else:
                        _, ne, nb, r_ex, pin_end_ex = seg
                        for co in (0, 1):
                            if hi_r - lo_r <= 32 or r_target <= 32:
                                r_iter = range(lo_r, hi_r + 1)
                            else:
                                r_pts = {
                                    lo_r, lo_r + 1, hi_r - 1, hi_r,
                                    0, 1, 2, nb - 2, nb - 1, nb,
                                    ne - r_ex - 1, ne - r_ex, ne - r_ex + 1,
                                    rem_r - 2, rem_r - 1, rem_r,
                                }
                                r_iter = sorted(x for x in r_pts if lo_r <= x <= hi_r)
                            for rr in r_iter:
                                for dh in h_choices:
                                    for dk in k_choices:
                                        mc = _mixed_seg_cost(ne, nb, r_ex, pin_end_ex, ci, co, rr, dh == 1, dk == 1)
                                        if mc is None:
                                            continue
                                        nk = (co, hd | dh, kd | dk, ru + rr)
                                        nv = cur_cost + mc
                                        if nk not in ndp or nv < ndp[nk]:
                                            ndp[nk] = nv
                dp = ndp
                if not dp:
                    _chain_cache[ck_c] = {}
                    return {}
            out: dict[tuple[int, int, int], int] = {}
            for (co, hd, kd, ru), val in dp.items():
                if ru == r_target:
                    key = (co, hd, kd)
                    if key not in out or val < out[key]:
                        out[key] = val
            _chain_cache[ck_c] = out
            return out

        def _combine_with_partials(
            h_res: dict[tuple[int, int, int], int],
            fixed_h_b: int,
            r_acc: int,
            r_part: int,
            tracker: dict,
        ) -> bool:
            # Coupled combiner: each feasible terminal-loss partial-tail mode pairs its exact (min_p, max_p, part_h_ceil)
            # on the same history as accepted retries, H, K, child state, and whole-field metric placement.
            acc_h_max = tick_retry_acc_max_b if r_acc > 0 else tick_single_pass_max_b
            acc_live_max = (
                (acc_ticks - r_acc) * min(max_tick_b, tick_single_pass_max_b)
                + r_acc * min(max_tick_b, tick_retry_acc_max_b)
            )
            for (c_a_out, h_done, k_done), h_acc_b in h_res.items():
                modes = _partial_tail_modes(c_a_out, r_part, h_done == 0, k_done == 0)
                for min_p, max_p, part_h_ceil in modes:
                    split_h_max = max(acc_h_max, part_h_ceil)
                    if tracker['max_h_ceil'] is None or split_h_max > tracker['max_h_ceil']:
                        tracker['max_h_ceil'] = split_h_max
                    if max_tick_b > split_h_max:
                        continue
                    h_live = fixed_h_b + h_acc_b + min_p
                    if h_live - _metric_cur_extra_b > live_pool_max_b:
                        continue
                    split_obs_max = _obs_upper_bound(acc_live_max + max_p)
                    if tracker['max_obs_ub'] is None or split_obs_max > tracker['max_obs_ub']:
                        tracker['max_obs_ub'] = split_obs_max
                    split_min_obs = s_min_b + f_min_b + h_live
                    if tracker['min_obs_lb'] is None or split_min_obs < tracker['min_obs_lb']:
                        tracker['min_obs_lb'] = split_min_obs
                    if split_min_obs <= obs_bytes <= split_obs_max:
                        return True
            return False

        def _canon_pts(lo: int, hi: int, extra_pts=()) -> list[int]:
            if lo > hi:
                return []
            if hi - lo <= 32:
                return list(range(lo, hi + 1))
            pts = {lo, lo + 1, hi - 1, hi, 0, 1}
            pts.update(extra_pts)
            return sorted(x for x in pts if lo <= x <= hi)

        tracker = {
            'surviving_encl': 0,
            'min_encl': None,
            'min_floor': None,
            'max_h_ceil': None,
            'max_obs_ub': None,
            'min_obs_lb': None,
        }
        any_valid_split = False

        # Early split-ceiling filter before layout enumeration (prevents huge-A scans when max_tick_b exceeds all feasible splits).
        _early_r_lo = max(0, recensus_c - max_part_r)
        _early_r_hi = min(recensus_c, acc_ticks - 1)
        _any_h_ceil_ok = False
        for _ra in range(_early_r_lo, _early_r_hi + 1):
            _sh = _split_h_ceiling_only(_ra, recensus_c - _ra, c_a_out=1)
            if tracker['max_h_ceil'] is None or _sh > tracker['max_h_ceil']:
                tracker['max_h_ceil'] = _sh
            if max_tick_b <= _sh:
                _any_h_ceil_ok = True
        # Early unconditional byte-floor filter (H replaces at most one accepted tick, so live >= (A - 1)*ell_base + H).
        _triv_obs_lb = s_min_b + f_min_b + (acc_ticks - 1) * ell_base + max_tick_b
        if obs_bytes < _triv_obs_lb:
            tracker['min_obs_lb'] = _triv_obs_lb
            _any_h_ceil_ok = False
        _ex_block_cache: dict[tuple[int, int, int, int, bool, bool], int | None] = {}

        def _extra_block_cached(
            items_asc: list[int], n_pre: int, n_post: int, r_pre: int, r_post: int, ex_h: bool, ex_k: bool
        ) -> int | None:
            ck = (n_pre, n_post, r_pre, r_post, ex_h, ex_k)
            if ck not in _ex_block_cache:
                _ex_block_cache[ck] = _extra_block_min_cost(items_asc, n_pre, n_post, r_pre, r_post, ex_h, ex_k)
            return _ex_block_cache[ck]

        if expected_profile.name == 'candidate_root':
            four_lens = [len(w.encode('utf-8')) for w in four_names]
            q_four = _controller_witness_tick_floor_b(four_lens)
            w_google = _controller_witness_tick_floor_b([len(GOOGLE_SERIAL_BASENAME.encode('utf-8'))]) - ell_base
            w_google_eff = w_google + (last_live_metrics_extra_b if google_ns == last_live_ns else 0)
            q_google = ell_base + w_google_eff
            has_L = (last_par_ns > four_ns)
            has_T = (last_live_ns > google_ns)
            q_tail = ell_base + last_live_metrics_extra_b
            extra_count = seen_wc - 5
            if extra_count > 0:
                if expected_enrolled_workers is not None:
                    rem_lens = sorted(
                        len(w.encode('utf-8'))
                        for w in (expected_enrolled_workers - {GOOGLE_SERIAL_BASENAME} - set(four_names))
                    )
                    extra_lens = rem_lens[:extra_count]
                else:
                    extra_lens = [1] * extra_count
                extra_items = [MIN_PROC_STAT_B + WORKER_ARGV_FIXED_B + nlen + 2 for nlen in extra_lens]
            elif has_L:
                # When seen_wc == 5, any repeated parallel worker at L > F4 must belong to four_names.
                min_four_b = min(four_lens)
                extra_items = [MIN_PROC_STAT_B + WORKER_ARGV_FIXED_B + min_four_b + 2]
            else:
                extra_items = []
            extra_cnt_eff = len(extra_items)
            w_extra_tot = sum(extra_items)

            cap_FL = (last_par_ns - four_ns) // CONTINUATION_POLL_MIN_NS if has_L else 0
            cap_LG = max(0, (google_ns - last_par_ns) // CONTINUATION_POLL_MIN_NS - 1)
            cap_GT = max(0, (last_live_ns - google_ns) // CONTINUATION_POLL_MIN_NS - 1) if has_T else 0
            free_slots_total = acc_ticks - 2 - (1 if has_T else 0)

            min_witness_floor = max(q_four, q_google, q_tail if has_T else 0, (ell_base + extra_items[-1]) if extra_items else 0)
            tracker['min_floor'] = min_witness_floor

            k_pre_min = pre_needed_from_gaps
            k_pre_struct_max = min(acc_ticks - len(distinct_live_ns), k_pre_origin_max)
            if enclosing_launch_ns is not None:
                rem_encl_ns = enclosing_launch_ns - disc_lb_ns - (exit_ns - earliest_live_ns)
                k_pre_encl_max = (rem_encl_ns // CONTINUATION_POLL_MIN_NS) if rem_encl_ns >= 0 else -1
                br_min_encl = max(
                    wait_floor_ns,
                    prefix_plus_tail_ns,
                    disc_lb_ns + k_pre_min * CONTINUATION_POLL_MIN_NS + (exit_ns - earliest_live_ns),
                )
                tracker['min_encl'] = br_min_encl
                if enclosing_launch_ns < br_min_encl:
                    k_pre_max = -1
                else:
                    k_pre_max = min(k_pre_struct_max, k_pre_encl_max)
            else:
                k_pre_max = k_pre_struct_max

            if k_pre_min <= k_pre_max:
                tracker['surviving_encl'] = 1
            if _any_h_ceil_ok and max_tick_b >= min_witness_floor and k_pre_min <= k_pre_max:
                c_nr_avail = max_tick_b - ell_base
                hk_nr = 0
                s_tmp = 0
                for idx_k, w in enumerate(extra_items[:4], 1):
                    s_tmp += w
                    if s_tmp <= c_nr_avail:
                        hk_nr = idx_k
                max_pre_w = min(3, hk_nr)
                max_post_w = min(4, hk_nr)

                k_pre_extra_pts = ()
                if extra_cnt_eff > 0 and max_pre_w > 0:
                    min_ex_pre = max(0, (extra_cnt_eff - cap_FL * max_post_w + max_pre_w - 1) // max_pre_w)
                    k_pre_extra_pts = (min_ex_pre, min_ex_pre + 1, extra_cnt_eff, extra_cnt_eff + 1)
                k_pre_cands = _canon_pts(k_pre_min, k_pre_max, k_pre_extra_pts)
                if extra_count > 0:
                    # Try k_pre values with largest available extra-bin capacity first so slack-rich valid layouts hit early.
                    k_pre_cands.sort(
                        key=lambda kp: (
                            min(kp, extra_cnt_eff) + min(max(0, free_slots_total - kp), cap_FL, extra_cnt_eff),
                            min(max(0, free_slots_total - kp), cap_FL),
                        ),
                        reverse=True,
                    )
                for k_pre in k_pre_cands:
                    post_free = free_slots_total - k_pre
                    if post_free < (1 if has_L else 0) or post_free > cap_FL + cap_LG + cap_GT:
                        continue
                    max_n_post = min(post_free, cap_FL, extra_cnt_eff) if extra_cnt_eff > 0 else 0
                    min_n_post = 1 if has_L else 0
                    if extra_count == 0:
                        np_pairs = [(0, 1 if has_L else 0)]
                    else:
                        if max_pre_w == 0 and max_post_w == 0:
                            continue
                        np_pairs = []
                        for n_post_ex in range(max_n_post, min_n_post - 1, -1):
                            rem_w_need = max(0, extra_cnt_eff - n_post_ex * max_post_w)
                            if rem_w_need > 0 and max_pre_w == 0:
                                continue
                            lo_pre_ex = (rem_w_need + max_pre_w - 1) // max_pre_w if rem_w_need > 0 else 0
                            hi_pre_ex = min(k_pre, extra_cnt_eff - n_post_ex)
                            if lo_pre_ex > hi_pre_ex:
                                continue
                            for n_pre_ex in range(hi_pre_ex, lo_pre_ex - 1, -1):
                                m_ex = n_pre_ex + n_post_ex
                                if m_ex <= 0 or m_ex > extra_cnt_eff:
                                    continue
                                if n_pre_ex * max_pre_w + n_post_ex * max_post_w < extra_cnt_eff:
                                    continue
                                if w_extra_tot > m_ex * c_nr_avail:
                                    continue
                                if not _forced_subset_bounds_ok(
                                    extra_items, _build_bin_types(n_pre_ex, 0, n_post_ex, 0, c_nr_avail, c_nr_avail)
                                ):
                                    continue
                                np_pairs.append((n_pre_ex, n_post_ex))
                        # Order descending by total extra bins (n_pre_ex + n_post_ex) so valid receipts certify first.
                        np_pairs.sort(key=lambda pr: (pr[0] + pr[1], pr[1]), reverse=True)
                    for n_pre_ex, n_post_ex in np_pairs:
                        if extra_count > 0 and _extra_block_cached(extra_items, n_pre_ex, n_post_ex, 0, 0, False, False) is None:
                            continue
                        f_pre = k_pre - n_pre_ex
                        f_post_tot = post_free - n_post_ex
                        m_ex = n_pre_ex + n_post_ex
                        max_r_pre_ex = n_pre_ex - (1 if (n_pre_ex > 0 and f_pre == 0) else 0)
                        max_r_post_ex = n_post_ex
                        max_r_ex_h = (
                            (m_ex * c_nr_avail - w_extra_tot) // RECENSUS_EXTRA_PASS1_MIN_B
                            if m_ex * c_nr_avail >= w_extra_tot else -1
                        )
                        non_ex_r_cap = f_pre + f_post_tot + 2 + (1 if has_T else 0)
                        min_r_ex_needed = max(0, recensus_c - max_part_r - non_ex_r_cap)
                        max_r_ex_tot = min(recensus_c, max_r_pre_ex + max_r_post_ex, max_r_ex_h)
                        if min_r_ex_needed > max_r_ex_tot:
                            continue
                        # Exhaustive reachable interior retry enumeration across all (r_pre_ex, r_post_ex) pairs.
                        valid_r_ex_pairs = []
                        for r_ex_tot in range(min_r_ex_needed, max_r_ex_tot + 1):
                            lo_r_pre = max(0, r_ex_tot - max_r_post_ex)
                            hi_r_pre = min(max_r_pre_ex, r_ex_tot)
                            for r_pre_ex in range(lo_r_pre, hi_r_pre + 1):
                                r_post_ex = r_ex_tot - r_pre_ex
                                if _extra_block_cached(extra_items, n_pre_ex, n_post_ex, r_pre_ex, r_post_ex, False, False) is not None:
                                    valid_r_ex_pairs.append((r_pre_ex, r_post_ex))
                        if not valid_r_ex_pairs:
                            continue
                        max_f_FL = min(f_post_tot, cap_FL - n_post_ex)
                        lo_f_FL = max(0, f_post_tot - cap_LG - cap_GT)
                        f_FL_cands = [lo_f_FL] if (recensus_c == 0 and lo_f_FL <= max_f_FL) else _canon_pts(lo_f_FL, max_f_FL)
                        for f_FL in f_FL_cands:
                            rem_f_LG_GT = f_post_tot - f_FL
                            lo_f_LG = max(0, rem_f_LG_GT - cap_GT)
                            hi_f_LG = min(rem_f_LG_GT, cap_LG)
                            f_LG_cands = [lo_f_LG] if (recensus_c == 0 and lo_f_LG <= hi_f_LG) else _canon_pts(lo_f_LG, hi_f_LG)
                            for f_LG in f_LG_cands:
                                f_GT = rem_f_LG_GT - f_LG
                                for r_pre_ex, r_post_ex in valid_r_ex_pairs:
                                    r_ex_tot = r_pre_ex + r_post_ex
                                    segs = []
                                    if k_pre > 0:
                                        if n_pre_ex > 0:
                                            segs.append(('mixed', n_pre_ex, f_pre, r_pre_ex, False))
                                        else:
                                            segs.append(('bare', f_pre))
                                    segs.append(('single', q_four, 4))
                                    if n_post_ex + f_FL > 0:
                                        if n_post_ex > 0:
                                            segs.append(('mixed', n_post_ex, f_FL, r_post_ex, has_L))
                                        else:
                                            segs.append(('bare', f_FL))
                                    if f_LG > 0:
                                        segs.append(('bare', f_LG))
                                    segs.append(('single', q_google, 1))
                                    if f_GT > 0:
                                        segs.append(('bare', f_GT))
                                    if has_T:
                                        segs.append(('single', q_tail, 0))

                                    r_acc_min = max(r_ex_tot, recensus_c - max_part_r)
                                    r_acc_max = min(recensus_c, r_ex_tot + non_ex_r_cap, acc_ticks - 1)
                                    for r_acc in range(r_acc_min, r_acc_max + 1):
                                        r_non_ex = r_acc - r_ex_tot
                                        r_part = recensus_c - r_acc
                                        sh_hi = _split_h_ceiling_only(r_acc, r_part, c_a_out=1)
                                        if tracker['max_h_ceil'] is None or sh_hi > tracker['max_h_ceil']:
                                            tracker['max_h_ceil'] = sh_hi
                                        if max_tick_b > sh_hi:
                                            continue
                                        ex_modes = [(0, 0)]
                                        if m_ex > 0:
                                            ex_modes.extend([(1, 0), (0, 1), (1, 1)])
                                        for ex_h_i, ex_k_i in ex_modes:
                                            ex_h_cost = _extra_block_cached(
                                                extra_items, n_pre_ex, n_post_ex, r_pre_ex, r_post_ex,
                                                ex_h_i == 1, ex_k_i == 1,
                                            )
                                            if ex_h_cost is None:
                                                continue
                                            h_res = _eval_ctrl_chain(segs, r_non_ex, ex_h_i, ex_k_i, True, True)
                                            if not h_res:
                                                continue
                                            if _combine_with_partials(
                                                h_res, ex_h_cost, r_acc, r_part, tracker
                                            ):
                                                any_valid_split = True
                                                break
                                        if any_valid_split:
                                            break
                                    if any_valid_split:
                                        break
                                if any_valid_split:
                                    break
                            if any_valid_split:
                                break
                        if any_valid_split:
                            break
                    if any_valid_split:
                        break

        elif expected_profile.name == 'control_c1':
            c1_wlen = len('test_c1_worker_1.py')
            has_L = (last_par_ns > four_ns)
            has_T = (last_live_ns > last_par_ns)
            q_f4 = _controller_witness_tick_floor_b([c1_wlen] * 4) + (last_live_metrics_extra_b if (not has_L and not has_T) else 0)
            q_L = _controller_witness_tick_floor_b([c1_wlen]) + (last_live_metrics_extra_b if (has_L and not has_T) else 0)
            q_tail = ell_base + last_live_metrics_extra_b
            min_witness_floor = max(q_f4, q_L if has_L else 0, q_tail if has_T else 0)
            tracker['min_floor'] = min_witness_floor

            cap_FL = max(0, (last_par_ns - four_ns) // CONTINUATION_POLL_MIN_NS - 1) if has_L else 0
            cap_LT = max(0, (last_live_ns - last_par_ns) // CONTINUATION_POLL_MIN_NS - 1) if has_T else 0
            n_c1_fill = acc_ticks - 1 - (1 if has_L else 0) - (1 if has_T else 0)
            k_pre_min = pre_needed_from_gaps
            k_pre_struct_max = min(n_c1_fill, k_pre_origin_max)
            if enclosing_launch_ns is not None:
                rem_encl_ns = enclosing_launch_ns - disc_lb_ns - (exit_ns - earliest_live_ns)
                k_pre_encl_max = (rem_encl_ns // CONTINUATION_POLL_MIN_NS) if rem_encl_ns >= 0 else -1
                br_min_encl = max(
                    wait_floor_ns, prefix_plus_tail_ns,
                    disc_lb_ns + k_pre_min * CONTINUATION_POLL_MIN_NS + (exit_ns - earliest_live_ns),
                )
                tracker['min_encl'] = br_min_encl
                k_pre_max = -1 if enclosing_launch_ns < br_min_encl else min(k_pre_struct_max, k_pre_encl_max)
            else:
                k_pre_max = k_pre_struct_max

            if k_pre_min <= k_pre_max:
                tracker['surviving_encl'] = 1
            if _any_h_ceil_ok and max_tick_b >= min_witness_floor and k_pre_min <= k_pre_max:
                for k_pre in _canon_pts(k_pre_min, k_pre_max):
                    f_after = n_c1_fill - k_pre
                    if f_after < 0 or f_after > cap_FL + cap_LT:
                        continue
                    lo_m1 = max(0, f_after - cap_LT)
                    hi_m1 = min(f_after, cap_FL)
                    for m1 in _canon_pts(lo_m1, hi_m1):
                        m2 = f_after - m1
                        segs = []
                        if k_pre > 0:
                            segs.append(('bare', k_pre))
                        segs.append(('single', q_f4, 4))
                        if m1 > 0:
                            segs.append(('bare', m1))
                        if has_L:
                            segs.append(('single', q_L, 1))
                        if m2 > 0:
                            segs.append(('bare', m2))
                        if has_T:
                            segs.append(('single', q_tail, 0))
                        r_acc_min = max(0, recensus_c - max_part_r)
                        r_acc_max = min(recensus_c, acc_ticks - 1)
                        for r_acc in range(r_acc_min, r_acc_max + 1):
                            r_part = recensus_c - r_acc
                            sh_hi = _split_h_ceiling_only(r_acc, r_part, c_a_out=1)
                            if tracker['max_h_ceil'] is None or sh_hi > tracker['max_h_ceil']:
                                tracker['max_h_ceil'] = sh_hi
                            if max_tick_b > sh_hi:
                                continue
                            h_res = _eval_ctrl_chain(segs, r_acc, 0, 0, True, True)
                            if not h_res:
                                continue
                            if _combine_with_partials(h_res, 0, r_acc, r_part, tracker):
                                any_valid_split = True
                                break
                        if any_valid_split:
                            break
                    if any_valid_split:
                        break

        else:
            # control_c2
            c2_wlen = len('test_c2_worker_a.py')
            has_T = (last_live_ns > google_ns)
            q_google = _controller_witness_tick_floor_b([len(GOOGLE_SERIAL_BASENAME.encode('utf-8'))]) + (0 if has_T else last_live_metrics_extra_b)
            q_tail = ell_base + last_live_metrics_extra_b
            q_a_orig = _controller_witness_tick_floor_b([c2_wlen] * peak_par)
            q_w1 = _controller_witness_tick_floor_b([c2_wlen])
            q_orph = _controller_witness_tick_floor_b([], orphan_count=1)
            q_ol = _controller_witness_tick_floor_b([c2_wlen], orphan_count=1)

            if orphan_ns == last_par_ns:
                c2_layouts = [((q_a_orig, peak_par), [(q_ol, 2), (q_google, 1)])]
                gap_caps = [max(0, (google_ns - orphan_ns) // CONTINUATION_POLL_MIN_NS - 1)]
            elif orphan_ns < last_par_ns:
                c2_layouts = [((q_a_orig, peak_par), [(q_orph, 1), (q_w1, 1), (q_google, 1)])]
                gap_caps = [
                    max(0, (last_par_ns - orphan_ns) // CONTINUATION_POLL_MIN_NS - 1),
                    max(0, (google_ns - last_par_ns) // CONTINUATION_POLL_MIN_NS - 1),
                ]
            elif peak_par == 1 and seen_wc == 3:
                c2_layouts = [((q_w1, 1), [(q_w1, 1), (q_orph, 1), (q_google, 1)])]
                gap_caps = [
                    max(0, (orphan_ns - last_par_ns) // CONTINUATION_POLL_MIN_NS - 1),
                    max(0, (google_ns - orphan_ns) // CONTINUATION_POLL_MIN_NS - 1),
                ]
            elif peak_par == 2 and seen_wc == 3:
                # Both valid O > L timelines when 2 workers overlapped:
                # (1) Worker A + Worker B both still alive at L, OR
                # (2) Worker A + Worker B seen strictly before L, and one worker alone at L.
                c2_layouts = [
                    (None, [(q_a_orig, peak_par), (q_orph, 1), (q_google, 1)]),
                    ((q_a_orig, peak_par), [(q_w1, 1), (q_orph, 1), (q_google, 1)]),
                ]
                gap_caps = [
                    max(0, (orphan_ns - last_par_ns) // CONTINUATION_POLL_MIN_NS - 1),
                    max(0, (google_ns - orphan_ns) // CONTINUATION_POLL_MIN_NS - 1),
                ]
            else:
                c2_layouts = [(None, [(q_a_orig, peak_par), (q_orph, 1), (q_google, 1)])]
                gap_caps = [
                    max(0, (orphan_ns - last_par_ns) // CONTINUATION_POLL_MIN_NS - 1),
                    max(0, (google_ns - orphan_ns) // CONTINUATION_POLL_MIN_NS - 1),
                ]
            if has_T:
                c2_layouts = [(pw, pe + [(q_tail, 0)]) for pw, pe in c2_layouts]
                gap_caps.append(max(0, (last_live_ns - google_ns) // CONTINUATION_POLL_MIN_NS - 1))

            tot_post_cap = sum(gap_caps)

            def _gen_gap_splits(total_f: int, caps: list[int]) -> list[tuple[int, ...]]:
                if not caps:
                    return [()] if total_f == 0 else []
                if len(caps) == 1:
                    return [(total_f,)] if 0 <= total_f <= caps[0] else []
                rem_cap = sum(caps[1:])
                lo_0 = max(0, total_f - rem_cap)
                hi_0 = min(total_f, caps[0])
                res = []
                for v0 in _canon_pts(lo_0, hi_0):
                    for tail_sp in _gen_gap_splits(total_f - v0, caps[1:]):
                        res.append((v0,) + tail_sp)
                return res

            for pre_worker, post_events in c2_layouts:
                base_c2_pre = 1 if pre_worker is not None else 0
                n_c2_fill = acc_ticks - base_c2_pre - len(post_events)
                if n_c2_fill < 0:
                    continue
                min_witness_floor = max([q for q, _ in post_events] + ([pre_worker[0]] if pre_worker is not None else []))
                if tracker['min_floor'] is None or min_witness_floor < tracker['min_floor']:
                    tracker['min_floor'] = min_witness_floor

                k_pre_min = max(base_c2_pre, pre_needed_from_gaps)
                k_pre_struct_max = min(base_c2_pre + n_c2_fill, k_pre_origin_max)
                if enclosing_launch_ns is not None:
                    rem_encl_ns = enclosing_launch_ns - disc_lb_ns - (exit_ns - earliest_live_ns)
                    k_pre_encl_max = (rem_encl_ns // CONTINUATION_POLL_MIN_NS) if rem_encl_ns >= 0 else -1
                    br_min_encl = max(
                        wait_floor_ns, prefix_plus_tail_ns,
                        disc_lb_ns + k_pre_min * CONTINUATION_POLL_MIN_NS + (exit_ns - earliest_live_ns),
                        C2_FIXED_WORKLOAD_MIN_NS,
                    )
                    if tracker['min_encl'] is None or br_min_encl < tracker['min_encl']:
                        tracker['min_encl'] = br_min_encl
                    k_pre_max = -1 if enclosing_launch_ns < br_min_encl else min(k_pre_struct_max, k_pre_encl_max)
                else:
                    k_pre_max = k_pre_struct_max

                if k_pre_min <= k_pre_max:
                    tracker['surviving_encl'] = 1
                if not (_any_h_ceil_ok and max_tick_b >= min_witness_floor and k_pre_min <= k_pre_max):
                    continue
                for k_pre in _canon_pts(k_pre_min, k_pre_max):
                    f_pre_tot = k_pre - base_c2_pre
                    f_after = n_c2_fill - f_pre_tot
                    if f_after < 0 or f_after > tot_post_cap:
                        continue
                    pre_splits = (
                        [(pre_a, f_pre_tot - pre_a) for pre_a in _canon_pts(0, f_pre_tot)]
                        if pre_worker is not None else [(f_pre_tot, 0)]
                    )
                    gap_splits = _gen_gap_splits(f_after, gap_caps)
                    for pre_a, post_a in pre_splits:
                        for g_sp in gap_splits:
                            segs = []
                            if pre_worker is not None:
                                if pre_a > 0:
                                    segs.append(('bare', pre_a))
                                segs.append(('single', pre_worker[0], pre_worker[1]))
                                if post_a > 0:
                                    segs.append(('bare', post_a))
                            elif pre_a > 0:
                                segs.append(('bare', pre_a))
                            for idx_e, (ev_b, ev_c) in enumerate(post_events):
                                segs.append(('single', ev_b, ev_c))
                                if idx_e < len(g_sp) and g_sp[idx_e] > 0:
                                    segs.append(('bare', g_sp[idx_e]))
                            r_acc_min = max(0, recensus_c - max_part_r)
                            r_acc_max = min(recensus_c, acc_ticks - 1)
                            for r_acc in range(r_acc_min, r_acc_max + 1):
                                r_part = recensus_c - r_acc
                                sh_hi = _split_h_ceiling_only(r_acc, r_part, c_a_out=1)
                                if tracker['max_h_ceil'] is None or sh_hi > tracker['max_h_ceil']:
                                    tracker['max_h_ceil'] = sh_hi
                                if max_tick_b > sh_hi:
                                    continue
                                h_res = _eval_ctrl_chain(segs, r_acc, 0, 0, True, True)
                                if not h_res:
                                    continue
                                if _combine_with_partials(h_res, 0, r_acc, r_part, tracker):
                                    any_valid_split = True
                                    break
                            if any_valid_split:
                                break
                        if any_valid_split:
                            break
                    if any_valid_split:
                        break
                if any_valid_split:
                    break

        if not any_valid_split:
            if tracker['surviving_encl'] == 0:
                if enclosing_launch_ns is not None and tracker['min_encl'] is not None and enclosing_launch_ns < tracker['min_encl']:
                    raise ValueError(
                        f'{label} enclosing launch duration ({enclosing_launch_ns} ns) is smaller than '
                        f'required discovery+poll/span/workload lower bound ({tracker["min_encl"]} ns)'
                    )
                raise ValueError(
                    f'{label} distinct retained timestamps, nonnegative clock-origin capacity, '
                    f'and worker/pre-event counts admit no valid chronology'
                )
            if tracker['min_floor'] is not None and max_tick_b < tracker['min_floor']:
                raise ValueError(
                    f'{label} observer_max_tick_bytes ({max_tick_b}) below required witness tick floor ({tracker["min_floor"]})'
                )
            if tracker['max_h_ceil'] is not None and max_tick_b > tracker['max_h_ceil']:
                raise ValueError(
                    f'{label} observer_max_tick_bytes ({max_tick_b}) exceeds passing strict-EOF slot bound '
                    f'({tracker["max_h_ceil"]} for N={live_ticks}, A={acc_ticks}, R={recensus_c}, K={max_pids})'
                )
            if tracker['min_obs_lb'] is None:
                raise ValueError(
                    f'{label} observer_max_tick_bytes ({max_tick_b}) cannot host required retries ({recensus_c}) '
                    f'and max_pids_seen ({max_pids}) across available accepted/partial ticks'
                )
            if obs_bytes < tracker['min_obs_lb']:
                raise ValueError(
                    f'{label} observer_bytes_read ({obs_bytes}) below mandatory startup+final+live minimum ({tracker["min_obs_lb"]})'
                )
            raise ValueError(
                f'{label} observer_bytes_read ({obs_bytes}) exceeds reachable startup+final+fixed-live bound ({tracker["max_obs_ub"]})'
            )
    else:
        # Non-controller roles (serial_root, dashboard_root)
        if enclosing_launch_ns is not None:
            min_enclosing_ns = max(wait_floor_ns, prefix_plus_tail_ns)
            if enclosing_launch_ns < min_enclosing_ns:
                raise ValueError(
                    f'{label} enclosing launch duration ({enclosing_launch_ns} ns) is smaller than '
                    f'required discovery+poll/span/workload lower bound ({min_enclosing_ns} ns)'
                )
        ell_base = MIN_INIT_PROCS_B + MIN_PROC_STAT_B + serial_prefix_min_b + MIN_METRICS_5_B
        q_at_last_live = ell_base + last_live_metrics_extra_b
        if max_tick_b < q_at_last_live:
            raise ValueError(
                f'{label} observer_max_tick_bytes ({max_tick_b}) below required witness tick floor ({q_at_last_live})'
            )

        serial_any_valid = False
        serial_min_obs_seen = None
        serial_max_obs_seen = None
        serial_max_h_seen = None

        for hz in (0, 1, 2):
            if (hz == 0 and acc_ticks < 2) or (hz == 2 and partial_ticks < 1):
                continue
            for kz in (0, 1, 2):
                if (kz == 0 and acc_ticks < 2) or (kz == 2 and partial_ticks < 1):
                    continue
                for c_pre_out in (0, 1):
                    if acc_ticks == 1 and c_pre_out == 1:
                        continue
                    for r_a in ((0, 1) if acc_ticks >= 2 else (0,)):
                        for c_a_out in (0, 1):
                            sc_a = _s_single_cost(q_at_last_live, 0, c_pre_out, c_a_out, r_a, hz == 1, kz == 1)
                            if sc_a is None:
                                continue
                            rem = recensus_c - r_a
                            if rem < 0:
                                continue
                            lo_pre = max(0, rem - max_part_r)
                            hi_pre = min(max(0, acc_ticks - 2), rem)
                            if lo_pre > hi_pre:
                                continue
                            for r_pre in range(lo_pre, hi_pre + 1):
                                r_acc = r_pre + r_a
                                r_part = rem - r_pre
                                v_pre = 0 if acc_ticks == 1 else _s_zone_cost(acc_ticks - 1, ell_base, 0, c_pre_out, r_pre, hz == 0, kz == 0)
                                if v_pre is None:
                                    continue
                                acc_h_max = tick_retry_acc_max_b if r_acc > 0 else tick_single_pass_max_b
                                acc_live_max = (
                                    (acc_ticks - r_acc) * min(max_tick_b, tick_single_pass_max_b)
                                    + r_acc * min(max_tick_b, tick_retry_acc_max_b)
                                )
                                modes = _partial_tail_modes(c_a_out, r_part, hz == 2, kz == 2)
                                for min_p, max_p, part_h_ceil in modes:
                                    s_h_max = max(acc_h_max, part_h_ceil)
                                    if serial_max_h_seen is None or s_h_max > serial_max_h_seen:
                                        serial_max_h_seen = s_h_max
                                    if max_tick_b > s_h_max:
                                        continue
                                    h_live = v_pre + sc_a + min_p
                                    if h_live - _metric_cur_extra_b > live_pool_max_b:
                                        continue
                                    s_obs_max = _obs_upper_bound(acc_live_max + max_p)
                                    split_min_obs = s_min_b + f_min_b + h_live
                                    if serial_min_obs_seen is None or split_min_obs < serial_min_obs_seen:
                                        serial_min_obs_seen = split_min_obs
                                    if serial_max_obs_seen is None or s_obs_max > serial_max_obs_seen:
                                        serial_max_obs_seen = s_obs_max
                                    if split_min_obs <= obs_bytes <= s_obs_max:
                                        serial_any_valid = True
                                        break
                                if serial_any_valid:
                                    break
                            if serial_any_valid:
                                break
                        if serial_any_valid:
                            break
                    if serial_any_valid:
                        break
                if serial_any_valid:
                    break
            if serial_any_valid:
                break

        if not serial_any_valid:
            if serial_max_h_seen is not None and max_tick_b > serial_max_h_seen:
                raise ValueError(
                    f'{label} observer_max_tick_bytes ({max_tick_b}) exceeds passing strict-EOF slot bound '
                    f'({serial_max_h_seen} for N={live_ticks}, A={acc_ticks}, R={recensus_c}, K={max_pids})'
                )
            if serial_min_obs_seen is None:
                raise ValueError(
                    f'{label} observer_max_tick_bytes ({max_tick_b}) cannot host required retries ({recensus_c}) '
                    f'and max_pids_seen ({max_pids}) across available accepted/partial ticks'
                )
            if obs_bytes < serial_min_obs_seen:
                raise ValueError(
                    f'{label} observer_bytes_read ({obs_bytes}) below mandatory startup+final+live minimum ({serial_min_obs_seen})'
                )
            raise ValueError(
                f'{label} observer_bytes_read ({obs_bytes}) exceeds reachable startup+final+fixed-live bound ({serial_max_obs_seen})'
            )


def _validate_control_entry(
    ctrl_name: str,
    c_entry: dict,
    ctrl_prof: RoleProfile,
    label: str,
    *,
    expected_full_cmdline_bytes: int | None = None,
):
    if type(c_entry) is not dict:
        raise ValueError(f'{label}.{ctrl_name} entry missing')
    if (
        c_entry.get('passed') is not True
        or c_entry.get('cleanup_state') != 'retired_clean'
        or c_entry.get('store_retired_enoent') is not True
    ):
        raise ValueError(f'{label}.{ctrl_name} did not pass or retire cleanly')
    if c_entry.get('settled_disk_space_observed') is not False:
        raise ValueError(f'{label}.{ctrl_name} requires explicit boolean settled_disk_space_observed=False')
    c_stderr_cat = c_entry.get('stderr_category')
    if type(c_stderr_cat) is not str or c_stderr_cat not in STDERR_CATEGORIES or c_stderr_cat == 'disk_space':
        raise ValueError(f'{label}.{ctrl_name} invalid or disk_space stderr_category on passing control')
    p_ns = c_entry.get('pull_ns')
    c_ns = c_entry.get('container_ns')
    cl_ns = c_entry.get('cleanup_ns')
    t_ns = c_entry.get('total_ns')
    for fname, val in (('pull_ns', p_ns), ('container_ns', c_ns), ('cleanup_ns', cl_ns), ('total_ns', t_ns)):
        if type(val) is not int or not (0 <= val <= MAX_NS):
            raise ValueError(f'{label}.{ctrl_name} invalid {fname}')
    if p_ns + c_ns + cl_ns > t_ns:
        raise ValueError(f'{label}.{ctrl_name} nested pull+container+cleanup exceeds total_ns')
    exit_code = c_entry.get('exit_code')
    if ctrl_name == 'c1':
        if type(exit_code) is not int or exit_code != 1 or c_entry.get('stdout_empty') is not True or not (c_ns < CONTROL_TIMEOUT_NS):
            raise ValueError(f'{label}.c1 outer strict integer exit_code=1 / empty stdout / <90s lifetime contract violated')
    elif ctrl_name == 'c2':
        stub_hits = c_entry.get('stub_line2_hits')
        if (
            type(exit_code) is not int or exit_code != 0
            or c_entry.get('stdout_empty') is not False
            or c_entry.get('xml_verified') is not True
            or type(stub_hits) is not int or stub_hits < 1
        ):
            raise ValueError(f'{label}.c2 outer strict integer exit_code=0 / verified stub XML / positive stub_line2_hits contract violated')
    _validate_observer_record(
        c_entry.get('observer'),
        ctrl_prof,
        f'{label}.{ctrl_name}',
        expected_full_cmdline_bytes=expected_full_cmdline_bytes,
        enclosing_launch_ns=c_ns,
    )
    return t_ns


def _validate_role_evidence(
    arm_name: str,
    rec: dict,
    *,
    expected_root_bootstrap_sha256: str,
    expected_serial_script_sha256: str = SNAPSHOT_SERIAL_TEST_SCRIPT_SHA256,
    expected_root_jobs_count: int | None = None,
    expected_root_roster_sha256: str | None = None,
    expected_own_roster_sha256: str | None = None,
):
    re_ev = rec.get('role_evidence')
    if type(re_ev) is not dict or set(re_ev.keys()) != {'root', 'dashboard'}:
        raise ValueError(f'{arm_name} role_evidence missing required root/dashboard entries')

    expected_imgs = {
        'root': {
            'ref': SNAPSHOT_ROOT_IMAGE_REF,
            'leaf_manifest': SNAPSHOT_ROOT_LEAF_MANIFEST,
            'config_digest': SNAPSHOT_ROOT_IMAGE_CONFIG,
            'os': 'linux', 'arch': 'amd64', 'layers': 7,
        },
        'dashboard': {
            'ref': SNAPSHOT_OWN_IMAGE_REF,
            'leaf_manifest': SNAPSHOT_OWN_LEAF_MANIFEST,
            'config_digest': SNAPSHOT_OWN_IMAGE_CONFIG,
            'os': 'linux', 'arch': 'amd64', 'layers': 7,
        },
    }
    role_profs = {
        'root': CANDIDATE_ROOT_PROFILE if arm_name == 'candidate' else SERIAL_ROOT_PROFILE,
        'dashboard': CANDIDATE_DASHBOARD_PROFILE if arm_name == 'candidate' else SERIAL_DASHBOARD_PROFILE,
    }
    for role in ('root', 'dashboard'):
        entry = re_ev.get(role)
        if type(entry) is not dict:
            raise ValueError(f'{arm_name} role_evidence.{role} must be a dict')
        if entry.get('image') != expected_imgs[role]:
            raise ValueError(f'{arm_name} role_evidence.{role}.image mismatch')
        cmd = entry.get('command')
        if type(cmd) is not dict:
            raise ValueError(f'{arm_name} role_evidence.{role}.command must be a dict')
        prof = role_profs[role]
        jobs_n = cmd.get('jobs')
        if type(jobs_n) is not int or jobs_n < 1 or (role == 'dashboard' and jobs_n != 1):
            raise ValueError(f'{arm_name} role_evidence.{role}.command.jobs invalid')
        for hkey in ('roster_sha256', 'script_sha256'):
            hval = cmd.get(hkey)
            if type(hval) is not str or not HEX64.fullmatch(hval):
                raise ValueError(f'{arm_name} role_evidence.{role}.command.{hkey} invalid')
        if (
            cmd.get('cpus') != prof.cpus
            or cmd.get('pids') != prof.pids
            or cmd.get('memory') != prof.memory_flag
            or cmd.get('timeout') != 1200
            or cmd.get('pull_timeout') != 600
            or cmd.get('output_limit') != REPORT_LIMIT
        ):
            raise ValueError(f'{arm_name} role_evidence.{role}.command resource/timeout bounds mismatch')
        expected_script = expected_root_bootstrap_sha256 if (arm_name == 'candidate' and role == 'root') else expected_serial_script_sha256
        if cmd.get('script_sha256') != expected_script:
            raise ValueError(f'{arm_name} role_evidence.{role}.command.script_sha256 mismatch')
        if role == 'root':
            if expected_root_jobs_count is not None and jobs_n != expected_root_jobs_count:
                raise ValueError(f'{arm_name} role_evidence.root.command.jobs does not match authenticated source')
            if expected_root_roster_sha256 is not None and cmd.get('roster_sha256') != expected_root_roster_sha256:
                raise ValueError(f'{arm_name} role_evidence.root.command.roster_sha256 does not match authenticated source')
        else:
            if expected_own_roster_sha256 is not None and cmd.get('roster_sha256') != expected_own_roster_sha256:
                raise ValueError(f'{arm_name} role_evidence.dashboard.command.roster_sha256 does not match authenticated source')


def validate_arm_receipt_complete(
    arm_name: str,
    rec: dict,
    *,
    run_id: str,
    run_attempt: str,
    head_sha: str,
    workflow_path: str,
    expected_workflow_sha256: str,
    expected_commit: str = SNAPSHOT_COMMIT,
    expected_tree: str = SNAPSHOT_TREE,
    expected_serial_sandbox_sha256: str = SNAPSHOT_SERIAL_SANDBOX_SHA256,
    expected_candidate_sha256: str = EXPECTED_CANDIDATE_SANDBOX_SHA256,
    expected_root_controller_sha256: str = EXPECTED_ROOT_CONTROLLER_SHA256,
    expected_root_bootstrap_sha256: str = EXPECTED_ROOT_BOOTSTRAP_SHA256,
    expected_serial_script_sha256: str = SNAPSHOT_SERIAL_TEST_SCRIPT_SHA256,
    expected_root_jobs_count: int | None = None,
    expected_root_roster_sha256: str | None = None,
    expected_own_roster_sha256: str | None = None,
    expected_common_inputs: dict[str, str] | None = None,
    expected_root_workers: frozenset[str] | None = None,
    expected_role_full_cmdline_bytes: dict[str, int] | None = None,
    expected_serial_shell_prefix_bytes: int | None = None,
):
    """Single shared complete arm-receipt validator used by BOTH fanin.compare_arms and external readback."""
    if expected_role_full_cmdline_bytes is not None:
        if type(expected_role_full_cmdline_bytes) is not dict:
            raise ValueError(f'{arm_name} expected_role_full_cmdline_bytes must be a dict')
        for rname, rlen in expected_role_full_cmdline_bytes.items():
            if type(rname) is not str or type(rlen) is not int or not (1 <= rlen <= INIT_FULL_CMDLINE_MAX_B):
                raise ValueError(f'{arm_name} invalid expected_role_full_cmdline_bytes entry for {rname!r}')
    if type(rec) is not dict:
        raise ValueError(f'{arm_name} receipt must be a dict')
    if rec.get('schema_version') != 'phase-b-arm-v1':
        raise ValueError(f'{arm_name} receipt schema_version mismatch')
    if rec.get('arm') != arm_name:
        raise ValueError(f'{arm_name} receipt arm label mismatch')
    if rec.get('passed') is not True or rec.get('refusal_reason') is not None:
        raise ValueError(f'{arm_name} receipt did not pass cleanly')
    arm_stderr_cat = rec.get('stderr_category')
    if type(arm_stderr_cat) is not str or arm_stderr_cat not in STDERR_CATEGORIES or arm_stderr_cat == 'disk_space':
        raise ValueError(f'{arm_name} receipt invalid or disk_space stderr_category on passing arm')
    if rec.get('cleanup_state') != 'retired_clean':
        raise ValueError(f'{arm_name} receipt cleanup_state must be retired_clean')
    expected_eff_profile = {
        'cgroup_manager': 'systemd',
        'storage_driver': 'vfs',
        'two_image_vfs_retained': True,
        'retire_serial_root_image': False,
        'controls_post_main_isolated': (arm_name == 'candidate'),
    }
    if rec.get('effective_profile') != expected_eff_profile:
        raise ValueError(f'{arm_name} receipt effective_profile mismatch')
    _validate_hosted_identity(
        rec.get('hosted'),
        run_id=run_id, run_attempt=run_attempt, head_sha=head_sha,
        workflow_path=workflow_path, expected_workflow_sha256=expected_workflow_sha256,
        label=arm_name,
    )
    src = rec.get('source')
    if type(src) is not dict or src.get('commit') != expected_commit or src.get('tree') != expected_tree:
        raise ValueError(f'{arm_name} receipt source snapshot mismatch')
    _validate_store_config_equivalence(rec.get('store_config_equivalence'), arm_name)
    _validate_arm_inputs_manifest(
        arm_name,
        rec,
        expected_root_controller_sha256=expected_root_controller_sha256,
        expected_common_inputs=expected_common_inputs,
    )
    _validate_role_evidence(
        arm_name,
        rec,
        expected_root_bootstrap_sha256=expected_root_bootstrap_sha256,
        expected_serial_script_sha256=expected_serial_script_sha256,
        expected_root_jobs_count=expected_root_jobs_count,
        expected_root_roster_sha256=expected_root_roster_sha256,
        expected_own_roster_sha256=expected_own_roster_sha256,
    )
    if rec.get('two_image_vfs_fit_verdict', {}).get('passed') is not True:
        raise ValueError(f'{arm_name} two_image_vfs_fit_verdict did not pass')
    expected_sv = EXPECTED_STATVFS_CHECKPOINTS_SERIAL if arm_name == 'serial' else EXPECTED_STATVFS_CHECKPOINTS_CANDIDATE
    _validate_statvfs_checkpoints(rec.get('statvfs_checkpoints'), expected_sv, arm_name)
    ret = rec.get('retirement')
    if type(ret) is not dict or not (
        ret.get('store_retired') is True
        and ret.get('store_root_lstat_enoent') is True
        and ret.get('store_runtime_lstat_enoent') is True
        and ret.get('copy_slot_retired') is True
    ):
        raise ValueError(f'{arm_name} retirement incomplete')

    timings_out = _validate_arm_timings(arm_name, rec.get('timings'))

    root_prof = SERIAL_ROOT_PROFILE if arm_name == 'serial' else CANDIDATE_ROOT_PROFILE
    dash_prof = SERIAL_DASHBOARD_PROFILE if arm_name == 'serial' else CANDIDATE_DASHBOARD_PROFILE
    launches = rec.get('launches')
    if type(launches) is not dict or set(launches.keys()) != {'root', 'dashboard'}:
        raise ValueError(f'{arm_name} launches missing required root/dashboard entries')
    _validate_observer_record(
        launches['root'],
        root_prof,
        f'{arm_name}.root',
        expected_enrolled_workers=(expected_root_workers if arm_name == 'candidate' else None),
        expected_full_cmdline_bytes=(
            expected_role_full_cmdline_bytes.get(root_prof.name)
            if expected_role_full_cmdline_bytes is not None else None
        ),
        expected_serial_shell_prefix_bytes=(
            expected_serial_shell_prefix_bytes if arm_name == 'serial' else None
        ),
        enclosing_launch_ns=rec['timings']['root_measure_ns'],
    )
    _validate_observer_record(
        launches['dashboard'],
        dash_prof,
        f'{arm_name}.dashboard',
        expected_full_cmdline_bytes=(
            expected_role_full_cmdline_bytes.get(dash_prof.name)
            if expected_role_full_cmdline_bytes is not None else None
        ),
        expected_serial_shell_prefix_bytes=expected_serial_shell_prefix_bytes,
        enclosing_launch_ns=rec['timings']['own_measure_ns'],
    )

    c3 = rec.get('c3')
    c3_ns_val = c3.get('c3_ns') if type(c3) is dict else None
    if type(c3) is not dict or (
        c3.get('passed') is not True
        or c3.get('pre_teardown_containers_empty') is not True
        or set(c3.get('observed_image_configs', [])) != {SNAPSHOT_ROOT_IMAGE_CONFIG, SNAPSHOT_OWN_IMAGE_CONFIG}
        or type(c3_ns_val) is not int
        or not (0 <= c3_ns_val <= MAX_NS)
        or c3_ns_val != rec['timings']['c3_ns']
    ):
        raise ValueError(f'{arm_name} C3 two-image pre-teardown verification or c3_ns equality failed')

    if arm_name == 'serial':
        if rec.get('serial_sandbox_sha256') != expected_serial_sandbox_sha256:
            raise ValueError('serial receipt serial_sandbox_sha256 mismatch')
    else:
        if rec.get('candidate_sandbox_sha256') != expected_candidate_sha256:
            raise ValueError('candidate receipt candidate_sandbox_sha256 mismatch')
        if rec.get('root_controller_sha256') != expected_root_controller_sha256:
            raise ValueError('candidate receipt root_controller_sha256 mismatch')
        if rec.get('root_bootstrap_sha256') != expected_root_bootstrap_sha256:
            raise ValueError('candidate receipt root_bootstrap_sha256 mismatch')
        ctrls = rec.get('controls')
        if type(ctrls) is not dict:
            raise ValueError('candidate receipt controls missing')
        for ctrl_name, ctrl_prof in (('c1', CONTROL_C1_PROFILE), ('c2', CONTROL_C2_PROFILE)):
            ctrl_total_ns = _validate_control_entry(
                ctrl_name,
                ctrls.get(ctrl_name),
                ctrl_prof,
                'candidate',
                expected_full_cmdline_bytes=(
                    expected_role_full_cmdline_bytes.get(ctrl_prof.name)
                    if expected_role_full_cmdline_bytes is not None else None
                ),
            )
            if ctrl_total_ns != rec['timings'][f'{ctrl_name}_ns']:
                raise ValueError(f'candidate {ctrl_name} total_ns does not match parent timings.{ctrl_name}_ns')

    return timings_out


def validate_cross_arm_coherence(s_rec: dict, c_rec: dict):
    """Single shared cross-arm coherence validator: ImageOS/Version, config symmetry, 5+1 inputs, and role workloads."""
    if (
        s_rec['hosted'].get('image_os') != c_rec['hosted'].get('image_os')
        or s_rec['hosted'].get('image_version') != c_rec['hosted'].get('image_version')
    ):
        raise ValueError('Runner ImageOS or ImageVersion differs between serial and candidate arms')
    if s_rec.get('store_config_equivalence') != c_rec.get('store_config_equivalence'):
        raise ValueError('Effective store config equivalence differs between serial and candidate arms')
    s_inputs = s_rec.get('inputs_manifest', {})
    c_inputs = c_rec.get('inputs_manifest', {})
    c_common = {k: v for k, v in c_inputs.items() if k != 'root-controller.py'}
    if s_inputs != c_common:
        raise ValueError('Common 5-file inputs_manifest differs between serial and candidate arms')
    if s_rec.get('inputs_sha256') == c_rec.get('inputs_sha256'):
        raise ValueError('Aggregate inputs_sha256 must differ between serial (5 files) and candidate (5+1 files)')
    s_re = s_rec.get('role_evidence', {})
    c_re = c_rec.get('role_evidence', {})
    if s_re.get('root', {}).get('image') != c_re.get('root', {}).get('image'):
        raise ValueError('Root image evidence differs between arms')
    if s_re.get('dashboard', {}).get('image') != c_re.get('dashboard', {}).get('image'):
        raise ValueError('Dashboard image evidence differs between arms')
    if (
        s_re.get('root', {}).get('command', {}).get('jobs') != c_re.get('root', {}).get('command', {}).get('jobs')
        or s_re.get('root', {}).get('command', {}).get('roster_sha256') != c_re.get('root', {}).get('command', {}).get('roster_sha256')
    ):
        raise ValueError('Root enrolled job census/roster differs between arms')
    if s_re.get('dashboard', {}).get('command') != c_re.get('dashboard', {}).get('command'):
        raise ValueError('Dashboard command/script/roster/resources differs between arms')


def build_authenticated_canonicalizer(
    git_dir: Path,
    *,
    expected_commit: str = SNAPSHOT_COMMIT,
    expected_tree: str = SNAPSHOT_TREE,
    expected_serial_sandbox_sha256: str = SNAPSHOT_SERIAL_SANDBOX_SHA256,
    expected_serial_script_sha256: str = SNAPSHOT_SERIAL_TEST_SCRIPT_SHA256,
    verify_git_head: bool = True,
):
    """Authenticate --git closure BEFORE import and return (canonicalizer_fn, derived_source_expectations)."""
    loaded_mods, _ = authenticate_and_load_tooling(
        git_dir,
        ('core_coverage', 'sonar_coverage'),
        expected_commit=expected_commit,
        expected_tree=expected_tree,
        expected_serial_sandbox_sha256=expected_serial_sandbox_sha256,
        verify_git_head=verify_git_head,
    )
    wheel = loaded_mods['core_coverage']
    coverage = loaded_mods['sonar_coverage']
    phys_git = Path(git_dir).resolve(strict=True)
    measured = wheel.measured_files(phys_git)
    all_jobs = wheel.suite_jobs(phys_git)
    root_jobs = [job for job in all_jobs if job[1] != '.']
    own_jobs = [job for job in all_jobs if job[1] == '.']

    # Pure-AST authenticated serial test_script extraction (zero extra import/execution; re-verified against digest)
    sandbox_path = (phys_git / 'tools' / 'ci' / 'sonar_sandbox.py').resolve(strict=True)
    if not sandbox_path.is_relative_to(phys_git):
        raise ValueError('tools/ci/sonar_sandbox.py resolves outside authenticated source directory')
    s_fd = os.open(sandbox_path, os.O_RDONLY | getattr(os, 'O_NOFOLLOW', 0) | getattr(os, 'O_CLOEXEC', 0))
    try:
        s_st = os.fstat(s_fd)
        if not stat.S_ISREG(s_st.st_mode) or s_st.st_nlink != 1 or not (0 < s_st.st_size <= PINNED_TOOLING_MAX_FILE_BYTES):
            raise ValueError('Authenticated sonar_sandbox.py failed regular/nlink/size checks')
        s_chunks = bytearray()
        while len(s_chunks) <= PINNED_TOOLING_MAX_FILE_BYTES:
            part = os.read(s_fd, PINNED_TOOLING_MAX_FILE_BYTES + 1 - len(s_chunks))
            if not part:
                break
            s_chunks.extend(part)
        if len(s_chunks) != s_st.st_size:
            raise ValueError('Authenticated sonar_sandbox.py changed during read')
        sandbox_bytes = bytes(s_chunks)
    finally:
        os.close(s_fd)
    if hashlib.sha256(sandbox_bytes).hexdigest() != expected_serial_sandbox_sha256:
        raise ValueError('Authenticated sonar_sandbox.py digest mismatch during script length derivation')
    serial_script = _extract_serial_test_script_from_source(sandbox_bytes)
    if hashlib.sha256(serial_script.encode('utf-8')).hexdigest() != expected_serial_script_sha256:
        raise ValueError('Authenticated sonar_sandbox.py test_script digest mismatch')

    role_full_cmdline_bytes = {
        'serial_root': len(build_expected_shell_full_cmdline(serial_script, root_jobs)),
        'serial_dashboard': len(build_expected_shell_full_cmdline(serial_script, own_jobs)),
        'candidate_dashboard': len(build_expected_shell_full_cmdline(serial_script, own_jobs)),
        'candidate_root': len(build_expected_controller_full_cmdline(root_jobs)),
        'control_c1': CONTROL_C1_FULL_CMDLINE_B,
        'control_c2': CONTROL_C2_FULL_CMDLINE_B,
    }
    derived = {
        'root_jobs_count': len(root_jobs),
        'root_roster_sha256': hashlib.sha256(
            json.dumps(root_jobs, sort_keys=True, separators=(',', ':'), allow_nan=False).encode('ascii')
        ).hexdigest(),
        'own_roster_sha256': hashlib.sha256(
            json.dumps(own_jobs, sort_keys=True, separators=(',', ':'), allow_nan=False).encode('ascii')
        ).hexdigest(),
        'common_inputs_manifest': derive_expected_common_inputs_manifest(wheel),
        'root_worker_basenames': frozenset(job[2] for job in root_jobs),
        'role_full_cmdline_bytes': role_full_cmdline_bytes,
        'serial_shell_prefix_bytes': len(build_expected_shell_prefix(serial_script)),
    }

    def _canonicalize(arm_xml: dict) -> dict:
        reports, accepts = {}, []
        for role, group in (('root', 'root'), ('dashboard', 'own')):
            accepts_role = partial(wheel.reported_by, group)
            scope = tuple({name for name in names if accepts_role(name)} for names in measured)
            branched = set(wheel.CORES) & scope[0]
            reports[role] = coverage.canonical_report(arm_xml[f'{role}.xml'], phys_git, scope, branched)
            accepts.append(accepts_role)
        merged = coverage.merge_reports([arm_xml['root.xml'], arm_xml['dashboard.xml']], accepts)
        combined = coverage.canonical_report(merged, phys_git, measured, wheel.CORES)
        for path, metrics in combined.metrics.items():
            if metrics.get('uncovered_lines', 0) != 0 or metrics.get('uncovered_conditions', 0) != 0:
                raise ValueError(f'Canonical coverage parity found uncovered items in {path}')
        return {
            'root.xml': reports['root'].xml,
            'dashboard.xml': reports['dashboard'].xml,
            'report.xml': combined.xml,
            'metrics': combined.metrics,
        }

    _canonicalize._derived_expectations = derived
    return _canonicalize, derived


def verify_phase_b_external_readback(
    *,
    serial_zip_bytes: bytes,
    candidate_zip_bytes: bytes,
    compare_zip_bytes: bytes,
    serial_zip_sha256: str,
    candidate_zip_sha256: str,
    compare_zip_sha256: str,
    run_id: str,
    run_attempt: str,
    head_sha: str,
    workflow_path: str,
    workflow_bytes_at_head: bytes,
    expected_workflow_sha256: str,
    git_dir: Path | None = None,
    canonicalizer=None,
    expected_commit: str = SNAPSHOT_COMMIT,
    expected_tree: str = SNAPSHOT_TREE,
    expected_serial_sandbox_sha256: str = SNAPSHOT_SERIAL_SANDBOX_SHA256,
    expected_candidate_sha256: str = EXPECTED_CANDIDATE_SANDBOX_SHA256,
    expected_root_controller_sha256: str = EXPECTED_ROOT_CONTROLLER_SHA256,
    expected_root_bootstrap_sha256: str = EXPECTED_ROOT_BOOTSTRAP_SHA256,
    expected_serial_script_sha256: str = SNAPSHOT_SERIAL_TEST_SCRIPT_SHA256,
    expected_common_inputs: dict[str, str] | None = None,
):
    """Pure external readback over original artifact ZIPs + independent workflow bytes + independent XML canonicalization."""
    if not (RUN_ID_RE.fullmatch(run_id) and RUN_ATTEMPT_RE.fullmatch(run_attempt) and HEX40.fullmatch(head_sha)):
        raise ValueError('Invalid independent run_id, run_attempt, or head_sha')
    if workflow_path != PUBLIC_WORKFLOW_PATH:
        raise ValueError(f'Unexpected workflow path: {workflow_path}')
    actual_wf_sha = hashlib.sha256(workflow_bytes_at_head).hexdigest()
    if actual_wf_sha != expected_workflow_sha256:
        raise ValueError('Independently fetched workflow bytes at event SHA do not match expected workflow SHA-256')
    for pin_name, pin_val in (
        ('expected_serial_sandbox_sha256', expected_serial_sandbox_sha256),
        ('expected_candidate_sha256', expected_candidate_sha256),
        ('expected_root_controller_sha256', expected_root_controller_sha256),
        ('expected_root_bootstrap_sha256', expected_root_bootstrap_sha256),
        ('expected_serial_script_sha256', expected_serial_script_sha256),
    ):
        if type(pin_val) is not str or not HEX64.fullmatch(pin_val):
            raise ValueError(f'Invalid independent pin for {pin_name}')
    if expected_candidate_sha256 == expected_serial_sandbox_sha256:
        raise ValueError('expected_candidate_sha256 must differ from expected_serial_sandbox_sha256')

    derived_exp = {}
    if canonicalizer is None:
        if git_dir is None:
            raise ValueError('External readback requires authenticated git_dir or canonicalizer to independently derive XML parity')
        canonicalizer, derived_exp = build_authenticated_canonicalizer(
            git_dir,
            expected_commit=expected_commit,
            expected_tree=expected_tree,
            expected_serial_sandbox_sha256=expected_serial_sandbox_sha256,
            expected_serial_script_sha256=expected_serial_script_sha256,
            verify_git_head=True,
        )
    else:
        derived_exp = getattr(canonicalizer, '_derived_expectations', None) or {}
    resolved_common_inputs = (
        expected_common_inputs
        if expected_common_inputs is not None
        else derived_exp.get('common_inputs_manifest')
    )

    # Preflight ALL THREE original artifact ZIPs completely BEFORE parsing any JSON or XML (Named S5)
    arm_caps = {
        'receipt.json': MAX_PHASE_B_RECEIPT_BYTES,
        'root.xml': REPORT_LIMIT,
        'dashboard.xml': REPORT_LIMIT,
        'report.xml': REPORT_LIMIT,
    }
    serial_members = _inspect_original_zip(
        serial_zip_bytes, expected_sha256=serial_zip_sha256,
        expected_members=ARM_ARTIFACT_MEMBERS, size_caps=arm_caps,
    )
    cand_members = _inspect_original_zip(
        candidate_zip_bytes, expected_sha256=candidate_zip_sha256,
        expected_members=ARM_ARTIFACT_MEMBERS, size_caps=arm_caps,
    )
    cmp_members = _inspect_original_zip(
        compare_zip_bytes, expected_sha256=compare_zip_sha256,
        expected_members=COMPARE_ARTIFACT_MEMBERS, size_caps={'compare-receipt.json': MAX_PHASE_B_RECEIPT_BYTES},
    )

    s_rec = _parse_strict_json(serial_members['receipt.json'])
    c_rec = _parse_strict_json(cand_members['receipt.json'])
    m_rec = _parse_strict_json(cmp_members['compare-receipt.json'])

    arm_timings = {}
    for arm_name, rec, members in (
        ('serial', s_rec, serial_members),
        ('candidate', c_rec, cand_members),
    ):
        arm_timings[arm_name] = validate_arm_receipt_complete(
            arm_name,
            rec,
            run_id=run_id,
            run_attempt=run_attempt,
            head_sha=head_sha,
            workflow_path=workflow_path,
            expected_workflow_sha256=expected_workflow_sha256,
            expected_commit=expected_commit,
            expected_tree=expected_tree,
            expected_serial_sandbox_sha256=expected_serial_sandbox_sha256,
            expected_candidate_sha256=expected_candidate_sha256,
            expected_root_controller_sha256=expected_root_controller_sha256,
            expected_root_bootstrap_sha256=expected_root_bootstrap_sha256,
            expected_serial_script_sha256=expected_serial_script_sha256,
            expected_root_jobs_count=derived_exp.get('root_jobs_count'),
            expected_root_roster_sha256=derived_exp.get('root_roster_sha256'),
            expected_own_roster_sha256=derived_exp.get('own_roster_sha256'),
            expected_common_inputs=resolved_common_inputs,
            expected_root_workers=derived_exp.get('root_worker_basenames'),
            expected_role_full_cmdline_bytes=derived_exp.get('role_full_cmdline_bytes'),
            expected_serial_shell_prefix_bytes=derived_exp.get('serial_shell_prefix_bytes'),
        )
        for xml_name in ('root.xml', 'dashboard.xml', 'report.xml'):
            meta = rec.get('reports', {}).get(xml_name, {})
            if meta.get('size') != len(members[xml_name]) or meta.get('sha256') != hashlib.sha256(members[xml_name]).hexdigest():
                raise ValueError(f'{arm_name} report {xml_name} digest/size mismatch')

    validate_cross_arm_coherence(s_rec, c_rec)

    # Independently derive canonical component & merged XML reports from framed root.xml + dashboard.xml (Named G2)
    s_canon = canonicalizer(serial_members)
    c_canon = canonicalizer(cand_members)
    if (
        s_canon != c_canon
        or serial_members['report.xml'] != s_canon['report.xml']
        or cand_members['report.xml'] != c_canon['report.xml']
        or serial_members['report.xml'] != cand_members['report.xml']
    ):
        raise ValueError('Independently derived canonical XML parity mismatch across arms/artifacts')
    actual_report_sha = hashlib.sha256(serial_members['report.xml']).hexdigest()

    # Independently validate compare-receipt.json (never trust self-echoed booleans or stale compare identity)
    if m_rec.get('schema_version') != 'phase-b-compare-v1':
        raise ValueError('Compare receipt schema_version mismatch')
    _validate_hosted_identity(
        m_rec.get('hosted'),
        run_id=run_id, run_attempt=run_attempt, head_sha=head_sha,
        workflow_path=workflow_path, expected_workflow_sha256=expected_workflow_sha256,
        label='compare',
    )
    if m_rec['hosted'].get('image_version') != s_rec['hosted'].get('image_version'):
        raise ValueError('Compare receipt ImageVersion differs from arm receipts')
    if m_rec.get('serial_sandbox_sha256') != expected_serial_sandbox_sha256:
        raise ValueError('Compare serial_sandbox_sha256 mismatch')
    if m_rec.get('candidate_sandbox_sha256') != expected_candidate_sha256:
        raise ValueError('Compare candidate_sandbox_sha256 mismatch')
    if m_rec.get('root_controller_sha256') != expected_root_controller_sha256:
        raise ValueError('Compare root_controller_sha256 mismatch')
    if m_rec.get('root_bootstrap_sha256') != expected_root_bootstrap_sha256:
        raise ValueError('Compare root_bootstrap_sha256 mismatch')
    if m_rec.get('ast_systemd_dbus_verified') is not True:
        raise ValueError('Compare ast_systemd_dbus_verified is not True')
    if m_rec.get('canonical_report_sha256') != actual_report_sha:
        raise ValueError('Compare canonical_report_sha256 does not match actual ZIP report.xml bytes')
    if m_rec.get('current_qualified_production_saving_seconds') is not None:
        raise ValueError('External readback must never credit unapproved production savings')

    s_comp, s_root, s_own = arm_timings['serial']
    c_comp, c_root, c_own = arm_timings['candidate']
    bpt = m_rec.get('benchmark_parity_and_timing_verdict', {})
    expected_deltas = {
        'arm_comparable_ns': c_comp - s_comp,
        'root_only_ns': c_root - s_root,
        'dashboard_only_ns': c_own - s_own,
    }
    if (
        bpt.get('passed') is not True
        or bpt.get('canonical_xml_byte_identical') is not True
        or bpt.get('serial_arm_comparable_ns') != s_comp
        or bpt.get('candidate_arm_comparable_ns') != c_comp
        or bpt.get('serial_timings') != s_rec['timings']
        or bpt.get('candidate_timings') != c_rec['timings']
        or bpt.get('signed_deltas_ns') != expected_deltas
    ):
        raise ValueError('Compare benchmark_parity_and_timing_verdict does not coherently match arm receipts')

    vfs = m_rec.get('two_image_vfs_fit_verdict', {})
    if (
        vfs.get('passed') is not True
        or vfs.get('serial_checkpoints') != len(EXPECTED_STATVFS_CHECKPOINTS_SERIAL)
        or vfs.get('candidate_checkpoints') != len(EXPECTED_STATVFS_CHECKPOINTS_CANDIDATE)
    ):
        raise ValueError('Compare two_image_vfs_fit_verdict does not coherently match arm receipts')

    transfer = m_rec.get('production_transfer_verdict', {})
    if (
        transfer.get('status') != 'open_pending_root_transfer_disposition'
        or transfer.get('production_saving_attributed') is not False
        or tuple(transfer.get('material_differences_carried', ())) != REQUIRED_TRANSFER_DIFFERENCES
    ):
        raise ValueError('Production transfer verdict must remain explicitly open with all required differences')

    return {
        'verified': True,
        'run_id': run_id,
        'run_attempt': run_attempt,
        'head_sha': head_sha,
        'workflow_path': workflow_path,
        'workflow_sha256': expected_workflow_sha256,
        'image_version': s_rec['hosted']['image_version'],
        'canonical_report_sha256': actual_report_sha,
        'benchmark_parity_and_timing_verdict': bpt,
        'two_image_vfs_fit_verdict': vfs,
        'production_transfer_verdict': transfer,
        'current_qualified_production_saving_seconds': None,
    }
